"""Authentication service implementing registration, login, sessions, and account status."""

import logging
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload, selectinload

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.jwt import (
    TokenValidationError,
    create_access_token,
    decode_and_validate_access_token,
)
from app.authentication.models import UserSession
from app.authentication.password import (
    hash_password,
    needs_password_rehash,
    verify_dummy_password,
    verify_password,
)
from app.config import get_settings
from app.identity.models import Permission, Role, RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.schemas.auth import LoginRequest, RegisterRequest

logger = logging.getLogger(__name__)

_GENERIC_AUTH_FAILURE = "Invalid authentication credentials."
_GENERIC_TOKEN_FAILURE = "Authentication credentials are invalid or expired."


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Trusted server-side identity, active session, and permissions for a request."""

    user: User
    session: UserSession
    role_name: str
    permissions: list[Permission]
    mfa_verified: bool = False
    mfa_verified_at: datetime | None = None


def _auth_failed(message: str = _GENERIC_AUTH_FAILURE) -> AppException:
    return AppException(
        message,
        status_code=status.HTTP_401_UNAUTHORIZED,
        error_code="AUTHENTICATION_FAILED",
        headers={"WWW-Authenticate": "Bearer"},
    )


def register_user(db: Session, payload: RegisterRequest) -> User:
    """Register a new user with Argon2id hashing and server-enforced STUDENT role."""
    normalized_username = payload.username.strip().lower()
    normalized_email = payload.email.strip().lower()

    existing = db.scalar(
        select(User).where(
            (func.lower(User.username) == normalized_username)
            | (func.lower(User.email) == normalized_email)
        )
    )
    if existing is not None:
        raise AppException(
            "Registration could not be completed with the provided details.",
            status_code=status.HTTP_409_CONFLICT,
            error_code="REGISTRATION_CONFLICT",
        )

    student_role = db.scalar(select(Role).where(Role.name == RoleName.STUDENT.value))
    if student_role is None:
        roles = seed_default_roles_and_permissions(db)
        student_role = roles[RoleName.STUDENT]

    password_hash = hash_password(payload.password.get_secret_value())
    user = User(
        username=payload.username.strip(),
        email=normalized_email,
        password_hash=password_hash,
        role_id=student_role.id,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    loaded_user = db.scalar(
        select(User).options(joinedload(User.role)).where(User.id == user.id)
    )
    assert loaded_user is not None
    logger.info(
        "User registered",
        extra={"user_id": str(loaded_user.id), "role": student_role.name},
    )
    return loaded_user


def authenticate_and_create_session(
    db: Session,
    payload: LoginRequest,
    *,
    client_ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[str, int, UserSession, User]:
    """Verify credentials with Argon2id, create a server-side session, and mint a JWT."""
    settings = get_settings()
    now = datetime.now(UTC)
    lookup_name = payload.username.strip().lower()
    plain_password = payload.password.get_secret_value()

    user = db.scalar(
        select(User)
        .options(joinedload(User.role))
        .where(func.lower(User.username) == lookup_name)
    )

    if user is None:
        verify_dummy_password(plain_password)
        record_audit_event(
            db,
            event_type="AUTH_LOGIN_FAILED",
            actor_user_id=None,
            resource_type="authentication",
            resource_id="login",
            action="login",
            decision="DENY",
            reason_code="UNKNOWN_PRINCIPAL",
        )
        db.commit()
        logger.warning("Login failed: unknown principal")
        raise _auth_failed()

    locked_until = (
        user.locked_until.replace(tzinfo=UTC)
        if user.locked_until is not None and user.locked_until.tzinfo is None
        else user.locked_until
    )
    if locked_until is not None and locked_until > now:
        verify_dummy_password(plain_password)
        record_audit_event(
            db,
            event_type="AUTH_LOGIN_FAILED",
            actor_user_id=user.id,
            resource_type="authentication",
            resource_id=str(user.id),
            action="login",
            decision="DENY",
            reason_code="ACCOUNT_LOCKED",
        )
        db.commit()
        logger.warning("Login blocked: account temporarily locked", extra={"user_id": str(user.id)})
        raise _auth_failed()

    if not verify_password(plain_password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.account_lockout_threshold:
            user.locked_until = now + timedelta(minutes=settings.account_lockout_minutes)
        record_audit_event(
            db,
            event_type="AUTH_LOGIN_FAILED",
            actor_user_id=user.id,
            resource_type="authentication",
            resource_id=str(user.id),
            action="login",
            decision="DENY",
            reason_code="INVALID_CREDENTIALS",
            details={
                "failed_login_attempts": user.failed_login_attempts,
                "account_locked": user.locked_until is not None,
            },
        )
        db.commit()
        logger.warning("Login failed: invalid credentials", extra={"user_id": str(user.id)})
        raise _auth_failed()

    if not user.is_active or user.disabled_at is not None:
        record_audit_event(
            db,
            event_type="AUTH_LOGIN_FAILED",
            actor_user_id=user.id,
            resource_type="authentication",
            resource_id=str(user.id),
            action="login",
            decision="DENY",
            reason_code="ACCOUNT_DISABLED",
        )
        db.commit()
        logger.warning("Login rejected: disabled account", extra={"user_id": str(user.id)})
        raise _auth_failed()

    if needs_password_rehash(user.password_hash):
        user.password_hash = hash_password(plain_password)

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    token_jti = secrets.token_urlsafe(32)
    session = UserSession(
        user_id=user.id,
        token_jti=token_jti,
        issued_at=now,
        expires_at=now + timedelta(minutes=settings.access_token_expire_minutes),
        is_revoked=False,
        client_ip=client_ip[:64] if client_ip else None,
        user_agent=user_agent[:255] if user_agent else None,
        last_seen_at=now,
    )
    db.add(session)
    db.flush()

    access_token, issued_at, expires_at = create_access_token(
        subject_id=user.id,
        session_id=session.id,
        token_jti=token_jti,
    )
    session.issued_at = issued_at
    session.expires_at = expires_at
    record_audit_event(
        db,
        event_type="AUTH_LOGIN_SUCCEEDED",
        actor_user_id=user.id,
        resource_type="session",
        resource_id=str(session.id),
        action="login",
        decision="PERMIT",
        reason_code="AUTHENTICATION_SUCCEEDED",
        details={
            "session_id": str(session.id),
            "role": user.role.name if user.role else None,
            "mfa_enabled": user.mfa_enabled,
        },
    )
    db.commit()
    db.refresh(session)

    expires_in = max(1, int((expires_at - issued_at).total_seconds()))
    logger.info(
        "User login succeeded",
        extra={"user_id": str(user.id), "session_id": str(session.id)},
    )
    return access_token, expires_in, session, user


def validate_active_session_and_load_principal(
    db: Session, token: str
) -> AuthenticatedPrincipal:
    """Validate JWT, verify active server-side session, and load trusted role/permissions."""
    try:
        claims = decode_and_validate_access_token(token)
    except TokenValidationError as exc:
        record_audit_event(
            db,
            event_type="AUTH_TOKEN_REJECTED",
            actor_user_id=None,
            resource_type="session",
            resource_id=None,
            action="validate_token",
            decision="DENY",
            reason_code="INVALID_OR_EXPIRED_TOKEN",
        )
        db.commit()
        logger.warning("Token validation failed")
        raise _auth_failed(_GENERIC_TOKEN_FAILURE) from exc

    now = datetime.now(UTC)
    session = db.scalar(
        select(UserSession)
        .execution_options(populate_existing=True)
        .where(
            UserSession.id == claims.session_id,
            UserSession.user_id == claims.subject_id,
            UserSession.token_jti == claims.token_jti,
        )
    )
    if session is None:
        record_audit_event(
            db,
            event_type="SESSION_VALIDATION_FAILED",
            actor_user_id=claims.subject_id,
            resource_type="session",
            resource_id=str(claims.session_id),
            action="validate_session",
            decision="DENY",
            reason_code="SESSION_NOT_FOUND",
        )
        db.commit()
        logger.warning(
            "Session validation failed: session record missing",
            extra={"session_id": str(claims.session_id)},
        )
        raise _auth_failed(_GENERIC_TOKEN_FAILURE)

    if session.is_revoked:
        record_audit_event(
            db,
            event_type="SESSION_REVOKED_REJECTED",
            actor_user_id=session.user_id,
            resource_type="session",
            resource_id=str(session.id),
            action="validate_session",
            decision="DENY",
            reason_code="SESSION_REVOKED",
            details={"revoked_reason": session.revoked_reason},
        )
        db.commit()
        logger.warning(
            "Session validation failed: session revoked",
            extra={"session_id": str(session.id)},
        )
        raise _auth_failed(_GENERIC_TOKEN_FAILURE)

    if not session.is_active_at(now):
        record_audit_event(
            db,
            event_type="SESSION_EXPIRED",
            actor_user_id=session.user_id,
            resource_type="session",
            resource_id=str(session.id),
            action="validate_session",
            decision="DENY",
            reason_code="SESSION_TTL_EXPIRED",
            details={"expired_at": session.expires_at},
        )
        db.commit()
        logger.warning(
            "Session validation failed: session expired",
            extra={"session_id": str(session.id)},
        )
        raise _auth_failed(_GENERIC_TOKEN_FAILURE)

    user = db.scalar(
        select(User)
        .execution_options(populate_existing=True)
        .options(selectinload(User.role).selectinload(Role.permissions))
        .where(User.id == claims.subject_id)
    )
    if user is None or not user.is_active or user.disabled_at is not None or user.role is None:
        record_audit_event(
            db,
            event_type="SESSION_ACCOUNT_DISABLED_REJECTED",
            actor_user_id=user.id if user is not None else None,
            resource_type="session",
            resource_id=str(session.id),
            action="validate_session",
            decision="DENY",
            reason_code="ACCOUNT_DISABLED_OR_INVALID",
        )
        db.commit()
        logger.warning(
            "Session rejected: account missing or disabled",
            extra={"user_id": str(claims.subject_id)},
        )
        raise _auth_failed(_GENERIC_TOKEN_FAILURE)

    session.last_seen_at = now
    db.commit()

    settings = get_settings()
    mfa_fresh = user.mfa_enabled and session.has_fresh_mfa(
        timedelta(minutes=settings.mfa_verification_ttl_minutes),
        now,
    )

    return AuthenticatedPrincipal(
        user=user,
        session=session,
        role_name=user.role.name,
        permissions=list(user.role.permissions),
        mfa_verified=mfa_fresh,
        mfa_verified_at=session.mfa_verified_at if mfa_fresh else None,
    )


def list_user_sessions(db: Session, user_id: UUID) -> list[UserSession]:
    """Return all server-side sessions for the given user ordered newest first."""
    return list(
        db.scalars(
            select(UserSession)
            .where(UserSession.user_id == user_id)
            .order_by(UserSession.issued_at.desc())
        )
    )


def revoke_session(
    db: Session,
    *,
    target_session_id: UUID,
    actor: AuthenticatedPrincipal,
    reason: str = "revoked_by_user",
) -> UserSession:
    """Revoke a server-side session if owned by caller or requested by an ADMIN."""
    session = db.scalar(select(UserSession).where(UserSession.id == target_session_id))
    if session is None:
        raise AppException(
            "Session not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="SESSION_NOT_FOUND",
        )

    is_owner = session.user_id == actor.user.id
    is_admin = actor.role_name == RoleName.ADMIN.value
    if not is_owner and not is_admin:
        raise AppException(
            "You do not have permission to revoke this session.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )

    session.revoke(reason=reason)
    record_audit_event(
        db,
        event_type="SESSION_REVOKED",
        actor_user_id=actor.user.id,
        resource_type="session",
        resource_id=str(session.id),
        action="revoke",
        decision="PERMIT",
        reason_code="SESSION_REVOKED",
        details={
            "target_user_id": str(session.user_id),
            "reason": session.revoked_reason,
        },
    )
    db.commit()
    db.refresh(session)
    logger.info(
        "Session revoked",
        extra={
            "session_id": str(session.id),
            "actor_user_id": str(actor.user.id),
            "reason": session.revoked_reason,
        },
    )
    return session


def set_account_active_status(
    db: Session,
    *,
    target_user_id: UUID,
    active: bool,
    actor: AuthenticatedPrincipal,
) -> tuple[User, int]:
    """Enable or disable a user account and revoke active sessions on disablement."""
    if actor.role_name != RoleName.ADMIN.value:
        raise AppException(
            "Administrative privileges are required.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )

    target_user = db.scalar(select(User).where(User.id == target_user_id))
    if target_user is None:
        raise AppException(
            "User not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="USER_NOT_FOUND",
        )

    revoked_count = 0
    now = datetime.now(UTC)
    if active:
        target_user.activate()
        target_user.failed_login_attempts = 0
        target_user.locked_until = None
    else:
        target_user.disable()
        active_sessions = list(
            db.scalars(
                select(UserSession).where(
                    UserSession.user_id == target_user.id,
                    UserSession.is_revoked.is_(False),
                )
            )
        )
        for sess in active_sessions:
            sess.revoke(reason="account_disabled", revoked_at=now)
            revoked_count += 1
            record_audit_event(
                db,
                event_type="SESSION_REVOKED",
                actor_user_id=actor.user.id,
                resource_type="session",
                resource_id=str(sess.id),
                action="revoke",
                decision="PERMIT",
                reason_code="ACCOUNT_DISABLED",
                details={"target_user_id": str(target_user.id), "reason": "account_disabled"},
            )

    db.commit()
    db.refresh(target_user)
    logger.info(
        "Account status updated",
        extra={
            "target_user_id": str(target_user.id),
            "is_active": target_user.is_active,
            "revoked_sessions_count": revoked_count,
            "actor_user_id": str(actor.user.id),
        },
    )
    return target_user, revoked_count


def update_session_risk(
    db: Session,
    *,
    target_session_id: UUID,
    risk_adjustment: int,
    reason: str,
    invalidate_mfa: bool,
    actor: AuthenticatedPrincipal,
) -> UserSession:
    """Adjust dynamic session risk (ADMIN only) so subsequent requests re-evaluate it."""
    if actor.role_name != RoleName.ADMIN.value:
        raise AppException(
            "Administrative privileges are required.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )

    session = db.scalar(select(UserSession).where(UserSession.id == target_session_id))
    if session is None:
        raise AppException(
            "Session not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="SESSION_NOT_FOUND",
        )

    session.risk_adjustment = risk_adjustment
    session.risk_adjustment_reason = reason[:255]
    if invalidate_mfa and risk_adjustment > 0:
        session.mfa_verified_at = None

    from app.audit.service import record_audit_event

    record_audit_event(
        db,
        event_type="SESSION_RISK_UPDATED",
        actor_user_id=actor.user.id,
        resource_type="session",
        resource_id=str(session.id),
        action="update_risk",
        decision="PERMIT",
        reason_code="SESSION_RISK_ADJUSTED",
        details={
            "target_user_id": str(session.user_id),
            "risk_adjustment": risk_adjustment,
            "reason": reason[:255],
            "mfa_invalidated": bool(invalidate_mfa and risk_adjustment > 0),
        },
    )
    db.commit()
    db.refresh(session)
    return session
