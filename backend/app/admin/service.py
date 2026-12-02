"""Administrator-only service layer for user, session, and step-up reauth operations."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.mfa import verify_session_mfa
from app.authentication.models import UserSession
from app.authentication.password import verify_password
from app.authentication.service import (
    AuthenticatedPrincipal,
    set_account_active_status,
)
from app.identity.models import RoleName, User
from app.resources.users_service import apply_user_role_change
from app.schemas.admin import AdminReauthRequest
from app.schemas.resources import UserRoleUpdateRequest


def reauthenticate_admin_session(
    db: Session,
    *,
    principal: AuthenticatedPrincipal,
    payload: AdminReauthRequest,
) -> datetime:
    """Verify current password (and TOTP if MFA enabled) to authorize sensitive admin actions."""
    if principal.role_name != RoleName.ADMIN.value:
        record_audit_event(
            db,
            event_type="ADMIN_REAUTH_DENIED",
            actor_user_id=principal.user.id,
            resource_type="admin",
            resource_id="reauthenticate",
            action="reauthenticate",
            decision="DENY",
            reason_code="ADMIN_ROLE_REQUIRED",
        )
        db.commit()
        raise AppException(
            "Administrative privileges are required.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )

    if not verify_password(payload.password.get_secret_value(), principal.user.password_hash):
        record_audit_event(
            db,
            event_type="ADMIN_REAUTH_FAILED",
            actor_user_id=principal.user.id,
            resource_type="admin",
            resource_id=str(principal.session.id),
            action="reauthenticate",
            decision="DENY",
            reason_code="INVALID_CREDENTIALS",
        )
        db.commit()
        raise AppException(
            "Reauthentication credentials are invalid.",
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="AUTHENTICATION_FAILED",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = datetime.now(UTC)
    if principal.user.mfa_enabled:
        if payload.otp_code is None:
            record_audit_event(
                db,
                event_type="ADMIN_REAUTH_FAILED",
                actor_user_id=principal.user.id,
                resource_type="admin",
                resource_id=str(principal.session.id),
                action="reauthenticate",
                decision="DENY",
                reason_code="MFA_OTP_REQUIRED",
            )
            db.commit()
            raise AppException(
                "A current TOTP code is required to complete administrator reauthentication.",
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="MFA_OTP_REQUIRED",
            )
        verified_at = verify_session_mfa(
            db,
            principal,
            payload.otp_code.get_secret_value(),
        )
    else:
        principal.session.mark_mfa_verified(now)
        verified_at = now

    record_audit_event(
        db,
        event_type="ADMIN_REAUTH_SUCCEEDED",
        actor_user_id=principal.user.id,
        resource_type="admin",
        resource_id=str(principal.session.id),
        action="reauthenticate",
        decision="PERMIT",
        reason_code="ADMIN_REAUTHENTICATED",
        details={
            "session_id": str(principal.session.id),
            "mfa_enabled": principal.user.mfa_enabled,
        },
    )
    db.commit()
    return verified_at


def list_all_users_admin(db: Session, *, actor: AuthenticatedPrincipal) -> list[User]:
    """List all registered users with server-side roles (ADMIN only)."""
    users = list(
        db.scalars(select(User).options(selectinload(User.role)).order_by(User.created_at.asc()))
    )
    record_audit_event(
        db,
        event_type="ADMIN_USERS_LIST_READ",
        actor_user_id=actor.user.id,
        resource_type="admin",
        resource_id="users",
        action="read",
        decision="PERMIT",
        reason_code="ADMIN_USERS_VIEWED",
        details={"count": len(users)},
    )
    db.commit()
    return users


def get_user_admin(db: Session, *, target_user_id: UUID, actor: AuthenticatedPrincipal) -> User:
    """Retrieve a single registered user record (ADMIN only)."""
    user = db.scalar(
        select(User).options(selectinload(User.role)).where(User.id == target_user_id)
    )
    if user is None:
        raise AppException(
            "User record not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="USER_NOT_FOUND",
        )
    record_audit_event(
        db,
        event_type="ADMIN_USER_READ",
        actor_user_id=actor.user.id,
        resource_type="admin",
        resource_id=str(user.id),
        action="read",
        decision="PERMIT",
        reason_code="ADMIN_USER_VIEWED",
        details={"target_username": user.username, "role": user.role.name},
    )
    db.commit()
    return user


def list_sessions_admin(
    db: Session,
    *,
    actor: AuthenticatedPrincipal,
    user_id: UUID | None = None,
    active_only: bool = False,
) -> list[UserSession]:
    """List server-side user sessions for administrative review."""
    stmt = select(UserSession).order_by(UserSession.issued_at.desc())
    if user_id is not None:
        stmt = stmt.where(UserSession.user_id == user_id)
    if active_only:
        stmt = stmt.where(
            UserSession.is_revoked.is_(False),
            UserSession.expires_at > datetime.now(UTC),
        )
    sessions = list(db.scalars(stmt))
    record_audit_event(
        db,
        event_type="ADMIN_SESSIONS_LIST_READ",
        actor_user_id=actor.user.id,
        resource_type="admin",
        resource_id=str(user_id) if user_id else "sessions",
        action="read",
        decision="PERMIT",
        reason_code="ADMIN_SESSIONS_VIEWED",
        details={"count": len(sessions), "active_only": active_only},
    )
    db.commit()
    return sessions


def revoke_all_user_sessions_admin(
    db: Session,
    *,
    target_user_id: UUID,
    actor: AuthenticatedPrincipal,
    reason: str = "admin_session_revocation",
) -> int:
    """Revoke every active server-side session belonging to target_user_id."""
    target_user = db.scalar(select(User).where(User.id == target_user_id))
    if target_user is None:
        raise AppException(
            "User record not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="USER_NOT_FOUND",
        )
    now = datetime.now(UTC)
    active_sessions = list(
        db.scalars(
            select(UserSession).where(
                UserSession.user_id == target_user.id,
                UserSession.is_revoked.is_(False),
            )
        )
    )
    revoked_count = 0
    for sess in active_sessions:
        sess.revoke(reason=reason, revoked_at=now)
        revoked_count += 1
        record_audit_event(
            db,
            event_type="SESSION_REVOKED",
            actor_user_id=actor.user.id,
            resource_type="session",
            resource_id=str(sess.id),
            action="revoke",
            decision="PERMIT",
            reason_code="ADMIN_REVOKED_SESSION",
            details={"target_user_id": str(target_user.id), "reason": reason},
        )
    record_audit_event(
        db,
        event_type="ADMIN_USER_SESSIONS_REVOKED",
        actor_user_id=actor.user.id,
        resource_type="admin",
        resource_id=str(target_user.id),
        action="revoke_sessions",
        decision="PERMIT",
        reason_code="USER_SESSIONS_REVOKED",
        details={"revoked_sessions_count": revoked_count, "reason": reason},
    )
    db.commit()
    return revoked_count


def update_user_role_admin(
    db: Session,
    *,
    target_user_id: UUID,
    payload: UserRoleUpdateRequest,
    actor: AuthenticatedPrincipal,
) -> tuple[User, int]:
    """Reassign a user's server-side role after admin + reauthentication verification."""
    return apply_user_role_change(
        db,
        target_user_id=target_user_id,
        payload=payload,
        actor_user_id=actor.user.id,
    )


def set_account_active_status_admin(
    db: Session,
    *,
    target_user_id: UUID,
    active: bool,
    actor: AuthenticatedPrincipal,
) -> tuple[User, int]:
    """Disable or re-enable a user account after admin + reauthentication checks."""
    if not active and target_user_id == actor.user.id:
        raise AppException(
            "Administrators cannot disable their own active account.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="SELF_DISABLE_FORBIDDEN",
        )
    user, revoked_count = set_account_active_status(
        db,
        target_user_id=target_user_id,
        active=active,
        actor=actor,
    )
    record_audit_event(
        db,
        event_type="ADMIN_ACCOUNT_ENABLED" if active else "ADMIN_ACCOUNT_DISABLED",
        actor_user_id=actor.user.id,
        resource_type="admin",
        resource_id=str(user.id),
        action="enable" if active else "disable",
        decision="PERMIT",
        reason_code="ACCOUNT_STATUS_CHANGED",
        details={
            "target_username": user.username,
            "is_active": user.is_active,
            "revoked_sessions_count": revoked_count,
        },
    )
    db.commit()
    loaded = db.scalar(select(User).options(selectinload(User.role)).where(User.id == user.id))
    assert loaded is not None
    return loaded, revoked_count
