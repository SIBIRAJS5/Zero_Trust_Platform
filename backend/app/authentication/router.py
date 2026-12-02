"""Authentication, session management, logout, and account status API endpoints."""

import secrets
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import DecisionLog
from app.authentication.dependencies import get_current_principal, require_admin
from app.authentication.mfa import (
    confirm_and_enable_mfa,
    get_mfa_credential_summary,
    start_mfa_enrollment,
    verify_session_mfa,
)
from app.authentication.rate_limiter import extract_client_key, rate_limit_auth
from app.authentication.service import (
    AuthenticatedPrincipal,
    authenticate_and_create_session,
    list_user_sessions,
    register_user,
    revoke_session,
    set_account_active_status,
    update_session_risk,
)
from app.config import get_settings
from app.database.session import get_db
from app.schemas.audit import DecisionLogRead
from app.schemas.auth import (
    AccountStatusResponse,
    AuthenticatedPrincipalResponse,
    LoginRequest,
    LoginResponse,
    RegisterRequest,
    SessionRead,
    SessionRevokeRequest,
    SessionRevokeResponse,
    SessionRiskUpdateRequest,
)
from app.schemas.identity import PermissionRead, UserRead
from app.schemas.mfa import (
    MfaEnrollResponse,
    MfaOtpCodeRequest,
    MfaStatusResponse,
    MfaVerifyResponse,
)

router = APIRouter(prefix="/auth", tags=["authentication"])

DbSession = Annotated[Session, Depends(get_db)]
CurrentPrincipal = Annotated[AuthenticatedPrincipal, Depends(get_current_principal)]
AdminPrincipal = Annotated[AuthenticatedPrincipal, Depends(require_admin)]


@router.post(
    "/register",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_auth("register"))],
    summary="Register a new user account",
)
def register(payload: RegisterRequest, db: DbSession) -> UserRead:
    """Register a user with Argon2id password hashing and default STUDENT role."""
    user = register_user(db, payload)
    return UserRead.model_validate(user)


@router.post(
    "/login",
    response_model=LoginResponse,
    dependencies=[Depends(rate_limit_auth("login"))],
    summary="Authenticate user, issue revocable session, and set HttpOnly + CSRF cookies",
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: DbSession,
) -> LoginResponse:
    """Verify credentials, create a server-side session, and set HttpOnly + CSRF cookies."""
    settings = get_settings()
    access_token, expires_in, session, user = authenticate_and_create_session(
        db,
        payload,
        client_ip=extract_client_key(request),
        user_agent=request.headers.get("User-Agent"),
    )
    wants_cookie_session = (
        request.headers.get("X-Auth-Transport", "").strip().lower() == "cookie"
        or bool(request.headers.get("Origin"))
    )
    if wants_cookie_session:
        cookie_secure = settings.is_cookie_secure()
        csrf_token = secrets.token_urlsafe(32)
        response.set_cookie(
            key=settings.auth_cookie_name,
            value=access_token,
            max_age=expires_in,
            httponly=True,
            secure=cookie_secure,
            samesite=settings.cookie_samesite,
            path="/",
        )
        response.set_cookie(
            key=settings.csrf_cookie_name,
            value=csrf_token,
            max_age=expires_in,
            httponly=False,
            secure=cookie_secure,
            samesite=settings.cookie_samesite,
            path="/",
        )
    return LoginResponse(
        access_token=access_token,
        expires_in=expires_in,
        session_id=session.id,
        user=UserRead.model_validate(user),
    )


@router.get(
    "/me",
    response_model=AuthenticatedPrincipalResponse,
    summary="Inspect current authenticated principal and server-loaded permissions",
)
def read_current_principal(principal: CurrentPrincipal) -> AuthenticatedPrincipalResponse:
    """Return authenticated user identity, active session, role, and permissions."""
    return AuthenticatedPrincipalResponse(
        user=UserRead.model_validate(principal.user),
        session_id=principal.session.id,
        role=principal.role_name,
        permissions=[PermissionRead.model_validate(p) for p in principal.permissions],
        mfa_verified=principal.mfa_verified,
        mfa_verified_at=principal.mfa_verified_at,
    )


@router.get(
    "/mfa/status",
    response_model=MfaStatusResponse,
    summary="Inspect current user MFA enrollment and session verification status",
)
def read_mfa_status(principal: CurrentPrincipal, db: DbSession) -> MfaStatusResponse:
    """Return non-secret MFA status metadata for the authenticated user."""
    credential = get_mfa_credential_summary(db, principal)
    return MfaStatusResponse(
        mfa_enabled=bool(credential and credential.is_enabled),
        has_pending_enrollment=bool(credential and credential.pending_secret_encrypted),
        enrolled_at=credential.enrolled_at if credential else None,
        last_verified_at=credential.last_verified_at if credential else None,
        session_mfa_verified=principal.mfa_verified,
        session_mfa_verified_at=principal.mfa_verified_at,
    )


@router.post(
    "/mfa/enroll",
    response_model=MfaEnrollResponse,
    summary="Generate TOTP MFA secret, provisioning URI, and QR code for enrollment",
)
def enroll_mfa(principal: CurrentPrincipal, db: DbSession) -> MfaEnrollResponse:
    """Initiate TOTP enrollment; MFA remains disabled until verified via /mfa/enable."""
    enrollment = start_mfa_enrollment(db, principal)
    return MfaEnrollResponse(
        secret=enrollment.secret,
        provisioning_uri=enrollment.provisioning_uri,
        qr_code_base64=enrollment.qr_code_base64,
        qr_code_data_uri=enrollment.qr_code_data_uri,
        issuer=enrollment.issuer,
        account_name=enrollment.account_name,
    )


@router.post(
    "/mfa/enable",
    response_model=MfaVerifyResponse,
    dependencies=[Depends(rate_limit_auth("mfa_enable"))],
    summary="Confirm pending TOTP enrollment with a valid OTP code and enable MFA",
)
def enable_mfa(
    payload: MfaOtpCodeRequest,
    principal: CurrentPrincipal,
    db: DbSession,
) -> MfaVerifyResponse:
    """Verify the first TOTP code from the authenticator app and activate MFA."""
    credential, verified_at = confirm_and_enable_mfa(
        db,
        principal,
        payload.otp_code.get_secret_value(),
    )
    return MfaVerifyResponse(
        verified=True,
        mfa_enabled=credential.is_enabled,
        session_id=principal.session.id,
        mfa_verified_at=verified_at,
        message="Multi-factor authentication enabled and session verified.",
    )


@router.post(
    "/mfa/verify",
    response_model=MfaVerifyResponse,
    dependencies=[Depends(rate_limit_auth("mfa_verify"))],
    summary="Verify a TOTP code to elevate the current session for sensitive resources",
)
def verify_mfa(
    payload: MfaOtpCodeRequest,
    principal: CurrentPrincipal,
    db: DbSession,
) -> MfaVerifyResponse:
    """Validate TOTP with replay prevention and mark the active session MFA-verified."""
    verified_at = verify_session_mfa(
        db,
        principal,
        payload.otp_code.get_secret_value(),
    )
    return MfaVerifyResponse(
        verified=True,
        mfa_enabled=True,
        session_id=principal.session.id,
        mfa_verified_at=verified_at,
        message="Multi-factor authentication verified for current session.",
    )


@router.post(
    "/logout",
    response_model=SessionRevokeResponse,
    summary="Logout, revoke current server-side session, and clear auth cookies",
)
def logout(
    response: Response,
    principal: CurrentPrincipal,
    db: DbSession,
) -> SessionRevokeResponse:
    """Revoke the caller's active session immediately and clear browser cookies."""
    settings = get_settings()
    revoked = revoke_session(
        db,
        target_session_id=principal.session.id,
        actor=principal,
        reason="user_logout",
    )
    response.delete_cookie(key=settings.auth_cookie_name, path="/")
    response.delete_cookie(key=settings.csrf_cookie_name, path="/")
    assert revoked.revoked_at is not None
    return SessionRevokeResponse(
        session_id=revoked.id,
        is_revoked=revoked.is_revoked,
        revoked_at=revoked.revoked_at,
        revoked_reason=revoked.revoked_reason or "user_logout",
    )


@router.get(
    "/decisions",
    response_model=list[DecisionLogRead],
    summary="List access decision records for the authenticated user",
)
def get_my_access_decisions(
    principal: CurrentPrincipal,
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[DecisionLogRead]:
    """Return Zero Trust authorization decision history scoped strictly to the caller."""
    rows = list(
        db.scalars(
            select(DecisionLog)
            .where(DecisionLog.user_id == principal.user.id)
            .order_by(DecisionLog.evaluated_at.desc())
            .limit(limit)
        )
    )
    return [DecisionLogRead.model_validate(row) for row in rows]


@router.get(
    "/sessions",
    response_model=list[SessionRead],
    summary="List server-side sessions for the authenticated user",
)
def get_my_sessions(principal: CurrentPrincipal, db: DbSession) -> list[SessionRead]:
    """Return session metadata (excluding internal token identifiers)."""
    sessions = list_user_sessions(db, principal.user.id)
    return [SessionRead.model_validate(s) for s in sessions]


@router.post(
    "/sessions/{session_id}/revoke",
    response_model=SessionRevokeResponse,
    summary="Revoke a specific server-side session",
)
def revoke_target_session(
    session_id: UUID,
    principal: CurrentPrincipal,
    db: DbSession,
    payload: SessionRevokeRequest | None = None,
) -> SessionRevokeResponse:
    """Revoke an owned session (or any session when called by an ADMIN)."""
    reason = payload.reason if payload is not None else "revoked_by_user"
    revoked = revoke_session(
        db,
        target_session_id=session_id,
        actor=principal,
        reason=reason,
    )
    assert revoked.revoked_at is not None
    return SessionRevokeResponse(
        session_id=revoked.id,
        is_revoked=revoked.is_revoked,
        revoked_at=revoked.revoked_at,
        revoked_reason=revoked.revoked_reason or reason,
    )


@router.post(
    "/sessions/{session_id}/risk",
    response_model=SessionRead,
    summary="Update dynamic session risk adjustment (ADMIN only)",
)
def set_session_risk(
    session_id: UUID,
    payload: SessionRiskUpdateRequest,
    admin_principal: AdminPrincipal,
    db: DbSession,
) -> SessionRead:
    """Adjust session risk and optionally invalidate prior MFA elevation."""
    updated = update_session_risk(
        db,
        target_session_id=session_id,
        risk_adjustment=payload.risk_adjustment,
        reason=payload.reason,
        invalidate_mfa=payload.invalidate_mfa,
        actor=admin_principal,
    )
    return SessionRead.model_validate(updated)


@router.post(
    "/users/{user_id}/disable",
    response_model=AccountStatusResponse,
    summary="Disable a user account and revoke all active sessions (ADMIN only)",
)
def disable_user(
    user_id: UUID,
    admin_principal: AdminPrincipal,
    db: DbSession,
) -> AccountStatusResponse:
    """Disable the target account and invalidate all active sessions."""
    user, revoked_count = set_account_active_status(
        db,
        target_user_id=user_id,
        active=False,
        actor=admin_principal,
    )
    return AccountStatusResponse(
        user_id=user.id,
        is_active=user.is_active,
        revoked_sessions_count=revoked_count,
        message="Account disabled and active sessions revoked.",
    )


@router.post(
    "/users/{user_id}/enable",
    response_model=AccountStatusResponse,
    summary="Re-enable a disabled user account (ADMIN only)",
)
def enable_user(
    user_id: UUID,
    admin_principal: AdminPrincipal,
    db: DbSession,
) -> AccountStatusResponse:
    """Re-enable a previously disabled user account."""
    user, revoked_count = set_account_active_status(
        db,
        target_user_id=user_id,
        active=True,
        actor=admin_principal,
    )
    return AccountStatusResponse(
        user_id=user.id,
        is_active=user.is_active,
        revoked_sessions_count=revoked_count,
        message="Account enabled.",
    )
