"""FastAPI dependencies enforcing DB-backed ADMIN role and fresh reauthentication."""

from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.dependencies import _bearer_scheme, get_current_principal
from app.authentication.service import AuthenticatedPrincipal
from app.config import get_settings
from app.database.session import get_db
from app.identity.models import RoleName

DbSession = Annotated[Session, Depends(get_db)]


def require_verified_admin(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    db: DbSession,
) -> AuthenticatedPrincipal:
    """Verify identity, active server session, and DB-backed ADMIN role (never trust headers)."""
    try:
        principal = get_current_principal(request, credentials, db)
    except AppException as exc:
        record_audit_event(
            db,
            event_type="ADMIN_AUTH_FAILED",
            actor_user_id=None,
            resource_type="admin",
            resource_id=request.url.path,
            action=request.method.lower(),
            decision="DENY",
            reason_code=exc.error_code,
            details={"request_method": request.method, "request_path": request.url.path},
        )
        db.commit()
        raise

    claimed_role = request.headers.get("X-User-Role")
    spoof_detected = bool(
        claimed_role and claimed_role.strip().upper() != principal.role_name.upper()
    )

    if principal.role_name != RoleName.ADMIN.value:
        record_audit_event(
            db,
            event_type=(
                "ADMIN_PRIVILEGE_ESCALATION_ATTEMPT"
                if spoof_detected
                else "ADMIN_ACCESS_DENIED"
            ),
            actor_user_id=principal.user.id,
            resource_type="admin",
            resource_id=request.url.path,
            action=request.method.lower(),
            decision="DENY",
            reason_code="ADMIN_ROLE_REQUIRED",
            details={
                "request_method": request.method,
                "request_path": request.url.path,
                "trusted_role": principal.role_name,
                "client_role_ignored": spoof_detected,
            },
        )
        db.commit()
        raise AppException(
            "Administrative privileges are required.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )

    return principal


def enforce_admin_reauthentication(
    db: Session,
    *,
    principal: AuthenticatedPrincipal,
    resource_type: str = "admin",
    resource_id: str,
    action: str,
) -> None:
    """Require recent administrator reauthentication and audit step-up challenges."""
    settings = get_settings()
    now = datetime.now(UTC)
    reauth_window = timedelta(seconds=settings.admin_reauth_max_age_seconds)

    if not principal.session.has_fresh_mfa(reauth_window, now):
        record_audit_event(
            db,
            event_type="ADMIN_REAUTH_REQUIRED",
            actor_user_id=principal.user.id,
            resource_type=resource_type,
            resource_id=resource_id,
            action=action,
            decision="STEP_UP",
            reason_code="FRESH_REAUTHENTICATION_REQUIRED",
            details={
                "session_id": str(principal.session.id),
                "reauth_max_age_seconds": settings.admin_reauth_max_age_seconds,
            },
        )
        db.commit()
        raise AppException(
            "Recent administrator reauthentication is required for this sensitive operation.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="REAUTHENTICATION_REQUIRED",
            details={
                "required_action": "ADMIN_REAUTHENTICATE",
                "reauthenticate_endpoint": "/api/v1/admin/reauthenticate",
                "mfa_verify_endpoint": "/api/v1/auth/mfa/verify",
            },
        )


def require_admin_sensitive(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(require_verified_admin)],
    db: DbSession,
) -> AuthenticatedPrincipal:
    """Require recent administrator reauthentication for high-risk mutations."""
    enforce_admin_reauthentication(
        db,
        principal=principal,
        resource_type="admin",
        resource_id=request.url.path,
        action=request.method.lower(),
    )
    return principal

