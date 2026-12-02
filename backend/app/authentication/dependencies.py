"""FastAPI authentication dependencies supporting Bearer tokens and HttpOnly + CSRF cookies."""

import hmac
from typing import Annotated

from fastapi import Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.service import (
    AuthenticatedPrincipal,
    validate_active_session_and_load_principal,
)
from app.config import get_settings
from app.database.session import get_db
from app.identity.models import RoleName

_bearer_scheme = HTTPBearer(auto_error=False)
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def get_current_principal(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> AuthenticatedPrincipal:
    """Authenticate Bearer JWT or HttpOnly cookie (with CSRF check on unsafe methods)."""
    if (
        credentials is not None
        and credentials.scheme.lower() == "bearer"
        and credentials.credentials
    ):
        return validate_active_session_and_load_principal(db, credentials.credentials)

    settings = get_settings()
    cookie_token = request.cookies.get(settings.auth_cookie_name)
    if not cookie_token:
        raise AppException(
            "Authentication credentials are invalid or expired.",
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="AUTHENTICATION_FAILED",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if request.method.upper() in _UNSAFE_METHODS:
        csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
        csrf_header = request.headers.get("X-CSRF-Token")
        if (
            not csrf_cookie
            or not csrf_header
            or not hmac.compare_digest(csrf_cookie, csrf_header)
        ):
            record_audit_event(
                db,
                event_type="CSRF_VALIDATION_FAILED",
                actor_user_id=None,
                resource_type="session",
                resource_id=request.url.path,
                action=request.method.lower(),
                decision="DENY",
                reason_code="INVALID_OR_MISSING_CSRF_TOKEN",
            )
            db.commit()
            raise AppException(
                "CSRF validation failed.",
                status_code=status.HTTP_403_FORBIDDEN,
                error_code="CSRF_VALIDATION_FAILED",
            )

    return validate_active_session_and_load_principal(db, cookie_token)


def require_admin(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
) -> AuthenticatedPrincipal:
    """Enforce server-loaded ADMIN role membership."""
    if principal.role_name != RoleName.ADMIN.value:
        raise AppException(
            "Administrative privileges are required.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )
    return principal


def require_mfa_verified(
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
) -> AuthenticatedPrincipal:
    """Enforce fresh MFA verification on the current server-side session."""
    if not principal.user.mfa_enabled:
        raise AppException(
            "Multi-factor authentication enrollment is required for this resource.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="MFA_ENROLLMENT_REQUIRED",
        )
    if not principal.mfa_verified:
        raise AppException(
            "Multi-factor authentication verification is required for this resource.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="MFA_STEP_UP_REQUIRED",
        )
    return principal
