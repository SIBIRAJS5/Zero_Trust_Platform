"""Pydantic v2 schemas for authentication, sessions, and account status operations."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from app.schemas.identity import _EMAIL_RE, _USERNAME_RE, PermissionRead, UserRead


class RegisterRequest(BaseModel):
    """User registration input schema.

    Client-supplied role fields are intentionally excluded and ignored so privilege
    assignment remains strictly server-controlled.
    """

    model_config = ConfigDict(str_strip_whitespace=True, extra="ignore")

    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=255)
    password: SecretStr = Field(min_length=12, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        if not _USERNAME_RE.match(value):
            raise ValueError(
                "username must be 3-64 characters starting with alphanumeric [A-Za-z0-9._-]."
            )
        return value

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        normalized = value.lower()
        if len(normalized) > 255 or not _EMAIL_RE.match(normalized):
            raise ValueError("email must be a valid email address.")
        return normalized


class LoginRequest(BaseModel):
    """User credential login payload."""

    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(min_length=1, max_length=255)
    password: SecretStr = Field(min_length=1, max_length=128)


class LoginResponse(BaseModel):
    """Response returned upon successful authentication."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    session_id: UUID
    user: UserRead


class SessionRead(BaseModel):
    """Server-side session metadata returned to authenticated callers (omits token_jti)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    user_id: UUID
    issued_at: datetime
    expires_at: datetime
    is_revoked: bool
    revoked_at: datetime | None = None
    revoked_reason: str | None = None
    last_seen_at: datetime | None = None
    client_ip: str | None = None
    risk_adjustment: int = 0
    risk_adjustment_reason: str | None = None


class SessionRiskUpdateRequest(BaseModel):
    """Administrator-only request to adjust dynamic session risk for simulation/containment."""

    model_config = ConfigDict(str_strip_whitespace=True)

    risk_adjustment: int = Field(ge=0, le=100)
    reason: str = Field(min_length=3, max_length=255)
    invalidate_mfa: bool = True


class SessionRevokeRequest(BaseModel):
    """Optional reason when revoking a session."""

    model_config = ConfigDict(str_strip_whitespace=True)

    reason: str = Field(default="revoked_by_user", min_length=1, max_length=100)


class SessionRevokeResponse(BaseModel):
    """Confirmation of server-side session revocation."""

    session_id: UUID
    is_revoked: bool
    revoked_at: datetime
    revoked_reason: str


class AuthenticatedPrincipalResponse(BaseModel):
    """Current authenticated user context loaded from trusted server-side records."""

    user: UserRead
    session_id: UUID
    role: str
    permissions: list[PermissionRead]
    mfa_verified: bool = False
    mfa_verified_at: datetime | None = None


class AccountStatusResponse(BaseModel):
    """Result of administrative account disablement or re-activation."""

    user_id: UUID
    is_active: bool
    revoked_sessions_count: int
    message: str

