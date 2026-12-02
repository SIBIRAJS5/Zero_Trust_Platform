"""Pydantic v2 schemas for administrator-only management and reauthentication endpoints."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.schemas.identity import UserRead


class AdminReauthRequest(BaseModel):
    """Input payload for step-up administrator reauthentication."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    password: SecretStr = Field(min_length=1, max_length=128)
    otp_code: SecretStr | None = Field(default=None, min_length=6, max_length=12)


class AdminReauthResponse(BaseModel):
    """Confirmation returned after successful administrator step-up reauthentication."""

    reauthenticated: bool
    session_id: UUID
    mfa_verified_at: datetime
    valid_for_seconds: int
    message: str


class AdminSessionRevokeAllResponse(BaseModel):
    """Result of revoking all active sessions for a user account."""

    user_id: UUID
    revoked_sessions_count: int
    reason: str
    message: str


class AdminUserActionResponse(BaseModel):
    """Result of an administrative role change or account enable/disable action."""

    user: UserRead
    revoked_sessions_count: int = 0
    message: str

