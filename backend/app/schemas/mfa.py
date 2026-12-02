"""Pydantic v2 schemas for TOTP multi-factor authentication."""

import re
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

_OTP_RE = re.compile(r"^\d{6}$")


class MfaEnrollResponse(BaseModel):
    """One-time TOTP enrollment payload returned to the authenticated user."""

    secret: str
    provisioning_uri: str
    qr_code_base64: str
    qr_code_data_uri: str
    issuer: str
    account_name: str


class MfaOtpCodeRequest(BaseModel):
    """Input schema containing a 6-digit TOTP code wrapped in SecretStr."""

    model_config = ConfigDict(str_strip_whitespace=True)

    otp_code: SecretStr = Field(min_length=6, max_length=6)

    @field_validator("otp_code")
    @classmethod
    def validate_otp_digits(cls, value: SecretStr) -> SecretStr:
        if not _OTP_RE.match(value.get_secret_value()):
            raise ValueError("otp_code must be a 6-digit numeric code.")
        return value


class MfaStatusResponse(BaseModel):
    """Non-secret MFA enrollment and session verification state."""

    mfa_enabled: bool
    has_pending_enrollment: bool
    enrolled_at: datetime | None = None
    last_verified_at: datetime | None = None
    session_mfa_verified: bool
    session_mfa_verified_at: datetime | None = None


class MfaVerifyResponse(BaseModel):
    """Result of successful MFA enablement or session TOTP verification."""

    verified: bool
    mfa_enabled: bool
    session_id: UUID
    mfa_verified_at: datetime
    message: str
