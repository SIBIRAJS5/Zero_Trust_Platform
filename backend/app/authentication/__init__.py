"""Authentication module: Argon2id passwords, PyJWT tokens, PyOTP MFA, sessions, rate limit."""

from app.authentication.dependencies import (
    get_current_principal,
    require_admin,
    require_mfa_verified,
)
from app.authentication.jwt import (
    AccessTokenClaims,
    TokenValidationError,
    create_access_token,
    decode_and_validate_access_token,
)
from app.authentication.mfa import (
    build_provisioning_uri,
    confirm_and_enable_mfa,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_qr_code_png_base64,
    generate_totp_secret,
    start_mfa_enrollment,
    verify_session_mfa,
    verify_totp_with_replay_protection,
)
from app.authentication.models import UserMfaCredential, UserSession
from app.authentication.password import hash_password, needs_password_rehash, verify_password
from app.authentication.rate_limiter import auth_rate_limiter
from app.authentication.router import router as auth_router

__all__ = [
    "AccessTokenClaims",
    "TokenValidationError",
    "UserMfaCredential",
    "UserSession",
    "auth_rate_limiter",
    "auth_router",
    "build_provisioning_uri",
    "confirm_and_enable_mfa",
    "create_access_token",
    "decode_and_validate_access_token",
    "decrypt_totp_secret",
    "encrypt_totp_secret",
    "generate_qr_code_png_base64",
    "generate_totp_secret",
    "get_current_principal",
    "hash_password",
    "needs_password_rehash",
    "require_admin",
    "require_mfa_verified",
    "start_mfa_enrollment",
    "verify_password",
    "verify_session_mfa",
    "verify_totp_with_replay_protection",
]
