"""Short-lived JWT access token creation and validation using PyJWT."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

import jwt
from jwt import InvalidTokenError

from app.config import get_settings


class TokenValidationError(Exception):
    """Raised when an access token fails signature, expiry, or claim validation."""


@dataclass(frozen=True)
class AccessTokenClaims:
    """Validated claims extracted from a signed JWT access token."""

    subject_id: UUID
    session_id: UUID
    token_jti: str
    issued_at: datetime
    expires_at: datetime


def create_access_token(
    *,
    subject_id: UUID,
    session_id: UUID,
    token_jti: str,
    expires_delta: timedelta | None = None,
) -> tuple[str, datetime, datetime]:
    """Generate a short-lived signed JWT access token bound to a server-side session."""
    settings = get_settings()
    signing_key = settings.get_jwt_signing_key()
    now = datetime.now(UTC)
    ttl = expires_delta or timedelta(minutes=settings.access_token_expire_minutes)
    expires_at = now + ttl

    payload = {
        "sub": str(subject_id),
        "sid": str(session_id),
        "jti": token_jti,
        "typ": "access",
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }

    encoded = jwt.encode(payload, signing_key, algorithm=settings.jwt_algorithm)
    return encoded, now, expires_at


def decode_and_validate_access_token(token: str) -> AccessTokenClaims:
    """Validate JWT signature, expiration, issuer, audience, and required claims."""
    if not token:
        raise TokenValidationError("Missing access token.")

    settings = get_settings()
    signing_key = settings.get_jwt_signing_key()

    try:
        decoded = jwt.decode(
            token,
            signing_key,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={
                "require": ["sub", "sid", "jti", "typ", "iss", "aud", "iat", "nbf", "exp"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except InvalidTokenError as exc:
        raise TokenValidationError("Invalid or expired access token.") from exc

    if decoded.get("typ") != "access":
        raise TokenValidationError("Invalid token type.")

    try:
        subject_id = UUID(str(decoded["sub"]))
        session_id = UUID(str(decoded["sid"]))
        token_jti = str(decoded["jti"])
        issued_at = datetime.fromtimestamp(int(decoded["iat"]), tz=UTC)
        expires_at = datetime.fromtimestamp(int(decoded["exp"]), tz=UTC)
    except (TypeError, ValueError, KeyError) as exc:
        raise TokenValidationError("Malformed token claims.") from exc

    if not token_jti:
        raise TokenValidationError("Missing token identifier.")

    return AccessTokenClaims(
        subject_id=subject_id,
        session_id=session_id,
        token_jti=token_jti,
        issued_at=issued_at,
        expires_at=expires_at,
    )

