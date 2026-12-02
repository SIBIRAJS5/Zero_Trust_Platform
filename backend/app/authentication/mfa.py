"""TOTP multi-factor authentication using PyOTP, Fernet encryption, and QR generation."""

import base64
import hmac
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BytesIO

import pyotp
import qrcode
from cryptography.fernet import Fernet, InvalidToken
from fastapi import status
from qrcode.constants import ERROR_CORRECT_M
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.models import UserMfaCredential
from app.authentication.service import AuthenticatedPrincipal
from app.config import get_settings

logger = logging.getLogger(__name__)

_TOTP_INTERVAL_SECONDS = 30
_GENERIC_MFA_FAILURE = "Invalid or expired multi-factor authentication code."


@dataclass(frozen=True)
class MfaEnrollmentPayload:
    """Internal result from starting TOTP MFA enrollment."""

    secret: str
    provisioning_uri: str
    qr_code_base64: str
    qr_code_data_uri: str
    issuer: str
    account_name: str


def _get_fernet() -> Fernet:
    """Return a Fernet instance configured from the environment MFA key."""
    key_bytes = get_settings().get_mfa_encryption_key()
    try:
        return Fernet(key_bytes)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("MFA_ENCRYPTION_KEY is not a valid Fernet key.") from exc


def encrypt_totp_secret(secret: str) -> str:
    """Encrypt a Base32 TOTP secret using authenticated symmetric encryption."""
    if not secret:
        raise ValueError("TOTP secret must not be empty.")
    return _get_fernet().encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_totp_secret(encrypted_secret: str) -> str:
    """Decrypt an encrypted TOTP secret; fail closed if key or ciphertext is invalid."""
    try:
        return _get_fernet().decrypt(encrypted_secret.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise AppException(
            "MFA credential could not be verified.",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            error_code="MFA_CREDENTIAL_UNREADABLE",
        ) from exc


def generate_totp_secret() -> str:
    """Generate a cryptographically random Base32 TOTP secret."""
    return pyotp.random_base32()


def build_provisioning_uri(secret: str, account_name: str) -> str:
    """Generate an otpauth:// provisioning URI compatible with authenticator apps."""
    settings = get_settings()
    totp = pyotp.TOTP(secret, interval=_TOTP_INTERVAL_SECONDS)
    return totp.provisioning_uri(name=account_name, issuer_name=settings.totp_issuer_name)


def generate_qr_code_png_base64(provisioning_uri: str) -> tuple[str, str]:
    """Render a provisioning URI into a PNG QR code encoded as base64 and data URI."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=8,
        border=4,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    buffer = BytesIO()
    img.save(buffer)
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    return encoded, f"data:image/png;base64,{encoded}"


def verify_totp_with_replay_protection(
    secret: str,
    otp_code: str,
    *,
    last_used_time_step: int | None,
    valid_window: int | None = None,
    now: datetime | None = None,
) -> int | None:
    """Verify a 6-digit TOTP code and reject replays within or before last_used_time_step."""
    if not otp_code or len(otp_code) != 6 or not otp_code.isdigit():
        return None

    settings = get_settings()
    window = settings.totp_valid_window if valid_window is None else valid_window
    check_time = now or datetime.now(UTC)
    current_step = int(check_time.timestamp()) // _TOTP_INTERVAL_SECONDS
    totp = pyotp.TOTP(secret, interval=_TOTP_INTERVAL_SECONDS)

    for offset in range(-window, window + 1):
        candidate_step = current_step + offset
        if candidate_step < 0:
            continue
        if last_used_time_step is not None and candidate_step <= last_used_time_step:
            continue

        expected_code = totp.at(candidate_step * _TOTP_INTERVAL_SECONDS)
        if hmac.compare_digest(expected_code, otp_code):
            return candidate_step

    return None


def _mfa_failed(message: str = _GENERIC_MFA_FAILURE) -> AppException:
    return AppException(
        message,
        status_code=status.HTTP_401_UNAUTHORIZED,
        error_code="MFA_VERIFICATION_FAILED",
    )


def _check_mfa_lockout(
    db: Session,
    credential: UserMfaCredential,
    now: datetime,
    *,
    session_id=None,
) -> None:
    locked_until = (
        credential.locked_until.replace(tzinfo=UTC)
        if credential.locked_until is not None and credential.locked_until.tzinfo is None
        else credential.locked_until
    )
    if locked_until is not None and locked_until > now:
        record_audit_event(
            db,
            event_type="MFA_VERIFICATION_FAILED",
            actor_user_id=credential.user_id,
            resource_type="mfa",
            resource_id=str(session_id) if session_id else str(credential.user_id),
            action="verify",
            decision="DENY",
            reason_code="MFA_TEMPORARILY_LOCKED",
        )
        db.commit()
        logger.warning(
            "MFA verification blocked due to lockout",
            extra={"user_id": str(credential.user_id)},
        )
        raise _mfa_failed()


def start_mfa_enrollment(db: Session, principal: AuthenticatedPrincipal) -> MfaEnrollmentPayload:
    """Generate and securely persist a pending encrypted TOTP secret for enrollment."""
    settings = get_settings()
    secret = generate_totp_secret()
    encrypted_pending = encrypt_totp_secret(secret)

    credential = db.scalar(
        select(UserMfaCredential)
        .where(UserMfaCredential.user_id == principal.user.id)
        .with_for_update()
    )
    if credential is None:
        credential = UserMfaCredential(
            user_id=principal.user.id,
            pending_secret_encrypted=encrypted_pending,
            is_enabled=False,
        )
        db.add(credential)
    else:
        credential.pending_secret_encrypted = encrypted_pending

    record_audit_event(
        db,
        event_type="MFA_ENROLLMENT_STARTED",
        actor_user_id=principal.user.id,
        resource_type="mfa",
        resource_id=str(principal.user.id),
        action="enroll",
        decision="PERMIT",
        reason_code="MFA_ENROLLMENT_INITIATED",
        details={"session_id": str(principal.session.id)},
    )
    db.commit()

    account_name = principal.user.email
    provisioning_uri = build_provisioning_uri(secret, account_name)
    qr_b64, qr_data_uri = generate_qr_code_png_base64(provisioning_uri)

    logger.info(
        "MFA enrollment initiated",
        extra={"user_id": str(principal.user.id), "mfa_enabled": credential.is_enabled},
    )
    return MfaEnrollmentPayload(
        secret=secret,
        provisioning_uri=provisioning_uri,
        qr_code_base64=qr_b64,
        qr_code_data_uri=qr_data_uri,
        issuer=settings.totp_issuer_name,
        account_name=account_name,
    )


def confirm_and_enable_mfa(
    db: Session,
    principal: AuthenticatedPrincipal,
    otp_code: str,
) -> tuple[UserMfaCredential, datetime]:
    """Verify an enrollment OTP code, enable MFA, and mark the current session MFA-verified."""
    settings = get_settings()
    now = datetime.now(UTC)

    credential = db.scalar(
        select(UserMfaCredential)
        .where(UserMfaCredential.user_id == principal.user.id)
        .with_for_update()
    )
    if credential is None or not credential.pending_secret_encrypted:
        raise AppException(
            "No pending MFA enrollment found. Start enrollment first.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="MFA_ENROLLMENT_NOT_STARTED",
        )

    _check_mfa_lockout(db, credential, now, session_id=principal.session.id)

    pending_secret = decrypt_totp_secret(credential.pending_secret_encrypted)
    matched_step = verify_totp_with_replay_protection(
        pending_secret,
        otp_code,
        last_used_time_step=credential.last_used_time_step,
        now=now,
    )
    if matched_step is None:
        credential.failed_attempts += 1
        if credential.failed_attempts >= settings.mfa_lockout_threshold:
            credential.locked_until = now + timedelta(minutes=settings.mfa_lockout_minutes)
        record_audit_event(
            db,
            event_type="MFA_VERIFICATION_FAILED",
            actor_user_id=principal.user.id,
            resource_type="mfa",
            resource_id=str(principal.session.id),
            action="enable",
            decision="DENY",
            reason_code="MFA_ENROLLMENT_INVALID_OTP",
            details={
                "session_id": str(principal.session.id),
                "failed_attempts": credential.failed_attempts,
                "mfa_locked": credential.locked_until is not None,
            },
        )
        db.commit()
        logger.warning(
            "MFA enrollment confirmation failed",
            extra={"user_id": str(principal.user.id)},
        )
        raise _mfa_failed()

    credential.secret_encrypted = credential.pending_secret_encrypted
    credential.pending_secret_encrypted = None
    credential.is_enabled = True
    credential.enrolled_at = now
    credential.last_used_time_step = matched_step
    credential.last_verified_at = now
    credential.failed_attempts = 0
    credential.locked_until = None

    principal.user.mfa_enabled = True
    principal.session.mark_mfa_verified(now)
    record_audit_event(
        db,
        event_type="MFA_ENABLED",
        actor_user_id=principal.user.id,
        resource_type="mfa",
        resource_id=str(principal.user.id),
        action="enable",
        decision="PERMIT",
        reason_code="MFA_ENROLLMENT_CONFIRMED",
        details={"session_id": str(principal.session.id)},
    )
    record_audit_event(
        db,
        event_type="MFA_VERIFICATION_SUCCEEDED",
        actor_user_id=principal.user.id,
        resource_type="mfa",
        resource_id=str(principal.session.id),
        action="verify",
        decision="PERMIT",
        reason_code="MFA_VERIFIED",
        details={"session_id": str(principal.session.id), "context": "enrollment"},
    )
    db.commit()
    db.refresh(credential)

    logger.info(
        "MFA enabled for user",
        extra={"user_id": str(principal.user.id), "session_id": str(principal.session.id)},
    )
    return credential, now


def verify_session_mfa(
    db: Session,
    principal: AuthenticatedPrincipal,
    otp_code: str,
) -> datetime:
    """Verify an active TOTP code with replay protection and mark the session MFA-verified."""
    settings = get_settings()
    now = datetime.now(UTC)

    credential = db.scalar(
        select(UserMfaCredential)
        .where(UserMfaCredential.user_id == principal.user.id)
        .with_for_update()
    )
    if credential is None or not credential.is_enabled or not credential.secret_encrypted:
        raise AppException(
            "Multi-factor authentication is not enabled for this account.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="MFA_NOT_ENABLED",
        )

    _check_mfa_lockout(db, credential, now, session_id=principal.session.id)

    active_secret = decrypt_totp_secret(credential.secret_encrypted)
    matched_step = verify_totp_with_replay_protection(
        active_secret,
        otp_code,
        last_used_time_step=credential.last_used_time_step,
        now=now,
    )
    if matched_step is None:
        credential.failed_attempts += 1
        if credential.failed_attempts >= settings.mfa_lockout_threshold:
            credential.locked_until = now + timedelta(minutes=settings.mfa_lockout_minutes)
        record_audit_event(
            db,
            event_type="MFA_VERIFICATION_FAILED",
            actor_user_id=principal.user.id,
            resource_type="mfa",
            resource_id=str(principal.session.id),
            action="verify",
            decision="DENY",
            reason_code="MFA_INVALID_OR_REPLAYED_OTP",
            details={
                "session_id": str(principal.session.id),
                "failed_attempts": credential.failed_attempts,
                "mfa_locked": credential.locked_until is not None,
            },
        )
        db.commit()
        logger.warning(
            "MFA verification failed",
            extra={"user_id": str(principal.user.id), "session_id": str(principal.session.id)},
        )
        raise _mfa_failed()

    credential.last_used_time_step = matched_step
    credential.last_verified_at = now
    credential.failed_attempts = 0
    credential.locked_until = None
    principal.session.mark_mfa_verified(now)
    record_audit_event(
        db,
        event_type="MFA_VERIFICATION_SUCCEEDED",
        actor_user_id=principal.user.id,
        resource_type="mfa",
        resource_id=str(principal.session.id),
        action="verify",
        decision="PERMIT",
        reason_code="MFA_VERIFIED",
        details={"session_id": str(principal.session.id)},
    )
    db.commit()

    logger.info(
        "Session MFA verification succeeded",
        extra={"user_id": str(principal.user.id), "session_id": str(principal.session.id)},
    )
    return now


def get_mfa_credential_summary(
    db: Session,
    principal: AuthenticatedPrincipal,
) -> UserMfaCredential | None:
    """Fetch non-secret MFA metadata for status inspection."""
    return db.scalar(
        select(UserMfaCredential).where(UserMfaCredential.user_id == principal.user.id)
    )
