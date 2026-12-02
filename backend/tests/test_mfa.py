"""Automated tests for PyOTP TOTP MFA, QR enrollment, replay prevention, and log safety."""

import base64
import logging
import secrets
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from typing import Annotated

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.authentication.dependencies import require_mfa_verified
from app.authentication.mfa import (
    build_provisioning_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_qr_code_png_base64,
    generate_totp_secret,
    verify_totp_with_replay_protection,
)
from app.authentication.models import UserMfaCredential, UserSession
from app.authentication.service import AuthenticatedPrincipal
from app.config import Settings, get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.identity.models import User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.mfa_policy import (
    ResourceSensitivity,
    evaluate_mfa_policy_requirement,
    policy_requires_mfa,
)


@pytest.fixture()
def mfa_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session, str], None, None]:
    """Provide a TestClient with isolated PostgreSQL session and test sensitive route."""
    ephemeral_jwt_secret = secrets.token_urlsafe(48)
    ephemeral_fernet_key = Fernet.generate_key().decode()
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", ephemeral_jwt_secret)
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", ephemeral_fernet_key)
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "25")
    get_settings.cache_clear()

    engine = get_engine()
    connection = engine.connect()
    transaction = connection.begin()
    db_session = Session(bind=connection, join_transaction_mode="create_savepoint")
    seed_default_roles_and_permissions(db_session)
    db_session.commit()

    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session

    @app.get("/_test/sensitive-resource")
    def sensitive_resource_probe(
        principal: Annotated[AuthenticatedPrincipal, Depends(require_mfa_verified)],
    ) -> dict[str, str]:
        return {"user_id": str(principal.user.id), "status": "granted"}

    try:
        with TestClient(app, raise_server_exceptions=False) as test_client:
            yield test_client, db_session, ephemeral_fernet_key
    finally:
        app.dependency_overrides.clear()
        db_session.close()
        transaction.rollback()
        connection.close()


# ---------------------------------------------------------------------------
# Unit tests: TOTP generation, QR codes, encryption, replay & expiry
# ---------------------------------------------------------------------------


def test_totp_secret_provisioning_uri_and_qr_code(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify PyOTP secret, otpauth URI, and PNG QR code generation."""
    monkeypatch.setenv("TOTP_ISSUER_NAME", "ZTNA-Lab")
    get_settings.cache_clear()

    secret = generate_totp_secret()
    assert len(secret) >= 32

    uri = build_provisioning_uri(secret, "researcher@university.edu")
    assert uri.startswith("otpauth://totp/")
    assert "ZTNA-Lab" in uri
    assert "researcher%40university.edu" in uri
    assert f"secret={secret}" in uri

    qr_b64, qr_data_uri = generate_qr_code_png_base64(uri)
    assert qr_data_uri == f"data:image/png;base64,{qr_b64}"
    raw_png = base64.b64decode(qr_b64)
    assert raw_png.startswith(b"\x89PNG\r\n\x1a\n")


def test_totp_secret_encryption_at_rest_and_missing_key_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify MFA secrets are Fernet-encrypted with unique IVs and fail closed if key missing."""
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", key)
    get_settings.cache_clear()

    secret = generate_totp_secret()
    enc_one = encrypt_totp_secret(secret)
    enc_two = encrypt_totp_secret(secret)

    assert enc_one != secret
    assert enc_two != secret
    assert enc_one != enc_two
    assert decrypt_totp_secret(enc_one) == secret
    assert decrypt_totp_secret(enc_two) == secret

    monkeypatch.delenv("MFA_ENCRYPTION_KEY", raising=False)
    with pytest.raises(RuntimeError, match="MFA_ENCRYPTION_KEY"):
        Settings(_env_file=None).get_mfa_encryption_key()


def test_verify_totp_valid_invalid_expired_and_replay_prevention(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify valid, invalid, expired, and replayed TOTP codes across 30s time steps."""
    monkeypatch.setenv("TOTP_VALID_WINDOW", "1")
    get_settings.cache_clear()

    secret = generate_totp_secret()
    totp = pyotp.TOTP(secret, interval=30)
    base_time = datetime(2026, 11, 30, 12, 0, 10, tzinfo=UTC)
    current_step = int(base_time.timestamp()) // 30

    valid_code = totp.at(base_time)
    expired_code = totp.at(base_time - timedelta(seconds=90))  # 3 steps old -> outside window=1
    next_step_time = base_time + timedelta(seconds=30)
    next_code = totp.at(next_step_time)

    # 1. Invalid / malformed codes fail
    assert (
        verify_totp_with_replay_protection(
            secret, "abcdef", last_used_time_step=None, now=base_time
        )
        is None
    )
    wrong_code = "000000" if valid_code != "000000" else "999999"
    assert (
        verify_totp_with_replay_protection(
            secret, wrong_code, last_used_time_step=None, now=base_time
        )
        is None
    )

    # 2. Expired code outside valid_window fails
    assert (
        verify_totp_with_replay_protection(
            secret, expired_code, last_used_time_step=None, now=base_time
        )
        is None
    )

    # 3. Valid code at step T succeeds
    matched_step = verify_totp_with_replay_protection(
        secret, valid_code, last_used_time_step=None, now=base_time
    )
    assert matched_step == current_step

    # 4. Immediate replay of same OTP at step T is rejected
    assert (
        verify_totp_with_replay_protection(
            secret, valid_code, last_used_time_step=matched_step, now=base_time
        )
        is None
    )

    # 5. Replay of step T OTP during step T+1 (still inside valid_window=1) is ALSO rejected
    assert (
        verify_totp_with_replay_protection(
            secret, valid_code, last_used_time_step=matched_step, now=next_step_time
        )
        is None
    )

    # 6. Fresh OTP at step T+1 succeeds and advances time step
    next_matched_step = verify_totp_with_replay_protection(
        secret, next_code, last_used_time_step=matched_step, now=next_step_time
    )
    assert next_matched_step == current_step + 1


def test_sensitive_resource_mfa_policy_helper() -> None:
    """Verify decoupled MFA policy helper requires MFA for confidential/restricted resources."""
    assert policy_requires_mfa(resource_sensitivity=ResourceSensitivity.INTERNAL) is False
    assert policy_requires_mfa(resource_sensitivity=ResourceSensitivity.CONFIDENTIAL) is True
    assert policy_requires_mfa(resource_sensitivity=ResourceSensitivity.RESTRICTED) is True

    ok_internal, reason_internal = evaluate_mfa_policy_requirement(
        mfa_enabled=False,
        mfa_verified=False,
        resource_sensitivity=ResourceSensitivity.INTERNAL,
    )
    assert (ok_internal, reason_internal) == (True, "MFA_NOT_REQUIRED")

    ok_no_enroll, reason_no_enroll = evaluate_mfa_policy_requirement(
        mfa_enabled=False,
        mfa_verified=False,
        resource_sensitivity=ResourceSensitivity.CONFIDENTIAL,
    )
    assert (ok_no_enroll, reason_no_enroll) == (False, "MFA_ENROLLMENT_REQUIRED")

    ok_no_stepup, reason_no_stepup = evaluate_mfa_policy_requirement(
        mfa_enabled=True,
        mfa_verified=False,
        resource_sensitivity=ResourceSensitivity.RESTRICTED,
    )
    assert (ok_no_stepup, reason_no_stepup) == (False, "MFA_STEP_UP_REQUIRED")

    ok_verified, reason_verified = evaluate_mfa_policy_requirement(
        mfa_enabled=True,
        mfa_verified=True,
        resource_sensitivity=ResourceSensitivity.CONFIDENTIAL,
    )
    assert (ok_verified, reason_verified) == (True, "MFA_SATISFIED")


# ---------------------------------------------------------------------------
# PostgreSQL + FastAPI integration tests
# ---------------------------------------------------------------------------


def test_mfa_enrollment_enablement_secret_separation_and_log_redaction(
    mfa_client: tuple[TestClient, Session, str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify enroll -> QR -> enable flow, encrypted separate storage, and secret-free logs."""
    client, db_session, fernet_key = mfa_client
    password = "Strong-MFA-User-Pass-2026!"

    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "mfa_researcher",
            "email": "mfa.researcher@university.edu",
            "password": password,
        },
    )
    assert reg.status_code == 201
    user_id = reg.json()["id"]

    login = client.post(
        "/api/v1/auth/login",
        json={"username": "mfa_researcher", "password": password},
    ).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}

    # Before MFA enablement, sensitive route rejects access
    sensitive_before = client.get("/_test/sensitive-resource", headers=headers)
    assert sensitive_before.status_code == 403
    assert sensitive_before.json()["error_code"] == "MFA_ENROLLMENT_REQUIRED"

    with caplog.at_level(logging.INFO):
        enroll_resp = client.post("/api/v1/auth/mfa/enroll", headers=headers)

    assert enroll_resp.status_code == 200
    enroll_data = enroll_resp.json()
    secret = enroll_data["secret"]
    uri = enroll_data["provisioning_uri"]
    assert uri.startswith("otpauth://totp/")
    assert enroll_data["qr_code_data_uri"].startswith("data:image/png;base64,")
    assert base64.b64decode(enroll_data["qr_code_base64"]).startswith(b"\x89PNG\r\n\x1a\n")

    # MFA must remain disabled until OTP confirmation succeeds
    status_pending = client.get("/api/v1/auth/mfa/status", headers=headers).json()
    assert status_pending["mfa_enabled"] is False
    assert status_pending["has_pending_enrollment"] is True
    assert secret not in str(status_pending)

    # Secret stored encrypted in dedicated UserMfaCredential table, not on User profile
    cred = db_session.scalar(
        select(UserMfaCredential).where(UserMfaCredential.user_id == user_id)
    )
    user_row = db_session.get(User, user_id)
    assert cred is not None and user_row is not None
    assert not hasattr(user_row, "totp_secret_encrypted")
    assert cred.pending_secret_encrypted is not None
    assert cred.pending_secret_encrypted != secret
    assert decrypt_totp_secret(cred.pending_secret_encrypted) == secret

    # Invalid OTP fails to enable MFA
    bad_otp = "000000" if pyotp.TOTP(secret).now() != "000000" else "999999"
    with caplog.at_level(logging.INFO):
        bad_enable = client.post(
            "/api/v1/auth/mfa/enable",
            headers=headers,
            json={"otp_code": bad_otp},
        )
    assert bad_enable.status_code == 401
    assert bad_enable.json()["error_code"] == "MFA_VERIFICATION_FAILED"
    db_session.refresh(user_row)
    assert user_row.mfa_enabled is False

    # Valid OTP enables MFA and verifies current session
    valid_otp = pyotp.TOTP(secret).now()
    with caplog.at_level(logging.INFO):
        good_enable = client.post(
            "/api/v1/auth/mfa/enable",
            headers=headers,
            json={"otp_code": valid_otp},
        )
    assert good_enable.status_code == 200
    assert good_enable.json()["mfa_enabled"] is True
    assert good_enable.json()["verified"] is True

    db_session.refresh(cred)
    assert cred.is_enabled is True
    assert cred.pending_secret_encrypted is None
    assert cred.secret_encrypted is not None
    assert cred.last_used_time_step is not None
    assert "secret_encrypted" not in repr(cred)
    assert cred.secret_encrypted not in repr(cred)

    # Replaying the exact OTP used for enablement is immediately rejected
    replay_resp = client.post(
        "/api/v1/auth/mfa/verify",
        headers=headers,
        json={"otp_code": valid_otp},
    )
    assert replay_resp.status_code == 401
    assert replay_resp.json()["error_code"] == "MFA_VERIFICATION_FAILED"

    # Sensitive resource now succeeds because current session is MFA-verified
    sensitive_after = client.get("/_test/sensitive-resource", headers=headers)
    assert sensitive_after.status_code == 200

    # Ensure zero secrets or OTPs leaked to logs
    assert secret not in caplog.text
    assert uri not in caplog.text
    assert valid_otp not in caplog.text
    assert bad_otp not in caplog.text
    assert fernet_key not in caplog.text
    assert cred.secret_encrypted not in caplog.text


def test_new_session_requires_mfa_stepup_and_expires_after_ttl(
    mfa_client: tuple[TestClient, Session, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify new sessions require MFA step-up for sensitive resources and expire after TTL."""
    client, db_session, _ = mfa_client
    password = "Stepup-User-Pass-2026!"

    client.post(
        "/api/v1/auth/register",
        json={
            "username": "stepup_user",
            "email": "stepup@university.edu",
            "password": password,
        },
    )
    login_one = client.post(
        "/api/v1/auth/login",
        json={"username": "stepup_user", "password": password},
    ).json()
    headers_one = {"Authorization": f"Bearer {login_one['access_token']}"}

    secret = client.post("/api/v1/auth/mfa/enroll", headers=headers_one).json()["secret"]
    enable_time = datetime.now(UTC) - timedelta(seconds=60)
    with monkeypatch.context() as patched_ctx:
        patched_ctx.setattr(
            "app.authentication.mfa.datetime",
            type(
                "_FakeDT",
                (),
                {"now": staticmethod(lambda tz=None: enable_time)},
            ),
        )
        enable_otp = pyotp.TOTP(secret).at(enable_time)
        assert (
            client.post(
                "/api/v1/auth/mfa/enable",
                headers=headers_one,
                json={"otp_code": enable_otp},
            ).status_code
            == 200
        )

    login_two = client.post(
        "/api/v1/auth/login",
        json={"username": "stepup_user", "password": password},
    ).json()
    headers_two = {"Authorization": f"Bearer {login_two['access_token']}"}

    # New session is NOT yet MFA-verified -> blocked from sensitive resource
    blocked = client.get("/_test/sensitive-resource", headers=headers_two)
    assert blocked.status_code == 403
    assert blocked.json()["error_code"] == "MFA_STEP_UP_REQUIRED"

    # Verify fresh TOTP code on session 2 -> allowed
    fresh_otp = pyotp.TOTP(secret).now()
    verify_resp = client.post(
        "/api/v1/auth/mfa/verify",
        headers=headers_two,
        json={"otp_code": fresh_otp},
    )
    assert verify_resp.status_code == 200
    assert client.get("/_test/sensitive-resource", headers=headers_two).status_code == 200

    # Expire session MFA freshness window -> sensitive resource requires fresh step-up
    sess_two = db_session.get(UserSession, login_two["session_id"])
    assert sess_two is not None
    sess_two.mfa_verified_at = datetime.now(UTC) - timedelta(minutes=20)
    db_session.commit()

    stale = client.get("/_test/sensitive-resource", headers=headers_two)
    assert stale.status_code == 403
    assert stale.json()["error_code"] == "MFA_STEP_UP_REQUIRED"
