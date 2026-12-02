"""Positive and negative automated tests for the authentication module."""

import logging
import secrets
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.authentication.jwt import (
    TokenValidationError,
    create_access_token,
    decode_and_validate_access_token,
)
from app.authentication.models import UserSession
from app.authentication.password import hash_password, verify_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app


@pytest.fixture()
def auth_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session, str], None, None]:
    """Provide a TestClient backed by an isolated transactional PostgreSQL session."""
    ephemeral_secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", ephemeral_secret)
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "20")
    get_settings.cache_clear()

    engine = get_engine()
    connection = engine.connect()
    transaction = connection.begin()
    db_session = Session(bind=connection, join_transaction_mode="create_savepoint")
    seed_default_roles_and_permissions(db_session)
    db_session.commit()

    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session

    try:
        with TestClient(app, raise_server_exceptions=False) as test_client:
            yield test_client, db_session, ephemeral_secret
    finally:
        app.dependency_overrides.clear()
        db_session.close()
        transaction.rollback()
        connection.close()


# ---------------------------------------------------------------------------
# Unit tests: Argon2id password hashing & PyJWT validation
# ---------------------------------------------------------------------------


def test_argon2id_hashing_and_verification() -> None:
    """Verify Argon2id uses unique salts and verifies passwords accurately."""
    plain = "Strong-Lab-Passphrase-2026!"
    hash_one = hash_password(plain)
    hash_two = hash_password(plain)

    assert hash_one.startswith("$argon2id$")
    assert hash_two.startswith("$argon2id$")
    assert hash_one != hash_two
    assert plain not in hash_one
    assert verify_password(plain, hash_one) is True
    assert verify_password("Wrong-Password!", hash_one) is False
    assert verify_password(plain, "not-a-valid-hash") is False


def test_jwt_generation_and_negative_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify JWT validation accepts valid tokens and rejects expired/tampered/wrong-key ones."""
    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("JWT_SECRET_KEY", secret)
    get_settings.cache_clear()

    sub = uuid.uuid4()
    sid = uuid.uuid4()
    jti = secrets.token_urlsafe(16)
    token, _, _ = create_access_token(subject_id=sub, session_id=sid, token_jti=jti)

    claims = decode_and_validate_access_token(token)
    assert claims.subject_id == sub
    assert claims.session_id == sid
    assert claims.token_jti == jti

    # Expired token rejected
    expired_token, _, _ = create_access_token(
        subject_id=sub,
        session_id=sid,
        token_jti=jti,
        expires_delta=timedelta(seconds=-10),
    )
    with pytest.raises(TokenValidationError):
        decode_and_validate_access_token(expired_token)

    # Tampered signature rejected
    parts = token.split(".")
    tampered = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
    with pytest.raises(TokenValidationError):
        decode_and_validate_access_token(tampered)

    # Unsigned 'alg=none' token rejected
    unsigned = jwt.encode({"sub": str(sub), "sid": str(sid), "jti": jti}, None, algorithm=None)
    with pytest.raises(TokenValidationError):
        decode_and_validate_access_token(unsigned)

    # Missing or short signing key fails closed
    from app.config import Settings

    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        Settings(_env_file=None).get_jwt_signing_key()

    monkeypatch.setenv("JWT_SECRET_KEY", "too-short")
    get_settings.cache_clear()
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        create_access_token(subject_id=sub, session_id=sid, token_jti=jti)


# ---------------------------------------------------------------------------
# End-to-end PostgreSQL authentication & session security tests
# ---------------------------------------------------------------------------


def test_register_ignores_client_role_and_hashes_password(
    auth_client: tuple[TestClient, Session, str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify registration enforces STUDENT role, hashes with Argon2id, and never logs secrets."""
    client, db_session, jwt_secret = auth_client
    raw_password = "Research-Student-Password-2026!"

    with caplog.at_level(logging.INFO):
        response = client.post(
            "/api/v1/auth/register",
            json={
                "username": "student_alex",
                "email": "Alex.Student@University.EDU",
                "password": raw_password,
                "role": "ADMIN",
                "role_name": "ADMIN",
                "is_active": False,
            },
        )

    assert response.status_code == 201
    body = response.json()
    assert body["username"] == "student_alex"
    assert body["email"] == "alex.student@university.edu"
    assert body["role"]["name"] == RoleName.STUDENT.value
    assert body["is_active"] is True
    assert "password" not in body
    assert "password_hash" not in body

    stored_user = db_session.scalar(select(User).where(User.username == "student_alex"))
    assert stored_user is not None
    assert stored_user.password_hash.startswith("$argon2id$")
    assert stored_user.password_hash != raw_password
    assert raw_password not in caplog.text
    assert jwt_secret not in caplog.text

    # Duplicate registration returns generic 409 conflict
    dup_resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": "student_alex",
            "email": "other@university.edu",
            "password": raw_password,
        },
    )
    assert dup_resp.status_code == 409
    assert dup_resp.json()["error_code"] == "REGISTRATION_CONFLICT"


def test_login_session_creation_and_server_side_permission_loading(
    auth_client: tuple[TestClient, Session, str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify login issues JWT bound to UserSession and /auth/me loads trusted DB permissions."""
    client, db_session, jwt_secret = auth_client
    raw_password = "Valid-User-Password-2026!"

    client.post(
        "/api/v1/auth/register",
        json={
            "username": "maya_student",
            "email": "maya@university.edu",
            "password": raw_password,
        },
    )

    with caplog.at_level(logging.INFO):
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "maya_student", "password": raw_password},
        )

    assert login_resp.status_code == 200
    login_data = login_resp.json()
    token = login_data["access_token"]
    session_id = login_data["session_id"]
    assert login_data["token_type"] == "bearer"
    assert 60 <= login_data["expires_in"] <= 600

    # Verify token claims and server-side session record
    claims = decode_and_validate_access_token(token)
    assert str(claims.session_id) == session_id
    db_session_row = db_session.get(UserSession, claims.session_id)
    assert db_session_row is not None
    assert db_session_row.token_jti == claims.token_jti
    assert db_session_row.is_revoked is False

    # Protected request ignores forged client role headers and loads trusted DB permissions
    me_resp = client.get(
        "/api/v1/auth/me",
        headers={
            "Authorization": f"Bearer {token}",
            "X-User-Role": "ADMIN",
        },
    )
    assert me_resp.status_code == 200
    me_data = me_resp.json()
    assert me_data["role"] == RoleName.STUDENT.value
    assert me_data["session_id"] == session_id
    assert [(p["resource"], p["action"]) for p in me_data["permissions"]] == [
        ("lab-notes", "read")
    ]

    # Ensure no secrets leaked into logs
    assert raw_password not in caplog.text
    assert token not in caplog.text
    assert jwt_secret not in caplog.text


def test_generic_login_failure_and_lockout(
    auth_client: tuple[TestClient, Session, str],
) -> None:
    """Verify invalid password and unknown user yield identical generic 401 errors."""
    client, db_session, _ = auth_client
    raw_password = "Correct-Password-2026!"

    client.post(
        "/api/v1/auth/register",
        json={
            "username": "lockout_user",
            "email": "lockout@university.edu",
            "password": raw_password,
        },
    )

    unknown_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "does_not_exist", "password": "Wrong-Password-123!"},
    )
    wrong_pw_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "lockout_user", "password": "Wrong-Password-123!"},
    )

    assert unknown_resp.status_code == 401
    assert wrong_pw_resp.status_code == 401
    assert unknown_resp.json()["message"] == wrong_pw_resp.json()["message"]
    assert unknown_resp.json()["error_code"] == wrong_pw_resp.json()["error_code"]

    # Exceed lockout threshold (5 failed attempts total)
    for _ in range(4):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "lockout_user", "password": "Wrong-Password-123!"},
        )
        assert resp.status_code == 401

    # Even the correct password is rejected while locked with generic failure message
    locked_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "lockout_user", "password": raw_password},
    )
    assert locked_resp.status_code == 401
    assert locked_resp.json()["message"] == unknown_resp.json()["message"]


def test_logout_and_session_revocation_reject_subsequent_requests(
    auth_client: tuple[TestClient, Session, str],
) -> None:
    """Verify logout and manual revocation immediately invalidate active JWTs."""
    client, db_session, _ = auth_client
    raw_password = "Session-Revoke-Password-2026!"

    client.post(
        "/api/v1/auth/register",
        json={
            "username": "session_user",
            "email": "session@university.edu",
            "password": raw_password,
        },
    )
    login_one = client.post(
        "/api/v1/auth/login",
        json={"username": "session_user", "password": raw_password},
    ).json()
    login_two = client.post(
        "/api/v1/auth/login",
        json={"username": "session_user", "password": raw_password},
    ).json()

    # Logout session 1
    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {login_one['access_token']}"},
    )
    assert logout_resp.status_code == 200
    assert logout_resp.json()["is_revoked"] is True

    # Session 1 token rejected immediately
    rejected = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {login_one['access_token']}"},
    )
    assert rejected.status_code == 401

    # Session 2 still works and can list sessions without exposing token_jti
    sessions_resp = client.get(
        "/api/v1/auth/sessions",
        headers={"Authorization": f"Bearer {login_two['access_token']}"},
    )
    assert sessions_resp.status_code == 200
    assert len(sessions_resp.json()) == 2
    assert all("token_jti" not in item for item in sessions_resp.json())

    # Simulate server-side session expiration for session 2
    sess_two = db_session.get(UserSession, uuid.UUID(login_two["session_id"]))
    assert sess_two is not None
    sess_two.expires_at = datetime.now(UTC) - timedelta(seconds=5)
    db_session.commit()

    expired_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {login_two['access_token']}"},
    )
    assert expired_resp.status_code == 401


def test_account_disablement_revokes_sessions_and_blocks_login(
    auth_client: tuple[TestClient, Session, str],
) -> None:
    """Verify ADMIN can disable accounts, revoking active tokens and blocking login."""
    client, db_session, _ = auth_client
    roles = seed_default_roles_and_permissions(db_session)
    admin_password = "Admin-Strong-Password-2026!"
    student_password = "Student-Strong-Password-2026!"

    # Create admin directly in DB (registration always assigns STUDENT)
    admin_user = User(
        username="root_admin",
        email="admin@university.edu",
        password_hash=hash_password(admin_password),
        role_id=roles[RoleName.ADMIN].id,
        is_active=True,
    )
    db_session.add(admin_user)
    db_session.commit()

    reg_student = client.post(
        "/api/v1/auth/register",
        json={
            "username": "target_student",
            "email": "target@university.edu",
            "password": student_password,
        },
    ).json()
    student_id = reg_student["id"]

    student_login = client.post(
        "/api/v1/auth/login",
        json={"username": "target_student", "password": student_password},
    ).json()
    admin_login = client.post(
        "/api/v1/auth/login",
        json={"username": "root_admin", "password": admin_password},
    ).json()

    # Non-admin cannot disable accounts
    forbidden_resp = client.post(
        f"/api/v1/auth/users/{student_id}/disable",
        headers={"Authorization": f"Bearer {student_login['access_token']}"},
    )
    assert forbidden_resp.status_code == 403

    # Admin disables target student account
    disable_resp = client.post(
        f"/api/v1/auth/users/{student_id}/disable",
        headers={"Authorization": f"Bearer {admin_login['access_token']}"},
    )
    assert disable_resp.status_code == 200
    assert disable_resp.json()["is_active"] is False
    assert disable_resp.json()["revoked_sessions_count"] == 1

    # Existing student token is immediately rejected
    me_after_disable = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {student_login['access_token']}"},
    )
    assert me_after_disable.status_code == 401

    # Fresh login attempt by disabled user fails with generic 401
    login_after_disable = client.post(
        "/api/v1/auth/login",
        json={"username": "target_student", "password": student_password},
    )
    assert login_after_disable.status_code == 401
    assert login_after_disable.json()["message"] == "Invalid authentication credentials."


def test_login_rate_limiting_returns_429(
    auth_client: tuple[TestClient, Session, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify excessive authentication attempts trigger HTTP 429 rate limiting."""
    client, _, _ = auth_client
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("AUTH_RATE_LIMIT_WINDOW_SECONDS", "60")
    get_settings.cache_clear()

    for _ in range(3):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "nobody", "password": "Bad-Password-123!"},
        )
        assert resp.status_code == 401

    throttled = client.post(
        "/api/v1/auth/login",
        json={"username": "nobody", "password": "Bad-Password-123!"},
    )
    assert throttled.status_code == 429
    assert throttled.json()["error_code"] == "RATE_LIMIT_EXCEEDED"
    assert "Retry-After" in throttled.headers
