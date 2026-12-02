"""Tests for HttpOnly + SameSite cookie auth, CSRF enforcement, and user decision history."""

import secrets
from collections.abc import Generator

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.seed import seed_default_policies


@pytest.fixture()
def cookie_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session], None, None]:
    """Isolated FastAPI + PostgreSQL client verifying HttpOnly cookies & CSRF."""
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("PEP_INTERNAL_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "100")
    get_settings.cache_clear()
    monkeypatch.setattr("app.zero_trust.pdp._is_within_utc_window", lambda _ts, _w: True)

    engine = get_engine()
    connection = engine.connect()
    transaction = connection.begin()
    db_session = Session(bind=connection, join_transaction_mode="create_savepoint")
    seed_default_roles_and_permissions(db_session)
    seed_default_policies(db_session)
    db_session.commit()

    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session

    try:
        with TestClient(app, raise_server_exceptions=False) as test_client:
            yield test_client, db_session
    finally:
        app.dependency_overrides.clear()
        db_session.close()
        transaction.rollback()
        connection.close()


def test_httponly_cookie_login_csrf_protection_decisions_and_logout(
    cookie_client: tuple[TestClient, Session],
) -> None:
    """Verify HttpOnly + SameSite cookie auth, CSRF protection, and /auth/decisions."""
    client, db_session = cookie_client
    roles = seed_default_roles_and_permissions(db_session)
    password = "Cookie-CSRF-Pass-2026!"

    student = User(
        username="cookie_student",
        email="cookie.student@university.edu",
        password_hash=hash_password(password),
        role_id=roles[RoleName.STUDENT].id,
        is_active=True,
    )
    admin = User(
        username="cookie_admin",
        email="cookie.admin@university.edu",
        password_hash=hash_password(password),
        role_id=roles[RoleName.ADMIN].id,
        is_active=True,
    )
    db_session.add_all([student, admin])
    db_session.commit()

    # Admin marks device compliant using Bearer header (legacy mode still works)
    admin_login = client.post(
        "/api/v1/auth/login",
        json={"username": "cookie_admin", "password": password},
    ).json()
    admin_auth = {"Authorization": f"Bearer {admin_login['access_token']}"}
    client.cookies.clear()

    # Student logs in from SPA context -> server sets HttpOnly access cookie & CSRF cookie
    login_resp = client.post(
        "/api/v1/auth/login",
        headers={"X-Auth-Transport": "cookie"},
        json={"username": "cookie_student", "password": password},
    )
    assert login_resp.status_code == 200
    set_cookie_headers = login_resp.headers.get_list("set-cookie")
    access_cookie_header = next(h for h in set_cookie_headers if "ztna_access_token=" in h)
    assert "HttpOnly" in access_cookie_header
    assert "SameSite=lax" in access_cookie_header or "samesite=lax" in access_cookie_header.lower()
    csrf_token = client.cookies.get("ztna_csrf_token")
    assert csrf_token

    # Safe GET endpoint succeeds with cookies alone (no Bearer header!)
    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["user"]["username"] == "cookie_student"

    before_csrf_count = (
        db_session.query(AuditEvent).filter_by(event_type="CSRF_VALIDATION_FAILED").count()
    )

    # Unsafe POST with cookie auth WITHOUT X-CSRF-Token fails closed (403)
    no_csrf_resp = client.post(
        "/api/v1/devices/register",
        json={"device_name": "csrf-blocked-laptop", "operating_system": "macOS 15"},
    )
    assert no_csrf_resp.status_code == 403
    assert no_csrf_resp.json()["error_code"] == "CSRF_VALIDATION_FAILED"

    # Mismatched X-CSRF-Token also fails closed (403)
    bad_csrf_resp = client.post(
        "/api/v1/devices/register",
        headers={"X-CSRF-Token": "forged-csrf-token"},
        json={"device_name": "csrf-blocked-laptop", "operating_system": "macOS 15"},
    )
    assert bad_csrf_resp.status_code == 403
    assert bad_csrf_resp.json()["error_code"] == "CSRF_VALIDATION_FAILED"

    # Valid X-CSRF-Token succeeds cleanly with HttpOnly cookie auth
    dev_resp = client.post(
        "/api/v1/devices/register",
        headers={"X-CSRF-Token": csrf_token},
        json={"device_name": "cookie-laptop", "operating_system": "macOS 15"},
    )
    assert dev_resp.status_code == 201
    device_id = dev_resp.json()["id"]

    # Admin marks device compliant (via explicit Bearer header)
    assert (
        client.patch(
            f"/api/v1/devices/{device_id}/posture",
            headers=admin_auth,
            json={"compliance_status": "COMPLIANT", "reason": "Verified"},
        ).status_code
        == 200
    )

    # Cookie-authenticated protected resource request works & records DecisionLog
    notes_resp = client.get(
        "/api/v1/resources/lab-notes",
        headers={"X-Device-ID": device_id, "X-Lab-Network-Zone": "campus_lan"},
    )
    assert notes_resp.status_code == 200

    # User-scoped decision history returns caller's own decisions (even for STUDENT)
    my_decisions = client.get("/api/v1/auth/decisions")
    assert my_decisions.status_code == 200
    assert len(my_decisions.json()) == 1
    assert my_decisions.json()[0]["resource_id"] == "lab-notes"

    # Admin audit/decisions endpoint still rejects student (403)
    assert client.get("/api/v1/admin/decisions").status_code == 403

    # Logout with valid CSRF token revokes session & clears cookies
    logout_resp = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert logout_resp.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401
    after_csrf_count = (
        db_session.query(AuditEvent).filter_by(event_type="CSRF_VALIDATION_FAILED").count()
    )
    assert after_csrf_count - before_csrf_count == 2

