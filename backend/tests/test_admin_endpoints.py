"""Positive and negative integration tests for administrator-only management endpoints."""

import secrets
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.authentication.models import UserSession
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.models import PolicyAuditLog
from app.policies.seed import seed_default_policies


@pytest.fixture()
def admin_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session], None, None]:
    """Isolated FastAPI + PostgreSQL TestClient for /api/v1/admin tests."""
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("PEP_INTERNAL_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "100")
    monkeypatch.setenv("ADMIN_REAUTH_MAX_AGE_SECONDS", "300")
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


def _create_account(
    db_session: Session,
    *,
    username: str,
    email: str,
    role_name: RoleName,
    password: str = "Admin-Suite-Pass-2026!",
) -> User:
    roles = seed_default_roles_and_permissions(db_session)
    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role_id=roles[role_name].id,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _collect_admin_routes(routes, prefix: str = "") -> list[tuple[str, APIRoute]]:
    collected: list[tuple[str, APIRoute]] = []
    for route in routes:
        if hasattr(route, "original_router"):
            ctx_prefix = getattr(getattr(route, "include_context", None), "prefix", "") or ""
            collected.extend(
                _collect_admin_routes(route.original_router.routes, prefix + ctx_prefix)
            )
        elif isinstance(route, APIRoute):
            full_path = f"{prefix}{route.path}"
            if full_path == "/api/v1/admin" or full_path.startswith("/api/v1/admin/"):
                collected.append((full_path, route))
    return collected


def test_every_admin_route_enforces_admin_and_sensitive_reauth_guards() -> None:
    """Verify every /api/v1/admin route enforces verified DB admin and reauth on mutations."""
    app = create_app()
    admin_routes = _collect_admin_routes(app.routes)
    assert len(admin_routes) >= 19

    for full_path, route in admin_routes:
        dep_names = {getattr(dep.call, "__name__", "") for dep in route.dependant.dependencies}
        is_get = "GET" in route.methods
        if is_get or full_path == "/api/v1/admin/reauthenticate":
            assert "require_verified_admin" in dep_names, f"{full_path} missing admin check!"
        else:
            assert "require_admin_sensitive" in dep_names, (
                f"Sensitive mutation {full_path} missing reauthentication guard!"
            )


def test_admin_positive_lifecycle_all_ten_features(
    admin_client: tuple[TestClient, Session],
) -> None:
    """Verify authorized admin executes all 10 management operations with full audit logging."""
    client, db_session = admin_client
    password = "Admin-Suite-Pass-2026!"
    admin = _create_account(
        db_session,
        username="ops_admin",
        email="ops.admin@university.edu",
        role_name=RoleName.ADMIN,
        password=password,
    )
    target_user = _create_account(
        db_session,
        username="compromised_student",
        email="comp.student@university.edu",
        role_name=RoleName.STUDENT,
        password=password,
    )

    admin_login = client.post(
        "/api/v1/auth/login",
        json={"username": "ops_admin", "password": password},
    ).json()
    admin_headers = {"Authorization": f"Bearer {admin_login['access_token']}"}
    admin_session_id = admin_login["session_id"]

    # Enroll MFA and reauthenticate explicitly with password + TOTP
    admin_secret = client.post("/api/v1/auth/mfa/enroll", headers=admin_headers).json()["secret"]
    totp = pyotp.TOTP(admin_secret)
    assert (
        client.post(
            "/api/v1/auth/mfa/enable",
            headers=admin_headers,
            json={"otp_code": totp.now()},
        ).status_code
        == 200
    )

    # Clear mfa_verified_at to verify /admin/reauthenticate works end-to-end
    admin_sess = db_session.get(UserSession, uuid.UUID(admin_session_id))
    assert admin_sess is not None
    admin_sess.mfa_verified_at = None
    db_session.commit()

    # Step past replay window cleanly by stamping last_used_time_step back or using valid window
    # Wait until valid next OTP or adjust last_used_time_step in DB for deterministic test speed
    from app.authentication.models import UserMfaCredential

    mfa_cred = db_session.scalar(
        select(UserMfaCredential).where(UserMfaCredential.user_id == admin.id)
    )
    assert mfa_cred is not None
    mfa_cred.last_used_time_step = (mfa_cred.last_used_time_step or 0) - 2
    db_session.commit()

    # Wrong password rejected during reauth
    bad_reauth = client.post(
        "/api/v1/admin/reauthenticate",
        headers=admin_headers,
        json={"password": "Wrong-Password!", "otp_code": totp.now()},
    )
    assert bad_reauth.status_code == 401

    # Valid reauthentication succeeds
    ok_reauth = client.post(
        "/api/v1/admin/reauthenticate",
        headers=admin_headers,
        json={"password": password, "otp_code": totp.now()},
    )
    assert ok_reauth.status_code == 200
    assert ok_reauth.json()["reauthenticated"] is True

    # Student logs in and registers a device
    stu_login = client.post(
        "/api/v1/auth/login",
        json={"username": "compromised_student", "password": password},
    ).json()
    stu_headers = {"Authorization": f"Bearer {stu_login['access_token']}"}
    stu_session_id = stu_login["session_id"]

    stu_dev = client.post(
        "/api/v1/devices/register",
        headers=stu_headers,
        json={"device_name": "student-tablet", "operating_system": "iPadOS 18"},
    ).json()
    stu_device_id = stu_dev["id"]

    admin_dev = client.post(
        "/api/v1/devices/register",
        headers=admin_headers,
        json={"device_name": "ops-admin-mac", "operating_system": "macOS 15"},
    ).json()
    admin_device_id = admin_dev["id"]

    # 1. View registered users
    users_resp = client.get("/api/v1/admin/users", headers=admin_headers)
    assert users_resp.status_code == 200
    assert {u["username"] for u in users_resp.json()} >= {"ops_admin", "compromised_student"}
    single_user = client.get(f"/api/v1/admin/users/{target_user.id}", headers=admin_headers)
    assert single_user.status_code == 200

    # 2. View registered devices
    devices_resp = client.get("/api/v1/admin/devices", headers=admin_headers)
    assert devices_resp.status_code == 200
    assert {d["id"] for d in devices_resp.json()} >= {stu_device_id, admin_device_id}

    # 3. Change simulated device compliance status
    for dev_id in (admin_device_id, stu_device_id):
        posture_resp = client.patch(
            f"/api/v1/admin/devices/{dev_id}/posture",
            headers=admin_headers,
            json={"compliance_status": "COMPLIANT", "reason": "Admin approved compliance"},
        )
        assert posture_resp.status_code == 200
        assert posture_resp.json()["compliance_status"] == "COMPLIANT"

    # Generate an access decision record via PEP so decision viewing has entries
    assert (
        client.get(
            "/api/v1/resources/lab-notes",
            headers={
                **stu_headers,
                "X-Device-ID": stu_device_id,
                "X-Lab-Network-Zone": "campus_lan",
            },
        ).status_code
        == 200
    )

    # 4. Create policy
    create_pol = client.post(
        "/api/v1/admin/policies",
        headers=admin_headers,
        json={
            "policy_id": "POL-ADMIN-ENDPOINT-TEST",
            "policy_name": "Admin Endpoint Test Policy",
            "description": "Created via /api/v1/admin/policies",
            "subject_conditions": {"roles": ["STUDENT"], "attributes": {}},
            "device_conditions": {"require_registered": True, "require_compliant": True},
            "resource": "lab-notes",
            "allowed_actions": ["read"],
            "context_conditions": {
                "allowed_network_zones": ["campus_lan"],
                "step_up_network_zones": [],
                "allowed_utc_hours": [0, 24],
            },
            "risk_threshold": 40,
            "deny_risk_threshold": 70,
            "require_mfa": False,
            "decision": "PERMIT",
            "priority": 12,
            "is_enabled": True,
        },
    )
    assert create_pol.status_code == 201
    assert client.get("/api/v1/admin/policies", headers=admin_headers).status_code == 200

    # 5. Update policy
    upd_pol = client.patch(
        "/api/v1/admin/policies/POL-ADMIN-ENDPOINT-TEST",
        headers=admin_headers,
        json={"description": "Updated via /api/v1/admin/policies", "priority": 14},
    )
    assert upd_pol.status_code == 200
    assert upd_pol.json()["priority"] == 14

    # 6. Disable and re-enable policy
    deact_pol = client.post(
        "/api/v1/admin/policies/POL-ADMIN-ENDPOINT-TEST/deactivate",
        headers=admin_headers,
    )
    assert deact_pol.status_code == 200
    assert deact_pol.json()["is_enabled"] is False

    act_pol = client.post(
        "/api/v1/admin/policies/POL-ADMIN-ENDPOINT-TEST/activate",
        headers=admin_headers,
    )
    assert act_pol.status_code == 200
    assert act_pol.json()["is_enabled"] is True

    # 7. View access decision records
    decisions_resp = client.get(
        f"/api/v1/admin/decisions?user_id={target_user.id}",
        headers=admin_headers,
    )
    assert decisions_resp.status_code == 200
    assert len(decisions_resp.json()) >= 1
    dec_id = decisions_resp.json()[0]["id"]
    assert client.get(f"/api/v1/admin/decisions/{dec_id}", headers=admin_headers).status_code == 200

    # 8. View security audit logs
    events_resp = client.get("/api/v1/admin/audit-events", headers=admin_headers)
    assert events_resp.status_code == 200
    assert len(events_resp.json()) >= 5
    evt_id = events_resp.json()[0]["id"]
    single_evt = client.get(f"/api/v1/admin/audit-events/{evt_id}", headers=admin_headers)
    assert single_evt.status_code == 200

    # 9. View and revoke user sessions
    sess_list = client.get(
        f"/api/v1/admin/sessions?user_id={target_user.id}&active_only=true",
        headers=admin_headers,
    )
    assert sess_list.status_code == 200
    assert len(sess_list.json()) == 1

    rev_resp = client.post(
        f"/api/v1/admin/sessions/{stu_session_id}/revoke",
        headers=admin_headers,
        json={"reason": "compromised_session"},
    )
    assert rev_resp.status_code == 200
    assert rev_resp.json()["is_revoked"] is True
    assert client.get("/api/v1/auth/me", headers=stu_headers).status_code == 401

    # Fresh student login -> revoke-all + disable compromised account
    stu_login_2 = client.post(
        "/api/v1/auth/login",
        json={"username": "compromised_student", "password": password},
    ).json()
    stu_headers_2 = {"Authorization": f"Bearer {stu_login_2['access_token']}"}

    # 10. Disable compromised account & verify sessions revoked and login blocked
    disable_resp = client.post(
        f"/api/v1/admin/users/{target_user.id}/disable",
        headers=admin_headers,
    )
    assert disable_resp.status_code == 200
    assert disable_resp.json()["user"]["is_active"] is False
    assert disable_resp.json()["revoked_sessions_count"] >= 1
    assert client.get("/api/v1/auth/me", headers=stu_headers_2).status_code == 401
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"username": "compromised_student", "password": password},
        ).status_code
        == 401
    )

    # Re-enable account and update role
    enable_resp = client.post(
        f"/api/v1/admin/users/{target_user.id}/enable",
        headers=admin_headers,
    )
    assert enable_resp.status_code == 200
    assert enable_resp.json()["user"]["is_active"] is True

    role_resp = client.patch(
        f"/api/v1/admin/users/{target_user.id}/role",
        headers=admin_headers,
        json={"role_name": "RESEARCHER", "reason": "Promoted via admin console"},
    )
    assert role_resp.status_code == 200
    assert role_resp.json()["user"]["role"]["name"] == "RESEARCHER"

    pol_audit = list(
        db_session.scalars(
            select(PolicyAuditLog).where(PolicyAuditLog.policy_id == "POL-ADMIN-ENDPOINT-TEST")
        )
    )
    assert [entry.change_type for entry in pol_audit] == [
        "CREATE",
        "UPDATE",
        "DEACTIVATE",
        "ACTIVATE",
    ]


def test_admin_negative_unauth_non_admin_spoofed_role_and_reauth_required(
    admin_client: tuple[TestClient, Session],
) -> None:
    """Verify unauthenticated, non-admin, spoofed role, demotion, and stale reauth fail."""
    client, db_session = admin_client
    password = "Admin-Suite-Pass-2026!"
    admin = _create_account(
        db_session,
        username="neg_admin",
        email="neg.admin@university.edu",
        role_name=RoleName.ADMIN,
        password=password,
    )
    researcher = _create_account(
        db_session,
        username="neg_researcher",
        email="neg.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        password=password,
    )

    # Login admin without reauth yet (mfa_verified_at is None)
    admin_login = client.post(
        "/api/v1/auth/login",
        json={"username": "neg_admin", "password": password},
    ).json()
    admin_headers = {"Authorization": f"Bearer {admin_login['access_token']}"}
    admin_session_id = admin_login["session_id"]

    res_login = client.post(
        "/api/v1/auth/login",
        json={"username": "neg_researcher", "password": password},
    ).json()
    res_spoof_headers = {
        "Authorization": f"Bearer {res_login['access_token']}",
        "X-User-Role": "ADMIN",
        "X-Authorized": "true",
    }

    target_dev = client.post(
        "/api/v1/devices/register",
        headers={"Authorization": f"Bearer {res_login['access_token']}"},
        json={"device_name": "res-laptop", "operating_system": "Linux"},
    ).json()["id"]

    # 1. Unauthenticated requests -> 401
    for unauth_resp in (
        client.get("/api/v1/admin/users"),
        client.get("/api/v1/admin/devices"),
        client.get("/api/v1/admin/policies"),
        client.get("/api/v1/admin/decisions"),
        client.get("/api/v1/admin/audit-events"),
        client.post(f"/api/v1/admin/users/{researcher.id}/disable"),
    ):
        assert unauth_resp.status_code == 401

    # 2. Non-admin with spoofed frontend role header -> 403 + escalation audit logged
    for spoof_resp in (
        client.get("/api/v1/admin/users", headers=res_spoof_headers),
        client.get("/api/v1/admin/devices", headers=res_spoof_headers),
        client.get("/api/v1/admin/decisions", headers=res_spoof_headers),
        client.get("/api/v1/admin/audit-events", headers=res_spoof_headers),
        client.patch(
            f"/api/v1/admin/devices/{target_dev}/posture",
            headers=res_spoof_headers,
            json={"compliance_status": "COMPLIANT", "reason": "Spoofed escalation"},
        ),
        client.post(
            "/api/v1/admin/policies/POL-LAB-NOTES-READ/deactivate",
            headers=res_spoof_headers,
        ),
        client.post(
            f"/api/v1/admin/users/{admin.id}/disable",
            headers=res_spoof_headers,
        ),
        client.patch(
            f"/api/v1/admin/users/{researcher.id}/role",
            headers=res_spoof_headers,
            json={"role_name": "ADMIN", "reason": "Self escalation attempt"},
        ),
    ):
        assert spoof_resp.status_code == 403
        assert spoof_resp.json()["error_code"] == "FORBIDDEN"

    escalation_events = list(
        db_session.scalars(
            select(AuditEvent).where(
                AuditEvent.event_type == "ADMIN_PRIVILEGE_ESCALATION_ATTEMPT",
                AuditEvent.actor_user_id == researcher.id,
            )
        )
    )
    assert len(escalation_events) == 8

    # 3. Admin without fresh reauthentication can read overview,
    #    but CANNOT perform sensitive mutations -> 403 REAUTHENTICATION_REQUIRED
    assert client.get("/api/v1/admin/users", headers=admin_headers).status_code == 200

    for sensitive_resp in (
        client.patch(
            f"/api/v1/admin/devices/{target_dev}/posture",
            headers=admin_headers,
            json={"compliance_status": "COMPLIANT", "reason": "Needs reauth"},
        ),
        client.post(
            "/api/v1/admin/policies/POL-LAB-NOTES-READ/deactivate",
            headers=admin_headers,
        ),
        client.post(
            f"/api/v1/admin/users/{researcher.id}/disable",
            headers=admin_headers,
        ),
        client.patch(
            f"/api/v1/admin/users/{researcher.id}/role",
            headers=admin_headers,
            json={"role_name": "ADMIN", "reason": "Needs reauth"},
        ),
    ):
        assert sensitive_resp.status_code == 403
        assert sensitive_resp.json()["error_code"] == "REAUTHENTICATION_REQUIRED"

    # Also test expired reauth timestamp (> 300s ago) is rejected
    admin_sess = db_session.get(UserSession, uuid.UUID(admin_session_id))
    assert admin_sess is not None
    admin_sess.mfa_verified_at = datetime.now(UTC) - timedelta(seconds=600)
    db_session.commit()
    expired_reauth_call = client.post(
        f"/api/v1/admin/users/{researcher.id}/disable",
        headers=admin_headers,
    )
    assert expired_reauth_call.status_code == 403
    assert expired_reauth_call.json()["error_code"] == "REAUTHENTICATION_REQUIRED"

    # Reauthenticate -> self-disable and self-role-change still blocked (400),
    # whereas disabling researcher now succeeds!
    assert (
        client.post(
            "/api/v1/admin/reauthenticate",
            headers=admin_headers,
            json={"password": password},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/admin/users/{admin.id}/disable",
            headers=admin_headers,
        ).status_code
        == 400
    )
    assert (
        client.patch(
            f"/api/v1/admin/users/{admin.id}/role",
            headers=admin_headers,
            json={"role_name": "STUDENT"},
        ).status_code
        == 400
    )

    # 4. Mid-session DB role demotion immediately blocks subsequent admin calls
    roles = seed_default_roles_and_permissions(db_session)
    admin.role_id = roles[RoleName.STUDENT].id
    db_session.commit()

    demoted_call = client.get("/api/v1/admin/users", headers=admin_headers)
    assert demoted_call.status_code == 403
    assert demoted_call.json()["error_code"] == "FORBIDDEN"
