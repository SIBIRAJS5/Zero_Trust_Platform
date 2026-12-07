"""Tests for database-backed policy management, conflict resolution, and audit trails."""

import secrets
import uuid
from collections.abc import Generator

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent, DecisionLog
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.models import AccessPolicy, PolicyAuditLog
from app.policies.seed import seed_default_policies


@pytest.fixture()
def policy_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session], None, None]:
    """Provide an isolated FastAPI + PostgreSQL session with seeded policies."""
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


def _setup_user(
    client: TestClient,
    db_session: Session,
    *,
    username: str,
    email: str,
    role_name: RoleName,
    attributes: dict | None = None,
    admin_headers: dict[str, str] | None = None,
    make_compliant: bool = True,
    reauthenticate_admin: bool = True,
) -> tuple[User, dict[str, str], str]:
    password = "Policy-Test-Password-2026!"
    roles = seed_default_roles_and_permissions(db_session)
    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role_id=roles[role_name].id,
        attributes=attributes or {},
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)

    token = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    ).json()["access_token"]
    auth_headers = {"Authorization": f"Bearer {token}"}

    if role_name == RoleName.ADMIN and reauthenticate_admin:
        reauth_resp = client.post(
            "/api/v1/admin/reauthenticate",
            headers=auth_headers,
            json={"password": password},
        )
        assert reauth_resp.status_code == 200

    device_id = client.post(
        "/api/v1/devices/register",
        headers=auth_headers,
        json={"device_name": f"{username}-device", "operating_system": "Linux"},
    ).json()["id"]

    if make_compliant:
        elevated = admin_headers or auth_headers
        resp = client.patch(
            f"/api/v1/devices/{device_id}/posture",
            headers=elevated,
            json={"compliance_status": "COMPLIANT", "reason": "Verified"},
        )
        assert resp.status_code == 200

    return user, {
        **auth_headers,
        "X-Device-ID": device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }, device_id


def test_initial_policy_catalogue_covers_all_roles_and_resources(
    policy_client: tuple[TestClient, Session],
) -> None:
    """Verify initial seeded catalogue covers ADMIN, RESEARCHER, STUDENT and all resources."""
    client, db_session = policy_client
    _, admin_headers, _ = _setup_user(
        client,
        db_session,
        username="cat_admin",
        email="cat.admin@university.edu",
        role_name=RoleName.ADMIN,
    )

    resp = client.get("/api/v1/policies", headers=admin_headers)
    assert resp.status_code == 200
    policies = resp.json()
    assert len(policies) >= 7

    covered_roles = {role for p in policies for role in p["subject_conditions"]["roles"]}
    covered_resources = {p["resource"] for p in policies}
    assert covered_roles == {"ADMIN", "RESEARCHER", "STUDENT"}
    assert covered_resources == {
        "lab-notes",
        "research-datasets",
        "policy-admin",
        "research-documents",
        "admin-reports",
        "user-management",
    }


def test_ordinary_users_cannot_manage_policies_and_attempts_are_audited(
    policy_client: tuple[TestClient, Session],
) -> None:
    """Verify STUDENT and RESEARCHER are blocked from policy routes and attempts are logged."""
    client, db_session = policy_client
    _, admin_headers, _ = _setup_user(
        client,
        db_session,
        username="pol_admin_1",
        email="pol.admin1@university.edu",
        role_name=RoleName.ADMIN,
    )
    researcher, res_headers, _ = _setup_user(
        client,
        db_session,
        username="pol_researcher_1",
        email="pol.res1@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
    )

    assert client.get("/api/v1/policies", headers=res_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/policies",
            headers=res_headers,
            json={
                "policy_id": "POL-ROGUE-ALLOW",
                "policy_name": "Rogue Allow",
                "description": "Attempted privilege escalation",
                "subject_conditions": {"roles": ["STUDENT"], "attributes": {}},
                "resource": "policy-admin",
                "allowed_actions": ["administer"],
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/policies/POL-LAB-NOTES-READ/deactivate",
            headers=res_headers,
        ).status_code
        == 403
    )
    assert client.get("/api/v1/policies/audit-logs", headers=res_headers).status_code == 403

    denied_logs = list(
        db_session.scalars(
            select(PolicyAuditLog).where(
                PolicyAuditLog.actor_user_id == researcher.id,
                PolicyAuditLog.outcome == "DENY",
            )
        )
    )
    assert len(denied_logs) == 4
    assert db_session.scalar(
        select(AuditEvent).where(
            AuditEvent.event_type == "POLICY_MANAGEMENT_DENIED",
            AuditEvent.actor_user_id == researcher.id,
        )
    ) is not None

    # Un-reauthenticated ADMIN must also be blocked from mutating /api/v1/policies*
    _, fresh_admin_headers, _ = _setup_user(
        client,
        db_session,
        username="pol_admin_unreauth",
        email="pol.unreauth@university.edu",
        role_name=RoleName.ADMIN,
        reauthenticate_admin=False,
    )
    unreauth_create = client.post(
        "/api/v1/policies",
        headers=fresh_admin_headers,
        json={
            "policy_id": "POL-ADMIN-UNREAUTH",
            "policy_name": "Missing Reauth",
            "description": "Should require fresh step-up reauthentication",
            "subject_conditions": {"roles": ["STUDENT"], "attributes": {}},
            "resource": "lab-notes",
            "allowed_actions": ["read"],
        },
    )
    assert unreauth_create.status_code == 403
    assert unreauth_create.json()["error_code"] == "REAUTHENTICATION_REQUIRED"


@pytest.mark.parametrize(
    "bad_payload",
    [
        # Unknown resource
        {
            "policy_id": "POL-BAD-RES",
            "policy_name": "Bad Resource",
            "description": "Invalid resource",
            "subject_conditions": {"roles": ["STUDENT"]},
            "resource": "unknown-vault",
            "allowed_actions": ["read"],
        },
        # Invalid action for lab-notes
        {
            "policy_id": "POL-BAD-ACT",
            "policy_name": "Bad Action",
            "description": "Delete not valid for lab-notes",
            "subject_conditions": {"roles": ["ADMIN"]},
            "resource": "lab-notes",
            "allowed_actions": ["delete"],
        },
        # Unsupported role
        {
            "policy_id": "POL-BAD-ROLE",
            "policy_name": "Bad Role",
            "description": "Nonexistent role",
            "subject_conditions": {"roles": ["SUPERUSER"]},
            "resource": "lab-notes",
            "allowed_actions": ["read"],
        },
        # risk_threshold > deny_risk_threshold
        {
            "policy_id": "POL-BAD-RISK",
            "policy_name": "Bad Risk",
            "description": "Inverted thresholds",
            "subject_conditions": {"roles": ["STUDENT"]},
            "resource": "lab-notes",
            "allowed_actions": ["read"],
            "risk_threshold": 80,
            "deny_risk_threshold": 50,
        },
        # Invalid UTC window
        {
            "policy_id": "POL-BAD-HOURS",
            "policy_name": "Bad Hours",
            "description": "Out of range UTC hours",
            "subject_conditions": {"roles": ["STUDENT"]},
            "resource": "lab-notes",
            "allowed_actions": ["read"],
            "context_conditions": {"allowed_utc_hours": [10, 10]},
        },
        # Malformed policy_id
        {
            "policy_id": "bad id!",
            "policy_name": "Bad ID",
            "description": "Invalid ID format",
            "subject_conditions": {"roles": ["STUDENT"]},
            "resource": "lab-notes",
            "allowed_actions": ["read"],
        },
    ],
)
def test_malformed_policies_are_rejected(
    policy_client: tuple[TestClient, Session],
    bad_payload: dict,
) -> None:
    """Verify malformed policy definitions fail validation with 422."""
    client, db_session = policy_client
    _, admin_headers, _ = _setup_user(
        client,
        db_session,
        username="malformed_admin",
        email="malformed.admin@university.edu",
        role_name=RoleName.ADMIN,
    )

    resp = client.post("/api/v1/policies", headers=admin_headers, json=bad_payload)
    assert resp.status_code == 422


def test_policy_activation_deactivation_default_deny_and_audit_trail(
    policy_client: tuple[TestClient, Session],
) -> None:
    """Verify deactivating a policy causes default deny and modifications are audited."""
    client, db_session = policy_client
    admin, admin_headers, _ = _setup_user(
        client,
        db_session,
        username="toggle_admin",
        email="toggle.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    student, student_headers, _ = _setup_user(
        client,
        db_session,
        username="toggle_student",
        email="toggle.student@university.edu",
        role_name=RoleName.STUDENT,
        admin_headers=admin_headers,
    )

    # Initially student can read lab-notes via POL-LAB-NOTES-READ
    ok_resp = client.get("/api/v1/resources/lab-notes", headers=student_headers)
    assert ok_resp.status_code == 200

    # Deactivate POL-LAB-NOTES-READ
    deact = client.post(
        "/api/v1/policies/POL-LAB-NOTES-READ/deactivate",
        headers=admin_headers,
    )
    assert deact.status_code == 200
    assert deact.json()["is_enabled"] is False
    assert deact.json()["version"] == 2

    # Next request fails closed with default deny
    denied = client.get("/api/v1/resources/lab-notes", headers=student_headers)
    assert denied.status_code == 403
    assert denied.json()["details"]["policy_id"] == "POL-DEFAULT-DENY"
    assert denied.json()["details"]["reason_code"] == "NO_MATCHING_POLICY_DEFAULT_DENY"

    # Re-activate policy -> access restored
    act = client.post(
        "/api/v1/policies/POL-LAB-NOTES-READ/activate",
        headers=admin_headers,
    )
    assert act.status_code == 200
    assert act.json()["is_enabled"] is True
    assert act.json()["version"] == 3
    assert client.get("/api/v1/resources/lab-notes", headers=student_headers).status_code == 200

    # Check modification audit trail
    audit_logs = client.get(
        "/api/v1/policies/audit-logs?policy_id=POL-LAB-NOTES-READ",
        headers=admin_headers,
    ).json()
    change_types = [entry["change_type"] for entry in audit_logs]
    assert "ACTIVATE" in change_types
    assert "DEACTIVATE" in change_types
    deactivate_entry = next(e for e in audit_logs if e["change_type"] == "DEACTIVATE")
    assert deactivate_entry["actor_user_id"] == str(admin.id)
    assert deactivate_entry["before_state"]["is_enabled"] is True
    assert deactivate_entry["after_state"]["is_enabled"] is False


def test_role_attribute_conditions_and_deterministic_conflict_resolution(
    policy_client: tuple[TestClient, Session],
) -> None:
    """Verify attribute-gated policies and deterministic DENY-overrides conflict handling."""
    client, db_session = policy_client
    _, admin_headers, _ = _setup_user(
        client,
        db_session,
        username="attr_admin",
        email="attr.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    cleared_researcher, cleared_headers, _ = _setup_user(
        client,
        db_session,
        username="cleared_researcher",
        email="cleared.res@university.edu",
        role_name=RoleName.RESEARCHER,
        attributes={"department": "cybersecurity", "clearance": "level_2"},
        admin_headers=admin_headers,
    )
    uncleared_researcher, uncleared_headers, _ = _setup_user(
        client,
        db_session,
        username="uncleared_researcher",
        email="uncleared.res@university.edu",
        role_name=RoleName.RESEARCHER,
        attributes={"department": "biology"},
        admin_headers=admin_headers,
    )

    # Deactivate default POL-LAB-NOTES-WRITE so attribute-scoped policy governs write
    client.post("/api/v1/policies/POL-LAB-NOTES-WRITE/deactivate", headers=admin_headers)

    # Create attribute-scoped PERMIT policy (priority 15)
    create_resp = client.post(
        "/api/v1/policies",
        headers=admin_headers,
        json={
            "policy_id": "POL-LAB-NOTES-WRITE-CYBER",
            "policy_name": "Cybersecurity Lab Notes Write",
            "description": "Requires cybersecurity department and level_2 clearance",
            "subject_conditions": {
                "roles": ["RESEARCHER"],
                "attributes": {"department": "cybersecurity", "clearance": "level_2"},
            },
            "resource": "lab-notes",
            "allowed_actions": ["write"],
            "priority": 15,
            "decision": "PERMIT",
        },
    )
    assert create_resp.status_code == 201

    # Cleared researcher permitted and POL-LAB-NOTES-WRITE-CYBER recorded
    write_ok = client.post(
        "/api/v1/resources/lab-notes",
        headers=cleared_headers,
        json={"title": "Cyber Note", "content_body": "Allowed by attribute condition"},
    )
    assert write_ok.status_code == 201
    assert write_ok.json()["policy_id"] == "POL-LAB-NOTES-WRITE-CYBER"

    # Researcher without matching attributes denied
    write_denied = client.post(
        "/api/v1/resources/lab-notes",
        headers=uncleared_headers,
        json={"title": "Bio Note", "content_body": "Should be denied"},
    )
    assert write_denied.status_code == 403
    assert write_denied.json()["details"]["policy_id"] == "POL-DEFAULT-DENY"

    # Add conflicting lower-priority-number (priority=5) PERMIT and higher-number (500) DENY
    client.post(
        "/api/v1/policies",
        headers=admin_headers,
        json={
            "policy_id": "POL-LAB-NOTES-WRITE-FASTALLOW",
            "policy_name": "High Priority Allow",
            "description": "Conflicting permit policy",
            "subject_conditions": {"roles": ["RESEARCHER"], "attributes": {}},
            "resource": "lab-notes",
            "allowed_actions": ["write"],
            "priority": 5,
            "decision": "PERMIT",
        },
    )
    client.post(
        "/api/v1/policies",
        headers=admin_headers,
        json={
            "policy_id": "POL-LAB-NOTES-WRITE-FREEZE",
            "policy_name": "Emergency Write Freeze",
            "description": "Conflicting explicit deny overrides permit deterministically",
            "subject_conditions": {"roles": ["RESEARCHER"], "attributes": {}},
            "resource": "lab-notes",
            "allowed_actions": ["write"],
            "priority": 500,
            "decision": "DENY",
        },
    )

    # Explicit DENY wins deterministically over priority=5 and priority=15 PERMIT rules
    conflict_resp = client.post(
        "/api/v1/resources/lab-notes",
        headers=cleared_headers,
        json={"title": "Frozen Note", "content_body": "Blocked by DENY override"},
    )
    assert conflict_resp.status_code == 403
    assert conflict_resp.json()["details"]["policy_id"] == "POL-LAB-NOTES-WRITE-FREEZE"
    assert conflict_resp.json()["details"]["reason_code"] == "EXPLICIT_POLICY_DENY"

    # Update policy partially and verify DecisionLog recorded exact policy IDs
    upd_resp = client.patch(
        "/api/v1/policies/POL-LAB-NOTES-WRITE-FREEZE",
        headers=admin_headers,
        json={"description": "Updated freeze note", "risk_threshold": 20},
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["version"] == 2

    # Invalid partial update (risk_threshold > existing deny_risk_threshold=70) rejected
    bad_upd = client.patch(
        "/api/v1/policies/POL-LAB-NOTES-WRITE-FREEZE",
        headers=admin_headers,
        json={"risk_threshold": 95},
    )
    assert bad_upd.status_code == 422

    recorded_policies = list(
        db_session.scalars(
            select(DecisionLog.policy_id)
            .where(DecisionLog.user_id == cleared_researcher.id)
            .order_by(DecisionLog.evaluated_at.asc())
        )
    )
    assert recorded_policies == ["POL-LAB-NOTES-WRITE-CYBER", "POL-LAB-NOTES-WRITE-FREEZE"]

    uncleared_log = db_session.scalar(
        select(DecisionLog).where(DecisionLog.user_id == uncleared_researcher.id)
    )
    assert uncleared_log is not None
    assert uncleared_log.policy_id == "POL-DEFAULT-DENY"

    # Confirm AccessPolicy rows reflect updated_at & created_by
    freeze_row = db_session.scalar(
        select(AccessPolicy).where(AccessPolicy.policy_id == "POL-LAB-NOTES-WRITE-FREEZE")
    )
    assert freeze_row is not None
    assert isinstance(freeze_row.created_by, uuid.UUID)
    assert freeze_row.updated_at is not None
