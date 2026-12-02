"""Automated tests for device registration, ownership isolation, and simulated posture."""

import secrets
import uuid
from collections.abc import Generator

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.devices.models import Device, DevicePostureHistory
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.schemas.devices import ComplianceStatus, RegistrationStatus


@pytest.fixture()
def device_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session], None, None]:
    """Provide a TestClient with isolated PostgreSQL session for device tests."""
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "50")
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
            yield test_client, db_session
    finally:
        app.dependency_overrides.clear()
        db_session.close()
        transaction.rollback()
        connection.close()


def _create_user_and_login(
    client: TestClient,
    db_session: Session,
    *,
    username: str,
    email: str,
    role_name: RoleName,
) -> tuple[User, dict[str, str]]:
    password = "Device-Test-Password-2026!"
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

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    return user, {"Authorization": f"Bearer {token}"}


def test_device_endpoints_require_authentication(
    device_client: tuple[TestClient, Session],
) -> None:
    """Verify unauthenticated callers cannot register, list, or update devices."""
    client, _ = device_client
    fake_id = uuid.uuid4()

    assert (
        client.post(
            "/api/v1/devices/register",
            json={"device_name": "Rogue Laptop", "operating_system": "Linux"},
        ).status_code
        == 401
    )
    assert client.get("/api/v1/devices").status_code == 401
    assert client.get("/api/v1/devices/all").status_code == 401
    assert (
        client.patch(
            f"/api/v1/devices/{fake_id}/posture",
            json={"compliance_status": "COMPLIANT"},
        ).status_code
        == 401
    )


def test_device_registration_ignores_client_posture_and_binds_owner(
    device_client: tuple[TestClient, Session],
) -> None:
    """Verify registration enforces server owner_id, defaults compliance to UNKNOWN, and audits."""
    client, db_session = device_client
    alice, alice_headers = _create_user_and_login(
        client,
        db_session,
        username="alice_dev",
        email="alice.dev@university.edu",
        role_name=RoleName.RESEARCHER,
    )
    spoofed_owner = str(uuid.uuid4())

    resp = client.post(
        "/api/v1/devices/register",
        headers=alice_headers,
        json={
            "device_name": "Lab-MacBook-Pro",
            "operating_system": "macOS 15",
            "owner_id": spoofed_owner,
            "compliance_status": "COMPLIANT",
            "registration_status": "UNREGISTERED",
        },
    )

    assert resp.status_code == 201
    data = resp.json()
    assert data["owner_id"] == str(alice.id)
    assert data["owner_id"] != spoofed_owner
    assert data["registration_status"] == RegistrationStatus.REGISTERED.value
    assert data["compliance_status"] == ComplianceStatus.UNKNOWN.value
    assert data["is_simulated"] is True
    assert data["last_assessed_at"] is None
    assert data["created_at"] is not None

    device_id = uuid.UUID(data["id"])
    history = list(
        db_session.scalars(
            select(DevicePostureHistory).where(DevicePostureHistory.device_id == device_id)
        )
    )
    assert len(history) == 1
    assert history[0].new_registration_status == RegistrationStatus.REGISTERED.value
    assert history[0].new_compliance_status == ComplianceStatus.UNKNOWN.value

    audit = db_session.scalar(
        select(AuditEvent).where(
            AuditEvent.event_type == "DEVICE_REGISTERED",
            AuditEvent.resource_id == str(device_id),
        )
    )
    assert audit is not None
    assert audit.actor_user_id == alice.id
    assert audit.decision == "PERMIT"


def test_device_ownership_isolation_and_admin_all_view(
    device_client: tuple[TestClient, Session],
) -> None:
    """Verify users see only their own devices while ADMIN can view all devices."""
    client, db_session = device_client
    _, alice_headers = _create_user_and_login(
        client,
        db_session,
        username="alice_owner",
        email="alice.owner@university.edu",
        role_name=RoleName.RESEARCHER,
    )
    _, bob_headers = _create_user_and_login(
        client,
        db_session,
        username="bob_owner",
        email="bob.owner@university.edu",
        role_name=RoleName.STUDENT,
    )
    _, admin_headers = _create_user_and_login(
        client,
        db_session,
        username="admin_viewer",
        email="admin.viewer@university.edu",
        role_name=RoleName.ADMIN,
    )

    alice_dev = client.post(
        "/api/v1/devices/register",
        headers=alice_headers,
        json={"device_name": "Alice-Laptop", "operating_system": "Ubuntu 24.04"},
    ).json()
    bob_dev = client.post(
        "/api/v1/devices/register",
        headers=bob_headers,
        json={"device_name": "Bob-Laptop", "operating_system": "Windows 11"},
    ).json()

    # Each user sees only their own device
    alice_list = client.get("/api/v1/devices", headers=alice_headers).json()
    bob_list = client.get("/api/v1/devices", headers=bob_headers).json()
    assert [d["id"] for d in alice_list] == [alice_dev["id"]]
    assert [d["id"] for d in bob_list] == [bob_dev["id"]]

    # Cross-user access denied
    assert client.get(f"/api/v1/devices/{alice_dev['id']}", headers=bob_headers).status_code == 403
    assert (
        client.get(f"/api/v1/devices/{alice_dev['id']}/history", headers=bob_headers).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/devices/{alice_dev['id']}/unregister", headers=bob_headers
        ).status_code
        == 403
    )

    # Non-admin blocked from /devices/all
    assert client.get("/api/v1/devices/all", headers=alice_headers).status_code == 403

    # Admin sees all devices
    all_resp = client.get("/api/v1/devices/all", headers=admin_headers)
    assert all_resp.status_code == 200
    all_ids = {d["id"] for d in all_resp.json()}
    assert {alice_dev["id"], bob_dev["id"]}.issubset(all_ids)


def test_unauthorized_posture_change_rejected_and_audited(
    device_client: tuple[TestClient, Session],
) -> None:
    """Verify non-admin cannot alter simulated compliance even on their own device."""
    client, db_session = device_client
    student, student_headers = _create_user_and_login(
        client,
        db_session,
        username="student_self_promote",
        email="student.self@university.edu",
        role_name=RoleName.STUDENT,
    )

    device = client.post(
        "/api/v1/devices/register",
        headers=student_headers,
        json={"device_name": "Student-Device", "operating_system": "Fedora 41"},
    ).json()
    device_id = uuid.UUID(device["id"])

    resp = client.patch(
        f"/api/v1/devices/{device_id}/posture",
        headers=student_headers,
        json={"compliance_status": "COMPLIANT", "reason": "Self-asserted compliance"},
    )
    assert resp.status_code == 403

    db_device = db_session.get(Device, device_id)
    assert db_device is not None
    assert db_device.compliance_status == ComplianceStatus.UNKNOWN.value

    denied_audit = db_session.scalar(
        select(AuditEvent).where(
            AuditEvent.event_type == "DEVICE_POSTURE_UPDATE_DENIED",
            AuditEvent.resource_id == str(device_id),
        )
    )
    assert denied_audit is not None
    assert denied_audit.actor_user_id == student.id
    assert denied_audit.decision == "DENY"


def test_admin_simulated_compliance_transitions_and_unregister(
    device_client: tuple[TestClient, Session],
) -> None:
    """Verify ADMIN compliance transitions and unregister record history and audit events."""
    client, db_session = device_client
    _, researcher_headers = _create_user_and_login(
        client,
        db_session,
        username="researcher_posture",
        email="researcher.posture@university.edu",
        role_name=RoleName.RESEARCHER,
    )
    admin, admin_headers = _create_user_and_login(
        client,
        db_session,
        username="admin_posture",
        email="admin.posture@university.edu",
        role_name=RoleName.ADMIN,
    )

    device = client.post(
        "/api/v1/devices/register",
        headers=researcher_headers,
        json={"device_name": "Research-Workstation", "operating_system": "macOS 15"},
    ).json()
    device_id = device["id"]

    # Transition 1: UNKNOWN -> COMPLIANT
    r1 = client.patch(
        f"/api/v1/devices/{device_id}/posture",
        headers=admin_headers,
        json={"compliance_status": "COMPLIANT", "reason": "Lab baseline satisfied"},
    )
    assert r1.status_code == 200
    assert r1.json()["compliance_status"] == ComplianceStatus.COMPLIANT.value
    assert r1.json()["last_assessed_at"] is not None

    # Transition 2: COMPLIANT -> NON_COMPLIANT
    r2 = client.patch(
        f"/api/v1/devices/{device_id}/posture",
        headers=admin_headers,
        json={"compliance_status": "NON_COMPLIANT", "reason": "Simulated missing patch"},
    )
    assert r2.status_code == 200
    assert r2.json()["compliance_status"] == ComplianceStatus.NON_COMPLIANT.value

    # Transition 3: Unregister device -> UNREGISTERED + UNKNOWN
    r3 = client.post(
        f"/api/v1/devices/{device_id}/unregister",
        headers=researcher_headers,
    )
    assert r3.status_code == 200
    assert r3.json()["registration_status"] == RegistrationStatus.UNREGISTERED.value
    assert r3.json()["compliance_status"] == ComplianceStatus.UNKNOWN.value

    # Check complete status history (initial + compliant + non_compliant + unregister)
    history_resp = client.get(
        f"/api/v1/devices/{device_id}/history",
        headers=admin_headers,
    )
    assert history_resp.status_code == 200
    history = history_resp.json()
    assert len(history) == 4
    assert [item["new_compliance_status"] for item in history] == [
        ComplianceStatus.UNKNOWN.value,
        ComplianceStatus.NON_COMPLIANT.value,
        ComplianceStatus.COMPLIANT.value,
        ComplianceStatus.UNKNOWN.value,
    ]

    # Check audit events generated for every posture update
    audit_events = list(
        db_session.scalars(
            select(AuditEvent)
            .where(AuditEvent.resource_id == device_id)
            .order_by(AuditEvent.occurred_at.asc())
        )
    )
    assert [e.event_type for e in audit_events] == [
        "DEVICE_REGISTERED",
        "DEVICE_POSTURE_UPDATED",
        "DEVICE_POSTURE_UPDATED",
        "DEVICE_UNREGISTERED",
    ]
    assert audit_events[1].actor_user_id == admin.id
    assert audit_events[2].details["previous_compliance_status"] == "COMPLIANT"
    assert audit_events[2].details["new_compliance_status"] == "NON_COMPLIANT"
