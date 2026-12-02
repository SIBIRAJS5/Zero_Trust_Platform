"""Integration tests for continuous, request-level Zero Trust authorization."""

import secrets
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import DecisionLog
from app.authentication.models import UserSession
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.devices.models import Device
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.seed import seed_default_policies
from app.schemas.zero_trust import DecisionOutcome
from app.zero_trust import pipeline as pipeline_module


@pytest.fixture()
def continuous_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session], None, None]:
    """Provide an isolated FastAPI + PostgreSQL session for continuous auth tests."""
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


def _setup_authenticated_user_with_compliant_device(
    client: TestClient,
    db_session: Session,
    *,
    username: str,
    email: str,
    role_name: RoleName,
    admin_headers: dict[str, str] | None = None,
) -> tuple[User, dict[str, str], str, str, str]:
    password = "Continuous-Auth-Pass-2026!"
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

    login_data = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    ).json()
    token = login_data["access_token"]
    session_id = login_data["session_id"]
    auth_headers = {"Authorization": f"Bearer {token}"}

    device_id = client.post(
        "/api/v1/devices/register",
        headers=auth_headers,
        json={"device_name": f"{username}-laptop", "operating_system": "macOS 15"},
    ).json()["id"]

    elevated = admin_headers or auth_headers
    assert (
        client.patch(
            f"/api/v1/devices/{device_id}/posture",
            headers=elevated,
            json={"compliance_status": "COMPLIANT", "reason": "Initial baseline passed"},
        ).status_code
        == 200
    )

    secret = client.post("/api/v1/auth/mfa/enroll", headers=auth_headers).json()["secret"]
    past_t = datetime.now(UTC) - timedelta(seconds=60)
    past_otp = pyotp.TOTP(secret).at(past_t)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(
            "app.authentication.mfa.datetime",
            type("_PastClock", (), {"now": staticmethod(lambda tz=None: past_t)}),
        )
        assert (
            client.post(
                "/api/v1/auth/mfa/enable",
                headers=auth_headers,
                json={"otp_code": past_otp},
            ).status_code
            == 200
        )

    headers = {
        **auth_headers,
        "X-Device-ID": device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }
    return user, headers, device_id, session_id, secret


def test_t1_t2_t3_device_posture_transition_denies_subsequent_resource_request(
    continuous_client: tuple[TestClient, Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Demonstrate T1 (PERMIT) -> T2 (NON_COMPLIANT) -> T3 (PEP invokes PDP -> DENY)."""
    client, db_session = continuous_client
    _, admin_headers, _, _, _ = _setup_authenticated_user_with_compliant_device(
        client,
        db_session,
        username="t123_admin",
        email="t123.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    researcher, user_headers, device_id, session_id, _ = (
        _setup_authenticated_user_with_compliant_device(
            client,
            db_session,
            username="t123_researcher",
            email="t123.researcher@university.edu",
            role_name=RoleName.RESEARCHER,
            admin_headers=admin_headers,
        )
    )

    pdp_call_count = 0
    original_evaluate = pipeline_module.evaluate_policy

    def _counting_pdp(*args, **kwargs):
        nonlocal pdp_call_count
        pdp_call_count += 1
        return original_evaluate(*args, **kwargs)

    monkeypatch.setattr(pipeline_module, "evaluate_policy", _counting_pdp)

    # ------------------------------------------------------------------
    # T1: Authenticated user + compliant device -> Resource A permitted
    # ------------------------------------------------------------------
    t1_upload = client.post(
        "/api/v1/resources/datasets",
        headers=user_headers,
        json={
            "title": "T1 Confidential Dataset",
            "content_body": "CONFIDENTIAL_DATA_AT_T1",
            "file_name": "t1_data.csv",
        },
    )
    assert t1_upload.status_code == 201
    t1_decision_id = t1_upload.json()["decision_id"]

    t1_notes = client.get("/api/v1/resources/lab-notes", headers=user_headers)
    assert t1_notes.status_code == 200
    assert pdp_call_count == 2

    # ------------------------------------------------------------------
    # T2: Administrator updates device posture to NON_COMPLIANT
    # ------------------------------------------------------------------
    t2_patch = client.patch(
        f"/api/v1/devices/{device_id}/posture",
        headers=admin_headers,
        json={"compliance_status": "NON_COMPLIANT", "reason": "T2 endpoint drift detected"},
    )
    assert t2_patch.status_code == 200
    assert t2_patch.json()["compliance_status"] == "NON_COMPLIANT"

    # ------------------------------------------------------------------
    # T3: Same user, same JWT, same session requests protected resource B
    # ------------------------------------------------------------------
    t3_read = client.get("/api/v1/resources/datasets", headers=user_headers)
    assert t3_read.status_code == 403
    t3_body = t3_read.json()
    assert t3_body["error_code"] == "ACCESS_DENIED"
    assert t3_body["details"]["outcome"] == "DENY"
    assert t3_body["details"]["reason_code"] == "DEVICE_NON_COMPLIANT"
    assert t3_body["details"]["decision_id"] != t1_decision_id
    assert "CONFIDENTIAL_DATA_AT_T1" not in t3_read.text
    assert pdp_call_count == 3

    # Verify distinct explainable decision records in PostgreSQL
    decisions = list(
        db_session.scalars(
            select(DecisionLog)
            .where(
                DecisionLog.user_id == researcher.id,
                DecisionLog.session_id == uuid.UUID(session_id),
            )
            .order_by(DecisionLog.evaluated_at.asc())
        )
    )
    assert len(decisions) == 3
    assert [d.outcome for d in decisions] == [
        DecisionOutcome.PERMIT.value,
        DecisionOutcome.PERMIT.value,
        DecisionOutcome.DENY.value,
    ]
    assert decisions[0].evaluated_inputs["device"]["compliance_status"] == "COMPLIANT"
    assert decisions[2].evaluated_inputs["device"]["compliance_status"] == "NON_COMPLIANT"
    assert decisions[2].reason_code == "DEVICE_NON_COMPLIANT"


def test_every_protected_request_produces_fresh_decision_record(
    continuous_client: tuple[TestClient, Session],
) -> None:
    """Verify repeated identical requests still invoke PEP->PDP and log distinct decisions."""
    client, db_session = continuous_client
    _, admin_headers, _, _, _ = _setup_authenticated_user_with_compliant_device(
        client,
        db_session,
        username="repeat_admin",
        email="repeat.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    student, student_headers, _, _, _ = _setup_authenticated_user_with_compliant_device(
        client,
        db_session,
        username="repeat_student",
        email="repeat.student@university.edu",
        role_name=RoleName.STUDENT,
        admin_headers=admin_headers,
    )

    for _ in range(3):
        resp = client.get("/api/v1/resources/lab-notes", headers=student_headers)
        assert resp.status_code == 200

    logs = list(
        db_session.scalars(select(DecisionLog).where(DecisionLog.user_id == student.id))
    )
    assert len(logs) == 3
    assert len({entry.id for entry in logs}) == 3


def test_increased_session_risk_reevaluated_to_step_up_and_deny(
    continuous_client: tuple[TestClient, Session],
) -> None:
    """Verify mid-session risk increases force STEP_UP or DENY on subsequent requests."""
    client, db_session = continuous_client
    _, admin_headers, _, _, _ = _setup_authenticated_user_with_compliant_device(
        client,
        db_session,
        username="risk_admin",
        email="risk.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    researcher, user_headers, _, session_id, _ = _setup_authenticated_user_with_compliant_device(
        client,
        db_session,
        username="risk_researcher",
        email="risk.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
    )

    # T1: Low risk -> PERMIT
    assert client.get("/api/v1/resources/datasets", headers=user_headers).status_code == 200

    # T2: Session risk increases to medium (10 base + 40 adjustment = 50) & MFA invalidated
    med_risk_resp = client.post(
        f"/api/v1/auth/sessions/{session_id}/risk",
        headers=admin_headers,
        json={
            "risk_adjustment": 40,
            "reason": "Anomalous concurrent activity detected",
            "invalidate_mfa": True,
        },
    )
    assert med_risk_resp.status_code == 200

    # T3a: Subsequent request transitions to STEP_UP
    stepup = client.get("/api/v1/resources/datasets", headers=user_headers)
    assert stepup.status_code == 403
    assert stepup.json()["error_code"] == "STEP_UP_REQUIRED"
    assert stepup.json()["details"]["risk_score"] == 50

    # T3b: Risk spikes to high (10 base + 70 adjustment = 80 >= 70 deny threshold)
    client.post(
        f"/api/v1/auth/sessions/{session_id}/risk",
        headers=admin_headers,
        json={
            "risk_adjustment": 70,
            "reason": "Critical credential abuse indicator",
            "invalidate_mfa": True,
        },
    )
    hard_deny = client.get("/api/v1/resources/datasets", headers=user_headers)
    assert hard_deny.status_code == 403
    assert hard_deny.json()["error_code"] == "ACCESS_DENIED"
    assert hard_deny.json()["details"]["reason_code"] == "RISK_SCORE_EXCEEDS_DENY_THRESHOLD"
    assert hard_deny.json()["details"]["risk_score"] == 80

    outcomes = list(
        db_session.scalars(
            select(DecisionLog.outcome)
            .where(DecisionLog.user_id == researcher.id)
            .order_by(DecisionLog.evaluated_at.asc())
        )
    )
    assert outcomes == ["PERMIT", "STEP_UP", "DENY"]


def test_session_revocation_expiry_and_stale_posture_revoke_access(
    continuous_client: tuple[TestClient, Session],
) -> None:
    """Verify revoked session, expired session, and stale posture immediately stop access."""
    client, db_session = continuous_client
    _, admin_headers, _, _, _ = _setup_authenticated_user_with_compliant_device(
        client,
        db_session,
        username="stale_admin",
        email="stale.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    _, user_headers, device_id, session_id, _ = _setup_authenticated_user_with_compliant_device(
        client,
        db_session,
        username="stale_researcher",
        email="stale.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
    )

    # T1: Permitted initially
    assert client.get("/api/v1/resources/lab-notes", headers=user_headers).status_code == 200

    # Stale device assessment (>15 min old) -> denied on next request
    device_row = db_session.get(Device, uuid.UUID(device_id))
    assert device_row is not None
    device_row.last_assessed_at = datetime.now(UTC) - timedelta(minutes=20)
    db_session.commit()

    stale_resp = client.get("/api/v1/resources/lab-notes", headers=user_headers)
    assert stale_resp.status_code == 403
    assert stale_resp.json()["details"]["reason_code"] == "DEVICE_POSTURE_UNSAFE_OR_STALE"

    # Refresh posture -> permitted again, then revoke session -> immediate 401
    client.patch(
        f"/api/v1/devices/{device_id}/posture",
        headers=admin_headers,
        json={"compliance_status": "COMPLIANT", "reason": "Re-assessed"},
    )
    assert client.get("/api/v1/resources/lab-notes", headers=user_headers).status_code == 200

    client.post(
        f"/api/v1/auth/sessions/{session_id}/revoke",
        headers=admin_headers,
        json={"reason": "Continuous containment revocation"},
    )
    assert client.get("/api/v1/resources/lab-notes", headers=user_headers).status_code == 401

    # Fresh login -> expire session server-side -> immediate 401
    login_2 = client.post(
        "/api/v1/auth/login",
        json={"username": "stale_researcher", "password": "Continuous-Auth-Pass-2026!"},
    ).json()
    headers_2 = {
        "Authorization": f"Bearer {login_2['access_token']}",
        "X-Device-ID": device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }
    assert client.get("/api/v1/resources/lab-notes", headers=headers_2).status_code == 200

    sess_2 = db_session.get(UserSession, uuid.UUID(login_2["session_id"]))
    assert sess_2 is not None
    sess_2.expires_at = datetime.now(UTC) - timedelta(seconds=10)
    db_session.commit()

    assert client.get("/api/v1/resources/lab-notes", headers=headers_2).status_code == 401
