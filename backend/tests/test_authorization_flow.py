"""End-to-end integration tests for the unified 9-step Zero Trust authorization flow."""

import secrets
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.requests import Request

from app.audit.models import DecisionLog
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.seed import seed_default_policies
from app.resources import router as resources_router_module
from app.schemas.zero_trust import DecisionOutcome
from app.zero_trust.pipeline import run_authorization_evaluation_flow


@pytest.fixture()
def flow_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session], None, None]:
    """Provide an isolated FastAPI + PostgreSQL session with roles and policies seeded."""
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("PEP_INTERNAL_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "100")
    get_settings.cache_clear()

    monkeypatch.setattr("app.zero_trust.pdp._is_within_utc_window", lambda _ts, _w: True)
    monkeypatch.setattr("app.zero_trust.context._is_within_utc_window", lambda _ts, _w: True)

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


def _provision_and_login(
    client: TestClient,
    db_session: Session,
    *,
    username: str,
    email: str,
    role_name: RoleName,
    admin_headers: dict[str, str] | None = None,
) -> tuple[User, str, str, str]:
    password = "Integrated-Flow-Pass-2026!"
    roles = seed_default_roles_and_permissions(db_session)
    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role_id=roles[role_name].id,
        attributes={"department": "cybersecurity"},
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

    device_id = client.post(
        "/api/v1/devices/register",
        headers=auth_headers,
        json={"device_name": f"{username}-workstation", "operating_system": "macOS 15"},
    ).json()["id"]

    elevated = admin_headers or auth_headers
    assert (
        client.patch(
            f"/api/v1/devices/{device_id}/posture",
            headers=elevated,
            json={"compliance_status": "COMPLIANT", "reason": "Baseline verified"},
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

    return user, token, device_id, secret


def test_unified_9_step_pipeline_produces_explainable_record(
    flow_client: tuple[TestClient, Session],
) -> None:
    """Verify run_authorization_evaluation_flow integrates all 7 modules end-to-end."""
    client, db_session = flow_client
    _, admin_token, _, _ = _provision_and_login(
        client,
        db_session,
        username="flow_admin_1",
        email="flow.admin1@university.edu",
        role_name=RoleName.ADMIN,
    )
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    researcher, res_token, device_id, _ = _provision_and_login(
        client,
        db_session,
        username="flow_researcher_1",
        email="flow.res1@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
    )

    fake_request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/resources/datasets",
            "headers": [
                (b"x-device-id", device_id.encode("latin-1")),
                (b"x-lab-network-zone", b"campus_lan"),
                (b"x-user-role", b"ADMIN"),
            ],
            "client": ("127.0.0.1", 50000),
        }
    )

    daytime_ts = datetime.now(UTC)

    eval_result = run_authorization_evaluation_flow(
        db_session,
        request=fake_request,
        resource_id="research-datasets",
        action="read",
        bearer_token=res_token,
        now=daytime_ts,
    )

    assert eval_result.principal.user.id == researcher.id
    assert eval_result.principal.role_name == RoleName.RESEARCHER.value
    assert eval_result.matched_policy_ids == ["POL-DATASETS-READ"]
    assert eval_result.decision.outcome == DecisionOutcome.PERMIT
    assert eval_result.decision.policy_id == "POL-DATASETS-READ"
    # Client tried spoofing X-User-Role=ADMIN -> flagged in anomaly risk + ignored
    assert eval_result.decision.evaluated_inputs["subject"]["trusted_role"] == "RESEARCHER"
    assert eval_result.decision.evaluated_inputs["subject"]["client_role_ignored"] is True
    assert "risk_assessment" in eval_result.decision.evaluated_inputs["extra_metadata"]
    assert "context_evaluation" in eval_result.decision.evaluated_inputs["extra_metadata"]

    # Confirm persisted DecisionLog matches
    saved = db_session.get(DecisionLog, eval_result.decision.decision_id)
    assert saved is not None
    assert saved.policy_id == "POL-DATASETS-READ"
    assert saved.outcome == DecisionOutcome.PERMIT.value
    assert res_token not in str(saved.evaluated_inputs)


def test_resource_handler_never_runs_before_authorization_completes(
    flow_client: tuple[TestClient, Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify resource handlers do not execute on DENY/STEP_UP and run only after DecisionLog."""
    client, db_session = flow_client
    _, admin_token, _, _ = _provision_and_login(
        client,
        db_session,
        username="order_admin",
        email="order.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    student, student_token, student_device_id, _ = _provision_and_login(
        client,
        db_session,
        username="order_student",
        email="order.student@university.edu",
        role_name=RoleName.STUDENT,
        admin_headers=admin_headers,
    )

    handler_called_with_saved_decision: list[bool] = []
    original_list = resources_router_module.list_protected_items

    def _spied_list(db, *, resource_category: str, pep_assertion: str | None):
        # At the moment the resource handler runs, DecisionLog MUST already be saved
        count = len(
            list(
                db.scalars(
                    select(DecisionLog).where(
                        DecisionLog.user_id == student.id,
                        DecisionLog.resource_id == resource_category,
                    )
                )
            )
        )
        handler_called_with_saved_decision.append(count >= 1)
        return original_list(
            db,
            resource_category=resource_category,
            pep_assertion=pep_assertion,
        )

    monkeypatch.setattr(resources_router_module, "list_protected_items", _spied_list)

    student_headers = {
        "Authorization": f"Bearer {student_token}",
        "X-Device-ID": student_device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }

    # 1. Permitted request runs handler only after DecisionLog exists
    ok_resp = client.get("/api/v1/resources/lab-notes", headers=student_headers)
    assert ok_resp.status_code == 200
    assert handler_called_with_saved_decision == [True]

    # 2. Denied request (student -> datasets) NEVER invokes the resource handler
    handler_called_with_saved_decision.clear()
    denied_resp = client.get("/api/v1/resources/datasets", headers=student_headers)
    assert denied_resp.status_code == 403
    assert handler_called_with_saved_decision == []


def test_continuous_end_to_end_transitions_and_admin_audit_api(
    flow_client: tuple[TestClient, Session],
) -> None:
    """Verify PERMIT -> STEP_UP -> PERMIT -> DENY across one session and inspect audit API."""
    client, db_session = flow_client
    _, admin_token, admin_device_id, _ = _provision_and_login(
        client,
        db_session,
        username="e2e_admin",
        email="e2e.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    admin_headers = {
        "Authorization": f"Bearer {admin_token}",
        "X-Device-ID": admin_device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }
    researcher, _, res_device_id, totp_secret = _provision_and_login(
        client,
        db_session,
        username="e2e_researcher",
        email="e2e.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
    )

    # Start a fresh session for researcher (MFA not yet verified on this session)
    login_data = client.post(
        "/api/v1/auth/login",
        json={"username": "e2e_researcher", "password": "Integrated-Flow-Pass-2026!"},
    ).json()
    res_headers = {
        "Authorization": f"Bearer {login_data['access_token']}",
        "X-Device-ID": res_device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }

    # 1. Low-sensitivity lab-notes: PERMIT without step-up
    assert client.get("/api/v1/resources/lab-notes", headers=res_headers).status_code == 200

    # 2. Confidential datasets before step-up -> STEP_UP
    stepup_resp = client.get("/api/v1/resources/datasets", headers=res_headers)
    assert stepup_resp.status_code == 403
    assert stepup_resp.json()["error_code"] == "STEP_UP_REQUIRED"

    # 3. Complete TOTP MFA step-up -> re-evaluated as PERMIT
    otp_now = pyotp.TOTP(totp_secret).now()
    assert (
        client.post(
            "/api/v1/auth/mfa/verify",
            headers=res_headers,
            json={"otp_code": otp_now},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/resources/datasets",
            headers=res_headers,
            json={
                "title": "Integrated Flow Dataset",
                "content_body": "CONFIDENTIAL_FLOW_DATA",
                "file_name": "flow.csv",
            },
        ).status_code
        == 201
    )

    # 4. Device posture degrades mid-session -> immediately DENY on next request
    assert (
        client.patch(
            f"/api/v1/devices/{res_device_id}/posture",
            headers=admin_headers,
            json={"compliance_status": "NON_COMPLIANT", "reason": "Firewall disabled"},
        ).status_code
        == 200
    )
    posture_deny = client.get("/api/v1/resources/datasets", headers=res_headers)
    assert posture_deny.status_code == 403
    assert posture_deny.json()["details"]["reason_code"] == "DEVICE_NON_COMPLIANT"
    assert "CONFIDENTIAL_FLOW_DATA" not in posture_deny.text

    # 5. Researcher cannot access admin audit endpoints; ADMIN can inspect all decisions
    assert client.get("/api/v1/audit/decisions", headers=res_headers).status_code == 403
    decisions_resp = client.get("/api/v1/audit/decisions", headers=admin_headers)
    assert decisions_resp.status_code == 200
    res_decisions = [
        d for d in decisions_resp.json() if d["user_id"] == str(researcher.id)
    ]
    assert {d["outcome"] for d in res_decisions} == {"PERMIT", "STEP_UP", "DENY"}

    events_resp = client.get(
        "/api/v1/audit/events?event_type=ZERO_TRUST_ACCESS_DECISION",
        headers=admin_headers,
    )
    assert events_resp.status_code == 200
    assert len(events_resp.json()) >= 4

    # 6. Logout revokes session -> subsequent request rejected at Step 2 (401)
    assert client.post("/api/v1/auth/logout", headers=res_headers).status_code == 200
    assert client.get("/api/v1/resources/lab-notes", headers=res_headers).status_code == 401
