"""Integration tests for Policy Enforcement Point (PEP) and bypass prevention."""

import secrets
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import jwt
import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.models import AuditEvent, DecisionLog
from app.authentication.models import UserSession
from app.authentication.password import hash_password
from app.authentication.service import AuthenticatedPrincipal
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.mfa_policy import ResourceSensitivity
from app.resources.models import ProtectedResourceItem
from app.resources.service import (
    create_protected_item,
    delete_protected_item,
    get_protected_item_for_download,
    list_protected_items,
)
from app.schemas.resources import ResourceItemCreate
from app.schemas.zero_trust import DecisionOutcome
from app.zero_trust import pep as pep_module
from app.zero_trust.pep import mint_pep_assertion


@pytest.fixture()
def pep_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session], None, None]:
    """Provide an isolated FastAPI + PostgreSQL TestClient for PEP integration tests."""
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("PEP_INTERNAL_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "100")
    get_settings.cache_clear()

    # Keep time-window check deterministic regardless of CI wall-clock hour
    # (window enforcement itself is thoroughly unit-tested in test_pdp.py).
    monkeypatch.setattr("app.zero_trust.pdp._is_within_utc_window", lambda _ts, _w: True)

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


def _create_user_login_and_device(
    client: TestClient,
    db_session: Session,
    *,
    username: str,
    email: str,
    role_name: RoleName,
    admin_headers: dict[str, str] | None = None,
    make_compliant: bool = True,
    enroll_mfa: bool = False,
) -> tuple[User, dict[str, str], str, str | None]:
    password = "PEP-Integration-Pass-2026!"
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
    auth_headers = {"Authorization": f"Bearer {login_data['access_token']}"}

    device = client.post(
        "/api/v1/devices/register",
        headers=auth_headers,
        json={"device_name": f"{username}-laptop", "operating_system": "macOS 15"},
    ).json()
    device_id = device["id"]

    if make_compliant:
        elevated_headers = admin_headers or auth_headers
        patch_resp = client.patch(
            f"/api/v1/devices/{device_id}/posture",
            headers=elevated_headers,
            json={"compliance_status": "COMPLIANT", "reason": "Lab baseline verified"},
        )
        assert patch_resp.status_code == 200

    totp_secret: str | None = None
    if enroll_mfa:
        totp_secret = client.post("/api/v1/auth/mfa/enroll", headers=auth_headers).json()["secret"]
        otp = pyotp.TOTP(totp_secret).now()
        enable_resp = client.post(
            "/api/v1/auth/mfa/enable",
            headers=auth_headers,
            json={"otp_code": otp},
        )
        assert enable_resp.status_code == 200

    headers = {
        **auth_headers,
        "X-Device-ID": device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }
    return user, headers, device_id, totp_secret


def _collect_api_routes(routes, prefix: str = "") -> list[tuple[str, APIRoute]]:
    collected: list[tuple[str, APIRoute]] = []
    for route in routes:
        if hasattr(route, "original_router"):
            ctx_prefix = getattr(getattr(route, "include_context", None), "prefix", "") or ""
            collected.extend(_collect_api_routes(route.original_router.routes, prefix + ctx_prefix))
        elif isinstance(route, APIRoute):
            collected.append((f"{prefix}{route.path}", route))
    return collected


def test_every_protected_resource_route_attaches_pep_dependency() -> None:
    """Verify every /api/v1/resources route enforces PEP without unprotected gaps."""
    app = create_app()
    resource_routes = [
        (full_path, route)
        for full_path, route in _collect_api_routes(app.routes)
        if full_path.startswith("/api/v1/resources")
    ]
    assert len(resource_routes) == 6

    for full_path, route in resource_routes:
        dep_names = [
            getattr(dep.call, "__name__", "")
            for dep in route.dependant.dependencies
        ]
        assert "_pep_dependency" in dep_names, f"Route {full_path} missing PEP enforcement!"


def test_pep_permit_flow_dataset_upload_read_download_and_audit(
    pep_client: tuple[TestClient, Session],
) -> None:
    """Verify PEP permits compliant MFA-verified researcher and logs decisions."""
    client, db_session = pep_client
    _, admin_headers, _, _ = _create_user_login_and_device(
        client,
        db_session,
        username="pep_admin",
        email="pep.admin@university.edu",
        role_name=RoleName.ADMIN,
        make_compliant=True,
        enroll_mfa=True,
    )
    researcher, res_headers, res_device_id, _ = _create_user_login_and_device(
        client,
        db_session,
        username="pep_researcher",
        email="pep.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
        make_compliant=True,
        enroll_mfa=True,
    )

    upload_resp = client.post(
        "/api/v1/resources/datasets",
        headers=res_headers,
        json={
            "title": "Zero Trust Telemetry Sample",
            "content_body": "CONFIDENTIAL_DATASET_PAYLOAD_2026",
            "file_name": "telemetry_sample.csv",
        },
    )
    assert upload_resp.status_code == 201
    dataset = upload_resp.json()
    assert dataset["decision_id"] is not None
    assert dataset["policy_id"] == "POL-DATASETS-UPLOAD"

    read_resp = client.get("/api/v1/resources/datasets", headers=res_headers)
    assert read_resp.status_code == 200
    assert len(read_resp.json()) == 1

    download_resp = client.get(
        f"/api/v1/resources/datasets/{dataset['id']}/download",
        headers=res_headers,
    )
    assert download_resp.status_code == 200
    assert download_resp.text == "CONFIDENTIAL_DATASET_PAYLOAD_2026"
    assert "X-Decision-ID" in download_resp.headers

    decisions = list(
        db_session.scalars(
            select(DecisionLog).where(DecisionLog.user_id == researcher.id)
        )
    )
    assert len(decisions) == 3
    assert all(d.outcome == DecisionOutcome.PERMIT.value for d in decisions)
    assert all(str(d.device_id) == res_device_id for d in decisions)

    audit_decisions = list(
        db_session.scalars(
            select(AuditEvent).where(
                AuditEvent.event_type == "ZERO_TRUST_ACCESS_DECISION",
                AuditEvent.actor_user_id == researcher.id,
            )
        )
    )
    assert len(audit_decisions) == 3


def test_pep_deny_least_privilege_spoofed_headers_and_mid_session_posture_drop(
    pep_client: tuple[TestClient, Session],
) -> None:
    """Verify PEP blocks insufficient privileges, ignores client headers, and enforces posture."""
    client, db_session = pep_client
    _, admin_headers, _, _ = _create_user_login_and_device(
        client,
        db_session,
        username="posture_admin",
        email="posture.admin@university.edu",
        role_name=RoleName.ADMIN,
        make_compliant=True,
        enroll_mfa=True,
    )
    student, student_headers, _, _ = _create_user_login_and_device(
        client,
        db_session,
        username="pep_student",
        email="pep.student@university.edu",
        role_name=RoleName.STUDENT,
        admin_headers=admin_headers,
        make_compliant=True,
        enroll_mfa=False,
    )
    _, res_headers, res_device_id, _ = _create_user_login_and_device(
        client,
        db_session,
        username="res_posture_drop",
        email="res.drop@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
        make_compliant=True,
        enroll_mfa=True,
    )

    # Seed confidential dataset
    client.post(
        "/api/v1/resources/datasets",
        headers=res_headers,
        json={
            "title": "Restricted Lab Data",
            "content_body": "TOP_SECRET_CONFIDENTIAL_STRING",
            "file_name": "secret.txt",
        },
    )

    # Student can read lab notes
    assert client.get("/api/v1/resources/lab-notes", headers=student_headers).status_code == 200

    # Student attempting confidential dataset even with spoofed headers is denied without content
    denied_resp = client.get(
        "/api/v1/resources/datasets",
        headers={
            **student_headers,
            "X-User-Role": "ADMIN",
            "X-Risk-Score": "0",
            "X-Authorized": "true",
        },
    )
    assert denied_resp.status_code == 403
    assert denied_resp.json()["error_code"] == "ACCESS_DENIED"
    assert denied_resp.json()["details"]["reason_code"] == "INSUFFICIENT_PERMISSION"
    assert "TOP_SECRET_CONFIDENTIAL_STRING" not in denied_resp.text

    # Researcher loses compliance mid-session -> next request with same valid JWT is denied
    client.patch(
        f"/api/v1/devices/{res_device_id}/posture",
        headers=admin_headers,
        json={"compliance_status": "NON_COMPLIANT", "reason": "Simulated endpoint drift"},
    )
    blocked_after_drift = client.get("/api/v1/resources/datasets", headers=res_headers)
    assert blocked_after_drift.status_code == 403
    assert blocked_after_drift.json()["details"]["reason_code"] == "DEVICE_NON_COMPLIANT"
    assert "TOP_SECRET_CONFIDENTIAL_STRING" not in blocked_after_drift.text

    # Student denial logged
    student_denial = db_session.scalar(
        select(DecisionLog).where(
            DecisionLog.user_id == student.id,
            DecisionLog.outcome == DecisionOutcome.DENY.value,
        )
    )
    assert student_denial is not None


def test_pep_step_up_blocks_content_and_reevaluates_after_mfa_verification(
    pep_client: tuple[TestClient, Session],
) -> None:
    """Verify STEP_UP withholds protected content and permits after /auth/mfa/verify."""
    client, db_session = pep_client
    _, admin_headers, _, _ = _create_user_login_and_device(
        client,
        db_session,
        username="stepup_admin",
        email="stepup.admin@university.edu",
        role_name=RoleName.ADMIN,
        make_compliant=True,
        enroll_mfa=True,
    )
    researcher, first_headers, res_device_id, totp_secret = _create_user_login_and_device(
        client,
        db_session,
        username="stepup_researcher",
        email="stepup.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
        make_compliant=True,
        enroll_mfa=False,
    )
    totp_secret = client.post("/api/v1/auth/mfa/enroll", headers=first_headers).json()["secret"]
    past_enroll_time = datetime.now(UTC) - timedelta(seconds=60)
    past_otp = pyotp.TOTP(totp_secret).at(past_enroll_time)
    with pytest.MonkeyPatch.context() as m:
        m.setattr(
            "app.authentication.mfa.datetime",
            type("_PastClock", (), {"now": staticmethod(lambda tz=None: past_enroll_time)}),
        )
        assert (
            client.post(
                "/api/v1/auth/mfa/enable",
                headers=first_headers,
                json={"otp_code": past_otp},
            ).status_code
            == 200
        )

    # Upload dataset in verified session 1
    client.post(
        "/api/v1/resources/datasets",
        headers=first_headers,
        json={
            "title": "MFA Gated Dataset",
            "content_body": "CONFIDENTIAL_STEPUP_PAYLOAD",
            "file_name": "gated.csv",
        },
    )

    # Fresh login session 2 (MFA enrolled but not verified on this new session)
    login_two = client.post(
        "/api/v1/auth/login",
        json={"username": "stepup_researcher", "password": "PEP-Integration-Pass-2026!"},
    ).json()
    session2_headers = {
        "Authorization": f"Bearer {login_two['access_token']}",
        "X-Device-ID": res_device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }

    # Attempt access -> STEP_UP (content withheld!)
    step_up_resp = client.get("/api/v1/resources/datasets", headers=session2_headers)
    assert step_up_resp.status_code == 403
    step_up_body = step_up_resp.json()
    assert step_up_body["error_code"] == "STEP_UP_REQUIRED"
    assert step_up_body["details"]["outcome"] == "STEP_UP"
    assert "CONFIDENTIAL_STEPUP_PAYLOAD" not in step_up_resp.text

    # Complete TOTP MFA step-up at current UTC time
    current_otp = pyotp.TOTP(totp_secret).now()
    mfa_ok = client.post(
        "/api/v1/auth/mfa/verify",
        headers=session2_headers,
        json={"otp_code": current_otp},
    )
    assert mfa_ok.status_code == 200

    # Re-evaluate via PEP -> now PERMIT and returns protected data
    permitted = client.get("/api/v1/resources/datasets", headers=session2_headers)
    assert permitted.status_code == 200
    assert permitted.json()[0]["content_body"] == "CONFIDENTIAL_STEPUP_PAYLOAD"

    # Verify both STEP_UP and PERMIT recorded for researcher
    outcomes = list(
        db_session.scalars(
            select(DecisionLog.outcome)
            .where(
                DecisionLog.user_id == researcher.id,
                DecisionLog.session_id == uuid.UUID(login_two["session_id"]),
            )
            .order_by(DecisionLog.evaluated_at.asc())
        )
    )
    assert outcomes == [DecisionOutcome.STEP_UP.value, DecisionOutcome.PERMIT.value]


def test_pep_fails_closed_on_pdp_exception(
    pep_client: tuple[TestClient, Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify PEP fails closed and records DENY if PDP raises an unexpected error."""
    client, db_session = pep_client
    _, headers, _, _ = _create_user_login_and_device(
        client,
        db_session,
        username="pdp_crash_student",
        email="crash.student@university.edu",
        role_name=RoleName.STUDENT,
        make_compliant=False,
    )

    def _broken_pdp(*_args, **_kwargs):
        raise RuntimeError("Simulated PDP failure")

    monkeypatch.setattr(pep_module, "evaluate_policy", _broken_pdp)

    resp = client.get("/api/v1/resources/lab-notes", headers=headers)
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "ACCESS_DENIED"
    assert resp.json()["details"]["reason_code"] == "PEP_PDP_EVALUATION_ERROR"


def test_protected_resources_and_files_cannot_bypass_pep(
    pep_client: tuple[TestClient, Session],
) -> None:
    """Verify direct resource/service/file access without valid PEP grant is rejected."""
    client, db_session = pep_client
    user, headers, _, _ = _create_user_login_and_device(
        client,
        db_session,
        username="bypass_tester",
        email="bypass.tester@university.edu",
        role_name=RoleName.ADMIN,
        make_compliant=True,
        enroll_mfa=True,
    )

    # Create a dataset through PEP first
    created = client.post(
        "/api/v1/resources/datasets",
        headers=headers,
        json={
            "title": "Bypass Test File",
            "content_body": "PROTECTED_FILE_CONTENT_NO_BYPASS",
            "file_name": "no_bypass.csv",
        },
    ).json()
    item_id = uuid.UUID(created["id"])

    # 1. Direct static/filesystem-like routes do not exist
    assert client.get("/protected_resources/no_bypass.csv").status_code == 404
    assert client.get("/static/no_bypass.csv").status_code == 404
    assert client.get(f"/resources/datasets/{item_id}/download").status_code == 404

    # 2. Direct service call without PEP assertion fails closed
    with pytest.raises(AppException) as exc_none:
        list_protected_items(db_session, resource_category="research-datasets", pep_assertion=None)
    assert exc_none.value.error_code == "PEP_BYPASS_REJECTED"

    with pytest.raises(AppException) as exc_dl:
        get_protected_item_for_download(
            db_session,
            item_id=item_id,
            resource_category="research-datasets",
            pep_assertion=None,
        )
    assert exc_dl.value.error_code == "PEP_BYPASS_REJECTED"

    # 3. Presenting a client login JWT instead of an internal PEP assertion is rejected
    client_jwt = headers["Authorization"].removeprefix("Bearer ")
    with pytest.raises(AppException) as exc_wrong_tok:
        list_protected_items(
            db_session,
            resource_category="research-datasets",
            pep_assertion=client_jwt,
        )
    assert exc_wrong_tok.value.error_code == "PEP_BYPASS_REJECTED"

    # 4. Forged assertion signed with wrong secret is rejected
    forged_assertion = jwt.encode(
        {
            "iss": "ztna-pep",
            "aud": "ztna-resource-service",
            "sub": str(user.id),
            "sid": str(uuid.uuid4()),
            "did": str(uuid.uuid4()),
            "res": "research-datasets",
            "act": "read",
            "typ": "pep_grant",
            "jti": str(uuid.uuid4()),
            "exp": int((datetime.now(UTC) + timedelta(seconds=30)).timestamp()),
        },
        "wrong-attacker-signing-secret-1234567890",
        algorithm="HS256",
    )
    with pytest.raises(AppException) as exc_forged:
        create_protected_item(
            db_session,
            resource_category="research-datasets",
            action="upload",
            sensitivity=ResourceSensitivity.CONFIDENTIAL,
            payload=ResourceItemCreate(title="Injected", content_body="x"),
            actor_user_id=user.id,
            pep_assertion=forged_assertion,
        )
    assert exc_forged.value.error_code == "PEP_BYPASS_REJECTED"

    # 5. Valid PEP assertion scoped to lab-notes:read cannot be reused for datasets:delete
    lab_read_decision = pep_module._build_fail_closed_decision(
        resource_id="lab-notes", action="read", reason_code="TEST"
    )
    dummy_session = UserSession(
        id=uuid.uuid4(),
        user_id=user.id,
        token_jti="dummy",
        issued_at=datetime.now(UTC),
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    principal = AuthenticatedPrincipal(
        user=user,
        session=dummy_session,
        role_name=RoleName.ADMIN.value,
        permissions=[],
    )
    scoped_assertion = mint_pep_assertion(
        decision=lab_read_decision,
        principal=principal,
        resource_id="lab-notes",
        action="read",
    )
    with pytest.raises(AppException) as exc_scope:
        delete_protected_item(
            db_session,
            item_id=item_id,
            resource_category="research-datasets",
            pep_assertion=scoped_assertion,
        )
    assert exc_scope.value.error_code == "PEP_BYPASS_REJECTED"
    assert db_session.get(ProtectedResourceItem, item_id) is not None
