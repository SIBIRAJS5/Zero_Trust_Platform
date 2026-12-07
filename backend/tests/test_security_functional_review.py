"""Comprehensive security and functional review suite using Pytest and HTTPX.

Maps 33 security/functional scenarios (ZT-AUTH-001 .. ZT-ENF-033) to Zero Trust
Functional Requirements Z-FR-01 through Z-FR-10 using isolated transactional
PostgreSQL savepoints and ASGI-backed HTTPX clients (zero external/production calls).
"""

import secrets
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import jwt
import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.requests import Request

from app.api.errors import AppException
from app.audit.models import AuditEvent, DecisionLog
from app.authentication.mfa import decrypt_totp_secret
from app.authentication.models import UserMfaCredential, UserSession
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.devices.models import Device
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.mfa_policy import ResourceSensitivity
from app.policies.models import PolicyAuditLog
from app.policies.seed import seed_default_policies
from app.resources import documents_router as documents_router_mod
from app.resources import reports_router as reports_router_mod
from app.resources import router as resources_router_mod
from app.resources import users_router as users_router_mod
from app.resources.documents_service import download_research_document
from app.resources.models import ProtectedResourceItem, ResearchDocument
from app.resources.reports_service import list_admin_reports
from app.resources.service import list_protected_items
from app.resources.storage import write_private_document_bytes
from app.resources.users_service import list_managed_users
from app.schemas.devices import ComplianceStatus, DevicePostureEvaluation, PostureResult
from app.schemas.zero_trust import (
    ContextEvaluationResult,
    ContextSignalStatus,
    DecisionOutcome,
    NetworkZone,
    RiskLevel,
    SessionStatusCategory,
)
from app.zero_trust import pep as pep_module
from app.zero_trust import pipeline as pipeline_module
from app.zero_trust.pep import verify_pep_assertion
from app.zero_trust.risk_engine import RiskScoringConfig, assess_risk, classify_risk_score

TEST_PASSWORD = "Review-Secure-Pass-2026!"


@pytest.fixture()
def review_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> Generator[tuple[httpx.Client, Session, object], None, None]:
    """Provide isolated ASGI HTTPX client + savepoint-rolled-back PostgreSQL session."""
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("PEP_INTERNAL_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "50")
    monkeypatch.setenv("PRIVATE_STORAGE_DIR", str(tmp_path / "private_docs"))
    get_settings.cache_clear()

    # Keep time-window tests deterministic unless a test checks window checks directly.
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
        with TestClient(
            app,
            raise_server_exceptions=False,
            client=("127.0.0.1", 50000),
        ) as http_client:
            assert isinstance(http_client, httpx.Client)
            yield http_client, db_session, app
    finally:
        app.dependency_overrides.clear()
        db_session.close()
        transaction.rollback()
        connection.close()


def _create_user(
    db: Session,
    *,
    role_name: RoleName,
    prefix: str,
    is_active: bool = True,
    attributes: dict | None = None,
) -> tuple[User, str]:
    roles = seed_default_roles_and_permissions(db)
    suffix = uuid.uuid4().hex[:8]
    user = User(
        username=f"{prefix}_{suffix}",
        email=f"{prefix}_{suffix}@ztna.local",
        password_hash=hash_password(TEST_PASSWORD),
        role_id=roles[role_name].id,
        attributes=attributes if attributes is not None else {"department": "cybersecurity"},
        is_active=is_active,
        disabled_at=None if is_active else datetime.now(UTC),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user, TEST_PASSWORD


def _login_bearer(
    client: httpx.Client,
    *,
    username: str,
    password: str = TEST_PASSWORD,
) -> tuple[str, dict[str, str]]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, f"Login failed unexpectedly: {resp.status_code} {resp.text}"
    body = resp.json()
    return body["session_id"], {"Authorization": f"Bearer {body['access_token']}"}


def _enroll_and_verify_mfa(
    client: httpx.Client,
    headers: dict[str, str],
) -> tuple[str, pyotp.TOTP]:
    enroll_resp = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enroll_resp.status_code == 200
    secret = enroll_resp.json()["secret"]
    totp = pyotp.TOTP(secret)
    enable_resp = client.post(
        "/api/v1/auth/mfa/enable",
        headers=headers,
        json={"otp_code": totp.now()},
    )
    assert enable_resp.status_code == 200
    assert enable_resp.json()["verified"] is True
    return secret, totp


def _register_device(
    client: httpx.Client,
    headers: dict[str, str],
    *,
    name: str = "Review-Workstation",
) -> str:
    resp = client.post(
        "/api/v1/devices/register",
        headers=headers,
        json={"device_name": name, "operating_system": "macOS 15.1"},
    )
    assert resp.status_code == 201
    return resp.json()["id"]


def _set_device_compliance(
    client: httpx.Client,
    admin_headers: dict[str, str],
    device_id: str,
    compliance_status: ComplianceStatus,
    *,
    reason: str = "Security review state transition",
    otp_code: str | None = None,
) -> None:
    reauth_payload: dict[str, str] = {"password": TEST_PASSWORD}
    if otp_code is not None:
        reauth_payload["otp_code"] = otp_code
    reauth = client.post(
        "/api/v1/admin/reauthenticate",
        headers=admin_headers,
        json=reauth_payload,
    )
    assert reauth.status_code == 200
    resp = client.patch(
        f"/api/v1/admin/devices/{device_id}/posture",
        headers=admin_headers,
        json={"compliance_status": compliance_status.value, "reason": reason},
    )
    assert resp.status_code == 200


def _seed_sample_research_doc(db: Session, uploader: User) -> ResearchDocument:
    content = b"Zero Trust classified sample payload\n"
    key, digest = write_private_document_bytes(content)
    doc = ResearchDocument(
        title="Security Review Brief",
        description="Sample document for authorization tests",
        original_filename="brief.txt",
        content_type="text/plain",
        size_bytes=len(content),
        sha256_digest=digest,
        sensitivity=ResourceSensitivity.CONFIDENTIAL.value,
        storage_object_key=key,
        uploaded_by_id=uploader.id,
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)
    return doc


def _build_starlette_request(
    *,
    path: str = "/api/v1/resources/lab-notes",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    client_host: str | None = "127.0.0.1",
) -> Request:
    raw_headers = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": raw_headers,
        "client": (client_host, 50000) if client_host else None,
        "query_string": b"",
    }
    return Request(scope)


# ===========================================================================
# AUTHENTICATION (Scenarios 1-7 -> Z-FR-01, Z-FR-02)
# ===========================================================================


def test_zt_auth_001_valid_login(review_env) -> None:
    """[ZT-AUTH-001 | Z-FR-01] Valid credentials create active session, JWT, and audit log."""
    client, db, _app = review_env
    user, password = _create_user(db, role_name=RoleName.STUDENT, prefix="auth001")

    resp = client.post(
        "/api/v1/auth/login",
        json={"username": user.username, "password": password},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["token_type"] == "bearer"
    assert data["access_token"]
    assert data["user"]["username"] == user.username

    me_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {data['access_token']}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["role"] == RoleName.STUDENT.value

    audit = db.scalar(
        select(AuditEvent).where(
            AuditEvent.actor_user_id == user.id,
            AuditEvent.event_type == "AUTH_LOGIN_SUCCEEDED",
        )
    )
    assert audit is not None and audit.decision == "PERMIT"


def test_zt_auth_002_invalid_password(review_env) -> None:
    """[ZT-AUTH-002 | Z-FR-01] Invalid password returns 401 and increments failure counter."""
    client, db, _app = review_env
    user, _ = _create_user(db, role_name=RoleName.STUDENT, prefix="auth002")

    resp = client.post(
        "/api/v1/auth/login",
        json={"username": user.username, "password": "WrongPassword-999!"},
    )
    assert resp.status_code == 401
    assert resp.json()["error_code"] == "AUTHENTICATION_FAILED"

    db.refresh(user)
    assert user.failed_login_attempts == 1

    audit = db.scalar(
        select(AuditEvent).where(
            AuditEvent.actor_user_id == user.id,
            AuditEvent.event_type == "AUTH_LOGIN_FAILED",
            AuditEvent.reason_code == "INVALID_CREDENTIALS",
        )
    )
    assert audit is not None and audit.decision == "DENY"


def test_zt_auth_003_disabled_account(review_env) -> None:
    """[ZT-AUTH-003 | Z-FR-01] Disabled account is blocked both at login and with existing JWT."""
    client, db, _app = review_env
    disabled_user, password = _create_user(
        db, role_name=RoleName.STUDENT, prefix="auth003_off", is_active=False
    )
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": disabled_user.username, "password": password},
    )
    assert login_resp.status_code == 401
    assert login_resp.json()["error_code"] == "AUTHENTICATION_FAILED"

    active_user, active_pw = _create_user(db, role_name=RoleName.STUDENT, prefix="auth003_live")
    _sid, headers = _login_bearer(client, username=active_user.username, password=active_pw)
    active_user.is_active = False
    active_user.disabled_at = datetime.now(UTC)
    db.commit()

    me_after_disable = client.get("/api/v1/auth/me", headers=headers)
    assert me_after_disable.status_code == 401
    assert me_after_disable.json()["error_code"] == "AUTHENTICATION_FAILED"

    audit = db.scalar(
        select(AuditEvent).where(
            AuditEvent.actor_user_id == active_user.id,
            AuditEvent.event_type == "SESSION_ACCOUNT_DISABLED_REJECTED",
        )
    )
    assert audit is not None and audit.decision == "DENY"


def test_zt_auth_004_expired_token(review_env) -> None:
    """[ZT-AUTH-004 | Z-FR-02] Expired JWT signature or expired DB session TTL returns 401."""
    client, db, _app = review_env
    user, password = _create_user(db, role_name=RoleName.STUDENT, prefix="auth004")
    session_id, headers = _login_bearer(client, username=user.username, password=password)

    # Case A: Cryptographically valid JWT whose exp claim is in the past
    settings = get_settings()
    now = datetime.now(UTC)
    expired_jwt = jwt.encode(
        {
            "sub": str(user.id),
            "sid": session_id,
            "jti": "expired-jti",
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "typ": "access",
            "iat": int((now - timedelta(minutes=20)).timestamp()),
            "exp": int((now - timedelta(minutes=5)).timestamp()),
        },
        settings.get_jwt_signing_key(),
        algorithm=settings.jwt_algorithm,
    )
    resp_jwt = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_jwt}"})
    assert resp_jwt.status_code == 401

    # Case B: Unexpired JWT whose server-side DB session has reached expires_at
    db_sess = db.scalar(select(UserSession).where(UserSession.id == uuid.UUID(session_id)))
    assert db_sess is not None
    db_sess.expires_at = datetime.now(UTC) - timedelta(seconds=5)
    db.commit()

    resp_db_ttl = client.get("/api/v1/auth/me", headers=headers)
    assert resp_db_ttl.status_code == 401
    audit = db.scalar(
        select(AuditEvent).where(
            AuditEvent.actor_user_id == user.id,
            AuditEvent.event_type == "SESSION_EXPIRED",
        )
    )
    assert audit is not None and audit.reason_code == "SESSION_TTL_EXPIRED"


def test_zt_auth_005_revoked_session(review_env) -> None:
    """[ZT-AUTH-005 | Z-FR-02] Revoking a session via logout rejects subsequent token reuse."""
    client, db, _app = review_env
    user, password = _create_user(db, role_name=RoleName.STUDENT, prefix="auth005")
    _sid, headers = _login_bearer(client, username=user.username, password=password)

    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200
    logout_resp = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200
    assert logout_resp.json()["is_revoked"] is True

    reused_resp = client.get("/api/v1/auth/me", headers=headers)
    assert reused_resp.status_code == 401
    audit = db.scalar(
        select(AuditEvent).where(
            AuditEvent.actor_user_id == user.id,
            AuditEvent.event_type == "SESSION_REVOKED_REJECTED",
        )
    )
    assert audit is not None and audit.decision == "DENY"


def test_zt_auth_006_invalid_mfa(review_env) -> None:
    """[ZT-AUTH-006 | Z-FR-02] Wrong TOTP code and OTP replay are rejected and audited."""
    client, db, _app = review_env
    user, password = _create_user(db, role_name=RoleName.RESEARCHER, prefix="auth006")
    _sid1, headers1 = _login_bearer(client, username=user.username, password=password)
    secret, _totp = _enroll_and_verify_mfa(client, headers1)

    _sid2, headers2 = _login_bearer(client, username=user.username, password=password)
    bad_resp = client.post(
        "/api/v1/auth/mfa/verify",
        headers=headers2,
        json={"otp_code": "000000"},
    )
    assert bad_resp.status_code == 401
    assert bad_resp.json()["error_code"] == "MFA_VERIFICATION_FAILED"

    # Replaying the already-consumed TOTP code within the same 30s time-step must fail.
    cred = db.scalar(select(UserMfaCredential).where(UserMfaCredential.user_id == user.id))
    assert cred is not None and cred.last_used_time_step is not None
    replayed_code = pyotp.TOTP(decrypt_totp_secret(cred.secret_encrypted)).at(
        cred.last_used_time_step * 30
    )
    replay_resp = client.post(
        "/api/v1/auth/mfa/verify",
        headers=headers2,
        json={"otp_code": replayed_code},
    )
    assert replay_resp.status_code == 401
    assert replay_resp.json()["error_code"] == "MFA_VERIFICATION_FAILED"


def test_zt_auth_007_authentication_rate_limiting(
    review_env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[ZT-AUTH-007 | Z-FR-01] Excessive login attempts trigger HTTP 429 RATE_LIMIT_EXCEEDED."""
    client, db, _app = review_env
    user, _password = _create_user(db, role_name=RoleName.STUDENT, prefix="auth007")
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "3")
    get_settings.cache_clear()

    statuses: list[int] = []
    last_resp: httpx.Response | None = None
    for _ in range(4):
        last_resp = client.post(
            "/api/v1/auth/login",
            json={"username": user.username, "password": "BadPassword-123!"},
        )
        statuses.append(last_resp.status_code)

    assert statuses[:3] == [401, 401, 401]
    assert statuses[3] == 429
    assert last_resp is not None
    assert last_resp.json()["error_code"] == "RATE_LIMIT_EXCEEDED"
    assert int(last_resp.headers["Retry-After"]) >= 1


# ===========================================================================
# AUTHORIZATION (Scenarios 8-14 -> Z-FR-03, Z-FR-04)
# ===========================================================================


def test_zt_authz_008_student_accessing_admin_resources(review_env) -> None:
    """[ZT-AUTHZ-008 | Z-FR-03] Student is denied admin reports/users/routes even when spoofing."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="authz008_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)

    student, _ = _create_user(db, role_name=RoleName.STUDENT, prefix="authz008_stu")
    _, stu_headers = _login_bearer(client, username=student.username)
    _enroll_and_verify_mfa(client, stu_headers)
    dev_id = _register_device(client, stu_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)

    spoof_headers = {**stu_headers, "X-Device-ID": dev_id, "X-User-Role": "ADMIN"}
    assert client.get("/api/v1/admin-reports", headers=spoof_headers).status_code == 403
    assert client.get("/api/v1/users", headers=spoof_headers).status_code == 403
    assert client.get("/api/v1/admin/users", headers=spoof_headers).status_code == 403

    esc_audit = db.scalar(
        select(AuditEvent).where(
            AuditEvent.actor_user_id == student.id,
            AuditEvent.event_type == "ADMIN_PRIVILEGE_ESCALATION_ATTEMPT",
        )
    )
    assert esc_audit is not None and esc_audit.decision == "DENY"


def test_zt_authz_009_researcher_unauthorized_deletion(review_env) -> None:
    """[ZT-AUTHZ-009 | Z-FR-03] Researcher cannot delete protected documents or datasets."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="authz009_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)
    doc = _seed_sample_research_doc(db, admin)
    dataset = ProtectedResourceItem(
        resource_category="research-datasets",
        title="Confidential Genome Matrix",
        sensitivity="confidential",
        content_body="rows=1024",
        created_by_id=admin.id,
    )
    db.add(dataset)
    db.commit()

    researcher, _ = _create_user(db, role_name=RoleName.RESEARCHER, prefix="authz009_res")
    _, res_headers = _login_bearer(client, username=researcher.username)
    _enroll_and_verify_mfa(client, res_headers)
    dev_id = _register_device(client, res_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)

    req_headers = {**res_headers, "X-Device-ID": dev_id}
    del_doc = client.delete(f"/api/v1/research-documents/{doc.id}", headers=req_headers)
    assert del_doc.status_code == 403
    assert del_doc.json()["details"]["reason_code"] == "INSUFFICIENT_PERMISSION"

    del_ds = client.delete(f"/api/v1/resources/datasets/{dataset.id}", headers=req_headers)
    assert del_ds.status_code == 403
    assert del_ds.json()["details"]["reason_code"] == "INSUFFICIENT_PERMISSION"


def test_zt_authz_010_unknown_resource(review_env) -> None:
    """[ZT-AUTHZ-010 | Z-FR-04] Unknown resource fails at HTTP layer and fail-closes in PDP."""
    client, db, _app = review_env
    user, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="authz010")
    sid, headers = _login_bearer(client, username=user.username)
    dev_id = _register_device(client, headers)
    _set_device_compliance(client, headers, dev_id, ComplianceStatus.COMPLIANT)

    assert client.get("/api/v1/resources/unknown-vault", headers=headers).status_code == 404

    req = _build_starlette_request(
        path="/api/v1/resources/unknown-vault",
        headers={"X-Device-ID": dev_id},
    )
    result = pipeline_module.run_authorization_evaluation_flow(
        db,
        request=req,
        resource_id="unknown-vault",
        action="read",
        bearer_token=headers["Authorization"].split(" ", 1)[1],
    )
    assert result.decision.outcome == DecisionOutcome.DENY
    assert result.decision.reason_code == "UNKNOWN_OR_MISSING_RESOURCE"
    assert result.decision.policy_id == "POL-DEFAULT-DENY"


def test_zt_authz_011_unknown_action(review_env) -> None:
    """[ZT-AUTHZ-011 | Z-FR-04] Unsupported action fails HTTP method routing and PDP validation."""
    client, db, _app = review_env
    user, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="authz011")
    _, headers = _login_bearer(client, username=user.username)
    dev_id = _register_device(client, headers)
    _set_device_compliance(client, headers, dev_id, ComplianceStatus.COMPLIANT)

    assert client.delete("/api/v1/resources/lab-notes", headers=headers).status_code == 405

    req = _build_starlette_request(headers={"X-Device-ID": dev_id})
    result = pipeline_module.run_authorization_evaluation_flow(
        db,
        request=req,
        resource_id="lab-notes",
        action="execute",
        bearer_token=headers["Authorization"].split(" ", 1)[1],
    )
    assert result.decision.outcome == DecisionOutcome.DENY
    assert result.decision.reason_code == "UNKNOWN_OR_MISSING_ACTION"
    assert result.decision.policy_id == "POL-DEFAULT-DENY"


def test_zt_authz_012_missing_policy(review_env) -> None:
    """[ZT-AUTHZ-012 | Z-FR-04] Removing/disabling matching policies forces default-deny (403)."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="authz012_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)
    dev_id = _register_device(client, admin_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)

    req_headers = {**admin_headers, "X-Device-ID": dev_id}
    assert client.get("/api/v1/resources/lab-notes", headers=req_headers).status_code == 200

    deact = client.post(
        "/api/v1/admin/policies/POL-LAB-NOTES-READ/deactivate",
        headers=admin_headers,
    )
    assert deact.status_code == 200

    after = client.get("/api/v1/resources/lab-notes", headers=req_headers)
    assert after.status_code == 403
    assert after.json()["details"]["reason_code"] == "NO_MATCHING_POLICY_DEFAULT_DENY"
    assert after.json()["details"]["policy_id"] == "POL-DEFAULT-DENY"


def test_zt_authz_013_missing_context(review_env) -> None:
    """[ZT-AUTHZ-013 | Z-FR-04] Missing device or network context triggers fail-closed DENY."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="authz013")
    _, admin_headers = _login_bearer(client, username=admin.username)

    # Missing X-Device-ID header over HTTP
    no_dev = client.get("/api/v1/resources/lab-notes", headers=admin_headers)
    assert no_dev.status_code == 403
    assert no_dev.json()["details"]["reason_code"] == "MISSING_MANDATORY_DEVICE_INPUTS"

    # Missing/unclassifiable network source in PDP
    dev_id = _register_device(client, admin_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)
    unknown_net = client.get(
        "/api/v1/resources/lab-notes",
        headers={
            **admin_headers,
            "X-Device-ID": dev_id,
            "X-Lab-Network-Zone": "unknown",
        },
    )
    assert unknown_net.status_code == 403
    assert unknown_net.json()["details"]["reason_code"] == "NETWORK_ZONE_DENIED"


def test_zt_authz_014_unauthenticated_protected_api_request(review_env) -> None:
    """[ZT-AUTHZ-014 | Z-FR-03] Unauthenticated requests to protected APIs fail with 401."""
    client, db, _app = review_env
    protected_gets = [
        "/api/v1/resources/lab-notes",
        "/api/v1/research-documents",
        "/api/v1/admin-reports",
        "/api/v1/users",
        "/api/v1/admin/users",
    ]
    for path in protected_gets:
        resp = client.get(path)
        assert resp.status_code == 401, f"Expected 401 on {path}, got {resp.status_code}"

    audits = list(
        db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "PROTECTED_RESOURCE_AUTH_REJECTED")
        )
    )
    assert len(audits) >= 4


# ===========================================================================
# DEVICE SECURITY (Scenarios 15-18 -> Z-FR-05)
# ===========================================================================


def test_zt_dev_015_unregistered_device(review_env) -> None:
    """[ZT-DEV-015 | Z-FR-05] Unknown UUID or unregistered device is denied access."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="dev015")
    _, admin_headers = _login_bearer(client, username=admin.username)
    dev_id = _register_device(client, admin_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)

    unknown_uuid = str(uuid.uuid4())
    resp_unknown = client.get(
        "/api/v1/resources/lab-notes",
        headers={**admin_headers, "X-Device-ID": unknown_uuid},
    )
    assert resp_unknown.status_code == 403
    assert resp_unknown.json()["details"]["outcome"] == "DENY"

    unreg = client.post(f"/api/v1/devices/{dev_id}/unregister", headers=admin_headers)
    assert unreg.status_code == 200
    assert unreg.json()["registration_status"] == "UNREGISTERED"

    resp_unreg = client.get(
        "/api/v1/resources/lab-notes",
        headers={**admin_headers, "X-Device-ID": dev_id},
    )
    assert resp_unreg.status_code == 403
    assert resp_unreg.json()["details"]["reason_code"] == "DEVICE_NOT_REGISTERED"


def test_zt_dev_016_non_compliant_device(review_env) -> None:
    """[ZT-DEV-016 | Z-FR-05] Non-compliant device is strictly denied (DEVICE_NON_COMPLIANT)."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="dev016_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)

    student, _ = _create_user(db, role_name=RoleName.STUDENT, prefix="dev016_stu")
    _, stu_headers = _login_bearer(client, username=student.username)
    dev_id = _register_device(client, stu_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.NON_COMPLIANT)

    resp = client.get(
        "/api/v1/resources/lab-notes",
        headers={**stu_headers, "X-Device-ID": dev_id},
    )
    assert resp.status_code == 403
    assert resp.json()["details"]["reason_code"] == "DEVICE_NON_COMPLIANT"


def test_zt_dev_017_stale_device_assessment(review_env) -> None:
    """[ZT-DEV-017 | Z-FR-05] Stale compliance (>15m global, >10m restricted) is denied."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="dev017")
    _, admin_headers = _login_bearer(client, username=admin.username)
    dev_id = _register_device(client, admin_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)
    _enroll_and_verify_mfa(client, admin_headers)

    device = db.scalar(select(Device).where(Device.id == uuid.UUID(dev_id)))
    assert device is not None

    # 12-minute-old assessment exceeds restricted 10-minute window on /admin-reports
    device.last_assessed_at = datetime.now(UTC) - timedelta(minutes=12)
    db.commit()
    restricted_resp = client.get(
        "/api/v1/admin-reports",
        headers={**admin_headers, "X-Device-ID": dev_id},
    )
    assert restricted_resp.status_code == 403
    assert restricted_resp.json()["details"]["reason_code"] == "DEVICE_POSTURE_UNSAFE_OR_STALE"

    # 20-minute-old assessment exceeds default 15-minute window on /resources/lab-notes
    device.last_assessed_at = datetime.now(UTC) - timedelta(minutes=20)
    db.commit()
    standard_resp = client.get(
        "/api/v1/resources/lab-notes",
        headers={**admin_headers, "X-Device-ID": dev_id},
    )
    assert standard_resp.status_code == 403
    assert standard_resp.json()["details"]["reason_code"] == "DEVICE_POSTURE_UNSAFE_OR_STALE"


def test_zt_dev_018_device_ownership_mismatch(review_env) -> None:
    """[ZT-DEV-018 | Z-FR-05] Presenting another user's compliant device is denied by PEP/PDP."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="dev018_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)

    owner, _ = _create_user(db, role_name=RoleName.STUDENT, prefix="dev018_owner")
    _, owner_headers = _login_bearer(client, username=owner.username)
    owner_dev_id = _register_device(client, owner_headers, name="Owner-Laptop")
    _set_device_compliance(client, admin_headers, owner_dev_id, ComplianceStatus.COMPLIANT)

    other_user, _ = _create_user(db, role_name=RoleName.STUDENT, prefix="dev018_other")
    _, other_headers = _login_bearer(client, username=other_user.username)

    resp = client.get(
        "/api/v1/resources/lab-notes",
        headers={**other_headers, "X-Device-ID": owner_dev_id},
    )
    assert resp.status_code == 403
    assert resp.json()["details"]["outcome"] == "DENY"


# ===========================================================================
# CONTINUOUS AUTHORIZATION (Scenarios 19-22 -> Z-FR-06)
# ===========================================================================


def _setup_continuous_researcher(client: httpx.Client, db: Session):
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="cont_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)
    doc = _seed_sample_research_doc(db, admin)

    researcher, _ = _create_user(db, role_name=RoleName.RESEARCHER, prefix="cont_res")
    _, res_headers = _login_bearer(client, username=researcher.username)
    _enroll_and_verify_mfa(client, res_headers)
    dev_id = _register_device(client, res_headers, name="Continuous-Laptop")
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)
    return admin_headers, researcher, res_headers, dev_id, doc


def test_zt_cont_019_initially_permitted_request(review_env) -> None:
    """[ZT-CONT-019 | Z-FR-06] T1: Compliant + MFA-verified user is permitted resource access."""
    client, db, _app = review_env
    _, researcher, res_headers, dev_id, _ = _setup_continuous_researcher(client, db)

    t1 = client.get(
        "/api/v1/resources/lab-notes",
        headers={**res_headers, "X-Device-ID": dev_id},
    )
    assert t1.status_code == 200
    dec = db.scalar(
        select(DecisionLog)
        .where(DecisionLog.user_id == researcher.id)
        .order_by(DecisionLog.evaluated_at.desc())
    )
    assert dec is not None and dec.outcome == "PERMIT"


def test_zt_cont_020_device_changes_to_non_compliant(review_env) -> None:
    """[ZT-CONT-020 | Z-FR-06] T2: Admin flips previously compliant device to NON_COMPLIANT."""
    client, db, _app = review_env
    admin_headers, _, res_headers, dev_id, _ = _setup_continuous_researcher(client, db)
    assert (
        client.get(
            "/api/v1/resources/lab-notes",
            headers={**res_headers, "X-Device-ID": dev_id},
        ).status_code
        == 200
    )

    _set_device_compliance(
        client,
        admin_headers,
        dev_id,
        ComplianceStatus.NON_COMPLIANT,
        reason="EDR quarantine triggered",
    )
    dev_resp = client.get(f"/api/v1/devices/{dev_id}", headers=admin_headers)
    assert dev_resp.status_code == 200
    assert dev_resp.json()["compliance_status"] == "NON_COMPLIANT"


def test_zt_cont_021_same_user_requests_another_resource_after_posture_change(review_env) -> None:
    """[ZT-CONT-021 | Z-FR-06] T3: Same session requests another resource after T2 change."""
    client, db, _app = review_env
    admin_headers, researcher, res_headers, dev_id, _ = _setup_continuous_researcher(client, db)
    assert (
        client.get(
            "/api/v1/resources/lab-notes",
            headers={**res_headers, "X-Device-ID": dev_id},
        ).status_code
        == 200
    )
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.NON_COMPLIANT)

    t3 = client.get(
        "/api/v1/research-documents",
        headers={**res_headers, "X-Device-ID": dev_id},
    )
    assert t3.status_code == 403
    decisions = list(
        db.scalars(
            select(DecisionLog)
            .where(DecisionLog.user_id == researcher.id)
            .order_by(DecisionLog.evaluated_at.asc())
        )
    )
    assert [d.resource_id for d in decisions] == ["lab-notes", "research-documents"]


def test_zt_cont_022_continuous_denial_and_explanatory_decision_record(review_env) -> None:
    """[ZT-CONT-022 | Z-FR-06] T1 PERMIT -> T2 NON_COMPLIANT -> T3 DENY with fresh DecisionLog."""
    client, db, _app = review_env
    admin_headers, researcher, res_headers, dev_id, _ = _setup_continuous_researcher(client, db)

    t1 = client.get(
        "/api/v1/resources/lab-notes",
        headers={**res_headers, "X-Device-ID": dev_id},
    )
    assert t1.status_code == 200

    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.NON_COMPLIANT)

    t3 = client.get(
        "/api/v1/research-documents",
        headers={**res_headers, "X-Device-ID": dev_id},
    )
    assert t3.status_code == 403
    assert t3.json()["error_code"] == "ACCESS_DENIED"
    assert t3.json()["details"]["outcome"] == "DENY"
    assert t3.json()["details"]["reason_code"] == "DEVICE_NON_COMPLIANT"

    latest = db.scalar(
        select(DecisionLog)
        .where(
            DecisionLog.user_id == researcher.id,
            DecisionLog.resource_id == "research-documents",
        )
        .order_by(DecisionLog.evaluated_at.desc())
    )
    assert latest is not None
    assert latest.outcome == "DENY"
    assert latest.reason_code == "DEVICE_NON_COMPLIANT"
    assert latest.device_id == uuid.UUID(dev_id)


# ===========================================================================
# RISK ENGINE (Scenarios 23-26 -> Z-FR-07)
# ===========================================================================


def _make_context_eval(
    *,
    zone: NetworkZone = NetworkZone.CAMPUS_LAN,
    compliance: ComplianceStatus = ComplianceStatus.COMPLIANT,
    within_window: bool = True,
    session_signal: ContextSignalStatus = ContextSignalStatus.NORMAL,
) -> ContextEvaluationResult:
    now = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    dev_sig = (
        ContextSignalStatus.UNKNOWN
        if compliance == ComplianceStatus.UNKNOWN
        else (
            ContextSignalStatus.SUSPICIOUS
            if compliance == ComplianceStatus.NON_COMPLIANT
            else ContextSignalStatus.NORMAL
        )
    )
    return ContextEvaluationResult(
        evaluated_at=now,
        resource_id="lab-notes",
        overall_status=ContextSignalStatus.NORMAL,
        device_compliance_status=compliance.value,
        device_signal_status=dev_sig,
        device_observed_at=now,
        session_status=SessionStatusCategory.ACTIVE,
        session_age_seconds=30,
        session_signal_status=session_signal,
        session_observed_at=now,
        current_timestamp=now,
        permitted_window_utc=(0, 24),
        within_access_window=within_window,
        window_signal_status=(
            ContextSignalStatus.NORMAL if within_window else ContextSignalStatus.SUSPICIOUS
        ),
        network_category=zone,
        network_signal_status=ContextSignalStatus.NORMAL,
        network_observed_at=now,
    )


def _make_posture(*, compliance: ComplianceStatus = ComplianceStatus.COMPLIANT):
    return DevicePostureEvaluation(
        device_id=uuid.uuid4(),
        registration_status="REGISTERED",
        compliance_status=compliance.value,
        last_assessment=datetime(2026, 12, 1, 11, 58, tzinfo=UTC),
        posture_result=(
            PostureResult.PASS if compliance == ComplianceStatus.COMPLIANT else PostureResult.DENY
        ),
        reason_code="TEST_POSTURE",
        is_stale=False,
        max_age_minutes=15,
        is_simulated=True,
    )


def test_zt_risk_023_low_risk() -> None:
    """[ZT-RISK-023 | Z-FR-07] Compliant device on campus LAN scores LOW risk and PERMIT."""
    assessment = assess_risk(
        context_eval=_make_context_eval(zone=NetworkZone.CAMPUS_LAN),
        posture=_make_posture(compliance=ComplianceStatus.COMPLIANT),
        resource_sensitivity=ResourceSensitivity.INTERNAL,
        config=RiskScoringConfig.from_settings(),
    )
    assert assessment.risk_score == 0
    assert assessment.risk_level == RiskLevel.LOW
    assert assessment.recommended_outcome == DecisionOutcome.PERMIT


def test_zt_risk_024_medium_risk() -> None:
    """[ZT-RISK-024 | Z-FR-07] Moderate combined risk signals yield MEDIUM band and STEP_UP."""
    # Non-compliant device (+30) + sensitive resource (+10) = 40 -> MEDIUM (31..60)
    assessment = assess_risk(
        context_eval=_make_context_eval(compliance=ComplianceStatus.NON_COMPLIANT),
        posture=_make_posture(compliance=ComplianceStatus.NON_COMPLIANT),
        resource_sensitivity=ResourceSensitivity.CONFIDENTIAL,
        config=RiskScoringConfig.from_settings(),
    )
    assert assessment.risk_score == 40
    assert assessment.risk_level == RiskLevel.MEDIUM
    assert assessment.recommended_outcome == DecisionOutcome.STEP_UP


def test_zt_risk_025_high_risk() -> None:
    """[ZT-RISK-025 | Z-FR-07] Combined severe signals exceed medium_max into HIGH and DENY."""
    # Non-compliant (+30) + untrusted net (+20) + suspicious session (+20) + sensitive (+10) = 80
    assessment = assess_risk(
        context_eval=_make_context_eval(
            zone=NetworkZone.EXTERNAL_UNTRUSTED,
            compliance=ComplianceStatus.NON_COMPLIANT,
            session_signal=ContextSignalStatus.SUSPICIOUS,
        ),
        posture=_make_posture(compliance=ComplianceStatus.NON_COMPLIANT),
        resource_sensitivity=ResourceSensitivity.RESTRICTED,
        config=RiskScoringConfig.from_settings(),
    )
    assert assessment.risk_score == 80
    assert assessment.risk_level == RiskLevel.HIGH
    assert assessment.recommended_outcome == DecisionOutcome.DENY


def test_zt_risk_026_risk_threshold_boundary_conditions(review_env) -> None:
    """[ZT-RISK-026 | Z-FR-07] Exact risk boundary values behave deterministically."""
    # 1. RiskEngine band boundaries (low_max=30, medium_max=60)
    assert classify_risk_score(0, low_max=30, medium_max=60) == (
        RiskLevel.LOW,
        DecisionOutcome.PERMIT,
    )
    assert classify_risk_score(30, low_max=30, medium_max=60) == (
        RiskLevel.LOW,
        DecisionOutcome.PERMIT,
    )
    assert classify_risk_score(31, low_max=30, medium_max=60) == (
        RiskLevel.MEDIUM,
        DecisionOutcome.STEP_UP,
    )
    assert classify_risk_score(60, low_max=30, medium_max=60) == (
        RiskLevel.MEDIUM,
        DecisionOutcome.STEP_UP,
    )
    assert classify_risk_score(61, low_max=30, medium_max=60) == (
        RiskLevel.HIGH,
        DecisionOutcome.DENY,
    )
    assert classify_risk_score(100, low_max=30, medium_max=60) == (
        RiskLevel.HIGH,
        DecisionOutcome.DENY,
    )

    # 2. Live HTTPX PEP/PDP boundary checks against POL-LAB-NOTES-READ (step_up=40, deny=70)
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="risk026_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)

    student, _ = _create_user(db, role_name=RoleName.STUDENT, prefix="risk026_stu")
    sid, stu_headers = _login_bearer(client, username=student.username)
    _secret, totp = _enroll_and_verify_mfa(client, stu_headers)
    dev_id = _register_device(client, stu_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)

    # Start unverified session so MFA step-up threshold (40) can be observed cleanly
    sid_unverified, stu_unverified_headers = _login_bearer(client, username=student.username)

    def _set_risk(session_id: str, adj: int, headers: dict[str, str]):
        r = client.post(
            f"/api/v1/auth/sessions/{session_id}/risk",
            headers=admin_headers,
            json={"risk_adjustment": adj, "reason": "Boundary test", "invalidate_mfa": False},
        )
        assert r.status_code == 200
        return client.get("/api/v1/resources/lab-notes", headers={**headers, "X-Device-ID": dev_id})

    # 39 (< 40): PERMIT without MFA
    assert _set_risk(sid_unverified, 39, stu_unverified_headers).status_code == 200
    # 40 (== step_up_risk_threshold): STEP_UP without MFA
    r_40 = _set_risk(sid_unverified, 40, stu_unverified_headers)
    assert r_40.status_code == 403 and r_40.json()["details"]["outcome"] == "STEP_UP"
    assert r_40.json()["details"]["reason_code"] == "RISK_THRESHOLD_STEP_UP_REQUIRED"

    # 69 (== deny - 1) WITH MFA verified: PERMIT
    assert _set_risk(sid, 69, stu_headers).status_code == 200
    # 70 (== deny_risk_threshold) EVEN WITH MFA verified: DENY
    r_70 = _set_risk(sid, 70, stu_headers)
    assert r_70.status_code == 403 and r_70.json()["details"]["outcome"] == "DENY"
    assert r_70.json()["details"]["reason_code"] == "RISK_SCORE_EXCEEDS_DENY_THRESHOLD"


# ===========================================================================
# POLICY SECURITY (Scenarios 27-30 -> Z-FR-08, Z-FR-09)
# ===========================================================================


def _sample_policy_payload(policy_id: str) -> dict:
    return {
        "policy_id": policy_id,
        "policy_name": f"Review Policy {policy_id}",
        "description": "Created during security review testing.",
        "subject_conditions": {"roles": ["RESEARCHER", "ADMIN"], "attributes": {}},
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
        "priority": 180,
        "is_enabled": True,
    }


def test_zt_pol_027_unauthorized_policy_creation(review_env) -> None:
    """[ZT-POL-027 | Z-FR-08] Non-admin and un-reauthenticated admin cannot create policies."""
    client, db, _app = review_env
    researcher, _ = _create_user(db, role_name=RoleName.RESEARCHER, prefix="pol027_res")
    _, res_headers = _login_bearer(client, username=researcher.username)

    payload = _sample_policy_payload("POL-UNAUTH-CREATE")
    resp_admin_route = client.post("/api/v1/admin/policies", headers=res_headers, json=payload)
    assert resp_admin_route.status_code == 403

    resp_pol_route = client.post("/api/v1/policies", headers=res_headers, json=payload)
    assert resp_pol_route.status_code == 403

    # Admin without recent step-up reauthentication must be rejected on both admin & policy routes
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="pol027_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)
    for blocked_endpoint in ("/api/v1/admin/policies", "/api/v1/policies"):
        resp_no_reauth = client.post(blocked_endpoint, headers=admin_headers, json=payload)
        assert resp_no_reauth.status_code == 403
        assert resp_no_reauth.json()["error_code"] == "REAUTHENTICATION_REQUIRED"


def test_zt_pol_028_unauthorized_policy_modification(review_env) -> None:
    """[ZT-POL-028 | Z-FR-08] Ordinary users cannot update/disable policies; attempt logged."""
    client, db, _app = review_env
    student, _ = _create_user(db, role_name=RoleName.STUDENT, prefix="pol028_stu")
    _, stu_headers = _login_bearer(client, username=student.username)

    r_patch = client.patch(
        "/api/v1/admin/policies/POL-LAB-NOTES-READ",
        headers=stu_headers,
        json={"risk_threshold": 95},
    )
    assert r_patch.status_code == 403

    r_deact = client.post(
        "/api/v1/policies/POL-LAB-NOTES-READ/deactivate",
        headers=stu_headers,
    )
    assert r_deact.status_code == 403

    denied_log = db.scalar(
        select(PolicyAuditLog).where(
            PolicyAuditLog.actor_user_id == student.id,
            PolicyAuditLog.change_type == "UNAUTHORIZED_DEACTIVATE",
        )
    )
    assert denied_log is not None and denied_log.outcome == "DENY"


def test_zt_pol_029_valid_administrator_policy_update(review_env) -> None:
    """[ZT-POL-029 | Z-FR-08] Reauthenticated admin updates policy and PDP enforces it."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="pol029_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)
    assert (
        client.post(
            "/api/v1/admin/reauthenticate",
            headers=admin_headers,
            json={"password": TEST_PASSWORD},
        ).status_code
        == 200
    )

    patch_resp = client.patch(
        "/api/v1/admin/policies/POL-LAB-NOTES-READ",
        headers=admin_headers,
        json={"require_mfa": True, "risk_threshold": 25},
    )
    assert patch_resp.status_code == 200
    body = patch_resp.json()
    assert body["require_mfa"] is True
    assert body["risk_threshold"] == 25
    assert body["version"] >= 2

    # Verify enforcement now reflects updated require_mfa=True for student without MFA
    student, _ = _create_user(db, role_name=RoleName.STUDENT, prefix="pol029_stu")
    _, stu_headers = _login_bearer(client, username=student.username)
    dev_id = _register_device(client, stu_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)

    lab_resp = client.get(
        "/api/v1/resources/lab-notes",
        headers={**stu_headers, "X-Device-ID": dev_id},
    )
    assert lab_resp.status_code == 403
    assert lab_resp.json()["details"]["reason_code"] == "MFA_ENROLLMENT_REQUIRED"


def test_zt_pol_030_policy_modification_audit_event(review_env) -> None:
    """[ZT-POL-030 | Z-FR-09] Policy updates persist before/after PolicyAuditLog and AuditEvent."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="pol030_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)
    assert (
        client.post(
            "/api/v1/admin/reauthenticate",
            headers=admin_headers,
            json={"password": TEST_PASSWORD},
        ).status_code
        == 200
    )

    resp = client.patch(
        "/api/v1/admin/policies/POL-LAB-NOTES-READ",
        headers=admin_headers,
        json={"description": "Updated audit review threshold", "risk_threshold": 35},
    )
    assert resp.status_code == 200

    p_logs = client.get(
        "/api/v1/admin/policies/audit-logs",
        headers=admin_headers,
        params={"policy_id": "POL-LAB-NOTES-READ"},
    )
    assert p_logs.status_code == 200
    latest_log = p_logs.json()[0]
    assert latest_log["change_type"] == "UPDATE"
    assert latest_log["outcome"] == "PERMIT"

    raw_row = db.scalar(
        select(PolicyAuditLog)
        .where(
            PolicyAuditLog.policy_id == "POL-LAB-NOTES-READ",
            PolicyAuditLog.change_type == "UPDATE",
        )
        .order_by(PolicyAuditLog.changed_at.desc())
    )
    assert raw_row is not None
    assert raw_row.before_state["risk_threshold"] != raw_row.after_state["risk_threshold"]

    audit_ev = db.scalar(
        select(AuditEvent)
        .where(
            AuditEvent.event_type == "POLICY_UPDATED",
            AuditEvent.resource_id == "POL-LAB-NOTES-READ",
        )
        .order_by(AuditEvent.occurred_at.desc())
    )
    assert audit_ev is not None and audit_ev.decision == "PERMIT"


# ===========================================================================
# ENFORCEMENT (Scenarios 31-33 -> Z-FR-10)
# ===========================================================================


def test_zt_enf_031_direct_protected_resource_bypass_attempt(review_env) -> None:
    """[ZT-ENF-031 | Z-FR-10] Direct service calls, forged tokens, and path traversal fail."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="enf031_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)
    dev_id = _register_device(client, admin_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)
    _enroll_and_verify_mfa(client, admin_headers)
    doc = _seed_sample_research_doc(db, admin)

    # 1. Missing/forged PEP assertions on service layer reject with PEP_BYPASS_REJECTED
    for service_fn in (
        lambda: list_protected_items(db, resource_category="lab-notes", pep_assertion=None),
        lambda: download_research_document(
            db, document_id=doc.id, actor_user_id=admin.id, pep_assertion="forged.jwt.token"
        ),
        lambda: list_admin_reports(db, actor_user_id=admin.id, pep_assertion=None),
        lambda: list_managed_users(db, actor_user_id=admin.id, pep_assertion=None),
    ):
        with pytest.raises(AppException) as exc_info:
            service_fn()
        assert exc_info.value.status_code == 403
        assert exc_info.value.error_code == "PEP_BYPASS_REJECTED"

    # 2. Scope mismatch: assertion minted for lab-notes cannot authorize research-documents
    grant = SimpleNamespace(
        decision=SimpleNamespace(decision_id=uuid.uuid4()),
        principal=SimpleNamespace(user=admin, session=SimpleNamespace(id=uuid.uuid4())),
    )
    lab_assertion = pep_module.mint_pep_assertion(
        decision=grant.decision,
        principal=grant.principal,
        resource_id="lab-notes",
        action="read",
    )
    with pytest.raises(AppException) as scope_exc:
        verify_pep_assertion(
            lab_assertion,
            expected_resource_id="research-documents",
            expected_action="read",
        )
    assert scope_exc.value.error_code == "PEP_BYPASS_REJECTED"

    # 3. Document listing omits storage_object_key; path-traversal filenames rejected
    docs_resp = client.get(
        "/api/v1/research-documents",
        headers={**admin_headers, "X-Device-ID": dev_id},
    )
    assert docs_resp.status_code == 200
    assert "storage_object_key" not in docs_resp.json()[0]

    trav = client.post(
        "/api/v1/research-documents",
        headers={**admin_headers, "X-Device-ID": dev_id},
        data={"title": "Traversal Attempt"},
        files={"file": ("../../etc/passwd", b"evil", "text/plain")},
    )
    assert trav.status_code == 400
    assert trav.json()["error_code"] == "INVALID_UPLOAD_FILENAME"


def test_zt_enf_032_pdp_unavailable_fail_closed(
    review_env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[ZT-ENF-032 | Z-FR-10] Outage in PDP forces fail-closed 403 DENY with audit record."""
    client, db, _app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="enf032")
    _, admin_headers = _login_bearer(client, username=admin.username)
    dev_id = _register_device(client, admin_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)
    _enroll_and_verify_mfa(client, admin_headers)

    def _pdp_outage(_request, **_kwargs):
        raise RuntimeError("Simulated PDP service outage")

    monkeypatch.setattr(pep_module, "evaluate_policy", _pdp_outage)

    resp = client.get(
        "/api/v1/resources/lab-notes",
        headers={**admin_headers, "X-Device-ID": dev_id},
    )
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "ACCESS_DENIED"
    details = resp.json()["details"]
    assert details["outcome"] == "DENY"
    assert details["policy_id"] == "POL-PEP-FAIL-CLOSED"
    assert details["reason_code"] == "PEP_PDP_EVALUATION_ERROR"

    dec = db.scalar(select(DecisionLog).where(DecisionLog.id == uuid.UUID(details["decision_id"])))
    assert dec is not None and dec.outcome == "DENY" and dec.risk_score == 100


def test_zt_enf_033_pep_enforcement_verification(review_env) -> None:
    """[ZT-ENF-033 | Z-FR-10] PEP gates every protected route, logs, and drops spoof headers."""
    client, db, app = review_env
    admin, _ = _create_user(db, role_name=RoleName.ADMIN, prefix="enf033_adm")
    _, admin_headers = _login_bearer(client, username=admin.username)
    dev_id = _register_device(client, admin_headers)
    _set_device_compliance(client, admin_headers, dev_id, ComplianceStatus.COMPLIANT)
    _enroll_and_verify_mfa(client, admin_headers)

    # Verify every protected-resource route wires the PEP _pep_dependency
    protected_routes = [
        route
        for router_mod in (
            resources_router_mod,
            documents_router_mod,
            reports_router_mod,
            users_router_mod,
        )
        for route in router_mod.router.routes
    ]
    assert len(protected_routes) == 20
    for route in protected_routes:
        dep_names = [getattr(dep.call, "__name__", "") for dep in route.dependant.dependencies]
        assert "_pep_dependency" in dep_names, f"Missing PEP dependency on {route.path}"

    # Verify permitted request creates matching DecisionLog + PEP_ENFORCEMENT_OUTCOME
    req_id = f"req-{uuid.uuid4().hex[:10]}"
    resp = client.get(
        "/api/v1/resources/lab-notes",
        headers={
            **admin_headers,
            "X-Device-ID": dev_id,
            "X-Request-ID": req_id,
            "X-Authorized": "true",
            "X-Risk-Score": "0",
        },
    )
    assert resp.status_code == 200

    pep_event = db.scalar(
        select(AuditEvent).where(
            AuditEvent.request_id == req_id,
            AuditEvent.event_type == "PEP_ENFORCEMENT_OUTCOME",
        )
    )
    assert pep_event is not None
    assert pep_event.decision == "PERMIT"
    assert pep_event.reason_code == "PEP_PERMIT_GRANTED"

    dec_log = db.scalar(select(DecisionLog).where(DecisionLog.request_id == req_id))
    assert dec_log is not None and dec_log.outcome == "PERMIT"
    ctx_eval = dec_log.evaluated_inputs["extra_metadata"]["context_evaluation"]
    ignored = ctx_eval["untrusted_client_signals_ignored"]
    assert "x-authorized" in ignored
    assert "x-risk-score" in ignored
