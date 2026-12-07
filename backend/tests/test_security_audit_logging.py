"""Comprehensive tests for security audit logging, redaction, immutability, and admin access."""

import logging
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

from app.audit.models import AuditEvent, AuditImmutabilityError, DecisionLog
from app.audit.service import sanitize_audit_payload
from app.authentication.models import UserSession
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.devices.models import Device, DevicePostureHistory
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.models import PolicyAuditLog
from app.policies.seed import seed_default_policies


@pytest.fixture()
def audit_client(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session], None, None]:
    """Isolated FastAPI + PostgreSQL client for end-to-end audit logging tests."""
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


def _create_user(
    db_session: Session,
    *,
    username: str,
    email: str,
    role_name: RoleName,
    password: str = "Audit-Secret-Pass-2026!",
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


def test_sanitize_audit_payload_redacts_secrets_jwts_mfa_and_pii() -> None:
    """Verify sanitizer redacts passwords, JWTs, MFA secrets, and unnecessary personal info."""
    sample_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    dirty = {
        "password": "MyPlaintextPassword123!",
        "otp_code": "123456",
        "mfa_secret": "JBSWY3DPEHPK3PXP",
        "email": "private.person@university.edu",
        "client_ip": "192.0.2.55",
        "gps_coordinates": "37.42,-122.08",
        "authorization_header": f"Bearer {sample_jwt}",
        "note": f"Caller submitted token={sample_jwt} and otpauth://totp/Lab:alice?secret=ABC",
        "nested": {"safe_field": "ok", "totp_uri": "otpauth://totp/x?secret=XYZ"},
    }
    cleaned = sanitize_audit_payload(dirty)

    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["otp_code"] == "[REDACTED]"
    assert cleaned["mfa_secret"] == "[REDACTED]"
    assert cleaned["authorization_header"] == "[REDACTED]"
    assert cleaned["nested"]["totp_uri"] == "[REDACTED]"
    assert cleaned["nested"]["safe_field"] == "ok"
    assert "email" not in cleaned
    assert "client_ip" not in cleaned
    assert "gps_coordinates" not in cleaned
    assert sample_jwt not in cleaned["note"]
    assert "otpauth://" not in cleaned["note"]
    assert "[REDACTED_JWT]" in cleaned["note"]
    assert "[REDACTED_MFA_URI]" in cleaned["note"]


def test_end_to_end_security_events_and_no_secret_leakage(
    audit_client: tuple[TestClient, Session],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify all required lifecycle security events are persisted cleanly without secret leaks."""
    client, db_session = audit_client
    password = "Audit-Secret-Pass-2026!"
    admin = _create_user(
        db_session,
        username="audit_admin",
        email="audit.admin@university.edu",
        role_name=RoleName.ADMIN,
        password=password,
    )
    researcher = _create_user(
        db_session,
        username="audit_researcher",
        email="audit.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        password=password,
    )

    with caplog.at_level(logging.INFO):
        # 1. Failed authentication attempts (wrong password + unknown user)
        bad_pw_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "audit_researcher", "password": "Wrong-Password-2026!"},
        )
        assert bad_pw_resp.status_code == 401
        unknown_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "no_such_user", "password": password},
        )
        assert unknown_resp.status_code == 401

        # 2. Successful authentications (admin & researcher)
        admin_login = client.post(
            "/api/v1/auth/login",
            json={"username": "audit_admin", "password": password},
        ).json()
        admin_token = admin_login["access_token"]
        admin_auth = {"Authorization": f"Bearer {admin_token}"}

        res_login = client.post(
            "/api/v1/auth/login",
            json={"username": "audit_researcher", "password": password},
        ).json()
        res_token = res_login["access_token"]
        res_session_id = res_login["session_id"]
        res_auth = {"Authorization": f"Bearer {res_token}"}

        # 3. Invalid JWT token attempt -> AUTH_TOKEN_REJECTED
        bad_tok = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {res_token}tampered"},
        )
        assert bad_tok.status_code == 401

        # 4. Device registration & posture change
        dev_resp = client.post(
            "/api/v1/devices/register",
            headers=res_auth,
            json={"device_name": "audit-res-laptop", "operating_system": "Ubuntu 24.04"},
        )
        assert dev_resp.status_code == 201
        res_device_id = dev_resp.json()["id"]

        admin_dev_resp = client.post(
            "/api/v1/devices/register",
            headers=admin_auth,
            json={"device_name": "audit-admin-laptop", "operating_system": "macOS 15"},
        )
        assert admin_dev_resp.status_code == 201
        admin_device_id = admin_dev_resp.json()["id"]

        for target_dev_id in (res_device_id, admin_device_id):
            assert (
                client.patch(
                    f"/api/v1/devices/{target_dev_id}/posture",
                    headers=admin_auth,
                    json={"compliance_status": "COMPLIANT", "reason": "Audit check passed"},
                ).status_code
                == 200
            )

        # 5. MFA enrollment, failed OTP, and successful MFA enable + verify
        admin_secret = client.post("/api/v1/auth/mfa/enroll", headers=admin_auth).json()["secret"]
        assert (
            client.post(
                "/api/v1/auth/mfa/enable",
                headers=admin_auth,
                json={"otp_code": pyotp.TOTP(admin_secret).now()},
            ).status_code
            == 200
        )

        res_secret = client.post("/api/v1/auth/mfa/enroll", headers=res_auth).json()["secret"]
        wrong_otp = "000000" if pyotp.TOTP(res_secret).now() != "000000" else "999999"
        assert (
            client.post(
                "/api/v1/auth/mfa/enable",
                headers=res_auth,
                json={"otp_code": wrong_otp},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/v1/auth/mfa/enable",
                headers=res_auth,
                json={"otp_code": pyotp.TOTP(res_secret).now()},
            ).status_code
            == 200
        )

        # 6. Access request, PDP decision, and PEP outcome (PERMIT, then DENY on risk delta)
        corr_req_id = "audit-corr-req-1001"
        res_headers = {
            **res_auth,
            "X-Device-ID": res_device_id,
            "X-Lab-Network-Zone": "campus_lan",
            "X-Request-ID": corr_req_id,
        }
        permit_resp = client.get("/api/v1/resources/datasets", headers=res_headers)
        assert permit_resp.status_code == 200
        assert permit_resp.headers["X-Request-ID"] == corr_req_id

        # Increase session risk -> triggers SESSION_RISK_UPDATED & runtime RISK_SCORE_CHANGED
        assert (
            client.post(
                f"/api/v1/auth/sessions/{res_session_id}/risk",
                headers=admin_auth,
                json={
                    "risk_adjustment": 75,
                    "reason": "Anomalous lateral probe",
                    "invalidate_mfa": False,
                },
            ).status_code
            == 200
        )
        deny_resp = client.get(
            "/api/v1/resources/datasets",
            headers={**res_headers, "X-Request-ID": "audit-corr-req-1002"},
        )
        assert deny_resp.status_code == 403

        # 7. Policy creation, modification, and unauthorized policy modification attempt
        admin_full_headers = {
            **admin_auth,
            "X-Device-ID": admin_device_id,
            "X-Lab-Network-Zone": "campus_lan",
        }
        pol_create = client.post(
            "/api/v1/policies",
            headers=admin_full_headers,
            json={
                "policy_id": "POL-AUDIT-TEST-RULE",
                "policy_name": "Audit Test Policy",
                "description": "Created during security audit verification test.",
                "subject_conditions": {"roles": ["RESEARCHER"], "attributes": {}},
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
                "priority": 15,
                "is_enabled": True,
            },
        )
        assert pol_create.status_code == 201
        assert (
            client.patch(
                "/api/v1/policies/POL-AUDIT-TEST-RULE",
                headers=admin_full_headers,
                json={"description": "Modified audit test policy"},
            ).status_code
            == 200
        )
        unauth_pol = client.post(
            "/api/v1/policies",
            headers=res_auth,
            json={
                "policy_id": "POL-UNAUTH-FORGED",
                "policy_name": "Unauthorized Attempt",
                "description": "Must be denied and logged.",
                "subject_conditions": {"roles": ["RESEARCHER"], "attributes": {}},
                "device_conditions": {"require_registered": True, "require_compliant": True},
                "resource": "lab-notes",
                "allowed_actions": ["read"],
            },
        )
        assert unauth_pol.status_code == 403

        # 8. Session revocation & subsequent rejection
        assert client.post("/api/v1/auth/logout", headers=res_auth).status_code == 200
        assert client.get("/api/v1/auth/me", headers=res_auth).status_code == 401

        # 9. Session expiration event on subsequent request
        exp_login = client.post(
            "/api/v1/auth/login",
            json={"username": "audit_researcher", "password": password},
        ).json()
        exp_session = db_session.get(UserSession, uuid.UUID(exp_login["session_id"]))
        assert exp_session is not None
        exp_session.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        db_session.commit()
        exp_resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {exp_login['access_token']}"},
        )
        assert exp_resp.status_code == 401

    # Verify all required DB-backed event types are recorded
    event_types = set(db_session.scalars(select(AuditEvent.event_type)))
    required_event_types = {
        "AUTH_LOGIN_SUCCEEDED",
        "AUTH_LOGIN_FAILED",
        "AUTH_TOKEN_REJECTED",
        "MFA_ENROLLMENT_STARTED",
        "MFA_ENABLED",
        "MFA_VERIFICATION_SUCCEEDED",
        "MFA_VERIFICATION_FAILED",
        "DEVICE_REGISTERED",
        "DEVICE_POSTURE_UPDATED",
        "ACCESS_REQUEST_RECEIVED",
        "ZERO_TRUST_ACCESS_DECISION",
        "PEP_ENFORCEMENT_OUTCOME",
        "SESSION_RISK_UPDATED",
        "RISK_SCORE_CHANGED",
        "SESSION_REVOKED",
        "SESSION_REVOKED_REJECTED",
        "SESSION_EXPIRED",
        "POLICY_CREATED",
        "POLICY_UPDATED",
        "POLICY_MANAGEMENT_DENIED",
    }
    assert required_event_types.issubset(event_types), (
        f"Missing event types: {required_event_types - event_types}"
    )
    assert db_session.scalar(
        select(PolicyAuditLog).where(PolicyAuditLog.policy_id == "POL-UNAUTH-FORGED")
    ) is not None

    # Verify every DecisionLog includes all 11 required fields
    decisions = list(
        db_session.scalars(select(DecisionLog).where(DecisionLog.user_id == researcher.id))
    )
    assert len(decisions) == 2
    first_decision = next(d for d in decisions if d.request_id == corr_req_id)
    assert first_decision.request_id == corr_req_id
    assert first_decision.user_id == researcher.id
    assert first_decision.resource_id == "research-datasets"
    assert first_decision.action == "read"
    assert first_decision.policy_id == "POL-DATASETS-READ"
    assert str(first_decision.device_id) == res_device_id
    assert isinstance(first_decision.context_summary, dict)
    assert first_decision.context_summary["network_zone"] == "campus_lan"
    assert first_decision.context_summary["device_compliance"] == "COMPLIANT"
    assert isinstance(first_decision.risk_score, int)
    assert first_decision.outcome == "PERMIT"
    assert first_decision.reason_code == "ACCESS_PERMITTED"
    assert first_decision.evaluated_at is not None

    # Verify NO secrets or PII appear in persisted audit logs, decision logs, or application logs
    forbidden_strings = (
        password,
        "Wrong-Password-2026!",
        admin_token,
        res_token,
        admin_secret,
        res_secret,
        "audit.admin@university.edu",
        "audit.researcher@university.edu",
    )
    all_audit_blobs = [str(e.details) for e in db_session.scalars(select(AuditEvent))]
    all_decision_blobs = [
        f"{d.context_summary} {d.evaluated_inputs}"
        for d in db_session.scalars(select(DecisionLog))
    ]
    combined_logs = "\n".join(all_audit_blobs + all_decision_blobs + [caplog.text])
    for secret_val in forbidden_strings:
        assert secret_val not in combined_logs

    # Verify consistent UTC timestamps across audit events and decisions
    for evt in db_session.scalars(select(AuditEvent)):
        assert evt.occurred_at.tzinfo is not None
    assert admin.id is not None


def test_audit_immutability_and_admin_only_viewing_endpoints(
    audit_client: tuple[TestClient, Session],
) -> None:
    """Verify ordinary users cannot view or alter audit logs, while admins can inspect them."""
    client, db_session = audit_client
    password = "Audit-Secret-Pass-2026!"
    _create_user(
        db_session,
        username="audit_viewer_admin",
        email="viewer.admin@university.edu",
        role_name=RoleName.ADMIN,
        password=password,
    )
    student = _create_user(
        db_session,
        username="audit_ordinary_student",
        email="ordinary.student@university.edu",
        role_name=RoleName.STUDENT,
        password=password,
    )

    admin_token = client.post(
        "/api/v1/auth/login",
        json={"username": "audit_viewer_admin", "password": password},
    ).json()["access_token"]
    stu_token = client.post(
        "/api/v1/auth/login",
        json={"username": "audit_ordinary_student", "password": password},
    ).json()["access_token"]

    admin_auth = {"Authorization": f"Bearer {admin_token}"}
    stu_auth = {"Authorization": f"Bearer {stu_token}"}

    # Unauthenticated access rejected with 401
    assert client.get("/api/v1/audit/events").status_code == 401
    assert client.get("/api/v1/audit/decisions").status_code == 401

    # Ordinary user denied with 403 and unauthorized read attempt audited
    assert client.get("/api/v1/audit/events", headers=stu_auth).status_code == 403
    assert client.get("/api/v1/audit/decisions", headers=stu_auth).status_code == 403

    denied_reads = list(
        db_session.scalars(
            select(AuditEvent).where(
                AuditEvent.event_type == "AUDIT_ACCESS_DENIED",
                AuditEvent.actor_user_id == student.id,
            )
        )
    )
    assert len(denied_reads) == 2

    # Admin can list and filter audit events & individual records
    events_resp = client.get(
        "/api/v1/audit/events?event_type=AUDIT_ACCESS_DENIED",
        headers=admin_auth,
    )
    assert events_resp.status_code == 200
    events_data = events_resp.json()
    assert len(events_data) == 2
    first_event_id = events_data[0]["id"]

    single_event = client.get(f"/api/v1/audit/events/{first_event_id}", headers=admin_auth)
    assert single_event.status_code == 200
    assert single_event.json()["id"] == first_event_id

    # HTTP mutation/deletion endpoints on audit logs are disallowed (405 Method Not Allowed)
    for method_call in (
        client.delete(f"/api/v1/audit/events/{first_event_id}", headers=admin_auth),
        client.patch(f"/api/v1/audit/events/{first_event_id}", headers=admin_auth, json={}),
        client.delete(f"/api/v1/audit/events/{first_event_id}", headers=stu_auth),
        client.delete(f"/api/v1/audit/decisions/{uuid.uuid4()}", headers=stu_auth),
    ):
        assert method_call.status_code == 405

    # ORM-level immutability prevents updating or deleting AuditEvent or DecisionLog
    audit_row = db_session.scalar(select(AuditEvent).limit(1))
    assert audit_row is not None
    audit_row.reason_code = "TAMPERED"
    with pytest.raises(AuditImmutabilityError):
        db_session.flush()
    db_session.rollback()

    audit_row = db_session.scalar(select(AuditEvent).limit(1))
    assert audit_row is not None
    db_session.delete(audit_row)
    with pytest.raises(AuditImmutabilityError):
        db_session.flush()
    db_session.rollback()

    decision_row = DecisionLog(
        id=uuid.uuid4(),
        evaluated_at=datetime.now(UTC),
        request_id="req-immutability-test",
        user_id=None,
        session_id=None,
        device_id=None,
        resource_id="lab-notes",
        action="read",
        outcome="DENY",
        policy_id="POL-TEST",
        reason_code="TEST_IMMUTABLE",
        risk_score=10,
        context_summary={},
        evaluated_inputs={},
    )
    db_session.add(decision_row)
    db_session.flush()

    decision_row.outcome = "PERMIT"
    with pytest.raises(AuditImmutabilityError):
        db_session.flush()
    db_session.rollback()

    # ORM-level immutability prevents updating/deleting PolicyAuditLog and DevicePostureHistory
    pol_audit_row = PolicyAuditLog(
        id=uuid.uuid4(),
        policy_id="POL-IMMUTABLE-CHECK",
        change_type="CREATE",
        outcome="ALLOW",
        reason_code="TEST_IMMUTABLE",
    )
    db_session.add(pol_audit_row)
    db_session.flush()
    pol_audit_row.outcome = "DENY"
    with pytest.raises(AuditImmutabilityError):
        db_session.flush()
    db_session.rollback()

    dev = Device(
        owner_id=student.id,
        device_name="immut-test-laptop",
        operating_system="Linux",
    )
    db_session.add(dev)
    db_session.flush()
    posture_row = DevicePostureHistory(
        device_id=dev.id,
        actor_user_id=student.id,
        previous_registration_status=None,
        new_registration_status="REGISTERED",
        previous_compliance_status=None,
        new_compliance_status="UNKNOWN",
        reason="Initial test",
    )
    db_session.add(posture_row)
    db_session.flush()
    posture_row.new_compliance_status = "COMPLIANT"
    with pytest.raises(AuditImmutabilityError):
        db_session.flush()
    db_session.rollback()
