"""Comprehensive integration tests for the three PEP-protected resource APIs."""

import hashlib
import secrets
import uuid
from collections.abc import Generator
from pathlib import Path

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.models import AuditEvent, DecisionLog
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.database.session import get_db
from app.identity.models import Permission, Role, RoleName, RolePermission, User
from app.identity.seed import seed_default_roles_and_permissions
from app.main import create_app
from app.policies.seed import seed_default_policies
from app.resources.documents_service import (
    delete_research_document,
    download_research_document,
    list_research_documents,
    upload_research_document,
)
from app.resources.models import AdministrativeReport, ResearchDocument
from app.resources.reports_service import create_admin_report, list_admin_reports
from app.resources.users_service import list_managed_users, update_user_role
from app.schemas.resources import AdminReportCreate, UserRoleUpdateRequest
from app.schemas.zero_trust import DecisionOutcome
from app.zero_trust.pep import mint_pep_assertion


@pytest.fixture()
def protected_client(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> Generator[tuple[TestClient, Session, Path], None, None]:
    """Provide an isolated FastAPI + PostgreSQL TestClient and private vault path."""
    private_dir = tmp_path / "private_vault"
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("PEP_INTERNAL_SECRET", secrets.token_urlsafe(48))
    monkeypatch.setenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "100")
    monkeypatch.setenv("PRIVATE_STORAGE_DIR", str(private_dir))
    get_settings.cache_clear()

    # Keep time-window checks deterministic regardless of CI wall-clock hour.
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
            yield test_client, db_session, private_dir
    finally:
        app.dependency_overrides.clear()
        db_session.close()
        transaction.rollback()
        connection.close()


def _provision_user(
    client: TestClient,
    db_session: Session,
    *,
    username: str,
    email: str,
    role_name: RoleName,
    admin_headers: dict[str, str] | None = None,
    make_compliant: bool = True,
    enroll_mfa: bool = True,
    network_zone: str = "campus_lan",
) -> tuple[User, dict[str, str], str]:
    password = "Protected-Resource-Pass-2026!"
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
    auth_headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    dev_resp = client.post(
        "/api/v1/devices/register",
        headers=auth_headers,
        json={"device_name": f"{username}-workstation", "operating_system": "macOS 15"},
    )
    assert dev_resp.status_code == 201
    device_id = dev_resp.json()["id"]

    if make_compliant:
        elevated = admin_headers or auth_headers
        posture_resp = client.patch(
            f"/api/v1/devices/{device_id}/posture",
            headers=elevated,
            json={"compliance_status": "COMPLIANT", "reason": "Baseline compliance verified"},
        )
        assert posture_resp.status_code == 200

    if enroll_mfa:
        secret = client.post("/api/v1/auth/mfa/enroll", headers=auth_headers).json()["secret"]
        enable_resp = client.post(
            "/api/v1/auth/mfa/enable",
            headers=auth_headers,
            json={"otp_code": pyotp.TOTP(secret).now()},
        )
        assert enable_resp.status_code == 200

    return (
        user,
        {
            **auth_headers,
            "X-Device-ID": device_id,
            "X-Lab-Network-Zone": network_zone,
        },
        device_id,
    )


def _collect_api_routes(routes, prefix: str = "") -> list[tuple[str, APIRoute]]:
    collected: list[tuple[str, APIRoute]] = []
    for route in routes:
        if hasattr(route, "original_router"):
            ctx_prefix = getattr(getattr(route, "include_context", None), "prefix", "") or ""
            collected.extend(_collect_api_routes(route.original_router.routes, prefix + ctx_prefix))
        elif isinstance(route, APIRoute):
            collected.append((f"{prefix}{route.path}", route))
    return collected


def test_all_three_protected_resource_apis_require_pep_dependency(
    protected_client: tuple[TestClient, Session, Path],
) -> None:
    """Ensure every route across Research Documents, Admin Reports, and Users attaches PEP."""
    _client, db_session, _vault = protected_client
    app = create_app()
    prefixes = ("/api/v1/research-documents", "/api/v1/admin-reports", "/api/v1/users")
    target_routes = [
        (full_path, route)
        for full_path, route in _collect_api_routes(app.routes)
        if full_path.startswith(prefixes)
    ]
    assert len(target_routes) == 14

    for full_path, route in target_routes:
        dep_names = [getattr(dep.call, "__name__", "") for dep in route.dependant.dependencies]
        assert "_pep_dependency" in dep_names, f"Route {full_path} bypasses PEP!"

    # Also verify direct service calls fail closed without a matching PEP assertion.
    with pytest.raises(AppException) as exc1:
        list_research_documents(db_session, pep_assertion=None)
    assert exc1.value.error_code == "PEP_BYPASS_REJECTED"

    with pytest.raises(AppException) as exc2:
        upload_research_document(
            db_session,
            title="Bypass Attempt",
            description=None,
            raw_filename="bypass.txt",
            content_type="text/plain",
            file_bytes=b"payload",
            actor_user_id=uuid.uuid4(),
            pep_assertion="tampered.assertion.token",
        )
    assert exc2.value.error_code == "PEP_BYPASS_REJECTED"

    with pytest.raises(AppException) as exc3:
        list_admin_reports(db_session, actor_user_id=uuid.uuid4(), pep_assertion=None)
    assert exc3.value.error_code == "PEP_BYPASS_REJECTED"

    with pytest.raises(AppException) as exc4:
        create_admin_report(
            db_session,
            payload=AdminReportCreate(
                report_code="RPT-BYPASS",
                title="Bypass",
                report_type="SECURITY",
                summary="Should not succeed",
            ),
            actor_user_id=uuid.uuid4(),
            pep_assertion=None,
        )
    assert exc4.value.error_code == "PEP_BYPASS_REJECTED"

    with pytest.raises(AppException) as exc5:
        list_managed_users(db_session, actor_user_id=uuid.uuid4(), pep_assertion=None)
    assert exc5.value.error_code == "PEP_BYPASS_REJECTED"

    with pytest.raises(AppException) as exc6:
        update_user_role(
            db_session,
            target_user_id=uuid.uuid4(),
            payload=UserRoleUpdateRequest(role_name=RoleName.ADMIN),
            actor_user_id=uuid.uuid4(),
            pep_assertion=None,
        )
    assert exc6.value.error_code == "PEP_BYPASS_REJECTED"

    # Wrong resource/action assertion also rejected.
    wrong_scope_decision = type("D", (), {"decision_id": uuid.uuid4()})()
    wrong_scope_principal = type(
        "P",
        (),
        {
            "user": type("U", (), {"id": uuid.uuid4()})(),
            "session": type("S", (), {"id": uuid.uuid4()})(),
        },
    )()
    with pytest.raises(AppException) as exc7:
        delete_research_document(
            db_session,
            document_id=uuid.uuid4(),
            actor_user_id=uuid.uuid4(),
            pep_assertion=mint_pep_assertion(
                decision=wrong_scope_decision,  # type: ignore[arg-type]
                principal=wrong_scope_principal,  # type: ignore[arg-type]
                resource_id="research-documents",
                action="read",
            ),
        )
    assert exc7.value.error_code == "PEP_BYPASS_REJECTED"

    with pytest.raises(AppException) as exc8:
        download_research_document(
            db_session,
            document_id=uuid.uuid4(),
            actor_user_id=uuid.uuid4(),
            pep_assertion=None,
        )
    assert exc8.value.error_code == "PEP_BYPASS_REJECTED"


def test_research_documents_read_upload_and_delete_action_authorization(
    protected_client: tuple[TestClient, Session, Path],
) -> None:
    """Verify action-level authorization on Research Documents (no unauthorized deletion)."""
    client, db_session, vault_dir = protected_client
    _, admin_headers, _ = _provision_user(
        client,
        db_session,
        username="docs_admin",
        email="docs.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    researcher, res_headers, _ = _provision_user(
        client,
        db_session,
        username="docs_researcher",
        email="docs.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
    )
    student, stu_headers, _ = _provision_user(
        client,
        db_session,
        username="docs_student",
        email="docs.student@university.edu",
        role_name=RoleName.STUDENT,
        admin_headers=admin_headers,
    )

    # Researcher uploads a confidential PDF/text artifact through PEP.
    raw_bytes = b"Zero-Trust Experimental Findings 2026\nSensitivity=CONFIDENTIAL\n"
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()
    upload_resp = client.post(
        "/api/v1/research-documents",
        headers=res_headers,
        data={"title": "Quantum Telemetry Findings", "description": "Lab experiment v1"},
        files={"file": ("findings_2026.txt", raw_bytes, "text/plain")},
    )
    assert upload_resp.status_code == 201
    doc_payload = upload_resp.json()
    doc_id = doc_payload["id"]
    assert doc_payload["sensitivity"] == "confidential"
    assert doc_payload["sha256_digest"] == expected_sha
    assert doc_payload["uploaded_by_id"] == str(researcher.id)
    assert doc_payload["policy_id"] == "POL-DOCS-UPLOAD"
    assert "storage_object_key" not in doc_payload

    # Confirm private blob exists on disk inside vault_dir, nowhere in web root.
    stored_row = db_session.scalar(
        select(ResearchDocument).where(ResearchDocument.id == uuid.UUID(doc_id))
    )
    assert stored_row is not None
    assert (vault_dir / stored_row.storage_object_key).is_file()

    # Researcher can read metadata and download bytes via PEP...
    res_list = client.get("/api/v1/research-documents", headers=res_headers)
    assert res_list.status_code == 200
    assert any(item["id"] == doc_id for item in res_list.json())

    res_dl = client.get(f"/api/v1/research-documents/{doc_id}/download", headers=res_headers)
    assert res_dl.status_code == 200
    assert res_dl.content == raw_bytes
    assert res_dl.headers["X-Resource-Sensitivity"] == "confidential"

    # Student lacks research-documents permissions and is denied read, upload, and delete.
    stu_read = client.get("/api/v1/research-documents", headers=stu_headers)
    assert stu_read.status_code == 403
    assert stu_read.json()["error_code"] == "ACCESS_DENIED"

    stu_upload = client.post(
        "/api/v1/research-documents",
        headers=stu_headers,
        data={"title": "Unauthorized Student Upload"},
        files={"file": ("unauth.txt", b"blocked", "text/plain")},
    )
    assert stu_upload.status_code == 403
    assert stu_upload.json()["error_code"] == "ACCESS_DENIED"

    stu_delete = client.delete(f"/api/v1/research-documents/{doc_id}", headers=stu_headers)
    assert stu_delete.status_code == 403
    assert stu_delete.json()["error_code"] == "ACCESS_DENIED"

    # Researcher can upload & read, but CANNOT delete ("No unauthorized deletion").
    res_delete = client.delete(f"/api/v1/research-documents/{doc_id}", headers=res_headers)
    assert res_delete.status_code == 403
    assert res_delete.json()["error_code"] == "ACCESS_DENIED"

    # Authorized Admin deletes document -> DB record and private file removed.
    adm_delete = client.delete(f"/api/v1/research-documents/{doc_id}", headers=admin_headers)
    assert adm_delete.status_code == 204
    assert not (vault_dir / stored_row.storage_object_key).exists()
    assert student.id is not None


def test_private_storage_direct_access_blocked_and_paths_not_exposed(
    protected_client: tuple[TestClient, Session, Path],
) -> None:
    """Verify stored files cannot be accessed directly and private paths are never leaked."""
    client, db_session, vault_dir = protected_client
    _, admin_headers, _ = _provision_user(
        client,
        db_session,
        username="vault_admin",
        email="vault.admin@university.edu",
        role_name=RoleName.ADMIN,
    )

    # Reject path-traversal filenames cleanly without revealing storage directory paths.
    traversal_upload = client.post(
        "/api/v1/research-documents",
        headers=admin_headers,
        data={"title": "Traversal Probe"},
        files={"file": ("../../etc/passwd", b"probe", "text/plain")},
    )
    assert traversal_upload.status_code == 400
    assert traversal_upload.json()["error_code"] == "INVALID_UPLOAD_FILENAME"
    assert str(vault_dir) not in traversal_upload.text
    assert "private_vault" not in traversal_upload.text

    # Upload a legitimate file and obtain its internal storage key.
    ok_upload = client.post(
        "/api/v1/research-documents",
        headers=admin_headers,
        data={"title": "Vault Isolation Sample"},
        files={"file": ("vault_sample.txt", b"SECRET_FILE_BODY", "text/plain")},
    )
    assert ok_upload.status_code == 201
    doc_id = ok_upload.json()["id"]
    stored_row = db_session.scalar(
        select(ResearchDocument).where(ResearchDocument.id == uuid.UUID(doc_id))
    )
    assert stored_row is not None
    secret_key = stored_row.storage_object_key

    # No direct file endpoints or static mounts serve uploaded files.
    for direct_path in (
        f"/static/{secret_key}",
        f"/uploads/{secret_key}",
        f"/storage/{secret_key}",
        f"/.private_storage/{secret_key}",
        f"/api/v1/research-documents/{secret_key}",
        "/api/v1/research-documents/..%2F..%2Fetc%2Fpasswd/download",
    ):
        resp = client.get(direct_path)
        assert resp.status_code in {401, 403, 404, 422}
        assert "SECRET_FILE_BODY" not in resp.text

    # Neither API responses nor audit/decision logs ever leak private storage paths or keys.
    detail = client.get(f"/api/v1/research-documents/{doc_id}", headers=admin_headers)
    download = client.get(
        f"/api/v1/research-documents/{doc_id}/download",
        headers=admin_headers,
    )
    assert detail.status_code == 200
    assert download.status_code == 200

    for serialized in (ok_upload.text, detail.text, str(dict(download.headers))):
        assert str(vault_dir) not in serialized
        assert "private_vault" not in serialized
        assert secret_key not in serialized

    audit_rows = list(db_session.scalars(select(AuditEvent)))
    decision_rows = list(db_session.scalars(select(DecisionLog)))
    for event in audit_rows:
        assert str(vault_dir) not in str(event.details)
        if event.event_type != "PROTECTED_RESOURCE_AUTH_REJECTED":
            assert secret_key not in str(event.details)
    for decision in decision_rows:
        row_repr = str(decision.evaluated_inputs)
        assert str(vault_dir) not in row_repr
        assert secret_key not in row_repr


def test_admin_reports_restricted_to_authorized_admins(
    protected_client: tuple[TestClient, Session, Path],
) -> None:
    """Verify Administrative Reports are RESTRICTED and accessible only to authorized admins."""
    client, db_session, _ = protected_client
    admin, admin_headers, _ = _provision_user(
        client,
        db_session,
        username="reports_admin",
        email="reports.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    _, res_headers, _ = _provision_user(
        client,
        db_session,
        username="reports_researcher",
        email="reports.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
    )

    create_resp = client.post(
        "/api/v1/admin-reports",
        headers=admin_headers,
        json={
            "report_code": "RPT-SEC-2026-Q4",
            "title": "Zero Trust Posture Compliance Audit",
            "report_type": "SECURITY_POSTURE",
            "summary": "Quarterly compliance and posture enforcement metrics.",
            "report_payload": {"compliant_devices_pct": 98.4, "blocked_attempts": 14},
        },
    )
    assert create_resp.status_code == 201
    report = create_resp.json()
    assert report["sensitivity"] == "restricted"
    assert report["generated_by_id"] == str(admin.id)
    assert report["policy_id"] == "POL-ADMIN-REPORTS-CREATE"

    list_resp = client.get("/api/v1/admin-reports", headers=admin_headers)
    assert list_resp.status_code == 200
    assert any(
        item["id"] == report["id"] and item["report_code"] == "RPT-SEC-2026-Q4"
        for item in list_resp.json()
    )

    get_resp = client.get(f"/api/v1/admin-reports/{report['id']}", headers=admin_headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["report_code"] == "RPT-SEC-2026-Q4"

    # Researcher (even with MFA + compliant device + campus LAN) is denied.
    res_read = client.get("/api/v1/admin-reports", headers=res_headers)
    res_detail = client.get(f"/api/v1/admin-reports/{report['id']}", headers=res_headers)
    res_create = client.post(
        "/api/v1/admin-reports",
        headers=res_headers,
        json={
            "report_code": "RPT-FORGED",
            "title": "Unauthorized Report",
            "report_type": "SECURITY",
            "summary": "Should be denied",
        },
    )
    for denied in (res_read, res_detail, res_create):
        assert denied.status_code == 403
        assert denied.json()["error_code"] == "ACCESS_DENIED"

    assert (
        db_session.scalar(
            select(AdministrativeReport).where(AdministrativeReport.report_code == "RPT-FORGED")
        )
        is None
    )


def test_user_management_action_level_permissions_and_sanitization(
    protected_client: tuple[TestClient, Session, Path],
) -> None:
    """Verify User Management separates read vs manage permissions and never leaks secrets."""
    client, db_session, _ = protected_client
    _, admin_headers, _ = _provision_user(
        client,
        db_session,
        username="um_admin",
        email="um.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    student, stu_headers, _ = _provision_user(
        client,
        db_session,
        username="um_student",
        email="um.student@university.edu",
        role_name=RoleName.STUDENT,
        admin_headers=admin_headers,
    )
    researcher, res_headers, _ = _provision_user(
        client,
        db_session,
        username="um_auditor_res",
        email="um.auditor@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_headers,
    )

    # Admin can view sanitized user records (no password_hash or MFA secrets).
    list_users = client.get("/api/v1/users", headers=admin_headers)
    assert list_users.status_code == 200
    assert len(list_users.json()) >= 3
    for record in list_users.json():
        assert record["sensitivity"] == "restricted"
        assert "password_hash" not in record
        assert "secret" not in record
        assert "secret_encrypted" not in record

    # Admin grants Researcher read-only permission on user-management (no manage permission)
    # via DB policy + RolePermission to test strict action-level authorization.
    res_role = db_session.scalar(select(Role).where(Role.name == RoleName.RESEARCHER.value))
    um_read_perm = db_session.scalar(
        select(Permission).where(
            Permission.resource == "user-management",
            Permission.action == "read",
        )
    )
    assert res_role is not None and um_read_perm is not None
    db_session.add(RolePermission(role_id=res_role.id, permission_id=um_read_perm.id))
    db_session.commit()

    policy_resp = client.post(
        "/api/v1/policies",
        headers=admin_headers,
        json={
            "policy_id": "POL-RESEARCHER-USER-READ",
            "policy_name": "Temporary Read-Only User Viewer",
            "description": "Allow researchers to read user directory without manage permission.",
            "subject_conditions": {"roles": ["RESEARCHER"], "attributes": {}},
            "device_conditions": {"require_registered": True, "require_compliant": True},
            "resource": "user-management",
            "allowed_actions": ["read"],
            "context_conditions": {
                "allowed_network_zones": ["campus_lan"],
                "step_up_network_zones": [],
                "allowed_utc_hours": [0, 24],
            },
            "risk_threshold": 30,
            "deny_risk_threshold": 60,
            "require_mfa": True,
            "decision": "PERMIT",
            "priority": 135,
            "is_enabled": True,
        },
    )
    assert policy_resp.status_code == 201

    # Researcher can now read user records...
    res_view = client.get(f"/api/v1/users/{student.id}", headers=res_headers)
    assert res_view.status_code == 200
    assert res_view.json()["username"] == "um_student"

    # ...but management mutations are STILL denied (no user-management:manage permission)!
    res_promote = client.patch(
        f"/api/v1/users/{student.id}/role",
        headers=res_headers,
        json={"role_name": "ADMIN", "reason": "Unauthorized escalation"},
    )
    res_disable = client.post(f"/api/v1/users/{student.id}/disable", headers=res_headers)
    assert res_promote.status_code == 403
    assert res_promote.json()["error_code"] == "ACCESS_DENIED"
    assert res_disable.status_code == 403
    assert res_disable.json()["error_code"] == "ACCESS_DENIED"

    # Authorized Admin promotes student -> RESEARCHER; role change revokes student session.
    promote_resp = client.patch(
        f"/api/v1/users/{student.id}/role",
        headers=admin_headers,
        json={"role_name": "RESEARCHER", "reason": "Approved lab onboarding"},
    )
    assert promote_resp.status_code == 200
    assert promote_resp.json()["user"]["role"]["name"] == "RESEARCHER"
    assert promote_resp.json()["revoked_sessions_count"] >= 1
    assert promote_resp.json()["policy_id"] == "POL-USER-MGMT-MANAGE"

    # Old student token is rejected immediately after role change.
    assert client.get("/api/v1/resources/lab-notes", headers=stu_headers).status_code == 401

    # Admin can update attributes and disable/enable researcher safely.
    attr_resp = client.patch(
        f"/api/v1/users/{researcher.id}/attributes",
        headers=admin_headers,
        json={"attributes": {"department": "cybersecurity"}, "reason": "Department sync"},
    )
    assert attr_resp.status_code == 200
    assert attr_resp.json()["user"]["attributes"]["department"] == "cybersecurity"


def test_resource_sensitive_decisions_for_same_user(
    protected_client: tuple[TestClient, Session, Path],
) -> None:
    """Verify the same user gets distinct PERMIT / STEP_UP / DENY outcomes by sensitivity tier."""
    client, db_session, _ = protected_client
    _, admin_setup_headers, _ = _provision_user(
        client,
        db_session,
        username="sens_setup_admin",
        email="sens.setup@university.edu",
        role_name=RoleName.ADMIN,
    )

    # 1. Same RESEARCHER (compliant device, MFA enrolled, fresh session before MFA verify):
    # INTERNAL (lab-notes) -> PERMIT, CONFIDENTIAL (research-documents) -> STEP_UP,
    # RESTRICTED (admin-reports) -> DENY.
    _, enrolled_headers, res_device_id = _provision_user(
        client,
        db_session,
        username="sens_researcher",
        email="sens.researcher@university.edu",
        role_name=RoleName.RESEARCHER,
        admin_headers=admin_setup_headers,
        make_compliant=True,
        enroll_mfa=True,
    )
    assert enrolled_headers["Authorization"]
    relogin = client.post(
        "/api/v1/auth/login",
        json={"username": "sens_researcher", "password": "Protected-Resource-Pass-2026!"},
    )
    assert relogin.status_code == 200
    res_unverified_headers = {
        "Authorization": f"Bearer {relogin.json()['access_token']}",
        "X-Device-ID": res_device_id,
        "X-Lab-Network-Zone": "campus_lan",
    }

    internal_resp = client.get("/api/v1/resources/lab-notes", headers=res_unverified_headers)
    confidential_resp = client.get("/api/v1/research-documents", headers=res_unverified_headers)
    restricted_resp = client.get("/api/v1/admin-reports", headers=res_unverified_headers)

    assert internal_resp.status_code == 200
    assert confidential_resp.status_code == 403
    assert confidential_resp.json()["error_code"] == "STEP_UP_REQUIRED"
    assert confidential_resp.json()["details"]["outcome"] == DecisionOutcome.STEP_UP.value
    assert restricted_resp.status_code == 403
    assert restricted_resp.json()["error_code"] == "ACCESS_DENIED"
    assert restricted_resp.json()["details"]["outcome"] == DecisionOutcome.DENY.value

    # 2. Same ADMIN (MFA-verified, compliant device) connecting over APPROVED_VPN:
    # CONFIDENTIAL (research-documents) -> PERMIT; RESTRICTED -> DENY.
    _, admin_vpn_headers, _ = _provision_user(
        client,
        db_session,
        username="sens_admin",
        email="sens.admin@university.edu",
        role_name=RoleName.ADMIN,
        admin_headers=admin_setup_headers,
        make_compliant=True,
        enroll_mfa=True,
        network_zone="approved_vpn",
    )
    assert client.get("/api/v1/research-documents", headers=admin_vpn_headers).status_code == 200
    vpn_reports = client.get("/api/v1/admin-reports", headers=admin_vpn_headers)
    vpn_users = client.get("/api/v1/users", headers=admin_vpn_headers)
    assert vpn_reports.status_code == 403
    assert vpn_reports.json()["error_code"] == "ACCESS_DENIED"
    assert vpn_users.status_code == 403
    assert vpn_users.json()["error_code"] == "ACCESS_DENIED"

    # Switching same admin back to campus_lan satisfies RESTRICTED sensitivity policies -> PERMIT.
    admin_lan_headers = {**admin_vpn_headers, "X-Lab-Network-Zone": "campus_lan"}
    assert client.get("/api/v1/admin-reports", headers=admin_lan_headers).status_code == 200
    assert client.get("/api/v1/users", headers=admin_lan_headers).status_code == 200


def test_unauthenticated_access_privilege_escalation_and_audit_trail(
    protected_client: tuple[TestClient, Session, Path],
) -> None:
    """Verify unauthenticated requests and privilege-escalation attempts fail safely and log."""
    client, db_session, vault_dir = protected_client
    _, admin_headers, _ = _provision_user(
        client,
        db_session,
        username="sec_admin",
        email="sec.admin@university.edu",
        role_name=RoleName.ADMIN,
    )
    student, stu_headers, _ = _provision_user(
        client,
        db_session,
        username="sec_student",
        email="sec.student@university.edu",
        role_name=RoleName.STUDENT,
        admin_headers=admin_headers,
    )

    existing_reject_ids = set(
        db_session.scalars(
            select(AuditEvent.id).where(AuditEvent.event_type == "PROTECTED_RESOURCE_AUTH_REJECTED")
        )
    )

    # 1. Unauthenticated requests across all 3 protected resources -> safe 401 + recorded audit.
    unauth_calls = [
        client.get("/api/v1/research-documents"),
        client.post(
            "/api/v1/research-documents",
            data={"title": "Unauth"},
            files={"file": ("u.txt", b"x", "text/plain")},
        ),
        client.get("/api/v1/admin-reports"),
        client.post(
            "/api/v1/admin-reports",
            json={
                "report_code": "RPT-UNAUTH",
                "title": "Unauth",
                "report_type": "SECURITY",
                "summary": "Unauth",
            },
        ),
        client.get("/api/v1/users"),
        client.patch(
            f"/api/v1/users/{student.id}/role",
            json={"role_name": "ADMIN"},
        ),
    ]
    for resp in unauth_calls:
        assert resp.status_code == 401
        body = resp.json()
        assert body["error_code"] == "AUTHENTICATION_FAILED"
        assert "Traceback" not in resp.text
        assert str(vault_dir) not in resp.text

    auth_reject_events = [
        ev
        for ev in db_session.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "PROTECTED_RESOURCE_AUTH_REJECTED")
        )
        if ev.id not in existing_reject_ids
    ]
    assert len(auth_reject_events) == len(unauth_calls)
    assert {e.resource_id for e in auth_reject_events} == {
        "research-documents",
        "admin-reports",
        "user-management",
    }

    # 2. Privilege escalation attempts with spoofed headers -> safe 403 + recorded DecisionLog.
    spoofed_headers = {
        **stu_headers,
        "X-User-Role": "ADMIN",
        "X-Authorized": "true",
        "X-Risk-Score": "0",
        "X-Device-Compliance": "COMPLIANT",
    }
    esc_reports = client.get("/api/v1/admin-reports", headers=spoofed_headers)
    esc_users = client.get("/api/v1/users", headers=spoofed_headers)
    esc_promote = client.patch(
        f"/api/v1/users/{student.id}/role",
        headers=spoofed_headers,
        json={"role_name": "ADMIN", "reason": "Self escalation attempt"},
    )
    for esc_resp in (esc_reports, esc_users, esc_promote):
        assert esc_resp.status_code == 403
        assert esc_resp.json()["error_code"] == "ACCESS_DENIED"
        assert "Traceback" not in esc_resp.text

    student_denies = list(
        db_session.scalars(
            select(DecisionLog).where(
                DecisionLog.user_id == student.id,
                DecisionLog.outcome == DecisionOutcome.DENY.value,
            )
        )
    )
    assert len(student_denies) == 3
    assert all(d.evaluated_inputs["subject"]["trusted_role"] == "STUDENT" for d in student_denies)
    assert all(d.evaluated_inputs["subject"]["client_role_ignored"] is True for d in student_denies)
