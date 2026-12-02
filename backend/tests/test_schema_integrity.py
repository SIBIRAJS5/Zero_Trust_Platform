"""Tests for SQLAlchemy schema, relationships, indexes, timestamps, and constraints."""

import secrets
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent, DecisionLog
from app.authentication.models import UserMfaCredential, UserSession
from app.authentication.password import hash_password
from app.database.base import Base
from app.database.connection import get_engine
from app.devices.models import Device, DevicePostureHistory
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.policies.models import AccessPolicy, PolicyAuditLog
from app.resources.models import ProtectedResourceItem, ResearchDocument


@pytest.fixture()
def schema_session() -> Generator[Session, None, None]:
    """Isolated PostgreSQL SAVEPOINT session for ORM and constraint verification."""
    engine = get_engine()
    connection = engine.connect()
    transaction = connection.begin()
    db_session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield db_session
    finally:
        db_session.close()
        transaction.rollback()
        connection.close()


def test_complete_schema_tables_pks_fks_uniques_indexes_and_checks() -> None:
    """Verify PostgreSQL schema matches all SQLAlchemy models, keys, indexes, and constraints."""
    engine = get_engine()
    insp = inspect(engine)
    db_tables = set(insp.get_table_names())
    model_tables = set(Base.metadata.tables.keys())
    assert model_tables.issubset(db_tables)
    assert len(model_tables) == 15

    # Primary keys across all domain tables
    for table_name in model_tables:
        pk = insp.get_pk_constraint(table_name)
        assert pk["constrained_columns"] == ["id"], f"{table_name} missing UUID PK 'id'"

    # Required foreign key ON DELETE rules
    user_fks = {
        fk["constrained_columns"][0]: fk["options"] for fk in insp.get_foreign_keys("users")
    }
    assert user_fks["role_id"].get("ondelete") == "RESTRICT"

    sess_fks = {
        fk["constrained_columns"][0]: fk["options"] for fk in insp.get_foreign_keys("user_sessions")
    }
    assert sess_fks["user_id"].get("ondelete") == "CASCADE"

    dev_fks = {
        fk["constrained_columns"][0]: fk["options"] for fk in insp.get_foreign_keys("devices")
    }
    assert dev_fks["owner_id"].get("ondelete") == "CASCADE"

    dl_fks = {
        fk["constrained_columns"][0]: fk["options"] for fk in insp.get_foreign_keys("decision_logs")
    }
    assert dl_fks["user_id"].get("ondelete") == "SET NULL"
    assert dl_fks["session_id"].get("ondelete") == "SET NULL"
    assert dl_fks["device_id"].get("ondelete") == "SET NULL"

    # Unique constraints (table-level uniques + unique column indexes)
    def _unique_names(table: str) -> set[str]:
        names = {u["name"] for u in insp.get_unique_constraints(table) if u["name"]}
        names |= {i["name"] for i in insp.get_indexes(table) if i.get("unique") and i["name"]}
        return names

    assert "uq_users_username_lower" in _unique_names("users")
    assert "uq_users_email_lower" in _unique_names("users")
    assert "uq_roles_name_upper" in _unique_names("roles")
    assert "uq_permissions_resource_action" in _unique_names("permissions")
    assert "uq_role_permissions_role_id_permission_id" in _unique_names("role_permissions")
    assert "uq_administrative_reports_report_code" in _unique_names(
        "administrative_reports"
    ) or "ix_administrative_reports_report_code" in _unique_names("administrative_reports")
    assert "uq_research_documents_storage_object_key" in _unique_names("research_documents")

    # Key composite indexes
    assert "ix_user_sessions_user_id_is_revoked" in {
        i["name"] for i in insp.get_indexes("user_sessions")
    }
    assert "ix_devices_owner_id_registration_status" in {
        i["name"] for i in insp.get_indexes("devices")
    }
    assert {
        "ix_decision_logs_resource_evaluated_at",
        "ix_decision_logs_user_id_evaluated_at",
        "ix_decision_logs_session_id_evaluated_at",
    }.issubset({i["name"] for i in insp.get_indexes("decision_logs")})
    assert {
        "ix_audit_events_event_type_occurred_at",
        "ix_audit_events_actor_user_id_occurred_at",
    }.issubset({i["name"] for i in insp.get_indexes("audit_events")})

    # Nullable & server_default timestamp checks
    for table_name, required_non_null in (
        ("users", {"created_at", "updated_at", "username", "email", "role_id"}),
        ("user_sessions", {"issued_at", "expires_at", "created_at", "updated_at"}),
        ("devices", {"owner_id", "registration_status", "compliance_status", "created_at"}),
        ("device_posture_history", {"device_id", "assessed_at"}),
        ("audit_events", {"occurred_at", "event_type", "action", "decision"}),
        ("decision_logs", {"evaluated_at", "resource_id", "outcome", "risk_score"}),
        ("policy_audit_logs", {"changed_at", "policy_id", "change_type"}),
    ):
        cols = {c["name"]: c for c in insp.get_columns(table_name)}
        timestamp_cols = {
            "created_at",
            "updated_at",
            "occurred_at",
            "evaluated_at",
            "changed_at",
            "assessed_at",
            "issued_at",
        }
        for col in required_non_null:
            assert cols[col]["nullable"] is False, f"{table_name}.{col} should be NOT NULL"
            if col in timestamp_cols:
                assert cols[col]["default"] is not None, (
                    f"{table_name}.{col} missing server default timestamp"
                )


def test_orm_bidirectional_relationships_and_check_constraints(
    schema_session: Session,
) -> None:
    """Verify ORM relationships resolve cleanly and DB check constraints reject bad data."""
    roles = seed_default_roles_and_permissions(schema_session)
    user = User(
        username="schema_tester",
        email="schema.tester@university.edu",
        password_hash=hash_password("Schema-Verify-Pass-2026!"),
        role_id=roles[RoleName.RESEARCHER].id,
        is_active=True,
    )
    schema_session.add(user)
    schema_session.flush()

    now = datetime.now(UTC)
    sess = UserSession(
        user_id=user.id,
        token_jti=secrets.token_urlsafe(24),
        issued_at=now,
        expires_at=now + timedelta(minutes=10),
    )
    mfa = UserMfaCredential(user_id=user.id, is_enabled=False)
    dev = Device(
        owner_id=user.id,
        device_name="schema-mac",
        operating_system="macOS 15",
    )
    schema_session.add_all([sess, mfa, dev])
    schema_session.flush()

    history = DevicePostureHistory(
        device_id=dev.id,
        actor_user_id=user.id,
        new_registration_status="REGISTERED",
        new_compliance_status="UNKNOWN",
    )
    schema_session.add(history)
    schema_session.flush()
    schema_session.expire_all()

    loaded_user = schema_session.scalar(select(User).where(User.id == user.id))
    assert loaded_user is not None
    assert len(loaded_user.sessions) == 1
    assert loaded_user.mfa_credential is not None
    assert len(loaded_user.devices) == 1
    assert len(loaded_user.devices[0].posture_history) == 1

    # CheckConstraint: DecisionLog invalid risk_score (>100) fails at DB level
    with pytest.raises(IntegrityError):
        schema_session.begin_nested()
        schema_session.add(
            DecisionLog(
                id=uuid.uuid4(),
                user_id=user.id,
                resource_id="lab-notes",
                action="read",
                outcome="DENY",
                policy_id="POL-TEST",
                reason_code="TEST",
                risk_score=150,
            )
        )
        schema_session.flush()
    schema_session.rollback()

    # CheckConstraint: DecisionLog invalid outcome fails at DB level
    with pytest.raises(IntegrityError):
        schema_session.begin_nested()
        schema_session.add(
            DecisionLog(
                id=uuid.uuid4(),
                user_id=user.id,
                resource_id="lab-notes",
                action="read",
                outcome="ALLOW_ALL",
                policy_id="POL-TEST",
                reason_code="TEST",
                risk_score=10,
            )
        )
        schema_session.flush()
    schema_session.rollback()

    # CheckConstraint: ResearchDocument invalid sensitivity fails at DB level
    with pytest.raises(IntegrityError):
        schema_session.begin_nested()
        schema_session.add(
            ResearchDocument(
                title="Bad Sensitivity Doc",
                original_filename="doc.txt",
                content_type="text/plain",
                size_bytes=10,
                sha256_digest="a" * 64,
                sensitivity="top_secret_invalid",
                storage_object_key=f"{uuid.uuid4().hex}.bin",
                uploaded_by_id=user.id,
            )
        )
        schema_session.flush()
    schema_session.rollback()

    # CheckConstraint: ProtectedResourceItem invalid sensitivity fails at DB level
    with pytest.raises(IntegrityError):
        schema_session.begin_nested()
        schema_session.add(
            ProtectedResourceItem(
                resource_category="lab-notes",
                title="Invalid Tier",
                sensitivity="bogus",
                content_body="test",
            )
        )
        schema_session.flush()
    schema_session.rollback()

    # Verify unused imports remain meaningful (relationship checks on Policy & Audit)
    assert hasattr(AccessPolicy, "audit_logs")
    assert hasattr(PolicyAuditLog, "policy")
    assert hasattr(AuditEvent, "actor_user")
    assert schema_session.execute(text("SELECT 1")).scalar() == 1
