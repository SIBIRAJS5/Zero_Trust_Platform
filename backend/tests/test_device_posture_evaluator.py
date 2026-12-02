"""Unit tests for the dedicated device posture evaluation service across all states."""

import logging
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.models import AuditEvent
from app.authentication.password import hash_password
from app.config import get_settings
from app.database.connection import get_engine
from app.devices.models import Device
from app.devices.posture_evaluator import evaluate_device_posture
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.schemas.devices import ComplianceStatus, PostureResult, RegistrationStatus


@pytest.fixture()
def posture_db() -> Generator[tuple[Session, User, User], None, None]:
    """Provide an isolated PostgreSQL session with two sample users."""
    engine = get_engine()
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")

    roles = seed_default_roles_and_permissions(session)
    pw_hash = hash_password("Posture-Eval-Pass-2026!")
    alice = User(
        username="alice_posture_eval",
        email="alice.eval@university.edu",
        password_hash=pw_hash,
        role_id=roles[RoleName.RESEARCHER].id,
        is_active=True,
    )
    bob = User(
        username="bob_posture_eval",
        email="bob.eval@university.edu",
        password_hash=pw_hash,
        role_id=roles[RoleName.STUDENT].id,
        is_active=True,
    )
    session.add_all([alice, bob])
    session.commit()
    session.refresh(alice)
    session.refresh(bob)

    try:
        yield session, alice, bob
    finally:
        session.close()
        transaction.rollback()
        connection.close()


def _create_device(
    db: Session,
    *,
    owner_id: uuid.UUID,
    registration_status: RegistrationStatus = RegistrationStatus.REGISTERED,
    compliance_status: ComplianceStatus = ComplianceStatus.COMPLIANT,
    last_assessed_at: datetime | None = None,
) -> Device:
    device = Device(
        owner_id=owner_id,
        device_name="Sensitive-Research-Laptop",
        operating_system="macOS 15",
        registration_status=registration_status.value,
        compliance_status=compliance_status.value,
        is_simulated=True,
        last_assessed_at=last_assessed_at,
    )
    db.add(device)
    db.commit()
    db.refresh(device)
    return device


@pytest.mark.parametrize("missing_value", [None, "", "   ", "not-a-valid-uuid"])
def test_missing_or_malformed_device_fails_closed_by_default(
    posture_db: tuple[Session, User, User],
    missing_value: str | None,
) -> None:
    """Verify missing or malformed device identifiers fail closed by default."""
    db, alice, _ = posture_db

    result = evaluate_device_posture(
        db,
        user_id=alice.id,
        device_id=missing_value,
    )

    assert result.device_id is None
    assert result.registration_status == "UNKNOWN"
    assert result.compliance_status == ComplianceStatus.UNKNOWN.value
    assert result.last_assessment is None
    assert result.posture_result == PostureResult.DENY
    assert result.reason_code == "DEVICE_ID_MISSING_OR_INVALID"
    assert result.is_stale is True


def test_missing_device_allows_explicit_policy_controlled_step_up(
    posture_db: tuple[Session, User, User],
) -> None:
    """Verify policy flag can require explicit step-up instead of hard deny when missing."""
    db, alice, _ = posture_db

    result = evaluate_device_posture(
        db,
        user_id=alice.id,
        device_id=None,
        allow_step_up_on_missing_device=True,
    )

    assert result.posture_result == PostureResult.STEP_UP_REQUIRED
    assert result.reason_code == "DEVICE_INFO_MISSING_STEP_UP"


def test_unknown_device_uuid_fails_closed(
    posture_db: tuple[Session, User, User],
) -> None:
    """Verify unknown device UUID fails closed with DEVICE_UNKNOWN_NOT_FOUND."""
    db, alice, _ = posture_db
    unknown_id = uuid.uuid4()

    result = evaluate_device_posture(db, user_id=alice.id, device_id=unknown_id)

    assert result.device_id == unknown_id
    assert result.registration_status == "UNKNOWN"
    assert result.compliance_status == ComplianceStatus.UNKNOWN.value
    assert result.posture_result == PostureResult.DENY
    assert result.reason_code == "DEVICE_UNKNOWN_NOT_FOUND"


def test_device_ownership_mismatch_fails_closed_without_leaking_owner(
    posture_db: tuple[Session, User, User],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify device belonging to another user is denied without leaking owner details."""
    db, alice, bob = posture_db
    now = datetime.now(UTC)
    bob_device = _create_device(
        db,
        owner_id=bob.id,
        registration_status=RegistrationStatus.REGISTERED,
        compliance_status=ComplianceStatus.COMPLIANT,
        last_assessed_at=now,
    )

    with caplog.at_level(logging.INFO):
        result = evaluate_device_posture(
            db,
            user_id=alice.id,
            device_id=bob_device.id,
            now=now,
        )

    assert result.device_id == bob_device.id
    assert result.posture_result == PostureResult.DENY
    assert result.reason_code == "DEVICE_OWNERSHIP_MISMATCH"
    assert str(bob.id) not in caplog.text
    assert "Sensitive-Research-Laptop" not in caplog.text


@pytest.mark.parametrize(
    ("reg_status", "comp_status", "expected_reason"),
    [
        (RegistrationStatus.UNREGISTERED, ComplianceStatus.COMPLIANT, "DEVICE_UNREGISTERED"),
        (RegistrationStatus.REVOKED, ComplianceStatus.COMPLIANT, "DEVICE_REVOKED"),
        (RegistrationStatus.REGISTERED, ComplianceStatus.NON_COMPLIANT, "DEVICE_NON_COMPLIANT"),
        (RegistrationStatus.REGISTERED, ComplianceStatus.UNKNOWN, "DEVICE_COMPLIANCE_UNKNOWN"),
    ],
)
def test_unregistered_revoked_noncompliant_and_unknown_states_denied(
    posture_db: tuple[Session, User, User],
    reg_status: RegistrationStatus,
    comp_status: ComplianceStatus,
    expected_reason: str,
) -> None:
    """Verify unregistered, revoked, non-compliant, and unknown devices never pass."""
    db, alice, _ = posture_db
    now = datetime.now(UTC)
    device = _create_device(
        db,
        owner_id=alice.id,
        registration_status=reg_status,
        compliance_status=comp_status,
        last_assessed_at=now,
    )

    result = evaluate_device_posture(db, user_id=alice.id, device_id=device.id, now=now)

    assert result.device_id == device.id
    assert result.registration_status == reg_status.value
    assert result.compliance_status == comp_status.value
    assert result.posture_result == PostureResult.DENY
    assert result.reason_code == expected_reason


def test_missing_or_stale_assessment_treated_as_unsafe(
    posture_db: tuple[Session, User, User],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify missing or stale device assessments fail closed per threshold."""
    db, alice, _ = posture_db
    monkeypatch.setenv("DEVICE_POSTURE_MAX_AGE_MINUTES", "15")
    get_settings.cache_clear()
    now = datetime.now(UTC)

    # Missing last_assessed_at
    unassessed = _create_device(
        db,
        owner_id=alice.id,
        registration_status=RegistrationStatus.REGISTERED,
        compliance_status=ComplianceStatus.COMPLIANT,
        last_assessed_at=None,
    )
    res_missing = evaluate_device_posture(db, user_id=alice.id, device_id=unassessed.id, now=now)
    assert res_missing.posture_result == PostureResult.DENY
    assert res_missing.reason_code == "DEVICE_ASSESSMENT_MISSING"
    assert res_missing.is_stale is True

    # Stale assessment (16 minutes old > 15 minute threshold)
    stale_device = _create_device(
        db,
        owner_id=alice.id,
        registration_status=RegistrationStatus.REGISTERED,
        compliance_status=ComplianceStatus.COMPLIANT,
        last_assessed_at=now - timedelta(minutes=16),
    )
    res_stale = evaluate_device_posture(db, user_id=alice.id, device_id=stale_device.id, now=now)
    assert res_stale.posture_result == PostureResult.DENY
    assert res_stale.reason_code == "DEVICE_POSTURE_STALE"
    assert res_stale.is_stale is True
    assert res_stale.max_age_minutes == 15


def test_compliant_owned_registered_recent_device_passes_and_records_audit(
    posture_db: tuple[Session, User, User],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify valid device passes posture evaluation and records sanitized audit event."""
    db, alice, _ = posture_db
    now = datetime.now(UTC)
    assessed_at = now - timedelta(minutes=5)
    device = _create_device(
        db,
        owner_id=alice.id,
        registration_status=RegistrationStatus.REGISTERED,
        compliance_status=ComplianceStatus.COMPLIANT,
        last_assessed_at=assessed_at,
    )

    with caplog.at_level(logging.INFO):
        result = evaluate_device_posture(db, user_id=alice.id, device_id=device.id, now=now)

    assert result.device_id == device.id
    assert result.registration_status == RegistrationStatus.REGISTERED.value
    assert result.compliance_status == ComplianceStatus.COMPLIANT.value
    assert result.last_assessment == assessed_at
    assert result.posture_result == PostureResult.PASS
    assert result.reason_code == "DEVICE_POSTURE_COMPLIANT"
    assert result.is_stale is False
    assert result.is_simulated is True

    audit = db.scalar(
        select(AuditEvent).where(
            AuditEvent.event_type == "DEVICE_POSTURE_EVALUATED",
            AuditEvent.resource_id == str(device.id),
        )
    )
    assert audit is not None
    assert audit.actor_user_id == alice.id
    assert audit.decision == PostureResult.PASS.value
    assert audit.reason_code == "DEVICE_POSTURE_COMPLIANT"
    assert "Sensitive-Research-Laptop" not in str(audit.details)
    assert alice.email not in caplog.text
