"""Dedicated device posture evaluation service for Zero Trust context checks."""

import logging
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.service import record_audit_event
from app.config import get_settings
from app.devices.models import Device
from app.schemas.devices import (
    ComplianceStatus,
    DevicePostureEvaluation,
    PostureResult,
    RegistrationStatus,
)

logger = logging.getLogger(__name__)


def _parse_device_uuid(device_id: UUID | str | None) -> UUID | None:
    """Safely parse a device UUID, returning None when missing or malformed."""
    if device_id is None:
        return None
    if isinstance(device_id, UUID):
        return device_id
    cleaned = device_id.strip()
    if not cleaned:
        return None
    try:
        return UUID(cleaned)
    except ValueError:
        return None


def _record_posture_evaluation(
    db: Session,
    *,
    user_id: UUID,
    evaluation: DevicePostureEvaluation,
    record_audit: bool,
) -> None:
    """Record posture evaluation outcome in audit logs without sensitive data."""
    if record_audit:
        record_audit_event(
            db,
            event_type="DEVICE_POSTURE_EVALUATED",
            actor_user_id=user_id,
            resource_type="device",
            resource_id=str(evaluation.device_id) if evaluation.device_id else None,
            action="evaluate_posture",
            decision=evaluation.posture_result.value,
            reason_code=evaluation.reason_code,
            details={
                "registration_status": evaluation.registration_status,
                "compliance_status": evaluation.compliance_status,
                "last_assessment": (
                    evaluation.last_assessment.isoformat()
                    if evaluation.last_assessment is not None
                    else None
                ),
                "is_stale": evaluation.is_stale,
                "max_age_minutes": evaluation.max_age_minutes,
                "is_simulated": evaluation.is_simulated,
            },
        )
        db.flush()

    log_method = logger.info if evaluation.posture_result == PostureResult.PASS else logger.warning
    log_method(
        "Device posture evaluated",
        extra={
            "device_id": str(evaluation.device_id) if evaluation.device_id else None,
            "posture_result": evaluation.posture_result.value,
            "reason_code": evaluation.reason_code,
            "is_stale": evaluation.is_stale,
        },
    )


def evaluate_device_posture(
    db: Session,
    *,
    user_id: UUID,
    device_id: UUID | str | None,
    allow_step_up_on_missing_device: bool = False,
    max_age_minutes: int | None = None,
    now: datetime | None = None,
    record_audit: bool = True,
) -> DevicePostureEvaluation:
    """Evaluate device existence, ownership, registration, compliance, and freshness.

    Fails closed by default on missing, unknown, mismatched, revoked,
    non-compliant, or stale posture inputs.
    """
    settings = get_settings()
    threshold_minutes = (
        settings.device_posture_max_age_minutes if max_age_minutes is None else max_age_minutes
    )
    check_time = now or datetime.now(UTC)

    parsed_id = _parse_device_uuid(device_id)
    if parsed_id is None:
        result = DevicePostureEvaluation(
            device_id=None,
            registration_status="UNKNOWN",
            compliance_status=ComplianceStatus.UNKNOWN.value,
            last_assessment=None,
            posture_result=(
                PostureResult.STEP_UP_REQUIRED
                if allow_step_up_on_missing_device
                else PostureResult.DENY
            ),
            reason_code=(
                "DEVICE_INFO_MISSING_STEP_UP"
                if allow_step_up_on_missing_device
                else "DEVICE_ID_MISSING_OR_INVALID"
            ),
            is_stale=True,
            max_age_minutes=threshold_minutes,
            is_simulated=True,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    device = db.scalar(select(Device).where(Device.id == parsed_id))
    if device is None:
        result = DevicePostureEvaluation(
            device_id=parsed_id,
            registration_status="UNKNOWN",
            compliance_status=ComplianceStatus.UNKNOWN.value,
            last_assessment=None,
            posture_result=PostureResult.DENY,
            reason_code="DEVICE_UNKNOWN_NOT_FOUND",
            is_stale=True,
            max_age_minutes=threshold_minutes,
            is_simulated=True,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    last_assessment = (
        device.last_assessed_at.replace(tzinfo=UTC)
        if device.last_assessed_at is not None and device.last_assessed_at.tzinfo is None
        else device.last_assessed_at
    )

    if device.owner_id != user_id:
        result = DevicePostureEvaluation(
            device_id=device.id,
            registration_status=device.registration_status,
            compliance_status=device.compliance_status,
            last_assessment=last_assessment,
            posture_result=PostureResult.DENY,
            reason_code="DEVICE_OWNERSHIP_MISMATCH",
            is_stale=last_assessment is None,
            max_age_minutes=threshold_minutes,
            is_simulated=device.is_simulated,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    if device.registration_status == RegistrationStatus.REVOKED.value:
        result = DevicePostureEvaluation(
            device_id=device.id,
            registration_status=device.registration_status,
            compliance_status=device.compliance_status,
            last_assessment=last_assessment,
            posture_result=PostureResult.DENY,
            reason_code="DEVICE_REVOKED",
            is_stale=last_assessment is None,
            max_age_minutes=threshold_minutes,
            is_simulated=device.is_simulated,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    if device.registration_status != RegistrationStatus.REGISTERED.value:
        result = DevicePostureEvaluation(
            device_id=device.id,
            registration_status=device.registration_status,
            compliance_status=device.compliance_status,
            last_assessment=last_assessment,
            posture_result=PostureResult.DENY,
            reason_code="DEVICE_UNREGISTERED",
            is_stale=last_assessment is None,
            max_age_minutes=threshold_minutes,
            is_simulated=device.is_simulated,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    if device.compliance_status == ComplianceStatus.NON_COMPLIANT.value:
        result = DevicePostureEvaluation(
            device_id=device.id,
            registration_status=device.registration_status,
            compliance_status=device.compliance_status,
            last_assessment=last_assessment,
            posture_result=PostureResult.DENY,
            reason_code="DEVICE_NON_COMPLIANT",
            is_stale=last_assessment is None,
            max_age_minutes=threshold_minutes,
            is_simulated=device.is_simulated,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    if device.compliance_status != ComplianceStatus.COMPLIANT.value:
        result = DevicePostureEvaluation(
            device_id=device.id,
            registration_status=device.registration_status,
            compliance_status=device.compliance_status,
            last_assessment=last_assessment,
            posture_result=PostureResult.DENY,
            reason_code="DEVICE_COMPLIANCE_UNKNOWN",
            is_stale=last_assessment is None,
            max_age_minutes=threshold_minutes,
            is_simulated=device.is_simulated,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    if last_assessment is None:
        result = DevicePostureEvaluation(
            device_id=device.id,
            registration_status=device.registration_status,
            compliance_status=device.compliance_status,
            last_assessment=None,
            posture_result=PostureResult.DENY,
            reason_code="DEVICE_ASSESSMENT_MISSING",
            is_stale=True,
            max_age_minutes=threshold_minutes,
            is_simulated=device.is_simulated,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    age = check_time - last_assessment
    if age < timedelta(0) or age > timedelta(minutes=threshold_minutes):
        result = DevicePostureEvaluation(
            device_id=device.id,
            registration_status=device.registration_status,
            compliance_status=device.compliance_status,
            last_assessment=last_assessment,
            posture_result=PostureResult.DENY,
            reason_code="DEVICE_POSTURE_STALE",
            is_stale=True,
            max_age_minutes=threshold_minutes,
            is_simulated=device.is_simulated,
        )
        _record_posture_evaluation(
            db, user_id=user_id, evaluation=result, record_audit=record_audit
        )
        return result

    result = DevicePostureEvaluation(
        device_id=device.id,
        registration_status=device.registration_status,
        compliance_status=device.compliance_status,
        last_assessment=last_assessment,
        posture_result=PostureResult.PASS,
        reason_code="DEVICE_POSTURE_COMPLIANT",
        is_stale=False,
        max_age_minutes=threshold_minutes,
        is_simulated=device.is_simulated,
    )
    _record_posture_evaluation(db, user_id=user_id, evaluation=result, record_audit=record_audit)
    return result
