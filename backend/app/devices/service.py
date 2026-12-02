"""Device registration and simulated posture management service."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.service import AuthenticatedPrincipal
from app.devices.models import Device, DevicePostureHistory
from app.identity.models import RoleName
from app.schemas.devices import (
    ComplianceStatus,
    DevicePostureUpdateRequest,
    DeviceRegisterRequest,
    RegistrationStatus,
)


def register_device(
    db: Session,
    principal: AuthenticatedPrincipal,
    payload: DeviceRegisterRequest,
) -> Device:
    """Register a device bound strictly to the authenticated user with UNKNOWN compliance."""
    now = datetime.now(UTC)
    device = Device(
        owner_id=principal.user.id,
        device_name=payload.device_name,
        operating_system=payload.operating_system,
        registration_status=RegistrationStatus.REGISTERED.value,
        compliance_status=ComplianceStatus.UNKNOWN.value,
        is_simulated=True,
        last_assessed_at=None,
    )
    db.add(device)
    db.flush()

    db.add(
        DevicePostureHistory(
            device_id=device.id,
            actor_user_id=principal.user.id,
            previous_registration_status=None,
            new_registration_status=device.registration_status,
            previous_compliance_status=None,
            new_compliance_status=device.compliance_status,
            is_simulated=True,
            reason="Initial device registration; simulated compliance defaults to UNKNOWN.",
            assessed_at=now,
        )
    )
    record_audit_event(
        db,
        event_type="DEVICE_REGISTERED",
        actor_user_id=principal.user.id,
        resource_type="device",
        resource_id=str(device.id),
        action="register",
        decision="PERMIT",
        reason_code="DEVICE_REGISTERED_UNKNOWN_POSTURE",
        details={
            "owner_id": str(device.owner_id),
            "device_name": device.device_name,
            "operating_system": device.operating_system,
            "registration_status": device.registration_status,
            "compliance_status": device.compliance_status,
            "is_simulated": True,
        },
    )
    db.commit()
    db.refresh(device)
    return device


def list_user_devices(db: Session, owner_id: UUID) -> list[Device]:
    """Return all devices owned by the given user."""
    return list(
        db.scalars(
            select(Device)
            .where(Device.owner_id == owner_id)
            .order_by(Device.created_at.desc())
        )
    )


def list_all_devices(db: Session) -> list[Device]:
    """Return all devices across all users (for authorized administrators)."""
    return list(db.scalars(select(Device).order_by(Device.created_at.desc())))


def get_device_for_actor(
    db: Session,
    device_id: UUID,
    principal: AuthenticatedPrincipal,
) -> Device:
    """Fetch a device while enforcing owner-or-ADMIN authorization."""
    device = db.scalar(select(Device).where(Device.id == device_id))
    if device is None:
        raise AppException(
            "Device not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="DEVICE_NOT_FOUND",
        )

    is_owner = device.owner_id == principal.user.id
    is_admin = principal.role_name == RoleName.ADMIN.value
    if not is_owner and not is_admin:
        raise AppException(
            "You do not have permission to access this device.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )
    return device


def update_device_posture(
    db: Session,
    device_id: UUID,
    actor: AuthenticatedPrincipal,
    payload: DevicePostureUpdateRequest,
) -> Device:
    """Update simulated device posture (ADMIN only) and record history + audit event."""
    device = db.scalar(select(Device).where(Device.id == device_id))
    if device is None:
        raise AppException(
            "Device not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="DEVICE_NOT_FOUND",
        )

    if actor.role_name != RoleName.ADMIN.value:
        record_audit_event(
            db,
            event_type="DEVICE_POSTURE_UPDATE_DENIED",
            actor_user_id=actor.user.id,
            resource_type="device",
            resource_id=str(device.id),
            action="update_posture",
            decision="DENY",
            reason_code="ADMIN_ROLE_REQUIRED_FOR_POSTURE_SIMULATION",
            details={
                "attempted_compliance_status": payload.compliance_status.value,
                "device_owner_id": str(device.owner_id),
            },
        )
        db.commit()
        raise AppException(
            "Only authorized administrators may update simulated device compliance.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )

    now = datetime.now(UTC)
    prev_reg = device.registration_status
    prev_comp = device.compliance_status

    if payload.registration_status is not None:
        device.registration_status = payload.registration_status.value

    if device.registration_status in (
        RegistrationStatus.UNREGISTERED.value,
        RegistrationStatus.REVOKED.value,
    ):
        device.compliance_status = ComplianceStatus.UNKNOWN.value
    else:
        device.compliance_status = payload.compliance_status.value

    device.last_assessed_at = now

    reason_text = payload.reason or "Administrator updated simulated device posture."
    db.add(
        DevicePostureHistory(
            device_id=device.id,
            actor_user_id=actor.user.id,
            previous_registration_status=prev_reg,
            new_registration_status=device.registration_status,
            previous_compliance_status=prev_comp,
            new_compliance_status=device.compliance_status,
            is_simulated=True,
            reason=reason_text,
            assessed_at=now,
        )
    )
    record_audit_event(
        db,
        event_type="DEVICE_POSTURE_UPDATED",
        actor_user_id=actor.user.id,
        resource_type="device",
        resource_id=str(device.id),
        action="update_posture",
        decision="PERMIT",
        reason_code="SIMULATED_POSTURE_UPDATED",
        details={
            "previous_registration_status": prev_reg,
            "new_registration_status": device.registration_status,
            "previous_compliance_status": prev_comp,
            "new_compliance_status": device.compliance_status,
            "is_simulated": True,
            "reason": reason_text,
        },
    )
    db.commit()
    db.refresh(device)
    return device


def unregister_device(
    db: Session,
    device_id: UUID,
    actor: AuthenticatedPrincipal,
) -> Device:
    """Mark a device UNREGISTERED and reset compliance to UNKNOWN (owner or ADMIN)."""
    device = get_device_for_actor(db, device_id, actor)
    now = datetime.now(UTC)
    prev_reg = device.registration_status
    prev_comp = device.compliance_status

    device.registration_status = RegistrationStatus.UNREGISTERED.value
    device.compliance_status = ComplianceStatus.UNKNOWN.value
    device.last_assessed_at = now

    db.add(
        DevicePostureHistory(
            device_id=device.id,
            actor_user_id=actor.user.id,
            previous_registration_status=prev_reg,
            new_registration_status=device.registration_status,
            previous_compliance_status=prev_comp,
            new_compliance_status=device.compliance_status,
            is_simulated=True,
            reason="Device unregistered.",
            assessed_at=now,
        )
    )
    record_audit_event(
        db,
        event_type="DEVICE_UNREGISTERED",
        actor_user_id=actor.user.id,
        resource_type="device",
        resource_id=str(device.id),
        action="unregister",
        decision="PERMIT",
        reason_code="DEVICE_UNREGISTERED",
        details={
            "previous_registration_status": prev_reg,
            "new_registration_status": device.registration_status,
            "previous_compliance_status": prev_comp,
            "new_compliance_status": device.compliance_status,
        },
    )
    db.commit()
    db.refresh(device)
    return device


def list_device_posture_history(
    db: Session,
    device_id: UUID,
    actor: AuthenticatedPrincipal,
) -> list[DevicePostureHistory]:
    """Return status transitions for a device accessible by the caller."""
    device = get_device_for_actor(db, device_id, actor)
    return list(
        db.scalars(
            select(DevicePostureHistory)
            .where(DevicePostureHistory.device_id == device.id)
            .order_by(DevicePostureHistory.assessed_at.desc())
        )
    )

