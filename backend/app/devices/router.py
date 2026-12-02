"""Device registration and simulated posture API endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.authentication.dependencies import get_current_principal, require_admin
from app.authentication.service import AuthenticatedPrincipal
from app.database.session import get_db
from app.devices.service import (
    get_device_for_actor,
    list_all_devices,
    list_device_posture_history,
    list_user_devices,
    register_device,
    unregister_device,
    update_device_posture,
)
from app.schemas.devices import (
    DevicePostureHistoryRead,
    DevicePostureUpdateRequest,
    DeviceRead,
    DeviceRegisterRequest,
)

router = APIRouter(prefix="/devices", tags=["devices"])

DbSession = Annotated[Session, Depends(get_db)]
CurrentPrincipal = Annotated[AuthenticatedPrincipal, Depends(get_current_principal)]
AdminPrincipal = Annotated[AuthenticatedPrincipal, Depends(require_admin)]


@router.post(
    "/register",
    response_model=DeviceRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register a user-owned device (simulated compliance defaults to UNKNOWN)",
)
def register_user_device(
    payload: DeviceRegisterRequest,
    principal: CurrentPrincipal,
    db: DbSession,
) -> DeviceRead:
    """Register a device bound to the authenticated caller."""
    device = register_device(db, principal, payload)
    return DeviceRead.model_validate(device)


@router.get(
    "",
    response_model=list[DeviceRead],
    summary="List devices registered to the authenticated user",
)
def get_my_devices(principal: CurrentPrincipal, db: DbSession) -> list[DeviceRead]:
    """Return devices owned by the current authenticated user."""
    devices = list_user_devices(db, principal.user.id)
    return [DeviceRead.model_validate(d) for d in devices]


@router.get(
    "/all",
    response_model=list[DeviceRead],
    summary="List all registered devices across users (ADMIN only)",
)
def get_all_devices(
    _admin_principal: AdminPrincipal,
    db: DbSession,
) -> list[DeviceRead]:
    """Return every device record for administrative review."""
    devices = list_all_devices(db)
    return [DeviceRead.model_validate(d) for d in devices]


@router.get(
    "/{device_id}",
    response_model=DeviceRead,
    summary="Get details for a specific device (owner or ADMIN)",
)
def get_device_detail(
    device_id: UUID,
    principal: CurrentPrincipal,
    db: DbSession,
) -> DeviceRead:
    """Return a single device if owned by the caller or requested by an ADMIN."""
    device = get_device_for_actor(db, device_id, principal)
    return DeviceRead.model_validate(device)


@router.get(
    "/{device_id}/history",
    response_model=list[DevicePostureHistoryRead],
    summary="Get simulated posture transition history for a device",
)
def get_device_history(
    device_id: UUID,
    principal: CurrentPrincipal,
    db: DbSession,
) -> list[DevicePostureHistoryRead]:
    """Return recorded registration and compliance state transitions."""
    history = list_device_posture_history(db, device_id, principal)
    return [DevicePostureHistoryRead.model_validate(item) for item in history]


@router.patch(
    "/{device_id}/posture",
    response_model=DeviceRead,
    summary="Update simulated device compliance posture (ADMIN only)",
)
def patch_device_posture(
    device_id: UUID,
    payload: DevicePostureUpdateRequest,
    principal: CurrentPrincipal,
    db: DbSession,
) -> DeviceRead:
    """Update simulated device compliance/registration status and emit an audit event."""
    device = update_device_posture(db, device_id, principal, payload)
    return DeviceRead.model_validate(device)


@router.post(
    "/{device_id}/unregister",
    response_model=DeviceRead,
    summary="Unregister a device and reset compliance to UNKNOWN",
)
def unregister_user_device(
    device_id: UUID,
    principal: CurrentPrincipal,
    db: DbSession,
) -> DeviceRead:
    """Mark a device UNREGISTERED and record status history and audit log."""
    device = unregister_device(db, device_id, principal)
    return DeviceRead.model_validate(device)

