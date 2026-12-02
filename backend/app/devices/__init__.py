"""Device registration and simulated posture management module."""

from app.devices.models import Device, DevicePostureHistory
from app.devices.posture_evaluator import evaluate_device_posture
from app.devices.router import router as devices_router
from app.schemas.devices import (
    ComplianceStatus,
    DevicePostureEvaluation,
    PostureResult,
    RegistrationStatus,
)

__all__ = [
    "ComplianceStatus",
    "Device",
    "DevicePostureEvaluation",
    "DevicePostureHistory",
    "PostureResult",
    "RegistrationStatus",
    "devices_router",
    "evaluate_device_posture",
]
