"""Pydantic v2 schemas for simulated device registration and posture management."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RegistrationStatus(StrEnum):
    """Simulated device registration states."""

    REGISTERED = "REGISTERED"
    UNREGISTERED = "UNREGISTERED"
    REVOKED = "REVOKED"


class ComplianceStatus(StrEnum):
    """Simulated endpoint compliance states (lab model, not real EDR telemetry)."""

    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"
    UNKNOWN = "UNKNOWN"


class PostureResult(StrEnum):
    """Structured posture evaluation outcomes for Zero Trust enforcement."""

    PASS = "PASS"
    DENY = "DENY"
    STEP_UP_REQUIRED = "STEP_UP_REQUIRED"


class DeviceRegisterRequest(BaseModel):
    """Client input for registering a device.

    Owner identity, registration status, and compliance status are strictly assigned
    server-side; any client-supplied posture or ownership fields are ignored.
    """

    model_config = ConfigDict(str_strip_whitespace=True, extra="ignore")

    device_name: str = Field(min_length=2, max_length=120)
    operating_system: str = Field(min_length=2, max_length=64)


class DevicePostureUpdateRequest(BaseModel):
    """Administrator-only request to update simulated device compliance/registration."""

    model_config = ConfigDict(str_strip_whitespace=True)

    compliance_status: ComplianceStatus
    registration_status: RegistrationStatus | None = None
    reason: str | None = Field(default=None, max_length=255)


class DeviceRead(BaseModel):
    """Serialized device record including simulated posture state."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    owner_id: UUID
    device_name: str
    operating_system: str
    registration_status: RegistrationStatus
    compliance_status: ComplianceStatus
    is_simulated: bool
    last_assessed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class DevicePostureHistoryRead(BaseModel):
    """Recorded device status transition entry."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    device_id: UUID
    actor_user_id: UUID | None = None
    previous_registration_status: str | None = None
    new_registration_status: str
    previous_compliance_status: str | None = None
    new_compliance_status: str
    is_simulated: bool
    reason: str | None = None
    assessed_at: datetime


class DevicePostureEvaluation(BaseModel):
    """Structured result emitted by the dedicated device posture evaluation service."""

    device_id: UUID | None = None
    registration_status: str
    compliance_status: str
    last_assessment: datetime | None = None
    posture_result: PostureResult
    reason_code: str
    is_stale: bool = False
    max_age_minutes: int
    is_simulated: bool = True

