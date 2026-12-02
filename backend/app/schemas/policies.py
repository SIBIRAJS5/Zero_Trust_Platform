"""Pydantic v2 schemas for database-backed policy management with strict validation."""

import re
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.identity import RoleName
from app.schemas.zero_trust import DecisionOutcome, NetworkZone

_POLICY_ID_RE = re.compile(r"^[A-Z][A-Z0-9_-]{2,79}$")
_RESOURCE_ACTIONS: dict[str, frozenset[str]] = {
    "lab-notes": frozenset({"read", "write"}),
    "research-datasets": frozenset({"read", "upload", "delete"}),
    "policy-admin": frozenset({"read", "administer"}),
    "research-documents": frozenset({"read", "upload", "delete"}),
    "admin-reports": frozenset({"read", "create"}),
    "user-management": frozenset({"read", "manage"}),
}
_ALLOWED_ROLE_NAMES = frozenset(r.value for r in RoleName)


class SubjectConditions(BaseModel):
    """Validated role and attribute conditions on a policy."""

    model_config = ConfigDict(extra="forbid")

    roles: list[str] = Field(min_length=1)
    attributes: dict[str, str | int | float | bool | list[str]] = Field(default_factory=dict)

    @field_validator("roles")
    @classmethod
    def validate_roles(cls, value: list[str]) -> list[str]:
        normalized: list[str] = []
        for item in value:
            role_name = item.strip().upper()
            if role_name not in _ALLOWED_ROLE_NAMES:
                raise ValueError(f"Unsupported role '{item}' in subject_conditions.roles.")
            if role_name not in normalized:
                normalized.append(role_name)
        return normalized

    @field_validator("attributes")
    @classmethod
    def validate_attributes(
        cls, value: dict[str, str | int | float | bool | list[str]]
    ) -> dict[str, str | int | float | bool | list[str]]:
        for k in value:
            if not k.strip():
                raise ValueError("Attribute keys must not be empty.")
        return value


class DeviceConditions(BaseModel):
    """Validated device posture requirements on a policy."""

    model_config = ConfigDict(extra="forbid")

    require_registered: bool = True
    require_compliant: bool = True


class ContextConditions(BaseModel):
    """Validated network and temporal window conditions on a policy."""

    model_config = ConfigDict(extra="forbid")

    allowed_network_zones: list[NetworkZone] = Field(
        default_factory=lambda: [NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN]
    )
    step_up_network_zones: list[NetworkZone] = Field(default_factory=list)
    allowed_utc_hours: tuple[int, int] | None = (0, 24)

    @field_validator("allowed_utc_hours")
    @classmethod
    def validate_utc_hours(cls, value: tuple[int, int] | None) -> tuple[int, int] | None:
        if value is None:
            return None
        start_hour, end_hour = value
        if not (0 <= start_hour <= 23) or not (1 <= end_hour <= 24):
            raise ValueError("allowed_utc_hours must have start in [0, 23] and end in [1, 24].")
        if start_hour == end_hour:
            raise ValueError("allowed_utc_hours start and end cannot be equal.")
        return (start_hour, end_hour)


class PolicyCreate(BaseModel):
    """Validated input schema for creating a Zero Trust access policy."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    policy_id: str = Field(min_length=3, max_length=80)
    policy_name: str = Field(min_length=3, max_length=150)
    description: str = Field(min_length=3, max_length=500)
    subject_conditions: SubjectConditions
    device_conditions: DeviceConditions = Field(default_factory=DeviceConditions)
    resource: str = Field(min_length=2, max_length=100)
    allowed_actions: list[str] = Field(min_length=1)
    context_conditions: ContextConditions = Field(default_factory=ContextConditions)
    risk_threshold: int = Field(default=40, ge=0, le=100)
    deny_risk_threshold: int = Field(default=70, ge=0, le=100)
    require_mfa: bool = False
    decision: DecisionOutcome = DecisionOutcome.PERMIT
    priority: int = Field(default=100, ge=1, le=10000)
    is_enabled: bool = True

    @field_validator("policy_id")
    @classmethod
    def validate_policy_id(cls, value: str) -> str:
        upper = value.upper()
        if not _POLICY_ID_RE.match(upper):
            raise ValueError("policy_id must match ^[A-Z][A-Z0-9_-]{2,79}$.")
        return upper

    @field_validator("resource")
    @classmethod
    def validate_resource(cls, value: str) -> str:
        lower = value.lower()
        if lower not in _RESOURCE_ACTIONS:
            raise ValueError(f"Unknown resource '{value}'.")
        return lower

    @model_validator(mode="after")
    def validate_actions_and_thresholds(self) -> "PolicyCreate":
        valid_actions = _RESOURCE_ACTIONS[self.resource]
        normalized_actions: list[str] = []
        for action in self.allowed_actions:
            act = action.strip().lower()
            if act not in valid_actions:
                raise ValueError(
                    f"Action '{action}' is not valid for resource '{self.resource}'."
                )
            if act not in normalized_actions:
                normalized_actions.append(act)
        self.allowed_actions = normalized_actions

        if self.risk_threshold > self.deny_risk_threshold:
            raise ValueError("risk_threshold must not exceed deny_risk_threshold.")
        return self


class PolicyUpdate(BaseModel):
    """Validated input schema for modifying an existing Zero Trust policy."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    policy_name: str | None = Field(default=None, min_length=3, max_length=150)
    description: str | None = Field(default=None, min_length=3, max_length=500)
    subject_conditions: SubjectConditions | None = None
    device_conditions: DeviceConditions | None = None
    allowed_actions: list[str] | None = Field(default=None, min_length=1)
    context_conditions: ContextConditions | None = None
    risk_threshold: int | None = Field(default=None, ge=0, le=100)
    deny_risk_threshold: int | None = Field(default=None, ge=0, le=100)
    require_mfa: bool | None = None
    decision: DecisionOutcome | None = None
    priority: int | None = Field(default=None, ge=1, le=10000)
    is_enabled: bool | None = None


class PolicyRead(BaseModel):
    """Serialized representation of a stored Zero Trust policy."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    policy_id: str
    policy_name: str
    description: str
    subject_conditions: dict[str, Any]
    device_conditions: dict[str, Any]
    resource: str
    allowed_actions: list[str]
    context_conditions: dict[str, Any]
    risk_threshold: int
    deny_risk_threshold: int
    require_mfa: bool
    decision: DecisionOutcome
    priority: int
    is_enabled: bool
    version: int
    created_by: UUID | None = None
    created_at: datetime
    updated_at: datetime


class PolicyAuditLogRead(BaseModel):
    """Serialized policy modification audit record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    changed_at: datetime
    policy_db_id: UUID | None = None
    policy_id: str
    actor_user_id: UUID | None = None
    change_type: str
    outcome: str
    reason_code: str
    before_state: dict[str, Any] | None = None
    after_state: dict[str, Any] | None = None
