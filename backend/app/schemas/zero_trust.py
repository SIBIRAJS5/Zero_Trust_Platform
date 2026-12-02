"""Pydantic v2 schemas for the Policy Decision Point (PDP)."""

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ResourceSensitivity(StrEnum):
    """Resource sensitivity classification levels."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


class DecisionOutcome(StrEnum):
    """Exact set of decisions returned by the Policy Decision Point."""

    PERMIT = "PERMIT"
    DENY = "DENY"
    STEP_UP = "STEP_UP"


class NetworkZone(StrEnum):
    """Categorized source network locations evaluated as context."""

    CAMPUS_LAN = "campus_lan"
    APPROVED_VPN = "approved_vpn"
    EXTERNAL_UNTRUSTED = "external_untrusted"
    UNKNOWN = "unknown"


class ContextSignalStatus(StrEnum):
    """Evaluation status for individual contextual signals and overall context."""

    NORMAL = "NORMAL"
    SUSPICIOUS = "SUSPICIOUS"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"


class SessionStatusCategory(StrEnum):
    """Server-side session lifecycle states observed during context evaluation."""

    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    UNKNOWN = "UNKNOWN"


class RiskLevel(StrEnum):
    """Categorized risk bands derived from configurable thresholds."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class RiskContribution(BaseModel):
    """Single non-overlapping risk factor contribution with explanation."""

    category: str
    factor_key: str
    weight: int = Field(ge=0)
    reason_code: str
    description: str


class RiskAssessment(BaseModel):
    """Deterministic, explainable risk-scoring output normalized to 0-100."""

    risk_score: int = Field(ge=0, le=100)
    raw_score: int = Field(ge=0)
    risk_level: RiskLevel
    recommended_outcome: DecisionOutcome
    contributions: list[RiskContribution] = Field(default_factory=list)
    thresholds_applied: dict[str, int]
    model_assumption_note: str
    evaluated_at: datetime


class ResourceContextRequirement(BaseModel):
    """Resource-specific context thresholds and access window requirements."""

    resource_id: str
    require_compliant_device: bool = True
    max_posture_age_minutes: int = Field(default=15, ge=1, le=1440)
    max_session_age_seconds: int = Field(default=600, ge=60, le=86400)
    allowed_network_zones: frozenset[NetworkZone]
    suspicious_network_zones: frozenset[NetworkZone] = Field(default_factory=frozenset)
    permitted_utc_hours: tuple[int, int]


class ContextEvaluationResult(BaseModel):
    """Structured, timestamped context evaluation record without personal geolocation."""

    evaluated_at: datetime
    resource_id: str
    overall_status: ContextSignalStatus
    device_compliance_status: str
    device_signal_status: ContextSignalStatus
    device_observed_at: datetime | None = None
    session_status: SessionStatusCategory
    session_age_seconds: int | None = None
    session_signal_status: ContextSignalStatus
    session_observed_at: datetime | None = None
    current_timestamp: datetime
    permitted_window_utc: tuple[int, int] | None = None
    within_access_window: bool
    window_signal_status: ContextSignalStatus
    network_category: NetworkZone
    network_signal_status: ContextSignalStatus
    network_observed_at: datetime
    untrusted_client_signals_ignored: list[str] = Field(default_factory=list)
    risk_indicators: list[str] = Field(default_factory=list)
    privacy_minimized: bool = True


class SubjectContext(BaseModel):
    """Trusted server-side subject identity and permissions."""

    model_config = ConfigDict(str_strip_whitespace=True)

    user_id: UUID | None = None
    username: str | None = None
    is_active: bool = False
    trusted_role: str | None = None
    permissions: set[tuple[str, str]] = Field(default_factory=set)
    attributes: dict[str, Any] = Field(default_factory=dict)
    # Untrusted field purely for testing/verifying that client-supplied roles are ignored.
    client_claimed_role: str | None = None


class DeviceContext(BaseModel):
    """Server-evaluated device posture attributes."""

    device_id: UUID | None = None
    registration_status: str | None = None
    compliance_status: str | None = None
    last_assessment: datetime | None = None
    is_stale: bool = True
    posture_result: str | None = None


class ResourceContext(BaseModel):
    """Target resource identity and sensitivity classification."""

    model_config = ConfigDict(str_strip_whitespace=True)

    resource_id: str | None = None
    sensitivity: ResourceSensitivity | None = None


class SessionContext(BaseModel):
    """Active server-side session and risk state."""

    session_id: UUID | None = None
    is_active: bool = False
    mfa_enabled: bool = False
    mfa_verified: bool = False
    risk_score: int | None = None


class EnvironmentContext(BaseModel):
    """Request timestamp and network context."""

    request_timestamp: datetime | None = None
    network_zone: NetworkZone | None = None


class PolicyRule(BaseModel):
    """Machine-readable Zero Trust authorization rule."""

    policy_id: str
    description: str
    priority: int = Field(ge=1)
    effect: DecisionOutcome = DecisionOutcome.PERMIT
    allowed_roles: frozenset[str]
    required_attributes: dict[str, Any] = Field(default_factory=dict)
    resource_id: str
    actions: frozenset[str]
    require_registered_device: bool = True
    require_compliant_device: bool = True
    require_mfa: bool = False
    allowed_network_zones: frozenset[NetworkZone] = Field(
        default_factory=lambda: frozenset({NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN})
    )
    step_up_network_zones: frozenset[NetworkZone] = Field(default_factory=frozenset)
    allowed_utc_hours: tuple[int, int] | None = None  # inclusive start, exclusive end (0-24)
    step_up_risk_threshold: int = Field(default=40, ge=0, le=100)
    deny_risk_threshold: int = Field(default=70, ge=0, le=100)


class PdpEvaluationRequest(BaseModel):
    """Complete input bundle evaluated by the Policy Decision Point."""

    subject: SubjectContext
    device: DeviceContext | None = None
    resource: ResourceContext
    action: str | None = None
    session: SessionContext
    environment: EnvironmentContext
    extra_metadata: dict[str, Any] = Field(default_factory=dict)


class PdpDecision(BaseModel):
    """Explainable decision record produced by the Policy Decision Point."""

    decision_id: UUID
    outcome: DecisionOutcome
    reason_code: str
    policy_id: str
    evaluated_inputs: dict[str, Any]
    risk_score: int
    timestamp: datetime

