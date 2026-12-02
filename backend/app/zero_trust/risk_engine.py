"""Deterministic, configurable weighted risk-scoring engine for Zero Trust."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from app.config import get_settings
from app.policies.mfa_policy import ResourceSensitivity
from app.schemas.devices import (
    ComplianceStatus,
    DevicePostureEvaluation,
    PostureResult,
    RegistrationStatus,
)
from app.schemas.zero_trust import (
    ContextEvaluationResult,
    ContextSignalStatus,
    DecisionOutcome,
    NetworkZone,
    RiskAssessment,
    RiskContribution,
    RiskLevel,
    SessionStatusCategory,
)

_MODEL_ASSUMPTION_NOTE = (
    "Configured risk weights and thresholds are laboratory project assumptions, "
    "not universal security standards. Low risk never overrides mandatory permissions "
    "or mandatory device compliance policies."
)


@dataclass(frozen=True)
class RiskScoringConfig:
    """Configurable weights and thresholds for deterministic risk evaluation."""

    unknown_device_weight: int
    non_compliant_device_weight: int
    suspicious_session_weight: int
    unusual_access_time_weight: int
    untrusted_network_weight: int
    unknown_network_weight: int
    vpn_network_weight: int
    sensitive_resource_weight: int
    contextual_anomaly_weight: int
    low_max: int
    medium_max: int

    @classmethod
    def from_settings(cls) -> "RiskScoringConfig":
        """Load risk weights and thresholds from application configuration."""
        settings = get_settings()
        low_max = settings.risk_threshold_low_max
        medium_max = max(low_max, settings.risk_threshold_medium_max)
        return cls(
            unknown_device_weight=settings.risk_weight_unknown_device,
            non_compliant_device_weight=settings.risk_weight_non_compliant_device,
            suspicious_session_weight=settings.risk_weight_suspicious_session,
            unusual_access_time_weight=settings.risk_weight_unusual_access_time,
            untrusted_network_weight=settings.risk_weight_untrusted_network,
            unknown_network_weight=settings.risk_weight_unknown_network,
            vpn_network_weight=settings.risk_weight_vpn_network,
            sensitive_resource_weight=settings.risk_weight_sensitive_resource,
            contextual_anomaly_weight=settings.risk_weight_contextual_anomaly,
            low_max=low_max,
            medium_max=medium_max,
        )


def _add_device_bucket(
    contributions: list[RiskContribution],
    *,
    posture: DevicePostureEvaluation | None,
    context_eval: ContextEvaluationResult,
    cfg: RiskScoringConfig,
) -> None:
    """Evaluate device risk once (mutually exclusive to prevent double-counting)."""
    is_unknown_device = (
        posture is None
        or posture.device_id is None
        or posture.registration_status != RegistrationStatus.REGISTERED.value
        or posture.compliance_status == ComplianceStatus.UNKNOWN.value
        or context_eval.device_signal_status == ContextSignalStatus.UNKNOWN
    )
    if is_unknown_device:
        contributions.append(
            RiskContribution(
                category="device",
                factor_key="unknown_device",
                weight=cfg.unknown_device_weight,
                reason_code="RISK_UNKNOWN_OR_UNREGISTERED_DEVICE",
                description=(
                    "Device is missing, unknown, unregistered, revoked, or has UNKNOWN compliance."
                ),
            )
        )
        return

    is_non_compliant_or_stale = (
        posture.compliance_status == ComplianceStatus.NON_COMPLIANT.value
        or posture.is_stale
        or posture.posture_result == PostureResult.DENY
        or context_eval.device_signal_status
        in {ContextSignalStatus.SUSPICIOUS, ContextSignalStatus.STALE}
    )
    if is_non_compliant_or_stale:
        contributions.append(
            RiskContribution(
                category="device",
                factor_key="non_compliant_device",
                weight=cfg.non_compliant_device_weight,
                reason_code="RISK_NON_COMPLIANT_OR_STALE_DEVICE",
                description=(
                    "Device posture is non-compliant or its last assessment is stale."
                ),
            )
        )


def _add_session_bucket(
    contributions: list[RiskContribution],
    *,
    context_eval: ContextEvaluationResult,
    failed_login_attempts: int,
    cfg: RiskScoringConfig,
) -> None:
    """Evaluate session risk once (deduplicating age, status, and auth anomalies)."""
    triggers: list[str] = []
    if context_eval.session_status != SessionStatusCategory.ACTIVE:
        triggers.append(f"status={context_eval.session_status.value}")
    if context_eval.session_signal_status in {
        ContextSignalStatus.SUSPICIOUS,
        ContextSignalStatus.STALE,
        ContextSignalStatus.UNKNOWN,
    }:
        triggers.append(f"signal={context_eval.session_signal_status.value}")
    if failed_login_attempts >= 3:
        triggers.append(f"recent_failed_logins={failed_login_attempts}")

    if triggers:
        contributions.append(
            RiskContribution(
                category="session",
                factor_key="suspicious_session",
                weight=cfg.suspicious_session_weight,
                reason_code="RISK_SUSPICIOUS_OR_AGED_SESSION",
                description=(
                    "Session exhibits suspicious or degraded state ("
                    + ", ".join(triggers)
                    + ")."
                ),
            )
        )


def _add_temporal_bucket(
    contributions: list[RiskContribution],
    *,
    context_eval: ContextEvaluationResult,
    cfg: RiskScoringConfig,
) -> None:
    """Evaluate access-window timing once."""
    if not context_eval.within_access_window or context_eval.window_signal_status in {
        ContextSignalStatus.SUSPICIOUS,
        ContextSignalStatus.UNKNOWN,
    }:
        contributions.append(
            RiskContribution(
                category="temporal",
                factor_key="unusual_access_time",
                weight=cfg.unusual_access_time_weight,
                reason_code="RISK_UNUSUAL_ACCESS_TIME",
                description=(
                    "Request timestamp falls outside or lacks a permitted UTC access window."
                ),
            )
        )


def _add_network_bucket(
    contributions: list[RiskContribution],
    *,
    context_eval: ContextEvaluationResult,
    cfg: RiskScoringConfig,
) -> None:
    """Evaluate network category once (mutually exclusive)."""
    zone = context_eval.network_category
    if zone == NetworkZone.EXTERNAL_UNTRUSTED:
        contributions.append(
            RiskContribution(
                category="network",
                factor_key="untrusted_network",
                weight=cfg.untrusted_network_weight,
                reason_code="RISK_EXTERNAL_UNTRUSTED_NETWORK",
                description="Request originated from an untrusted external network category.",
            )
        )
    elif zone == NetworkZone.UNKNOWN:
        contributions.append(
            RiskContribution(
                category="network",
                factor_key="unknown_network",
                weight=cfg.unknown_network_weight,
                reason_code="RISK_UNKNOWN_NETWORK_CATEGORY",
                description="Network category is unavailable and treated as elevated risk.",
            )
        )
    elif zone == NetworkZone.APPROVED_VPN and cfg.vpn_network_weight > 0:
        contributions.append(
            RiskContribution(
                category="network",
                factor_key="approved_vpn",
                weight=cfg.vpn_network_weight,
                reason_code="RISK_REMOTE_APPROVED_VPN",
                description="Request originated over remote approved VPN rather than campus LAN.",
            )
        )


def _add_sensitivity_and_anomalies(
    contributions: list[RiskContribution],
    *,
    resource_sensitivity: ResourceSensitivity | None,
    contextual_anomalies: Iterable[str] | None,
    cfg: RiskScoringConfig,
) -> None:
    """Evaluate resource sensitivity and deduplicated contextual anomalies."""
    if resource_sensitivity in {
        ResourceSensitivity.CONFIDENTIAL,
        ResourceSensitivity.RESTRICTED,
    } and cfg.sensitive_resource_weight > 0:
        contributions.append(
            RiskContribution(
                category="resource",
                factor_key="sensitive_resource",
                weight=cfg.sensitive_resource_weight,
                reason_code="RISK_SENSITIVE_RESOURCE_TARGET",
                description=(
                    f"Target resource carries {resource_sensitivity.value} sensitivity."
                ),
            )
        )

    for anomaly_key in sorted({a.strip() for a in (contextual_anomalies or ()) if a.strip()}):
        contributions.append(
            RiskContribution(
                category="anomaly",
                factor_key=anomaly_key,
                weight=cfg.contextual_anomaly_weight,
                reason_code=f"RISK_ANOMALY_{anomaly_key.upper()}",
                description=f"Contextual anomaly detected: {anomaly_key}.",
            )
        )


def classify_risk_score(
    score: int,
    *,
    low_max: int,
    medium_max: int,
) -> tuple[RiskLevel, DecisionOutcome]:
    """Map normalized 0-100 risk score to risk band and recommended outcome."""
    if score <= low_max:
        return RiskLevel.LOW, DecisionOutcome.PERMIT
    if score <= medium_max:
        return RiskLevel.MEDIUM, DecisionOutcome.STEP_UP
    return RiskLevel.HIGH, DecisionOutcome.DENY


def assess_risk(
    *,
    context_eval: ContextEvaluationResult,
    posture: DevicePostureEvaluation | None,
    resource_sensitivity: ResourceSensitivity | None = None,
    failed_login_attempts: int = 0,
    session_risk_adjustment: int = 0,
    session_risk_reason: str | None = None,
    contextual_anomalies: Iterable[str] | None = None,
    config: RiskScoringConfig | None = None,
    now: datetime | None = None,
) -> RiskAssessment:
    """Compute a deterministic, normalized (0-100), explainable risk assessment."""
    cfg = config if config is not None else RiskScoringConfig.from_settings()
    eval_time = now or context_eval.evaluated_at or datetime.now(UTC)
    contributions: list[RiskContribution] = []

    _add_device_bucket(contributions, posture=posture, context_eval=context_eval, cfg=cfg)
    _add_session_bucket(
        contributions,
        context_eval=context_eval,
        failed_login_attempts=max(0, failed_login_attempts),
        cfg=cfg,
    )
    if session_risk_adjustment > 0:
        contributions.append(
            RiskContribution(
                category="session_adjustment",
                factor_key="session_risk_adjustment",
                weight=session_risk_adjustment,
                reason_code="RISK_DYNAMIC_SESSION_ADJUSTMENT",
                description=(
                    session_risk_reason
                    or "Dynamic session risk elevation recorded for continuous evaluation."
                ),
            )
        )
    _add_temporal_bucket(contributions, context_eval=context_eval, cfg=cfg)
    _add_network_bucket(contributions, context_eval=context_eval, cfg=cfg)
    _add_sensitivity_and_anomalies(
        contributions,
        resource_sensitivity=resource_sensitivity,
        contextual_anomalies=contextual_anomalies,
        cfg=cfg,
    )

    raw_score = sum(item.weight for item in contributions)
    normalized_score = max(0, min(raw_score, 100))
    risk_level, recommended_outcome = classify_risk_score(
        normalized_score,
        low_max=cfg.low_max,
        medium_max=cfg.medium_max,
    )

    return RiskAssessment(
        risk_score=normalized_score,
        raw_score=raw_score,
        risk_level=risk_level,
        recommended_outcome=recommended_outcome,
        contributions=contributions,
        thresholds_applied={
            "low_max": cfg.low_max,
            "medium_max": cfg.medium_max,
            "high_min": min(100, cfg.medium_max + 1),
        },
        model_assumption_note=_MODEL_ASSUMPTION_NOTE,
        evaluated_at=eval_time,
    )
