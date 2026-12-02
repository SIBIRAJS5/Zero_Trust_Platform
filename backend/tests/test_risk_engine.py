"""Unit tests for the deterministic weighted risk-scoring engine."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from starlette.requests import Request

from app.authentication.models import UserSession
from app.config import get_settings
from app.identity.models import RoleName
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
    DeviceContext,
    EnvironmentContext,
    NetworkZone,
    PdpEvaluationRequest,
    ResourceContext,
    RiskLevel,
    SessionContext,
    SessionStatusCategory,
    SubjectContext,
)
from app.zero_trust.context import evaluate_context
from app.zero_trust.pdp import evaluate_policy
from app.zero_trust.risk_engine import RiskScoringConfig, assess_risk, classify_risk_score

DAYTIME_UTC = datetime(2026, 11, 30, 14, 0, 0, tzinfo=UTC)
AFTER_HOURS_UTC = datetime(2026, 11, 30, 3, 0, 0, tzinfo=UTC)


def _make_request(*, client_ip: str = "127.0.0.1", headers: dict[str, str] | None = None):
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/resources/lab-notes",
            "headers": raw_headers,
            "client": (client_ip, 50000),
        }
    )


def _make_posture(
    *,
    device_id: uuid.UUID | None = None,
    registration_status: str = RegistrationStatus.REGISTERED.value,
    compliance_status: str = ComplianceStatus.COMPLIANT.value,
    posture_result: PostureResult = PostureResult.PASS,
    is_stale: bool = False,
    last_assessment: datetime | None = DAYTIME_UTC - timedelta(minutes=2),
) -> DevicePostureEvaluation:
    return DevicePostureEvaluation(
        device_id=device_id if device_id is not None else uuid.uuid4(),
        registration_status=registration_status,
        compliance_status=compliance_status,
        last_assessment=last_assessment,
        posture_result=posture_result,
        reason_code="TEST_POSTURE",
        is_stale=is_stale,
        max_age_minutes=15,
        is_simulated=True,
    )


def _make_session(
    *,
    now: datetime = DAYTIME_UTC,
    age_minutes: int = 1,
    ttl_minutes: int = 10,
    is_revoked: bool = False,
) -> UserSession:
    issued_at = now - timedelta(minutes=age_minutes)
    return UserSession(
        id=uuid.uuid4(),
        user_id=uuid.uuid4(),
        token_jti="jti-risk-test",
        issued_at=issued_at,
        expires_at=issued_at + timedelta(minutes=ttl_minutes),
        is_revoked=is_revoked,
        revoked_at=now if is_revoked else None,
        last_seen_at=issued_at,
    )


def test_clean_baseline_yields_zero_low_risk_and_assumption_note() -> None:
    """Verify clean campus LAN + compliant device + fresh session scores 0 (LOW)."""
    posture = _make_posture()
    ctx = evaluate_context(
        resource_id="lab-notes",
        request=_make_request(client_ip="127.0.0.1"),
        posture=posture,
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    assessment = assess_risk(
        context_eval=ctx,
        posture=posture,
        resource_sensitivity=ResourceSensitivity.INTERNAL,
        now=DAYTIME_UTC,
    )

    assert assessment.risk_score == 0
    assert assessment.raw_score == 0
    assert assessment.risk_level == RiskLevel.LOW
    assert assessment.recommended_outcome == DecisionOutcome.PERMIT
    assert assessment.contributions == []
    assert "not universal security standards" in assessment.model_assumption_note


def test_individual_risk_factors_explained_accurately() -> None:
    """Verify each individual factor applies its exact configured weight and explanation."""
    # 1. Unknown device = 30
    ctx_unknown_dev = evaluate_context(
        resource_id="lab-notes",
        request=_make_request(client_ip="127.0.0.1"),
        posture=None,
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    r_unknown_dev = assess_risk(context_eval=ctx_unknown_dev, posture=None, now=DAYTIME_UTC)
    assert r_unknown_dev.risk_score == 30
    assert r_unknown_dev.risk_level == RiskLevel.LOW
    assert [c.factor_key for c in r_unknown_dev.contributions] == ["unknown_device"]

    # 2. Non-compliant device = 30
    bad_posture = _make_posture(
        compliance_status=ComplianceStatus.NON_COMPLIANT.value,
        posture_result=PostureResult.DENY,
    )
    ctx_noncomp = evaluate_context(
        resource_id="lab-notes",
        request=_make_request(client_ip="127.0.0.1"),
        posture=bad_posture,
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    r_noncomp = assess_risk(context_eval=ctx_noncomp, posture=bad_posture, now=DAYTIME_UTC)
    assert r_noncomp.risk_score == 30
    assert [c.factor_key for c in r_noncomp.contributions] == ["non_compliant_device"]

    # 3. Suspicious session = 20
    good_posture = _make_posture()
    ctx_aging_sess = evaluate_context(
        resource_id="lab-notes",
        request=_make_request(client_ip="127.0.0.1"),
        posture=good_posture,
        session=_make_session(age_minutes=7, ttl_minutes=10),
        now=DAYTIME_UTC,
    )
    r_sess = assess_risk(context_eval=ctx_aging_sess, posture=good_posture, now=DAYTIME_UTC)
    assert r_sess.risk_score == 20
    assert [c.factor_key for c in r_sess.contributions] == ["suspicious_session"]

    # 4. Unusual access time = 10
    night_posture = _make_posture(last_assessment=AFTER_HOURS_UTC - timedelta(minutes=2))
    ctx_night = evaluate_context(
        resource_id="research-datasets",
        request=_make_request(client_ip="127.0.0.1"),
        posture=night_posture,
        session=_make_session(now=AFTER_HOURS_UTC),
        now=AFTER_HOURS_UTC,
    )
    r_night = assess_risk(context_eval=ctx_night, posture=night_posture, now=AFTER_HOURS_UTC)
    assert r_night.risk_score == 10
    assert [c.factor_key for c in r_night.contributions] == ["unusual_access_time"]

    # 5. Untrusted external network = 20
    ctx_ext = evaluate_context(
        resource_id="lab-notes",
        request=_make_request(client_ip="203.0.113.10"),
        posture=good_posture,
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    r_ext = assess_risk(context_eval=ctx_ext, posture=good_posture, now=DAYTIME_UTC)
    assert r_ext.risk_score == 20
    assert [c.factor_key for c in r_ext.contributions] == ["untrusted_network"]


def test_anti_double_counting_for_related_device_session_and_anomaly_signals() -> None:
    """Verify overlapping device/session/anomaly signals are never double-counted."""
    # Device is BOTH unknown compliance AND stale assessment -> counted once as unknown_device (30)
    unknown_stale_posture = _make_posture(
        compliance_status=ComplianceStatus.UNKNOWN.value,
        posture_result=PostureResult.DENY,
        is_stale=True,
        last_assessment=None,
    )
    # Session is BOTH revoked AND aging AND user has 5 failed logins -> counted once (20)
    revoked_session = _make_session(age_minutes=8, ttl_minutes=10, is_revoked=True)
    ctx = evaluate_context(
        resource_id="lab-notes",
        request=_make_request(client_ip="127.0.0.1"),
        posture=unknown_stale_posture,
        session=revoked_session,
        now=DAYTIME_UTC,
    )

    assessment = assess_risk(
        context_eval=ctx,
        posture=unknown_stale_posture,
        failed_login_attempts=5,
        contextual_anomalies=["role_spoof", "role_spoof"],
        now=DAYTIME_UTC,
    )

    keys = [c.factor_key for c in assessment.contributions]
    assert keys == ["unknown_device", "suspicious_session", "role_spoof"]
    assert assessment.risk_score == 30 + 20 + 15  # 65, not inflated by double-counting


@pytest.mark.parametrize(
    ("score", "expected_level", "expected_outcome"),
    [
        (0, RiskLevel.LOW, DecisionOutcome.PERMIT),
        (30, RiskLevel.LOW, DecisionOutcome.PERMIT),
        (31, RiskLevel.MEDIUM, DecisionOutcome.STEP_UP),
        (60, RiskLevel.MEDIUM, DecisionOutcome.STEP_UP),
        (61, RiskLevel.HIGH, DecisionOutcome.DENY),
        (100, RiskLevel.HIGH, DecisionOutcome.DENY),
    ],
)
def test_risk_threshold_boundary_values(
    score: int,
    expected_level: RiskLevel,
    expected_outcome: DecisionOutcome,
) -> None:
    """Verify exact boundaries 0, 30, 31, 60, 61, 100 classify cleanly."""
    level, outcome = classify_risk_score(score, low_max=30, medium_max=60)
    assert level == expected_level
    assert outcome == expected_outcome


def test_combined_scenarios_normalization_and_reproducibility() -> None:
    """Verify medium/high combined scenarios, >100 clamping, and deterministic repeatability."""
    # Medium risk scenario: Unknown device (30) + unusual time (10) = 40 (MEDIUM -> STEP_UP)
    med_ctx = ContextEvaluationResult(
        evaluated_at=AFTER_HOURS_UTC,
        resource_id="research-datasets",
        overall_status=ContextSignalStatus.UNKNOWN,
        device_compliance_status=ComplianceStatus.UNKNOWN.value,
        device_signal_status=ContextSignalStatus.UNKNOWN,
        session_status=SessionStatusCategory.ACTIVE,
        session_age_seconds=60,
        session_signal_status=ContextSignalStatus.NORMAL,
        current_timestamp=AFTER_HOURS_UTC,
        permitted_window_utc=(6, 22),
        within_access_window=False,
        window_signal_status=ContextSignalStatus.SUSPICIOUS,
        network_category=NetworkZone.CAMPUS_LAN,
        network_signal_status=ContextSignalStatus.NORMAL,
        network_observed_at=AFTER_HOURS_UTC,
    )
    med = assess_risk(context_eval=med_ctx, posture=None, now=AFTER_HOURS_UTC)
    assert med.risk_score == 40
    assert med.risk_level == RiskLevel.MEDIUM
    assert med.recommended_outcome == DecisionOutcome.STEP_UP

    # High risk scenario exceeding 100 raw score normalizes/clamps to 100 (HIGH -> DENY)
    high_ctx = ContextEvaluationResult(
        evaluated_at=AFTER_HOURS_UTC,
        resource_id="policy-admin",
        overall_status=ContextSignalStatus.SUSPICIOUS,
        device_compliance_status=ComplianceStatus.NON_COMPLIANT.value,
        device_signal_status=ContextSignalStatus.SUSPICIOUS,
        session_status=SessionStatusCategory.REVOKED,
        session_age_seconds=500,
        session_signal_status=ContextSignalStatus.SUSPICIOUS,
        current_timestamp=AFTER_HOURS_UTC,
        permitted_window_utc=(8, 20),
        within_access_window=False,
        window_signal_status=ContextSignalStatus.SUSPICIOUS,
        network_category=NetworkZone.EXTERNAL_UNTRUSTED,
        network_signal_status=ContextSignalStatus.SUSPICIOUS,
        network_observed_at=AFTER_HOURS_UTC,
    )
    high_posture = _make_posture(
        compliance_status=ComplianceStatus.NON_COMPLIANT.value,
        posture_result=PostureResult.DENY,
    )
    high_1 = assess_risk(
        context_eval=high_ctx,
        posture=high_posture,
        resource_sensitivity=ResourceSensitivity.RESTRICTED,
        contextual_anomalies=["role_spoof", "ip_shift"],
        now=AFTER_HOURS_UTC,
    )
    high_2 = assess_risk(
        context_eval=high_ctx,
        posture=high_posture,
        resource_sensitivity=ResourceSensitivity.RESTRICTED,
        contextual_anomalies=["ip_shift", "role_spoof"],
        now=AFTER_HOURS_UTC,
    )
    assert high_1.raw_score == 30 + 20 + 10 + 20 + 10 + 15 + 15  # 120
    assert high_1.risk_score == 100
    assert high_1.risk_level == RiskLevel.HIGH
    assert high_1.recommended_outcome == DecisionOutcome.DENY
    assert high_1 == high_2


def test_risk_weights_and_thresholds_configurable_via_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify weights and thresholds are loaded dynamically from configuration."""
    monkeypatch.setenv("RISK_WEIGHT_UNUSUAL_ACCESS_TIME", "25")
    monkeypatch.setenv("RISK_THRESHOLD_LOW_MAX", "20")
    monkeypatch.setenv("RISK_THRESHOLD_MEDIUM_MAX", "50")
    get_settings.cache_clear()

    cfg = RiskScoringConfig.from_settings()
    assert cfg.unusual_access_time_weight == 25
    assert cfg.low_max == 20
    assert cfg.medium_max == 50

    posture = _make_posture(last_assessment=AFTER_HOURS_UTC - timedelta(minutes=2))
    ctx = evaluate_context(
        resource_id="research-datasets",
        request=_make_request(client_ip="127.0.0.1"),
        posture=posture,
        session=_make_session(now=AFTER_HOURS_UTC),
        now=AFTER_HOURS_UTC,
    )
    res = assess_risk(context_eval=ctx, posture=posture, now=AFTER_HOURS_UTC)
    assert res.risk_score == 25
    assert res.risk_level == RiskLevel.MEDIUM
    assert res.recommended_outcome == DecisionOutcome.STEP_UP


def test_low_risk_never_overrides_missing_permissions_or_noncompliant_device() -> None:
    """Verify risk_score=0 cannot override missing permissions or non-compliant device."""
    missing_perm_req = PdpEvaluationRequest(
        subject=SubjectContext(
            user_id=uuid.uuid4(),
            username="student_low_risk",
            is_active=True,
            trusted_role=RoleName.STUDENT.value,
            permissions={("lab-notes", "read")},
        ),
        device=DeviceContext(
            device_id=uuid.uuid4(),
            registration_status=RegistrationStatus.REGISTERED.value,
            compliance_status=ComplianceStatus.COMPLIANT.value,
            last_assessment=DAYTIME_UTC - timedelta(minutes=1),
            is_stale=False,
            posture_result=PostureResult.PASS.value,
        ),
        resource=ResourceContext(
            resource_id="research-datasets",
            sensitivity=ResourceSensitivity.CONFIDENTIAL,
        ),
        action="read",
        session=SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=True,
            mfa_verified=True,
            risk_score=0,
        ),
        environment=EnvironmentContext(
            request_timestamp=DAYTIME_UTC,
            network_zone=NetworkZone.CAMPUS_LAN,
        ),
    )
    assert evaluate_policy(missing_perm_req).outcome == DecisionOutcome.DENY

    noncompliant_req = missing_perm_req.model_copy(
        update={
            "resource": ResourceContext(
                resource_id="lab-notes",
                sensitivity=ResourceSensitivity.INTERNAL,
            ),
            "device": missing_perm_req.device.model_copy(
                update={
                    "compliance_status": ComplianceStatus.NON_COMPLIANT.value,
                    "posture_result": PostureResult.DENY.value,
                }
            ),
        }
    )
    assert evaluate_policy(noncompliant_req).outcome == DecisionOutcome.DENY
