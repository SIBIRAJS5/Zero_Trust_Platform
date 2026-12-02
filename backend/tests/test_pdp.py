"""Comprehensive deterministic unit tests for the Policy Decision Point (PDP)."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.identity.models import RoleName
from app.policies.mfa_policy import ResourceSensitivity
from app.schemas.devices import ComplianceStatus, PostureResult, RegistrationStatus
from app.schemas.zero_trust import (
    DecisionOutcome,
    DeviceContext,
    EnvironmentContext,
    NetworkZone,
    PdpEvaluationRequest,
    PolicyRule,
    ResourceContext,
    SessionContext,
    SubjectContext,
)
from app.zero_trust.pdp import PolicyDecisionPoint, evaluate_policy

PERMITTED_DAY_TS = datetime(2026, 11, 30, 14, 0, 0, tzinfo=UTC)
AFTER_HOURS_TS = datetime(2026, 11, 30, 2, 30, 0, tzinfo=UTC)


def _make_request(**overrides) -> PdpEvaluationRequest:
    """Build a baseline valid researcher request for research-datasets:read."""
    defaults: dict = {
        "subject": SubjectContext(
            user_id=uuid.uuid4(),
            username="researcher_jane",
            is_active=True,
            trusted_role=RoleName.RESEARCHER.value,
            permissions={
                ("lab-notes", "read"),
                ("lab-notes", "write"),
                ("research-datasets", "read"),
                ("research-datasets", "upload"),
            },
        ),
        "device": DeviceContext(
            device_id=uuid.uuid4(),
            registration_status=RegistrationStatus.REGISTERED.value,
            compliance_status=ComplianceStatus.COMPLIANT.value,
            last_assessment=PERMITTED_DAY_TS - timedelta(minutes=3),
            is_stale=False,
            posture_result=PostureResult.PASS.value,
        ),
        "resource": ResourceContext(
            resource_id="research-datasets",
            sensitivity=ResourceSensitivity.CONFIDENTIAL,
        ),
        "action": "read",
        "session": SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=True,
            mfa_verified=True,
            risk_score=10,
        ),
        "environment": EnvironmentContext(
            request_timestamp=PERMITTED_DAY_TS,
            network_zone=NetworkZone.CAMPUS_LAN,
        ),
    }
    defaults.update(overrides)
    return PdpEvaluationRequest(**defaults)


# ---------------------------------------------------------------------------
# Positive PERMIT decisions
# ---------------------------------------------------------------------------


def test_pdp_permits_compliant_researcher_with_mfa_and_low_risk() -> None:
    """Verify valid researcher request yields PERMIT with complete explainable record."""
    req = _make_request()
    decision = evaluate_policy(req)

    assert decision.outcome == DecisionOutcome.PERMIT
    assert decision.reason_code == "ACCESS_PERMITTED"
    assert decision.policy_id == "POL-DATASETS-READ"
    assert decision.risk_score == 10
    assert decision.timestamp == PERMITTED_DAY_TS
    assert isinstance(decision.decision_id, uuid.UUID)
    assert decision.evaluated_inputs["subject"]["trusted_role"] == "RESEARCHER"
    assert decision.evaluated_inputs["subject"]["has_required_permission"] is True
    assert decision.evaluated_inputs["device"]["compliance_status"] == "COMPLIANT"
    assert decision.evaluated_inputs["resource"]["sensitivity"] == "confidential"
    assert decision.evaluated_inputs["environment"]["network_zone"] == "campus_lan"


def test_pdp_permits_student_reading_lab_notes_and_admin_policy_write() -> None:
    """Verify least-privilege PERMIT for student on lab-notes and admin on policy-admin."""
    student_req = _make_request(
        subject=SubjectContext(
            user_id=uuid.uuid4(),
            username="student_01",
            is_active=True,
            trusted_role=RoleName.STUDENT.value,
            permissions={("lab-notes", "read")},
        ),
        resource=ResourceContext(
            resource_id="lab-notes",
            sensitivity=ResourceSensitivity.INTERNAL,
        ),
        action="read",
        session=SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=False,
            mfa_verified=False,
            risk_score=5,
        ),
    )
    student_decision = evaluate_policy(student_req)
    assert student_decision.outcome == DecisionOutcome.PERMIT
    assert student_decision.policy_id == "POL-LAB-NOTES-READ"

    admin_req = _make_request(
        subject=SubjectContext(
            user_id=uuid.uuid4(),
            username="admin_01",
            is_active=True,
            trusted_role=RoleName.ADMIN.value,
            permissions={("policy-admin", "read"), ("policy-admin", "administer")},
        ),
        resource=ResourceContext(
            resource_id="policy-admin",
            sensitivity=ResourceSensitivity.RESTRICTED,
        ),
        action="administer",
        session=SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=True,
            mfa_verified=True,
            risk_score=5,
        ),
    )
    admin_decision = evaluate_policy(admin_req)
    assert admin_decision.outcome == DecisionOutcome.PERMIT
    assert admin_decision.policy_id == "POL-POLICY-ADMIN-WRITE"


# ---------------------------------------------------------------------------
# STEP_UP decisions
# ---------------------------------------------------------------------------


def test_pdp_returns_step_up_when_mfa_or_medium_risk_requires_elevation() -> None:
    """Verify STEP_UP is returned for unverified MFA or medium risk, then PERMIT after MFA."""
    # Sensitive resource with MFA enabled but not verified on session
    no_mfa_req = _make_request(
        session=SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=True,
            mfa_verified=False,
            risk_score=10,
        )
    )
    d1 = evaluate_policy(no_mfa_req)
    assert d1.outcome == DecisionOutcome.STEP_UP
    assert d1.reason_code == "MFA_STEP_UP_REQUIRED"

    # Medium risk (50) on internal resource without MFA verification -> STEP_UP
    med_risk_req = _make_request(
        resource=ResourceContext(
            resource_id="lab-notes",
            sensitivity=ResourceSensitivity.INTERNAL,
        ),
        action="write",
        session=SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=True,
            mfa_verified=False,
            risk_score=50,
        ),
    )
    d2 = evaluate_policy(med_risk_req)
    assert d2.outcome == DecisionOutcome.STEP_UP
    assert d2.reason_code == "RISK_THRESHOLD_STEP_UP_REQUIRED"

    # Once MFA is verified (and risk < 70), request becomes PERMIT
    elevated_req = med_risk_req.model_copy(
        update={"session": med_risk_req.session.model_copy(update={"mfa_verified": True})}
    )
    d3 = evaluate_policy(elevated_req)
    assert d3.outcome == DecisionOutcome.PERMIT

    # Untrusted external network on lab-notes:read triggers STEP_UP
    untrusted_net_req = _make_request(
        resource=ResourceContext(
            resource_id="lab-notes",
            sensitivity=ResourceSensitivity.INTERNAL,
        ),
        action="read",
        session=SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=True,
            mfa_verified=False,
            risk_score=15,
        ),
        environment=EnvironmentContext(
            request_timestamp=PERMITTED_DAY_TS,
            network_zone=NetworkZone.EXTERNAL_UNTRUSTED,
        ),
    )
    d4 = evaluate_policy(untrusted_net_req)
    assert d4.outcome == DecisionOutcome.STEP_UP
    assert d4.reason_code == "UNTRUSTED_NETWORK_STEP_UP_REQUIRED"


# ---------------------------------------------------------------------------
# Fail-closed, least-privilege, and negative security tests
# ---------------------------------------------------------------------------


def test_pdp_ignores_client_claimed_role_and_blocks_low_risk_override() -> None:
    """Verify spoofed client role and risk_score=0 cannot bypass permission failure."""
    req = _make_request(
        subject=SubjectContext(
            user_id=uuid.uuid4(),
            username="student_attacker",
            is_active=True,
            trusted_role=RoleName.STUDENT.value,
            client_claimed_role=RoleName.ADMIN.value,
            permissions={("lab-notes", "read")},
        ),
        resource=ResourceContext(
            resource_id="policy-admin",
            sensitivity=ResourceSensitivity.RESTRICTED,
        ),
        action="administer",
        session=SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=True,
            mfa_verified=True,
            risk_score=0,
        ),
    )

    decision = evaluate_policy(req)
    assert decision.outcome == DecisionOutcome.DENY
    assert decision.reason_code == "INSUFFICIENT_PERMISSION"
    assert decision.policy_id == "POL-LEAST-PRIVILEGE-DENY"
    assert decision.evaluated_inputs["subject"]["trusted_role"] == "STUDENT"
    assert decision.evaluated_inputs["subject"]["client_role_ignored"] is True


def test_pdp_denies_unknown_resources_and_unknown_actions() -> None:
    """Verify unknown resource or unknown action fails closed with POL-DEFAULT-DENY."""
    unknown_resource_req = _make_request(
        resource=ResourceContext(
            resource_id="payroll-database",
            sensitivity=ResourceSensitivity.CONFIDENTIAL,
        ),
        action="read",
    )
    d1 = evaluate_policy(unknown_resource_req)
    assert d1.outcome == DecisionOutcome.DENY
    assert d1.reason_code == "UNKNOWN_OR_MISSING_RESOURCE"
    assert d1.policy_id == "POL-DEFAULT-DENY"

    unknown_action_req = _make_request(action="drop_table")
    d2 = evaluate_policy(unknown_action_req)
    assert d2.outcome == DecisionOutcome.DENY
    assert d2.reason_code == "UNKNOWN_OR_MISSING_ACTION"
    assert d2.policy_id == "POL-DEFAULT-DENY"


@pytest.mark.parametrize(
    ("mutator", "expected_reason"),
    [
        (
            lambda r: {"subject": r.subject.model_copy(update={"is_active": False})},
            "SUBJECT_MISSING_OR_INACTIVE",
        ),
        (
            lambda r: {"subject": r.subject.model_copy(update={"trusted_role": None})},
            "SUBJECT_ROLE_MISSING",
        ),
        (
            lambda r: {"session": r.session.model_copy(update={"is_active": False})},
            "SESSION_MISSING_OR_INACTIVE",
        ),
        (
            lambda r: {"environment": r.environment.model_copy(update={"request_timestamp": None})},
            "TIMESTAMP_MISSING",
        ),
        (
            lambda r: {"session": r.session.model_copy(update={"risk_score": None})},
            "RISK_SCORE_MISSING_OR_INVALID",
        ),
        (
            lambda r: {"session": r.session.model_copy(update={"risk_score": 150})},
            "RISK_SCORE_MISSING_OR_INVALID",
        ),
        (
            lambda r: {"resource": r.resource.model_copy(update={"sensitivity": None})},
            "RESOURCE_SENSITIVITY_MISSING",
        ),
        (
            lambda _r: {"device": None},
            "MISSING_MANDATORY_DEVICE_INPUTS",
        ),
    ],
)
def test_pdp_denies_missing_or_invalid_mandatory_inputs(mutator, expected_reason: str) -> None:
    """Verify missing or invalid mandatory inputs always result in default deny."""
    base = _make_request()
    updates = mutator(base)
    decision = evaluate_policy(base.model_copy(update=updates))

    assert decision.outcome == DecisionOutcome.DENY
    assert decision.reason_code == expected_reason


@pytest.mark.parametrize(
    ("device_updates", "expected_reason"),
    [
        (
            {"registration_status": RegistrationStatus.UNREGISTERED.value},
            "DEVICE_NOT_REGISTERED",
        ),
        (
            {"registration_status": RegistrationStatus.REVOKED.value},
            "DEVICE_REVOKED",
        ),
        (
            {"compliance_status": ComplianceStatus.NON_COMPLIANT.value},
            "DEVICE_NON_COMPLIANT",
        ),
        (
            {"compliance_status": ComplianceStatus.UNKNOWN.value},
            "DEVICE_COMPLIANCE_UNKNOWN",
        ),
        (
            {"is_stale": True, "posture_result": PostureResult.DENY.value},
            "DEVICE_POSTURE_UNSAFE_OR_STALE",
        ),
    ],
)
def test_pdp_denies_untrusted_device_posture_states(
    device_updates: dict, expected_reason: str
) -> None:
    """Verify unregistered, revoked, non-compliant, unknown, or stale devices are denied."""
    base = _make_request()
    req = base.model_copy(update={"device": base.device.model_copy(update=device_updates)})
    decision = evaluate_policy(req)

    assert decision.outcome == DecisionOutcome.DENY
    assert decision.reason_code == expected_reason


def test_pdp_denies_outside_access_window_bad_network_and_high_risk() -> None:
    """Verify time window, network zone restriction, and high risk threshold trigger DENY."""
    after_hours = _make_request(
        environment=EnvironmentContext(
            request_timestamp=AFTER_HOURS_TS,
            network_zone=NetworkZone.CAMPUS_LAN,
        )
    )
    assert evaluate_policy(after_hours).reason_code == "OUTSIDE_PERMITTED_ACCESS_WINDOW"

    bad_network = _make_request(
        environment=EnvironmentContext(
            request_timestamp=PERMITTED_DAY_TS,
            network_zone=NetworkZone.EXTERNAL_UNTRUSTED,
        )
    )
    assert evaluate_policy(bad_network).reason_code == "NETWORK_ZONE_DENIED"

    high_risk = _make_request(
        session=SessionContext(
            session_id=uuid.uuid4(),
            is_active=True,
            mfa_enabled=True,
            mfa_verified=True,
            risk_score=75,
        )
    )
    d_high = evaluate_policy(high_risk)
    assert d_high.outcome == DecisionOutcome.DENY
    assert d_high.reason_code == "RISK_SCORE_EXCEEDS_DENY_THRESHOLD"


def test_pdp_explicit_deny_rule_overrides_allow_and_redacts_secrets() -> None:
    """Verify explicit DENY policy precedence, determinism, and secret redaction."""
    custom_pdp = PolicyDecisionPoint(
        policies=[
            PolicyRule(
                policy_id="POL-ALLOW-DATASETS",
                description="Allow dataset read",
                priority=100,
                effect=DecisionOutcome.PERMIT,
                allowed_roles=frozenset({RoleName.RESEARCHER.value}),
                resource_id="research-datasets",
                actions=frozenset({"read"}),
            ),
            PolicyRule(
                policy_id="POL-EXPLICIT-FREEZE",
                description="Emergency dataset read freeze",
                priority=200,
                effect=DecisionOutcome.DENY,
                allowed_roles=frozenset({RoleName.RESEARCHER.value}),
                resource_id="research-datasets",
                actions=frozenset({"read"}),
            ),
        ]
    )

    req = _make_request(
        extra_metadata={
            "request_source": "lab-portal",
            "jwt_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secret",
            "nested": {"totp_secret": "JBSWY3DPEHPK3PXP", "api_key": "sensitive-key"},
        }
    )

    d1 = custom_pdp.evaluate(req)
    d2 = custom_pdp.evaluate(req)

    assert d1.outcome == DecisionOutcome.DENY
    assert d1.policy_id == "POL-EXPLICIT-FREEZE"
    assert d1.reason_code == "EXPLICIT_POLICY_DENY"
    assert d1.outcome == d2.outcome
    assert d1.policy_id == d2.policy_id
    assert d1.evaluated_inputs == d2.evaluated_inputs

    # Secrets must be redacted in decision records
    meta = d1.evaluated_inputs["extra_metadata"]
    assert meta["request_source"] == "lab-portal"
    assert meta["jwt_token"] == "[REDACTED]"
    assert meta["nested"]["totp_secret"] == "[REDACTED]"
    assert meta["nested"]["api_key"] == "[REDACTED]"
