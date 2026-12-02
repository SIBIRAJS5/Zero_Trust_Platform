"""Policy Decision Point (PDP) for Zero Trust continuous request authorization.

This module is strictly a decision authority: it evaluates subject, role/permissions,
device posture, resource sensitivity, action, session, MFA, risk, timestamp/window,
and network context deterministically with fail-closed default deny.
PEP enforcement (HTTP interception, header extraction, and resource forwarding)
is intentionally excluded from this module.
"""

import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from app.identity.models import RoleName
from app.policies.mfa_policy import ResourceSensitivity, evaluate_mfa_policy_requirement
from app.schemas.devices import ComplianceStatus, PostureResult, RegistrationStatus
from app.schemas.zero_trust import (
    DecisionOutcome,
    NetworkZone,
    PdpDecision,
    PdpEvaluationRequest,
    PolicyRule,
)

_SENSITIVE_KEY_MARKERS = (
    "password",
    "secret",
    "token",
    "jwt",
    "authorization",
    "otp",
    "totp",
    "key",
    "cookie",
    "credential",
)

DEFAULT_RESOURCE_CATALOGUE: dict[str, tuple[ResourceSensitivity, frozenset[str]]] = {
    "lab-notes": (
        ResourceSensitivity.INTERNAL,
        frozenset({"read", "write"}),
    ),
    "research-datasets": (
        ResourceSensitivity.CONFIDENTIAL,
        frozenset({"read", "upload", "delete"}),
    ),
    "policy-admin": (
        ResourceSensitivity.RESTRICTED,
        frozenset({"read", "administer"}),
    ),
    "research-documents": (
        ResourceSensitivity.CONFIDENTIAL,
        frozenset({"read", "upload", "delete"}),
    ),
    "admin-reports": (
        ResourceSensitivity.RESTRICTED,
        frozenset({"read", "create"}),
    ),
    "user-management": (
        ResourceSensitivity.RESTRICTED,
        frozenset({"read", "manage"}),
    ),
}

DEFAULT_POLICY_CATALOGUE: tuple[PolicyRule, ...] = (
    PolicyRule(
        policy_id="POL-LAB-NOTES-READ",
        description="Allow authenticated users with compliant devices to read internal lab notes.",
        priority=10,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset(
            {RoleName.STUDENT.value, RoleName.RESEARCHER.value, RoleName.ADMIN.value}
        ),
        resource_id="lab-notes",
        actions=frozenset({"read"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=False,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}),
        step_up_network_zones=frozenset({NetworkZone.EXTERNAL_UNTRUSTED}),
        allowed_utc_hours=(0, 24),
        step_up_risk_threshold=40,
        deny_risk_threshold=70,
    ),
    PolicyRule(
        policy_id="POL-LAB-NOTES-WRITE",
        description="Allow researchers and admins on trusted networks to write lab notes.",
        priority=20,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.RESEARCHER.value, RoleName.ADMIN.value}),
        resource_id="lab-notes",
        actions=frozenset({"write"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=False,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(6, 22),
        step_up_risk_threshold=40,
        deny_risk_threshold=70,
    ),
    PolicyRule(
        policy_id="POL-DATASETS-READ",
        description="Allow MFA-verified researchers and admins to read confidential datasets.",
        priority=30,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.RESEARCHER.value, RoleName.ADMIN.value}),
        resource_id="research-datasets",
        actions=frozenset({"read"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(6, 22),
        step_up_risk_threshold=40,
        deny_risk_threshold=70,
    ),
    PolicyRule(
        policy_id="POL-DATASETS-UPLOAD",
        description="Allow MFA-verified researchers and admins to upload confidential datasets.",
        priority=40,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.RESEARCHER.value, RoleName.ADMIN.value}),
        resource_id="research-datasets",
        actions=frozenset({"upload"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(6, 22),
        step_up_risk_threshold=40,
        deny_risk_threshold=70,
    ),
    PolicyRule(
        policy_id="POL-DATASETS-DELETE",
        description="Allow MFA-verified admins on campus LAN to delete datasets.",
        priority=50,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.ADMIN.value}),
        resource_id="research-datasets",
        actions=frozenset({"delete"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(8, 20),
        step_up_risk_threshold=30,
        deny_risk_threshold=60,
    ),
    PolicyRule(
        policy_id="POL-POLICY-ADMIN-READ",
        description="Allow MFA-verified admins to inspect policies and audit logs.",
        priority=60,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.ADMIN.value}),
        resource_id="policy-admin",
        actions=frozenset({"read"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(6, 22),
        step_up_risk_threshold=30,
        deny_risk_threshold=60,
    ),
    PolicyRule(
        policy_id="POL-POLICY-ADMIN-WRITE",
        description="Allow MFA-verified admins on campus LAN to administer policies.",
        priority=70,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.ADMIN.value}),
        resource_id="policy-admin",
        actions=frozenset({"administer"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(8, 20),
        step_up_risk_threshold=30,
        deny_risk_threshold=60,
    ),
    PolicyRule(
        policy_id="POL-DOCS-READ",
        description=(
            "Allow MFA-verified researchers and admins to read research documents."
        ),
        priority=80,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.RESEARCHER.value, RoleName.ADMIN.value}),
        resource_id="research-documents",
        actions=frozenset({"read"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(6, 22),
        step_up_risk_threshold=40,
        deny_risk_threshold=70,
    ),
    PolicyRule(
        policy_id="POL-DOCS-UPLOAD",
        description="Allow MFA-verified researchers and admins to upload research documents.",
        priority=90,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.RESEARCHER.value, RoleName.ADMIN.value}),
        resource_id="research-documents",
        actions=frozenset({"upload"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(6, 22),
        step_up_risk_threshold=40,
        deny_risk_threshold=70,
    ),
    PolicyRule(
        policy_id="POL-DOCS-DELETE",
        description="Allow MFA-verified admins on campus LAN to delete research documents.",
        priority=100,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.ADMIN.value}),
        resource_id="research-documents",
        actions=frozenset({"delete"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(8, 20),
        step_up_risk_threshold=30,
        deny_risk_threshold=60,
    ),
    PolicyRule(
        policy_id="POL-ADMIN-REPORTS-READ",
        description="Restrict administrative reports reading to MFA-verified admins on campus LAN.",
        priority=110,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.ADMIN.value}),
        resource_id="admin-reports",
        actions=frozenset({"read"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(8, 20),
        step_up_risk_threshold=30,
        deny_risk_threshold=60,
    ),
    PolicyRule(
        policy_id="POL-ADMIN-REPORTS-CREATE",
        description=(
            "Restrict administrative reports creation to MFA-verified admins on campus LAN."
        ),
        priority=120,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.ADMIN.value}),
        resource_id="admin-reports",
        actions=frozenset({"create"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(8, 20),
        step_up_risk_threshold=30,
        deny_risk_threshold=60,
    ),
    PolicyRule(
        policy_id="POL-USER-MGMT-READ",
        description="Allow MFA-verified admins on campus LAN to view user records.",
        priority=130,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.ADMIN.value}),
        resource_id="user-management",
        actions=frozenset({"read"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(8, 20),
        step_up_risk_threshold=30,
        deny_risk_threshold=60,
    ),
    PolicyRule(
        policy_id="POL-USER-MGMT-MANAGE",
        description="Restrict user-management mutations to MFA-verified admins on campus LAN.",
        priority=140,
        effect=DecisionOutcome.PERMIT,
        allowed_roles=frozenset({RoleName.ADMIN.value}),
        resource_id="user-management",
        actions=frozenset({"manage"}),
        require_registered_device=True,
        require_compliant_device=True,
        require_mfa=True,
        allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN}),
        step_up_network_zones=frozenset(),
        allowed_utc_hours=(8, 20),
        step_up_risk_threshold=25,
        deny_risk_threshold=55,
    ),
)


def _sanitize_value(value: Any) -> Any:
    """Recursively redact sensitive keys from metadata included in decision records."""
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(marker in key_lower for marker in _SENSITIVE_KEY_MARKERS):
                sanitized[str(k)] = "[REDACTED]"
            else:
                sanitized[str(k)] = _sanitize_value(v)
        return sanitized
    if isinstance(value, list | tuple):
        return [_sanitize_value(item) for item in value]
    return value


def _normalize_timestamp(ts: datetime | None) -> datetime | None:
    if ts is None:
        return None
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)


def _build_evaluated_inputs(
    request: PdpEvaluationRequest,
    *,
    normalized_ts: datetime | None,
    has_permission: bool,
    permitted_window: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Assemble a sanitized, explainable summary of all evaluated PDP inputs."""
    trusted_role = request.subject.trusted_role.upper() if request.subject.trusted_role else None
    client_role_ignored = bool(
        request.subject.client_claimed_role
        and request.subject.client_claimed_role.strip().upper() != (trusted_role or "")
    )
    device = request.device
    return {
        "subject": {
            "user_id": str(request.subject.user_id) if request.subject.user_id else None,
            "username": request.subject.username,
            "is_active": request.subject.is_active,
            "trusted_role": trusted_role,
            "permission_count": len(request.subject.permissions),
            "has_required_permission": has_permission,
            "attributes": _sanitize_value(request.subject.attributes),
            "client_role_ignored": client_role_ignored,
        },
        "device": (
            {
                "device_id": str(device.device_id) if device.device_id else None,
                "registration_status": device.registration_status,
                "compliance_status": device.compliance_status,
                "last_assessment": (
                    device.last_assessment.isoformat() if device.last_assessment else None
                ),
                "is_stale": device.is_stale,
                "posture_result": device.posture_result,
            }
            if device is not None
            else None
        ),
        "resource": {
            "resource_id": request.resource.resource_id,
            "sensitivity": (
                request.resource.sensitivity.value if request.resource.sensitivity else None
            ),
        },
        "action": request.action,
        "session": {
            "session_id": str(request.session.session_id) if request.session.session_id else None,
            "is_active": request.session.is_active,
            "mfa_enabled": request.session.mfa_enabled,
            "mfa_verified": request.session.mfa_verified,
            "risk_score": request.session.risk_score,
        },
        "environment": {
            "request_timestamp": normalized_ts.isoformat() if normalized_ts else None,
            "permitted_window_utc": list(permitted_window) if permitted_window else None,
            "network_zone": (
                request.environment.network_zone.value
                if request.environment.network_zone
                else None
            ),
        },
        "extra_metadata": _sanitize_value(request.extra_metadata),
    }


def _decision(
    *,
    outcome: DecisionOutcome,
    reason_code: str,
    policy_id: str,
    evaluated_inputs: dict[str, Any],
    risk_score: int,
    decision_timestamp: datetime,
) -> PdpDecision:
    return PdpDecision(
        decision_id=uuid.uuid4(),
        outcome=outcome,
        reason_code=reason_code,
        policy_id=policy_id,
        evaluated_inputs=evaluated_inputs,
        risk_score=risk_score,
        timestamp=decision_timestamp,
    )


def _is_within_utc_window(ts: datetime, window: tuple[int, int]) -> bool:
    start_hour, end_hour = window
    if start_hour == 0 and end_hour == 24:
        return True
    if start_hour <= end_hour:
        return start_hour <= ts.hour < end_hour
    # Overnight wrap-around window (e.g., 22 -> 06)
    return ts.hour >= start_hour or ts.hour < end_hour


def _subject_matches_attributes(
    subject_attributes: Mapping[str, Any],
    required_attributes: Mapping[str, Any],
) -> bool:
    """Return True when all required policy attribute conditions are satisfied."""
    if not required_attributes:
        return True
    for attr_key, expected_val in required_attributes.items():
        if attr_key not in subject_attributes:
            return False
        actual_val = subject_attributes[attr_key]
        if isinstance(expected_val, list | tuple | set | frozenset):
            if actual_val not in expected_val:
                return False
        elif actual_val != expected_val:
            return False
    return True


def _effect_rank(effect: DecisionOutcome) -> int:
    """Deterministic precedence for conflicting rules: DENY > STEP_UP > PERMIT."""
    if effect == DecisionOutcome.DENY:
        return 0
    if effect == DecisionOutcome.STEP_UP:
        return 1
    return 2


class PolicyDecisionPoint:
    """Deterministic Zero Trust Policy Decision Point (PDP)."""

    def __init__(
        self,
        *,
        policies: Sequence[PolicyRule] | None = None,
        resource_catalogue: Mapping[str, tuple[ResourceSensitivity, frozenset[str]]] | None = None,
    ) -> None:
        raw_policies = policies if policies is not None else DEFAULT_POLICY_CATALOGUE
        # Deterministic conflict resolution: DENY -> STEP_UP -> PERMIT, then priority, then ID.
        self._policies: tuple[PolicyRule, ...] = tuple(
            sorted(
                raw_policies,
                key=lambda r: (
                    _effect_rank(r.effect),
                    r.priority,
                    r.policy_id,
                ),
            )
        )
        self._resources = (
            dict(resource_catalogue)
            if resource_catalogue is not None
            else dict(DEFAULT_RESOURCE_CATALOGUE)
        )

    def evaluate(self, request: PdpEvaluationRequest) -> PdpDecision:
        """Evaluate a complete authorization request and return PERMIT, DENY, or STEP_UP."""
        normalized_ts = _normalize_timestamp(request.environment.request_timestamp)
        decision_ts = normalized_ts or datetime.now(UTC)

        raw_risk = request.session.risk_score
        safe_risk_score = raw_risk if (raw_risk is not None and 0 <= raw_risk <= 100) else 100

        resource_id = (
            request.resource.resource_id.strip().lower() if request.resource.resource_id else ""
        )
        action = request.action.strip().lower() if request.action else ""
        trusted_role = (
            request.subject.trusted_role.strip().upper() if request.subject.trusted_role else ""
        )

        normalized_perms = {
            (res.strip().lower(), act.strip().lower())
            for res, act in request.subject.permissions
        }
        has_permission = bool(resource_id and action and (resource_id, action) in normalized_perms)

        def fail_closed(reason_code: str, policy_id: str, window: tuple[int, int] | None = None):
            return _decision(
                outcome=DecisionOutcome.DENY,
                reason_code=reason_code,
                policy_id=policy_id,
                evaluated_inputs=_build_evaluated_inputs(
                    request,
                    normalized_ts=normalized_ts,
                    has_permission=has_permission,
                    permitted_window=window,
                ),
                risk_score=safe_risk_score,
                decision_timestamp=decision_ts,
            )

        # 1. Mandatory input presence & integrity checks (fail closed)
        if request.subject.user_id is None or not request.subject.is_active:
            return fail_closed("SUBJECT_MISSING_OR_INACTIVE", "POL-FAIL-CLOSED-SUBJECT")

        if not trusted_role:
            return fail_closed("SUBJECT_ROLE_MISSING", "POL-FAIL-CLOSED-SUBJECT")

        if request.session.session_id is None or not request.session.is_active:
            return fail_closed("SESSION_MISSING_OR_INACTIVE", "POL-FAIL-CLOSED-SESSION")

        if normalized_ts is None:
            return fail_closed("TIMESTAMP_MISSING", "POL-FAIL-CLOSED-CONTEXT")

        if raw_risk is None or not (0 <= raw_risk <= 100):
            return fail_closed("RISK_SCORE_MISSING_OR_INVALID", "POL-FAIL-CLOSED-RISK")

        if not resource_id or resource_id not in self._resources:
            return fail_closed("UNKNOWN_OR_MISSING_RESOURCE", "POL-DEFAULT-DENY")

        expected_sensitivity, allowed_actions = self._resources[resource_id]
        if request.resource.sensitivity is None:
            return fail_closed("RESOURCE_SENSITIVITY_MISSING", "POL-FAIL-CLOSED-RESOURCE")
        if request.resource.sensitivity != expected_sensitivity:
            return fail_closed("RESOURCE_SENSITIVITY_MISMATCH", "POL-FAIL-CLOSED-RESOURCE")

        if not action or action not in allowed_actions:
            return fail_closed("UNKNOWN_OR_MISSING_ACTION", "POL-DEFAULT-DENY")

        if (
            request.device is None
            or request.device.device_id is None
            or not request.device.registration_status
            or not request.device.compliance_status
        ):
            return fail_closed("MISSING_MANDATORY_DEVICE_INPUTS", "POL-FAIL-CLOSED-DEVICE")

        # 2. Mandatory least-privilege permission check (cannot be overridden by low risk score)
        if not has_permission:
            return fail_closed("INSUFFICIENT_PERMISSION", "POL-LEAST-PRIVILEGE-DENY")

        # 3. Match policy rules for (trusted_role, resource_id, action, attributes)
        matching_rules = [
            rule
            for rule in self._policies
            if rule.resource_id == resource_id
            and action in rule.actions
            and trusted_role in rule.allowed_roles
            and _subject_matches_attributes(request.subject.attributes, rule.required_attributes)
        ]
        if not matching_rules:
            return fail_closed("NO_MATCHING_POLICY_DEFAULT_DENY", "POL-DEFAULT-DENY")

        rule = matching_rules[0]
        evaluated = _build_evaluated_inputs(
            request,
            normalized_ts=normalized_ts,
            has_permission=has_permission,
            permitted_window=rule.allowed_utc_hours,
        )

        if rule.effect == DecisionOutcome.DENY:
            return _decision(
                outcome=DecisionOutcome.DENY,
                reason_code="EXPLICIT_POLICY_DENY",
                policy_id=rule.policy_id,
                evaluated_inputs=evaluated,
                risk_score=safe_risk_score,
                decision_timestamp=decision_ts,
            )

        if rule.effect == DecisionOutcome.STEP_UP:
            if not request.session.mfa_enabled:
                return _decision(
                    outcome=DecisionOutcome.DENY,
                    reason_code="MFA_ENROLLMENT_REQUIRED",
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )
            if not request.session.mfa_verified:
                return _decision(
                    outcome=DecisionOutcome.STEP_UP,
                    reason_code="EXPLICIT_POLICY_STEP_UP",
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )

        # 4. Device registration, compliance, and staleness checks
        device = request.device
        if rule.require_registered_device:
            if device.registration_status == RegistrationStatus.REVOKED.value:
                return _decision(
                    outcome=DecisionOutcome.DENY,
                    reason_code="DEVICE_REVOKED",
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )
            if device.registration_status != RegistrationStatus.REGISTERED.value:
                return _decision(
                    outcome=DecisionOutcome.DENY,
                    reason_code="DEVICE_NOT_REGISTERED",
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )

        if rule.require_compliant_device:
            if device.compliance_status == ComplianceStatus.NON_COMPLIANT.value:
                return _decision(
                    outcome=DecisionOutcome.DENY,
                    reason_code="DEVICE_NON_COMPLIANT",
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )
            if device.compliance_status != ComplianceStatus.COMPLIANT.value:
                return _decision(
                    outcome=DecisionOutcome.DENY,
                    reason_code="DEVICE_COMPLIANCE_UNKNOWN",
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )
            if device.is_stale or device.posture_result == PostureResult.DENY.value:
                return _decision(
                    outcome=DecisionOutcome.DENY,
                    reason_code="DEVICE_POSTURE_UNSAFE_OR_STALE",
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )

        # 5. Timestamp & permitted access window check
        if rule.allowed_utc_hours is not None and not _is_within_utc_window(
            normalized_ts, rule.allowed_utc_hours
        ):
            return _decision(
                outcome=DecisionOutcome.DENY,
                reason_code="OUTSIDE_PERMITTED_ACCESS_WINDOW",
                policy_id=rule.policy_id,
                evaluated_inputs=evaluated,
                risk_score=safe_risk_score,
                decision_timestamp=decision_ts,
            )

        # 6. Network context check
        network_zone = request.environment.network_zone
        if network_zone is not None and network_zone not in rule.allowed_network_zones:
            if network_zone in rule.step_up_network_zones:
                if not request.session.mfa_enabled:
                    return _decision(
                        outcome=DecisionOutcome.DENY,
                        reason_code="UNTRUSTED_NETWORK_MFA_ENROLLMENT_REQUIRED",
                        policy_id=rule.policy_id,
                        evaluated_inputs=evaluated,
                        risk_score=safe_risk_score,
                        decision_timestamp=decision_ts,
                    )
                if not request.session.mfa_verified:
                    return _decision(
                        outcome=DecisionOutcome.STEP_UP,
                        reason_code="UNTRUSTED_NETWORK_STEP_UP_REQUIRED",
                        policy_id=rule.policy_id,
                        evaluated_inputs=evaluated,
                        risk_score=safe_risk_score,
                        decision_timestamp=decision_ts,
                    )
            else:
                return _decision(
                    outcome=DecisionOutcome.DENY,
                    reason_code="NETWORK_ZONE_DENIED",
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )

        # 7. Session risk score thresholds
        if safe_risk_score >= rule.deny_risk_threshold:
            return _decision(
                outcome=DecisionOutcome.DENY,
                reason_code="RISK_SCORE_EXCEEDS_DENY_THRESHOLD",
                policy_id=rule.policy_id,
                evaluated_inputs=evaluated,
                risk_score=safe_risk_score,
                decision_timestamp=decision_ts,
            )

        if safe_risk_score >= rule.step_up_risk_threshold and not request.session.mfa_verified:
            return _decision(
                outcome=DecisionOutcome.STEP_UP,
                reason_code="RISK_THRESHOLD_STEP_UP_REQUIRED",
                policy_id=rule.policy_id,
                evaluated_inputs=evaluated,
                risk_score=safe_risk_score,
                decision_timestamp=decision_ts,
            )

        # 8. Sensitivity / policy MFA check (decoupled boolean evaluation)
        mfa_ok, mfa_reason = evaluate_mfa_policy_requirement(
            mfa_enabled=request.session.mfa_enabled,
            mfa_verified=request.session.mfa_verified,
            resource_sensitivity=expected_sensitivity,
            explicit_require_mfa=rule.require_mfa,
        )
        if not mfa_ok:
            if mfa_reason == "MFA_ENROLLMENT_REQUIRED":
                return _decision(
                    outcome=DecisionOutcome.DENY,
                    reason_code=mfa_reason,
                    policy_id=rule.policy_id,
                    evaluated_inputs=evaluated,
                    risk_score=safe_risk_score,
                    decision_timestamp=decision_ts,
                )
            return _decision(
                outcome=DecisionOutcome.STEP_UP,
                reason_code=mfa_reason,
                policy_id=rule.policy_id,
                evaluated_inputs=evaluated,
                risk_score=safe_risk_score,
                decision_timestamp=decision_ts,
            )

        # 9. All checks passed -> PERMIT
        return _decision(
            outcome=DecisionOutcome.PERMIT,
            reason_code="ACCESS_PERMITTED",
            policy_id=rule.policy_id,
            evaluated_inputs=evaluated,
            risk_score=safe_risk_score,
            decision_timestamp=decision_ts,
        )


_DEFAULT_PDP = PolicyDecisionPoint()


def evaluate_policy(
    request: PdpEvaluationRequest,
    *,
    policies: Sequence[PolicyRule] | None = None,
) -> PdpDecision:
    """Evaluate a request using provided policies or the default catalogue."""
    if policies is None:
        return _DEFAULT_PDP.evaluate(request)
    return PolicyDecisionPoint(policies=policies).evaluate(request)
