"""Single documented end-to-end Zero Trust authorization evaluation flow.

Execution sequence for every protected request:
1. Verify authenticated identity (JWT signature/claims + active user account).
2. Validate server-side session (not revoked, not expired, MFA freshness).
3. Retrieve current user role and permissions from trusted PostgreSQL records.
4. Retrieve and evaluate current device posture (ownership, registration, compliance, age).
5. Evaluate contextual signals (device, session age/status, UTC window, network category).
6. Calculate deterministic weighted risk score (0-100) with factor breakdown.
7. Retrieve matching enabled policies from PostgreSQL for resource/action/role/attributes.
8. Evaluate trusted inputs via PDP to produce PERMIT, DENY, or STEP_UP (fail-closed).
9. Persist an explainable decision record (DecisionLog + AuditEvent) before any access.
"""

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.models import DecisionLog
from app.audit.service import (
    build_decision_context_summary,
    record_audit_event,
    record_decision_log,
)
from app.authentication.service import (
    AuthenticatedPrincipal,
    validate_active_session_and_load_principal,
)
from app.devices.posture_evaluator import evaluate_device_posture
from app.logging_config import request_id_ctx
from app.policies.service import retrieve_matching_policies
from app.schemas.devices import DevicePostureEvaluation
from app.schemas.zero_trust import (
    ContextEvaluationResult,
    DecisionOutcome,
    DeviceContext,
    EnvironmentContext,
    PdpDecision,
    PdpEvaluationRequest,
    ResourceContext,
    RiskAssessment,
    SessionContext,
    SubjectContext,
)
from app.zero_trust.context import evaluate_context, get_resource_context_requirements
from app.zero_trust.pdp import DEFAULT_RESOURCE_CATALOGUE, evaluate_policy
from app.zero_trust.risk_engine import assess_risk

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthorizationEvaluationResult:
    """Complete output of the 9-step Zero Trust authorization evaluation flow."""

    request_id: str
    principal: AuthenticatedPrincipal
    posture: DevicePostureEvaluation
    context_evaluation: ContextEvaluationResult
    risk_assessment: RiskAssessment
    matched_policy_ids: list[str]
    decision: PdpDecision


def _fail_closed_pdp_decision(
    *,
    resource_id: str,
    action: str,
    reason_code: str,
    eval_time: datetime,
) -> PdpDecision:
    return PdpDecision(
        decision_id=uuid.uuid4(),
        outcome=DecisionOutcome.DENY,
        reason_code=reason_code,
        policy_id="POL-PEP-FAIL-CLOSED",
        evaluated_inputs={
            "resource": {"resource_id": resource_id},
            "action": action,
            "pipeline_error": True,
        },
        risk_score=100,
        timestamp=eval_time,
    )


def run_authorization_evaluation_flow(
    db: Session,
    *,
    request: Request,
    resource_id: str,
    action: str,
    bearer_token: str | None = None,
    principal: AuthenticatedPrincipal | None = None,
    now: datetime | None = None,
) -> AuthorizationEvaluationResult:
    """Execute the complete 9-step Zero Trust evaluation flow before resource access."""
    eval_time = now or datetime.now(UTC)
    raw_ctx_req_id = request_id_ctx.get()
    resolved_request_id = (
        request.headers.get("X-Request-ID")
        or (raw_ctx_req_id if raw_ctx_req_id and raw_ctx_req_id != "-" else None)
        or str(uuid.uuid4())
    )[:64]

    # Ensure continuous authorization reads current server-side records, not stale cache.
    db.expire_all()

    # Steps 1, 2, & 3: Verify authenticated identity, validate active server-side
    # session, and load trusted role and permissions from PostgreSQL.
    if principal is None:
        if not bearer_token:
            raise AppException(
                "Authentication credentials are invalid or expired.",
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="AUTHENTICATION_FAILED",
                headers={"WWW-Authenticate": "Bearer"},
            )
        principal = validate_active_session_and_load_principal(db, bearer_token)

    record_audit_event(
        db,
        event_type="ACCESS_REQUEST_RECEIVED",
        actor_user_id=principal.user.id,
        resource_type="protected_resource",
        resource_id=resource_id,
        action=action,
        decision="EVALUATING",
        reason_code="ACCESS_REQUEST_SUBMITTED",
        request_id=resolved_request_id,
        details={
            "request_method": request.method,
            "request_path": request.url.path,
            "session_id": str(principal.session.id),
        },
    )

    trusted_permissions = {(p.resource, p.action) for p in principal.permissions}
    user_attributes = dict(principal.user.attributes or {})

    # Step 4: Retrieve and evaluate current simulated device posture using
    # resource-specific posture staleness limits when defined.
    resource_requirements = get_resource_context_requirements(resource_id)
    posture = evaluate_device_posture(
        db,
        user_id=principal.user.id,
        device_id=request.headers.get("X-Device-ID"),
        max_age_minutes=(
            resource_requirements.max_posture_age_minutes
            if resource_requirements is not None
            else None
        ),
        now=eval_time,
        record_audit=False,
    )

    # Step 5: Evaluate contextual signals (device, session, timestamp/window, network).
    context_eval = evaluate_context(
        resource_id=resource_id,
        request=request,
        posture=posture,
        session=principal.session,
        now=eval_time,
        requirements=resource_requirements,
    )

    # Step 6: Calculate deterministic weighted risk score from trusted signals.
    resource_meta = DEFAULT_RESOURCE_CATALOGUE.get(resource_id)
    sensitivity = resource_meta[0] if resource_meta is not None else None

    anomalies: list[str] = []
    claimed_role = request.headers.get("X-User-Role")
    if claimed_role and claimed_role.strip().upper() != principal.role_name.upper():
        anomalies.append("client_role_spoof_attempt")

    risk_assessment = assess_risk(
        context_eval=context_eval,
        posture=posture,
        resource_sensitivity=sensitivity,
        failed_login_attempts=principal.user.failed_login_attempts,
        session_risk_adjustment=principal.session.risk_adjustment,
        session_risk_reason=principal.session.risk_adjustment_reason,
        contextual_anomalies=anomalies,
        now=eval_time,
    )

    # Step 7 & Step 8: Retrieve matching policies and invoke PDP (fail closed on error).
    matched_policy_ids: list[str] = []
    try:
        matching_policies = retrieve_matching_policies(
            db,
            resource_id=resource_id,
            action=action,
            role_name=principal.role_name,
            attributes=user_attributes,
        )
        matched_policy_ids = [rule.policy_id for rule in matching_policies]

        pdp_request = PdpEvaluationRequest(
            subject=SubjectContext(
                user_id=principal.user.id,
                username=principal.user.username,
                is_active=principal.user.is_active and principal.user.disabled_at is None,
                trusted_role=principal.role_name,
                permissions=trusted_permissions,
                attributes=user_attributes,
                client_claimed_role=claimed_role,
            ),
            device=DeviceContext(
                device_id=posture.device_id,
                registration_status=posture.registration_status,
                compliance_status=posture.compliance_status,
                last_assessment=posture.last_assessment,
                is_stale=posture.is_stale,
                posture_result=posture.posture_result.value,
            ),
            resource=ResourceContext(
                resource_id=resource_id,
                sensitivity=sensitivity,
            ),
            action=action,
            session=SessionContext(
                session_id=principal.session.id,
                is_active=principal.session.is_active_at(eval_time),
                mfa_enabled=principal.user.mfa_enabled,
                mfa_verified=principal.mfa_verified,
                risk_score=risk_assessment.risk_score,
            ),
            environment=EnvironmentContext(
                request_timestamp=eval_time,
                network_zone=context_eval.network_category,
            ),
            extra_metadata={
                "request_method": request.method,
                "request_path": request.url.path,
                "matched_policy_ids": matched_policy_ids,
                "context_evaluation": context_eval.model_dump(mode="json"),
                "risk_assessment": risk_assessment.model_dump(mode="json"),
            },
        )
        decision = evaluate_policy(pdp_request, policies=matching_policies)
    except Exception as exc:
        logger.error(
            "Authorization pipeline failed; failing closed",
            extra={"error_type": type(exc).__name__, "resource_id": resource_id},
        )
        decision = _fail_closed_pdp_decision(
            resource_id=resource_id,
            action=action,
            reason_code="PEP_PDP_EVALUATION_ERROR",
            eval_time=eval_time,
        )

    # Record runtime risk score changes for this session when risk shifts across requests.
    prior_decision = db.scalar(
        select(DecisionLog)
        .where(DecisionLog.session_id == principal.session.id)
        .order_by(DecisionLog.evaluated_at.desc())
        .limit(1)
    )
    if prior_decision is not None and prior_decision.risk_score != decision.risk_score:
        record_audit_event(
            db,
            event_type="RISK_SCORE_CHANGED",
            actor_user_id=principal.user.id,
            resource_type="risk_engine",
            resource_id=resource_id,
            action=action,
            decision=decision.outcome.value,
            reason_code="RISK_SCORE_DELTA",
            request_id=resolved_request_id,
            details={
                "session_id": str(principal.session.id),
                "previous_risk_score": prior_decision.risk_score,
                "new_risk_score": decision.risk_score,
                "delta": decision.risk_score - prior_decision.risk_score,
                "risk_level": risk_assessment.risk_level.value,
            },
        )

    context_summary = build_decision_context_summary(
        decision,
        context_dict=context_eval.model_dump(mode="json"),
    )

    # Step 9: Persist explainable decision record and matching AuditEvent before returning.
    # Avoid PostgreSQL FK violation when an unknown/nonexistent Device UUID was supplied.
    persisted_device_id = (
        None if posture.reason_code == "DEVICE_UNKNOWN_NOT_FOUND" else posture.device_id
    )
    record_decision_log(
        db,
        decision=decision,
        user_id=principal.user.id,
        session_id=principal.session.id,
        device_id=persisted_device_id,
        resource_id=resource_id,
        action=action,
        context_summary=context_summary,
        request_id=resolved_request_id,
    )
    db.commit()

    return AuthorizationEvaluationResult(
        request_id=resolved_request_id,
        principal=principal,
        posture=posture,
        context_evaluation=context_eval,
        risk_assessment=risk_assessment,
        matched_policy_ids=matched_policy_ids,
        decision=decision,
    )
