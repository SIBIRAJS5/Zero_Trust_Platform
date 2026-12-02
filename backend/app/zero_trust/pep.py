"""Policy Enforcement Point (PEP) for mandatory Zero Trust request enforcement.

Delegates the 9-step authorization evaluation flow to `app.zero_trust.pipeline`
and enforces PERMIT (with a short-lived signed internal assertion), STEP_UP, or DENY
before any protected resource handler executes.
"""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import jwt
from fastapi import Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from jwt import InvalidTokenError
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.dependencies import _bearer_scheme, get_current_principal
from app.authentication.service import AuthenticatedPrincipal
from app.config import get_settings
from app.database.session import get_db
from app.schemas.zero_trust import DecisionOutcome, PdpDecision
from app.zero_trust import pipeline as pipeline_module
from app.zero_trust.pdp import evaluate_policy as pdp_evaluate_policy

# Re-exported so tests or observers inspecting pep.evaluate_policy remain compatible.
evaluate_policy = pdp_evaluate_policy

_PEP_ISSUER = "ztna-pep"
_PEP_AUDIENCE = "ztna-resource-service"


@dataclass(frozen=True)
class PepEnforcementGrant:
    """Verified PEP authorization grant passed to protected resource handlers."""

    decision: PdpDecision
    principal: AuthenticatedPrincipal
    pep_assertion: str


def mint_pep_assertion(
    *,
    decision: PdpDecision,
    principal: AuthenticatedPrincipal,
    resource_id: str,
    action: str,
) -> str:
    """Mint a short-lived signed capability assertion proving PEP authorization."""
    settings = get_settings()
    secret = settings.get_pep_internal_secret()
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=settings.pep_assertion_ttl_seconds)

    payload = {
        "iss": _PEP_ISSUER,
        "aud": _PEP_AUDIENCE,
        "sub": str(principal.user.id),
        "sid": str(principal.session.id),
        "did": str(decision.decision_id),
        "res": resource_id,
        "act": action,
        "typ": "pep_grant",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def verify_pep_assertion(
    pep_assertion: str | None,
    *,
    expected_resource_id: str,
    expected_action: str,
) -> dict[str, Any]:
    """Verify an internal PEP assertion; fail closed if missing, invalid, or mismatched."""
    if not pep_assertion:
        raise AppException(
            "Direct access without Policy Enforcement Point authorization is forbidden.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="PEP_BYPASS_REJECTED",
        )

    settings = get_settings()
    try:
        secret = settings.get_pep_internal_secret()
        claims = jwt.decode(
            pep_assertion,
            secret,
            algorithms=["HS256"],
            issuer=_PEP_ISSUER,
            audience=_PEP_AUDIENCE,
            options={
                "require": ["iss", "aud", "sub", "sid", "did", "res", "act", "typ", "jti", "exp"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except (InvalidTokenError, RuntimeError) as exc:
        raise AppException(
            "Invalid or expired Policy Enforcement Point assertion.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="PEP_BYPASS_REJECTED",
        ) from exc

    if (
        claims.get("typ") != "pep_grant"
        or claims.get("res") != expected_resource_id
        or claims.get("act") != expected_action
    ):
        raise AppException(
            "PEP assertion scope does not match requested resource or action.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="PEP_BYPASS_REJECTED",
        )
    return claims


def _build_fail_closed_decision(
    *,
    resource_id: str,
    action: str,
    reason_code: str,
) -> PdpDecision:
    return pipeline_module._fail_closed_pdp_decision(
        resource_id=resource_id,
        action=action,
        reason_code=reason_code,
        eval_time=datetime.now(UTC),
    )


def enforce_zero_trust(resource_id: str, action: str) -> Callable[..., PepEnforcementGrant]:
    """Create a FastAPI dependency enforcing the 9-step authorization flow."""

    def _pep_dependency(
        request: Request,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
        db: Annotated[Session, Depends(get_db)],
    ) -> PepEnforcementGrant:
        try:
            principal = get_current_principal(request, credentials, db)
        except AppException as exc:
            record_audit_event(
                db,
                event_type="PROTECTED_RESOURCE_AUTH_REJECTED",
                actor_user_id=None,
                resource_type="protected_resource",
                resource_id=resource_id,
                action=action,
                decision="DENY",
                reason_code=exc.error_code,
                details={
                    "request_method": request.method,
                    "request_path": request.url.path,
                    "status_code": exc.status_code,
                },
            )
            db.commit()
            raise

        # Honor monkeypatched pep.evaluate_policy without overwriting pipeline.evaluate_policy.
        original_eval = pipeline_module.evaluate_policy
        if evaluate_policy is not pdp_evaluate_policy:
            pipeline_module.evaluate_policy = evaluate_policy
        try:
            eval_result = pipeline_module.run_authorization_evaluation_flow(
                db,
                request=request,
                resource_id=resource_id,
                action=action,
                principal=principal,
                now=datetime.now(UTC),
            )
        finally:
            if evaluate_policy is not pdp_evaluate_policy:
                pipeline_module.evaluate_policy = original_eval

        decision = eval_result.decision
        reason_code_map = {
            DecisionOutcome.PERMIT: "PEP_PERMIT_GRANTED",
            DecisionOutcome.STEP_UP: "PEP_STEP_UP_ENFORCED",
            DecisionOutcome.DENY: "PEP_DENY_ENFORCED",
        }
        record_audit_event(
            db,
            event_type="PEP_ENFORCEMENT_OUTCOME",
            actor_user_id=principal.user.id,
            resource_type="protected_resource",
            resource_id=resource_id,
            action=action,
            decision=decision.outcome.value,
            reason_code=reason_code_map[decision.outcome],
            request_id=eval_result.request_id,
            details={
                "decision_id": str(decision.decision_id),
                "policy_id": decision.policy_id,
                "risk_score": decision.risk_score,
                "http_status": (
                    status.HTTP_200_OK
                    if decision.outcome == DecisionOutcome.PERMIT
                    else status.HTTP_403_FORBIDDEN
                ),
            },
        )
        db.commit()

        if decision.outcome == DecisionOutcome.PERMIT:
            assertion = mint_pep_assertion(
                decision=decision,
                principal=principal,
                resource_id=resource_id,
                action=action,
            )
            return PepEnforcementGrant(
                decision=decision,
                principal=principal,
                pep_assertion=assertion,
            )

        if decision.outcome == DecisionOutcome.STEP_UP:
            raise AppException(
                "Additional multi-factor authentication is required for this resource.",
                status_code=status.HTTP_403_FORBIDDEN,
                error_code="STEP_UP_REQUIRED",
                details={
                    "decision_id": str(decision.decision_id),
                    "outcome": decision.outcome.value,
                    "reason_code": decision.reason_code,
                    "policy_id": decision.policy_id,
                    "risk_score": decision.risk_score,
                    "required_action": "TOTP_MFA_VERIFY",
                    "mfa_endpoint": "/api/v1/auth/mfa/verify",
                },
            )

        raise AppException(
            "Access denied by Zero Trust policy enforcement.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="ACCESS_DENIED",
            details={
                "decision_id": str(decision.decision_id),
                "outcome": decision.outcome.value,
                "reason_code": decision.reason_code,
                "policy_id": decision.policy_id,
                "risk_score": decision.risk_score,
            },
        )

    return _pep_dependency
