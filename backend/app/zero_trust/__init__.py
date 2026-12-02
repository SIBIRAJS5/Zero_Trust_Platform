"""Zero Trust authorization components: Context, Risk Engine, PDP, PEP, and Pipeline."""

from app.zero_trust.context import (
    build_pdp_request,
    calculate_session_risk,
    evaluate_context,
    get_resource_context_requirements,
    resolve_network_zone,
)
from app.zero_trust.pdp import (
    DEFAULT_POLICY_CATALOGUE,
    DEFAULT_RESOURCE_CATALOGUE,
    PolicyDecisionPoint,
    evaluate_policy,
)
from app.zero_trust.pep import (
    PepEnforcementGrant,
    enforce_zero_trust,
    mint_pep_assertion,
    verify_pep_assertion,
)
from app.zero_trust.pipeline import (
    AuthorizationEvaluationResult,
    run_authorization_evaluation_flow,
)
from app.zero_trust.risk_engine import (
    RiskScoringConfig,
    assess_risk,
    classify_risk_score,
)

__all__ = [
    "AuthorizationEvaluationResult",
    "DEFAULT_POLICY_CATALOGUE",
    "DEFAULT_RESOURCE_CATALOGUE",
    "PepEnforcementGrant",
    "PolicyDecisionPoint",
    "RiskScoringConfig",
    "assess_risk",
    "build_pdp_request",
    "calculate_session_risk",
    "classify_risk_score",
    "enforce_zero_trust",
    "evaluate_context",
    "evaluate_policy",
    "get_resource_context_requirements",
    "mint_pep_assertion",
    "resolve_network_zone",
    "run_authorization_evaluation_flow",
    "verify_pep_assertion",
]
