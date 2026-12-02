"""Decoupled policy helper specifying MFA requirements for sensitive resources.

This module inspects trusted session MFA state only and stays strictly separated
from TOTP secret handling and OTP verification in app.authentication.mfa.
"""

from app.schemas.zero_trust import ResourceSensitivity

SENSITIVE_RESOURCE_LEVELS: frozenset[ResourceSensitivity] = frozenset(
    {
        ResourceSensitivity.CONFIDENTIAL,
        ResourceSensitivity.RESTRICTED,
    }
)


def policy_requires_mfa(
    *,
    resource_sensitivity: ResourceSensitivity,
    explicit_require_mfa: bool = False,
) -> bool:
    """Return True when policy dictates MFA for the target resource sensitivity."""
    return explicit_require_mfa or resource_sensitivity in SENSITIVE_RESOURCE_LEVELS


def evaluate_mfa_policy_requirement(
    *,
    mfa_enabled: bool,
    mfa_verified: bool,
    resource_sensitivity: ResourceSensitivity,
    explicit_require_mfa: bool = False,
) -> tuple[bool, str]:
    """Evaluate whether a policy's MFA requirement is satisfied without touching TOTP secrets."""
    if not policy_requires_mfa(
        resource_sensitivity=resource_sensitivity,
        explicit_require_mfa=explicit_require_mfa,
    ):
        return True, "MFA_NOT_REQUIRED"

    if not mfa_enabled:
        return False, "MFA_ENROLLMENT_REQUIRED"

    if not mfa_verified:
        return False, "MFA_STEP_UP_REQUIRED"

    return True, "MFA_SATISFIED"

