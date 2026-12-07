"""Database-backed Zero Trust policy management, validation, and evaluation loader."""

from typing import Any

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.admin.dependencies import enforce_admin_reauthentication
from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.service import AuthenticatedPrincipal
from app.policies.models import AccessPolicy, PolicyAuditLog
from app.schemas.identity import RoleName
from app.schemas.policies import _RESOURCE_ACTIONS, PolicyCreate, PolicyUpdate
from app.schemas.zero_trust import DecisionOutcome, NetworkZone, PolicyRule


def _policy_snapshot(policy: AccessPolicy) -> dict[str, Any]:
    """Return a clean JSON-serializable snapshot of a policy for audit logs."""
    return {
        "policy_id": policy.policy_id,
        "policy_name": policy.policy_name,
        "description": policy.description,
        "subject_conditions": policy.subject_conditions,
        "device_conditions": policy.device_conditions,
        "resource": policy.resource,
        "allowed_actions": policy.allowed_actions,
        "context_conditions": policy.context_conditions,
        "risk_threshold": policy.risk_threshold,
        "deny_risk_threshold": policy.deny_risk_threshold,
        "require_mfa": policy.require_mfa,
        "decision": policy.decision,
        "priority": policy.priority,
        "is_enabled": policy.is_enabled,
        "version": policy.version,
    }


def _to_policy_rule(row: AccessPolicy) -> PolicyRule:
    """Convert an AccessPolicy ORM entity into a PDP PolicyRule."""
    subject_cond = row.subject_conditions or {}
    device_cond = row.device_conditions or {}
    context_cond = row.context_conditions or {}

    allowed_roles = frozenset(str(r).upper() for r in subject_cond.get("roles", []))
    required_attrs = dict(subject_cond.get("attributes", {}))

    allowed_zones = frozenset(
        NetworkZone(z) for z in context_cond.get("allowed_network_zones", [])
    )
    step_up_zones = frozenset(
        NetworkZone(z) for z in context_cond.get("step_up_network_zones", [])
    )
    raw_hours = context_cond.get("allowed_utc_hours")
    utc_hours = (int(raw_hours[0]), int(raw_hours[1])) if raw_hours else None

    return PolicyRule(
        policy_id=row.policy_id,
        description=row.description,
        priority=row.priority,
        effect=DecisionOutcome(row.decision),
        allowed_roles=allowed_roles,
        required_attributes=required_attrs,
        resource_id=row.resource.lower(),
        actions=frozenset(str(a).lower() for a in row.allowed_actions),
        require_registered_device=bool(device_cond.get("require_registered", True)),
        require_compliant_device=bool(device_cond.get("require_compliant", True)),
        require_mfa=row.require_mfa,
        allowed_network_zones=allowed_zones,
        step_up_network_zones=step_up_zones,
        allowed_utc_hours=utc_hours,
        step_up_risk_threshold=row.risk_threshold,
        deny_risk_threshold=row.deny_risk_threshold,
    )


def load_active_policy_rules(
    db: Session,
    *,
    resource_id: str | None = None,
) -> list[PolicyRule]:
    """Load enabled policies from PostgreSQL, optionally filtered by target resource."""
    stmt = select(AccessPolicy).where(AccessPolicy.is_enabled.is_(True))
    if resource_id is not None:
        stmt = stmt.where(AccessPolicy.resource == resource_id.strip().lower())
    stmt = stmt.order_by(AccessPolicy.priority.asc(), AccessPolicy.policy_id.asc())
    rows = list(db.scalars(stmt))
    return [_to_policy_rule(row) for row in rows]


def retrieve_matching_policies(
    db: Session,
    *,
    resource_id: str,
    action: str,
    role_name: str,
    attributes: dict[str, Any] | None = None,
) -> list[PolicyRule]:
    """Retrieve enabled DB policies matching resource, action, role, and attributes."""
    active_for_resource = load_active_policy_rules(db, resource_id=resource_id)
    normalized_action = action.strip().lower()
    normalized_role = role_name.strip().upper()
    subject_attrs = attributes or {}

    matched: list[PolicyRule] = []
    for rule in active_for_resource:
        if normalized_action not in rule.actions:
            continue
        if normalized_role not in rule.allowed_roles:
            continue
        attrs_ok = True
        for key, expected in rule.required_attributes.items():
            if key not in subject_attrs:
                attrs_ok = False
                break
            actual = subject_attrs[key]
            if isinstance(expected, list | tuple | set | frozenset):
                if actual not in expected:
                    attrs_ok = False
                    break
            elif actual != expected:
                attrs_ok = False
                break
        if attrs_ok:
            matched.append(rule)
    return matched


def assert_policy_admin(
    db: Session,
    *,
    actor: AuthenticatedPrincipal,
    policy_id: str,
    attempted_change: str,
) -> None:
    """Enforce ADMIN authorization for policy changes and audit unauthorized attempts."""
    if actor.role_name != RoleName.ADMIN.value:
        db.add(
            PolicyAuditLog(
                policy_db_id=None,
                policy_id=policy_id,
                actor_user_id=actor.user.id,
                change_type=f"UNAUTHORIZED_{attempted_change}",
                outcome="DENY",
                reason_code="ADMIN_ROLE_REQUIRED",
                before_state=None,
                after_state=None,
            )
        )
        record_audit_event(
            db,
            event_type="POLICY_MANAGEMENT_DENIED",
            actor_user_id=actor.user.id,
            resource_type="policy",
            resource_id=policy_id,
            action=attempted_change.lower(),
            decision="DENY",
            reason_code="ADMIN_ROLE_REQUIRED",
            details={"role": actor.role_name},
        )
        db.commit()
        raise AppException(
            "Administrator authorization is required to manage policies.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )

    if attempted_change in {"CREATE", "UPDATE", "ACTIVATE", "DEACTIVATE"}:
        enforce_admin_reauthentication(
            db,
            principal=actor,
            resource_type="policy",
            resource_id=policy_id,
            action=attempted_change.lower(),
        )


def list_policies(
    db: Session,
    *,
    actor: AuthenticatedPrincipal,
    include_disabled: bool = True,
) -> list[AccessPolicy]:
    """List policies for authorized administrators."""
    assert_policy_admin(db, actor=actor, policy_id="*", attempted_change="READ")
    stmt = select(AccessPolicy).order_by(
        AccessPolicy.priority.asc(),
        AccessPolicy.policy_id.asc(),
    )
    if not include_disabled:
        stmt = stmt.where(AccessPolicy.is_enabled.is_(True))
    return list(db.scalars(stmt))


def get_policy_by_id(
    db: Session,
    *,
    policy_id: str,
    actor: AuthenticatedPrincipal,
) -> AccessPolicy:
    """Retrieve a single policy by policy_id for administrators."""
    normalized_id = policy_id.strip().upper()
    assert_policy_admin(db, actor=actor, policy_id=normalized_id, attempted_change="READ")
    policy = db.scalar(select(AccessPolicy).where(AccessPolicy.policy_id == normalized_id))
    if policy is None:
        raise AppException(
            "Policy not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="POLICY_NOT_FOUND",
        )
    return policy


def create_policy(
    db: Session,
    *,
    payload: PolicyCreate,
    actor: AuthenticatedPrincipal,
) -> AccessPolicy:
    """Create a validated database-backed policy and record its audit log."""
    assert_policy_admin(
        db,
        actor=actor,
        policy_id=payload.policy_id,
        attempted_change="CREATE",
    )
    existing = db.scalar(
        select(AccessPolicy).where(AccessPolicy.policy_id == payload.policy_id)
    )
    if existing is not None:
        raise AppException(
            "A policy with this policy_id already exists.",
            status_code=status.HTTP_409_CONFLICT,
            error_code="POLICY_ALREADY_EXISTS",
        )

    policy = AccessPolicy(
        policy_id=payload.policy_id,
        policy_name=payload.policy_name,
        description=payload.description,
        subject_conditions=payload.subject_conditions.model_dump(mode="json"),
        device_conditions=payload.device_conditions.model_dump(mode="json"),
        resource=payload.resource,
        allowed_actions=payload.allowed_actions,
        context_conditions=payload.context_conditions.model_dump(mode="json"),
        risk_threshold=payload.risk_threshold,
        deny_risk_threshold=payload.deny_risk_threshold,
        require_mfa=payload.require_mfa,
        decision=payload.decision.value,
        priority=payload.priority,
        is_enabled=payload.is_enabled,
        version=1,
        created_by=actor.user.id,
    )
    db.add(policy)
    db.flush()

    snapshot = _policy_snapshot(policy)
    db.add(
        PolicyAuditLog(
            policy_db_id=policy.id,
            policy_id=policy.policy_id,
            actor_user_id=actor.user.id,
            change_type="CREATE",
            outcome="PERMIT",
            reason_code="POLICY_CREATED",
            before_state=None,
            after_state=snapshot,
        )
    )
    record_audit_event(
        db,
        event_type="POLICY_CREATED",
        actor_user_id=actor.user.id,
        resource_type="policy",
        resource_id=policy.policy_id,
        action="create",
        decision="PERMIT",
        reason_code="POLICY_CREATED",
        details={"version": policy.version, "resource": policy.resource},
    )
    db.commit()
    db.refresh(policy)
    return policy


def update_policy(
    db: Session,
    *,
    policy_id: str,
    payload: PolicyUpdate,
    actor: AuthenticatedPrincipal,
) -> AccessPolicy:
    """Update a policy with validation and immutable before/after audit logging."""
    normalized_id = policy_id.strip().upper()
    assert_policy_admin(
        db,
        actor=actor,
        policy_id=normalized_id,
        attempted_change="UPDATE",
    )
    policy = db.scalar(select(AccessPolicy).where(AccessPolicy.policy_id == normalized_id))
    if policy is None:
        raise AppException(
            "Policy not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="POLICY_NOT_FOUND",
        )

    before_state = _policy_snapshot(policy)

    if payload.allowed_actions is not None:
        valid_actions = _RESOURCE_ACTIONS.get(policy.resource, frozenset())
        normalized_actions: list[str] = []
        for action in payload.allowed_actions:
            act = action.strip().lower()
            if act not in valid_actions:
                raise AppException(
                    f"Action '{action}' is not valid for resource '{policy.resource}'.",
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    error_code="INVALID_POLICY_ACTION",
                )
            if act not in normalized_actions:
                normalized_actions.append(act)
        policy.allowed_actions = normalized_actions

    new_risk = (
        payload.risk_threshold if payload.risk_threshold is not None else policy.risk_threshold
    )
    new_deny_risk = (
        payload.deny_risk_threshold
        if payload.deny_risk_threshold is not None
        else policy.deny_risk_threshold
    )
    if new_risk > new_deny_risk:
        raise AppException(
            "risk_threshold must not exceed deny_risk_threshold.",
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="INVALID_POLICY_THRESHOLDS",
        )

    if payload.policy_name is not None:
        policy.policy_name = payload.policy_name
    if payload.description is not None:
        policy.description = payload.description
    if payload.subject_conditions is not None:
        policy.subject_conditions = payload.subject_conditions.model_dump(mode="json")
    if payload.device_conditions is not None:
        policy.device_conditions = payload.device_conditions.model_dump(mode="json")
    if payload.context_conditions is not None:
        policy.context_conditions = payload.context_conditions.model_dump(mode="json")
    policy.risk_threshold = new_risk
    policy.deny_risk_threshold = new_deny_risk
    if payload.require_mfa is not None:
        policy.require_mfa = payload.require_mfa
    if payload.decision is not None:
        policy.decision = payload.decision.value
    if payload.priority is not None:
        policy.priority = payload.priority
    if payload.is_enabled is not None:
        policy.is_enabled = payload.is_enabled

    policy.version += 1
    db.flush()

    after_state = _policy_snapshot(policy)
    db.add(
        PolicyAuditLog(
            policy_db_id=policy.id,
            policy_id=policy.policy_id,
            actor_user_id=actor.user.id,
            change_type="UPDATE",
            outcome="PERMIT",
            reason_code="POLICY_UPDATED",
            before_state=before_state,
            after_state=after_state,
        )
    )
    record_audit_event(
        db,
        event_type="POLICY_UPDATED",
        actor_user_id=actor.user.id,
        resource_type="policy",
        resource_id=policy.policy_id,
        action="update",
        decision="PERMIT",
        reason_code="POLICY_UPDATED",
        details={"version": policy.version},
    )
    db.commit()
    db.refresh(policy)
    return policy


def set_policy_enabled(
    db: Session,
    *,
    policy_id: str,
    enabled: bool,
    actor: AuthenticatedPrincipal,
) -> AccessPolicy:
    """Activate or deactivate a policy and record the state change."""
    normalized_id = policy_id.strip().upper()
    change_type = "ACTIVATE" if enabled else "DEACTIVATE"
    assert_policy_admin(
        db,
        actor=actor,
        policy_id=normalized_id,
        attempted_change=change_type,
    )
    policy = db.scalar(select(AccessPolicy).where(AccessPolicy.policy_id == normalized_id))
    if policy is None:
        raise AppException(
            "Policy not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="POLICY_NOT_FOUND",
        )

    before_state = _policy_snapshot(policy)
    policy.is_enabled = enabled
    policy.version += 1
    db.flush()

    after_state = _policy_snapshot(policy)
    reason_code = "POLICY_ACTIVATED" if enabled else "POLICY_DEACTIVATED"
    db.add(
        PolicyAuditLog(
            policy_db_id=policy.id,
            policy_id=policy.policy_id,
            actor_user_id=actor.user.id,
            change_type=change_type,
            outcome="PERMIT",
            reason_code=reason_code,
            before_state=before_state,
            after_state=after_state,
        )
    )
    record_audit_event(
        db,
        event_type=reason_code,
        actor_user_id=actor.user.id,
        resource_type="policy",
        resource_id=policy.policy_id,
        action=change_type.lower(),
        decision="PERMIT",
        reason_code=reason_code,
        details={"is_enabled": enabled, "version": policy.version},
    )
    db.commit()
    db.refresh(policy)
    return policy


def list_policy_audit_logs(
    db: Session,
    *,
    actor: AuthenticatedPrincipal,
    policy_id: str | None = None,
) -> list[PolicyAuditLog]:
    """Return policy modification audit logs for administrators."""
    assert_policy_admin(
        db,
        actor=actor,
        policy_id=policy_id.strip().upper() if policy_id else "*",
        attempted_change="AUDIT_READ",
    )
    stmt = select(PolicyAuditLog).order_by(PolicyAuditLog.changed_at.desc())
    if policy_id is not None:
        stmt = stmt.where(PolicyAuditLog.policy_id == policy_id.strip().upper())
    return list(db.scalars(stmt))

