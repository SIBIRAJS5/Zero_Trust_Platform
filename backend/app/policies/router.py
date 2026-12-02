"""Administrator-only API endpoints for Zero Trust policy management and audit review."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.authentication.dependencies import get_current_principal
from app.authentication.service import AuthenticatedPrincipal
from app.database.session import get_db
from app.policies.service import (
    create_policy,
    get_policy_by_id,
    list_policies,
    list_policy_audit_logs,
    set_policy_enabled,
    update_policy,
)
from app.schemas.policies import PolicyAuditLogRead, PolicyCreate, PolicyRead, PolicyUpdate

router = APIRouter(prefix="/policies", tags=["policies"])

DbSession = Annotated[Session, Depends(get_db)]
CurrentPrincipal = Annotated[AuthenticatedPrincipal, Depends(get_current_principal)]


@router.get(
    "",
    response_model=list[PolicyRead],
    summary="List database-backed Zero Trust policies (ADMIN only)",
)
def get_policies(
    principal: CurrentPrincipal,
    db: DbSession,
    include_disabled: bool = Query(default=True),
) -> list[PolicyRead]:
    """Return configured policies for administrators."""
    policies = list_policies(db, actor=principal, include_disabled=include_disabled)
    return [PolicyRead.model_validate(p) for p in policies]


@router.get(
    "/audit-logs",
    response_model=list[PolicyAuditLogRead],
    summary="List policy modification audit records (ADMIN only)",
)
def get_policy_audit_logs(
    principal: CurrentPrincipal,
    db: DbSession,
    policy_id: str | None = Query(default=None),
) -> list[PolicyAuditLogRead]:
    """Return policy creation, update, activation, and denied-attempt logs."""
    logs = list_policy_audit_logs(db, actor=principal, policy_id=policy_id)
    return [PolicyAuditLogRead.model_validate(entry) for entry in logs]


@router.get(
    "/{policy_id}",
    response_model=PolicyRead,
    summary="Get a single Zero Trust policy by policy_id (ADMIN only)",
)
def get_policy_detail(
    policy_id: str,
    principal: CurrentPrincipal,
    db: DbSession,
) -> PolicyRead:
    """Return a single policy definition."""
    policy = get_policy_by_id(db, policy_id=policy_id, actor=principal)
    return PolicyRead.model_validate(policy)


@router.post(
    "",
    response_model=PolicyRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new Zero Trust access policy (ADMIN only)",
)
def create_access_policy(
    payload: PolicyCreate,
    principal: CurrentPrincipal,
    db: DbSession,
) -> PolicyRead:
    """Validate, persist, and audit a new Zero Trust policy."""
    policy = create_policy(db, payload=payload, actor=principal)
    return PolicyRead.model_validate(policy)


@router.patch(
    "/{policy_id}",
    response_model=PolicyRead,
    summary="Update an existing Zero Trust policy (ADMIN only)",
)
def patch_access_policy(
    policy_id: str,
    payload: PolicyUpdate,
    principal: CurrentPrincipal,
    db: DbSession,
) -> PolicyRead:
    """Modify policy rules and record before/after snapshots."""
    policy = update_policy(db, policy_id=policy_id, payload=payload, actor=principal)
    return PolicyRead.model_validate(policy)


@router.post(
    "/{policy_id}/activate",
    response_model=PolicyRead,
    summary="Activate a Zero Trust policy (ADMIN only)",
)
def activate_access_policy(
    policy_id: str,
    principal: CurrentPrincipal,
    db: DbSession,
) -> PolicyRead:
    """Enable a policy and record an audit entry."""
    policy = set_policy_enabled(db, policy_id=policy_id, enabled=True, actor=principal)
    return PolicyRead.model_validate(policy)


@router.post(
    "/{policy_id}/deactivate",
    response_model=PolicyRead,
    summary="Deactivate a Zero Trust policy (ADMIN only)",
)
def deactivate_access_policy(
    policy_id: str,
    principal: CurrentPrincipal,
    db: DbSession,
) -> PolicyRead:
    """Disable a policy and record an audit entry."""
    policy = set_policy_enabled(db, policy_id=policy_id, enabled=False, actor=principal)
    return PolicyRead.model_validate(policy)

