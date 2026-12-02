"""FastAPI routes for the PEP-protected User Management API."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.resources.users_service import (
    get_managed_user,
    list_managed_users,
    set_managed_user_active_status,
    to_managed_user_read,
    update_user_attributes,
    update_user_role,
)
from app.schemas.resources import (
    ManagedUserRead,
    UserAttributesUpdateRequest,
    UserManagementActionResponse,
    UserRoleUpdateRequest,
)
from app.zero_trust.pep import PepEnforcementGrant, enforce_zero_trust

router = APIRouter(prefix="/users", tags=["user-management"])

DbSession = Annotated[Session, Depends(get_db)]


@router.get(
    "",
    response_model=list[ManagedUserRead],
    summary="View sanitized user records (PEP enforced)",
)
def read_users(
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("user-management", "read")),
    ],
    db: DbSession,
) -> list[ManagedUserRead]:
    """Return sanitized user records when permitted by PEP -> PDP."""
    users = list_managed_users(
        db,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return [to_managed_user_read(user, grant) for user in users]


@router.get(
    "/{user_id}",
    response_model=ManagedUserRead,
    summary="View a specific sanitized user record (PEP enforced)",
)
def read_user_detail(
    user_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("user-management", "read")),
    ],
    db: DbSession,
) -> ManagedUserRead:
    """Return a single sanitized user record when permitted by PEP -> PDP."""
    user = get_managed_user(
        db,
        target_user_id=user_id,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return to_managed_user_read(user, grant)


@router.patch(
    "/{user_id}/role",
    response_model=UserManagementActionResponse,
    summary="Update a user's assigned role (PEP enforced manage permission)",
)
def change_user_role(
    user_id: UUID,
    payload: UserRoleUpdateRequest,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("user-management", "manage")),
    ],
    db: DbSession,
) -> UserManagementActionResponse:
    """Update role binding and revoke existing sessions after explicit PEP manage PERMIT."""
    user, revoked_count = update_user_role(
        db,
        target_user_id=user_id,
        payload=payload,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return UserManagementActionResponse(
        user=to_managed_user_read(user, grant),
        revoked_sessions_count=revoked_count,
        message=f"User role updated to {payload.role_name.value}.",
        decision_id=grant.decision.decision_id,
        policy_id=grant.decision.policy_id,
    )


@router.post(
    "/{user_id}/disable",
    response_model=UserManagementActionResponse,
    summary="Disable a user account and revoke active sessions (PEP enforced manage permission)",
)
def disable_managed_user(
    user_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("user-management", "manage")),
    ],
    db: DbSession,
) -> UserManagementActionResponse:
    """Disable the target account and revoke active sessions after explicit PEP manage PERMIT."""
    user, revoked_count = set_managed_user_active_status(
        db,
        target_user_id=user_id,
        active=False,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return UserManagementActionResponse(
        user=to_managed_user_read(user, grant),
        revoked_sessions_count=revoked_count,
        message="User account disabled and active sessions revoked.",
        decision_id=grant.decision.decision_id,
        policy_id=grant.decision.policy_id,
    )


@router.post(
    "/{user_id}/enable",
    response_model=UserManagementActionResponse,
    summary="Re-enable a disabled user account (PEP enforced manage permission)",
)
def enable_managed_user(
    user_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("user-management", "manage")),
    ],
    db: DbSession,
) -> UserManagementActionResponse:
    """Re-enable a disabled account after explicit PEP manage PERMIT."""
    user, revoked_count = set_managed_user_active_status(
        db,
        target_user_id=user_id,
        active=True,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return UserManagementActionResponse(
        user=to_managed_user_read(user, grant),
        revoked_sessions_count=revoked_count,
        message="User account enabled.",
        decision_id=grant.decision.decision_id,
        policy_id=grant.decision.policy_id,
    )


@router.patch(
    "/{user_id}/attributes",
    response_model=UserManagementActionResponse,
    summary="Update ABAC attributes on a user record (PEP enforced manage permission)",
)
def patch_user_attributes(
    user_id: UUID,
    payload: UserAttributesUpdateRequest,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("user-management", "manage")),
    ],
    db: DbSession,
) -> UserManagementActionResponse:
    """Update user attributes after explicit PEP manage PERMIT."""
    user = update_user_attributes(
        db,
        target_user_id=user_id,
        payload=payload,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return UserManagementActionResponse(
        user=to_managed_user_read(user, grant),
        revoked_sessions_count=0,
        message="User attributes updated.",
        decision_id=grant.decision.decision_id,
        policy_id=grant.decision.policy_id,
    )

