"""Administrator-only API router unifying user, device, policy, session, and audit endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.admin.dependencies import require_admin_sensitive, require_verified_admin
from app.admin.service import (
    get_user_admin,
    list_all_users_admin,
    list_sessions_admin,
    reauthenticate_admin_session,
    revoke_all_user_sessions_admin,
    set_account_active_status_admin,
    update_user_role_admin,
)
from app.audit import router as audit_router_mod
from app.authentication.service import AuthenticatedPrincipal, revoke_session
from app.config import get_settings
from app.database.session import get_db
from app.devices.service import list_all_devices, update_device_posture
from app.policies.service import (
    create_policy,
    get_policy_by_id,
    list_policies,
    list_policy_audit_logs,
    set_policy_enabled,
    update_policy,
)
from app.schemas.admin import (
    AdminReauthRequest,
    AdminReauthResponse,
    AdminSessionRevokeAllResponse,
    AdminUserActionResponse,
)
from app.schemas.audit import AuditEventRead, DecisionLogRead
from app.schemas.auth import SessionRead, SessionRevokeRequest, SessionRevokeResponse
from app.schemas.devices import DevicePostureUpdateRequest, DeviceRead
from app.schemas.identity import UserRead
from app.schemas.policies import PolicyAuditLogRead, PolicyCreate, PolicyRead, PolicyUpdate
from app.schemas.resources import UserRoleUpdateRequest

router = APIRouter(prefix="/admin", tags=["admin"])

DbSession = Annotated[Session, Depends(get_db)]
AdminReadPrincipal = Annotated[AuthenticatedPrincipal, Depends(require_verified_admin)]
AdminSensitivePrincipal = Annotated[AuthenticatedPrincipal, Depends(require_admin_sensitive)]


@router.post(
    "/reauthenticate",
    response_model=AdminReauthResponse,
    summary="Verify administrator credentials (+ TOTP if MFA enabled) for sensitive actions",
)
def admin_reauthenticate(
    payload: AdminReauthRequest,
    principal: AdminReadPrincipal,
    db: DbSession,
) -> AdminReauthResponse:
    """Refresh administrator step-up reauthentication timestamp on the active session."""
    verified_at = reauthenticate_admin_session(db, principal=principal, payload=payload)
    settings = get_settings()
    return AdminReauthResponse(
        reauthenticated=True,
        session_id=principal.session.id,
        mfa_verified_at=verified_at,
        valid_for_seconds=settings.admin_reauth_max_age_seconds,
        message="Administrator reauthentication verified.",
    )


# ---------------------------------------------------------------------------
# 1. User Management (view users, change roles, revoke sessions, disable compromised accounts)
# ---------------------------------------------------------------------------


@router.get(
    "/users",
    response_model=list[UserRead],
    summary="View all registered users (ADMIN only)",
)
def admin_list_users(principal: AdminReadPrincipal, db: DbSession) -> list[UserRead]:
    """List sanitized registered user records."""
    users = list_all_users_admin(db, actor=principal)
    return [UserRead.model_validate(user) for user in users]


@router.get(
    "/users/{user_id}",
    response_model=UserRead,
    summary="View a registered user by ID (ADMIN only)",
)
def admin_get_user(
    user_id: UUID,
    principal: AdminReadPrincipal,
    db: DbSession,
) -> UserRead:
    """Retrieve a single sanitized user record."""
    user = get_user_admin(db, target_user_id=user_id, actor=principal)
    return UserRead.model_validate(user)


@router.patch(
    "/users/{user_id}/role",
    response_model=AdminUserActionResponse,
    summary="Change a user's database role (ADMIN + reauthentication required)",
)
def admin_update_user_role(
    user_id: UUID,
    payload: UserRoleUpdateRequest,
    principal: AdminSensitivePrincipal,
    db: DbSession,
) -> AdminUserActionResponse:
    """Update a target user's role and revoke their active sessions."""
    user, revoked_count = update_user_role_admin(
        db,
        target_user_id=user_id,
        payload=payload,
        actor=principal,
    )
    return AdminUserActionResponse(
        user=UserRead.model_validate(user),
        revoked_sessions_count=revoked_count,
        message=f"User role updated to {payload.role_name.value}.",
    )


@router.post(
    "/users/{user_id}/disable",
    response_model=AdminUserActionResponse,
    summary="Disable a compromised user account and revoke active sessions (ADMIN + reauth)",
)
def admin_disable_user(
    user_id: UUID,
    principal: AdminSensitivePrincipal,
    db: DbSession,
) -> AdminUserActionResponse:
    """Disable the compromised account and revoke all active server-side sessions."""
    user, revoked_count = set_account_active_status_admin(
        db,
        target_user_id=user_id,
        active=False,
        actor=principal,
    )
    return AdminUserActionResponse(
        user=UserRead.model_validate(user),
        revoked_sessions_count=revoked_count,
        message="Account disabled and active sessions revoked.",
    )


@router.post(
    "/users/{user_id}/enable",
    response_model=AdminUserActionResponse,
    summary="Re-enable a disabled user account (ADMIN + reauth)",
)
def admin_enable_user(
    user_id: UUID,
    principal: AdminSensitivePrincipal,
    db: DbSession,
) -> AdminUserActionResponse:
    """Re-enable a user account after administrative verification."""
    user, revoked_count = set_account_active_status_admin(
        db,
        target_user_id=user_id,
        active=True,
        actor=principal,
    )
    return AdminUserActionResponse(
        user=UserRead.model_validate(user),
        revoked_sessions_count=revoked_count,
        message="Account re-enabled.",
    )


# ---------------------------------------------------------------------------
# 2 & 3. Device Review & Simulated Compliance Posture Management
# ---------------------------------------------------------------------------


@router.get(
    "/devices",
    response_model=list[DeviceRead],
    summary="View all registered devices across all users (ADMIN only)",
)
def admin_list_devices(_principal: AdminReadPrincipal, db: DbSession) -> list[DeviceRead]:
    """List all registered devices for administrative review."""
    devices = list_all_devices(db)
    return [DeviceRead.model_validate(device) for device in devices]


@router.patch(
    "/devices/{device_id}/posture",
    response_model=DeviceRead,
    summary="Change simulated device compliance status (ADMIN + reauth)",
)
def admin_update_device_posture(
    device_id: UUID,
    payload: DevicePostureUpdateRequest,
    principal: AdminSensitivePrincipal,
    db: DbSession,
) -> DeviceRead:
    """Update simulated device compliance/registration state and record audit logs."""
    device = update_device_posture(db, device_id, principal, payload)
    return DeviceRead.model_validate(device)


# ---------------------------------------------------------------------------
# 4, 5 & 6. Policy Creation, Modification, Enable/Disable, and Audit History
# ---------------------------------------------------------------------------


@router.get(
    "/policies",
    response_model=list[PolicyRead],
    summary="View configured Zero Trust policies (ADMIN only)",
)
def admin_list_policies(
    principal: AdminReadPrincipal,
    db: DbSession,
    include_disabled: Annotated[bool, Query()] = True,
) -> list[PolicyRead]:
    """List database-backed access policies."""
    policies = list_policies(db, actor=principal, include_disabled=include_disabled)
    return [PolicyRead.model_validate(policy) for policy in policies]


@router.get(
    "/policies/audit-logs",
    response_model=list[PolicyAuditLogRead],
    summary="View policy modification audit history (ADMIN only)",
)
def admin_policy_audit_logs(
    principal: AdminReadPrincipal,
    db: DbSession,
    policy_id: Annotated[str | None, Query()] = None,
) -> list[PolicyAuditLogRead]:
    """List policy change audit records."""
    logs = list_policy_audit_logs(db, actor=principal, policy_id=policy_id)
    return [PolicyAuditLogRead.model_validate(entry) for entry in logs]


@router.get(
    "/policies/{policy_id}",
    response_model=PolicyRead,
    summary="View a single Zero Trust policy (ADMIN only)",
)
def admin_get_policy(
    policy_id: str,
    principal: AdminReadPrincipal,
    db: DbSession,
) -> PolicyRead:
    """Return a single policy by policy_id."""
    policy = get_policy_by_id(db, policy_id=policy_id, actor=principal)
    return PolicyRead.model_validate(policy)


@router.post(
    "/policies",
    response_model=PolicyRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a Zero Trust policy (ADMIN + reauth)",
)
def admin_create_policy(
    payload: PolicyCreate,
    principal: AdminSensitivePrincipal,
    db: DbSession,
) -> PolicyRead:
    """Create a validated policy and record audit trail."""
    policy = create_policy(db, payload=payload, actor=principal)
    return PolicyRead.model_validate(policy)


@router.patch(
    "/policies/{policy_id}",
    response_model=PolicyRead,
    summary="Update a Zero Trust policy (ADMIN + reauth)",
)
def admin_update_policy(
    policy_id: str,
    payload: PolicyUpdate,
    principal: AdminSensitivePrincipal,
    db: DbSession,
) -> PolicyRead:
    """Update an existing policy and record before/after snapshots."""
    policy = update_policy(db, policy_id=policy_id, payload=payload, actor=principal)
    return PolicyRead.model_validate(policy)


@router.post(
    "/policies/{policy_id}/activate",
    response_model=PolicyRead,
    summary="Enable a Zero Trust policy (ADMIN + reauth)",
)
def admin_activate_policy(
    policy_id: str,
    principal: AdminSensitivePrincipal,
    db: DbSession,
) -> PolicyRead:
    """Enable a policy and record the status transition."""
    policy = set_policy_enabled(db, policy_id=policy_id, enabled=True, actor=principal)
    return PolicyRead.model_validate(policy)


@router.post(
    "/policies/{policy_id}/deactivate",
    response_model=PolicyRead,
    summary="Disable a Zero Trust policy (ADMIN + reauth)",
)
def admin_deactivate_policy(
    policy_id: str,
    principal: AdminSensitivePrincipal,
    db: DbSession,
) -> PolicyRead:
    """Disable a policy and record the status transition."""
    policy = set_policy_enabled(db, policy_id=policy_id, enabled=False, actor=principal)
    return PolicyRead.model_validate(policy)


# ---------------------------------------------------------------------------
# 7 & 8. Access Decision Records & Security Audit Logs
# ---------------------------------------------------------------------------


@router.get(
    "/decisions",
    response_model=list[DecisionLogRead],
    summary="View Zero Trust access decision records (ADMIN only)",
)
def admin_list_decisions(
    principal: AdminReadPrincipal,
    db: DbSession,
    outcome: Annotated[str | None, Query()] = None,
    resource_id: Annotated[str | None, Query()] = None,
    user_id: Annotated[UUID | None, Query()] = None,
    request_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[DecisionLogRead]:
    """List explainable authorization decisions."""
    return audit_router_mod.list_decision_logs(
        principal,
        db,
        outcome=outcome,
        resource_id=resource_id,
        user_id=user_id,
        request_id=request_id,
        limit=limit,
    )


@router.get(
    "/decisions/{decision_id}",
    response_model=DecisionLogRead,
    summary="View a single access decision record (ADMIN only)",
)
def admin_get_decision(
    decision_id: UUID,
    principal: AdminReadPrincipal,
    db: DbSession,
) -> DecisionLogRead:
    """Retrieve a single access decision record."""
    return audit_router_mod.get_decision_log(decision_id, principal, db)


@router.get(
    "/audit-events",
    response_model=list[AuditEventRead],
    summary="View security audit logs (ADMIN only)",
)
def admin_list_audit_events(
    principal: AdminReadPrincipal,
    db: DbSession,
    event_type: Annotated[str | None, Query()] = None,
    actor_user_id: Annotated[UUID | None, Query()] = None,
    resource_id: Annotated[str | None, Query()] = None,
    decision: Annotated[str | None, Query()] = None,
    request_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditEventRead]:
    """List sanitized security audit trail records."""
    return audit_router_mod.list_audit_events(
        principal,
        db,
        event_type=event_type,
        actor_user_id=actor_user_id,
        resource_id=resource_id,
        decision=decision,
        request_id=request_id,
        limit=limit,
    )


@router.get(
    "/audit-events/{event_id}",
    response_model=AuditEventRead,
    summary="View a single security audit log entry (ADMIN only)",
)
def admin_get_audit_event(
    event_id: UUID,
    principal: AdminReadPrincipal,
    db: DbSession,
) -> AuditEventRead:
    """Retrieve a single security audit record."""
    return audit_router_mod.get_audit_event(event_id, principal, db)


# ---------------------------------------------------------------------------
# 9. Session Inspection & Revocation
# ---------------------------------------------------------------------------


@router.get(
    "/sessions",
    response_model=list[SessionRead],
    summary="List server-side sessions across users (ADMIN only)",
)
def admin_list_sessions(
    principal: AdminReadPrincipal,
    db: DbSession,
    user_id: Annotated[UUID | None, Query()] = None,
    active_only: Annotated[bool, Query()] = False,
) -> list[SessionRead]:
    """Return user sessions for administrative incident response."""
    sessions = list_sessions_admin(
        db,
        actor=principal,
        user_id=user_id,
        active_only=active_only,
    )
    return [SessionRead.model_validate(sess) for sess in sessions]


@router.post(
    "/sessions/{session_id}/revoke",
    response_model=SessionRevokeResponse,
    summary="Revoke a user session immediately (ADMIN + reauth)",
)
def admin_revoke_session(
    session_id: UUID,
    principal: AdminSensitivePrincipal,
    db: DbSession,
    payload: SessionRevokeRequest | None = None,
) -> SessionRevokeResponse:
    """Immediately revoke the targeted server-side session."""
    reason = payload.reason if payload is not None else "revoked_by_admin"
    revoked = revoke_session(
        db,
        target_session_id=session_id,
        actor=principal,
        reason=reason,
    )
    assert revoked.revoked_at is not None
    return SessionRevokeResponse(
        session_id=revoked.id,
        is_revoked=revoked.is_revoked,
        revoked_at=revoked.revoked_at,
        revoked_reason=revoked.revoked_reason or reason,
    )


@router.post(
    "/users/{user_id}/revoke-sessions",
    response_model=AdminSessionRevokeAllResponse,
    summary="Revoke all active sessions for a user account (ADMIN + reauth)",
)
def admin_revoke_user_sessions(
    user_id: UUID,
    principal: AdminSensitivePrincipal,
    db: DbSession,
    payload: SessionRevokeRequest | None = None,
) -> AdminSessionRevokeAllResponse:
    """Revoke every active session owned by target user."""
    reason = payload.reason if payload is not None else "admin_session_revocation"
    revoked_count = revoke_all_user_sessions_admin(
        db,
        target_user_id=user_id,
        actor=principal,
        reason=reason,
    )
    return AdminSessionRevokeAllResponse(
        user_id=user_id,
        revoked_sessions_count=revoked_count,
        reason=reason,
        message=f"Revoked {revoked_count} active session(s).",
    )

