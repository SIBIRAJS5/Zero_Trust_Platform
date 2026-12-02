"""Service layer for the PEP-protected User Management API."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.authentication.models import UserSession
from app.identity.models import Role, User
from app.schemas.resources import (
    ManagedUserRead,
    UserAttributesUpdateRequest,
    UserRoleUpdateRequest,
)
from app.zero_trust.pep import PepEnforcementGrant, verify_pep_assertion

_RESOURCE_ID = "user-management"


def _load_user_or_404(db: Session, user_id: UUID) -> User:
    user = db.scalar(
        select(User).options(selectinload(User.role)).where(User.id == user_id)
    )
    if user is None:
        raise AppException(
            "User record not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="USER_NOT_FOUND",
        )
    return user


def to_managed_user_read(user: User, grant: PepEnforcementGrant) -> ManagedUserRead:
    """Convert a User ORM instance into a sanitized ManagedUserRead schema."""
    model = ManagedUserRead.model_validate(user)
    model.sensitivity = "restricted"
    model.decision_id = grant.decision.decision_id
    model.policy_id = grant.decision.policy_id
    return model


def list_managed_users(
    db: Session,
    *,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> list[User]:
    """List user records ONLY after verifying a valid PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="read",
    )
    users = list(
        db.scalars(
            select(User).options(selectinload(User.role)).order_by(User.created_at.asc())
        )
    )
    record_audit_event(
        db,
        event_type="USER_RECORDS_LIST_READ",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=_RESOURCE_ID,
        action="read",
        decision="PERMIT",
        reason_code="USER_RECORDS_VIEWED",
        details={"count": len(users)},
    )
    db.commit()
    return users


def get_managed_user(
    db: Session,
    *,
    target_user_id: UUID,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> User:
    """View a single user record ONLY after verifying a valid PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="read",
    )
    user = _load_user_or_404(db, target_user_id)
    record_audit_event(
        db,
        event_type="USER_RECORD_READ",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(user.id),
        action="read",
        decision="PERMIT",
        reason_code="USER_RECORD_VIEWED",
        details={"target_username": user.username, "role": user.role.name},
    )
    db.commit()
    return user


def apply_user_role_change(
    db: Session,
    *,
    target_user_id: UUID,
    payload: UserRoleUpdateRequest,
    actor_user_id: UUID,
) -> tuple[User, int]:
    """Validate and apply a role update, revoking active sessions and logging an audit event."""
    if target_user_id == actor_user_id:
        raise AppException(
            "Self role modification is prohibited.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="SELF_ROLE_CHANGE_FORBIDDEN",
        )

    target_user = _load_user_or_404(db, target_user_id)
    target_role = db.scalar(select(Role).where(Role.name == payload.role_name.value))
    if target_role is None:
        raise AppException(
            "Requested role does not exist.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="ROLE_NOT_FOUND",
        )

    previous_role = target_user.role.name if target_user.role else None
    target_user.role_id = target_role.id
    target_user.role = target_role

    now = datetime.now(UTC)
    revoked_count = 0
    active_sessions = list(
        db.scalars(
            select(UserSession).where(
                UserSession.user_id == target_user.id,
                UserSession.is_revoked.is_(False),
            )
        )
    )
    for sess in active_sessions:
        sess.revoke(reason="role_changed", revoked_at=now)
        revoked_count += 1
        record_audit_event(
            db,
            event_type="SESSION_REVOKED",
            actor_user_id=actor_user_id,
            resource_type="session",
            resource_id=str(sess.id),
            action="revoke",
            decision="PERMIT",
            reason_code="ROLE_CHANGED",
            details={"target_user_id": str(target_user.id), "reason": "role_changed"},
        )

    record_audit_event(
        db,
        event_type="USER_ROLE_UPDATED",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(target_user.id),
        action="manage",
        decision="PERMIT",
        reason_code="USER_ROLE_CHANGED",
        details={
            "target_username": target_user.username,
            "previous_role": previous_role,
            "new_role": target_role.name,
            "reason": payload.reason,
            "revoked_sessions_count": revoked_count,
        },
    )
    db.commit()
    db.refresh(target_user)
    return _load_user_or_404(db, target_user.id), revoked_count


def update_user_role(
    db: Session,
    *,
    target_user_id: UUID,
    payload: UserRoleUpdateRequest,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> tuple[User, int]:
    """Change a user's role ONLY after verifying a valid PEP manage assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="manage",
    )
    return apply_user_role_change(
        db,
        target_user_id=target_user_id,
        payload=payload,
        actor_user_id=actor_user_id,
    )


def set_managed_user_active_status(
    db: Session,
    *,
    target_user_id: UUID,
    active: bool,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> tuple[User, int]:
    """Enable or disable a user account ONLY after verifying a valid PEP manage assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="manage",
    )
    if not active and target_user_id == actor_user_id:
        raise AppException(
            "Administrators cannot disable their own active account.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="SELF_DISABLE_FORBIDDEN",
        )

    target_user = _load_user_or_404(db, target_user_id)
    now = datetime.now(UTC)
    revoked_count = 0

    if active:
        target_user.activate()
        target_user.failed_login_attempts = 0
        target_user.locked_until = None
    else:
        target_user.disable()
        active_sessions = list(
            db.scalars(
                select(UserSession).where(
                    UserSession.user_id == target_user.id,
                    UserSession.is_revoked.is_(False),
                )
            )
        )
        for sess in active_sessions:
            sess.revoke(reason="account_disabled", revoked_at=now)
            revoked_count += 1
            record_audit_event(
                db,
                event_type="SESSION_REVOKED",
                actor_user_id=actor_user_id,
                resource_type="session",
                resource_id=str(sess.id),
                action="revoke",
                decision="PERMIT",
                reason_code="ACCOUNT_DISABLED",
                details={"target_user_id": str(target_user.id), "reason": "account_disabled"},
            )

    record_audit_event(
        db,
        event_type="USER_ACCOUNT_ENABLED" if active else "USER_ACCOUNT_DISABLED",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(target_user.id),
        action="manage",
        decision="PERMIT",
        reason_code="USER_STATUS_UPDATED",
        details={
            "target_username": target_user.username,
            "is_active": target_user.is_active,
            "revoked_sessions_count": revoked_count,
        },
    )
    db.commit()
    return _load_user_or_404(db, target_user.id), revoked_count


def update_user_attributes(
    db: Session,
    *,
    target_user_id: UUID,
    payload: UserAttributesUpdateRequest,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> User:
    """Update ABAC attributes on a user record ONLY with valid PEP manage assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="manage",
    )
    target_user = _load_user_or_404(db, target_user_id)
    target_user.attributes = dict(payload.attributes)
    record_audit_event(
        db,
        event_type="USER_ATTRIBUTES_UPDATED",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(target_user.id),
        action="manage",
        decision="PERMIT",
        reason_code="USER_ATTRIBUTES_CHANGED",
        details={
            "target_username": target_user.username,
            "attribute_keys": sorted(payload.attributes.keys()),
            "reason": payload.reason,
        },
    )
    db.commit()
    return _load_user_or_404(db, target_user.id)

