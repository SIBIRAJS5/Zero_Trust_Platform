"""Administrator-only endpoints for reviewing explainable decision and audit logs."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.models import AuditEvent, DecisionLog
from app.audit.service import record_audit_event
from app.authentication.dependencies import get_current_principal
from app.authentication.service import AuthenticatedPrincipal
from app.database.session import get_db
from app.identity.models import RoleName
from app.schemas.audit import AuditEventRead, DecisionLogRead

router = APIRouter(prefix="/audit", tags=["audit"])

DbSession = Annotated[Session, Depends(get_db)]


def _require_audit_admin(
    request: Request,
    principal: Annotated[AuthenticatedPrincipal, Depends(get_current_principal)],
    db: DbSession,
) -> AuthenticatedPrincipal:
    """Enforce ADMIN authorization for audit log inspection and audit denials."""
    if principal.role_name != RoleName.ADMIN.value:
        record_audit_event(
            db,
            event_type="AUDIT_ACCESS_DENIED",
            actor_user_id=principal.user.id,
            resource_type="audit_log",
            resource_id="audit",
            action="read",
            decision="DENY",
            reason_code="ADMIN_ROLE_REQUIRED",
            details={
                "request_method": request.method,
                "request_path": request.url.path,
                "caller_role": principal.role_name,
            },
        )
        db.commit()
        raise AppException(
            "Administrative privileges are required.",
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="FORBIDDEN",
        )
    return principal


AdminPrincipal = Annotated[AuthenticatedPrincipal, Depends(_require_audit_admin)]


@router.get(
    "/decisions",
    response_model=list[DecisionLogRead],
    summary="List explainable Zero Trust authorization decisions (ADMIN only)",
)
def list_decision_logs(
    _admin: AdminPrincipal,
    db: DbSession,
    outcome: Annotated[str | None, Query()] = None,
    resource_id: Annotated[str | None, Query()] = None,
    user_id: Annotated[UUID | None, Query()] = None,
    request_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[DecisionLogRead]:
    """Return recent request-level authorization decision records."""
    stmt = select(DecisionLog).order_by(DecisionLog.evaluated_at.desc()).limit(limit)
    if outcome is not None:
        stmt = stmt.where(DecisionLog.outcome == outcome.strip().upper())
    if resource_id is not None:
        stmt = stmt.where(DecisionLog.resource_id == resource_id.strip().lower())
    if user_id is not None:
        stmt = stmt.where(DecisionLog.user_id == user_id)
    if request_id is not None:
        stmt = stmt.where(DecisionLog.request_id == request_id.strip())
    rows = list(db.scalars(stmt))
    return [DecisionLogRead.model_validate(row) for row in rows]


@router.get(
    "/decisions/{decision_id}",
    response_model=DecisionLogRead,
    summary="Retrieve a specific authorization decision record (ADMIN only)",
)
def get_decision_log(
    decision_id: UUID,
    _admin: AdminPrincipal,
    db: DbSession,
) -> DecisionLogRead:
    """Return a single explainable access decision record by decision_id."""
    row = db.scalar(select(DecisionLog).where(DecisionLog.id == decision_id))
    if row is None:
        raise AppException(
            "Decision log record not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="DECISION_LOG_NOT_FOUND",
        )
    return DecisionLogRead.model_validate(row)


@router.get(
    "/events",
    response_model=list[AuditEventRead],
    summary="List security audit events (ADMIN only)",
)
def list_audit_events(
    _admin: AdminPrincipal,
    db: DbSession,
    event_type: Annotated[str | None, Query()] = None,
    actor_user_id: Annotated[UUID | None, Query()] = None,
    resource_id: Annotated[str | None, Query()] = None,
    decision: Annotated[str | None, Query()] = None,
    request_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[AuditEventRead]:
    """Return recent security audit trail entries."""
    stmt = select(AuditEvent).order_by(AuditEvent.occurred_at.desc()).limit(limit)
    if event_type is not None:
        stmt = stmt.where(AuditEvent.event_type == event_type.strip().upper())
    if actor_user_id is not None:
        stmt = stmt.where(AuditEvent.actor_user_id == actor_user_id)
    if resource_id is not None:
        stmt = stmt.where(AuditEvent.resource_id == resource_id.strip())
    if decision is not None:
        stmt = stmt.where(AuditEvent.decision == decision.strip().upper())
    if request_id is not None:
        stmt = stmt.where(AuditEvent.request_id == request_id.strip())
    rows = list(db.scalars(stmt))
    return [AuditEventRead.model_validate(row) for row in rows]


@router.get(
    "/events/{event_id}",
    response_model=AuditEventRead,
    summary="Retrieve a single security audit event record (ADMIN only)",
)
def get_audit_event(
    event_id: UUID,
    _admin: AdminPrincipal,
    db: DbSession,
) -> AuditEventRead:
    """Return a single security audit event by ID."""
    row = db.scalar(select(AuditEvent).where(AuditEvent.id == event_id))
    if row is None:
        raise AppException(
            "Audit event record not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="AUDIT_EVENT_NOT_FOUND",
        )
    return AuditEventRead.model_validate(row)
