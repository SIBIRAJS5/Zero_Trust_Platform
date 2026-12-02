"""SQLAlchemy 2 models for security audit events and explainable decision logs."""

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    event,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base

if TYPE_CHECKING:
    from app.authentication.models import UserSession
    from app.devices.models import Device
    from app.identity.models import User


class AuditImmutabilityError(RuntimeError):
    """Raised when application code attempts to mutate or delete an audit record."""


def _block_audit_mutation(_mapper, _connection, target) -> None:
    raise AuditImmutabilityError(
        f"Audit record modification or deletion is forbidden ({type(target).__name__})."
    )


class AuditEvent(Base):
    """Immutable-style security audit record for authentication, device, and policy events."""

    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_events_event_type_occurred_at", "event_type", "occurred_at"),
        Index("ix_audit_events_actor_user_id_occurred_at", "actor_user_id", "occurred_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
        nullable=False,
        index=True,
    )
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(80), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )

    actor_user: Mapped["User | None"] = relationship(foreign_keys=[actor_user_id])


class DecisionLog(Base):
    """Explainable Zero Trust PEP/PDP request-level authorization decision record."""

    __tablename__ = "decision_logs"
    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="decision_risk_score_range"),
        CheckConstraint("outcome IN ('PERMIT', 'DENY', 'STEP_UP')", name="valid_decision_outcome"),
        Index("ix_decision_logs_resource_evaluated_at", "resource_id", "evaluated_at"),
        Index("ix_decision_logs_user_id_evaluated_at", "user_id", "evaluated_at"),
        Index("ix_decision_logs_session_id_evaluated_at", "session_id", "evaluated_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
        nullable=False,
        index=True,
    )
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_sessions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    device_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    resource_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(50), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    policy_id: Mapped[str] = mapped_column(String(80), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    context_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    evaluated_inputs: Mapped[dict[str, Any]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )

    user: Mapped["User | None"] = relationship(foreign_keys=[user_id])
    session: Mapped["UserSession | None"] = relationship(foreign_keys=[session_id])
    device: Mapped["Device | None"] = relationship(foreign_keys=[device_id])


for _audit_model in (AuditEvent, DecisionLog):
    event.listen(_audit_model, "before_update", _block_audit_mutation)
    event.listen(_audit_model, "before_delete", _block_audit_mutation)
