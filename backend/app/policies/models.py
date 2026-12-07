"""SQLAlchemy 2 models for database-backed Zero Trust policies and modification logs."""

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    Boolean,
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

from app.audit.models import _block_audit_mutation
from app.database.base import Base, TimestampMixin

if TYPE_CHECKING:
    from app.identity.models import User


class AccessPolicy(TimestampMixin, Base):
    """Database-backed Zero Trust authorization policy rule."""

    __tablename__ = "access_policies"
    __table_args__ = (
        CheckConstraint("priority >= 1", name="policy_priority_positive"),
        CheckConstraint("risk_threshold >= 0 AND risk_threshold <= 100", name="risk_range"),
        CheckConstraint(
            "deny_risk_threshold >= 0 AND deny_risk_threshold <= 100",
            name="deny_risk_range",
        ),
        CheckConstraint("risk_threshold <= deny_risk_threshold", name="risk_threshold_order"),
        CheckConstraint(
            "decision IN ('PERMIT', 'DENY', 'STEP_UP')",
            name="valid_policy_decision",
        ),
        CheckConstraint("length(trim(policy_id)) >= 3", name="policy_id_min_length"),
        CheckConstraint("length(trim(policy_name)) >= 3", name="policy_name_min_length"),
        CheckConstraint("length(trim(resource)) >= 2", name="policy_resource_min_length"),
        Index("ix_access_policies_resource_enabled", "resource", "is_enabled"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    policy_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    policy_name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(String(500), nullable=False)

    subject_conditions: Mapped[dict[str, Any]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    device_conditions: Mapped[dict[str, Any]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    resource: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    allowed_actions: Mapped[list[str]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=list,
        server_default=text("'[]'"),
        nullable=False,
    )
    context_conditions: Mapped[dict[str, Any]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )

    risk_threshold: Mapped[int] = mapped_column(Integer, default=40, nullable=False)
    deny_risk_threshold: Mapped[int] = mapped_column(Integer, default=70, nullable=False)
    require_mfa: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=text("false"),
        nullable=False,
    )
    decision: Mapped[str] = mapped_column(String(32), default="PERMIT", nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False, index=True)
    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
        index=True,
    )
    version: Mapped[int] = mapped_column(
        Integer,
        default=1,
        server_default=text("1"),
        nullable=False,
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    creator: Mapped["User | None"] = relationship(foreign_keys=[created_by])
    audit_logs: Mapped[list["PolicyAuditLog"]] = relationship(
        back_populates="policy",
        passive_deletes=True,
    )


class PolicyAuditLog(Base):
    """Immutable-style audit trail for every policy creation, change, and denied attempt."""

    __tablename__ = "policy_audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
        nullable=False,
        index=True,
    )
    policy_db_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("access_policies.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    policy_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    change_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(80), nullable=False)
    before_state: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        nullable=True,
    )
    after_state: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        nullable=True,
    )

    policy: Mapped["AccessPolicy | None"] = relationship(back_populates="audit_logs")
    actor: Mapped["User | None"] = relationship(foreign_keys=[actor_user_id])


event.listen(PolicyAuditLog, "before_update", _block_audit_mutation)
event.listen(PolicyAuditLog, "before_delete", _block_audit_mutation)
