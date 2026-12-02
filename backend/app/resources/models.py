"""SQLAlchemy 2 models for PEP-protected resources, documents, and admin reports."""

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin

if TYPE_CHECKING:
    from app.identity.models import User


class ProtectedResourceItem(TimestampMixin, Base):
    """Protected research dataset, file, or lab note gated by the PEP."""

    __tablename__ = "protected_resources"
    __table_args__ = (
        CheckConstraint(
            "sensitivity IN ('public', 'internal', 'confidential', 'restricted')",
            name="protected_resource_sensitivity_valid",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    resource_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(150), nullable=False)
    sensitivity: Mapped[str] = mapped_column(String(32), nullable=False)
    content_body: Mapped[str] = mapped_column(Text, nullable=False)
    file_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    last_accessed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=True,
    )

    created_by: Mapped["User | None"] = relationship(foreign_keys=[created_by_id])


class ResearchDocument(TimestampMixin, Base):
    """PEP-protected research document stored in non-public server-side storage."""

    __tablename__ = "research_documents"
    __table_args__ = (
        CheckConstraint("size_bytes >= 0", name="size_bytes_non_negative"),
        CheckConstraint("length(trim(title)) >= 2", name="research_doc_title_min_length"),
        CheckConstraint(
            "sensitivity IN ('public', 'internal', 'confidential', 'restricted')",
            name="research_doc_sensitivity_valid",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    title: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    original_filename: Mapped[str] = mapped_column(String(160), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    sensitivity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # Opaque internal filename inside private_storage_dir; never exposed in API responses.
    storage_object_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    uploaded_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    last_accessed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    uploaded_by: Mapped["User | None"] = relationship(foreign_keys=[uploaded_by_id])


class AdministrativeReport(TimestampMixin, Base):
    """PEP-protected restricted administrative security and compliance report."""

    __tablename__ = "administrative_reports"
    __table_args__ = (
        CheckConstraint("length(trim(report_code)) >= 3", name="admin_report_code_min_length"),
        CheckConstraint(
            "sensitivity IN ('public', 'internal', 'confidential', 'restricted')",
            name="admin_report_sensitivity_valid",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    report_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(150), nullable=False)
    report_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    sensitivity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    report_payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    generated_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    last_accessed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    generated_by: Mapped["User | None"] = relationship(foreign_keys=[generated_by_id])
