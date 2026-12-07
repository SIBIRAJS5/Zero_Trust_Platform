"""SQLAlchemy 2 models for device registration and simulated posture history."""

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Uuid,
    event,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.audit.models import _block_audit_mutation
from app.database.base import Base, TimestampMixin
from app.schemas.devices import ComplianceStatus, RegistrationStatus

if TYPE_CHECKING:
    from app.identity.models import User


class Device(TimestampMixin, Base):
    """Registered user device with simulated Zero Trust compliance posture."""

    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint("length(trim(device_name)) >= 2", name="device_name_min_length"),
        CheckConstraint("length(trim(operating_system)) >= 2", name="os_min_length"),
        CheckConstraint(
            "registration_status IN ('REGISTERED', 'UNREGISTERED', 'REVOKED')",
            name="valid_registration_status",
        ),
        CheckConstraint(
            "compliance_status IN ('COMPLIANT', 'NON_COMPLIANT', 'UNKNOWN')",
            name="valid_compliance_status",
        ),
        Index("ix_devices_owner_id_registration_status", "owner_id", "registration_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    device_name: Mapped[str] = mapped_column(String(120), nullable=False)
    operating_system: Mapped[str] = mapped_column(String(64), nullable=False)
    registration_status: Mapped[str] = mapped_column(
        String(32),
        default=RegistrationStatus.REGISTERED.value,
        server_default=text("'REGISTERED'"),
        nullable=False,
        index=True,
    )
    compliance_status: Mapped[str] = mapped_column(
        String(32),
        default=ComplianceStatus.UNKNOWN.value,
        server_default=text("'UNKNOWN'"),
        nullable=False,
        index=True,
    )
    is_simulated: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
    )
    last_assessed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    owner: Mapped["User"] = relationship(back_populates="devices")
    posture_history: Mapped[list["DevicePostureHistory"]] = relationship(
        back_populates="device",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="DevicePostureHistory.assessed_at.desc()",
    )

    @validates("device_name", "operating_system")
    def _validate_non_empty(self, key: str, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 2:
            raise ValueError(f"{key} must be at least 2 characters.")
        return cleaned

    @validates("registration_status")
    def _validate_registration_status(self, _key: str, value: str) -> str:
        return RegistrationStatus(value).value

    @validates("compliance_status")
    def _validate_compliance_status(self, _key: str, value: str) -> str:
        return ComplianceStatus(value).value


class DevicePostureHistory(Base):
    """Historical log of simulated device registration and compliance transitions."""

    __tablename__ = "device_posture_history"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    previous_registration_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    new_registration_status: Mapped[str] = mapped_column(String(32), nullable=False)
    previous_compliance_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    new_compliance_status: Mapped[str] = mapped_column(String(32), nullable=False)
    is_simulated: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
    )
    reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
        nullable=False,
        index=True,
    )

    device: Mapped["Device"] = relationship(back_populates="posture_history")
    actor: Mapped["User | None"] = relationship(foreign_keys=[actor_user_id])


event.listen(DevicePostureHistory, "before_update", _block_audit_mutation)
event.listen(DevicePostureHistory, "before_delete", _block_audit_mutation)
