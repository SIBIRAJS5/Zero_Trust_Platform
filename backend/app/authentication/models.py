"""SQLAlchemy 2 models for server-side sessions and isolated MFA credentials."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin

if TYPE_CHECKING:
    from app.identity.models import User


class UserSession(TimestampMixin, Base):
    """Server-side authentication session bound to a JWT token identifier (jti)."""

    __tablename__ = "user_sessions"
    __table_args__ = (
        CheckConstraint(
            "risk_adjustment >= 0 AND risk_adjustment <= 100",
            name="session_risk_adjustment_range",
        ),
        Index("ix_user_sessions_user_id_is_revoked", "user_id", "is_revoked"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        server_default=func.now(),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )
    is_revoked: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=text("false"),
        nullable=False,
        index=True,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(100), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    mfa_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    risk_adjustment: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )
    risk_adjustment_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)

    user: Mapped["User"] = relationship(back_populates="sessions")

    def is_active_at(self, moment: datetime | None = None) -> bool:
        """Return True only when the session has not been revoked or expired."""
        check_time = moment or datetime.now(UTC)
        expires_at = (
            self.expires_at
            if self.expires_at.tzinfo is not None
            else self.expires_at.replace(tzinfo=UTC)
        )
        return not self.is_revoked and self.revoked_at is None and expires_at > check_time

    def mark_mfa_verified(self, verified_at: datetime | None = None) -> None:
        """Record successful TOTP verification timestamp on this active session."""
        self.mfa_verified_at = verified_at or datetime.now(UTC)

    def has_fresh_mfa(self, max_age: timedelta, moment: datetime | None = None) -> bool:
        """Return True if MFA was verified within the allowed freshness window."""
        if self.mfa_verified_at is None:
            return False
        check_time = moment or datetime.now(UTC)
        verified_at = (
            self.mfa_verified_at
            if self.mfa_verified_at.tzinfo is not None
            else self.mfa_verified_at.replace(tzinfo=UTC)
        )
        return (check_time - verified_at) <= max_age and verified_at <= check_time

    def revoke(self, reason: str, revoked_at: datetime | None = None) -> None:
        """Mark the session as revoked server-side."""
        if not self.is_revoked:
            self.is_revoked = True
            self.revoked_at = revoked_at or datetime.now(UTC)
            self.revoked_reason = reason[:100]

    def __repr__(self) -> str:
        """Return a safe representation without exposing token_jti."""
        return (
            f"UserSession(id={self.id!r}, user_id={self.user_id!r}, "
            f"is_revoked={self.is_revoked!r}, expires_at={self.expires_at!r})"
        )


class UserMfaCredential(TimestampMixin, Base):
    """Isolated TOTP credential record stored separately from ordinary user profile data."""

    __tablename__ = "user_mfa_credentials"
    __table_args__ = (
        CheckConstraint("failed_attempts >= 0", name="mfa_failed_attempts_non_negative"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    pending_secret_encrypted: Mapped[str | None] = mapped_column(String(512), nullable=True)
    secret_encrypted: Mapped[str | None] = mapped_column(String(512), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=text("false"),
        nullable=False,
        index=True,
    )
    enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_time_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    failed_attempts: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped["User"] = relationship(back_populates="mfa_credential")

    def __repr__(self) -> str:
        """Return a safe representation that never exposes encrypted MFA secrets."""
        return (
            f"UserMfaCredential(id={self.id!r}, user_id={self.user_id!r}, "
            f"is_enabled={self.is_enabled!r})"
        )
