"""SQLAlchemy 2 models for identity management: User, Role, Permission, RolePermission."""

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.authentication.models import UserMfaCredential, UserSession
    from app.devices.models import Device

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.database.base import Base, TimestampMixin
from app.schemas.identity import RoleName  # noqa: F401


class Role(TimestampMixin, Base):
    """Role entity grouping least-privilege permissions for users."""

    __tablename__ = "roles"
    __table_args__ = (
        CheckConstraint("length(trim(name)) > 0", name="name_non_empty"),
        Index("uq_roles_name_upper", text("upper(name)"), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    name: Mapped[str] = mapped_column(String(50), unique=True, nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_system: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
    )

    users: Mapped[list["User"]] = relationship(
        back_populates="role",
        passive_deletes=True,
    )
    role_permissions: Mapped[list["RolePermission"]] = relationship(
        back_populates="role",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    permissions: Mapped[list["Permission"]] = relationship(
        secondary="role_permissions",
        back_populates="roles",
        viewonly=True,
    )

    @validates("name")
    def _normalize_name(self, _key: str, value: str) -> str:
        normalized = value.strip().upper()
        if not normalized:
            raise ValueError("Role name must not be empty.")
        return normalized


class Permission(TimestampMixin, Base):
    """Fine-grained permission bound to a protected resource and action."""

    __tablename__ = "permissions"
    __table_args__ = (
        UniqueConstraint("resource", "action", name="uq_permissions_resource_action"),
        CheckConstraint("length(trim(resource)) > 0", name="resource_non_empty"),
        CheckConstraint("length(trim(action)) > 0", name="action_non_empty"),
        Index("ix_permissions_resource_action", "resource", "action"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    resource: Mapped[str] = mapped_column(String(100), nullable=False)
    action: Mapped[str] = mapped_column(String(50), nullable=False)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)

    role_permissions: Mapped[list["RolePermission"]] = relationship(
        back_populates="permission",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    roles: Mapped[list["Role"]] = relationship(
        secondary="role_permissions",
        back_populates="permissions",
        viewonly=True,
    )

    @validates("resource", "action")
    def _normalize_resource_action(self, key: str, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError(f"Permission {key} must not be empty.")
        return normalized


class RolePermission(TimestampMixin, Base):
    """Association entity linking roles to resource-action permissions."""

    __tablename__ = "role_permissions"
    __table_args__ = (
        UniqueConstraint(
            "role_id",
            "permission_id",
            name="uq_role_permissions_role_id_permission_id",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("roles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    permission_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("permissions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    role: Mapped["Role"] = relationship(back_populates="role_permissions")
    permission: Mapped["Permission"] = relationship(back_populates="role_permissions")


class User(TimestampMixin, Base):
    """User identity record storing hashed credentials, role binding, and account status."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("length(trim(username)) >= 3", name="username_min_length"),
        CheckConstraint("length(trim(email)) >= 5", name="email_min_length"),
        CheckConstraint("length(password_hash) >= 20", name="password_hash_min_length"),
        CheckConstraint("failed_login_attempts >= 0", name="failed_login_attempts_non_negative"),
        Index("uq_users_username_lower", text("lower(username)"), unique=True),
        Index("uq_users_email_lower", text("lower(email)"), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    role_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("roles.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    role: Mapped["Role"] = relationship(back_populates="users")

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=text("true"),
        nullable=False,
        index=True,
    )
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    attributes: Mapped[dict[str, Any]] = mapped_column(
        JSONB().with_variant(JSON(), "sqlite"),
        default=dict,
        server_default=text("'{}'"),
        nullable=False,
    )
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=text("false"),
        nullable=False,
    )
    failed_login_attempts: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default=text("0"),
        nullable=False,
    )
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    sessions: Mapped[list["UserSession"]] = relationship(
        back_populates="user",
        passive_deletes=True,
    )
    mfa_credential: Mapped["UserMfaCredential | None"] = relationship(
        back_populates="user",
        uselist=False,
        passive_deletes=True,
    )
    devices: Mapped[list["Device"]] = relationship(
        back_populates="owner",
        passive_deletes=True,
    )

    @validates("username")
    def _normalize_username(self, _key: str, value: str) -> str:
        normalized = value.strip()
        if len(normalized) < 3:
            raise ValueError("Username must be at least 3 characters.")
        return normalized

    @validates("email")
    def _normalize_email(self, _key: str, value: str) -> str:
        normalized = value.strip().lower()
        if "@" not in normalized or len(normalized) < 5:
            raise ValueError("Email must be a valid email address.")
        return normalized

    @validates("password_hash")
    def _validate_password_hash(self, _key: str, value: str) -> str:
        if not value or len(value) < 20:
            raise ValueError("password_hash must contain a valid cryptographic password hash.")
        return value

    def disable(self) -> None:
        """Disable the user account and record the UTC timestamp."""
        self.is_active = False
        self.disabled_at = datetime.now(UTC)

    def activate(self) -> None:
        """Re-enable the user account and clear the disabled timestamp."""
        self.is_active = True
        self.disabled_at = None

    def __repr__(self) -> str:
        """Return a safe representation that never exposes password hashes or MFA secrets."""
        return (
            f"User(id={self.id!r}, username={self.username!r}, "
            f"is_active={self.is_active!r}, role_id={self.role_id!r})"
        )
