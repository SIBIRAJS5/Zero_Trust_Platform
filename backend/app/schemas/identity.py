"""Pydantic v2 schemas for identity management (User, Role, Permission, RolePermission)."""

import re
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, computed_field, field_validator

_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_ROLE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,49}$")
_RESOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,98}[a-z0-9]$")
_ACTION_RE = re.compile(r"^[a-z][a-z0-9_-]{1,49}$")


class RoleName(StrEnum):
    """Built-in Zero Trust platform roles."""

    ADMIN = "ADMIN"
    RESEARCHER = "RESEARCHER"
    STUDENT = "STUDENT"


class AccountStatus(StrEnum):
    """Account lifecycle status exposed in user read models."""

    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"


class PermissionBase(BaseModel):
    """Shared attributes for resource-action permissions."""

    model_config = ConfigDict(str_strip_whitespace=True)

    resource: str = Field(min_length=2, max_length=100)
    action: str = Field(min_length=2, max_length=50)
    description: str | None = Field(default=None, max_length=255)

    @field_validator("resource")
    @classmethod
    def validate_resource(cls, value: str) -> str:
        normalized = value.lower()
        if not _RESOURCE_RE.match(normalized):
            raise ValueError(
                "resource must be 3-100 lowercase alphanumeric characters with '.', '-', or '_'."
            )
        return normalized

    @field_validator("action")
    @classmethod
    def validate_action(cls, value: str) -> str:
        normalized = value.lower()
        if not _ACTION_RE.match(normalized):
            raise ValueError(
                "action must start with a lowercase letter and contain only [a-z0-9_-]."
            )
        return normalized


class PermissionCreate(PermissionBase):
    """Schema for creating a new resource-action permission."""


class PermissionUpdate(BaseModel):
    """Schema for updating permission metadata."""

    model_config = ConfigDict(str_strip_whitespace=True)

    description: str | None = Field(default=None, max_length=255)


class PermissionRead(PermissionBase):
    """Serialized permission representation."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    created_at: datetime
    updated_at: datetime


class RoleBase(BaseModel):
    """Shared attributes for role definitions."""

    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=2, max_length=50)
    description: str | None = Field(default=None, max_length=255)
    is_system: bool = Field(default=True)

    @field_validator("name")
    @classmethod
    def validate_role_name(cls, value: str) -> str:
        normalized = value.upper()
        if not _ROLE_RE.match(normalized):
            raise ValueError("Role name must be uppercase alphanumeric/underscore (2-50 chars).")
        return normalized


class RoleCreate(RoleBase):
    """Schema for creating a role."""


class RoleUpdate(BaseModel):
    """Schema for updating role description."""

    model_config = ConfigDict(str_strip_whitespace=True)

    description: str | None = Field(default=None, max_length=255)


class RoleSummaryRead(BaseModel):
    """Compact role representation embedded in user responses."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None = None
    is_system: bool


class RoleRead(RoleBase):
    """Full role representation including assigned permissions."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    created_at: datetime
    updated_at: datetime
    permissions: list[PermissionRead] = Field(default_factory=list)


class RolePermissionCreate(BaseModel):
    """Schema for associating a role with a permission."""

    role_id: UUID
    permission_id: UUID


class RolePermissionRead(BaseModel):
    """Serialized role-permission association."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    role_id: UUID
    permission_id: UUID
    created_at: datetime
    updated_at: datetime
    permission: PermissionRead | None = None


class UserBase(BaseModel):
    """Shared non-secret user identity attributes."""

    model_config = ConfigDict(str_strip_whitespace=True)

    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=255)
    is_active: bool = Field(default=True)
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        if not _USERNAME_RE.match(value):
            raise ValueError(
                "username must be 3-64 characters starting with alphanumeric [A-Za-z0-9._-]."
            )
        return value

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        normalized = value.lower()
        if len(normalized) > 255 or not _EMAIL_RE.match(normalized):
            raise ValueError("email must be a valid email address.")
        return normalized


class UserCreate(UserBase):
    """Input schema for user provisioning (write-only SecretStr password)."""

    password: SecretStr = Field(min_length=12, max_length=128)
    role_name: RoleName = Field(default=RoleName.STUDENT)


class UserInternalCreate(UserBase):
    """Internal repository schema carrying a pre-computed cryptographic password hash."""

    password_hash: str = Field(min_length=20, max_length=255)
    role_id: UUID


class UserUpdate(BaseModel):
    """Schema for administrative or profile user updates."""

    model_config = ConfigDict(str_strip_whitespace=True)

    email: str | None = Field(default=None, min_length=5, max_length=255)
    is_active: bool | None = None
    role_id: UUID | None = None
    attributes: dict[str, Any] | None = None

    @field_validator("email")
    @classmethod
    def validate_optional_email(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.lower()
        if len(normalized) > 255 or not _EMAIL_RE.match(normalized):
            raise ValueError("email must be a valid email address.")
        return normalized


class UserRead(UserBase):
    """Sanitized user representation (never exposes password hashes or MFA secrets)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    role_id: UUID
    role: RoleSummaryRead | None = None
    mfa_enabled: bool
    disabled_at: datetime | None = None
    last_login_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    @computed_field
    @property
    def account_status(self) -> AccountStatus:
        """Return explicit ACTIVE or DISABLED status derived from is_active."""
        return AccountStatus.ACTIVE if self.is_active else AccountStatus.DISABLED
