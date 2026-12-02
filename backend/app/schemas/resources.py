"""Pydantic v2 schemas for PEP-protected resources, documents, admin reports, and users."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.identity import RoleName, RoleSummaryRead


class ResourceItemCreate(BaseModel):
    """Input payload for creating a lab note or uploading a research dataset."""

    model_config = ConfigDict(str_strip_whitespace=True)

    title: str = Field(min_length=2, max_length=150)
    content_body: str = Field(min_length=1, max_length=20000)
    file_name: str | None = Field(default=None, min_length=1, max_length=120)


class ResourceItemRead(BaseModel):
    """Protected resource item returned only after PEP PERMIT enforcement."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    resource_category: str
    title: str
    sensitivity: str
    content_body: str
    file_name: str | None = None
    created_by_id: UUID | None = None
    created_at: datetime
    updated_at: datetime
    decision_id: UUID | None = None
    policy_id: str | None = None


class ResearchDocumentRead(BaseModel):
    """Sanitized research document metadata (never exposes private storage paths)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    description: str | None = None
    original_filename: str
    content_type: str
    size_bytes: int
    sha256_digest: str
    sensitivity: str
    uploaded_by_id: UUID | None = None
    last_accessed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    decision_id: UUID | None = None
    policy_id: str | None = None


class AdminReportCreate(BaseModel):
    """Input payload for creating a restricted administrative report."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    report_code: str = Field(min_length=3, max_length=64)
    title: str = Field(min_length=3, max_length=150)
    report_type: str = Field(min_length=3, max_length=64)
    summary: str = Field(min_length=3, max_length=10000)
    report_payload: dict[str, Any] = Field(default_factory=dict)


class AdminReportRead(BaseModel):
    """Restricted administrative report payload returned after PEP PERMIT."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    report_code: str
    title: str
    report_type: str
    sensitivity: str
    summary: str
    report_payload: dict[str, Any] = Field(default_factory=dict)
    generated_by_id: UUID | None = None
    last_accessed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    decision_id: UUID | None = None
    policy_id: str | None = None


class ManagedUserRead(BaseModel):
    """Sanitized user record exposed by the PEP-protected User Management API."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    email: str
    is_active: bool
    role_id: UUID
    role: RoleSummaryRead | None = None
    mfa_enabled: bool
    attributes: dict[str, Any] = Field(default_factory=dict)
    sensitivity: str = "restricted"
    disabled_at: datetime | None = None
    last_login_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    decision_id: UUID | None = None
    policy_id: str | None = None


class UserRoleUpdateRequest(BaseModel):
    """Payload to reassign a user's server-side role."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    role_name: RoleName
    reason: str = Field(default="administrative_role_update", min_length=3, max_length=255)


class UserAttributesUpdateRequest(BaseModel):
    """Payload to update server-side ABAC attributes on a user record."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    attributes: dict[str, Any] = Field(default_factory=dict)
    reason: str = Field(default="administrative_attribute_update", min_length=3, max_length=255)


class UserManagementActionResponse(BaseModel):
    """Response returned after an administrative User Management operation."""

    user: ManagedUserRead
    revoked_sessions_count: int = 0
    message: str
    decision_id: UUID | None = None
    policy_id: str | None = None

