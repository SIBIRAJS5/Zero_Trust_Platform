"""Pydantic v2 schemas for security audit events and explainable decision records."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class DecisionLogRead(BaseModel):
    """Explainable Zero Trust authorization decision record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    evaluated_at: datetime
    request_id: str | None = None
    user_id: UUID | None = None
    session_id: UUID | None = None
    device_id: UUID | None = None
    resource_id: str
    action: str
    outcome: str
    policy_id: str
    reason_code: str
    risk_score: int
    context_summary: dict[str, Any] = Field(default_factory=dict)
    evaluated_inputs: dict[str, Any]


class AuditEventRead(BaseModel):
    """Structured security audit event record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    occurred_at: datetime
    request_id: str | None = None
    event_type: str
    actor_user_id: UUID | None = None
    resource_type: str
    resource_id: str | None = None
    action: str
    decision: str
    reason_code: str
    details: dict[str, Any]

