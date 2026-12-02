"""Shared Pydantic schemas for health checks and standardized error responses."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class DatabaseHealth(BaseModel):
    """Database connectivity status reported by health endpoints."""

    status: str = Field(description="Database connection state ('connected' or 'unavailable').")
    database: str | None = Field(
        default=None,
        description="Active database name when connected (never exposes credentials).",
    )


class HealthResponse(BaseModel):
    """Standardized service health response."""

    status: str = Field(description="Overall service status ('ok' or 'degraded').")
    service: str
    version: str
    environment: str
    timestamp: datetime
    database: DatabaseHealth


class ApiStatusResponse(BaseModel):
    """Versioned API v1 status response."""

    api_version: str = "v1"
    status: str = "ready"
    service: str
    timestamp: datetime


class ErrorResponse(BaseModel):
    """Sanitized, structured error payload returned by global exception handlers."""

    error_code: str
    message: str
    request_id: str | None = None
    timestamp: datetime
    details: Any | None = None

