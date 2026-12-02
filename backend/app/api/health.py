"""Health-check endpoints for service liveness and database connectivity."""

from datetime import UTC, datetime

from fastapi import APIRouter

from app.config import get_settings
from app.database.connection import (
    require_database_connection,
    validate_database_connection,
)
from app.schemas.common import DatabaseHealth, HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse, summary="Service health check")
def health_check() -> HealthResponse:
    """Return service status, version metadata, and PostgreSQL connectivity status."""
    settings = get_settings()
    db_status = validate_database_connection()
    return HealthResponse(
        status="ok" if db_status.connected else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        timestamp=datetime.now(UTC),
        database=DatabaseHealth(status=db_status.status, database=db_status.database),
    )


@router.get(
    "/health/db",
    response_model=DatabaseHealth,
    summary="Strict PostgreSQL connectivity check",
)
def database_health_check() -> DatabaseHealth:
    """Validate PostgreSQL connectivity and return 503 if the database is unreachable."""
    db_status = require_database_connection()
    return DatabaseHealth(status=db_status.status, database=db_status.database)
