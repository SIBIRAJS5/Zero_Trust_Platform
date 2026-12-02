"""Version 1 API router aggregation."""

from datetime import UTC, datetime

from fastapi import APIRouter

from app.admin.router import router as admin_router
from app.audit.router import router as audit_router
from app.authentication.router import router as auth_router
from app.config import get_settings
from app.devices.router import router as devices_router
from app.policies.router import router as policies_router
from app.resources.documents_router import router as documents_router
from app.resources.reports_router import router as reports_router
from app.resources.router import router as resources_router
from app.resources.users_router import router as users_router
from app.schemas.common import ApiStatusResponse

api_v1_router = APIRouter()
api_v1_router.include_router(admin_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(devices_router)
api_v1_router.include_router(policies_router)
api_v1_router.include_router(resources_router)
api_v1_router.include_router(documents_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(users_router)
api_v1_router.include_router(audit_router)


@api_v1_router.get(
    "/status",
    response_model=ApiStatusResponse,
    tags=["system"],
    summary="API v1 readiness status",
)
def api_v1_status() -> ApiStatusResponse:
    """Return readiness metadata for the /api/v1 namespace."""
    settings = get_settings()
    return ApiStatusResponse(
        api_version="v1",
        status="ready",
        service=settings.app_name,
        timestamp=datetime.now(UTC),
    )

