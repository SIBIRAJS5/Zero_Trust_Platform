"""FastAPI application entry point for the Zero Trust Network Access Platform."""

import logging
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.errors import AppException, register_exception_handlers
from app.api.health import router as health_router
from app.api.v1.router import api_v1_router
from app.config import get_settings
from app.database.connection import validate_database_connection
from app.database.session import reset_database_state
from app.logging_config import configure_logging, request_id_ctx

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Manage application startup and clean resource shutdown."""
    settings = get_settings()
    configure_logging(level=settings.log_level, json_format=settings.log_json)
    logger.info(
        "Starting application",
        extra={
            "app_name": settings.app_name,
            "version": settings.app_version,
            "environment": settings.environment,
        },
    )
    db_status = validate_database_connection()
    logger.info(
        "Database startup connectivity check completed",
        extra={
            "database_status": db_status.status,
            "database_name": db_status.database,
        },
    )
    yield
    reset_database_state()
    logger.info("Application shutdown complete")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    configure_logging(level=settings.log_level, json_format=settings.log_json)

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url="/redoc" if settings.environment != "production" else None,
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Auth-Transport",
            "X-CSRF-Token",
            "X-Device-ID",
            "X-Lab-Network-Zone",
            "X-Request-ID",
        ],
        expose_headers=["X-Request-ID", "X-Decision-ID", "X-Resource-Sensitivity"],
    )

    @application.middleware("http")
    async def request_context_middleware(request: Request, call_next) -> Response:
        """Bind a correlation ID per request and emit structured HTTP access logs."""
        correlation_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        token = request_id_ctx.set(correlation_id)
        start_time = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            request_id_ctx.reset(token)

        response.headers["X-Request-ID"] = correlation_id
        logger.info(
            "HTTP request processed",
            extra={
                "request_id": correlation_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        return response

    register_exception_handlers(application)
    application.include_router(health_router)
    application.include_router(api_v1_router, prefix=settings.api_v1_prefix)

    if settings.serve_frontend_dist:
        dist_dir = settings.get_frontend_dist_dir()
        index_html = dist_dir / "index.html"
        if index_html.is_file():
            assets_dir = dist_dir / "assets"
            if assets_dir.is_dir():
                application.mount(
                    "/assets",
                    StaticFiles(directory=str(assets_dir)),
                    name="frontend-assets",
                )

            @application.get("/", include_in_schema=False)
            def serve_spa_root() -> FileResponse:
                return FileResponse(index_html)

            @application.get("/{full_path:path}", include_in_schema=False)
            def serve_spa_fallback(full_path: str) -> FileResponse:
                if (
                    full_path == "api"
                    or full_path.startswith("api/")
                    or ".private_storage" in full_path
                ):
                    raise AppException(
                        "Requested API endpoint was not found.",
                        status_code=404,
                        error_code="NOT_FOUND",
                    )
                candidate = (dist_dir / full_path).resolve()
                if candidate.is_relative_to(dist_dir) and candidate.is_file():
                    return FileResponse(candidate)
                return FileResponse(index_html)

    return application


app = create_app()
