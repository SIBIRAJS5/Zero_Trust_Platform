"""Tests for modular package structure, settings, logging, and error sanitization."""

import importlib
import json
import logging

import pytest
from fastapi.testclient import TestClient

from app.api.errors import AppException
from app.config import Settings
from app.database.base import Base
from app.logging_config import StructuredJsonFormatter, request_id_ctx
from app.main import create_app


@pytest.mark.parametrize(
    "module_name",
    [
        "app",
        "app.main",
        "app.config",
        "app.logging_config",
        "app.api",
        "app.api.errors",
        "app.api.health",
        "app.api.v1",
        "app.api.v1.router",
        "app.authentication",
        "app.identity",
        "app.devices",
        "app.zero_trust",
        "app.policies",
        "app.resources",
        "app.audit",
        "app.database",
        "app.database.base",
        "app.database.session",
        "app.schemas",
        "app.schemas.common",
    ],
)
def test_required_modules_importable(module_name: str) -> None:
    """Verify all required backend packages and core modules import cleanly."""
    module = importlib.import_module(module_name)
    assert module is not None


def test_settings_parse_csv_cors_and_prefix() -> None:
    """Verify Pydantic Settings normalizes API prefix and CSV CORS origins."""
    settings = Settings(
        api_v1_prefix="api/v1/",
        cors_origins="http://localhost:5173, http://localhost:3000",
    )
    assert settings.api_v1_prefix == "/api/v1"
    assert settings.cors_origins == ["http://localhost:5173", "http://localhost:3000"]


def test_sqlalchemy_base_metadata_naming_convention() -> None:
    """Verify SQLAlchemy 2 Base has Alembic-friendly constraint naming conventions."""
    assert "pk" in Base.metadata.naming_convention
    assert "fk" in Base.metadata.naming_convention


def test_structured_json_formatter_includes_request_id() -> None:
    """Verify structured logs emit valid JSON with request_id correlation."""
    formatter = StructuredJsonFormatter()
    token = request_id_ctx.set("req-12345")
    try:
        record = logging.LogRecord(
            name="test.logger",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Foundation test event",
            args=(),
            exc_info=None,
        )
        parsed = json.loads(formatter.format(record))
    finally:
        request_id_ctx.reset(token)

    assert parsed["level"] == "INFO"
    assert parsed["message"] == "Foundation test event"
    assert parsed["request_id"] == "req-12345"
    assert "timestamp" in parsed


def test_global_error_handlers_sanitize_unexpected_errors() -> None:
    """Verify unhandled exceptions return sanitized 500 JSON without stack traces."""
    app = create_app()

    @app.get("/_test/app-error")
    def raise_app_error() -> None:
        raise AppException("Invalid context", status_code=400, error_code="BAD_CONTEXT")

    @app.get("/_test/unhandled-error")
    def raise_unhandled_error() -> None:
        raise RuntimeError("sensitive internal trace should not leak")

    with TestClient(app, raise_server_exceptions=False) as local_client:
        app_err_resp = local_client.get("/_test/app-error")
        assert app_err_resp.status_code == 400
        assert app_err_resp.json()["error_code"] == "BAD_CONTEXT"

        unhandled_resp = local_client.get("/_test/unhandled-error")
        assert unhandled_resp.status_code == 500
        body = unhandled_resp.json()
        assert body["error_code"] == "INTERNAL_SERVER_ERROR"
        assert "sensitive internal trace" not in unhandled_resp.text
