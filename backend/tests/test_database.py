"""Tests for PostgreSQL configuration, credential masking, and connection error handling."""

import logging

import pytest
from sqlalchemy.exc import OperationalError

from app.config import Settings, get_settings
from app.database import connection as conn_module
from app.database.connection import (
    DatabaseConnectionError,
    require_database_connection,
    validate_database_connection,
)


def test_settings_build_url_and_mask_password() -> None:
    """Verify structured env settings build a valid URL and redact passwords."""
    settings = Settings(
        _env_file=None,
        postgres_host="127.0.0.1",
        postgres_port=5432,
        postgres_db="zero_trust_db",
        postgres_user="lab_user",
        postgres_password="example_dummy_value",
    )

    url = settings.get_sqlalchemy_url()
    masked = settings.get_masked_database_url()

    assert url.drivername == "postgresql+psycopg"
    assert url.database == "zero_trust_db"
    assert url.username == "lab_user"
    assert "example_dummy_value" not in masked
    assert "example_dummy_value" not in repr(settings)


def test_database_url_override_takes_precedence_and_masks_secret() -> None:
    """Verify explicit DATABASE_URL overrides component fields without leaking secrets."""
    settings = Settings(
        _env_file=None,
        postgres_db="ignored_db",
        database_url="postgresql+psycopg://lab_user:override_dummy@127.0.0.1:5432/zero_trust_db",
    )

    url = settings.get_sqlalchemy_url()
    masked = settings.get_masked_database_url()

    assert url.database == "zero_trust_db"
    assert "override_dummy" not in masked
    assert "override_dummy" not in repr(settings)


def test_validate_database_connection_handles_errors_without_exposing_credentials(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Verify connection failures are caught safely and never log passwords."""
    monkeypatch.setenv("POSTGRES_PASSWORD", "never_log_this_secret")
    monkeypatch.setenv("POSTGRES_DB", "zero_trust_db")
    get_settings.cache_clear()

    class FailingEngine:
        def connect(self):
            raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    monkeypatch.setattr(conn_module, "get_engine", lambda: FailingEngine())

    with caplog.at_level(logging.WARNING):
        status = validate_database_connection()

    assert status.connected is False
    assert status.status == "unavailable"
    assert status.error_type == "OperationalError"
    assert "never_log_this_secret" not in caplog.text

    with pytest.raises(DatabaseConnectionError):
        require_database_connection()

