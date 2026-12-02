"""Shared pytest fixtures for backend foundation, database, and authentication tests."""

import secrets
from collections.abc import Generator

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.authentication.rate_limiter import auth_rate_limiter
from app.config import get_settings
from app.database.session import reset_database_state
from app.main import create_app


@pytest.fixture(autouse=True)
def reset_runtime_caches() -> Generator[None, None, None]:
    """Ensure cached settings, rate-limiter buckets, and DB state reset between tests."""
    auth_rate_limiter.reset()
    reset_database_state()
    get_settings.cache_clear()
    yield
    auth_rate_limiter.reset()
    reset_database_state()
    get_settings.cache_clear()


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Return a FastAPI TestClient configured with an ephemeral test JWT secret."""
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setenv("MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("PEP_INTERNAL_SECRET", secrets.token_urlsafe(48))
    get_settings.cache_clear()
    test_app = create_app()
    with TestClient(test_app, raise_server_exceptions=False) as test_client:
        yield test_client
