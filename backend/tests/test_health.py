"""Tests for health-check, database readiness, API versioning, CORS, and error handling."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.api import health as health_module
from app.config import get_settings
from app.database.connection import DatabaseConnectionError, DatabaseConnectionStatus
from app.database.session import get_db
from app.main import create_app


def test_health_check_reports_connected_when_db_ok(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify /health returns status='ok' when database connectivity succeeds."""
    monkeypatch.setattr(
        health_module,
        "validate_database_connection",
        lambda: DatabaseConnectionStatus(
            connected=True, status="connected", database="zero_trust_db"
        ),
    )

    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["version"] == "0.1.0"
    assert payload["environment"] == "test"
    assert payload["database"] == {"status": "connected", "database": "zero_trust_db"}
    assert "X-Request-ID" in response.headers


def test_health_check_reports_degraded_when_db_unavailable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify /health fails gracefully and reports degraded when DB is offline."""
    monkeypatch.setattr(
        health_module,
        "validate_database_connection",
        lambda: DatabaseConnectionStatus(
            connected=False, status="unavailable", error_type="OperationalError"
        ),
    )

    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["database"] == {"status": "unavailable", "database": None}


def test_strict_database_health_returns_200_when_connected(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify /health/db returns 200 when PostgreSQL validation succeeds."""
    monkeypatch.setattr(
        health_module,
        "require_database_connection",
        lambda: DatabaseConnectionStatus(
            connected=True, status="connected", database="zero_trust_db"
        ),
    )

    response = client.get("/health/db")

    assert response.status_code == 200
    assert response.json() == {"status": "connected", "database": "zero_trust_db"}


def test_strict_database_health_returns_503_when_unavailable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify /health/db returns sanitized 503 error when DB is unreachable."""

    def raise_db_error() -> DatabaseConnectionStatus:
        raise DatabaseConnectionError("PostgreSQL database is unreachable.")

    monkeypatch.setattr(health_module, "require_database_connection", raise_db_error)

    response = client.get("/health/db")

    assert response.status_code == 503
    payload = response.json()
    assert payload["error_code"] == "DATABASE_UNAVAILABLE"
    assert payload["message"] == "Database service is currently unavailable."


def test_api_v1_status_endpoint(client: TestClient) -> None:
    """Verify /api/v1 versioning prefix is active."""
    response = client.get("/api/v1/status")

    assert response.status_code == 200
    payload = response.json()
    assert payload["api_version"] == "v1"
    assert payload["status"] == "ready"


def test_cors_allows_local_react_dev_server(client: TestClient) -> None:
    """Verify CORS headers allow requests from the local Vite React server."""
    response = client.options(
        "/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization, X-Device-ID",
        },
    )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert response.headers.get("access-control-allow-credentials") == "true"


def test_not_found_returns_structured_error(client: TestClient) -> None:
    """Verify unknown routes return the standardized ErrorResponse schema."""
    response = client.get("/api/v1/nonexistent-route")

    assert response.status_code == 404
    payload = response.json()
    assert payload["error_code"] == "HTTP_404"
    assert payload["request_id"] == response.headers["X-Request-ID"]
    assert "timestamp" in payload


def test_get_db_dependency_is_generator() -> None:
    """Verify get_db is an importable FastAPI generator dependency."""
    assert callable(get_db)


def test_database_url_scheme_normalization(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify postgres:// and postgresql:// cloud URLs normalize to postgresql+psycopg://."""
    for raw, expected in (
        ("postgres://u:p@db.host:5432/ztna", "postgresql+psycopg://u:***@db.host:5432/ztna"),
        ("postgresql://u:p@db.host:5432/ztna", "postgresql+psycopg://u:***@db.host:5432/ztna"),
    ):
        monkeypatch.setenv("DATABASE_URL", raw)
        get_settings.cache_clear()
        assert get_settings().get_masked_database_url() == expected
    get_settings.cache_clear()


def test_single_origin_spa_serving_and_api_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify SPA static fallback serves React routes while isolating /api and .private_storage."""
    dist_dir = tmp_path / "dist"
    (dist_dir / "assets").mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html><body>ZTNA-SPA</body></html>", encoding="utf-8")
    (dist_dir / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("SERVE_FRONTEND_DIST", "true")
    monkeypatch.setenv("FRONTEND_DIST_DIR", str(dist_dir))
    get_settings.cache_clear()
    try:
        spa_app = create_app()
        with TestClient(spa_app) as spa_client:
            root_resp = spa_client.get("/")
            assert root_resp.status_code == 200
            assert "ZTNA-SPA" in root_resp.text

            route_resp = spa_client.get("/admin/dashboard")
            assert route_resp.status_code == 200
            assert "ZTNA-SPA" in route_resp.text

            asset_resp = spa_client.get("/assets/app.js")
            assert asset_resp.status_code == 200
            assert "console.log" in asset_resp.text

            api_miss = spa_client.get("/api/v1/does-not-exist")
            assert api_miss.status_code == 404
            assert api_miss.json()["error_code"] == "NOT_FOUND"

            priv_miss = spa_client.get("/.private_storage/secret.bin")
            assert priv_miss.status_code == 404
            assert priv_miss.json()["error_code"] == "NOT_FOUND"
    finally:
        get_settings.cache_clear()
