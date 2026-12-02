"""PostgreSQL connection management, engine lifecycle, and safe connectivity validation."""

import logging
from dataclasses import dataclass
from functools import lru_cache

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from app.config import get_settings

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DatabaseConnectionStatus:
    """Result of a PostgreSQL connectivity check without credential exposure."""

    connected: bool
    status: str
    database: str | None = None
    error_type: str | None = None


class DatabaseConnectionError(Exception):
    """Raised when PostgreSQL connectivity validation fails."""

    def __init__(self, message: str = "Database connection validation failed.") -> None:
        super().__init__(message)
        self.message = message


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    """Create and cache the SQLAlchemy 2 engine using environment configuration."""
    settings = get_settings()
    db_url = settings.get_sqlalchemy_url()
    connect_args = (
        {"connect_timeout": settings.db_connect_timeout}
        if db_url.get_backend_name() == "postgresql"
        else {}
    )

    logger.info(
        "Initializing database engine",
        extra={
            "database_target": settings.get_masked_database_url(),
            "pool_size": settings.db_pool_size,
        },
    )
    return create_engine(
        db_url,
        pool_pre_ping=True,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        echo=settings.db_echo,
        connect_args=connect_args,
    )


def validate_database_connection() -> DatabaseConnectionStatus:
    """Validate PostgreSQL connectivity safely without logging credentials."""
    try:
        engine = get_engine()
        with engine.connect() as connection:
            db_name = connection.execute(text("SELECT current_database()")).scalar_one_or_none()
        return DatabaseConnectionStatus(
            connected=True,
            status="connected",
            database=str(db_name) if db_name is not None else None,
        )
    except SQLAlchemyError as exc:
        settings = get_settings()
        logger.warning(
            "PostgreSQL connectivity validation failed",
            extra={
                "error_type": type(exc).__name__,
                "database_host": settings.postgres_host,
                "database_port": settings.postgres_port,
                "database_name": settings.postgres_db,
            },
        )
        return DatabaseConnectionStatus(
            connected=False,
            status="unavailable",
            error_type=type(exc).__name__,
        )


def require_database_connection() -> DatabaseConnectionStatus:
    """Validate connectivity or raise a sanitized DatabaseConnectionError."""
    status = validate_database_connection()
    if not status.connected:
        raise DatabaseConnectionError("PostgreSQL database is unreachable.")
    return status


def dispose_engine() -> None:
    """Dispose the cached SQLAlchemy engine if initialized and reset engine cache."""
    if get_engine.cache_info().currsize > 0:
        get_engine().dispose()
    get_engine.cache_clear()
