"""Database package exposing SQLAlchemy base, connection validation, and session helpers."""

from app.database.base import Base
from app.database.connection import (
    DatabaseConnectionError,
    DatabaseConnectionStatus,
    dispose_engine,
    get_engine,
    require_database_connection,
    validate_database_connection,
)
from app.database.session import (
    check_database_health,
    get_db,
    get_session_factory,
    reset_database_state,
)

__all__ = [
    "Base",
    "DatabaseConnectionError",
    "DatabaseConnectionStatus",
    "check_database_health",
    "dispose_engine",
    "get_db",
    "get_engine",
    "get_session_factory",
    "require_database_connection",
    "reset_database_state",
    "validate_database_connection",
]
