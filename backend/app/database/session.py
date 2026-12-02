"""SQLAlchemy 2 session factory and FastAPI database session dependency."""

from collections.abc import Generator
from functools import lru_cache

from sqlalchemy.orm import Session, sessionmaker

from app.database.connection import (
    dispose_engine,
    get_engine,
    validate_database_connection,
)


@lru_cache(maxsize=1)
def get_session_factory() -> sessionmaker[Session]:
    """Create and cache the SQLAlchemy 2 session factory."""
    return sessionmaker(
        bind=get_engine(),
        class_=Session,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency providing a scoped SQLAlchemy database session."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def check_database_health() -> tuple[bool, str]:
    """Verify PostgreSQL connectivity without exposing connection details."""
    result = validate_database_connection()
    return result.connected, result.status


def reset_database_state() -> None:
    """Clear cached session factory and dispose the SQLAlchemy engine."""
    get_session_factory.cache_clear()
    dispose_engine()
