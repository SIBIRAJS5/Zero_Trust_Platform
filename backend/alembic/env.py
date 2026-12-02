"""Alembic migration environment configured for SQLAlchemy 2 and Pydantic Settings."""

from logging.config import fileConfig

from sqlalchemy import create_engine, pool

from alembic import context
from app.audit import models as _audit_models  # noqa: F401
from app.authentication import models as _auth_models  # noqa: F401
from app.config import get_settings
from app.database.base import Base
from app.devices import models as _device_models  # noqa: F401
from app.identity import models as _identity_models  # noqa: F401
from app.policies import models as _policy_models  # noqa: F401
from app.resources import models as _resource_models  # noqa: F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode without a live database connection."""
    url = get_settings().get_sqlalchemy_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using an active SQLAlchemy engine."""
    connectable = create_engine(
        get_settings().get_sqlalchemy_url(),
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
