"""Alembic environment for PROTEUS.

Uses the migration-owner URL from PROTEUS_MIGRATION_DATABASE_URL. The
application role must never be used to apply migrations.
"""
from __future__ import annotations

import asyncio
import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.ext.asyncio import create_async_engine

from db.base import Base
from db import models  # noqa: F401 - register identity tables with metadata
from db.config import MIGRATION_DATABASE_URL_ENV, DatabaseSettings

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _migration_settings() -> DatabaseSettings:
    url = os.environ.get(MIGRATION_DATABASE_URL_ENV, "").strip()
    if not url:
        raise RuntimeError(
            f"{MIGRATION_DATABASE_URL_ENV} must be set to the migration-owner URL"
        )
    if not url.startswith("postgresql+asyncpg://"):
        raise RuntimeError(
            f"{MIGRATION_DATABASE_URL_ENV} must use the postgresql+asyncpg driver"
        )
    return DatabaseSettings.from_url(url)


def run_migrations_offline() -> None:
    settings = _migration_settings()
    context.configure(
        url=settings.url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _do_run_migrations(connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    settings = _migration_settings()
    engine = create_async_engine(
        settings.url,
        poolclass=pool.NullPool,
        connect_args=settings.sqlalchemy_connect_args(),
    )
    try:
        async with engine.connect() as connection:
            await connection.run_sync(_do_run_migrations)
    finally:
        await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
