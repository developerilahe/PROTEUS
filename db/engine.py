"""Asynchronous database engine/session lifecycle.

The engine is created during application startup, never at import. A failed
connection marks the manager unavailable without preventing the scanner from
starting; later checkpoints can decide which routes require the database.
"""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from .config import DatabaseSettings

logger = logging.getLogger(__name__)


class DatabaseUnavailableError(RuntimeError):
    """Raised when a database session is requested but no connection is usable."""


class DatabaseManager:
    def __init__(self, settings: DatabaseSettings | None) -> None:
        self.settings = settings
        self.engine: AsyncEngine | None = None
        self._session_factory: async_sessionmaker[AsyncSession] | None = None
        self.available = False

    @property
    def configured(self) -> bool:
        return self.settings is not None

    async def startup(self) -> None:
        if self.settings is None:
            logger.error(
                "DATABASE_URL is not configured. Set the shared Neon development "
                "connection URL; database-backed routes remain unavailable."
            )
            return
        try:
            self.engine = create_async_engine(
                self.settings.url,
                echo=self.settings.echo,
                pool_size=self.settings.pool_size,
                max_overflow=self.settings.max_overflow,
                pool_timeout=self.settings.pool_timeout,
                pool_pre_ping=True,
                pool_recycle=1800,
                connect_args=self.settings.sqlalchemy_connect_args(),
            )
            self._session_factory = async_sessionmaker(
                self.engine, expire_on_commit=False
            )
        except Exception as exc:  # noqa: BLE001 - startup must report, not crash the scanner
            logger.error(
                "Database engine could not be created: %s", type(exc).__name__
            )
            self.available = False
            return
        await self.ping()

    async def ping(self) -> bool:
        """Verify connectivity; unavailable is a state, not an exception."""
        if self.engine is None:
            self.available = False
            return False
        timeout = (self.settings.connect_timeout if self.settings else 5.0) + 1.0
        try:
            async with asyncio.timeout(timeout):
                async with self.engine.connect() as connection:
                    await connection.execute(text("SELECT 1"))
            self.available = True
            logger.info(
                "Database connection verified (%s)",
                self.settings.masked_url if self.settings else "unknown",
            )
        except Exception as exc:  # noqa: BLE001 - availability is reported to callers
            self.available = False
            logger.warning(
                "Database unavailable at startup (%s); scanner remains available",
                type(exc).__name__,
            )
        return self.available

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        if not self.available or self._session_factory is None:
            raise DatabaseUnavailableError("database is unavailable")
        async with self._session_factory() as session:
            try:
                yield session
            except Exception:
                await session.rollback()
                raise

    async def shutdown(self) -> None:
        if self.engine is not None:
            await self.engine.dispose()
        self.engine = None
        self._session_factory = None
        self.available = False
