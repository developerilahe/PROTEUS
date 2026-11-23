"""Database configuration for PROTEUS.

Configuration is read from environment variables only. No credentials are
stored in this file, and no connection is opened at import time.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

APP_DATABASE_URL_ENV = "PROTEUS_DATABASE_URL"
MIGRATION_DATABASE_URL_ENV = "PROTEUS_MIGRATION_DATABASE_URL"

REQUIRED_DRIVER = "postgresql+asyncpg"


class DatabaseConfigurationError(RuntimeError):
    """Raised when database configuration is present but invalid."""


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise DatabaseConfigurationError(f"{name} must be a boolean")


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise DatabaseConfigurationError(f"{name} must be an integer") from exc
    if value < minimum:
        raise DatabaseConfigurationError(f"{name} must be >= {minimum}")
    return value


def _env_float(name: str, default: float, *, minimum: float = 0.1) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise DatabaseConfigurationError(f"{name} must be a number") from exc
    if value < minimum:
        raise DatabaseConfigurationError(f"{name} must be >= {minimum}")
    return value


@dataclass(frozen=True)
class DatabaseSettings:
    url: str
    echo: bool = False
    pool_size: int = 5
    max_overflow: int = 5
    pool_timeout: float = 10.0
    connect_timeout: float = 5.0

    @classmethod
    def from_url(
        cls,
        raw_url: str,
        *,
        echo: bool = False,
        pool_size: int = 5,
        max_overflow: int = 5,
        pool_timeout: float = 10.0,
        connect_timeout: float = 5.0,
    ) -> "DatabaseSettings":
        raw_url = (raw_url or "").strip()
        if not raw_url:
            raise DatabaseConfigurationError("database URL must not be empty")
        try:
            url = make_url(raw_url)
        except ArgumentError as exc:
            raise DatabaseConfigurationError("database URL is malformed") from exc
        if url.drivername != REQUIRED_DRIVER:
            raise DatabaseConfigurationError(
                f"database URL must use the {REQUIRED_DRIVER} driver"
            )
        if not url.database:
            raise DatabaseConfigurationError("database URL must name a database")
        if not url.host:
            raise DatabaseConfigurationError("database URL must include a host")
        if pool_size < 1:
            raise DatabaseConfigurationError("pool_size must be positive")
        if max_overflow < 0:
            raise DatabaseConfigurationError("max_overflow must be >= 0")
        if pool_timeout <= 0 or connect_timeout <= 0:
            raise DatabaseConfigurationError("database timeouts must be positive")
        return cls(
            url=raw_url,
            echo=echo,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_timeout=pool_timeout,
            connect_timeout=connect_timeout,
        )

    @classmethod
    def from_env(
        cls,
        *,
        variable: str = APP_DATABASE_URL_ENV,
        required: bool = False,
    ) -> "DatabaseSettings | None":
        raw = os.environ.get(variable, "").strip()
        if not raw:
            if required:
                raise DatabaseConfigurationError(
                    f"{variable} is required but was not set"
                )
            return None
        return cls.from_url(
            raw,
            echo=_env_bool("PROTEUS_DB_ECHO", False),
            pool_size=_env_int("PROTEUS_DB_POOL_SIZE", 5),
            max_overflow=_env_int("PROTEUS_DB_MAX_OVERFLOW", 5, minimum=0),
            pool_timeout=_env_float("PROTEUS_DB_POOL_TIMEOUT", 10.0),
            connect_timeout=_env_float("PROTEUS_DB_CONNECT_TIMEOUT", 5.0),
        )

    @property
    def masked_url(self) -> str:
        """A log-safe representation; never include the password."""
        return make_url(self.url).render_as_string(hide_password=True)
