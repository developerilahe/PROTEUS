"""Database configuration for PROTEUS.

Configuration is read from environment variables only. No credentials are
stored in this file, and no connection is opened at import time.
"""
from __future__ import annotations

import os
import ssl
from dataclasses import dataclass

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

APP_DATABASE_URL_ENV = "PROTEUS_DATABASE_URL"
MIGRATION_DATABASE_URL_ENV = "PROTEUS_MIGRATION_DATABASE_URL"

# Canonical Neon-era names. Legacy PROTEUS_* names remain supported so existing
# deployments and tests keep working; conflicting values fail closed.
CANONICAL_ALIASES = {
    APP_DATABASE_URL_ENV: "DATABASE_URL",
    MIGRATION_DATABASE_URL_ENV: "MIGRATION_DATABASE_URL",
}
NEON_HOST_SUFFIX = ".neon.tech"
SECURE_SSL_MODES = frozenset({"require", "verify-ca", "verify-full"})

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


_SSL_QUERY_KEYS = ("ssl", "sslmode")
# libpq-only params not accepted by asyncpg.connect(); strip from URL.
_ASYNCPG_UNSUPPORTED_QUERY_KEYS = ("channel_binding", "gssencmode")


def _resolve_url(variable: str) -> str:
    """Read a database URL from its canonical name or legacy PROTEUS_* name."""
    canonical = CANONICAL_ALIASES.get(variable)
    canonical_value = os.environ.get(canonical, "").strip() if canonical else ""
    legacy_value = os.environ.get(variable, "").strip()
    if canonical_value and legacy_value and canonical_value != legacy_value:
        raise DatabaseConfigurationError(
            f"{canonical} and {variable} are both set with different values"
        )
    return canonical_value or legacy_value


def _normalize_sslmode(raw: str | None) -> str | None:
    value = (raw or "").strip().lower()
    if not value:
        return None
    aliases = {
        "1": "require",
        "true": "require",
        "on": "require",
        "yes": "require",
        "0": "disable",
        "false": "disable",
        "off": "disable",
        "no": "disable",
    }
    value = aliases.get(value, value)
    allowed = {"disable", "require", "verify-ca", "verify-full"}
    if value not in allowed:
        raise DatabaseConfigurationError(
            "database SSL mode must be one of disable, require, verify-ca, verify-full"
        )
    return value


@dataclass(frozen=True)
class DatabaseSettings:
    url: str
    echo: bool = False
    pool_size: int = 5
    max_overflow: int = 5
    pool_timeout: float = 10.0
    connect_timeout: float = 5.0
    sslmode: str | None = None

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
        sslmode: str | None = None,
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
        query = dict(url.query)
        url_ssl = None
        for key in _SSL_QUERY_KEYS:
            if key in query:
                candidate = query.pop(key)
                if candidate is not None and str(candidate).strip():
                    url_ssl = str(candidate)
        resolved_ssl = _normalize_sslmode(sslmode or url_ssl)
        host = (url.host or "").lower()
        if host.endswith(NEON_HOST_SUFFIX) and resolved_ssl not in SECURE_SSL_MODES:
            raise DatabaseConfigurationError(
                "Neon database connections require TLS; set sslmode to require, "
                "verify-ca or verify-full"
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

        for key in _ASYNCPG_UNSUPPORTED_QUERY_KEYS:
            query.pop(key, None)
        normalized_url = url.set(query=query).render_as_string(hide_password=False)
        return cls(
            url=normalized_url,
            echo=echo,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_timeout=pool_timeout,
            connect_timeout=connect_timeout,
            sslmode=resolved_ssl,
        )

    @classmethod
    def from_env(
        cls,
        *,
        variable: str = APP_DATABASE_URL_ENV,
        required: bool = False,
    ) -> "DatabaseSettings | None":
        raw = _resolve_url(variable)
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
            sslmode=os.environ.get("PROTEUS_DB_SSLMODE"),
        )

    def sqlalchemy_connect_args(self) -> dict[str, object]:
        args: dict[str, object] = {"timeout": self.connect_timeout}
        mode = self.sslmode
        if not mode or mode == "disable":
            return args
        context = ssl.create_default_context()
        if mode == "verify-ca":
            # Verify certificate chain but do not require hostname match.
            context.check_hostname = False
        else:
            # require/verify-full: keep certificate verification enabled.
            # Hostname verification remains enabled by default.
            context.check_hostname = True
        args["ssl"] = context
        return args

    @property
    def masked_url(self) -> str:
        """A log-safe representation; never include the password."""
        return make_url(self.url).render_as_string(hide_password=True)
