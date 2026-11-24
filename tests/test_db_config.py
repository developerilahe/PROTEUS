"""Database configuration validation (no connection required)."""
from __future__ import annotations

import pytest

from db.config import DatabaseConfigurationError, DatabaseSettings

VALID = "postgresql+asyncpg://proteus_app:secret@127.0.0.1:55432/proteus"


def test_missing_configuration_returns_none(monkeypatch) -> None:
    monkeypatch.delenv("PROTEUS_DATABASE_URL", raising=False)
    assert DatabaseSettings.from_env() is None


def test_missing_required_configuration_raises(monkeypatch) -> None:
    monkeypatch.delenv("PROTEUS_DATABASE_URL", raising=False)
    with pytest.raises(DatabaseConfigurationError):
        DatabaseSettings.from_env(required=True)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "not-a-url",
        "sqlite:///proteus.db",
        "postgresql://proteus_app:secret@127.0.0.1:5432/proteus",
        "postgresql+psycopg://proteus_app:secret@127.0.0.1:5432/proteus",
        "postgresql+asyncpg://proteus_app:secret@/proteus",
        "postgresql+asyncpg://proteus_app:secret@127.0.0.1:55432/",
    ],
)
def test_invalid_urls_are_rejected(url: str) -> None:
    with pytest.raises(DatabaseConfigurationError):
        DatabaseSettings.from_url(url)


def test_valid_url_is_parsed_and_password_is_masked() -> None:
    settings = DatabaseSettings.from_url(VALID)
    assert settings.url == VALID
    assert "secret" in settings.url
    assert "secret" not in settings.masked_url
    assert "proteus_app" in settings.masked_url
    assert settings.pool_size == 5
    assert settings.max_overflow == 5


def test_pool_environment_values_are_read(monkeypatch) -> None:
    monkeypatch.setenv("PROTEUS_DATABASE_URL", VALID)
    monkeypatch.setenv("PROTEUS_DB_POOL_SIZE", "8")
    monkeypatch.setenv("PROTEUS_DB_MAX_OVERFLOW", "0")
    monkeypatch.setenv("PROTEUS_DB_ECHO", "true")
    monkeypatch.setenv("PROTEUS_DB_CONNECT_TIMEOUT", "2.5")
    settings = DatabaseSettings.from_env()
    assert settings is not None
    assert settings.pool_size == 8
    assert settings.max_overflow == 0
    assert settings.echo is True
    assert settings.connect_timeout == 2.5


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("PROTEUS_DB_POOL_SIZE", "0"),
        ("PROTEUS_DB_POOL_SIZE", "not-an-int"),
        ("PROTEUS_DB_MAX_OVERFLOW", "-1"),
        ("PROTEUS_DB_ECHO", "sometimes"),
        ("PROTEUS_DB_CONNECT_TIMEOUT", "0"),
    ],
)
def test_invalid_tuning_values_are_rejected(monkeypatch, name: str, value: str) -> None:
    monkeypatch.setenv("PROTEUS_DATABASE_URL", VALID)
    monkeypatch.setenv(name, value)
    with pytest.raises(DatabaseConfigurationError):
        DatabaseSettings.from_env()


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("require", "require"),
        ("verify-ca", "verify-ca"),
        ("verify-full", "verify-full"),
        ("true", "require"),
        ("1", "require"),
        ("disable", "disable"),
        ("0", "disable"),
    ],
)
def test_sslmode_normalized(monkeypatch, raw, expected) -> None:
    monkeypatch.setenv("PROTEUS_DATABASE_URL", VALID)
    monkeypatch.setenv("PROTEUS_DB_SSLMODE", raw)
    settings = DatabaseSettings.from_env()
    assert settings is not None
    assert settings.sslmode == expected


def test_sslmode_from_url_query_is_stripped(monkeypatch) -> None:
    monkeypatch.delenv("PROTEUS_DB_SSLMODE", raising=False)
    settings = DatabaseSettings.from_url(
        "postgresql+asyncpg://proteus_app:secret@127.0.0.1:55432/proteus?sslmode=require"
    )
    assert settings.sslmode == "require"
    assert "sslmode" not in settings.url
    assert "secret" not in settings.masked_url


def test_ssl_connect_args_verify_full(monkeypatch) -> None:
    monkeypatch.delenv("PROTEUS_DB_SSLMODE", raising=False)
    settings = DatabaseSettings.from_url(VALID, sslmode="verify-full")
    args = settings.sqlalchemy_connect_args()
    assert args["timeout"] == settings.connect_timeout
    assert hasattr(args["ssl"], "verify_mode")


def test_invalid_sslmode_rejected(monkeypatch) -> None:
    monkeypatch.setenv("PROTEUS_DATABASE_URL", VALID)
    monkeypatch.setenv("PROTEUS_DB_SSLMODE", "prefer")
    with pytest.raises(DatabaseConfigurationError):
        DatabaseSettings.from_env()
