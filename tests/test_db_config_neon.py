"""Neon-aware database configuration contract (no network access)."""
from __future__ import annotations

import pytest

from db.config import (
    APP_DATABASE_URL_ENV,
    MIGRATION_DATABASE_URL_ENV,
    DatabaseConfigurationError,
    DatabaseSettings,
)

NEON_URL = "postgresql+asyncpg://app:secret-value@ep-test.eu-west-2.aws.neon.tech/neondb"


def test_missing_url_is_not_replaced_with_local_default(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv(APP_DATABASE_URL_ENV, raising=False)
    assert DatabaseSettings.from_env() is None
    with pytest.raises(DatabaseConfigurationError):
        DatabaseSettings.from_env(required=True)


@pytest.mark.parametrize("url", ["not a url", "sqlite:///proteus.db", "postgresql://host/db"])
def test_invalid_or_non_asyncpg_url_fails_closed(url):
    with pytest.raises(DatabaseConfigurationError):
        DatabaseSettings.from_url(url)


def test_neon_host_requires_tls():
    with pytest.raises(DatabaseConfigurationError, match="TLS"):
        DatabaseSettings.from_url(NEON_URL)
    with pytest.raises(DatabaseConfigurationError, match="TLS"):
        DatabaseSettings.from_url(NEON_URL, sslmode="disable")


def test_neon_host_with_tls_is_accepted_and_argument_is_built():
    settings = DatabaseSettings.from_url(NEON_URL + "?sslmode=require")
    assert settings.sslmode == "require"
    assert "sslmode=" not in settings.url
    assert "ssl" in settings.sqlalchemy_connect_args()


def test_canonical_alias_and_conflict_detection(monkeypatch):
    # from_env honours PROTEUS_DB_SSLMODE; the local harness sets it to disable.
    monkeypatch.setenv("PROTEUS_DB_SSLMODE", "require")
    monkeypatch.setenv("DATABASE_URL", NEON_URL + "?sslmode=require")
    monkeypatch.setenv(APP_DATABASE_URL_ENV, NEON_URL + "?sslmode=require")
    assert DatabaseSettings.from_env().sslmode == "require"

    monkeypatch.setenv(APP_DATABASE_URL_ENV, NEON_URL + "?sslmode=verify-full")
    with pytest.raises(DatabaseConfigurationError, match="different values"):
        DatabaseSettings.from_env()

    monkeypatch.delenv(APP_DATABASE_URL_ENV)
    monkeypatch.delenv(MIGRATION_DATABASE_URL_ENV, raising=False)
    monkeypatch.setenv("MIGRATION_DATABASE_URL", NEON_URL + "?sslmode=require")
    assert DatabaseSettings.from_env(variable=MIGRATION_DATABASE_URL_ENV).sslmode == "require"


def test_masked_url_never_contains_password():
    settings = DatabaseSettings.from_url(NEON_URL + "?sslmode=verify-full")
    assert "secret-value" not in settings.masked_url
