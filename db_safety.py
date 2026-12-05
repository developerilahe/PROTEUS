"""Fail-closed database boundary checks for tests and validation.

This module exists because ``app.py`` calls ``load_dotenv(override=False)`` at
import time.  A developer's application ``.env`` can therefore inject shared
database credentials into a test process.  Tests must never rely on that
fallback: database configuration has to be supplied explicitly and verified
against a database-side disposable marker before any write occurs.

No function in this module prints a URL, password or credential value.  Failures
use reason codes only.
"""
from __future__ import annotations

import asyncio
import os
from typing import Iterable

from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

AUTHORIZATION_VALUE = "disposable-postgresql-authorized"
MARKER_ENVIRONMENT = "disposable-test"
MARKER_TABLE = "public.proteus_disposable_marker"
SAFE_HOSTS = {"127.0.0.1", "localhost", "::1"}
FORBIDDEN_PORTS = {5432, 55432}
EXPECTED_DATABASE = "proteus"
EXPECTED_MIGRATION_ROLE = "proteus_owner"

# Frontend/backend application URLs must target loopback during browser acceptance.
SAFE_APP_HOSTS = {"127.0.0.1", "localhost", "::1"}
FORBIDDEN_APP_PORTS = {443, 80, 5432, 55432}

TEST_DB_VARS = (
    "PROTEUS_TEST_DATABASE_URL",
    "PROTEUS_TEST_MIGRATION_DATABASE_URL",
    "PROTEUS_TEST_MAINT_DATABASE_URL",
    "PROTEUS_TEST_OPERATOR_DATABASE_URL",
    "PROTEUS_TEST_SUPERUSER_DATABASE_URL",
)
ALL_DB_VARS = (
    "PROTEUS_DATABASE_URL",
    "PROTEUS_MIGRATION_DATABASE_URL",
) + TEST_DB_VARS


class DatabaseBoundaryError(RuntimeError):
    """Raised when a database target cannot be positively identified."""


def _fail(code: str) -> None:
    raise DatabaseBoundaryError(code)


def _all_environment_urls() -> Iterable[tuple[str, str]]:
    for name in ALL_DB_VARS:
        raw = os.environ.get(name, "").strip()
        if raw:
            yield name, raw


def static_preflight() -> None:
    """Reject shared/external database configuration before ``import app``.

    This is deliberately hostname-independent for Neon: any non-empty ``NEON_*``
    variable is rejected outright, and every database URL must target a local
    loopback host.  It is a cheap static check; :func:`verify_test_database`
    performs the database-side identity check before any write.
    """
    forbidden = sorted(
        name
        for name, value in os.environ.items()
        if name.startswith("NEON_") and value.strip()
    )
    if forbidden:
        _fail("external_neon_configuration_present")

    for name, raw in _all_environment_urls():
        try:
            url = make_url(raw)
        except Exception:
            _fail("malformed_database_url")
        host = (url.host or "").lower()
        if host.endswith(".neon.tech"):
            _fail("shared_neon_endpoint_rejected")
        if host not in SAFE_HOSTS:
            _fail("external_database_host_rejected")
        if url.port in FORBIDDEN_PORTS:
            _fail("non_disposable_port_rejected")


def browser_preflight(frontend_url: str | None = None,
                      backend_url: str | None = None) -> None:
    """Fail-closed preflight for browser acceptance tests.

    Frontend and backend destinations must be explicit loopback addresses.
    Hosted API endpoints (Railway, Heroku, etc.) and shared database hosts
    are rejected before any browser network access occurs.
    """
    from urllib.parse import urlparse

    for label, url_value in (("frontend", frontend_url), ("backend", backend_url)):
        if not url_value:
            continue
        try:
            parsed = urlparse(url_value)
        except Exception:
            _fail(f"malformed_{label}_url")
        host = (parsed.hostname or "").lower()
        if host not in SAFE_APP_HOSTS:
            _fail(f"external_{label}_host_rejected")
        if parsed.port and parsed.port in FORBIDDEN_APP_PORTS:
            _fail(f"non_disposable_{label}_port_rejected")
        if parsed.scheme not in {"http", "https"}:
            _fail(f"unsafe_{label}_scheme")
        # Hosted platform hostnames are never acceptable for local acceptance.
        for suffix in (".railway.app", ".herokuapp.com", ".neon.tech",
                       ".vercel.app", ".netlify.app", ".onrender.com"):
            if host.endswith(suffix):
                _fail(f"hosted_{label}_platform_rejected")


def _configured_test_vars() -> list[str]:
    return [name for name in TEST_DB_VARS if os.environ.get(name, "").strip()]


def _check_test_urls() -> None:
    for name in TEST_DB_VARS:
        raw = os.environ.get(name, "").strip()
        try:
            url = make_url(raw)
        except Exception:
            _fail("malformed_test_database_url")
        host = (url.host or "").lower()
        if host.endswith(".neon.tech"):
            _fail("shared_neon_endpoint_rejected")
        if host not in SAFE_HOSTS:
            _fail("external_test_database_host_rejected")
        if url.port in FORBIDDEN_PORTS or url.port is None:
            _fail("non_disposable_test_port_rejected")
        if url.database != EXPECTED_DATABASE:
            _fail("unexpected_test_database_name")


async def _check_database_identity_async() -> None:
    """Positive, database-side proof that the target is the disposable test DB."""
    marker = os.environ.get("PROTEUS_TEST_DB_MARKER", "").strip()
    if not marker:
        _fail("missing_disposable_marker")

    engine = create_async_engine(os.environ["PROTEUS_TEST_MIGRATION_DATABASE_URL"])
    try:
        async with engine.connect() as connection:
            identity = await connection.exec_driver_sql(
                "select current_database(), current_user, inet_server_addr()::text"
            )
            row = identity.one()
            if row[0] != EXPECTED_DATABASE:
                _fail("database_side_identity_mismatch")
            if row[1] != EXPECTED_MIGRATION_ROLE:
                _fail("migration_role_identity_mismatch")
            try:
                marker_row = (
                    await connection.exec_driver_sql(
                        f"select environment, marker from {MARKER_TABLE} where id = 1"
                    )
                ).one()
            except Exception:
                _fail("disposable_marker_absent")
            if marker_row[0] != MARKER_ENVIRONMENT:
                _fail("disposable_marker_environment_mismatch")
            if marker_row[1] != marker:
                _fail("disposable_marker_value_mismatch")
    finally:
        await engine.dispose()


def verify_test_database() -> str:
    """Return the validation mode: ``A`` (no DB) or ``B`` (authorized DB).

    Must be called before any database-backed fixture writes.  Mode A requires
    no database configuration at all; a partial configuration is ambiguous and
    fails closed.  Mode B requires explicit operator authorization, complete
    test URLs, static checks and a database-side marker.
    """
    configured = _configured_test_vars()
    if not configured:
        static_preflight()
        return "A"

    if len(configured) != len(TEST_DB_VARS):
        _fail("partial_test_database_configuration")
    if os.environ.get("PROTEUS_TEST_DB_AUTHORIZATION", "").strip() != AUTHORIZATION_VALUE:
        _fail("missing_test_run_authorization")

    static_preflight()
    _check_test_urls()
    try:
        asyncio.run(_check_database_identity_async())
    except DatabaseBoundaryError:
        raise
    except Exception:
        _fail("database_identity_check_unavailable")
    return "B"


def main() -> int:
    """Standalone entry point for CI: fail before any test or migration step."""
    try:
        mode = verify_test_database()
    except DatabaseBoundaryError as exc:
        print(f"database boundary guard: FAIL reason={exc}")
        return 2
    print(f"database boundary guard: PASS mode={mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
