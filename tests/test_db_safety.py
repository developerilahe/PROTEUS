"""Regression tests for operational safety preflight checks.

These tests prove that unsafe configuration (hosted endpoints, Neon, external
hosts, non-disposable ports) is rejected before any network or database access.
No credentials or URLs are printed.
"""
from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from db_safety import (
    DatabaseBoundaryError,
    browser_preflight,
    static_preflight,
    verify_test_database,
)


def _setenv(**kwargs):
    return patch.dict(os.environ, kwargs, clear=False)


def test_static_preflight_rejects_neon_config():
    with _setenv(NEON_API_KEY="sk-test"):
        with pytest.raises(DatabaseBoundaryError, match="external_neon_configuration_present"):
            static_preflight()


def test_static_preflight_rejects_shared_neon_endpoint():
    with _setenv(PROTEUS_TEST_DATABASE_URL="postgresql+asyncpg://user:pass@db.neon.tech:5432/db"):
        with pytest.raises(DatabaseBoundaryError, match="shared_neon_endpoint_rejected"):
            static_preflight()


def test_static_preflight_rejects_external_host():
    with _setenv(PROTEUS_TEST_DATABASE_URL="postgresql+asyncpg://user:pass@external.example.com:5432/db"):
        with pytest.raises(DatabaseBoundaryError, match="external_database_host_rejected"):
            static_preflight()


def test_static_preflight_rejects_forbidden_port():
    with _setenv(PROTEUS_TEST_DATABASE_URL="postgresql+asyncpg://user:pass@127.0.0.1:5432/db"):
        with pytest.raises(DatabaseBoundaryError, match="non_disposable_port_rejected"):
            static_preflight()


def test_static_preflight_allows_loopback():
    with _setenv(PROTEUS_TEST_DATABASE_URL="postgresql+asyncpg://user:pass@127.0.0.1:55440/proteus"):
        static_preflight()  # should not raise


def test_browser_preflight_rejects_railway_backend():
    with pytest.raises(DatabaseBoundaryError, match="external_backend_host_rejected"):
        browser_preflight(frontend_url="http://127.0.0.1:3000",
                          backend_url="https://app.railway.app")


def test_browser_preflight_rejects_external_frontend():
    with pytest.raises(DatabaseBoundaryError, match="external_frontend_host_rejected"):
        browser_preflight(frontend_url="https://example.com",
                          backend_url="http://127.0.0.1:8000")


def test_browser_preflight_allows_loopback():
    browser_preflight(frontend_url="http://127.0.0.1:3000",
                      backend_url="http://127.0.0.1:8000")  # should not raise


def test_browser_preflight_allows_none():
    browser_preflight()  # should not raise


def test_verify_test_database_requires_full_configuration():
    # When only some DB vars are set, verify_test_database must reject partial
    # configuration. Clear all DB-related vars first so the launcher's full
    # configuration doesn't mask the partial-config path.
    db_vars = {name: os.environ.get(name, "") for name in (
        "PROTEUS_TEST_DATABASE_URL",
        "PROTEUS_TEST_MIGRATION_DATABASE_URL",
        "PROTEUS_TEST_MAINT_DATABASE_URL",
        "PROTEUS_TEST_OPERATOR_DATABASE_URL",
        "PROTEUS_TEST_SUPERUSER_DATABASE_URL",
    )}
    try:
        for name in db_vars:
            os.environ.pop(name, None)
        os.environ["PROTEUS_TEST_DATABASE_URL"] = "postgresql+asyncpg://user:pass@127.0.0.1:55440/proteus"
        with pytest.raises(DatabaseBoundaryError, match="partial_test_database_configuration"):
            verify_test_database()
    finally:
        for name, value in db_vars.items():
            if value:
                os.environ[name] = value
            elif name in os.environ:
                del os.environ[name]
