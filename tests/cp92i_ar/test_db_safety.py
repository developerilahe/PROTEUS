"""Negative tests for the fail-closed database boundary guard."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

import db_safety

ROOT = Path(__file__).resolve().parents[2]
LOCAL_URL = "postgresql+asyncpg://proteus_app:test-only@127.0.0.1:55436/proteus"
NEON_URL = "postgresql+asyncpg://user:pw@ep-example.neon.tech/proteus"


def _clear(monkeypatch) -> None:
    for name in db_safety.ALL_DB_VARS + (
        "PROTEUS_TEST_DB_AUTHORIZATION",
        "PROTEUS_TEST_DB_MARKER",
        "PROTEUS_TEST_NEON_HOST",
        "PROTEUS_REQUIRE_NEON_TEST_DB",
    ):
        monkeypatch.delenv(name, raising=False)
    for name in list(os.environ):
        if name.startswith("NEON_"):
            monkeypatch.delenv(name, raising=False)


def test_mode_a_without_database_configuration(monkeypatch) -> None:
    _clear(monkeypatch)
    assert db_safety.verify_test_database() == "A"


def test_neon_variables_rejected(monkeypatch) -> None:
    _clear(monkeypatch)
    monkeypatch.setenv("NEON_API_KEY", "napi-test-value")
    with pytest.raises(db_safety.DatabaseBoundaryError) as exc:
        db_safety.static_preflight()
    assert str(exc.value) == "external_neon_configuration_present"


def test_neon_database_url_rejected(monkeypatch) -> None:
    _clear(monkeypatch)
    monkeypatch.setenv("PROTEUS_TEST_DATABASE_URL", NEON_URL)
    with pytest.raises(db_safety.DatabaseBoundaryError) as exc:
        db_safety.static_preflight()
    assert str(exc.value) == "shared_neon_endpoint_rejected"


def test_external_host_rejected(monkeypatch) -> None:
    _clear(monkeypatch)
    monkeypatch.setenv("PROTEUS_TEST_DATABASE_URL",
                       "postgresql+asyncpg://u:p@db.example.com/proteus")
    with pytest.raises(db_safety.DatabaseBoundaryError) as exc:
        db_safety.static_preflight()
    assert str(exc.value) == "external_database_host_rejected"


def test_protected_port_rejected(monkeypatch) -> None:
    _clear(monkeypatch)
    url = LOCAL_URL.replace(":55436/", ":5432/")
    monkeypatch.setenv("PROTEUS_TEST_DATABASE_URL", url)
    with pytest.raises(db_safety.DatabaseBoundaryError) as exc:
        db_safety.static_preflight()
    assert str(exc.value) == "non_disposable_port_rejected"


def test_partial_test_configuration_fails_closed(monkeypatch) -> None:
    _clear(monkeypatch)
    monkeypatch.setenv("PROTEUS_TEST_DATABASE_URL", LOCAL_URL)
    with pytest.raises(db_safety.DatabaseBoundaryError) as exc:
        db_safety.verify_test_database()
    assert str(exc.value) == "partial_test_database_configuration"


def test_missing_authorization_fails_closed(monkeypatch) -> None:
    _clear(monkeypatch)
    for name in db_safety.TEST_DB_VARS:
        monkeypatch.setenv(name, LOCAL_URL)
    with pytest.raises(db_safety.DatabaseBoundaryError) as exc:
        db_safety.verify_test_database()
    assert str(exc.value) == "missing_test_run_authorization"


def test_missing_marker_fails_closed(monkeypatch) -> None:
    _clear(monkeypatch)
    for name in db_safety.TEST_DB_VARS:
        monkeypatch.setenv(name, LOCAL_URL)
    monkeypatch.setenv("PROTEUS_TEST_DB_AUTHORIZATION",
                       db_safety.AUTHORIZATION_VALUE)
    with pytest.raises(db_safety.DatabaseBoundaryError) as exc:
        db_safety.verify_test_database()
    assert str(exc.value) == "missing_disposable_marker"


def test_mode_b_requires_database_side_identity(monkeypatch) -> None:
    _clear(monkeypatch)
    for name in db_safety.TEST_DB_VARS:
        monkeypatch.setenv(name, LOCAL_URL)
    monkeypatch.setenv("PROTEUS_TEST_DB_AUTHORIZATION",
                       db_safety.AUTHORIZATION_VALUE)
    monkeypatch.setenv("PROTEUS_TEST_DB_MARKER", "unit-test-marker")

    async def positive_check() -> None:
        return None

    monkeypatch.setattr(db_safety, "_check_database_identity_async", positive_check)
    assert db_safety.verify_test_database() == "B"

    async def failed_check() -> None:
        db_safety._fail("disposable_marker_absent")

    monkeypatch.setattr(db_safety, "_check_database_identity_async", failed_check)
    with pytest.raises(db_safety.DatabaseBoundaryError) as exc:
        db_safety.verify_test_database()
    assert str(exc.value) == "disposable_marker_absent"


def test_guard_runs_before_app_dotenv_load() -> None:
    conftest = (ROOT / "tests" / "conftest.py").read_text(encoding="utf-8")
    guard_at = conftest.index("static_preflight()")
    app_import_at = conftest.index("import app as app_module")
    assert guard_at < app_import_at
    assert conftest.index("static_preflight()", app_import_at) > app_import_at


def test_guard_never_prints_database_urls() -> None:
    source = (ROOT / "db_safety.py").read_text(encoding="utf-8")
    assert "print(raw" not in source
    assert "print(url" not in source
    for line in source.splitlines():
        if "print(" in line:
            assert "reason=" in line or "mode=" in line
