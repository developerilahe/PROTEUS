"""DIE-07B database-backed tests (independently verified disposable PostgreSQL only).

This module never reads an owner ``.env``.  It requires a dedicated synchronous
app-role URL for the *same disposable instance* already positively verified by
``db_safety.verify_test_database()`` (mode B, marker + database-side identity).
Without that, every test skips cleanly; no provider request is made.
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from core.provider_accounting import (
    ProviderAccountant, ProviderAccountingError, QuotaConfig, ReservationStatus,
)
from db_safety import verify_test_database

ROOT = Path(__file__).resolve().parents[1]
SYNC_URL = os.environ.get("PROTEUS_TEST_PROVIDER_ACCOUNTING_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
SU_URL = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
ORG_A = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
ORG_B = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
NOW = datetime(2026, 6, 1, 12, 0, 30, tzinfo=timezone.utc)


def _same_disposable_instance() -> bool:
    if not (SYNC_URL and MIGRATION_URL and SU_URL and APP_URL):
        return False
    try:
        sync = make_url(SYNC_URL)
        async_url = make_url(APP_URL)
        return (
            sync.host == async_url.host
            and sync.port == async_url.port
            and sync.database == async_url.database
        )
    except Exception:
        return False


def _db_ready() -> bool:
    if not _same_disposable_instance():
        return False
    if not any(importlib.util.find_spec(name) for name in ("psycopg2", "psycopg")):
        return False
    try:
        return verify_test_database() == "B"
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _db_ready(),
    reason="requires independently verified disposable PostgreSQL (mode B) + sync app URL",
)


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


def _su(sql: str, params: dict | None = None) -> None:
    async def run() -> None:
        engine = create_async_engine(SU_URL)
        try:
            async with engine.begin() as conn:
                await conn.execute(text(sql), params or {})
        finally:
            await engine.dispose()

    asyncio.run(run())


def _su_scalar(sql: str, params: dict | None = None):
    async def run():
        engine = create_async_engine(SU_URL)
        try:
            async with engine.connect() as conn:
                return (await conn.execute(text(sql), params or {})).scalar_one()
        finally:
            await engine.dispose()

    return asyncio.run(run())


@pytest.fixture(scope="module", autouse=True)
def _migrations():
    command.upgrade(_alembic_config(), "head")
    yield


@pytest.fixture(autouse=True)
def _clean_accounting_rows():
    _su("TRUNCATE public.provider_reservations, "
        "public.provider_account_org_counters, "
        "public.provider_account_counters CASCADE")
    _su("UPDATE public.provider_account_config "
        "SET reported_remaining = NULL, reported_at = NULL, tightened = false")
    yield


def _accountant(config: QuotaConfig | None = None, org: uuid.UUID | None = None):
    accountant = ProviderAccountant(SYNC_URL, config=config)
    if org is not None:
        accountant.set_organization_context(org)
    return accountant


def test_migration_installs_narrow_definers_and_no_direct_app_grants():
    definer = _su_scalar(
        "SELECT prosecdef FROM pg_proc WHERE oid = "
        "to_regprocedure('public.reserve_provider_accounting("
        "text, text, uuid, uuid, text, boolean, timestamptz, jsonb)')::oid"
    )
    assert definer is True
    owner = _su_scalar(
        "SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = "
        "to_regprocedure('public.finalize_provider_accounting("
        "uuid, text, integer, boolean, boolean, text)')::oid"
    )
    assert owner == "proteus_die07b_fn_owner"
    search_path = _su_scalar(
        "SELECT proconfig::text FROM pg_proc WHERE proname = 'provider_accounting_report'"
    )
    assert "pg_catalog, public" in str(search_path)
    assert _su_scalar(
        "SELECT has_function_privilege('proteus_app', "
        "'public.reserve_provider_accounting(text, text, uuid, uuid, text, "
        "boolean, timestamptz, jsonb)', 'EXECUTE')"
    ) is True
    for table in ("provider_reservations", "provider_account_counters"):
        assert _su_scalar(
            f"SELECT has_table_privilege('proteus_app', 'public.{table}', 'SELECT')"
        ) is False


def test_account_wide_counter_is_global_across_organizations():
    accountant = _accountant(
        QuotaConfig(whoisjson_minute_limit=5), org=ORG_A
    )
    try:
        def run(index: int) -> bool:
            worker = _accountant(QuotaConfig(whoisjson_minute_limit=5),
                                 org=ORG_A if index % 2 == 0 else ORG_B)
            try:
                return worker.reserve(
                    provider_id="whoisjson", capability="whois_lookup",
                    organization_id=ORG_A if index % 2 == 0 else ORG_B,
                    now=NOW,
                ).allowed
            finally:
                worker.close()

        with ThreadPoolExecutor(max_workers=6) as pool:
            allowed = list(pool.map(run, range(12)))
        assert sum(allowed) == 5
        report = accountant.report()
        assert report["providers"]["whoisjson"]["minute"]["charged"] == 5
        assert report["providers"]["whoisjson"]["minute"]["attempted"] == 12
    finally:
        accountant.close()


def test_cache_hit_and_dedup_are_recorded_without_debit():
    accountant = _accountant(org=ORG_A)
    try:
        first = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=ORG_A, request_key="same-request-key-123", now=NOW,
        )
        duplicate = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=ORG_A, request_key="same-request-key-123",
            now=NOW + timedelta(seconds=1),
        )
        cached = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=ORG_A, cache_hit=True,
            now=NOW + timedelta(seconds=2),
        )
        assert first.allowed is True and first.status is ReservationStatus.RESERVED
        assert duplicate.reason_code == "duplicate_request"
        assert cached.reason_code == "cache_hit"
        assert duplicate.reservation_id != first.reservation_id
        report = accountant.report()
        assert report["providers"]["ipinfo"]["day"]["charged"] == 1
        assert report["providers"]["ipinfo"]["day"]["attempted"] == 3
        assert len(report["reservations"]) == 3
    finally:
        accountant.close()


def test_only_explicit_confirmed_uncharged_refunds():
    accountant = _accountant(org=ORG_A)
    try:
        def charge(**kwargs):
            reservation = accountant.reserve(
                provider_id="ipinfo_lite", capability="ip_geolocation",
                organization_id=ORG_A, now=NOW, **kwargs,
            )
            assert reservation.allowed is True
            return reservation.reservation_id

        def charged() -> int:
            return accountant.report()["providers"]["ipinfo"]["day"]["charged"]

        accountant.finalize(charge(), status="CANCELLED")
        assert charged() == 1
        accountant.finalize(charge(), status="FAILED_UNCHARGED", uncertainty=True)
        assert charged() == 2
        unproven = accountant.finalize(charge(), status="CONFIRMED_UNCHARGED")
        assert unproven.status is ReservationStatus.UNCERTAIN
        assert charged() == 3
        started = accountant.finalize(charge(), status="TRANSPORT_STARTED")
        assert started.status is ReservationStatus.TRANSPORT_STARTED
        rejected = accountant.finalize(
            started.reservation_id, status="CONFIRMED_UNCHARGED",
            proof="proof-that-transport-never-started",
        )
        assert rejected.status is ReservationStatus.UNCERTAIN
        assert charged() == 4
        proven = charge()
        accountant.finalize(
            proven, status="CONFIRMED_UNCHARGED",
            proof="proof-that-transport-never-started",
        )
        # Five reservations were charged (4 above plus ``proven``); exactly
        # one proven refund returns capacity. The rejected refund above stays
        # charged, so four charges remain.
        assert charged() == 4
    finally:
        accountant.close()


def test_reported_remaining_tightens_never_loosens():
    accountant = _accountant(org=ORG_A)
    try:
        reservation = accountant.reserve(
            provider_id="whoisjson", capability="whois_lookup",
            organization_id=ORG_A, now=NOW,
        )
        accountant.finalize(reservation.reservation_id, status="SUCCESS",
                            provider_remaining=5)
        assert accountant.report()["providers"]["whoisjson"]["reported_remaining"] == 5
        second = accountant.reserve(
            provider_id="whoisjson", capability="whois_lookup",
            organization_id=ORG_A, now=NOW,
        )
        accountant.finalize(second.reservation_id, status="SUCCESS",
                            provider_remaining=50)
        report = accountant.report()
        assert report["providers"]["whoisjson"]["reported_remaining"] == 5
        assert report["providers"]["whoisjson"]["tightened"] is True
        third = accountant.reserve(
            provider_id="whoisjson", capability="whois_lookup",
            organization_id=ORG_A, now=NOW,
        )
        accountant.finalize(third.reservation_id, status="SUCCESS",
                            provider_remaining=-1)
        report = accountant.report()
        assert report["providers"]["whoisjson"]["reported_remaining"] == 0
        denied = accountant.reserve(
            provider_id="whoisjson", capability="whois_lookup",
            organization_id=ORG_A, now=NOW,
        )
        assert denied.allowed is False
        assert denied.reason_code == "provider_remaining_exhausted"
    finally:
        accountant.close()


def test_restart_persistence_and_quota_window_boundary():
    first = _accountant(QuotaConfig(whoisjson_minute_limit=1), org=ORG_A)
    try:
        boundary = NOW.replace(second=59)
        assert first.reserve(
            provider_id="whoisjson", capability="whois_lookup",
            organization_id=ORG_A, now=boundary,
        ).allowed is True
        assert first.reserve(
            provider_id="whoisjson", capability="whois_lookup",
            organization_id=ORG_A, now=boundary,
        ).allowed is False
    finally:
        first.close()
    restarted = _accountant(QuotaConfig(whoisjson_minute_limit=1), org=ORG_A)
    try:
        assert restarted.reserve(
            provider_id="whoisjson", capability="whois_lookup",
            organization_id=ORG_A,
            now=boundary + timedelta(seconds=1),
        ).allowed is True
        report = restarted.report()
        assert report["providers"]["whoisjson"]["minute"]["charged"] == 2
    finally:
        restarted.close()


def test_failed_transaction_rolls_back_reservation_and_counters():
    engine = create_engine(SYNC_URL)
    try:
        with pytest.raises(RuntimeError):
            with engine.begin() as conn:
                conn.execute(text(
                    "SELECT set_config('app.current_organization_id', :org, true)"
                ), {"org": str(ORG_A)})
                conn.execute(text(
                    "SELECT public.reserve_provider_accounting("
                    "'ipinfo_lite', 'ip_geolocation', :org, NULL, NULL, false, :now, '{}'::jsonb)"
                ), {"org": str(ORG_A), "now": NOW})
                raise RuntimeError("force rollback")
    finally:
        engine.dispose()
    accountant = _accountant(org=ORG_A)
    try:
        report = accountant.report()
        assert report["providers"]["ipinfo"]["day"]["attempted"] == 0
        assert report["reservations"] == []
    finally:
        accountant.close()


def test_cross_tenant_isolation_and_restricted_role():
    owner = _accountant(org=ORG_A)
    other = _accountant(org=ORG_B)
    try:
        reservation = owner.reserve(
            provider_id="whoisjson", capability="whois_lookup",
            organization_id=ORG_A, now=NOW,
        )
        assert reservation.allowed is True
        other_report = other.report()
        assert other_report["reservations"] == []
        assert str(reservation.reservation_id) not in str(other_report)
        denied = other.finalize(reservation.reservation_id, status="SUCCESS")
        assert denied.reason_code == "reservation_not_found_or_cross_tenant"
        engine = create_engine(SYNC_URL)
        try:
            with pytest.raises(DBAPIError):
                with engine.connect() as conn:
                    conn.execute(text("SELECT * FROM public.provider_reservations"))
        finally:
            engine.dispose()
    finally:
        owner.close()
        other.close()


def test_migration_downgrade_statements_are_reversible():
    source = (ROOT / "migrations" / "versions" / "0012_provider_accounting.py").read_text(
        encoding="utf-8"
    )
    assert "def downgrade()" in source
    assert "DROP FUNCTION IF EXISTS" in source
    assert 'op.drop_table("provider_reservations")' in source
