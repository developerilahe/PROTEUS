"""DIE-07C clean post-fix accounting revalidation against a disposable DB.

Every check uses committed production source only: unmodified migration 0012,
``core.provider_accounting`` and the real adapter reservation path.  There are
no SQL rewrites, timestamp wrappers, key-namespace helpers or patched functions.
All tests skip cleanly unless a verified disposable loopback PostgreSQL is
supplied through DIE07C_DATABASE_URL and DIE07C_SUPERUSER_DATABASE_URL.
"""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from core import provider_accounting as pa
from core.providers import ipinfo as ipinfo_mod

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("DIE07C_DATABASE_URL", "").strip()
SUPER_URL = os.environ.get("DIE07C_SUPERUSER_DATABASE_URL", "").strip()
MARKER_VALUE = "die07b-disposable-marker"


def _verify_disposable_db() -> bool:
    if not APP_URL or not SUPER_URL:
        return False
    try:
        pa.validate_database_url(APP_URL)
        app_url = make_url(APP_URL)
        super_url = make_url(SUPER_URL)
        if app_url.port in (5432, 55432) or (app_url.host or "").lower() not in (
            "127.0.0.1", "localhost", "::1"
        ):
            return False
        if super_url.host != app_url.host or super_url.database != app_url.database:
            return False
        with create_engine(APP_URL).begin() as conn:
            row = conn.execute(text(
                "SELECT current_user, current_database(), inet_server_port(), "
                "pg_is_in_recovery()"
            )).one()
            if row[0] != "proteus_app" or row[1] != "proteus" or row[3]:
                return False
        with create_engine(SUPER_URL).begin() as conn:
            marker = conn.execute(text(
                "SELECT environment, marker FROM public.proteus_disposable_marker"
            )).one()
            revision = conn.execute(text(
                "SELECT version_num FROM public.alembic_version"
            )).scalar_one()
            owner = conn.execute(text(
                "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p WHERE p.oid = "
                "to_regprocedure('public.reserve_provider_accounting(text, text, uuid, "
                "uuid, text, boolean, timestamptz, jsonb)')"
            )).scalar_one()
            if (
                (marker[0], marker[1]) != ("disposable-test", MARKER_VALUE)
                or revision != "0012_provider_accounting"
                or owner != "proteus_die07b_fn_owner"
            ):
                return False
        return True
    except Exception:
        return False


VERIFIED = _verify_disposable_db()
db_only = pytest.mark.skipif(
    not VERIFIED,
    reason="requires a db_safety-verified disposable PostgreSQL (DIE07C_* URLs)",
)


@pytest.fixture(autouse=True)
def _reset_disposable_ledger() -> None:
    """Give each test a fresh account ledger on the disposable DB only.

    This resets counters/reservations, never the migration, functions, grants
    or production code. A restart test still proves persistence across two
    independent accountant instances within its own test body.
    """
    if not VERIFIED:
        return
    with create_engine(SUPER_URL).begin() as conn:
        conn.execute(text(
            "TRUNCATE public.provider_reservations, "
            "public.provider_account_org_counters, "
            "public.provider_account_counters RESTART IDENTITY CASCADE"
        ))


def _fresh_org() -> str:
    return str(uuid.uuid4())


def _accountant(org_id: str, ceiling: int = 20) -> pa.ProviderAccountant:
    accountant = pa.ProviderAccountant(
        APP_URL,
        config=pa.QuotaConfig(
            ipinfo_minute_limit=ceiling,
            ipinfo_per_scan_cap=min(ceiling, 20),
        ),
    )
    accountant.set_organization_context(uuid.UUID(org_id))
    return accountant


def _delta(before: dict[str, Any], after: dict[str, Any]) -> dict[str, int]:
    left = ((before.get("providers") or {}).get("ipinfo") or {}).get("minute") or {}
    right = ((after.get("providers") or {}).get("ipinfo") or {}).get("minute") or {}
    return {
        key: int(right.get(key, 0)) - int(left.get(key, 0))
        for key in ("attempted", "charged", "succeeded", "uncertain", "cancelled")
    }


def test_clean_benchmark_has_no_compatibility_shims() -> None:
    source = (ROOT / "scripts/bench/die07c_benchmark.py").read_text(encoding="utf-8")
    assert "pa.text =" not in source
    assert "DurableAccountant" not in source
    assert 'replace(":limits::jsonb"' not in source
    assert "CAST(:limits AS jsonb))" in (ROOT / "core/provider_accounting.py").read_text(
        encoding="utf-8"
    )
    assert "shims" in source and "provider_accounting_text_monkeypatched" in source


@db_only
def test_migration_0012_owner_privileges_and_disposable_identity() -> None:
    with create_engine(SUPER_URL).begin() as conn:
        data_dir = conn.execute(text(
            "SELECT setting FROM pg_settings WHERE name = 'data_directory'"
        )).scalar_one()
        owner = conn.execute(text(
            "SELECT pg_get_userbyid(p.proowner) FROM pg_proc p WHERE p.oid = "
            "to_regprocedure('public.finalize_provider_accounting(uuid, text, integer, "
            "boolean, boolean, text)')"
        )).scalar_one()
        app_execute = conn.execute(text(
            "SELECT has_function_privilege('proteus_app', "
            "'public.reserve_provider_accounting(text, text, uuid, uuid, text, boolean, "
            "timestamptz, jsonb)', 'EXECUTE')"
        )).scalar_one()
        app_table_select = conn.execute(text(
            "SELECT has_table_privilege('proteus_app', "
            "'public.provider_reservations', 'SELECT')"
        )).scalar_one()
        in_recovery = conn.execute(text("SELECT pg_is_in_recovery()")).scalar_one()
    assert data_dir.startswith("/tmp/opencode-")
    assert owner == "proteus_die07b_fn_owner"
    assert bool(app_execute) and not bool(app_table_select) and not bool(in_recovery)


@db_only
def test_float_timestamp_reaches_accounting_as_datetime() -> None:
    org = _fresh_org()
    accountant = _accountant(org)
    try:
        now = time.time()
        reservation = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=org, investigation_id=str(uuid.uuid4()),
            request_key=f"ts-{uuid.uuid4()}", now=now,
        )
        assert isinstance(reservation.reserved_at, datetime)
        report = accountant.report(provider_id="ipinfo")
        stored = report["reservations"][0]["reserved_at"]
        assert datetime.fromisoformat(str(stored).replace("Z", "+00:00"))
    finally:
        accountant.close()


@db_only
def test_request_keys_are_namespaced_and_duplicates_are_zero_debit() -> None:
    org = _fresh_org()
    inv_a, inv_b = str(uuid.uuid4()), str(uuid.uuid4())
    key_a = f"{ipinfo_mod.PROVIDER_ID}|{org}|{inv_a}|9.9.9.9"
    key_b = f"{ipinfo_mod.PROVIDER_ID}|{org}|{inv_b}|9.9.9.9"
    accountant = _accountant(org)
    try:
        before = accountant.report(provider_id="ipinfo")
        first = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=org, investigation_id=inv_a, request_key=key_a,
        )
        duplicate = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=org, investigation_id=inv_a, request_key=key_a,
        )
        other_investigation = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=org, investigation_id=inv_b, request_key=key_b,
        )
        delta = _delta(before, accountant.report(provider_id="ipinfo"))
        assert delta["attempted"] == 3 and delta["charged"] == 2
        assert first.allowed and duplicate.allowed and other_investigation.allowed
        assert duplicate.reason_code == "duplicate_request"
    finally:
        accountant.close()
    with create_engine(SUPER_URL).begin() as conn:
        rows = conn.execute(text(
            "SELECT reservation_id::text, request_key_hash, debit, duplicate_of::text "
            "FROM public.provider_reservations WHERE reservation_id IN "
            "(CAST(:a AS uuid), CAST(:b AS uuid), CAST(:c AS uuid))"
        ), {
            "a": str(first.reservation_id), "b": str(duplicate.reservation_id),
            "c": str(other_investigation.reservation_id),
        }).all()
    by_id = {r[0]: r for r in rows}
    assert by_id[str(first.reservation_id)][1] == pa._key_digest(key_a)
    assert by_id[str(other_investigation.reservation_id)][1] == pa._key_digest(key_b)
    assert by_id[str(first.reservation_id)][1] != by_id[str(
        other_investigation.reservation_id
    )][1]
    assert by_id[str(duplicate.reservation_id)][1] is None
    assert by_id[str(duplicate.reservation_id)][2] == 0
    assert by_id[str(duplicate.reservation_id)][3] == str(first.reservation_id)
    assert by_id[str(other_investigation.reservation_id)][2] == 1


@db_only
def test_duplicate_requests_cannot_double_charge() -> None:
    org, inv = _fresh_org(), str(uuid.uuid4())
    accountant = _accountant(org)
    before = accountant.report(provider_id="ipinfo")
    transport_calls = {"count": 0}

    class CountingTransport:
        def request(self, request: Any) -> Any:
            transport_calls["count"] += 1
            return ipinfo_mod.TransportResponse(
                200,
                json.dumps({
                    "ip": request.ip, "asn": "AS64500", "country_code": "US",
                }).encode(),
            )

    try:
        adapters = [
            ipinfo_mod.IpinfoLiteAdapter(
                enabled=True, owner_authorization="owner-approved-controlled-test",
                transport=CountingTransport(), accountant=accountant,
                organization_id=org, investigation_id=inv, environment="experimental",
            )
            for _ in range(2)
        ]
        for index, adapter in enumerate(adapters):
            result = adapter.fetch("8.8.8.8", relevant=True, native_data_present=False)
            if index == 0:
                assert result.collected
            else:
                # DIE-07C fix: the duplicate zero-debit reservation suppresses
                # the second transport instead of producing duplicate evidence.
                assert not result.collected
                assert result.error_kind == "DUPLICATE_RESERVATION"
            adapter.close()
        delta = _delta(before, accountant.report(provider_id="ipinfo"))
    finally:
        accountant.close()
    assert delta["charged"] == 1
    assert transport_calls["count"] == 1


@db_only
def test_cross_instance_duplicate_request_does_not_double_transport() -> None:
    org, inv = _fresh_org(), str(uuid.uuid4())
    accountant = _accountant(org)
    calls = {"count": 0}

    class CountingTransport:
        def request(self, request: Any) -> Any:
            calls["count"] += 1
            return ipinfo_mod.TransportResponse(
                200, json.dumps({"ip": request.ip, "asn": "AS64500"}).encode()
            )

    try:
        for _ in range(2):
            adapter = ipinfo_mod.IpinfoLiteAdapter(
                enabled=True, owner_authorization="owner-approved-controlled-test",
                transport=CountingTransport(), accountant=accountant,
                organization_id=org, investigation_id=inv, environment="experimental",
            )
            adapter.fetch("1.1.1.1", relevant=True, native_data_present=False)
            adapter.close()
    finally:
        accountant.close()
    assert calls["count"] == 1


@db_only
def test_concurrent_investigations_respect_global_quota() -> None:
    org = _fresh_org()
    before = _accountant(org).report(provider_id="ipinfo")
    barrier = threading.Barrier(4)
    outcomes: list[bool] = []

    def worker(index: int) -> None:
        accountant = _accountant(org, ceiling=3)
        try:
            barrier.wait(timeout=10)
            reservation = accountant.reserve(
                provider_id="ipinfo_lite", capability="ip_geolocation",
                organization_id=org, investigation_id=str(uuid.uuid4()),
                request_key=f"conc-{index}-{uuid.uuid4()}",
            )
            outcomes.append(bool(reservation.allowed))
        except pa.ProviderAccountingError as exc:
            outcomes.append(False)
            assert "IntegrityError" not in str(exc)
        finally:
            accountant.close()

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(worker, range(4)))
    after = _accountant(org).report(provider_id="ipinfo")
    delta = _delta(before, after)
    assert delta["charged"] == 3
    assert sum(outcomes) == 3
    assert delta["attempted"] == 4


@db_only
def test_cancelled_and_uncertain_requests_stay_charged() -> None:
    org = _fresh_org()
    accountant = _accountant(org)
    before = accountant.report(provider_id="ipinfo")
    try:
        cancelled = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=org, investigation_id=str(uuid.uuid4()),
            request_key=f"cancel-{uuid.uuid4()}",
        )
        uncertain = accountant.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=org, investigation_id=str(uuid.uuid4()),
            request_key=f"uncertain-{uuid.uuid4()}",
        )
        accountant.finalize(cancelled.reservation_id, status="CANCELLED")
        accountant.finalize(uncertain.reservation_id, status="UNCERTAIN", uncertainty=True)
        refused_refund = accountant.finalize(
            uncertain.reservation_id, status="CONFIRMED_UNCHARGED",
            transport_started=True, proof="a" * 64,
        )
        delta = _delta(before, accountant.report(provider_id="ipinfo"))
    finally:
        accountant.close()
    assert delta["charged"] == 2
    assert delta["cancelled"] == 1 and delta["uncertain"] == 1
    assert refused_refund.status.value == "UNCERTAIN"


@db_only
def test_restart_does_not_reset_usage() -> None:
    org = _fresh_org()
    first = _accountant(org, ceiling=1)
    try:
        before = first.report(provider_id="ipinfo")
        reservation = first.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=org, investigation_id=str(uuid.uuid4()),
            request_key=f"restart-{uuid.uuid4()}",
        )
        first.finalize(reservation.reservation_id, status="SUCCESS")
    finally:
        first.close()
    second = _accountant(org, ceiling=1)
    try:
        delta = _delta(before, second.report(provider_id="ipinfo"))
        denied = second.reserve(
            provider_id="ipinfo_lite", capability="ip_geolocation",
            organization_id=org, investigation_id=str(uuid.uuid4()),
            request_key=f"restart-{uuid.uuid4()}",
        )
    finally:
        second.close()
    assert delta["charged"] == 1
    assert not denied.allowed and denied.reason_code == "minute_limit_exhausted"


@db_only
def test_database_failure_prevents_external_transport() -> None:
    org = _fresh_org()
    url = make_url(APP_URL)
    query = dict(url.query)
    query["connect_timeout"] = "1"
    bad_url = url.set(port=(url.port or 55434) + 9, query=query).render_as_string(
        hide_password=False
    )
    accountant = pa.ProviderAccountant(bad_url)
    accountant.set_organization_context(uuid.UUID(org))
    calls = {"count": 0}

    class CountingTransport:
        def request(self, request: Any) -> Any:
            calls["count"] += 1
            raise AssertionError("transport must not start when accounting failed")

    adapter = ipinfo_mod.IpinfoLiteAdapter(
        enabled=True, owner_authorization="owner-approved-controlled-test",
        transport=CountingTransport(), accountant=accountant,
        organization_id=org, environment="experimental",
    )
    try:
        with pytest.raises(Exception):
            adapter.fetch("8.8.8.8", relevant=True, native_data_present=False)
    finally:
        adapter.close()
        accountant.close()
    assert calls["count"] == 0
