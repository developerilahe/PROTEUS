"""Offline DIE-07B provider accounting tests (no database, no provider calls)."""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from core import provider_accounting as pa

ROOT = Path(__file__).resolve().parents[1]
APP_URL = "postgresql+psycopg2://proteus_app:test-only@127.0.0.1:55436/proteus"
RESERVED_AT = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
ORG = uuid.UUID("11111111-1111-4111-8111-111111111111")
INVESTIGATION = uuid.UUID("22222222-2222-4222-8222-222222222222")
RESERVATION = uuid.UUID("33333333-3333-4333-8333-333333333333")


def _payload(**overrides):
    data = {
        "reservation_id": str(RESERVATION),
        "provider_id": "whoisjson",
        "capability": "whois_lookup",
        "organization_id": str(ORG),
        "investigation_id": str(INVESTIGATION),
        "status": "RESERVED",
        "reserved_at": RESERVED_AT.isoformat(),
        "reason_code": "reserved",
        "allowed": True,
    }
    data.update(overrides)
    return data


class _Result:
    def __init__(self, payload):
        self.payload = payload

    def scalar_one(self):
        return self.payload


class _Connection:
    def __init__(self, engine):
        self.engine = engine

    def execute(self, statement, params=None):
        self.engine.calls.append((str(statement), dict(params or {})))
        if str(statement).startswith("SELECT set_config"):
            return _Result(None)
        payload = (
            self.engine.payloads.pop(0)
            if self.engine.payloads else self.engine.default_payload
        )
        return _Result(payload)


class _Transaction:
    def __init__(self, connection):
        self.connection = connection

    def __enter__(self):
        return self.connection

    def __exit__(self, *exc_info):
        return False


class _Engine:
    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.default_payload = _payload()
        self.calls: list[tuple[str, dict]] = []
        self.disposed = False

    def begin(self):
        return _Transaction(_Connection(self))

    def dispose(self):
        self.disposed = True


@pytest.fixture
def engine(monkeypatch):
    instance = _Engine([])

    def factory(url, **kwargs):
        instance.url = url
        instance.kwargs = kwargs
        return instance

    monkeypatch.setattr(pa, "create_engine", factory)
    return instance


@pytest.fixture
def accountant(engine, monkeypatch):
    for name in list(os.environ):
        if name.startswith("NEON_"):
            monkeypatch.delenv(name, raising=False)
    return pa.ProviderAccountant(APP_URL)


def test_public_api_names_are_exact():
    assert [member.value for member in pa.ReservationStatus] == [
        "RESERVED", "TRANSPORT_STARTED", "SUCCESS", "FAILED_UNCHARGED",
        "UNCERTAIN", "CANCELLED", "CONFIRMED_UNCHARGED",
    ]
    assert pa.ReservationStatus("UNCERTAIN") is pa.ReservationStatus.UNCERTAIN
    fields = list(pa.Reservation.__dataclass_fields__)
    assert fields == [
        "reservation_id", "provider_id", "capability", "organization_id",
        "investigation_id", "status", "reserved_at", "reason_code", "allowed",
    ]
    for name in ("reserve", "finalize", "report", "close", "set_organization_context"):
        assert callable(getattr(pa.ProviderAccountant, name))


def test_quota_defaults_are_conservative_and_tightenable():
    config = pa.QuotaConfig()
    assert config.whoisjson_minute_limit == 20
    assert config.whoisjson_monthly_limit == 1000
    assert config.ipinfo_minute_limit == 60
    assert config.ipinfo_daily_limit is None
    assert config.ipinfo_per_scan_cap == 20
    whois = config.limits_for("whoisjson")
    ipinfo = config.limits_for("ipinfo_lite")
    assert whois["minute"] == 20 and whois["monthly"] == 1000
    assert ipinfo["minute"] == 60 and "daily" not in ipinfo
    tightened = pa.QuotaConfig(whoisjson_minute_limit=5, ipinfo_daily_limit=500,
                               organization_fairness_cap=3)
    assert tightened.limits_for("whoisjson")["minute"] == 5
    assert tightened.limits_for("ipinfo")["daily"] == 500
    assert tightened.limits_for("ipinfo")["org_fairness"] == 3
    with pytest.raises(pa.ProviderAccountingError):
        pa.QuotaConfig(whoisjson_minute_limit=100)
    with pytest.raises(pa.ProviderAccountingError):
        config.limits_for("unapproved-provider")


@pytest.mark.parametrize("url,reason", [
    ("postgresql+asyncpg://proteus_app:pw@127.0.0.1:55436/proteus", "async_or_unsupported_driver_rejected"),
    ("postgresql+psycopg2://proteus_app:pw@db.example.com/proteus", "external_database_host_rejected"),
    ("postgresql+psycopg2://proteus_app:pw@ep-x.neon.tech/proteus", "shared_neon_endpoint_rejected"),
    ("postgresql+psycopg2://proteus_app:pw@127.0.0.1:5432/proteus", "non_disposable_port_rejected"),
    ("postgresql+psycopg2://proteus_app:pw@127.0.0.1:55436/other", "unexpected_database_name"),
    ("postgresql+psycopg2://proteus_owner:pw@127.0.0.1:55436/proteus", "unexpected_database_role"),
    ("not-a-url", "malformed_database_url"),
])
def test_database_url_validation_fails_closed(accountant, monkeypatch, url, reason):
    with pytest.raises(pa.ProviderAccountingError) as exc:
        pa.validate_database_url(url)
    assert str(exc.value) == reason


def test_neon_environment_is_rejected(accountant, monkeypatch):
    monkeypatch.setenv("NEON_API_KEY", "napi-shared-value")
    with pytest.raises(pa.ProviderAccountingError) as exc:
        pa.validate_database_url(APP_URL)
    assert str(exc.value) == "external_neon_configuration_present"


def test_reserve_uses_atomic_definer_and_hashes_request_key(engine, accountant):
    engine.payloads = [_payload()]
    result = accountant.reserve(
        provider_id="whoisjson", capability="whois_lookup",
        organization_id=ORG, investigation_id=INVESTIGATION,
        request_key="idempotency-secret-abc", now=RESERVED_AT,
    )
    assert result.reservation_id == RESERVATION
    assert result.status is pa.ReservationStatus.RESERVED
    assert result.organization_id == ORG
    assert result.allowed is True
    statement, params = engine.calls[-1]
    assert "public.reserve_provider_accounting" in statement
    assert params["key_hash"] == pa._key_digest("idempotency-secret-abc")
    assert "idempotency-secret-abc" not in repr(engine.calls)
    assert params["organization"] == str(ORG)
    assert json.loads(params["limits"])["minute"] == 20
    assert "set_config" in engine.calls[-2][0]


def test_cache_hit_is_recorded_without_debit(engine, accountant):
    engine.payloads = [_payload(reason_code="cache_hit", reserved_at=RESERVED_AT.isoformat())]
    result = accountant.reserve(
        provider_id="ipinfo_lite", capability="ip_geolocation", cache_hit=True,
    )
    assert result.reason_code == "cache_hit"
    assert engine.calls[-1][1]["cache_hit"] is True
    assert engine.calls[-1][1]["provider"] == "ipinfo"


def test_finalize_uncertainty_overrides_and_proof_is_digested(engine, accountant):
    accountant.set_organization_context(ORG)
    engine.payloads = [_payload(status="UNCERTAIN", reason_code="unknown_outcome_charged")]
    result = accountant.finalize(
        RESERVATION, status=pa.ReservationStatus.SUCCESS,
        provider_remaining=17, uncertainty=True,
        proof="transport-never-started-proof",
    )
    assert result.status is pa.ReservationStatus.UNCERTAIN
    statement, params = engine.calls[-1]
    assert "public.finalize_provider_accounting" in statement
    assert params["status"] == "UNCERTAIN"
    assert params["proof"] == pa._digest("transport-never-started-proof")
    assert "transport-never-started-proof" not in repr(engine.calls)
    assert params["remaining"] == 17


def test_finalize_rejects_unknown_status_without_database_call(engine, accountant):
    with pytest.raises(pa.ProviderAccountingError, match="invalid_finalize_status"):
        accountant.finalize(RESERVATION, status="PAID")
    assert engine.calls == []


def test_report_scopes_to_bound_tenant(engine, accountant):
    accountant.set_organization_context(ORG)
    engine.payloads = [{"schema_version": 1, "organization_id": str(ORG),
                        "providers": {}, "reservations": []}]
    result = accountant.report(provider_id="whoisjson")
    assert result["organization_id"] == str(ORG)
    statement, params = engine.calls[-1]
    assert "public.provider_accounting_report" in statement
    assert params["organization"] == str(ORG)
    assert params["provider"] == "whoisjson"


def test_report_raises_on_cross_tenant_denial(engine, accountant):
    engine.payloads = [{"error": "cross_tenant_access_denied"}]
    with pytest.raises(pa.ProviderAccountingError, match="cross_tenant_access_denied"):
        accountant.report()


def test_close_disposes_engine(engine, accountant):
    accountant.close()
    assert engine.disposed is True


def test_migration_is_additive_indexed_and_hardened():
    source = (ROOT / "migrations" / "versions" / "0012_provider_accounting.py").read_text(
        encoding="utf-8"
    )
    assert 'down_revision = "0011_domain_ownership"' in source
    assert source.count("SECURITY DEFINER") >= 3
    assert source.count("SET search_path = pg_catalog, public") == 3
    assert "REVOKE ALL ON FUNCTION" in source
    assert "GRANT EXECUTE ON FUNCTION" in source
    assert "FORCE ROW LEVEL SECURITY" in source
    assert ">= 0" in source
    assert "uq_provider_reservations_request_key" in source
    assert "refund_rejected_unproven" in source
    assert "CONFIRMED_UNCHARGED" in source
    assert "ON CONFLICT (provider_id, window_kind, window_start) DO UPDATE" in source
