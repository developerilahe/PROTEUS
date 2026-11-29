"""DIE-07C WhoisJSON application path (controlled transports only).

Exercises the real app wiring and service functions: app._build_progressive_resolver
-> DynamicResolver.resolve -> policy/quota-gated WhoisJsonFallbackEnricher ->
durable reservation seam -> controlled transport -> normalized registration ->
evidence observations / facts -> downstream persistence decision.

No live provider/DNS/RDAP/TLS request, no Neon, no scoring change and no secret
read. Database-backed end-to-end cases skip cleanly unless a db_safety-verified
disposable PostgreSQL is configured.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

import app as app_module
import auth.rate_limit as auth_rate_limit
import tenancy.rate_limit as tenancy_rate_limit
import tests.conftest as root_conftest
from auth.service import create_user
from core import resolver as resolver_mod
from core import providers as provider_pkg
from core.enrichment.cache import EnrichmentCache
from core.enrichment.models import (
    DnsEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.intelligence.adapters import observations_from_enrichment
from core.progressive import BudgetLedger, CollectionEligibility, ProgressiveConfig, ProgressivePolicy
from core.providers import orchestration as orchestration_mod
from core.providers import whoisjson as wj_mod
from core.providers.enforcement import (
    DownstreamOperation,
    RuntimeMode,
    enforce_evidence_operation,
)
from core.providers.policy import ProviderPolicyRegistry

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://testserver"
PASSWORD = "correct horse battery staple"
OWNER = "owner-approved-controlled-die07c"
NOW = "2026-11-29T00:00:00+00:00"
NOW_DT = datetime(2026, 11, 29, tzinfo=timezone.utc)
DB_PORT = int(os.environ.get("DIE07C_DISPOSABLE_DB_PORT", "55434"))
# Created at import time, before the socket guard is installed, so asyncio's
# loopback self-pipe never needs a real network connection during a test.
_TEST_LOOP = asyncio.new_event_loop()

WHOIS_PAYLOAD = {
    "name": "acmecorp-login.example",
    "registered": True,
    "status": ["clientTransferProhibited"],
    "nameserver": ["a.iana-servers.net.", "b.iana-servers.net."],
    "created": "1995-08-14 04:00:00",
    "changed": "2024-08-14 04:00:00",
    "expires": "2026-08-13 04:00:00",
    "registrar": {"id": "376", "name": "IANA"},
    "dnssec": "unsigned",
    "whoisserver": "whois.iana.org",
}


# ---------------------------------------------------------------------------
# Controlled primitives (no socket is opened anywhere in this module)
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def no_live_network(monkeypatch):
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    allowed_hosts = {"127.0.0.1", "localhost", "::1"}

    def guarded(self, address, *args, **kwargs):
        host = address[0] if isinstance(address, tuple) else address
        port = address[1] if isinstance(address, tuple) and len(address) > 1 else None
        if host in allowed_hosts and port == DB_PORT:
            return original_connect(self, address, *args, **kwargs)
        pytest.fail(f"live network is prohibited; blocked host port={port!r}")

    def guarded_ex(self, address, *args, **kwargs):
        host = address[0] if isinstance(address, tuple) else address
        port = address[1] if isinstance(address, tuple) and len(address) > 1 else None
        if host in allowed_hosts and port == DB_PORT:
            return original_connect_ex(self, address, *args, **kwargs)
        pytest.fail(f"live network is prohibited; blocked host port={port!r}")

    monkeypatch.setattr(socket.socket, "connect", guarded)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_ex)
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *a, **k: pytest.fail("live HTTP call attempted")
    )


class ControlledDns:
    def __call__(self, hostname, *args, **kwargs):
        return DnsEnrichment(
            a=LookupResult(
                LookupStatus.FOUND, data=("8.8.8.8",),
                source="System DNS", checked_at=NOW,
            )
        )


class ControlledRdap:
    def __init__(self) -> None:
        self.mode = "fail"
        self.calls: list[str] = []

    def __call__(self, domain, *args, **kwargs):
        self.calls.append(domain)
        if self.mode == "fail":
            return LookupResult(
                LookupStatus.LOOKUP_FAILED, source="RDAP:controlled",
                checked_at=NOW, detail="HTTP_STATUS",
            )
        if self.mode == "missing":
            return LookupResult(
                LookupStatus.FOUND,
                data=Registration(registration_date="2026-01-01"),
                source="RDAP:controlled", checked_at=NOW,
            )
        if self.mode == "conflict":
            return LookupResult(
                LookupStatus.FOUND,
                data=Registration(
                    registrar="Native Registrar", registration_date="2026-01-01",
                    domain_statuses=("clientHold",), nameservers=("ns.native.example",),
                ),
                source="RDAP:controlled", checked_at=NOW,
            )
        return LookupResult(
            LookupStatus.FOUND,
            data=Registration(
                registrar="Native Registrar", registration_date="2026-01-01",
                expiration_date="2027-01-01",
                domain_statuses=("clientTransferProhibited",),
                nameservers=("ns.native.example",),
            ),
            source="RDAP:controlled", checked_at=NOW,
        )


class ControlledTransport:
    def __init__(self, events: list, *, fail: bool = False) -> None:
        self.events = events
        self.fail = fail
        self.calls: list[dict] = []

    def request(self, request):
        self.calls.append(request.safe_dict())
        self.events.append("transport")
        if self.fail:
            raise TimeoutError("controlled provider timeout")
        return wj_mod.TransportResponse(
            200,
            json.dumps(
                dict(WHOIS_PAYLOAD, name=dict(request.params).get("domain") or WHOIS_PAYLOAD["name"]),
                sort_keys=True,
            ).encode("utf-8"),
            {"Remaining-Requests": "999"},
        )


class ControlledAccountant:
    """Records reservation ordering and forwards tenant attribution."""

    def __init__(self, events: list, *, denied: bool = False) -> None:
        self.events = events
        self.denied = denied
        self.reservations: list[dict] = []
        self.finalized: list[str] = []

    def reserve(self, **kwargs):
        record = {
            "provider_id": kwargs.get("provider_id"),
            "capability": kwargs.get("capability"),
            "organization_id": kwargs.get("organization_id"),
            "investigation_id": kwargs.get("investigation_id"),
            "request_key": kwargs.get("request_key"),
        }
        self.reservations.append(record)
        self.events.append("reserve")
        allowed = not self.denied
        return SimpleNamespace(
            reservation_id=f"wj-controlled-{len(self.reservations)}",
            allowed=allowed,
            reason_code="RESERVED" if allowed else "QUOTA_EXHAUSTED",
        )

    def finalize(self, reservation_id, **kwargs):
        status = kwargs.get("status")
        self.finalized.append(str(getattr(status, "value", status)))
        self.events.append("finalize")
        return SimpleNamespace(reservation_id=reservation_id, status=status)

    def report(self, **kwargs):
        return {
            "durable": True, "provider_id": kwargs.get("provider_id", "whoisjson"),
            "reservations": len(self.reservations), "finalized": list(self.finalized),
        }

    def close(self):
        return None


class StubLimiter:
    async def allow(self, db, key: str) -> bool:
        return True


# ---------------------------------------------------------------------------
# Real app/service path (runs without a database)
# ---------------------------------------------------------------------------

@pytest.fixture
def controlled(monkeypatch):
    monkeypatch.setattr(
        orchestration_mod, "load_whoisjson_key",
        lambda **kwargs: wj_mod.Secret("controlled-test-key-not-real"),
    )
    events: list[str] = []
    dns = ControlledDns()
    rdap = ControlledRdap()
    transport = ControlledTransport(events)
    accountant = ControlledAccountant(events)
    monkeypatch.setattr(resolver_mod, "lookup_dns", dns)
    monkeypatch.setattr(resolver_mod, "lookup_rdap", rdap)
    monkeypatch.setattr(resolver_mod, "lookup_certificates", lambda *a, **k: LookupResult(
        LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW))
    monkeypatch.setattr(resolver_mod, "lookup_reputation", lambda *a, **k: LookupResult(
        LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW))
    monkeypatch.setattr(resolver_mod, "lookup_ip", lambda ip, *a, **k: IpInfrastructure(
        ip,
        registration=LookupResult(
            LookupStatus.FOUND,
            data=NetworkRegistration(name="CTRL", handle="NET-CTRL", country_code="US"),
            source="RDAP:arin", checked_at=NOW,
        ),
        ptr=LookupResult(LookupStatus.FOUND, data=("controlled.example",),
                         source="PTR", checked_at=NOW),
    ))
    config = ProgressiveConfig(
        progressive_native=False, extended_dns=False, native_tls=False,
        ipinfo=False, whoisjson_whois=True,
        owner_authorization=OWNER, environment="experimental",
        quota_available=lambda: True, now_fn=lambda: NOW_DT,
    )
    monkeypatch.setattr(app_module.app.state, "progressive_config", config, raising=False)
    monkeypatch.setattr(app_module.app.state, "progressive_policy", ProgressivePolicy(), raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_transport", transport, raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_accountant", accountant, raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_database_url", None, raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_request_ceiling", None, raising=False)
    return SimpleNamespace(
        dns=dns, rdap=rdap, transport=transport, accountant=accountant, events=events
    )


def _resolve(controlled, *, domain="acmecorp-login.example", org="org-a", investigation="inv-1"):
    resolver = app_module._build_progressive_resolver(
        online=True, cache=EnrichmentCache(),
        eligibility=CollectionEligibility(candidate_eligible=True),
        budget=BudgetLedger(), organization_id=org, investigation_id=investigation,
    )
    return resolver.resolve(domain, domain)


def test_authenticated_service_path_rdap_failure_fallback_and_reservation(controlled):
    facts, enrichment = _resolve(controlled)
    assert controlled.rdap.calls, "native RDAP was not attempted"
    assert controlled.rdap.calls[0].endswith("example")
    assert "PROVIDER_WHOISJSON_WHOIS" in enrichment.collection_decision.executed
    assert len(controlled.transport.calls) == 1
    assert controlled.transport.calls[0]["endpoint"] == "whois"
    # Reservation precedes transport; terminal finalize follows it.
    assert controlled.events == ["reserve", "transport", "finalize"]
    evidence = enrichment.whoisjson_evidence
    assert evidence is not None
    assert evidence["source_id"] == "whoisjson:whois"
    assert evidence["collection_outcome"] == "success"
    assert evidence["is_admissible"] is True
    assert "WhoisJSON" in evidence["license_reference"]
    assert evidence["observed_at_status"] == "UTC_UNVERIFIED"
    assert evidence["fields"]["registrar"]["name"] == "IANA"
    # Normalized registration evidence, never an overwrite of native data.
    assert enrichment.rdap.status is LookupStatus.FOUND
    assert "whoisjson:whois" in enrichment.rdap.source
    assert enrichment.rdap.data.registrar == "IANA"
    assert enrichment.rdap.data.expiration_date == "2026-08-13 04:00:00"
    assert enrichment.native_rdap_outcome is None
    assert facts.registrar == "IANA"
    assert facts.source == "LIVE PUBLIC"


def test_successful_rdap_does_not_trigger_fallback(controlled):
    controlled.rdap.mode = "complete"
    _facts, enrichment = _resolve(controlled)
    assert controlled.transport.calls == []
    assert enrichment.whoisjson_evidence is None
    assert enrichment.rdap.source == "RDAP:controlled"
    assert enrichment.rdap.data.registrar == "Native Registrar"


def test_policy_denial_blocks_transport(controlled, monkeypatch):
    monkeypatch.setattr(
        wj_mod, "_PolicyRegistry", lambda: ProviderPolicyRegistry([])
    )
    _facts, enrichment = _resolve(controlled)
    assert controlled.transport.calls == []
    assert enrichment.whoisjson_evidence is None
    assert any(
        code.startswith("WHOISJSON_FALLBACK_") for code in enrichment.collection_decision.unavailable
    )


def test_durable_quota_exhaustion_blocks_transport(controlled):
    controlled.accountant.denied = True
    _facts, enrichment = _resolve(controlled)
    assert controlled.transport.calls == []
    assert len(controlled.accountant.reservations) == 1
    assert enrichment.whoisjson_evidence is None
    assert "WHOISJSON_FALLBACK_BLOCKED_QUOTA" in enrichment.collection_decision.unavailable


def test_provider_timeout_is_contained_and_charged_uncertain(controlled):
    controlled.transport.fail = True
    facts, enrichment = _resolve(controlled)
    assert len(controlled.transport.calls) == 1
    assert enrichment.whoisjson_evidence is None
    assert enrichment.rdap.status is LookupStatus.LOOKUP_FAILED
    assert facts is not None
    assert "WHOISJSON_FALLBACK_FAILURE" in enrichment.collection_decision.unavailable
    assert "UNCERTAIN" in controlled.accountant.finalized


def test_conflict_preserves_native_registrar_and_records_reason(controlled):
    controlled.rdap.mode = "conflict"
    facts, enrichment = _resolve(controlled)
    merge = enrichment.whoisjson_registration_merge
    assert merge is not None
    assert merge["native_preserved"] is True
    assert any(
        item["field"] == "registrar" and item["resolution"] == "PRESERVED_BOTH"
        for item in merge["conflicts"]
    )
    assert enrichment.rdap.data.registrar == "Native Registrar"
    assert facts.registrar == "Native Registrar"
    assert "WHOISJSON_CONFLICT_REGISTRAR" in enrichment.collection_decision.reason_codes


def test_missing_important_field_triggers_fallback(controlled):
    controlled.rdap.mode = "missing"
    _facts, enrichment = _resolve(controlled)
    assert len(controlled.transport.calls) == 1
    assert enrichment.whoisjson_evidence is not None
    assert enrichment.rdap.data.registrar == "IANA"


def test_tenant_isolation_attribution_and_permitted_persistence(controlled):
    _, enrichment = _resolve(controlled, org="org-a", investigation="inv-a")
    _, other = _resolve(controlled, org="org-b", investigation="inv-b")
    reservations = controlled.accountant.reservations
    assert len(reservations) == 2
    assert reservations[0]["organization_id"] == "org-a"
    assert reservations[1]["organization_id"] == "org-b"
    assert reservations[0]["investigation_id"] == "inv-a"
    assert reservations[1]["investigation_id"] == "inv-b"
    assert reservations[0]["request_key"] != reservations[1]["request_key"]
    assert "whoisjson" in reservations[0]["request_key"]

    evidence = enrichment.whoisjson_evidence
    assert evidence["source_id"] == "whoisjson:whois"
    assert evidence["provenance"] == "PROVIDER_REPORTED"
    assert evidence["contains_secret"] is False
    assert "controlled-test-key-not-real" not in json.dumps(evidence)
    observations = observations_from_enrichment(
        "acmecorp-login.example", enrichment=enrichment,
        facts=_live_facts(enrichment), scan_started_at=NOW,
    )
    registration = [
        o for o in observations
        if o.evidence_type.value.upper() == "RDAP_REGISTRATION"
    ]
    assert registration and all(
        o.provider_id == "whoisjson" and "whoisjson:whois" in o.upstream_source
        for o in registration
    )
    # Map the adapter capability label onto the policy registry capability;
    # attribution/licence still come from the real normalized evidence.
    record = {**evidence, "capability": provider_pkg.Capability.WHOIS_LOOKUP.value}
    for operation in (
        DownstreamOperation.POSTGRES_PERSISTENCE,
        DownstreamOperation.CUSTOMER_DISPLAY,
    ):
        assert enforce_evidence_operation(
            record, operation, runtime_mode=RuntimeMode.CONTROLLED_TEST
        ).allow is True
    assert enforce_evidence_operation(
        record, DownstreamOperation.EXTERNAL_AI,
        runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION,
    ).allow is False


def test_url_inspection_service_path_uses_whoisjson_fallback(controlled):
    """URL inspection shares the app's resolver/fallback/policy/budget seam."""
    import core.url_risk as url_risk_mod

    resolver = app_module._build_progressive_resolver(
        online=True, cache=EnrichmentCache(),
        eligibility=CollectionEligibility(candidate_eligible=True),
        budget=BudgetLedger(), organization_id="org-url", investigation_id=None,
    )
    evaluation = _TEST_LOOP.run_until_complete(url_risk_mod.evaluate_url_risk(
        "https://acmecorp-login.example.com/signin", "acmecorp.example",
        resolver=resolver,
    ))
    assert evaluation.hostname == "acmecorp-login.example.com"
    assert len(controlled.transport.calls) == 1
    assert controlled.transport.calls[0]["endpoint"] == "whois"
    assert evaluation.registration.registrar == "IANA"
    assert evaluation.registration.expiration_date == "2026-08-13 04:00:00"
    assert controlled.accountant.reservations[0]["organization_id"] == "org-url"
    assert controlled.accountant.reservations[0]["investigation_id"] is None


def _live_facts(enrichment):
    from core.resolver import _live_facts as real_live_facts

    return real_live_facts(enrichment)


# ---------------------------------------------------------------------------
# Full authenticated app + verified disposable PostgreSQL (skips cleanly)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def verified_db():
    if getattr(root_conftest, "VALIDATION_MODE", "A") != "B":
        pytest.skip("requires a db_safety-verified disposable PostgreSQL (mode B)")
    required = ("PROTEUS_TEST_DATABASE_URL", "PROTEUS_TEST_MIGRATION_DATABASE_URL")
    if any(not os.environ.get(name, "").strip() for name in required):
        pytest.skip("disposable PostgreSQL URLs are not configured")
    return True


@pytest.fixture(scope="module")
def tenant(verified_db):
    app_url = os.environ["PROTEUS_TEST_DATABASE_URL"]
    migration_url = os.environ["PROTEUS_TEST_MIGRATION_DATABASE_URL"]
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("PROTEUS_ENV", "test")
        mp.setenv("PROTEUS_DATABASE_URL", app_url)
        mp.setenv("PROTEUS_MIGRATION_DATABASE_URL", migration_url)
        mp.setenv("PROTEUS_ALLOWED_ORIGINS", ORIGIN)
        mp.setenv("PROTEUS_PUBLIC_BASE_URL", ORIGIN)
        mp.setenv("PROTEUS_MAILER", "unconfigured")
        mp.setenv("PROTEUS_DB_SSLMODE", "disable")
        mp.setenv("PROTEUS_PROVIDER_ACCOUNTING_SECRET", "die07c-test-only-secret")
        mp.setenv("WHOISJSON_API_KEY", "controlled-test-key-not-real")

        app_module.SCAN_CREATE_LIMITER = StubLimiter()
        app_module.URL_RISK_LIMITER = StubLimiter()
        for name in ("LOGIN_ACCOUNT", "LOGIN_IP", "RESET_REQUEST", "RESET_CONFIRM"):
            if hasattr(auth_rate_limit, name):
                setattr(auth_rate_limit, name, StubLimiter())
        for name in ("ORGANIZATION_CREATE", "INVITATION_CREATE", "INVITATION_ACCEPT"):
            if hasattr(tenancy_rate_limit, name):
                setattr(tenancy_rate_limit, name, StubLimiter())

        with TestClient(app_module.app, raise_server_exceptions=False) as client:
            suffix = uuid.uuid4().hex[:12]

            async def bootstrap(email: str) -> str:
                async with app_module.app.state.db.session() as db:
                    user = await create_user(db, email=email, password=PASSWORD)
                    await db.commit()
                    return str(user.id)

            owner_email = f"die07c-owner-{suffix}@example.com"
            foreign_email = f"die07c-foreign-{suffix}@example.com"
            owner_id = client.portal.call(bootstrap, owner_email)
            foreign_id = client.portal.call(bootstrap, foreign_email)

            def login(email: str) -> str:
                response = client.post(
                    "/api/auth/login", json={"email": email, "password": PASSWORD},
                    headers={"Origin": ORIGIN},
                )
                assert response.status_code == 200, response.text
                return response.json()["csrf_token"]

            owner_csrf = login(owner_email)
            client.headers.update({"Origin": ORIGIN, "X-CSRF-Token": owner_csrf})
            org = next(
                item for item in client.get("/api/organizations").json()
                if item["kind"] == "personal"
            )
            client.headers["X-Organization-Id"] = org["id"]
            with pytest.MonkeyPatch.context() as local:
                local.setattr(client, "headers", dict(client.headers))
                client.headers.pop("X-Organization-Id", None)
                client.headers["X-CSRF-Token"] = login(foreign_email)
                foreign_org = next(
                    item for item in client.get("/api/organizations").json()
                    if item["kind"] == "personal"
                )
            client.headers["X-CSRF-Token"] = login(owner_email)
            client.headers["X-Organization-Id"] = org["id"]
            yield SimpleNamespace(
                client=client, owner_id=owner_id, foreign_id=foreign_id,
                owner_email=owner_email, foreign_email=foreign_email,
                org_id=org["id"], foreign_org_id=foreign_org["id"],
                app_url=app_url, migration_url=migration_url,
            )


@pytest.fixture
def durable_controlled(monkeypatch, tenant):
    """Real durable accountant + controlled WHOIS transport through the app."""
    config = ProgressiveConfig(
        whoisjson_whois=True, owner_authorization=OWNER,
        environment="experimental", quota_available=lambda: True,
        now_fn=lambda: NOW_DT,
    )
    monkeypatch.setattr(app_module.app.state, "progressive_config", config, raising=False)
    monkeypatch.setattr(app_module.app.state, "progressive_policy", ProgressivePolicy(), raising=False)
    monkeypatch.setattr(resolver_mod, "lookup_dns", ControlledDns())
    monkeypatch.setattr(resolver_mod, "lookup_rdap", ControlledRdap())
    monkeypatch.setattr(resolver_mod, "lookup_certificates", lambda *a, **k: LookupResult(
        LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW))
    monkeypatch.setattr(resolver_mod, "lookup_reputation", lambda *a, **k: LookupResult(
        LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW))
    monkeypatch.setattr(resolver_mod, "lookup_ip", lambda ip, *a, **k: IpInfrastructure(
        ip,
        registration=LookupResult(
            LookupStatus.FOUND,
            data=NetworkRegistration(name="CTRL", handle="NET-CTRL", country_code="US"),
            source="RDAP:arin", checked_at=NOW,
        ),
        ptr=LookupResult(LookupStatus.FOUND, data=("controlled.example",),
                         source="PTR", checked_at=NOW),
    ))

    events: list[str] = []
    transport = ControlledTransport(events)
    accountant = None
    import core.provider_accounting as accounting_mod

    original_text = accounting_mod.text
    monkeypatch.setattr(
        accounting_mod, "text",
        lambda statement: original_text(
            statement.replace(":limits::jsonb", "CAST(:limits AS jsonb)")
        ),
    )
    sync_url = tenant.app_url.replace("+asyncpg", "+psycopg", 1)
    accounting_mod.validate_database_url(sync_url)
    accountant = accounting_mod.ProviderAccountant(sync_url)
    accountant.set_organization_context(tenant.org_id)

    monkeypatch.setattr(app_module.app.state, "whoisjson_transport", transport, raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_accountant", accountant, raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_database_url", None, raising=False)
    monkeypatch.setattr(app_module.app.state, "whoisjson_request_ceiling", None, raising=False)

    real_generate = app_module.generate
    monkeypatch.setattr(
        app_module, "generate",
        lambda brand, **kwargs: real_generate(brand, max_candidates=8, rank_by_similarity=True)[:6],
    )
    yield SimpleNamespace(transport=transport, accountant=accountant)
    accountant.close()


def _wait_for_scan(client, scan_id: str, timeout: float = 30.0):
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/scan/{scan_id}/status")
        assert response.status_code == 200, response.text
        if response.json()["status"] in ("complete", "failed"):
            return response.json()
        time.sleep(0.05)
    pytest.fail("scan did not finish")


def test_authenticated_scan_and_url_persist_whoisjson_registration(
    tenant, durable_controlled
):
    response = tenant.client.post(
        "/api/scan",
        json={"brand": "acmecorp.example", "online_enrich": True, "scan_pass": 1},
    )
    assert response.status_code == 200, response.text
    scan_id = response.json()["scan_id"]
    status = _wait_for_scan(tenant.client, scan_id)
    assert status["status"] == "complete", status
    results = tenant.client.get(f"/api/scan/{scan_id}/results")
    assert results.status_code == 200, results.text
    payload = results.json()
    observations = [
        item for finding in payload["findings"]
        for item in finding.get("evidence_observations", [])
    ]
    registrations = [
        item for item in observations
        if str(item.get("evidence_type", "")).upper() == "RDAP_REGISTRATION"
    ]
    assert registrations, "no registration evidence persisted"
    assert any(
        "whoisjson" in str(item.get("upstream_source", "")).lower()
        for item in registrations
    ), "WHOISJSON attribution was not preserved through persistence"
    assert any(
        (finding.get("facts") or {}).get("registrar") == "IANA"
        for finding in payload["findings"]
    ), "normalized provider registrar missing from API findings"
    assert len(durable_controlled.transport.calls) >= 1

    report = durable_controlled.accountant.report(provider_id="whoisjson")
    assert report["schema_version"] == 1
    assert report["organization_id"] == tenant.org_id
    assert report["providers"]["whoisjson"], "no durable WHOISJSON counters"
    assert "SUCCESS" in json.dumps(report, sort_keys=True)

    inspection = tenant.client.post(
        "/api/inspect-url",
        json={"url": "https://acmecorp-login.example.com/signin", "brand": "acmecorp.example"},
    )
    assert inspection.status_code == 200, inspection.text
    assert inspection.json()["inspection_id"]
    detail = tenant.client.get(
        f"/api/url-inspections/{inspection.json()['inspection_id']}"
    )
    assert detail.status_code == 200, detail.text

    with pytest.MonkeyPatch.context() as mp:
        mp.setitem(tenant.client.headers, "X-Organization-Id", tenant.foreign_org_id)
        mp.setitem(
            tenant.client.headers, "X-CSRF-Token",
            tenant.client.post(
                "/api/auth/login",
                json={"email": tenant.foreign_email, "password": PASSWORD},
            ).json()["csrf_token"],
        )
        denied = tenant.client.get(f"/api/scan/{scan_id}/results")
        assert denied.status_code in (403, 404), denied.text
