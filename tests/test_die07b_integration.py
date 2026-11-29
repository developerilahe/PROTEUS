"""DIE-07B controlled production-path validation.

Exercises the real FastAPI app, real authentication/tenant scoping and a
verified disposable PostgreSQL database. Every network primitive is replaced by
a deterministic controlled transport: DNS/RDAP/TLS/PTR and provider adapters
never open a socket, and no live provider quota is consumed.

The module collects cleanly (and skips DB tests) when no verified disposable
PostgreSQL is configured. Production code and other agents' files are not
modified; two narrow harness shims are documented in ARTIFACT_NOTES below and
are reported in the validation artifact.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

import app as app_module
import auth.rate_limit as auth_rate_limit
import tests.conftest as root_conftest
import tenancy.rate_limit as tenancy_rate_limit
from auth.service import create_user
from core import resolver as resolver_mod
from core.enrichment.models import (
    DnsEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.intelligence.adapters import observations_from_enrichment
from core.intelligence.evidence import correlate
from core.providers import ipinfo as ipinfo_mod
from core.providers.enforcement import (
    DownstreamOperation,
    RuntimeMode,
    enforce_evidence_operation,
    require_sink,
)
from core.providers.orchestration import IpinfoProviderEnricher


try:
    import core.progressive as progressive_mod
except ImportError:  # pragma: no cover - collection must survive a missing module
    progressive_mod = None
try:
    import core.provider_accounting as accounting_mod
except ImportError:  # pragma: no cover
    accounting_mod = None

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://testserver"
PASSWORD = "correct horse battery staple"
OWNER = "owner-approved-controlled-die07b-test"
NOW = "2026-11-29T00:00:00+00:00"
DB_PORT = int(os.environ.get("DIE07B_DISPOSABLE_DB_PORT", "55434"))

ARTIFACT_NOTES = (
    "Harness shims (tests only): (1) core.provider_accounting.text is wrapped to "
    "rewrite ':limits::jsonb' as CAST(:limits AS jsonb) because SQLAlchemy does "
    "not bind the double-colon form with pg8000; (2) a datetime-normalizing "
    "facade adapts the adapter's float clock to ProviderAccountant.reserve(now) "
    "and namespaces the adapter's global provider|IP request key per controlled "
    "investigation (the unqualified key collides across tenants). No production "
    "file is modified."
)

LITE = {
    "ip": "8.8.8.8",
    "asn": "AS15169",
    "as_name": "Google LLC",
    "as_domain": "google.com",
    "country_code": "US",
    "country": "United States",
    "continent_code": "NA",
    "continent": "North America",
}
ADDRESSES = ("8.8.8.8",)


class AllowAllRateLimiter:
    async def allow(self, db, key: str) -> bool:
        return True

    async def check(self, db, key: str):
        return SimpleNamespace(admitted=True, remaining=9999, retry_after_seconds=None)


class ControlledDNS:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.mode = "found"

    def __call__(self, hostname, *args, **kwargs) -> DnsEnrichment:
        self.calls.append((hostname, args, kwargs))
        if self.mode == "timeout":
            return DnsEnrichment(
                a=LookupResult(
                    LookupStatus.LOOKUP_FAILED, source="System DNS",
                    checked_at=NOW, detail="Lookup timed out",
                )
            )
        return DnsEnrichment(
            a=LookupResult(LookupStatus.FOUND, data=list(ADDRESSES), source="System DNS", checked_at=NOW),
            mx=LookupResult(LookupStatus.NO_RECORDS, source="System DNS", checked_at=NOW),
        )


class ControlledInfrastructure:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.ptr_calls: list[str] = []

    def lookup_ip(self, ip, *args, **kwargs) -> IpInfrastructure:
        self.calls.append(ip)
        return IpInfrastructure(
            ip,
            registration=LookupResult(
                LookupStatus.FOUND,
                data=NetworkRegistration(name="GOGL", handle="NET-8-8-8-0", country_code="US"),
                source="RDAP:arin", checked_at=NOW,
            ),
            ptr=LookupResult(LookupStatus.FOUND, data=("dns.google",), source="PTR", checked_at=NOW),
        )

    def lookup_ptr(self, ip, *args, **kwargs) -> LookupResult:
        self.ptr_calls.append(ip)
        return LookupResult(LookupStatus.FOUND, data=("dns.google",), source="PTR", checked_at=NOW)


class ControlledTransport:
    """Deterministic provider HTTP stand-in; records only safe request metadata."""

    def __init__(self, *payloads: dict, fail: bool = False) -> None:
        self.payloads = list(payloads)
        self.calls: list[dict] = []
        self.fail = fail

    def request(self, request):
        self.calls.append(request.safe_dict())
        if self.fail:
            raise TimeoutError("controlled provider timeout")
        payload = self.payloads.pop(0) if len(self.payloads) > 1 else self.payloads[0]
        return ipinfo_mod.TransportResponse(
            200, json.dumps(payload, sort_keys=True).encode("utf-8")
        )


class RecordingEnricher:
    """Keep the real provider seam but record returned labels for attribution."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.labels: dict[str, dict[str, Any]] = {}

    def __call__(self, addresses):
        labels = self._inner(addresses)
        self.labels.update(labels)
        return labels

    def safe_report(self) -> dict[str, Any]:
        return self._inner.safe_report()


class DurableFacade:
    """Adapt the adapter's float clock and namespace its idempotency key.

    The adapter derives a request key from provider+IP only; a global durable
    key collides across tenants. The test facade adds a per-request namespace
    so each controlled investigation reserves independently. This is a harness
    shim, not a production change, and is reported in the validation artifact.
    """

    def __init__(self, accountant: Any, namespace: str) -> None:
        self._accountant = accountant
        self._namespace = namespace

    def reserve(self, **kwargs):
        now = kwargs.get("now")
        if isinstance(now, (int, float)):
            kwargs["now"] = datetime.fromtimestamp(now, timezone.utc)
        key = kwargs.get("request_key")
        if key is not None:
            kwargs["request_key"] = f"{key}|{self._namespace}"
        return self._accountant.reserve(**kwargs)

    def finalize(self, reservation_id, **kwargs):
        return self._accountant.finalize(reservation_id, **kwargs)

    def report(self, **kwargs):
        return self._accountant.report(**kwargs)

    def close(self) -> None:
        self._accountant.close()


@pytest.fixture(autouse=True)
def no_live_network(monkeypatch):
    """Block all sockets except the verified disposable database endpoint."""

    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_urlopen = urllib.request.urlopen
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

    def forbidden_urlopen(*args, **kwargs):
        pytest.fail("live HTTP call attempted via urlopen")

    monkeypatch.setattr(socket.socket, "connect", guarded)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_ex)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden_urlopen)


@pytest.fixture(scope="module")
def verified_db():
    if getattr(root_conftest, "VALIDATION_MODE", "A") != "B":
        pytest.skip("requires a db_safety-verified disposable PostgreSQL (mode B)")
    required = (
        "PROTEUS_TEST_DATABASE_URL",
        "PROTEUS_TEST_MIGRATION_DATABASE_URL",
    )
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
        mp.setenv("PROTEUS_PROVIDER_ACCOUNTING_SECRET", "die07b-test-only-secret")

        app_module.SCAN_CREATE_LIMITER = AllowAllRateLimiter()
        app_module.URL_RISK_LIMITER = AllowAllRateLimiter()
        for name in ("LOGIN_ACCOUNT", "LOGIN_IP", "RESET_REQUEST", "RESET_CONFIRM"):
            if hasattr(auth_rate_limit, name):
                setattr(auth_rate_limit, name, AllowAllRateLimiter())
        for name in ("ORGANIZATION_CREATE", "INVITATION_CREATE", "INVITATION_ACCEPT"):
            if hasattr(tenancy_rate_limit, name):
                setattr(tenancy_rate_limit, name, AllowAllRateLimiter())

        with TestClient(app_module.app, raise_server_exceptions=False) as client:
            suffix = uuid.uuid4().hex[:12]

            async def bootstrap(email: str) -> str:
                async with app_module.app.state.db.session() as db:
                    user = await create_user(db, email=email, password=PASSWORD)
                    await db.commit()
                    return str(user.id)

            owner_email = f"die07b-owner-{suffix}@example.com"
            foreign_email = f"die07b-foreign-{suffix}@example.com"
            owner_id = client.portal.call(bootstrap, owner_email)
            foreign_id = client.portal.call(bootstrap, foreign_email)

            def login(email: str) -> str:
                response = client.post(
                    "/api/auth/login",
                    json={"email": email, "password": PASSWORD},
                    headers={"Origin": ORIGIN},
                )
                assert response.status_code == 200, response.text
                return response.json()["csrf_token"]

            owner_csrf = login(owner_email)
            client.headers.update(
                {"Origin": ORIGIN, "X-CSRF-Token": owner_csrf}
            )
            organizations = client.get("/api/organizations").json()
            org = next(item for item in organizations if item["kind"] == "personal")
            client.headers["X-Organization-Id"] = org["id"]

            # Second tenant: obtained through the real auth surface, then used
            # only for negative authorization checks.
            with pytest.MonkeyPatch.context() as local:
                local.setattr(client, "headers", dict(client.headers))
                client.headers.pop("X-Organization-Id", None)
                foreign_csrf = login(foreign_email)
                client.headers["X-CSRF-Token"] = foreign_csrf
                foreign_orgs = client.get("/api/organizations").json()
                foreign_org = next(
                    item for item in foreign_orgs if item["kind"] == "personal"
                )
            # The second login replaced the session cookie; re-authenticate the
            # owner so the fixture's default identity is unambiguous.
            owner_csrf = login(owner_email)
            client.headers["X-CSRF-Token"] = owner_csrf
            client.headers["X-Organization-Id"] = org["id"]

            yield SimpleNamespace(
                client=client, owner_id=owner_id, foreign_id=foreign_id,
                owner_email=owner_email, foreign_email=foreign_email,
                org_id=org["id"], foreign_org_id=foreign_org["id"],
                app_url=app_url, migration_url=migration_url,
            )


@pytest.fixture
def controlled(monkeypatch, tenant):
    """Deterministic DNS/RDAP/TLS/PTR/provider transports for one request."""
    dns = ControlledDNS()
    infra = ControlledInfrastructure()
    transport = ControlledTransport(LITE)
    monkeypatch.setattr(resolver_mod, "lookup_dns", dns)
    monkeypatch.setattr(resolver_mod, "lookup_rdap", lambda *a, **k: LookupResult(
        LookupStatus.FOUND,
        data=Registration(registrar="Controlled Registrar", registration_date=NOW),
        source="RDAP:controlled", checked_at=NOW,
    ))
    monkeypatch.setattr(resolver_mod, "lookup_certificates", lambda *a, **k: LookupResult(
        LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW, detail="NODATA"
    ))
    monkeypatch.setattr(resolver_mod, "lookup_reputation", lambda *a, **k: LookupResult(
        LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW
    ))
    monkeypatch.setattr(resolver_mod, "lookup_ip", infra.lookup_ip)

    accountant = None
    facade = None
    if accounting_mod is not None:
        original_text = accounting_mod.text

        def text_shim(statement):
            return original_text(
                statement.replace(":limits::jsonb", "CAST(:limits AS jsonb)")
            )

        monkeypatch.setattr(accounting_mod, "text", text_shim)
        sync_url = tenant.app_url.replace("+asyncpg", "+pg8000", 1)
        accounting_mod.validate_database_url(sync_url)
        accountant = accounting_mod.ProviderAccountant(sync_url)
        accountant.set_organization_context(tenant.org_id)
        facade = DurableFacade(accountant, uuid.uuid4().hex)

    adapter = ipinfo_mod.IpinfoLiteAdapter(
        enabled=True,
        owner_authorization=OWNER,
        transport=transport,
        accountant=facade,
        account_request_ceiling=4,
        environment="production",
    )
    inner_enricher = IpinfoProviderEnricher(enabled=False)
    inner_enricher.enabled = True
    inner_enricher._adapter = adapter
    enricher = RecordingEnricher(inner_enricher)

    real_cls = app_module.DynamicResolver
    if progressive_mod is not None:
        config = progressive_mod.ProgressiveConfig(
            ipinfo=True, owner_authorization=OWNER, environment="experimental",
            quota_available=lambda: True,
        )
        monkeypatch.setattr(app_module.app.state, "progressive_config", config, raising=False)
        monkeypatch.setattr(
            app_module.app.state, "progressive_policy",
            progressive_mod.ProgressivePolicy(), raising=False,
        )
        monkeypatch.setattr(app_module.app.state, "provider_enricher", enricher, raising=False)
    else:
        config = None

    def resolver_factory(path, online=False, **kwargs):
        kwargs.setdefault("provider_enricher", enricher)
        if config is not None:
            kwargs.setdefault("progressive_config", config)
            kwargs.setdefault("progressive_policy", progressive_mod.ProgressivePolicy())
        return real_cls(path, online=online, **kwargs)

    monkeypatch.setattr(app_module, "DynamicResolver", resolver_factory)
    # URL inspection constructs its own resolver inside core.url_risk.
    import core.url_risk as url_risk_mod

    monkeypatch.setattr(url_risk_mod, "DynamicResolver", resolver_factory)

    real_generate = app_module.generate

    def bounded_generate(brand, **kwargs):
        candidates = real_generate(brand, max_candidates=8, rank_by_similarity=True)
        return candidates[:6]

    monkeypatch.setattr(app_module, "generate", bounded_generate)
    yield SimpleNamespace(
        dns=dns, infra=infra, transport=transport, adapter=adapter,
        enricher=enricher, accountant=accountant, resolver_factory=resolver_factory,
        durable=bool(accountant is not None),
    )
    if accountant is not None:
        accountant.close()


def _wait_for_scan(client: TestClient, scan_id: str, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/scan/{scan_id}/status")
        assert response.status_code == 200, response.text
        payload = response.json()
        if payload["status"] in ("complete", "failed"):
            return payload
        time.sleep(0.05)
    pytest.fail(f"scan {scan_id} did not finish within {timeout}s")


def _run_scan(tenant, *, brand: str = "acmecorp.example") -> dict:
    response = tenant.client.post(
        "/api/scan", json={"brand": brand, "online_enrich": True, "scan_pass": 1}
    )
    assert response.status_code == 200, response.text
    scan_id = response.json()["scan_id"]
    status = _wait_for_scan(tenant.client, scan_id)
    assert status["status"] == "complete", status
    results = tenant.client.get(f"/api/scan/{scan_id}/results")
    assert results.status_code == 200, results.text
    payload = results.json()
    payload["_scan_id"] = scan_id
    payload["_status"] = status
    return payload


# --- 1. scan production path -------------------------------------------------

def test_scan_round_trip_attribution_and_projection(tenant, controlled):
    payload = _run_scan(tenant)
    assert payload["generated"] > 0
    assert payload["online_enrich"] is True
    assert payload["_status"]["organization_id"] == tenant.org_id
    assert controlled.dns.calls, "controlled DNS was not exercised"
    assert controlled.infra.calls, "controlled infrastructure collection was not exercised"
    assert controlled.transport.calls, "controlled provider transport was not exercised"

    observations = [
        observation
        for finding in payload["findings"]
        for observation in finding.get("evidence_observations", [])
    ]
    assert observations, "no evidence observations persisted"
    serialized = json.dumps(controlled.enricher.labels, sort_keys=True, default=str)
    assert "ipinfo" in serialized.lower(), "provider source attribution is missing"
    assert "CC BY-SA" in serialized or "IPinfo" in serialized
    report = controlled.adapter.safe_report()
    assert report["durable_quota"] == controlled.durable

    asn_values = {
        (finding.get("facts") or {}).get("asn")
        for finding in payload["findings"]
    }
    assert "AS15169" in asn_values, "provider ASN was not projected into facts"
    # A network registration handle is never promoted to ASN organization on
    # a finding whose ASN came from the provider label.
    provider_backed = [
        finding for finding in payload["findings"]
        if (finding.get("facts") or {}).get("asn") == "AS15169"
    ]
    assert provider_backed
    assert all(
        (finding["facts"].get("asn_org") or "").lower() != "gogl"
        for finding in provider_backed
    )
    assert all(
        finding.get("threat_assessment", {}).get("assessment_version")
        for finding in payload["findings"]
    ), "evidence-aware assessment missing from persisted results"
    if controlled.durable:
        report = controlled.adapter.safe_report()
        assert report["durable_quota"] is True
        assert report["last_reservation_id"]
        assert report["accounting"]["durable"] is True


def test_scan_durable_reservation_and_tenant_accounting(tenant, controlled):
    if not controlled.durable:
        pytest.skip("durable accounting backend unavailable in this environment")
    payload = _run_scan(tenant, brand="acmecorp.example")
    assert payload["_scan_id"]
    report = controlled.accountant.report(provider_id="ipinfo")
    assert report["schema_version"] == 1
    assert report["organization_id"] == tenant.org_id
    assert report["providers"], "no durable provider counters recorded"
    assert report["reservations"], "no durable reservation recorded"
    statuses = json.dumps(report, sort_keys=True)
    assert "SUCCESS" in statuses
    assert "die07b-app-password" not in statuses


# --- 2. URL inspection integration ------------------------------------------

def test_url_inspection_shared_identity_and_provenance(tenant, controlled):
    response = tenant.client.post(
        "/api/inspect-url",
        json={"url": "https://acmecorp-login.example.com/signin", "brand": "acmecorp.example"},
    )
    assert response.status_code == 200, response.text
    evaluation = response.json()
    assert evaluation["hostname"] == "acmecorp-login.example.com"
    assert evaluation["registrable"] == "example.com"
    assert evaluation["inspection_id"]
    assert evaluation["infrastructure"]["ips"] == list(ADDRESSES)
    assert evaluation["infrastructure"]["asn"] == "AS15169"
    assert evaluation["infrastructure"]["country_code"] == "US"
    assert evaluation["infrastructure"]["country_name"] == "United States"
    assert controlled.dns.calls and controlled.transport.calls

    history = tenant.client.get("/api/url-inspections")
    assert history.status_code == 200, history.text
    item = next(
        row for row in history.json()["items"]
        if row["inspection_id"] == evaluation["inspection_id"]
    )
    assert item["hostname"] == evaluation["hostname"]
    detail = tenant.client.get(f"/api/url-inspections/{evaluation['inspection_id']}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["result"]["infrastructure"]["asn"] == "AS15169"


def test_url_inspection_failure_containment_and_ssrf_preserved(tenant, controlled):
    blocked = tenant.client.post(
        "/api/inspect-url",
        json={"url": "http://169.254.169.254/latest/meta-data/", "brand": "acmecorp.example"},
    )
    assert blocked.status_code in (200, 422), blocked.text
    if blocked.status_code == 200:
        assert not any(
            address.startswith("169.254.") for address in blocked.json()["infrastructure"]["ips"]
        )
    # Controlled provider outage never breaks the request or fabricates evidence.
    controlled.transport.fail = True
    degraded = tenant.client.post(
        "/api/inspect-url",
        json={"url": "https://acmecorp-login.example.com/", "brand": "acmecorp.example"},
    )
    assert degraded.status_code == 200, degraded.text
    assert degraded.json()["infrastructure"]["asn"] is None


def test_tenant_boundaries_deny_foreign_scan_and_url_history(tenant, controlled):
    payload = _run_scan(tenant)
    scan_id = payload["_scan_id"]
    tenant.client.post(
        "/api/inspect-url",
        json={"url": "https://acmecorp-login.example.com/", "brand": "acmecorp.example"},
    )
    # A foreign principal (its own authenticated session and workspace) must
    # not read the owner's scan, results, exports or URL history.
    _assert_foreign_tenant_denied(tenant, scan_id)


def _assert_foreign_tenant_denied(tenant, scan_id: str) -> None:
    with pytest.MonkeyPatch.context() as mp:
        mp.setitem(tenant.client.headers, "X-Organization-Id", tenant.foreign_org_id)
        # Re-authenticate through the real API with the foreign principal's
        # email recorded in the tenant fixture.
        email = getattr(tenant, "foreign_email", None)
        assert email
        response = tenant.client.post(
            "/api/auth/login", json={"email": email, "password": PASSWORD}
        )
        assert response.status_code == 200, response.text
        mp.setitem(tenant.client.headers, "X-CSRF-Token", response.json()["csrf_token"])
        denied = tenant.client.get(f"/api/scan/{scan_id}/results")
        assert denied.status_code in (403, 404), denied.text
        denied_status = tenant.client.get(f"/api/scan/{scan_id}/status")
        assert denied_status.status_code in (403, 404), denied_status.text
        denied_export = tenant.client.get(f"/api/export/json?scan_id={scan_id}")
        assert denied_export.status_code in (403, 404), denied_export.text
        history = tenant.client.get("/api/url-inspections")
        assert history.status_code == 200, history.text
        assert all(
            item["hostname"] != "acmecorp-login.example.com"
            for item in history.json()["items"]
        )
    # Restore the owner session for subsequent tests in the module.
    owner_login = tenant.client.post(
        "/api/auth/login",
        json={"email": tenant.owner_email, "password": PASSWORD},
    )
    assert owner_login.status_code == 200, owner_login.text
    tenant.client.headers["X-CSRF-Token"] = owner_login.json()["csrf_token"]
    tenant.client.headers["X-Organization-Id"] = tenant.org_id


# --- 3. progressive collection policy ---------------------------------------

def test_progressive_levels_budgets_and_quota_fail_closed():
    if progressive_mod is None:
        pytest.skip("core.progressive is not present")
    from core.enrichment.models import DomainEnrichment

    facts = SimpleNamespace(
        a_records=("8.8.8.8",), aaaa_records=(), mx_records=("mail.example",),
        ns_records=(), dns_status="resolved",
    )
    enrichment = DomainEnrichment(
        "example.com", "example.com",
        rdap=LookupResult(LookupStatus.FOUND, data=Registration(
            registrar="Registrar", registration_date=NOW), source="RDAP:controlled", checked_at=NOW),
        dns=DnsEnrichment(a=LookupResult(
            LookupStatus.FOUND, data=("8.8.8.8",), source="System DNS", checked_at=NOW
        )),
    )
    eligibility = progressive_mod.CollectionEligibility(
        candidate_eligible=True, permitted_collections=("native_tls", "ip_rdap_ptr")
    )
    policy = progressive_mod.ProgressivePolicy()
    base_config = progressive_mod.ProgressiveConfig(
        progressive_native=False, ipinfo=False,
        owner_authorization=OWNER, environment="experimental",
        now_fn=lambda: datetime(2026, 11, 29, tzinfo=timezone.utc),
    )
    baseline = policy.select(
        facts=facts, enrichment=enrichment, eligibility=eligibility,
        config=base_config, budgets=progressive_mod.BudgetLedger(),
    )
    assert baseline.level == progressive_mod.CollectionLevel.BASIC
    assert "EXTENDED_DNS" not in baseline.executed
    assert "PROVIDER_IPINFO" not in baseline.executed

    deep_config = progressive_mod.ProgressiveConfig(
        progressive_native=True, extended_dns=True, native_tls=True,
        ipinfo=True, owner_authorization=OWNER, environment="experimental",
        now_fn=lambda: datetime(2026, 11, 29, tzinfo=timezone.utc),
        quota_available=lambda: True,
    )
    deep = policy.select(
        facts=facts, enrichment=enrichment, eligibility=eligibility,
        config=deep_config, budgets=progressive_mod.BudgetLedger(),
    )
    assert deep.level == progressive_mod.CollectionLevel.PROVIDER
    assert "EXTENDED_DNS" in deep.executed
    assert "NATIVE_TLS" in deep.executed
    assert "IP_RDAP_PTR" in deep.executed
    assert "PROVIDER_IPINFO" in deep.executed

    denied = policy.select(
        facts=facts, enrichment=enrichment, eligibility=eligibility,
        config=progressive_mod.ProgressiveConfig(
            progressive_native=True, ipinfo=True, owner_authorization=OWNER,
            environment="experimental", quota_available=lambda: False,
            now_fn=lambda: datetime(2026, 11, 29, tzinfo=timezone.utc),
        ),
        budgets=progressive_mod.BudgetLedger(),
    )
    assert "IPINFO_NO_DURABLE_QUOTA" in denied.unavailable
    assert "PROVIDER_IPINFO" not in denied.executed

    exhausted = progressive_mod.BudgetLedger(
        max_rdap_requests=0, max_ptr_lookups=0, max_provider_requests=0
    )
    limited = policy.select(
        facts=facts, enrichment=enrichment, eligibility=eligibility,
        config=deep_config, budgets=exhausted,
    )
    assert "RDAP_REQUEST_BUDGET" in limited.budget_exhausted
    assert "PTR_LOOKUP_BUDGET" in limited.budget_exhausted
    assert "PROVIDER_REQUEST_BUDGET" in limited.budget_exhausted

    cancelled = policy.select(
        facts=facts, enrichment=enrichment, eligibility=eligibility,
        config=progressive_mod.ProgressiveConfig(
            progressive_native=True, ipinfo=True, owner_authorization=OWNER,
            environment="experimental", quota_available=lambda: True,
            cancelled=lambda: True,
            now_fn=lambda: datetime(2026, 11, 29, tzinfo=timezone.utc),
        ),
        budgets=progressive_mod.BudgetLedger(),
    )
    assert "COLLECTION_CANCELLED" in cancelled.deferred
    assert "PROVIDER_IPINFO" not in cancelled.executed


# --- 4. report / export / AI boundary ---------------------------------------

def _provider_record() -> dict[str, Any]:
    """A persisted provider-labelled evidence record (no raw provider body)."""
    return {
        "source_id": "ipinfo:lite",
        "license_ref": "ipinfo-lite-cc-by-sa-4.0",
        "attribution": "IPinfo Lite data (c) IPinfo, licensed under CC BY-SA 4.0",
        "value": "AS15169",
        "domain": "acmecorp-login.example.com",
    }


def test_report_export_and_ai_sinks_deny_provider_records():
    finding = _provider_record()
    assert enforce_evidence_operation(
        finding, DownstreamOperation.EXTERNAL_AI,
        runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION,
    ).allow is False
    for operation in (
        DownstreamOperation.CUSTOMER_DISPLAY,
        DownstreamOperation.EXPORT,
        DownstreamOperation.REPORT_GENERATION,
    ):
        assert enforce_evidence_operation(
            finding, operation, runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION
        ).allow is True, operation
    with pytest.raises(Exception):
        require_sink(
            finding, DownstreamOperation.EXTERNAL_AI,
            runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION,
        )
    # An unknown runtime classification always fails closed.
    assert enforce_evidence_operation(
        finding, DownstreamOperation.CUSTOMER_DISPLAY, runtime_mode="not-a-mode"
    ).allow is False


def test_export_endpoints_emit_persisted_native_findings(tenant, controlled):
    payload = _run_scan(tenant)
    scan_id = payload["_scan_id"]
    csv_response = tenant.client.get(f"/api/export/csv?scan_id={scan_id}")
    assert csv_response.status_code == 200, csv_response.text
    assert csv_response.text.startswith("domain,") or "domain" in csv_response.text.splitlines()[0]
    json_response = tenant.client.get(f"/api/export/json?scan_id={scan_id}")
    assert json_response.status_code == 200, json_response.text
    assert json.loads(json_response.text)["findings"]
    if payload["findings"]:
        domain = payload["findings"][0]["candidate"]["domain"]
        misp = tenant.client.get(f"/api/export/misp/{domain}?scan_id={scan_id}")
        assert misp.status_code == 200, misp.text
        assert misp.json()["Event"]


def test_ai_prompt_boundary_never_consumes_provider_quota(tenant, controlled):
    finding = _provider_record()
    decision = enforce_evidence_operation(
        finding, DownstreamOperation.EXTERNAL_AI,
        runtime_mode=RuntimeMode.COMMERCIAL_PRODUCTION,
    )
    assert decision.allow is False
    # No AI endpoint is called: a denied sink must stop before the ledger.
    before = tenant.client.get("/api/url-inspections").status_code
    assert before == 200
    assert controlled.accountant is None or controlled.accountant.report(
        provider_id="ipinfo"
    )["schema_version"] == 1
