"""DIE-07B progressive collection tests (offline, controlled transports).

Exercises the real policy, the real DynamicResolver construction path and the
real URL-inspection service. No live network, no Neon, no provider activation.
"""
from __future__ import annotations

import asyncio
import socket
import urllib.request
from pathlib import Path

import pytest

from core import resolver as resolver_mod
from core.enrichment.certificates import (
    CertificateChannel,
    CertificateEvidence,
    TlsAttempt,
    TlsStatus,
)
from core.enrichment.dns import LIMITS, NativeDnsEnrichment
from core.enrichment.models import (
    DnsEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.permutations import GLOBAL_CANDIDATE_CAP, VERIFICATION_REQUEST_CAP
from core.progressive import (
    BudgetLedger,
    CollectionDecision,
    CollectionEligibility,
    CollectionLevel,
    ProgressiveConfig,
    ProgressiveEnrichment,
    ProgressivePolicy,
)
from core.resolver import DynamicResolver
from core.url_risk import evaluate_url_risk

NOW = "2026-11-29T00:00:00+00:00"


@pytest.fixture(autouse=True)
def no_live_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("a live network call was attempted")

    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    # Do not patch socket.socket.connect: Windows asyncio uses a socketpair for
    # its self-pipe, and every collector here is an injected fake anyway.
    monkeypatch.setattr(socket, "create_connection", forbidden)


class Recorder:
    """A controlled collector: returns a fixed result and records every call."""

    def __init__(self, result=None):
        self.result = result
        self.calls: list[tuple[tuple, dict]] = []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.result


def _dns(found: bool = True) -> DnsEnrichment:
    if not found:
        return DnsEnrichment()
    return DnsEnrichment(
        a=LookupResult(LookupStatus.FOUND, ("8.8.8.8",), "System DNS", NOW)
    )


def _rdap(found: bool = True):
    if not found:
        return LookupResult(LookupStatus.NOT_COLLECTED)
    return LookupResult(
        LookupStatus.FOUND,
        Registration(registrar="Example Registrar", registration_date=NOW),
        "RDAP",
        NOW,
    )


class IpByAddress:
    """Controlled IP collector that echoes the requested address."""

    def __init__(self):
        self.calls: list[tuple[tuple, dict]] = []

    def __call__(self, address, *args, **kwargs):
        self.calls.append(((address,), kwargs))
        return _infra(address)[0]


def _infra(*addresses: str) -> tuple[IpInfrastructure, ...]:
    return tuple(
        IpInfrastructure(
            address,
            registration=LookupResult(
                LookupStatus.FOUND,
                NetworkRegistration(name="NET", country_code="US"),
                "RDAP:arin",
                NOW,
            ),
            ptr=LookupResult(LookupStatus.NO_RECORDS, source="PTR", checked_at=NOW, detail="NODATA"),
        )
        for address in addresses
    )


class FakeRdapAttempt:
    outcome = "SUCCESS"

    def __init__(self, data=None):
        self.data = data or Registration(registrar="Improved Registrar", registration_date=NOW)

    def as_lookup_result(self):
        return LookupResult(LookupStatus.FOUND, self.data, "RDAP", NOW)


def _tls_attempt() -> TlsAttempt:
    evidence = CertificateEvidence(
        names=("example.com",),
        issuer="Test CA",
        not_before="2026-01-01T00:00:00+00:00",
        not_after="2027-01-01T00:00:00+00:00",
        channel=CertificateChannel.LIVE_TLS_HANDSHAKE,
    )
    return TlsAttempt(TlsStatus.FOUND, evidence, "TLS", NOW)


def _controlled(
    monkeypatch,
    *,
    dns: DnsEnrichment | None = None,
    rdap=None,
    infrastructure=None,
    config: ProgressiveConfig | None = None,
    budget: BudgetLedger | None = None,
    eligibility: CollectionEligibility | None = None,
    native_dns=None,
    native_rdap=None,
    ip_collector=None,
    tls_collector=None,
    provider_enricher=None,
    provider_enricher_seam=None,
) -> DynamicResolver:
    dns = _dns() if dns is None else dns
    rdap = _rdap() if rdap is None else rdap
    infrastructure = _infra("8.8.8.8") if infrastructure is None else infrastructure
    monkeypatch.setattr(resolver_mod, "lookup_dns", lambda *a, **k: dns)
    monkeypatch.setattr(resolver_mod, "lookup_rdap", lambda *a, **k: rdap)
    monkeypatch.setattr(
        resolver_mod, "lookup_reputation",
        lambda *a, **k: LookupResult(LookupStatus.NOT_COLLECTED, source="Reputation"),
    )
    monkeypatch.setattr(
        resolver_mod, "lookup_certificates",
        lambda *a, **k: LookupResult(LookupStatus.NOT_COLLECTED, source="CT"),
    )
    def controlled_ip(address, *a, **k):
        for item in infrastructure:
            if item.address == address:
                return item
        skipped = LookupResult(LookupStatus.NOT_COLLECTED)
        return IpInfrastructure(str(address), registration=skipped, ptr=skipped)

    monkeypatch.setattr(resolver_mod, "lookup_ip", controlled_ip)
    return DynamicResolver(
        "unused-fixtures.json",
        online=True,
        provider_enricher=provider_enricher_seam or provider_enricher,
        progressive_policy=ProgressivePolicy(),
        progressive_config=config or ProgressiveConfig(),
        budget_ledger=budget or BudgetLedger(),
        eligibility=eligibility or CollectionEligibility(),
        native_dns_collector=native_dns or Recorder(),
        native_rdap_collector=native_rdap or Recorder(FakeRdapAttempt()),
        ip_collector=ip_collector or IpByAddress(),
        tls_collector=tls_collector or Recorder(),
    )


# --- caps and explicit flags -------------------------------------------------

def test_existing_caps_and_default_flags_are_unchanged():
    assert (GLOBAL_CANDIDATE_CAP, VERIFICATION_REQUEST_CAP) == (2000, 8)
    assert (DynamicResolver.LIVE_CAP, DynamicResolver.IP_CAP) == (8, 4)
    assert "DISCOVERY_CANDIDATE_CAP = 250" in (Path(__file__).parents[1] / "app.py").read_text()

    config = ProgressiveConfig.from_env({})
    assert config.progressive_native is False
    assert config.extended_dns is False
    assert config.native_tls is False
    assert config.owner_authorization is None
    assert not any(config.provider_flags.values())


def test_flags_are_explicit_and_token_alone_does_not_authorize(monkeypatch):
    env = {name: "1" for name in (
        "PROTEUS_ENABLE_PROGRESSIVE_NATIVE", "PROTEUS_ENABLE_EXTENDED_DNS",
        "PROTEUS_ENABLE_NATIVE_TLS", "PROTEUS_ENABLE_IPINFO",
        "PROTEUS_ENABLE_WHOISJSON_WHOIS", "PROTEUS_ENABLE_DNS_PROVIDER",
        "PROTEUS_ENABLE_CERTIFICATE_FALLBACK", "IPINFO_TOKEN",
    )}
    config = ProgressiveConfig.from_env(env)
    assert all(config.provider_flags.values())
    assert config.authorized is False  # token alone never authorizes

    import app as app_module

    assert app_module._build_provider_enricher(config) is None
    denied = config.__class__(
        ipinfo=True, owner_authorization="owner-approved",
        quota_available=lambda: False,
    )
    assert app_module._build_provider_enricher(denied) is None


# --- level 1 / decision metadata --------------------------------------------

def test_basic_level_is_recorded_without_any_native_or_provider_calls(monkeypatch):
    native_dns = Recorder()
    native_rdap = Recorder()
    ip = Recorder()
    tls = Recorder()
    resolver = _controlled(
        monkeypatch,
        native_dns=native_dns, native_rdap=native_rdap,
        ip_collector=ip, tls_collector=tls,
    )
    facts, enrichment = resolver.resolve("example.com", "example.com")

    assert facts is not None
    assert isinstance(enrichment, ProgressiveEnrichment)
    decision = enrichment.collection_decision
    assert isinstance(decision, CollectionDecision)
    assert decision.level is CollectionLevel.BASIC
    assert "BASIC_DNS" in decision.executed and "BASIC_RDAP" in decision.executed
    assert "DEEP_NATIVE_DISABLED" in decision.skipped
    assert "PROVIDER_ALL_DISABLED" in decision.skipped
    assert enrichment.collection_budgets == {
        "dns_queries": 0, "rdap_requests": 0, "tls_connections": 0,
        "ptr_lookups": 0, "provider_requests": 0,
    }
    assert not native_dns.calls and not native_rdap.calls and not ip.calls and not tls.calls


# --- level 2: deep native ----------------------------------------------------

def test_missing_evidence_enables_extended_dns_with_cname_and_ip_caps(monkeypatch):
    config = ProgressiveConfig(progressive_native=True, extended_dns=True)
    chain = tuple(f"hop{i}.example" for i in range(LIMITS.max_cname_chain + 4))
    native_dns = Recorder(
        NativeDnsEnrichment(
            a=LookupResult(LookupStatus.FOUND, ("1.1.1.1",), "Native DNS", NOW),
            cname_chain=chain,
        )
    )
    native_rdap = Recorder(FakeRdapAttempt())
    resolver = _controlled(
        monkeypatch,
        dns=_dns(False), rdap=_rdap(False), infrastructure=(),
        config=config, native_dns=native_dns, native_rdap=native_rdap,
    )
    facts, enrichment = resolver.resolve("example.com", "example.com")

    decision = enrichment.collection_decision
    assert decision.level is CollectionLevel.DEEP_NATIVE
    assert "EXTENDED_DNS" in decision.executed
    assert "IMPROVED_RDAP" in decision.executed
    assert "MISSING_DNS" in decision.reason_codes
    assert len(native_dns.calls) == 1
    assert facts is not None and facts.a_records == ("1.1.1.1",)
    assert len(enrichment.dns.cname_chain) <= LIMITS.max_cname_chain
    assert enrichment.collection_budgets["dns_queries"] == 1
    assert enrichment.collection_budgets["rdap_requests"] == 1


def test_native_tls_requires_flag_and_owner_authorization(monkeypatch):
    no_auth = ProgressiveConfig(
        progressive_native=True, native_tls=True, extended_dns=False,
    )
    tls = Recorder(_tls_attempt())
    resolver = _controlled(
        monkeypatch, config=no_auth, tls_collector=tls,
    )
    _, enrichment = resolver.resolve("example.com", "example.com")
    assert "NATIVE_TLS_NOT_AUTHORIZED" in enrichment.collection_decision.denied
    assert not tls.calls
    assert enrichment.native_tls_outcome is None

    authorized = ProgressiveConfig(
        progressive_native=True, native_tls=True,
        owner_authorization="owner-approved",
    )
    tls2 = Recorder(_tls_attempt())
    resolver2 = _controlled(
        monkeypatch, config=authorized, tls_collector=tls2,
    )
    facts2, enrichment2 = resolver2.resolve("example.com", "example.com")
    assert "NATIVE_TLS" in enrichment2.collection_decision.executed
    assert len(tls2.calls) == 1
    assert tls2.calls[0][1]["allow_private_target"] is False
    assert enrichment2.native_tls_outcome == "found"
    assert facts2 is not None and facts2.tls_issuer == "Test CA"
    assert enrichment2.collection_budgets["tls_connections"] == 1


# --- level 3: provider -------------------------------------------------------

def test_provider_requires_flag_authorization_policy_and_durable_quota(monkeypatch):
    denied_config = ProgressiveConfig(
        progressive_native=True, ipinfo=True, quota_available=lambda: True,
    )
    seam = Recorder({"8.8.8.8": {"asn": "AS15169"}})
    resolver = _controlled(
        monkeypatch, config=denied_config, provider_enricher_seam=seam,
    )
    _, enrichment = resolver.resolve("example.com", "example.com")
    assert "PROVIDER_NOT_AUTHORIZED" in enrichment.collection_decision.denied
    assert not seam.calls

    no_quota = ProgressiveConfig(
        progressive_native=True, ipinfo=True,
        owner_authorization="owner-approved", quota_available=lambda: False,
    )
    seam2 = Recorder({"8.8.8.8": {"asn": "AS15169"}})
    resolver2 = _controlled(
        monkeypatch, config=no_quota, provider_enricher_seam=seam2,
    )
    _, enrichment2 = resolver2.resolve("example.com", "example.com")
    assert "IPINFO_NO_DURABLE_QUOTA" in enrichment2.collection_decision.unavailable
    assert not seam2.calls

    allowed = ProgressiveConfig(
        progressive_native=True, ipinfo=True,
        owner_authorization="owner-approved", quota_available=lambda: True,
    )
    seam3 = Recorder({"8.8.8.8": {"asn": "AS15169"}})
    resolver3 = _controlled(
        monkeypatch, config=allowed, provider_enricher_seam=seam3,
    )
    facts3, enrichment3 = resolver3.resolve("example.com", "example.com")
    assert "PROVIDER_IPINFO" in enrichment3.collection_decision.executed
    assert enrichment3.collection_decision.level is CollectionLevel.PROVIDER
    assert enrichment3.provider_labels == {"8.8.8.8": {"asn": "AS15169"}}
    assert facts3 is not None and facts3.asn == "AS15169"
    assert enrichment3.collection_budgets["provider_requests"] == 1


def test_policy_denied_and_provider_failure_are_contained(monkeypatch):
    denied = ProgressiveConfig(
        progressive_native=True, certificate_fallback=True,
        owner_authorization="owner-approved", quota_available=lambda: True,
    )
    seam = Recorder({"8.8.8.8": {"value": "x"}})
    resolver = _controlled(
        monkeypatch, config=denied, provider_enricher_seam=seam,
    )
    facts, enrichment = resolver.resolve("example.com", "example.com")
    assert any(code.startswith("PROVIDER_POLICY_") for code in enrichment.collection_decision.denied)
    assert not seam.calls
    assert facts is not None and enrichment.provider_labels == {}
    assert facts.asn is None  # native-only projection; no synthetic provider fact

    def broken(_addresses):
        raise RuntimeError("provider outage")

    allowed = ProgressiveConfig(
        progressive_native=True, ipinfo=True,
        owner_authorization="owner-approved", quota_available=lambda: True,
    )
    resolver2 = _controlled(
        monkeypatch, config=allowed, provider_enricher_seam=broken,
    )
    facts2, enrichment2 = resolver2.resolve("example.com", "example.com")
    assert facts2 is not None
    assert enrichment2.provider_labels == {}
    assert "PROVIDER_NO_EVIDENCE" in enrichment2.collection_decision.reason_codes
    assert facts2.asn is None  # no benignness inference, no synthetic fallback


# --- budgets, duplicates, cancellation ---------------------------------------

def test_budget_ceiling_blocks_all_escalation(monkeypatch):
    config = ProgressiveConfig(
        progressive_native=True, extended_dns=True, native_tls=True, ipinfo=True,
        owner_authorization="owner-approved", quota_available=lambda: True,
    )
    budget = BudgetLedger(
        max_dns_queries=0, max_rdap_requests=0, max_tls_connections=0,
        max_ptr_lookups=0, max_provider_requests=0,
    )
    native_dns = Recorder()
    native_rdap = Recorder()
    tls = Recorder()
    seam = Recorder()
    resolver = _controlled(
        monkeypatch, dns=_dns(False), rdap=_rdap(False), infrastructure=(),
        config=config, budget=budget, native_dns=native_dns,
        native_rdap=native_rdap, tls_collector=tls, provider_enricher_seam=seam,
    )
    _, enrichment = resolver.resolve("example.com", "example.com")
    exhausted = enrichment.collection_decision.budget_exhausted
    assert "DNS_QUERY_BUDGET" in exhausted
    assert "RDAP_REQUEST_BUDGET" in exhausted
    assert "TLS_CONNECTION_BUDGET" in exhausted
    assert "PROVIDER_REQUEST_BUDGET" in exhausted
    assert not native_dns.calls and not native_rdap.calls and not tls.calls and not seam.calls
    assert not any(enrichment.collection_budgets.values())


def test_duplicate_addresses_are_not_expanded_and_ip_cap_is_respected(monkeypatch):
    addresses = ("8.8.8.8", "8.8.8.8", "1.1.1.1", "1.1.1.1")
    dns = DnsEnrichment(a=LookupResult(LookupStatus.FOUND, addresses, "System DNS", NOW))
    config = ProgressiveConfig(
        progressive_native=True, ipinfo=True,
        owner_authorization="owner-approved", quota_available=lambda: True,
    )
    seam = Recorder({ip: {"value": ip} for ip in addresses})
    resolver = _controlled(
        monkeypatch, dns=dns, config=config, provider_enricher_seam=seam,
    )
    _, enrichment = resolver.resolve("example.com", "example.com")
    unique = {item.address for item in enrichment.infrastructure}
    assert len(unique) == len(enrichment.infrastructure) == 2
    assert set(enrichment.provider_labels) <= unique
    assert len(seam.calls[0][0][0]) <= DynamicResolver.IP_CAP


def test_cancellation_defers_levels_and_stops_multi_address_loop(monkeypatch):
    cancelled = ProgressiveConfig(
        progressive_native=True, extended_dns=True, native_tls=True,
        owner_authorization="owner-approved", cancelled=lambda: True,
    )
    native_dns = Recorder()
    resolver = _controlled(
        monkeypatch, dns=_dns(False), rdap=_rdap(False), infrastructure=(),
        config=cancelled, native_dns=native_dns,
    )
    _, enrichment = resolver.resolve("example.com", "example.com")
    assert "COLLECTION_CANCELLED" in enrichment.collection_decision.deferred
    assert not native_dns.calls
    assert enrichment.collection_decision.level is CollectionLevel.BASIC

    # Cancellation part-way through the deep-native IP loop keeps prior evidence.
    calls = {"n": 0}

    def cancel_after_first_address():
        calls["n"] += 1
        return calls["n"] > 2  # false in select, false once in the loop, then true

    midway = ProgressiveConfig(
        progressive_native=True, cancelled=cancel_after_first_address,
    )
    two_addresses = DnsEnrichment(
        a=LookupResult(
            LookupStatus.FOUND, ("8.8.8.8", "1.1.1.1"), "System DNS", NOW
        )
    )
    ip = Recorder(_infra("8.8.8.8")[0])
    resolver2 = _controlled(
        monkeypatch, dns=two_addresses, infrastructure=(),
        config=midway, ip_collector=ip,
    )
    _, enrichment2 = resolver2.resolve("example.com", "example.com")
    assert "COLLECTION_CANCELLED" in enrichment2.collection_decision.reason_codes
    assert len(ip.calls) == 1
    collected = [
        item for item in enrichment2.infrastructure
        if item.registration.status is not LookupStatus.NOT_COLLECTED
    ]
    assert len(collected) == 1  # partial evidence preserved, nothing synthesized


# --- level 4: website path / service-level sharing ---------------------------

def test_url_inspection_shares_decision_and_infrastructure_projection(monkeypatch):
    config = ProgressiveConfig(progressive_native=True, extended_dns=True)
    eligibility = CollectionEligibility(
        candidate_eligible=True, website_inspection_enabled=False,
    )
    direct = _controlled(
        monkeypatch, config=config, eligibility=eligibility,
    )
    facts, enrichment = direct.resolve("example.com", "example.com")

    via_service = _controlled(
        monkeypatch, config=config, eligibility=eligibility,
    )
    evaluation = asyncio.run(
        evaluate_url_risk(
            "https://example.com/login", "example",
            browser_service=None, resolver=via_service,
        )
    )

    assert list(evaluation.infrastructure.ips) == ["8.8.8.8"]
    assert evaluation.infrastructure.asn == facts.asn
    assert evaluation.infrastructure.rdns == facts.rdns
    assert evaluation.registration.registrar == "Improved Registrar"
    # Both paths select the same level from the same policy/config. Website
    # inspection stays external; this collection path adds no visual intelligence.
    assert enrichment.collection_decision.level is CollectionLevel.DEEP_NATIVE
    assert "WEBSITE_EXISTING_PATH" not in enrichment.collection_decision.executed
