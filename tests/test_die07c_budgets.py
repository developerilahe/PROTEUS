"""DIE-07C budget reconciliation for the DIE-07B eight-candidate benchmark.

The benchmark artifact reports 8 provider calls, 8 PTR calls and 12 TLS
collector calls for eight candidates. These are *scan-wide totals* produced by
the benchmark harness with its own deliberately raised BudgetLedger ceilings
and a counter that mixes baseline certificate observations with genuine native
TLS connections. This module reproduces those numbers from the real policy and
ledger code with controlled inputs, and contrasts them with production caps.

No live network, no database, no provider activation.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from core.enrichment.models import (
    DnsEnrichment,
    DomainEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.models import DnsFacts
from core.permutations import (
    GLOBAL_CANDIDATE_CAP,
    TECHNIQUE_CANDIDATE_CAP,
    VERIFICATION_REQUEST_CAP,
)
from core.progressive import (
    BudgetLedger,
    CollectionEligibility,
    ProgressiveConfig,
    ProgressivePolicy,
)
from core.resolver import DynamicResolver

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "docs/intelligence/benchmarks/artifacts/die07b_performance.json"
NOW = "2026-11-29T00:00:00+00:00"
NOW_DT = datetime(2026, 11, 29, tzinfo=timezone.utc)


def _basic(domain: str):
    """Real, deterministic fact/enrichment inputs mirroring the benchmark."""
    dns = DnsEnrichment(
        a=LookupResult(LookupStatus.FOUND, data=("8.8.8.8",), source="System DNS", checked_at=NOW),
    )
    rdap = LookupResult(
        LookupStatus.FOUND,
        data=Registration(registrar="Controlled Registrar", registration_date="2026-01-01"),
        source="RDAP:controlled", checked_at=NOW,
    )
    certificates = LookupResult(LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW)
    infrastructure = (
        IpInfrastructure(
            "8.8.8.8",
            registration=LookupResult(
                LookupStatus.FOUND,
                data=NetworkRegistration(name="CTRL", handle="NET-CTRL", country_code="US"),
                source="RDAP:arin", checked_at=NOW,
            ),
            ptr=LookupResult(
                LookupStatus.FOUND, data=("controlled.example",), source="PTR", checked_at=NOW
            ),
        ),
    )
    enrichment = DomainEnrichment(
        domain, domain, rdap=rdap, dns=dns,
        certificates=certificates, infrastructure=infrastructure,
    )
    facts = DnsFacts(
        a_records=("8.8.8.8",), created_days_ago=1, registrar="Controlled Registrar",
        source="LIVE PUBLIC", dns_status="resolved", observed_at=NOW,
    )
    return facts, enrichment


def _replay(candidates: int, ledger: BudgetLedger) -> dict[str, int]:
    """Mirror the benchmark's per-candidate accounting with real policy code."""
    config = ProgressiveConfig(
        progressive_native=True, extended_dns=True, native_tls=True, ipinfo=True,
        owner_authorization="owner-approved-controlled-die07c",
        environment="experimental", quota_available=lambda: True,
        now_fn=lambda: NOW_DT,
    )
    eligibility = CollectionEligibility(
        permitted_collections=("native_tls", "ip_rdap_ptr")
    )
    policy = ProgressivePolicy()
    calls = {"dns": 0, "rdap": 0, "tls": 0, "ptr": 0, "provider": 0}
    for index in range(candidates):
        domain = f"acmecorp{index + 1}-login.example"
        facts, enrichment = _basic(domain)
        # Baseline path: one DNS, one RDAP and one bounded certificate
        # observation per candidate (the last is NOT a TLS connection).
        calls["dns"] += 1
        calls["rdap"] += 1
        calls["tls"] += 1
        decision = policy.select(
            facts=facts, enrichment=enrichment, eligibility=eligibility,
            config=config, budgets=ledger,
        )
        executed = set(decision.executed)
        addresses = tuple(facts.a_records)
        if "EXTENDED_DNS" in executed and ledger.record("dns_queries"):
            calls["dns"] += 1
        if "IMPROVED_RDAP" in executed and ledger.record("rdap_requests"):
            calls["rdap"] += 1
        if "NATIVE_TLS" in executed and ledger.record("tls_connections"):
            calls["tls"] += 1
        if "IP_RDAP_PTR" in executed:
            for _address in addresses[: DynamicResolver.IP_CAP]:
                if ledger.record("ptr_lookups"):
                    calls["ptr"] += 1
        if any(code.startswith("PROVIDER_") for code in executed) and ledger.record(
            "provider_requests"
        ):
            calls["provider"] += 1
    return calls


def _artifact() -> dict:
    return json.loads(ARTIFACT.read_text(encoding="utf-8"))


def test_production_caps_are_preserved():
    ledger = BudgetLedger()
    assert (ledger.max_dns_queries, ledger.max_rdap_requests) == (24, 2)
    assert (ledger.max_tls_connections, ledger.max_ptr_lookups) == (1, 4)
    assert ledger.max_provider_requests == 4
    assert (GLOBAL_CANDIDATE_CAP, VERIFICATION_REQUEST_CAP) == (2000, 8)
    assert TECHNIQUE_CANDIDATE_CAP == 250
    assert DynamicResolver.IP_CAP == 4
    # Collection accounting never creates a verification candidate.
    assert ledger.record("tls_connections") is True
    assert ledger.record("tls_connections") is False
    assert ledger.used("tls_connections") == 1


def test_eight_candidate_counts_reproduced_by_harness_ceilings():
    reported = _artifact()["scenarios"]["eight_candidates"]
    assert reported["baseline"]["calls"] == {
        "dns": 8, "rdap": 8, "tls": 8, "ptr": 0, "provider": 0,
        "cache_hits": 0, "deduped_addresses": 0, "partial_failures": 0,
        "reservations": 0, "finalized": 0,
    }
    harness_ledger = BudgetLedger(
        max_dns_queries=24, max_rdap_requests=8, max_tls_connections=4,
        max_ptr_lookups=8, max_provider_requests=8,
    )
    replayed = _replay(8, harness_ledger)
    progressive = reported["progressive"]["calls"]
    for kind, count in replayed.items():
        assert progressive[kind] == count, (kind, progressive[kind], count)
    assert (progressive["dns"], progressive["rdap"], progressive["tls"]) == (16, 16, 12)
    assert (progressive["ptr"], progressive["provider"]) == (8, 8)
    assert harness_ledger.snapshot()["tls_connections"] == 4


def test_tls_twelve_is_eight_baseline_observations_plus_four_connections():
    reported = _artifact()["scenarios"]["eight_candidates"]["progressive"]
    failures = reported["partial_failures"]
    assert failures.count("TLS_CONNECTION_BUDGET") == 4
    assert reported["calls"]["tls"] == 8 + failures.count("TLS_CONNECTION_BUDGET")
    # The baseline collector call is a certificate *observation*, not a socket.
    baseline = _artifact()["scenarios"]["eight_candidates"]["baseline"]
    assert baseline["calls"]["tls"] == 8
    assert baseline["calls"]["ptr"] == baseline["calls"]["provider"] == 0


def test_production_ceilings_are_stricter_than_harness():
    production = _replay(8, BudgetLedger())
    harness = _artifact()["scenarios"]["eight_candidates"]["progressive"]["calls"]
    assert production == {
        "dns": 16, "rdap": 10, "tls": 9, "ptr": 4, "provider": 4,
    }
    for kind in production:
        assert production[kind] <= harness[kind]
    # Scope: the production ledger is one per scan, not per candidate. Eight
    # candidates therefore exhaust the single TLS/RDAP/PTR/provider allowance.
    assert _replay(1, BudgetLedger()) == {
        "dns": 2, "rdap": 2, "tls": 2, "ptr": 1, "provider": 1,
    }
