"""CP9.1A characterization tests for the current detection pipeline.

These tests PASS against current production code and document what it actually
does. Future CP9.1B expectations live in specs/future_behavior.json and are
deliberately not asserted here.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.models import Finding
from core.resolver import DynamicResolver, FixtureResolver
from core.scoring import analyze_candidate
from tests.cp91a import fixtures

BRAND = fixtures.BRAND
FIXTURE_FILE = (
    Path(__file__).resolve().parents[2] / "data" / "fixtures" / "dns_fixture.json"
)
SPEC_FILE = Path(__file__).resolve().parent / "specs" / "future_behavior.json"


def _finding(case_id: str) -> Finding | None:
    evidence = fixtures.evidence_by_id(case_id)
    return analyze_candidate(
        BRAND,
        evidence.candidate,
        evidence.facts,
        allowlist=evidence.allowlist,
        threat_intel=evidence.threat_intel,
    )


# --- Part A: reproduce the generated-only finding problem -----------------

def test_generated_only_candidate_is_risk_scored_without_existence_evidence() -> None:
    evidence = fixtures.evidence_by_id("generated_only")
    assert evidence.facts is None
    assert evidence.enrichment.rdap.status.value == "not_collected"
    assert evidence.enrichment.dns.a.status.value == "not_collected"
    assert evidence.enrichment.certificates.status.value == "not_collected"

    finding = analyze_candidate(
        BRAND, evidence.candidate, evidence.facts, allowlist=evidence.allowlist
    )
    assert finding is not None
    assert finding.score > 0
    assert finding.tier in {"LOW", "WATCH", "HIGH", "CRITICAL"}
    # Every signal is heuristic or lexical; none is an existence observation.
    assert {s.provenance for s in finding.signals} <= {"heuristic", "lexical"}
    assert not any(s.key in {"a_record", "mx_present", "live_dns_resolution"}
                   for s in finding.signals)


def test_no_dns_evidence_still_emits_a_finding() -> None:
    for case_id in ("generated_only", "rdap_not_found", "rdap_unavailable",
                    "dns_timeout", "ct_historical_only"):
        finding = _finding(case_id)
        assert finding is not None, case_id
        assert finding.score > 0, case_id


def test_resolved_dns_adds_an_observed_infrastructure_signal() -> None:
    finding = _finding("dns_resolves")
    assert finding is not None
    keys = {s.key for s in finding.signals}
    assert "a_record" in keys
    a_record = next(s for s in finding.signals if s.key == "a_record")
    assert a_record.provenance == "observed"


def test_registration_evidence_is_not_separately_scored() -> None:
    # Enrichment RDAP state is not passed to calculate_risk in the current path.
    registered = _finding("rdap_registered")
    not_found = _finding("rdap_not_found")
    unavailable = _finding("rdap_unavailable")
    assert registered is not None and not_found is not None and unavailable is not None
    assert registered.score == not_found.score == unavailable.score
    assert not any(
        "rdap" in s.key or "registration" in s.key for s in registered.signals
    )


def test_historical_certificate_evidence_produces_no_current_activity_signal() -> None:
    evidence = fixtures.evidence_by_id("ct_historical_only")
    assert evidence.enrichment.certificates.data is not None
    finding = _finding("ct_historical_only")
    assert finding is not None
    assert not any(
        "cert" in s.key or "ct_" in s.key for s in finding.signals
    )
    # Same score as a generated-only candidate: CT does not change presentation.
    assert finding.score == _finding("generated_only").score


def test_provider_failures_do_not_suppress_findings_or_imply_safety() -> None:
    for case_id in ("rdap_unavailable", "dns_timeout", "provider_rate_limit",
                    "provider_outage"):
        finding = _finding(case_id)
        assert finding is not None, case_id
        assert finding.score > 0, case_id
        assert not any(
            "safe" in s.key.lower() or "benign" in s.key.lower()
            for s in finding.signals
        ), case_id
    rate_limited = fixtures.evidence_by_id("provider_rate_limit").enrichment.rdap
    assert rate_limited.http_status == 429
    assert rate_limited.retry_after_seconds == 60


def test_conflicting_observations_are_retained_not_resolved() -> None:
    evidence = fixtures.evidence_by_id("conflicting_sources")
    assert evidence.enrichment.rdap.status.value == "found"
    assert evidence.facts is not None and evidence.facts.dns_status == "nxdomain"
    assert evidence.threat_intel is not None
    finding = _finding("conflicting_sources")
    assert finding is not None
    assert not any("conflict" in s.key for s in finding.signals)


def test_threat_no_result_is_not_treated_as_a_safety_signal() -> None:
    finding = _finding("threat_no_result")
    assert finding is not None
    assert finding.score > 0
    assert not any("no_report" in s.key for s in finding.signals)


def test_stale_threat_intel_is_suppressed() -> None:
    finding = _finding("stale_evidence")
    assert finding is not None
    assert not any(s.key in {"blocklist_confirmed_hit", "phishing_threat_tag"}
                   for s in finding.signals)


def test_duplicate_upstream_report_is_not_double_counted() -> None:
    single = _finding("threat_match")
    duplicate = _finding("duplicate_upstream_report")
    assert single is not None and duplicate is not None
    assert single.score == duplicate.score
    left, right = fixtures.providers.duplicate_reports()
    assert left["fingerprint"] == right["fingerprint"]
    assert left["source"] != right["source"]


def test_allowlisted_and_owned_candidates_are_excluded() -> None:
    owned = fixtures.evidence_by_id("legitimate_brand")
    assert analyze_candidate(
        BRAND, owned.candidate, owned.facts, allowlist=owned.allowlist
    ) is None
    generated = fixtures.evidence_by_id("generated_only")
    assert analyze_candidate(
        BRAND, generated.candidate, None, allowlist=frozenset({generated.candidate.registrable})
    ) is None


# --- Part A: fixture-mode and offline-mode scans ---------------------------

def test_fixture_mode_resolver_uses_synthetic_facts_only() -> None:
    resolver = FixtureResolver(FIXTURE_FILE)
    known = resolver.lookup("\u0430cmecorp.com")
    assert known is not None
    assert known.source == "OFFLINE FIXTURE"
    generated = fixtures.evidence_by_id("generated_only")
    assert resolver.lookup(generated.candidate.registrable) is None
    finding = analyze_candidate(
        BRAND, generated.candidate, resolver.lookup(generated.candidate.registrable)
    )
    assert finding is not None
    assert finding.score > 0


def test_offline_dynamic_resolver_makes_no_live_enrichment() -> None:
    resolver = DynamicResolver(FIXTURE_FILE, online=False)
    generated = fixtures.evidence_by_id("generated_only")
    facts, enrichment = resolver.resolve(
        generated.candidate.domain, generated.candidate.registrable
    )
    assert facts is None
    assert enrichment.rdap.status.value == "not_collected"
    assert enrichment.collection_note == "Live enrichment disabled"
    assert analyze_candidate(BRAND, generated.candidate, facts) is not None


# --- Part A: future behavior is specified, not silently applied ------------

def test_future_expectations_are_machine_readable_and_not_yet_active() -> None:
    spec = json.loads(SPEC_FILE.read_text(encoding="utf-8"))
    assert spec["checkpoint"] == "CP9.1B"
    assert spec["activation"] == "explicit-cp91b-owner-approval"
    assert len(spec["expectations"]) >= 7
    assert {item["id"] for item in spec["expectations"]} >= {
        "generated_only_not_verified_finding",
        "registration_dns_states_distinct",
        "unknown_is_not_unregistered",
        "provider_failure_is_not_safety",
        "historical_is_not_current",
        "provenance_preserved",
        "fixture_live_distinction_preserved",
    }
    # The generated-only finding still exists today: the spec is not enforced.
    assert _finding("generated_only") is not None
