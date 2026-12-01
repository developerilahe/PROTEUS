"""CP9.1B activation of the eight CP9.1A future expectations.

These tests EXECUTE the verification-first rules against all 21 deterministic
fixtures. They are not documentation-only specifications.
"""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from core.exporters import export_csv, export_json, generate_misp_event, generate_takedown_report
from core.schemas import (
    DiscoveryCandidateSchema,
    FindingSchema,
    ScanResults,
    VerificationSchema,
)
from core.scoring import analyze_candidate
from core.verification import (
    DnsState,
    EvidenceDisposition,
    IntelligenceState,
    ObservationClass,
    RegistrationState,
    WebsiteState,
    assess_verification,
    disposition,
    should_emit_finding,
)

from tests.cp91a import fixtures

SPEC = Path(__file__).resolve().parent / "specs" / "future_behavior.json"


def _candidate_payload(finding) -> dict:
    payload = asdict(finding.candidate)
    payload["provenance"] = dict(finding.candidate.provenance)
    return payload


def _inspection(case: fixtures.FixtureCase) -> dict | None:
    if case.http == "active":
        return {"final_url": f"https://{case.domain}/", "stub": True}
    if case.http == "timeout":
        return {"errors": [{"kind": "timeout"}], "stub": True}
    return None


def _assessment(case_id: str):
    evidence = fixtures.evidence_by_id(case_id)
    return assess_verification(
        fixtures.BRAND,
        evidence.candidate,
        evidence.facts,
        enrichment=evidence.enrichment,
        threat_intel=evidence.threat_intel,
        inspection=_inspection(evidence.case),
    )


def _finding(case_id: str):
    evidence = fixtures.evidence_by_id(case_id)
    return analyze_candidate(
        fixtures.BRAND,
        evidence.candidate,
        evidence.facts,
        allowlist=evidence.allowlist,
        threat_intel=evidence.threat_intel,
    )


# --- 1. generated-only candidates excluded from verified findings ----------

def test_generated_only_candidates_are_not_evidence_backed_findings() -> None:
    for case_id in ("generated_only", "benign_lookalike"):
        assessment = _assessment(case_id)
        assert assessment.observation is ObservationClass.GENERATED_ONLY, case_id
        assert assessment.eligible is False, case_id
        assert disposition(assessment) is EvidenceDisposition.DISCOVERY_CANDIDATE
        # The lexical scorer may still emit a heuristic finding; the
        # verification gate prevents it from reaching the findings list.
        assert _finding(case_id) is not None
        assert should_emit_finding(True, assessment) is False
        assert should_emit_finding(False, assessment) is False
        assert should_emit_finding(True, _assessment("dns_resolves")) is True
        schema = VerificationSchema.from_assessment(assessment)
        assert schema.eligible is False
        assert schema.label.startswith("Generated candidate")


# --- 2. registration and DNS states stay separate ---------------------------

def test_registration_and_dns_states_remain_separate() -> None:
    registered = _assessment("rdap_registered")
    resolving = _assessment("dns_resolves")
    negative = _assessment("dns_nxdomain")
    registered_no_dns = _assessment("registered_no_dns")

    assert registered.registration is RegistrationState.REGISTERED
    assert registered.dns is DnsState.UNKNOWN
    assert resolving.registration is RegistrationState.UNKNOWN
    assert resolving.dns is DnsState.RESOLVING
    assert negative.registration is RegistrationState.UNKNOWN
    assert negative.dns is DnsState.NON_RESOLVING
    assert registered_no_dns.registration is RegistrationState.REGISTERED
    assert registered_no_dns.dns is DnsState.UNKNOWN


# --- 3. unknown is not unregistered -----------------------------------------

def test_unknown_is_not_treated_as_unregistered() -> None:
    for case_id in ("rdap_unavailable", "dns_timeout", "provider_rate_limit",
                    "provider_outage"):
        assessment = _assessment(case_id)
        assert assessment.registration is RegistrationState.UNKNOWN, case_id
        assert assessment.dns is DnsState.UNKNOWN, case_id
        assert "unregistered" not in assessment.label.lower(), case_id
        assert "not registered" not in assessment.label.lower(), case_id
    negative = _assessment("rdap_not_found")
    assert negative.registration is RegistrationState.NOT_REGISTERED


# --- 4. provider failure reduces completeness, not safety -------------------

def test_provider_failure_reduces_completeness_not_safety() -> None:
    for case_id in ("rdap_unavailable", "dns_timeout", "provider_rate_limit",
                    "provider_outage"):
        assessment = _assessment(case_id)
        assert assessment.observation is ObservationClass.INCONCLUSIVE, case_id
        assert assessment.eligible is False, case_id
        assert assessment.intelligence is IntelligenceState.UNAVAILABLE, case_id
        assert "inconclusive" in assessment.label.lower(), case_id
        assert "safe" not in assessment.label.lower(), case_id
    limited = fixtures.evidence_by_id("provider_rate_limit").enrichment.rdap
    assert limited.http_status == 429
    assert limited.retry_after_seconds == 60


# --- 5. historical CT evidence is not current activity ----------------------

def test_historical_certificate_evidence_is_not_current_activity() -> None:
    assessment = _assessment("ct_historical_only")
    assert assessment.certificate_observed is True
    assert assessment.observation is ObservationClass.HISTORICAL_OBSERVATION
    assert assessment.website is WebsiteState.NOT_CHECKED
    assert assessment.dns is DnsState.UNKNOWN
    assert assessment.eligible is True  # relevant, but clearly labelled historical
    assert "historical" in assessment.label.lower()
    assert "current activity unknown" in assessment.label.lower()


# --- 6. provenance preserved -------------------------------------------------

def test_evidence_backed_findings_preserve_provenance() -> None:
    assessment = _assessment("threat_match")
    assert assessment.intelligence is IntelligenceState.REPORTED_ABUSE
    assert "stub:reputation" in assessment.evidence_sources
    assert "stub:system-dns" in assessment.evidence_sources
    assert assessment.eligible is True
    duplicate = _assessment("duplicate_upstream_report")
    assert duplicate.evidence_sources
    assert len(duplicate.evidence_sources) <= len(assessment.evidence_sources) + 1


# --- 7. fixture/live provenance remains distinct -----------------------------

def test_fixture_and_live_provenance_remain_distinct() -> None:
    from core.models import DnsFacts

    live = _assessment("dns_resolves")
    assert live.provenance == "live"
    offline_facts = DnsFacts(
        a_records=("203.0.113.10",), source="OFFLINE FIXTURE", dns_status="resolved"
    )
    evidence = fixtures.evidence_by_id("dns_resolves")
    offline = assess_verification(
        fixtures.BRAND, evidence.candidate, offline_facts,
        enrichment=evidence.enrichment,
    )
    assert offline.provenance == "fixture"
    assert offline.dns is DnsState.RESOLVING
    legacy = VerificationSchema()
    assert legacy.observation is ObservationClass.LEGACY_UNKNOWN
    assert legacy.provenance == "unknown"
    assert legacy.label.startswith("Legacy finding")


# --- 8. API and frontend contracts represent verification --------------------

def test_api_contract_represents_verification_and_candidates() -> None:
    assessment = _assessment("dns_resolves")
    finding = _finding("dns_resolves")
    assert finding is not None
    schema = VerificationSchema.from_assessment(assessment)
    payload = FindingSchema(
        brand=fixtures.BRAND,
        candidate=_candidate_payload(finding),
        facts=None,
        signals=[],
        tier=finding.tier,
        score=finding.score,
        similarity_pct=finding.similarity_pct,
        mutation_type=finding.mutation_type,
        status="UNRESOLVED",
        verification=schema,
    )
    dumped = payload.model_dump(mode="json")
    assert dumped["verification"]["observation"] == "CURRENT_OBSERVATION"
    assert dumped["verification"]["dns"] == "RESOLVING"
    assert dumped["verification"]["registration"] == "UNKNOWN"

    candidate_schema = DiscoveryCandidateSchema(
        domain="acmecorp-4uth.example",
        ascii_form="acmecorp-4uth.example",
        registrable="acmecorp-4uth.example",
        technique="suffix_addition",
        rule="append_token",
        importance="High",
        weight=70,
        provenance={"source": "permutation"},
        verification=VerificationSchema.from_assessment(_assessment("generated_only")),
    )
    assert "score" not in DiscoveryCandidateSchema.model_fields
    assert "tier" not in DiscoveryCandidateSchema.model_fields
    results = ScanResults(
        scan_id="00000000-0000-0000-0000-000000000001",
        brand=fixtures.BRAND,
        scan_pass=1,
        online_enrich=False,
        inspect_websites=False,
        generated=21,
        tiers={},
        impact={},
        findings=[payload],
        geo=[],
        clusters=[],
        discovery_candidates=[candidate_schema],
        discovery_candidates_total=2,
        completed_at="2026-01-15T12:00:00+00:00",
    )
    assert results.model_dump(mode="json")["discovery_candidates"][0]["verification"]["observation"] == "GENERATED_ONLY"


# --- activation and whole-dataset checks -------------------------------------

def test_future_spec_is_activated_by_cp91b() -> None:
    spec = json.loads(SPEC.read_text(encoding="utf-8"))
    assert spec["activated_by"] == "CP9.1B"
    assert Path(spec["activated_tests"]).name == "test_cp91b_activation.py"


def test_all_21_fixture_cases_are_classified() -> None:
    rows = []
    for case in fixtures.CASES:
        assessment = _assessment(case.id)
        schema = VerificationSchema.from_assessment(assessment)
        rows.append((case.id, schema.eligible, schema.observation))
    assert len(rows) == 21
    assert {row[0] for row in rows} == {case.id for case in fixtures.CASES}
    assert sum(1 for row in rows if not row[1]) == 6  # generated-only / inconclusive
    assert all(isinstance(row[2], str) for row in rows)


def test_exports_include_verification_without_inventing_candidate_risk() -> None:
    finding = _finding("dns_resolves")
    assert finding is not None
    # API exports operate on FindingSchema objects returned by persistence.
    schema = FindingSchema(
        brand=fixtures.BRAND,
        candidate=_candidate_payload(finding),
        facts=None,
        signals=[],
        tier=finding.tier,
        score=finding.score,
        similarity_pct=finding.similarity_pct,
        mutation_type=finding.mutation_type,
        status="UNRESOLVED",
        verification=VerificationSchema.from_assessment(_assessment("dns_resolves")),
    )
    payload = json.loads(export_json([schema], brand=fixtures.BRAND))
    assert payload["findings"][0]["verification"]["dns"] == "RESOLVING"
    header = export_csv([schema]).splitlines()[0]
    assert "verification_observation" in header
    misp = generate_misp_event(schema)
    assert any(t["name"].startswith("verification:") for t in misp["Event"]["Tag"])
    report = generate_takedown_report(schema)
    assert "VERIFICATION (CP9.1B)" in report
