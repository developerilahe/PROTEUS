"""CP9.1F final consistency regression tests."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from core.analysis.impact import assess_business_impact
from core.enrichment.models import DnsEnrichment, DomainEnrichment, LookupResult, LookupStatus
from core.exporters import CSV_COLUMNS, export_csv, export_json, generate_misp_event, generate_takedown_report
from core.intel import build_geo_data
from core.intelligence.adapters import observations_from_enrichment
from core.intelligence.assessment import assess_evidence, legacy_assessment
from core.intelligence.evidence import (
    CollectionStatus,
    EvidenceType,
    VerificationDimension,
    make_observation,
)
from core.intelligence.freshness import FreshnessState, classify_freshness, freshness_for_evidence
from core.verification import EvidencePolarity
from core.models import Candidate, DnsFacts, Finding
from core.permutations import generate
from core.schemas import (
    EvidenceObservationSchema,
    FindingSchema,
    ThreatAssessmentSchema,
    VerificationSchema,
)
from core import ai_analyst

NOW = "2026-06-01T00:00:00+00:00"
OLD = "2026-05-01T00:00:00+00:00"
FUTURE = "2026-07-01T00:00:00+00:00"


def _candidate(domain="acmecorp-login.example"):
    return Candidate(
        domain=domain, ascii_form=domain, registrable=domain,
        family="keyword", rule="brand_plus_token", technique="combosquatting",
        importance="High", weight=70,
    )


def _finding(domain="acmecorp-login.example", *, modern=True, tier="HIGH", country="US"):
    candidate = _candidate(domain)
    facts = DnsFacts(
        a_records=("203.0.113.10",), source="LIVE PUBLIC",
        dns_status="resolved", country=country, observed_at=NOW,
    )
    finding = FindingSchema(
        brand="acmecorp.com",
        candidate={**candidate.__dict__, "provenance": dict(candidate.provenance)},
        facts=facts.__dict__, signals=[], tier=tier, score=70, similarity_pct=95,
        mutation_type="Test", status="LIVE INFRA",
    )
    if modern:
        assessment = assess_evidence(
            verification={"observation": "CURRENT_OBSERVATION", "dns": "RESOLVING"},
            observations=[], correlation=None, inspection=None,
            candidate={"technique": "combosquatting"}, similarity_pct=95,
        )
        finding.threat_assessment = ThreatAssessmentSchema.from_assessment(assessment)
        finding.primary_threat_tier = assessment.threat_risk_tier
        finding.assessment_basis = "evidence_aware"
    else:
        finding.threat_assessment = ThreatAssessmentSchema.from_assessment(legacy_assessment())
        finding.primary_threat_tier = finding.tier.value
        finding.assessment_basis = "legacy"
    return finding


# --- freshness policy -------------------------------------------------------

def test_freshness_states_from_timestamps() -> None:
    assert classify_freshness(observed_at=NOW, ttl_seconds=300, now=NOW) is FreshnessState.CURRENT
    assert classify_freshness(observed_at=OLD, ttl_seconds=300, now=NOW) is FreshnessState.STALE
    assert classify_freshness(observed_at=NOW, expires_at=OLD, now=NOW) is FreshnessState.EXPIRED
    assert classify_freshness(observed_at=NOW, historical=True, now=NOW) is FreshnessState.HISTORICAL
    assert classify_freshness(observed_at=FUTURE, ttl_seconds=300, now=NOW) is FreshnessState.FUTURE
    assert classify_freshness(observed_at=None, now=NOW) is FreshnessState.UNKNOWN
    naive = "2026-06-01T00:00:00"
    assert classify_freshness(observed_at=naive, ttl_seconds=300, now=NOW) is FreshnessState.CURRENT


def test_freshness_uses_source_specific_ttl_and_ct_is_historical() -> None:
    assert freshness_for_evidence(EvidenceType.DNS_A, observed_at=OLD, now=NOW) is FreshnessState.STALE
    assert freshness_for_evidence(EvidenceType.RDAP_REGISTRATION, observed_at=OLD, now=NOW) is FreshnessState.STALE
    assert freshness_for_evidence(
        EvidenceType.CERTIFICATE_OBSERVATION, observed_at=NOW, now=NOW
    ) is FreshnessState.HISTORICAL


def test_adapter_derives_freshness_from_original_observation_time() -> None:
    enrichment = DomainEnrichment(
        domain="acmecorp.example", registrable="acmecorp.example",
        dns=DnsEnrichment(
            a=LookupResult(LookupStatus.FOUND, ("203.0.113.10",), "System DNS", OLD)
        ),
    )
    observations = observations_from_enrichment(
        "acmecorp.example", enrichment=enrichment, scan_started_at=NOW
    )
    a_record = next(o for o in observations if o.evidence_type is EvidenceType.DNS_A)
    assert a_record.freshness in {"STALE", "EXPIRED"}
    assert a_record.status == "CACHE_HIT"
    assert a_record.observed_at == OLD


def test_failed_ct_lookup_is_not_labelled_historical() -> None:
    enrichment = DomainEnrichment(
        domain="acmecorp.example", registrable="acmecorp.example",
        certificates=LookupResult(
            LookupStatus.LOOKUP_FAILED, source="crt.sh", checked_at=OLD,
            detail="Lookup timed out",
        ),
    )
    observations = observations_from_enrichment("acmecorp.example", enrichment=enrichment)
    certificate = next(
        o for o in observations if o.evidence_type is EvidenceType.CERTIFICATE_OBSERVATION
    )
    assert certificate.status == "ERROR"
    assert certificate.polarity == EvidencePolarity.INCONCLUSIVE
    assert certificate.freshness == "UNKNOWN"


def test_unavailable_provider_is_not_an_evidence_source() -> None:
    from core.verification import assess_verification

    enrichment = DomainEnrichment(
        domain="acmecorp.example", registrable="acmecorp.example",
        reputation=LookupResult(
            LookupStatus.SOURCE_UNAVAILABLE, source="VirusTotal / URLhaus",
            detail="No reputation API credentials configured",
        ),
        rdap=LookupResult(
            LookupStatus.FOUND,
            type("R", (), {"registrar": "Stub"})(), "rdap.example", NOW,
        ),
    )
    verification = assess_verification(
        "acmecorp.example", _candidate(), None, enrichment=enrichment
    )
    assert "VirusTotal / URLhaus" not in verification.evidence_sources
    assert "rdap.example" in verification.evidence_sources


def test_benign_similarity_does_not_produce_immediate_threat_wording() -> None:
    impact = assess_business_impact(
        "example.com", 0, [], similarity_pct=100
    )
    assert "Immediate threats" not in impact.summary
    assert "Potential harm categories" in impact.summary
    assert any("Monitor the domain" in item for item in impact.recommended_remediation)


def test_assessment_consumes_derived_freshness_without_adapter_flag() -> None:
    observation = make_observation(
        domain="acmecorp.example", evidence_type=EvidenceType.THREAT_REPORT,
        dimension=VerificationDimension.INTELLIGENCE,
        provider_id="vt", upstream_source="feed", observed_at=OLD,
        collected_at=NOW, polarity=EvidencePolarity.POSITIVE,
        value="abuse", freshness="STALE",
    )
    result = assess_evidence(
        verification={"observation": "CURRENT_OBSERVATION"},
        observations=[observation.to_dict()], correlation=None, inspection=None,
        candidate={}, threat_intel={"blocklists": ["list"]},
    )
    assert any("stale or expired" in item.lower() for item in result.limitations)
    assert not any(item.category == "REPORTED_ABUSE" for item in result.contributions)


# --- geo consistency --------------------------------------------------------

def test_geo_uses_modern_tier_for_modern_findings() -> None:
    modern = _finding("one.example", modern=True, country="US")
    modern.primary_threat_tier = "HIGH"
    legacy = _finding("two.example", modern=False, tier="HIGH", country="US")
    data = build_geo_data(
        [modern, legacy],
        primary_tier_by_domain={f.candidate.domain: f.primary_threat_tier for f in (modern, legacy)},
    )
    point = data[0]
    assert point["count"] == 2
    assert point["threats"] == 2  # legacy field unchanged
    assert point["evidence_tier_counts"] == {"HIGH": 2}
    assert point["evidence_aware_highest_severity"] == "HIGH"
    assert point["threat_tier_basis"] == "mixed"


def test_geo_undetermined_is_not_counted_as_threat() -> None:
    finding = _finding("unknown.example", modern=True, country="DE")
    finding.primary_threat_tier = "UNDETERMINED"
    data = build_geo_data([finding], {"unknown.example": "UNDETERMINED"})
    assert data[0]["evidence_tier_counts"] == {"UNDETERMINED": 1}
    assert data[0]["evidence_aware_highest_severity"] is None
    assert data[0]["threat_tier_basis"] == "evidence_aware"


# --- candidate total semantics ---------------------------------------------

def test_candidate_total_payload_marker_is_deterministic() -> None:
    from tests.cp91e import consistency  # noqa: F401 - ensures package import works
    from persistence.service import DISCOVERY_CANDIDATE_STATUS

    assert DISCOVERY_CANDIDATE_STATUS == "DISCOVERY CANDIDATE"
    # Below / exactly at / above the display cap.
    from core.intelligence.orchestrator import VerificationScheduler
    candidates = generate("acmecorp.com", max_candidates=5000)
    for limit in (1, 250, 300):
        plan = VerificationScheduler(max_requests=0).plan(candidates[:limit])
        assert plan.counters.budget_exhausted == limit
    assert len(generate("acmecorp.com", max_candidates=250)) <= 250


# --- AI context and exports -------------------------------------------------

def test_ai_prompts_use_evidence_aware_policy() -> None:
    for prompt in (ai_analyst._EXPLAIN_SYSTEM, ai_analyst._ASSISTANT_SYSTEM):
        assert "primary_threat_tier" in prompt
        assert "UNDETERMINED" in prompt
        assert "legacy" in prompt.lower()
    assert "Risk score (0-100) maps to CRITICAL" not in ai_analyst._ASSISTANT_SYSTEM


def test_ai_snapshot_includes_assessment_and_limits_legacy() -> None:
    finding = _finding(modern=True)
    finding.evidence_observations = []
    snapshot = ai_analyst._safe_finding_snapshot(
        finding.candidate.domain, finding.model_dump(mode="json"), trusted={}
    )
    assert snapshot["primary_threat_tier"] == finding.primary_threat_tier
    assert snapshot["assessment_basis"] == "evidence_aware"
    assert snapshot["threat_assessment"]["assessment_version"] == "cp91d-1"


def test_exports_carry_primary_classification() -> None:
    finding = _finding(modern=True)
    payload = json.loads(export_json([finding], brand="acmecorp.com"))
    record = payload["findings"][0]
    assert record["primary_threat_tier"] == finding.primary_threat_tier
    assert record["assessment_basis"] == "evidence_aware"
    assert set(export_csv([finding]).splitlines()[0].split(",")) == set(CSV_COLUMNS)
    misp = generate_misp_event(finding)
    assert any(tag["name"].startswith("threat-tier:") for tag in misp["Event"]["Tag"])
    report = generate_takedown_report(finding)
    assert "RISK ASSESSMENT" in report
    assert "No takedown is justified" in report
    assert "Suspend or sinkhole" not in report


# --- static frontend source policy -----------------------------------------

def test_static_frontend_uses_primary_tier_helpers() -> None:
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1] / "static" / "app.js").read_text(encoding="utf-8")
    assert "function primaryTierOf(f)" in source
    assert "function geoThreatSeverityOf(g)" in source
    assert "tier-${primaryTierOf(f)}" in source
