"""CP9.1E end-to-end integration and consistency tests."""
from __future__ import annotations

import json
from enum import Enum

from core.analysis.impact import assess_business_impact
from core.intelligence.assessment import assess_evidence
from core.permutations import generate
from core.schemas import FindingSchema, ThreatAssessmentSchema
from core.verification import assess_verification

from app import _align_cluster_assessments, apply_primary_classification
from tests.cp91a import fixtures


def _verification_dict(assessment) -> dict:
    return {
        key: value.value if isinstance(value, Enum) else value
        for key, value in assessment.__dict__.items()
    }


def _finding(*, modern: bool = True, tier: str = "HIGH") -> FindingSchema:
    candidate = generate("acmecorp.com", max_candidates=1)[0]
    finding = FindingSchema(
        brand="acmecorp.com",
        candidate={**candidate.__dict__, "provenance": dict(candidate.provenance)},
        facts=None, signals=[], tier=tier, score=70, similarity_pct=95,
        mutation_type="Test", status="UNRESOLVED",
    )
    if modern:
        result = assess_evidence(
            verification={"observation": "CURRENT_OBSERVATION", "dns": "RESOLVING"},
            observations=[], correlation=None, inspection=None,
            candidate={"technique": "combosquatting"}, similarity_pct=95,
        )
        finding.threat_assessment = ThreatAssessmentSchema.from_assessment(result)
    return finding


# --- primary classification policy -----------------------------------------

def test_modern_finding_uses_evidence_aware_tier_as_primary() -> None:
    finding = _finding(modern=True)
    finding.threat_assessment.threat_risk_tier = "WATCH"
    tier = apply_primary_classification(finding)
    assert tier == "WATCH"
    assert finding.assessment_basis == "evidence_aware"
    assert finding.primary_threat_tier != finding.tier.value


def test_legacy_finding_keeps_stored_tier_and_is_labelled_legacy() -> None:
    finding = _finding(modern=False, tier="HIGH")
    assert apply_primary_classification(finding) == "HIGH"
    assert finding.assessment_basis == "legacy"
    assert finding.threat_assessment.assessment_version == "legacy"


def test_undetermined_is_not_reported_as_safe() -> None:
    finding = _finding(modern=True)
    finding.threat_assessment.threat_risk_tier = "UNDETERMINED"
    apply_primary_classification(finding)
    assert finding.primary_threat_tier == "UNDETERMINED"
    assert finding.primary_threat_tier != "LOW"


# --- business-impact defect correction --------------------------------------

def test_active_signal_keys_produce_brand_deception_harm() -> None:
    # Before CP9.1E only standalone extractor keys were recognized.
    legacy_only = assess_business_impact(
        "acmecorp.com", 47,
        [{"key": "homoglyph_visual_clone", "points": 15}],
        similarity_pct=60,
    )
    active_keys = assess_business_impact(
        "acmecorp.com", 47,
        [{"key": "homoglyph_clone", "points": 15}],
        similarity_pct=60,
    )
    assert "Brand Deception & Customer Phishing" in legacy_only.harm_categories
    assert "Brand Deception & Customer Phishing" in active_keys.harm_categories


def test_subdomain_signal_produces_brand_deception_harm() -> None:
    result = assess_business_impact(
        "acmecorp.com", 47,
        [{"key": "brand_in_subdomain_only", "points": 15}],
        similarity_pct=50,
    )
    assert "Brand Deception & Customer Phishing" in result.harm_categories


def test_high_impact_without_maliciousness_is_possible() -> None:
    result = assess_business_impact(
        "acmecorp.com", 0, [], similarity_pct=90, related_domains_count=0
    )
    assert result.impact_level == "MODERATE"
    assert result.financial_exposure_level == "LOW"


def test_credential_form_without_intel_does_not_become_critical() -> None:
    result = assess_business_impact(
        "acmecorp.com", 60, [{"key": "credential_form", "points": 14}],
        similarity_pct=90,
    )
    assert result.impact_level == "HIGH"
    assert result.impact_level != "CRITICAL"


# --- cluster alignment -------------------------------------------------------

def test_cluster_alignment_uses_modern_tiers_and_ignores_undetermined() -> None:
    modern_watch = _finding(modern=True)
    modern_watch.candidate.domain = "watch.example"
    modern_watch.candidate.registrable = "watch.example"
    modern_watch.threat_assessment.threat_risk_tier = "WATCH"
    apply_primary_classification(modern_watch)

    modern_undetermined = _finding(modern=True)
    modern_undetermined.candidate.domain = "unknown.example"
    modern_undetermined.candidate.registrable = "unknown.example"
    modern_undetermined.threat_assessment.threat_risk_tier = "UNDETERMINED"
    apply_primary_classification(modern_undetermined)

    clusters = [{
        "members": [{"domain": "watch.example"}, {"domain": "unknown.example"}],
        "highest_severity": "HIGH",
        "threats": 2,
    }]
    _align_cluster_assessments(clusters, [modern_watch, modern_undetermined])
    cluster = clusters[0]
    assert cluster["evidence_aware_highest_severity"] == "WATCH"
    assert cluster["threat_tier_basis"] == "evidence_aware"
    assert cluster["highest_severity"] == "HIGH"  # legacy value unchanged


def test_mixed_cluster_basis_is_reported() -> None:
    modern = _finding(modern=True)
    modern.candidate.domain = "modern.example"
    modern.candidate.registrable = "modern.example"
    apply_primary_classification(modern)
    legacy = _finding(modern=False)
    legacy.candidate.domain = "legacy.example"
    legacy.candidate.registrable = "legacy.example"
    apply_primary_classification(legacy)
    clusters = [{"members": [{"domain": "modern.example"}, {"domain": "legacy.example"}]}]
    _align_cluster_assessments(clusters, [modern, legacy])
    assert clusters[0]["threat_tier_basis"] == "mixed"


# --- end-to-end chain over CP9.1A fixtures ----------------------------------

def test_full_chain_preserves_verification_and_assessment() -> None:
    case = fixtures.by_id("dns_resolves")
    evidence = fixtures.build(case)
    verification = assess_verification(
        fixtures.BRAND, evidence.candidate, evidence.facts,
        enrichment=evidence.enrichment, threat_intel=evidence.threat_intel,
    )
    from core.intelligence.adapters import observations_from_enrichment
    from core.intelligence.evidence import correlate
    observations = observations_from_enrichment(
        evidence.candidate.registrable, enrichment=evidence.enrichment,
        facts=evidence.facts, threat_intel=evidence.threat_intel,
    )
    correlation = correlate(observations)
    assessment = assess_evidence(
        verification=_verification_dict(verification),
        observations=[item.to_dict() for item in correlation.observations],
        correlation=correlation.to_dict(),
        inspection=None,
        candidate={"technique": evidence.case.technique, "registrable": evidence.candidate.registrable},
    )
    from core.schemas import CandidateSchema, VerificationSchema
    finding = _finding(modern=False)
    finding.candidate = CandidateSchema.model_validate({
        **evidence.candidate.__dict__,
        "provenance": dict(evidence.candidate.provenance),
    })
    finding.verification = VerificationSchema.from_assessment(verification)
    finding.threat_assessment = ThreatAssessmentSchema.from_assessment(assessment)
    apply_primary_classification(finding)
    dumped = finding.model_dump(mode="json")
    assert dumped["verification"]["dns"] == "RESOLVING"
    assert dumped["verification"]["registration"] == "UNKNOWN"
    assert dumped["assessment_basis"] == "evidence_aware"
    assert dumped["threat_assessment"]["assessment_version"] == "cp91d-1"
    assert dumped["candidate"]["domain"] == evidence.candidate.domain
    assert json.loads(json.dumps(dumped))["primary_threat_tier"] == dumped["primary_threat_tier"]


def test_generated_only_fixture_is_never_a_modern_finding() -> None:
    case = fixtures.by_id("generated_only")
    evidence = fixtures.build(case)
    verification = assess_verification(
        fixtures.BRAND, evidence.candidate, evidence.facts,
        enrichment=evidence.enrichment,
    )
    assert verification.eligible is False
    assessment = assess_evidence(
        verification=_verification_dict(verification), observations=[],
        correlation=None, inspection=None,
        candidate={"technique": case.technique, "registrable": evidence.candidate.registrable},
    )
    assert assessment.threat_risk_tier == "UNDETERMINED"
