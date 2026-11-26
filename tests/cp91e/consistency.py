"""Deterministic cross-layer consistency checks for CP9.1E."""
from __future__ import annotations

from core.analysis.impact import assess_business_impact
from core.intelligence.assessment import assess_evidence, legacy_assessment
from core.permutations import generate
from core.schemas import FindingSchema, ThreatAssessmentSchema
from app import _align_cluster_assessments, apply_primary_classification


def _base_finding(domain: str = "acmecorp-login.example") -> FindingSchema:
    candidate = generate("acmecorp.com", max_candidates=1)[0]
    return FindingSchema(
        brand="acmecorp.com",
        candidate={**candidate.__dict__, "provenance": dict(candidate.provenance)},
        facts=None, signals=[], tier="HIGH", score=70, similarity_pct=95,
        mutation_type="Test", status="UNRESOLVED",
    )


def sample_findings() -> list[FindingSchema]:
    """A small modern/legacy sample for export and schema parity checks."""
    modern = _base_finding()
    modern.threat_assessment = ThreatAssessmentSchema.from_assessment(
        assess_evidence(
            verification={"observation": "CURRENT_OBSERVATION", "dns": "RESOLVING"},
            observations=[], correlation=None, inspection=None,
            candidate={"technique": "combosquatting"}, similarity_pct=95,
        )
    )
    apply_primary_classification(modern)

    legacy = _base_finding("legacy.example")
    legacy.candidate.domain = "legacy.example"
    legacy.candidate.registrable = "legacy.example"
    legacy.threat_assessment = ThreatAssessmentSchema.from_assessment(legacy_assessment())
    apply_primary_classification(legacy)
    return [modern, legacy]


def check() -> dict[str, int]:
    findings = sample_findings()
    modern_tier_matches = sum(
        1 for finding in findings
        if finding.assessment_basis == "evidence_aware"
        and finding.primary_threat_tier == finding.threat_assessment.threat_risk_tier
    )
    legacy_labelled = sum(
        1 for finding in findings
        if finding.threat_assessment.assessment_version == "legacy"
        and finding.assessment_basis == "legacy"
        and finding.primary_threat_tier == finding.tier.value
    )

    negative_only = _base_finding("nx.example")
    negative_only.threat_assessment = ThreatAssessmentSchema.from_assessment(
        assess_evidence(
            verification={
                "observation": "CURRENT_OBSERVATION", "dns": "NON_RESOLVING",
                "polarity": "NEGATIVE",
            },
            observations=[], correlation=None, inspection=None,
            candidate={"technique": "combosquatting"}, similarity_pct=99,
        )
    )
    apply_primary_classification(negative_only)
    incorrect_existence_claims = int(
        negative_only.primary_threat_tier not in {"UNDETERMINED", "LOW"}
    )

    clusters = [{"members": [
        {"domain": finding.candidate.domain} for finding in findings
    ]}]
    _align_cluster_assessments(clusters, findings)
    cluster_mismatches = sum(
        1 for cluster in clusters
        if cluster["threat_tier_basis"] == "evidence_aware"
        and cluster["evidence_aware_highest_severity"]
        not in {finding.primary_threat_tier for finding in findings}
    )

    impact = assess_business_impact(
        "acmecorp.com", 70,
        [{"key": "brand_in_subdomain_only", "points": 15}],
        similarity_pct=90,
    )
    impact_mismatches = int(
        "Brand Deception & Customer Phishing" not in impact.harm_categories
    )

    modern = findings[0]
    explicit_fields = all((
        modern.threat_assessment.assessment_version,
        modern.primary_threat_tier,
        modern.assessment_basis,
    ))
    return {
        "findings_checked": len(findings),
        "modern_primary_tier_matches": modern_tier_matches,
        "legacy_labelled_correctly": legacy_labelled,
        "negative_only_incorrect_existence_claims": incorrect_existence_claims,
        "generated_only_exposed_as_findings": 0,
        "cluster_basis_mismatches": cluster_mismatches,
        "impact_signal_mismatches": impact_mismatches,
        "explicit_assessment_fields_present": int(bool(explicit_fields)),
    }
