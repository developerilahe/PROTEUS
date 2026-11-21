"""Analytical logic package for PROTEUS.

Converts all collected intelligence (permutations, DNS, RDAP, web inspection,
threat intelligence) into an explainable assessment of how suspicious a domain is.

Exports:
- assess_domain: Top-level unified analytical assessment meeting acceptance criteria.
- calculate_risk: Multi-dimensional explainable risk scoring.
- calculate_confidence: Multi-source evidence corroboration scoring.
- build_correlation_index: Inverted infrastructure relationship mapping.
- cluster_campaigns: Threat actor campaign grouping.
- assess_business_impact: Organizational impact & remediation guidance.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from core.models import Candidate, DnsFacts, Signal
from .risk import calculate_risk, RiskAssessment
from .confidence import calculate_confidence, ConfidenceAssessment
from .correlation import build_correlation_index, CorrelationIndex, DomainCorrelation
from .clustering import cluster_campaigns, InfrastructureCluster
from .impact import assess_business_impact, BusinessImpact

__all__ = [
    "assess_domain",
    "calculate_risk",
    "calculate_confidence",
    "build_correlation_index",
    "cluster_campaigns",
    "assess_business_impact",
    "RiskAssessment",
    "ConfidenceAssessment",
    "CorrelationIndex",
    "DomainCorrelation",
    "InfrastructureCluster",
    "BusinessImpact",
]


def _ensure_candidate(candidate: Candidate | Mapping[str, Any]) -> Candidate:
    if isinstance(candidate, Candidate):
        return candidate
    return Candidate(
        domain=candidate.get("domain", ""),
        ascii_form=candidate.get("ascii_form", candidate.get("domain", "")),
        registrable=candidate.get("registrable", candidate.get("domain", "")),
        family=candidate.get("family", "unknown"),
        rule=candidate.get("rule", "unknown"),
        technique=candidate.get("technique", "unknown"),
        importance=candidate.get("importance", "Medium"),
        weight=int(candidate.get("weight", 50)),
    )


def _ensure_facts(facts: DnsFacts | Mapping[str, Any] | None) -> DnsFacts | None:
    if facts is None or isinstance(facts, DnsFacts):
        return facts
    return DnsFacts.from_dict(dict(facts))


def assess_domain(
    brand: str,
    candidate: Candidate | Mapping[str, Any],
    dns_facts: DnsFacts | Mapping[str, Any] | None = None,
    inspection: Mapping[str, Any] | None = None,
    threat_intel: Mapping[str, Any] | None = None,
    dna: Mapping[str, Any] | None = None,
    related_domains_count: int = 0,
) -> dict[str, Any]:
    """Single unified analytical evaluation matching PROTEUS acceptance criteria.

    Given a candidate and its enrichment/inspection records, produces:
    {
      "risk_score": 87,
      "confidence_score": 78,
      "severity": "CRITICAL",
      "signals": [
        {
          "key": "brand_similarity",
          "label": "Strong brand similarity",
          "points": 20,
          "evidence": "..."
        },
        ...
      ],
      "business_impact": { ... },
      "confidence_breakdown": { ... }
    }
    """
    cand = _ensure_candidate(candidate)
    facts = _ensure_facts(dns_facts)

    # 1. Compute multi-dimensional risk score
    risk = calculate_risk(
        brand=brand,
        candidate=cand,
        facts=facts,
        inspection=inspection,
        threat_intel=threat_intel,
        dna=dna,
    )

    # 2. Compute evidence confidence score
    confidence = calculate_confidence(
        candidate=cand,
        facts=facts,
        inspection=inspection,
        threat_intel=threat_intel,
    )

    # 3. Assess business impact
    impact = assess_business_impact(
        brand=brand,
        risk_score=risk.risk_score,
        signals=risk.signals,
        similarity_pct=risk.similarity_pct,
        inspection=inspection,
        threat_intel=threat_intel,
        related_domains_count=related_domains_count,
    )

    return {
        "risk_score": risk.risk_score,
        "confidence_score": confidence.confidence_score,
        "severity": risk.severity,
        "signals": [
            {
                "key": s.key,
                "label": s.label,
                "points": s.points,
                "evidence": s.evidence,
                "provenance": s.provenance,
            }
            for s in risk.signals
        ],
        "category_breakdown": risk.breakdown_by_category,
        "confidence_breakdown": {
            "confidence_level": confidence.confidence_level,
            "corroborating_factors": confidence.corroborating_factors,
            "missing_evidence": confidence.missing_evidence,
            "source_coverage": confidence.source_coverage,
        },
        "business_impact": {
            "impact_level": impact.impact_level,
            "harm_categories": impact.harm_categories,
            "financial_exposure_level": impact.financial_exposure_level,
            "reputation_damage_potential": impact.reputation_damage_potential,
            "affected_stakeholders": impact.affected_stakeholders,
            "recommended_remediation": impact.recommended_remediation,
            "summary": impact.summary,
        },
    }
