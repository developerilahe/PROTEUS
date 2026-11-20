"""Evidence confidence assessment for PROTEUS.

Determines how reliable and corroborated the available evidence is on a 0-100 scale.
Prevents false-positive overconfidence by measuring multi-source corroboration:
- Permutation / heuristic baseline (unverified string)
- DNS resolution & registrar validation
- Live HTTP / DOM inspection & form extraction
- External threat intelligence & blocklist cross-validation
"""
from __future__ import annotations

from typing import Any, Mapping
from dataclasses import dataclass, field

from core.models import Candidate, DnsFacts


@dataclass
class ConfidenceAssessment:
    confidence_score: int
    confidence_level: str  # HIGH, MEDIUM, LOW
    corroborating_factors: list[str]
    missing_evidence: list[str]
    source_coverage: dict[str, bool]


def calculate_confidence(
    candidate: Candidate,
    facts: DnsFacts | None = None,
    inspection: Mapping[str, Any] | None = None,
    threat_intel: Mapping[str, Any] | None = None,
) -> ConfidenceAssessment:
    """Calculates a separate 0-100 score indicating evidential corroboration."""
    score = 0
    factors: list[str] = []
    missing: list[str] = []

    # 1. Baseline Heuristic & Permutation (Max 20 pts)
    # Having clear rule provenance gives a starting analytical grounding
    if candidate.technique and candidate.technique != "unknown":
        score += 20
        factors.append(f"Deterministic technique classification ({candidate.technique})")
    else:
        score += 10
        factors.append("Heuristic mutation baseline")

    # 2. DNS Infrastructure Verification (Max 35 pts)
    has_dns = facts is not None
    if has_dns:
        if facts.is_live:
            score += 25
            live_records = []
            if facts.a_records or facts.aaaa_records:
                live_records.append(f"{len(facts.a_records) + len(facts.aaaa_records)} IP records")
            if facts.mx_records:
                live_records.append(f"{len(facts.mx_records)} MX records")
            factors.append(f"Direct DNS resolution confirmed ({', '.join(live_records)})")
        else:
            score += 15
            factors.append("DNS query confirmed domain has no active routing (NXDOMAIN/inactive)")

        if facts.registrar and facts.registrar != "N/A":
            score += 5
            factors.append(f"Registrar records corroborated ({facts.registrar})")
        if facts.asn and facts.asn != "N/A":
            score += 5
            factors.append(f"ASN ownership identified ({facts.asn} - {facts.asn_org or 'Org'})")
    else:
        missing.append("DNS resolution not performed (unverified if domain resolves)")

    # 3. Live Web Inspection & Content Proof (Max 25 pts)
    has_inspection = bool(inspection and not inspection.get("errors"))
    if has_inspection:
        score += 15
        factors.append("Live HTTP connection and HTML DOM successfully parsed")

        forms = inspection.get("forms") or []
        if forms:
            score += 10
            factors.append(f"Direct DOM observation of {len(forms)} interactive input form(s)")

        redirects = inspection.get("redirects") or []
        if redirects:
            factors.append(f"Redirect telemetry captured ({len(redirects)} hop(s))")
    else:
        if inspection and inspection.get("errors"):
            factors.append("Web inspection encountered network/HTTP error")
            score = max(0, score - 5)
        else:
            missing.append("Website inspection records absent (unverified landing page content)")

    # 4. Threat Intelligence Cross-Validation (Max 20 pts)
    has_intel = bool(threat_intel and (
        threat_intel.get("blocklists") or
        threat_intel.get("malicious_votes") or
        threat_intel.get("threat_lists")
    ))
    if has_intel:
        score += 15
        factors.append("Corroborated by external threat intelligence / security vendor telemetry")
    elif threat_intel is not None:
        score += 5
        factors.append("Threat intelligence database queried (no external reports found)")
    else:
        missing.append("Third-party threat intelligence cross-check not provided")

    # Multi-source convergence bonus
    sources_active = sum([has_dns, has_inspection, has_intel])
    if sources_active >= 3:
        score += 10
        factors.append("High multi-source corroboration (DNS + Web Inspection + Threat Intel converge)")
    elif sources_active >= 2:
        score += 5
        factors.append("Dual-source corroboration")

    confidence_score = max(0, min(100, score))

    if confidence_score >= 75:
        level = "HIGH"
    elif confidence_score >= 50:
        level = "MEDIUM"
    else:
        level = "LOW"

    return ConfidenceAssessment(
        confidence_score=confidence_score,
        confidence_level=level,
        corroborating_factors=factors,
        missing_evidence=missing,
        source_coverage={
            "dns": has_dns,
            "web_inspection": has_inspection,
            "threat_intel": has_intel,
        },
    )
