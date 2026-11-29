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
from datetime import datetime, timezone

from core.models import Candidate, DnsFacts


@dataclass
class ConfidenceAssessment:
    confidence_score: int
    confidence_level: str  # HIGH, MEDIUM, LOW
    corroborating_factors: list[str]
    missing_evidence: list[str]
    source_coverage: dict[str, bool]


def _is_stale(checked_at: str | None, max_age_days: int = 7) -> bool:
    if not checked_at:
        return False
    try:
        observed = datetime.fromisoformat(checked_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    if observed.tzinfo is None:
        return True
    return (datetime.now(timezone.utc) - observed).days > max_age_days


def calculate_confidence(
    candidate: Candidate,
    facts: DnsFacts | None = None,
    inspection: Mapping[str, Any] | None = None,
    threat_intel: Mapping[str, Any] | None = None,
) -> ConfidenceAssessment:
    """Measure how strongly the available *observations* support the assessment.

    Confidence is deliberately not a suspicion score: DNS resolution, page
    rendering, and provider responses only count when they were actually
    observed. Fixture data, failed lookups, and missing providers never add
    corroboration.
    """
    score = 0
    factors: list[str] = []
    missing: list[str] = []

    # 1. Deterministic classification is analytical grounding, not corroboration.
    if candidate.technique and candidate.technique != "unknown":
        score += 10
        factors.append("Deterministic technique classification (not independent evidence)")
    else:
        missing.append("No deterministic technique classification")

    # 2. DNS observations.
    fixture_facts = facts is not None and facts.source != "LIVE PUBLIC"
    dns_status = facts.dns_status if facts is not None else "missing"
    dns_stale = bool(
        facts is not None and not fixture_facts and _is_stale(facts.observed_at)
    )
    if (
        dns_status == "unknown"
        and facts is not None
        and not fixture_facts
        and (facts.a_records or facts.aaaa_records or facts.mx_records or facts.ns_records)
    ):
        # Facts constructed directly (e.g. tests or callers) with observed
        # records and no explicit collection status.
        dns_status = "resolved"
    live_dns_observed = False
    if facts is None:
        missing.append("DNS resolution not performed (unverified if domain resolves)")
    elif fixture_facts:
        score += 5
        factors.append("Fixture DNS data (synthetic; not live corroboration)")
    elif dns_stale:
        missing.append("DNS observation is stale")
    elif dns_status == "resolved":
        live_dns_observed = True
        score += 25
        live_records = []
        if facts.a_records or facts.aaaa_records:
            live_records.append(f"{len(facts.a_records) + len(facts.aaaa_records)} IP records")
        if facts.mx_records:
            live_records.append(f"{len(facts.mx_records)} MX records")
        factors.append(f"Direct DNS resolution confirmed ({', '.join(live_records)})")
    elif dns_status == "nxdomain":
        score += 10
        factors.append("Confirmed NXDOMAIN observation (not active routing)")
    elif dns_status == "nodata":
        score += 8
        factors.append("Confirmed NODATA observation")
    else:
        missing.append(f"DNS lookup inconclusive or unavailable ({dns_status})")

    if facts is not None and not fixture_facts:
        if facts.registrar and facts.registrar != "N/A":
            score += 5
            factors.append(f"Registrar records corroborated ({facts.registrar})")
        if facts.asn and facts.asn != "N/A":
            score += 5
            factors.append(f"ASN ownership identified ({facts.asn} - {facts.asn_org or 'Org'})")

    # 3. Live web inspection (fixtures are never presented as live inspection).
    has_inspection = bool(inspection and not inspection.get("errors"))
    if has_inspection:
        score += 15
        factors.append("Live HTTP connection and HTML DOM successfully parsed")
        if inspection.get("forms"):
            score += 10
            factors.append(
                f"Direct DOM observation of {len(inspection.get('forms') or [])} input form(s)"
            )
    elif inspection and inspection.get("errors"):
        score = max(0, score - 5)
        factors.append("Web inspection encountered network/HTTP error")
    else:
        missing.append("Website inspection records absent (unverified landing page)")

    # 4. Threat-intelligence observations.
    intel_observed = False
    if threat_intel is None:
        missing.append("Third-party threat intelligence not provided")
    elif threat_intel.get("stale"):
        missing.append("Threat-intelligence evidence is stale")
    elif threat_intel.get("blocklists") or threat_intel.get("malicious_votes"):
        intel_observed = True
        score += 15
        source = threat_intel.get("source") or "provider"
        observed = threat_intel.get("checked_at") or "unknown time"
        factors.append(f"Threat-intelligence hit reported by {source} at {observed}")
    else:
        # DIE-04 / DIE-GAP-219: a successful no-match is an explicit negative
        # observation in the provider's narrow scope, not positive corroboration
        # and not benignness. It must not raise confidence or create an
        # independent-corroboration bonus.
        intel_observed = False
        factors.append(
            "Threat-intelligence queried; no matching report (not benignness)"
        )
        missing.append("No corroborating external threat report observed")

    # 5. Independence-aware corroboration:
    # DNS and page inspection are different observation channels of the same
    # subject, not independent providers. Only an external reputation provider
    # adds independent corroboration, and only one provider is selected.
    direct_observation = live_dns_observed or has_inspection
    if direct_observation and intel_observed:
        score += 5
        factors.append(
            "External reputation provider corroborates direct observation "
            "(single provider; not multi-vendor independence)"
        )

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
            "dns": live_dns_observed,
            "web_inspection": has_inspection,
            "threat_intel": intel_observed,
        },
    )
