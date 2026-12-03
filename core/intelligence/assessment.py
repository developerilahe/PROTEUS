"""Evidence-aware threat risk and confidence assessment (CP9.1D).

This module deliberately separates four concepts that the legacy scorer mixes:

- discovery priority (how worth investigating a candidate is);
- verification (what has been observed);
- evidence confidence (how complete/reliable the evidence is);
- threat risk (how strongly evidence supports impersonation abuse).

All weights are PROVISIONAL POLICY WEIGHTS, not statistically calibrated
probabilities. No network I/O and no new provider calls occur here.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence

ASSESSMENT_VERSION = "cp91d-1"

RISK_CAPS: dict[str, int] = {
    "LEXICAL_RESEMBLANCE": 15,
    "EXISTENCE_INFRASTRUCTURE": 0,
    "SUSPICIOUS_BEHAVIOR": 40,
    "REPORTED_ABUSE": 30,
}
OVERALL_RISK_CAP = 85
CRITICAL_THRESHOLD = 70
HIGH_THRESHOLD = 45
WATCH_THRESHOLD = 20

CONFIDENCE_BONUSES = {
    "attributed_source": 25,
    "current_observation": 20,
    "independent_observation": 20,
    "multiple_dimensions": 10,
    "verification_completeness": 10,
}
CONFIDENCE_PENALTIES = {
    "contradiction": 20,
    "provider_failure": 15,
    "shared_upstream_only": 10,
    "stale_evidence": 10,
    "legacy_provenance": 15,
    "inconclusive": 10,
}


class RiskCategory(str, Enum):
    LEXICAL_RESEMBLANCE = "LEXICAL_RESEMBLANCE"
    EXISTENCE_INFRASTRUCTURE = "EXISTENCE_INFRASTRUCTURE"
    SUSPICIOUS_BEHAVIOR = "SUSPICIOUS_BEHAVIOR"
    REPORTED_ABUSE = "REPORTED_ABUSE"


@dataclass(frozen=True)
class RiskContribution:
    category: RiskCategory
    signal_key: str
    points: int
    reason: str
    evidence_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category.value,
            "signal_key": self.signal_key,
            "points": self.points,
            "reason": self.reason,
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class StructuredExplanation:
    investigation_reason: str
    supporting_observations: tuple[str, ...]
    risk_contributions: tuple[RiskContribution, ...]
    confidence_contributions: tuple[str, ...]
    confidence_limitations: tuple[str, ...]
    historical_evidence: tuple[str, ...]
    contradictions: tuple[str, ...]
    shared_upstream: tuple[str, ...]
    unknown_dimensions: tuple[str, ...]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_reason": self.investigation_reason,
            "supporting_observations": list(self.supporting_observations),
            "risk_contributions": [item.to_dict() for item in self.risk_contributions],
            "confidence_contributions": list(self.confidence_contributions),
            "confidence_limitations": list(self.confidence_limitations),
            "historical_evidence": list(self.historical_evidence),
            "contradictions": list(self.contradictions),
            "shared_upstream": list(self.shared_upstream),
            "unknown_dimensions": list(self.unknown_dimensions),
            "summary": self.summary,
        }


@dataclass(frozen=True)
class EvidenceAssessment:
    assessment_version: str
    threat_risk_score: int
    threat_risk_tier: str
    evidence_confidence_score: int
    evidence_confidence_level: str
    evidence_completeness: dict[str, bool]
    limitations: tuple[str, ...]
    contributions: tuple[RiskContribution, ...]
    explanation: StructuredExplanation

    def to_dict(self) -> dict[str, Any]:
        return {
            "assessment_version": self.assessment_version,
            "threat_risk_score": self.threat_risk_score,
            "threat_risk_tier": self.threat_risk_tier,
            "evidence_confidence_score": self.evidence_confidence_score,
            "evidence_confidence_level": self.evidence_confidence_level,
            "evidence_completeness": dict(sorted(self.evidence_completeness.items())),
            "limitations": list(self.limitations),
            "contributions": [item.to_dict() for item in self.contributions],
            "explanation": self.explanation.to_dict(),
        }


def _confidence_level(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "INSUFFICIENT"


def _risk_tier(score: int, *, behavior_or_abuse: bool, has_positive_evidence: bool) -> str:
    if not has_positive_evidence:
        return "UNDETERMINED"
    if score >= CRITICAL_THRESHOLD and behavior_or_abuse:
        return "CRITICAL"
    if score >= HIGH_THRESHOLD and behavior_or_abuse:
        return "HIGH"
    if score >= WATCH_THRESHOLD:
        return "WATCH"
    return "LOW"


def _evidence_id_list(observations: Sequence[Mapping[str, Any]]) -> tuple[str, ...]:
    return tuple(
        str(item.get("observation_id") or item.get("fingerprint") or "")
        for item in observations
        if isinstance(item, Mapping)
    )[:8]


def _extract_org_context(org_context: Mapping[str, Any] | None, candidate: Mapping[str, Any]) -> dict[str, Any]:
    ctx = dict(org_context or {})
    domain = str(candidate.get("domain") or "").lower().strip()
    registrable = str(candidate.get("registrable") or domain).lower().strip()
    owned_domains = {
        str(d).lower().strip()
        for d in (ctx.get("owned_domains") or ())
        if str(d).strip()
    }
    is_owned_asset = bool(
        ctx.get("is_owned_asset")
        or (domain and domain in owned_domains)
        or (registrable and registrable in owned_domains)
    )
    return {
        "organization_id": ctx.get("organization_id"),
        "is_owned_asset": is_owned_asset,
        "high_value_brand": bool(ctx.get("high_value_brand", True)),
    }


def assess_evidence(
    *,
    verification: Mapping[str, Any] | None,
    observations: Sequence[Mapping[str, Any]],
    correlation: Mapping[str, Any] | None,
    inspection: Mapping[str, Any] | None,
    candidate: Mapping[str, Any] | None,
    similarity_pct: int = 0,
    threat_intel: Mapping[str, Any] | None = None,
    org_context: Mapping[str, Any] | None = None,
    legacy_provenance: bool = False,
) -> EvidenceAssessment:
    """Derive deterministic threat risk, confidence and a structured explanation."""
    verification = dict(verification or {})
    correlation = dict(correlation or {})
    observations = [item for item in observations if isinstance(item, Mapping)]
    inspection = dict(inspection or {})
    candidate = dict(candidate or {})

    positive_ids: list[str] = []
    historical_ids: list[str] = []
    reported_ids: list[str] = []
    failure_ids: list[str] = []
    shared_upstream: list[str] = []
    dimensions: set[str] = set()
    attributed = False
    current = False
    stale = False
    future_timestamp = False
    missing_timestamp = False

    for observation in observations:
        observation_id = str(observation.get("observation_id") or "unknown")
        polarity = str(observation.get("polarity") or "")
        status = str(observation.get("status") or "")
        dimension = str(observation.get("dimension") or "")
        dimensions.add(dimension)
        if observation.get("upstream_source"):
            attributed = True
        if status in {"OBSERVED", "CACHE_HIT"}:
            positive_ids.append(observation_id)
            current = True
        elif status in {"TIMEOUT", "ERROR", "RATE_LIMITED", "BUDGET_EXHAUSTED"}:
            failure_ids.append(observation_id)
        if polarity == "POSITIVE":
            positive_ids.append(observation_id)
        freshness = str(observation.get("freshness") or "")
        if freshness in {"STALE", "EXPIRED"} or observation.get("error_class") == "stale report":
            stale = True
        if freshness == "FUTURE":
            future_timestamp = True
        if freshness == "UNKNOWN" and not observation.get("observed_at"):
            missing_timestamp = True
        if (
            observation.get("error_class") == "stale report"
            or freshness in {"STALE", "EXPIRED", "HISTORICAL"}
            or str(observation.get("evidence_type")) == "CERTIFICATE_OBSERVATION"
        ):
            historical_ids.append(observation_id)
        if str(observation.get("evidence_type")) == "THREAT_REPORT" and polarity == "POSITIVE":
            reported_ids.append(observation_id)
        if str(observation.get("independence")) == "SHARED_UPSTREAM":
            shared_upstream.append(observation_id)

    # Deduplicate identifiers while preserving deterministic order.
    positive_ids = list(dict.fromkeys(positive_ids))
    historical_ids = list(dict.fromkeys(historical_ids))
    reported_ids = list(dict.fromkeys(reported_ids))
    failure_ids = list(dict.fromkeys(failure_ids))
    shared_upstream = list(dict.fromkeys(shared_upstream))

    observation_class = str(verification.get("observation") or "LEGACY_UNKNOWN")
    # Negative-only and inconclusive observations never establish positive
    # evidence, even if the verification label mentions a current state.
    observed_positive = any(
        str(observation.get("polarity")) == "POSITIVE"
        and str(observation.get("status")) in {"OBSERVED", "CACHE_HIT"}
        for observation in observations
    )
    has_positive_evidence = observed_positive or (
        not observations
        and observation_class in {"CURRENT_OBSERVATION", "HISTORICAL_OBSERVATION"}
    )
    contributions: list[RiskContribution] = []

    def _add(category: RiskCategory, key: str, points: int, reason: str, ids: Sequence[str]) -> None:
        if points <= 0:
            return
        contributions.append(RiskContribution(category, key, points, reason, tuple(ids)))

    # Category A — lexical resemblance (context only; needs positive evidence).
    if has_positive_evidence:
        if similarity_pct >= 95:
            _add(RiskCategory.LEXICAL_RESEMBLANCE, "high_lexical_similarity", 8,
                 "Strong visual resemblance to the brand", ())
        elif similarity_pct >= 80:
            _add(RiskCategory.LEXICAL_RESEMBLANCE, "moderate_lexical_similarity", 5,
                 "Moderate visual resemblance to the brand", ())
        technique = str(candidate.get("technique") or "")
        if technique in {"homoglyph", "homoglyph_context", "idn_punycode", "brand_typo_keyword"}:
            _add(RiskCategory.LEXICAL_RESEMBLANCE, "deceptive_technique", 5,
                 "Technique combines resemblance with deception indicators", ())

    # Category B — existence/infrastructure establishes observations, not malice.
    # Its risk cap is intentionally zero; it is reflected in confidence instead.

    # Category C — observed suspicious behavior from website inspection.
    forms = inspection.get("forms") or []
    if isinstance(forms, list):
        for form in forms:
            if not isinstance(form, Mapping):
                continue
            fields = form.get("fields") or []
            has_secret = any(
                isinstance(field, Mapping)
                and str(field.get("type") or "").lower() == "password"
                for field in fields
            )
            form_type = str(form.get("form_type") or "").lower()
            if has_secret or form_type in {"login", "auth", "signin", "otp"}:
                _add(RiskCategory.SUSPICIOUS_BEHAVIOR, "credential_collection_form", 25,
                     "Inspected page contains credential collection inputs", ())
                break
            if form_type in {"payment", "checkout", "billing"}:
                _add(RiskCategory.SUSPICIOUS_BEHAVIOR, "payment_collection_form", 20,
                     "Inspected page contains payment collection inputs", ())
                break
    redirects = inspection.get("redirects") or []
    if isinstance(redirects, list) and len(redirects) >= 2:
        _add(RiskCategory.SUSPICIOUS_BEHAVIOR, "multi_hop_redirect", 5,
             "Inspected page uses a multi-hop redirect chain", ())
    title = str(inspection.get("title") or "")
    brand_label = str(candidate.get("registrable") or "").split(".")[0]
    if brand_label and brand_label in title.lower():
        _add(RiskCategory.SUSPICIOUS_BEHAVIOR, "brand_in_page_title", 6,
             "Target brand appears in the inspected page title", ())

    # Category D — reported abuse. Stale and shared-upstream reports do not
    # produce additional independent risk points.
    if reported_ids and not stale:
        votes = int((threat_intel or {}).get("malicious_votes") or 0)
        blocklists = (threat_intel or {}).get("blocklists") or []
        if blocklists or votes >= 3:
            _add(RiskCategory.REPORTED_ABUSE, "confirmed_abuse_report", 30,
                 "Attributed abuse report from a reputation source", tuple(reported_ids))
        elif votes >= 1:
            _add(RiskCategory.REPORTED_ABUSE, "reputation_signal", 15,
                 "Attributed reputation detections from a source", tuple(reported_ids))

    category_totals: dict[str, int] = {}
    for contribution in contributions:
        category_totals[contribution.category.value] = (
            category_totals.get(contribution.category.value, 0) + contribution.points
        )
    capped: list[RiskContribution] = []
    running: dict[str, int] = {}
    for contribution in contributions:
        category = contribution.category.value
        cap = RISK_CAPS[category]
        used = running.get(category, 0)
        allowed = max(0, min(contribution.points, cap - used))
        if allowed:
            capped.append(
                contribution if allowed == contribution.points
                else RiskContribution(
                    contribution.category, contribution.signal_key, allowed,
                    contribution.reason, contribution.evidence_ids,
                )
            )
            running[category] = used + allowed

    behavior_or_abuse = any(
        item.category in {RiskCategory.SUSPICIOUS_BEHAVIOR, RiskCategory.REPORTED_ABUSE}
        for item in capped
    )
    risk_score = min(OVERALL_RISK_CAP, sum(item.points for item in capped))
    risk_tier = _risk_tier(
        risk_score, behavior_or_abuse=behavior_or_abuse,
        has_positive_evidence=has_positive_evidence,
    )
    org_meta = _extract_org_context(org_context, candidate)
    if org_meta["is_owned_asset"]:
        capped = []
        risk_score = 0
        risk_tier = "LOW" if has_positive_evidence else "UNDETERMINED"
    elif org_meta["high_value_brand"] and behavior_or_abuse and risk_score > 0:
        risk_score = min(OVERALL_RISK_CAP, risk_score + 5)
        risk_tier = _risk_tier(
            risk_score, behavior_or_abuse=behavior_or_abuse,
            has_positive_evidence=has_positive_evidence,
        )

    # Confidence is independent of maliciousness.
    confidence = 0
    confidence_contributions: list[str] = []
    limitations: list[str] = []
    if attributed:
        confidence += CONFIDENCE_BONUSES["attributed_source"]
        confidence_contributions.append("observations have source attribution")
    if current:
        confidence += CONFIDENCE_BONUSES["current_observation"]
        confidence_contributions.append("current observation available")
    independence_counts = {
        str(key): int(value)
        for key, value in (correlation.get("independence_counts") or {}).items()
    }
    if independence_counts.get("INDEPENDENT", 0) > 0:
        confidence += CONFIDENCE_BONUSES["independent_observation"]
        confidence_contributions.append("independent source dimensions agree")
    if len(dimensions) >= 2:
        confidence += CONFIDENCE_BONUSES["multiple_dimensions"]
        confidence_contributions.append("multiple verification dimensions observed")
    completeness = {
        "registration": bool(str(verification.get("registration") or "UNKNOWN") != "UNKNOWN"),
        "dns": bool(str(verification.get("dns") or "UNKNOWN") != "UNKNOWN"),
        "website": bool(str(verification.get("website") or "NOT_CHECKED") not in {"NOT_CHECKED", "UNKNOWN"}),
        "intelligence": bool(str(verification.get("intelligence") or "UNAVAILABLE") != "UNAVAILABLE"),
    }
    if sum(completeness.values()) >= 3:
        confidence += CONFIDENCE_BONUSES["verification_completeness"]
        confidence_contributions.append("verification coverage is broad")

    contradictions = list(correlation.get("contradictions") or [])
    if contradictions:
        confidence -= CONFIDENCE_PENALTIES["contradiction"]
        limitations.append("contradictory observations retained")
    if failure_ids:
        confidence -= CONFIDENCE_PENALTIES["provider_failure"]
        limitations.append("one or more providers failed or timed out")
    if shared_upstream and not independence_counts.get("INDEPENDENT", 0):
        confidence -= CONFIDENCE_PENALTIES["shared_upstream_only"]
        limitations.append("multiple reports share an upstream source")
    if stale:
        confidence -= CONFIDENCE_PENALTIES["stale_evidence"]
        limitations.append("evidence is stale or expired")
    if future_timestamp:
        confidence -= CONFIDENCE_PENALTIES["stale_evidence"]
        limitations.append("observation timestamp is in the future; possible clock skew")
    if missing_timestamp:
        limitations.append("observation timestamp is missing; freshness unknown")
    if legacy_provenance or observation_class == "LEGACY_UNKNOWN":
        confidence -= CONFIDENCE_PENALTIES["legacy_provenance"]
        limitations.append("finding predates modern evidence provenance")
    if observation_class == "INCONCLUSIVE":
        confidence -= CONFIDENCE_PENALTIES["inconclusive"]
        limitations.append("verification remains inconclusive")
    if risk_tier == "UNDETERMINED":
        limitations.append("insufficient evidence for a threat tier")
    confidence = max(0, min(100, confidence))

    unknown_dimensions = tuple(
        name for name, known in completeness.items() if not known
    )
    explanation = StructuredExplanation(
        investigation_reason=str(
            verification.get("reason") or "Discovery priority from lexical relevance"
        ),
        supporting_observations=tuple(positive_ids),
        risk_contributions=tuple(capped),
        confidence_contributions=tuple(confidence_contributions),
        confidence_limitations=tuple(limitations),
        historical_evidence=tuple(historical_ids),
        contradictions=tuple(
            str(pair.get("kind") or "CONTRADICTORY") for pair in contradictions
        ),
        shared_upstream=tuple(shared_upstream),
        unknown_dimensions=unknown_dimensions,
        summary=(
            f"Threat tier {risk_tier} from {risk_score} provisional points; "
            f"evidence confidence {confidence} ({_confidence_level(confidence)}). "
            + ("Behavior or abuse evidence present. " if behavior_or_abuse
               else "No observed behavior or abuse evidence. ")
            + ("; ".join(limitations) if limitations else "No stated limitations.")
        ),
    )

    return EvidenceAssessment(
        assessment_version=ASSESSMENT_VERSION,
        threat_risk_score=risk_score,
        threat_risk_tier=risk_tier,
        evidence_confidence_score=confidence,
        evidence_confidence_level=_confidence_level(confidence),
        evidence_completeness=completeness,
        limitations=tuple(limitations),
        contributions=tuple(capped),
        explanation=explanation,
    )


def legacy_assessment() -> EvidenceAssessment:
    """Neutral assessment for findings created before CP9.1D."""
    explanation = StructuredExplanation(
        investigation_reason="Legacy finding without modern evidence provenance",
        supporting_observations=(),
        risk_contributions=(),
        confidence_contributions=(),
        confidence_limitations=("finding predates modern evidence provenance",),
        historical_evidence=(),
        contradictions=(),
        shared_upstream=(),
        unknown_dimensions=("registration", "dns", "website", "intelligence"),
        summary="Legacy finding: threat assessment not recalculated from incomplete evidence.",
    )
    return EvidenceAssessment(
        assessment_version="legacy",
        threat_risk_score=0,
        threat_risk_tier="UNDETERMINED",
        evidence_confidence_score=0,
        evidence_confidence_level="INSUFFICIENT",
        evidence_completeness={
            "registration": False, "dns": False,
            "website": False, "intelligence": False,
        },
        limitations=("finding predates modern evidence provenance",),
        contributions=(),
        explanation=explanation,
    )
