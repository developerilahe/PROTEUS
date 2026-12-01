"""Deterministic assessment policy (DIE-10).

Rule identifiers are attached to every decision. They are qualitative policy
rules, not calibrated weights, probabilities or model outputs. Calibration is
blocked (0 independent labels), so the status is always UNCALIBRATED_POLICY.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from .contract import (
    ASSESSMENT_POLICY_VERSION,
    CALIBRATION_STATUS,
    BrandRelevance,
    BusinessImpact,
    EvidenceConfidence,
    InvestigationPriority,
    ThreatAssessment,
    UnifiedAssessment,
    assessment_id,
)
from .correlation import CorrelationGroup, detect_contradictions
from .eligibility import EligibilityDecision, EligibilityUse, _norm, _upper, _value

RULE_BRAND_STRONG = "R010_BRAND_RELEVANCE_STRONG"
RULE_BRAND_MODERATE = "R011_BRAND_RELEVANCE_MODERATE"
RULE_BRAND_WEAK = "R012_BRAND_RELEVANCE_WEAK"
RULE_BRAND_NONE = "R013_BRAND_RELEVANCE_NONE_ESTABLISHED"
RULE_BRAND_UNKNOWN = "R014_BRAND_RELEVANCE_UNKNOWN"
RULE_THREAT_INSUFFICIENT = "R020_THREAT_INSUFFICIENT_EVIDENCE"
RULE_THREAT_NO_ADVERSE = "R021_THREAT_NO_ADVERSE_EVIDENCE_OBSERVED"
RULE_THREAT_SUSPICIOUS = "R022_THREAT_SUSPICIOUS"
RULE_THREAT_HIGH_CONCERN = "R023_THREAT_HIGH_CONCERN"
RULE_THREAT_CONFIRMED = "R024_THREAT_CONFIRMED_INDEPENDENT_ABUSE"
RULE_CONFIDENCE_UNKNOWN = "R030_CONFIDENCE_UNKNOWN"
RULE_CONFIDENCE_LOW = "R031_CONFIDENCE_LOW"
RULE_CONFIDENCE_MODERATE = "R032_CONFIDENCE_MODERATE"
RULE_CONFIDENCE_HIGH = "R033_CONFIDENCE_HIGH"
RULE_CONTRADICTIONS_PRESERVED = "R040_CONTRADICTIONS_PRESERVED"
RULE_CONFLICT_LOWERS_CERTAINTY = "R041_CONFLICT_LOWERS_CERTAINTY"
RULE_PRIORITY_ROUTINE = "R050_PRIORITY_ROUTINE"
RULE_PRIORITY_REVIEW = "R051_PRIORITY_REVIEW"
RULE_PRIORITY_PRIORITY = "R052_PRIORITY_PRIORITY"
RULE_PRIORITY_URGENT = "R053_PRIORITY_URGENT"
RULE_IMPACT_EXPOSURE = "R060_POTENTIAL_IMPACT_EXPOSURE"
RULE_IMPACT_UNKNOWN = "R061_POTENTIAL_IMPACT_UNKNOWN"
RULE_OWNERSHIP_SAFETY = "R070_OWNERSHIP_SAFETY_INVARIANT"
RULE_OWNERSHIP_COMPROMISE_NOT_SUPPRESSED = "R071_COMPROMISE_NOT_SUPPRESSED_BY_OWNERSHIP"
RULE_OWNERSHIP_UNKNOWN_NOT_NOT_OWNED = "R072_UNKNOWN_NOT_VERIFIED_NOT_OWNED"
RULE_OWNERSHIP_SCOPE_MISMATCH = "R073_OWNERSHIP_SCOPE_DOES_NOT_COVER_ENTITY"
RULE_OWNERSHIP_LOOKUP_FAILURE = "R074_OWNERSHIP_LOOKUP_FAILURE_NOT_NOT_OWNED"
RULE_CORRELATION = "R080_ONE_CONTRIBUTION_PER_UPSTREAM_GROUP"
RULE_CALIBRATION = "R090_CALIBRATION_UNCALIBRATED_POLICY"
RULE_NO_AI_PROBABILITY = "R091_NO_AI_CONCLUSIONS_NO_PROBABILITIES"

POLICY_RULES: tuple[str, ...] = (
    RULE_BRAND_STRONG, RULE_BRAND_MODERATE, RULE_BRAND_WEAK, RULE_BRAND_NONE,
    RULE_BRAND_UNKNOWN, RULE_THREAT_INSUFFICIENT, RULE_THREAT_NO_ADVERSE,
    RULE_THREAT_SUSPICIOUS, RULE_THREAT_HIGH_CONCERN, RULE_THREAT_CONFIRMED,
    RULE_CONFIDENCE_UNKNOWN, RULE_CONFIDENCE_LOW, RULE_CONFIDENCE_MODERATE,
    RULE_CONFIDENCE_HIGH, RULE_CONTRADICTIONS_PRESERVED,
    RULE_CONFLICT_LOWERS_CERTAINTY, RULE_PRIORITY_ROUTINE, RULE_PRIORITY_REVIEW,
    RULE_PRIORITY_PRIORITY, RULE_PRIORITY_URGENT, RULE_IMPACT_EXPOSURE,
    RULE_IMPACT_UNKNOWN, RULE_OWNERSHIP_SAFETY,
    RULE_OWNERSHIP_COMPROMISE_NOT_SUPPRESSED, RULE_OWNERSHIP_UNKNOWN_NOT_NOT_OWNED,
    RULE_OWNERSHIP_SCOPE_MISMATCH, RULE_OWNERSHIP_LOOKUP_FAILURE,
    RULE_CORRELATION, RULE_CALIBRATION, RULE_NO_AI_PROBABILITY,
)
POLICY_VERSION = ASSESSMENT_POLICY_VERSION
_VALID_OWNERSHIP = frozenset({
    "VERIFIED_OWNED", "VERIFIED_AUTHORIZED", "VERIFIED_NOT_OWNED",
    "CONFLICTED", "UNKNOWN",
})


def _pct(observation: Any) -> int:
    raw = _value(observation, "similarity_pct")
    if raw is None:
        return 0
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return 0
    if 0 < value <= 1:
        value *= 100
    return max(0, min(100, int(round(value))))


def _asserts_match(observation: Any) -> bool:
    polarity = _upper(_value(observation, "evidence_polarity") or _value(observation, "polarity"))
    if polarity == "NEGATIVE":
        return False
    for key in ("match", "matched", "screenshot_similarity", "visual_match", "logo_match", "favicon_match"):
        raw = _value(observation, key)
        if raw is True:
            return True
        if isinstance(raw, (int, float)) and not isinstance(raw, bool) and raw > 0:
            return True
    return polarity == "POSITIVE"


def _has_secret_form(observation: Any) -> bool:
    if _value(observation, "credential_entry") is True:
        return True
    forms = _value(observation, "forms")
    if forms is None and _value(observation, "fields") is not None:
        forms = [{"form_type": _value(observation, "form_type") or "LOGIN",
                  "fields": _value(observation, "fields")}]
    forms = forms or []
    if isinstance(forms, (list, tuple)):
        for form in forms:
            if not isinstance(form, Mapping):
                continue
            if _upper(form.get("form_type")) in {"LOGIN", "AUTH", "SIGNIN", "OTP", "PAYMENT", "CHECKOUT"}:
                return True
            fields = form.get("fields") or []
            if isinstance(fields, (list, tuple)) and any(
                isinstance(field, Mapping) and _upper(field.get("type")) == "PASSWORD"
                for field in fields
            ):
                return True
    return False


class AssessmentPolicy:
    """Translate admissible, correlated evidence into separate decisions."""

    def __init__(self, version: str = POLICY_VERSION) -> None:
        self.version = version

    def evaluate(
        self,
        eligible_observations: Iterable[EligibilityDecision],
        groups: Iterable[CorrelationGroup],
        context: Mapping[str, Any],
    ) -> UnifiedAssessment:
        ctx = context if isinstance(context, Mapping) else {}
        decisions = tuple(eligible_observations)
        eligible = tuple(item for item in decisions if item.eligible)
        group_tuple = tuple(groups)
        rules: list[str] = []

        entity = str(ctx.get("entity") or ctx.get("canonical_entity") or ctx.get("domain") or "UNKNOWN")
        organization_id = str(ctx.get("organization_id") or ctx.get("tenant_id") or "UNKNOWN")
        investigation_id = str(ctx.get("investigation_id") or "UNKNOWN")
        evaluated_at = str(ctx.get("evaluated_at") or "UNKNOWN")
        entity_scope = _upper(ctx.get("entity_scope")) or "UNKNOWN"

        eligible_ids = tuple(sorted(item.observation_id for item in eligible))
        excluded_ids = tuple(sorted({
            *_tuple_ids(ctx.get("excluded_evidence")),
            *(item.observation_id for item in decisions if not item.eligible),
        }))
        all_contradictions = detect_contradictions([item.observation for item in eligible])
        contradiction_ids = tuple(sorted({
            member for pair in all_contradictions for member in pair
        }))
        supporting_ids = tuple(sorted(set(eligible_ids) - set(contradiction_ids)))
        group_ids = tuple(sorted(group.group_id for group in group_tuple))
        source_count = len({
            group.upstream_source for group in group_tuple
            if set(group.observation_ids) & set(eligible_ids)
        })
        unavailable_ids = _tuple_ids(ctx.get("unavailable_evidence"))
        reasons = ctx.get("eligibility_reasons") if isinstance(ctx.get("eligibility_reasons"), Mapping) else {}

        # --- Brand relevance -------------------------------------------------
        lexical = [_pct(item.observation) for item in eligible if item.signal == "SIMILAR_DOMAIN"]
        visual = tuple(
            item for item in eligible
            if item.signal in {"SCREENSHOT_SIMILARITY", "LOGO_FAVICON"} and _asserts_match(item.observation)
        )
        explicit_relevance = {
            _upper(_value(item.observation, "brand_relevance"))
            for item in eligible if _value(item.observation, "brand_relevance")
        }
        if "STRONG" in explicit_relevance or (lexical and max(lexical) >= 90):
            brand = BrandRelevance.STRONG
            rules.append(RULE_BRAND_STRONG)
        elif "MODERATE" in explicit_relevance or (lexical and max(lexical) >= 70) or (
            lexical and max(lexical) >= 50 and visual
        ):
            brand = BrandRelevance.MODERATE
            rules.append(RULE_BRAND_MODERATE)
        elif "NONE_ESTABLISHED" in explicit_relevance or (
            lexical and max(lexical) < 30 and not visual
        ):
            brand = BrandRelevance.NONE_ESTABLISHED
            rules.append(RULE_BRAND_NONE)
        elif lexical or visual or "WEAK" in explicit_relevance:
            brand = BrandRelevance.WEAK
            rules.append(RULE_BRAND_WEAK)
        else:
            brand = BrandRelevance.UNKNOWN
            rules.append(RULE_BRAND_UNKNOWN)

        # --- Ownership safety gate (independent of threat) -------------------
        ownership = _upper(ctx.get("ownership_state")) or "UNKNOWN"
        ownership_entity = _norm(
            ctx.get("ownership_entity") or ctx.get("ownership_scope_entity")
        )
        if ownership not in _VALID_OWNERSHIP or ctx.get("ownership_lookup_failed") is True:
            ownership = "UNKNOWN"
            rules.append(RULE_OWNERSHIP_LOOKUP_FAILURE)
        elif ownership_entity and ownership_entity != _norm(entity):
            ownership = "UNKNOWN"
            rules.append(RULE_OWNERSHIP_SCOPE_MISMATCH)
        elif ownership == "UNKNOWN":
            rules.append(RULE_OWNERSHIP_UNKNOWN_NOT_NOT_OWNED)
        elif ownership in {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"}:
            rules.append(RULE_OWNERSHIP_SAFETY)
        verified_owner = ownership in {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"}

        # --- Threat assessment ----------------------------------------------
        abuse = tuple(item for item in eligible if item.use is EligibilityUse.THREAT)
        contradicted_abuse = any(item.observation_id in contradiction_ids for item in abuse)
        unexpected = tuple(item for item in eligible if item.signal == "UNEXPECTED_DESTINATION")
        secret_form = tuple(
            item for item in eligible
            if item.signal in {"LOGIN_FORM", "PAYMENT_FORM"} and _has_secret_form(item.observation)
        )
        branded = brand in {BrandRelevance.STRONG, BrandRelevance.MODERATE}
        behavioral = bool(unexpected or (secret_form and branded))
        if abuse and not contradicted_abuse:
            threat = ThreatAssessment.CONFIRMED_THREAT
            rules.append(RULE_THREAT_CONFIRMED)
            if verified_owner:
                rules.append(RULE_OWNERSHIP_COMPROMISE_NOT_SUPPRESSED)
        elif abuse:
            threat = ThreatAssessment.HIGH_CONCERN
            rules.append(RULE_THREAT_HIGH_CONCERN)
        elif unexpected and (secret_form or branded):
            threat = ThreatAssessment.HIGH_CONCERN
            rules.append(RULE_THREAT_HIGH_CONCERN)
        elif behavioral:
            threat = ThreatAssessment.SUSPICIOUS
            rules.append(RULE_THREAT_SUSPICIOUS)
        elif eligible:
            threat = ThreatAssessment.NO_ADVERSE_EVIDENCE_OBSERVED
            rules.append(RULE_THREAT_NO_ADVERSE)
        else:
            threat = ThreatAssessment.INSUFFICIENT_EVIDENCE
            rules.append(RULE_THREAT_INSUFFICIENT)
        if all_contradictions:
            rules.append(RULE_CONTRADICTIONS_PRESERVED)

        # --- Evidence confidence (ordinal, never calibrated) -----------------
        non_historical = tuple(
            item for item in eligible if item.use is not EligibilityUse.HISTORICAL_ONLY
        )
        lineage_gaps = any(
            "LEXICAL_LINEAGE_MISSING" in _tuple_ids(reasons.get(item.observation_id))
            or "FRESHNESS_UNKNOWN" in _tuple_ids(reasons.get(item.observation_id))
            or "ENTITY_SCOPE_UNKNOWN" in _tuple_ids(reasons.get(item.observation_id))
            for item in non_historical
        )
        if not eligible:
            confidence = EvidenceConfidence.UNKNOWN
            rules.append(RULE_CONFIDENCE_UNKNOWN)
        elif all_contradictions:
            confidence = (
                EvidenceConfidence.MODERATE if source_count >= 2
                else EvidenceConfidence.LOW
            )
            rules.append(RULE_CONFLICT_LOWERS_CERTAINTY)
            rules.append(
                RULE_CONFIDENCE_MODERATE if confidence is EvidenceConfidence.MODERATE
                else RULE_CONFIDENCE_LOW
            )
        elif source_count >= 2 and not unavailable_ids and not lineage_gaps:
            confidence = EvidenceConfidence.HIGH
            rules.append(RULE_CONFIDENCE_HIGH)
        elif source_count >= 1 and not (unavailable_ids and source_count == 1):
            confidence = EvidenceConfidence.MODERATE
            rules.append(RULE_CONFIDENCE_MODERATE)
        else:
            confidence = EvidenceConfidence.LOW
            rules.append(RULE_CONFIDENCE_LOW)
        if ownership == "CONFLICTED" and confidence is not EvidenceConfidence.UNKNOWN:
            confidence = EvidenceConfidence.LOW
            if RULE_CONFIDENCE_LOW not in rules:
                rules.append(RULE_CONFIDENCE_LOW)

        # --- Investigation priority -----------------------------------------
        if threat is ThreatAssessment.CONFIRMED_THREAT:
            priority = (
                InvestigationPriority.URGENT if source_count >= 2 or verified_owner
                else InvestigationPriority.PRIORITY
            )
        elif threat is ThreatAssessment.HIGH_CONCERN:
            priority = InvestigationPriority.PRIORITY
        elif threat is ThreatAssessment.SUSPICIOUS or (branded and eligible):
            priority = InvestigationPriority.REVIEW
        else:
            priority = InvestigationPriority.ROUTINE
        rules.append({
            InvestigationPriority.ROUTINE: RULE_PRIORITY_ROUTINE,
            InvestigationPriority.REVIEW: RULE_PRIORITY_REVIEW,
            InvestigationPriority.PRIORITY: RULE_PRIORITY_PRIORITY,
            InvestigationPriority.URGENT: RULE_PRIORITY_URGENT,
        }[priority])

        # --- Potential impacts (exposure only, never a finding) -------------
        impacts: list[BusinessImpact] = []
        if brand not in {BrandRelevance.UNKNOWN, BrandRelevance.NONE_ESTABLISHED} and (lexical or visual):
            impacts.append(BusinessImpact.BRAND_IMPERSONATION_EXPOSURE)
        if any(item.signal == "LOGIN_FORM" for item in secret_form):
            impacts.append(BusinessImpact.CREDENTIAL_EXPOSURE)
        if any(item.signal == "PAYMENT_FORM" for item in secret_form):
            impacts.append(BusinessImpact.PAYMENT_EXPOSURE)
        if unexpected or (branded and visual):
            impacts.append(BusinessImpact.CUSTOMER_TRUST_EXPOSURE)
        if abuse and verified_owner:
            impacts.append(BusinessImpact.OPERATIONAL_DISRUPTION)
        impacts = [impact for index, impact in enumerate(impacts) if impact not in impacts[:index]]
        if not impacts:
            impacts = [BusinessImpact.UNKNOWN]
            rules.append(RULE_IMPACT_UNKNOWN)
        else:
            rules.append(RULE_IMPACT_EXPOSURE)

        # --- Missing evidence, actions and explanation ----------------------
        supplied_missing = _tuple_ids(ctx.get("missing_evidence"))
        if supplied_missing:
            missing = tuple(sorted(supplied_missing))
        else:
            missing_items: set[str] = set()
            if not abuse:
                missing_items.add("INDEPENDENT_ABUSE_EVIDENCE")
            if ownership == "UNKNOWN":
                missing_items.add("OWNERSHIP_CONFIRMATION")
            if ctx.get("unavailable_evidence"):
                missing_items.add("UNAVAILABLE_SOURCES")
            if not ctx.get("current_observation_available"):
                missing_items.add("CURRENT_OBSERVATION")
            missing = tuple(sorted(missing_items))

        if group_tuple:
            rules.append(RULE_CORRELATION)
        rules.extend((RULE_CALIBRATION, RULE_NO_AI_PROBABILITY))
        rules = list(dict.fromkeys(rules))

        actions: list[str] = []
        if threat is ThreatAssessment.CONFIRMED_THREAT:
            actions.extend(("ESCALATE_WITH_EVIDENCE_PACKAGE", "PRESERVE_SOURCE_LINEAGE"))
        elif threat is ThreatAssessment.HIGH_CONCERN:
            actions.extend(("ANALYST_ADJUDICATION", "PRESERVE_SOURCE_LINEAGE"))
        elif threat is ThreatAssessment.SUSPICIOUS:
            actions.extend(("ANALYST_REVIEW", "DOCUMENT_EVIDENCE_GAPS"))
        else:
            actions.append("NO_ESCALATION_WITHOUT_INDEPENDENT_ABUSE")
        if all_contradictions:
            actions.append("ADJUDICATE_CONTRADICTIONS")
        if unavailable_ids:
            actions.append("DOCUMENT_UNAVAILABLE_SOURCES")
        actions = list(dict.fromkeys(actions))

        explanation = (
            f"entity={entity}; brand_relevance={brand.value} (separate dimension); "
            f"threat_assessment={threat.value}; evidence_confidence={confidence.value}; "
            f"priority={priority.value}; ownership_state={ownership}; "
            f"eligible={len(eligible_ids)}; excluded={len(excluded_ids)}; "
            f"upstream_groups={source_count}; contradictions={len(all_contradictions)}; "
            "no score, probability or AI-generated conclusion is produced; "
            "calibration=UNCALIBRATED_POLICY (0 independent labels); "
            + (
                "NO_ADVERSE_EVIDENCE_OBSERVED is a scoped observation, not a safety verdict; "
                if threat is ThreatAssessment.NO_ADVERSE_EVIDENCE_OBSERVED else ""
            )
            + "no maliciousness inferred from registration, HTTPS, MX, TLD, hosting, country, brand token, generic login form, infrastructure change or shared certificate."
        )

        return UnifiedAssessment(
            assessment_id=assessment_id(
                entity=entity,
                policy_version=self.version,
                evaluated_at=evaluated_at,
                decisions=eligible_ids,
                groups=group_ids,
            ),
            entity=entity,
            entity_scope=entity_scope,
            organization_id=organization_id,
            investigation_id=investigation_id,
            policy_version=self.version,
            evaluated_at=evaluated_at,
            brand_relevance=brand,
            threat_assessment=threat,
            evidence_confidence=confidence,
            investigation_priority=priority,
            ownership_state=ownership,
            potential_impacts=tuple(impacts),
            eligible_evidence=eligible_ids,
            excluded_evidence=excluded_ids,
            supporting_evidence=supporting_ids,
            contradictory_evidence=contradiction_ids,
            missing_evidence=missing,
            correlation_groups=group_ids,
            rule_ids=tuple(rules),
            explanation=explanation,
            next_actions=tuple(actions),
            calibration_status=CALIBRATION_STATUS,
        )


def _tuple_ids(values: Any) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        return (values,)
    try:
        return tuple(str(item) for item in values)
    except TypeError:
        return (str(values),)


__all__ = ["AssessmentPolicy", "POLICY_VERSION", "POLICY_RULES"]
