"""Evidence eligibility gate for relationships (DIE-11).

DIE-10 principles are reused: one observation is admitted to a *use*, never to
a verdict; every exclusion carries machine-readable reason codes; failures are
never converted to negatives; fixtures, generated values and research-only
data are never promoted to live relationship claims. No provider is contacted.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from .contract import (
    Strength,
    _tuple,
    _upper,
    _value,
)

_FAILURE_OUTCOMES = frozenset({
    "FAILED", "UNAVAILABLE", "NOT_ATTEMPTED", "POLICY_BLOCKED", "UNSUPPORTED",
})
_FAILURE_STATUSES = frozenset({
    "TIMEOUT", "ERROR", "RATE_LIMITED", "BUDGET_EXHAUSTED", "NOT_COLLECTED",
})
_PROHIBITED_USES = frozenset({
    "NO_REDISTRIBUTION", "RESEARCH_ONLY", "CUSTOMER_DISPLAY_PROHIBITED",
    "DERIVED_USE_PROHIBITED", "PROHIBITED", "NO_DERIVED_USE", "RESEARCH_DISCOVERY_ONLY",
})
_BAD_PROVENANCE = frozenset({
    "FIXTURE", "SYNTHETIC_DISPLAY", "GENERATED_HYPOTHESIS", "CALLER_SUPPLIED",
    "ASSERTION", "RESEARCH_ONLY", "SYNTHETIC", "FABRICATED",
})
_SUPPORTED_COMPARATORS = frozenset({
    "DNS", "RDAP", "TLS", "VISUAL", "BEHAVIORAL", "INFRASTRUCTURE", "TEMPORAL",
})
_VISUAL_TRANSFORMS = frozenset({
    "VISUAL_SCREENSHOT_HASH", "VISUAL_PERCEPTUAL_HASH", "VISUAL_LOGO",
    "VISUAL_FAVICON", "VISUAL_OCR", "VISUAL_DOM", "VISUAL_BEHAVIORAL",
})
_SHARED_RESOURCE_SIGNALS = frozenset({
    "ASN", "COUNTRY", "MX_RECORD", "SHARED_CERTIFICATE", "SHARED_IP",
    "CDN", "GENERIC_FAVICON", "SHARED_NAMESERVER",
})
# Admissible for an *association edge* only. Taxonomy and hub caps still apply;
# ELIGIBLE never means a threat verdict or common control.
_ASSOCIATION_SIGNALS = frozenset({
    "DNS_RESOLUTION", "VALID_TLS", "RECENT_REGISTRATION", "REGISTRAR",
    "REDIRECT", "FORM_DESTINATION", "AUTHORITATIVE_NEGATIVE",
})


class EligibilityOutcome(str, Enum):
    ELIGIBLE = "ELIGIBLE"
    BRAND_ONLY = "BRAND_ONLY"
    CONTEXT_ONLY = "CONTEXT_ONLY"
    HISTORICAL_ONLY = "HISTORICAL_ONLY"
    INELIGIBLE = "INELIGIBLE"
    UNAVAILABLE = "UNAVAILABLE"


OUTCOME_CEILING: dict[EligibilityOutcome, Strength] = {
    EligibilityOutcome.ELIGIBLE: Strength.DISTINCTIVE_TECHNICAL_ASSOCIATION,
    EligibilityOutcome.BRAND_ONLY: Strength.LIMITED_ASSOCIATION,
    EligibilityOutcome.CONTEXT_ONLY: Strength.CONTEXTUAL_ASSOCIATION,
    EligibilityOutcome.HISTORICAL_ONLY: Strength.LIMITED_ASSOCIATION,
    EligibilityOutcome.INELIGIBLE: Strength.UNKNOWN_OR_CONFLICTED,
    EligibilityOutcome.UNAVAILABLE: Strength.UNKNOWN_OR_CONFLICTED,
}


@dataclass(frozen=True)
class RelationshipEligibilityDecision:
    """Admissibility of one observation for relationship extraction."""

    observation_id: str
    outcome: EligibilityOutcome
    reason_codes: tuple[str, ...] = ()
    signal: str = ""
    dimension: str = "CONTEXT_ONLY"
    observation: Any = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "observation_id", str(self.observation_id or "unknown"))
        try:
            outcome = self.outcome if isinstance(self.outcome, EligibilityOutcome) \
                else EligibilityOutcome(_upper(self.outcome))
        except ValueError:
            outcome = EligibilityOutcome.INELIGIBLE
        object.__setattr__(self, "outcome", outcome)
        object.__setattr__(self, "reason_codes", tuple(dict.fromkeys(_tuple(self.reason_codes))))
        object.__setattr__(self, "signal", _upper(self.signal))
        object.__setattr__(self, "dimension", _upper(self.dimension) or "CONTEXT_ONLY")

    @property
    def eligible(self) -> bool:
        """Admissible to contribute some association (not a strong claim)."""
        return self.outcome in (
            EligibilityOutcome.ELIGIBLE,
            EligibilityOutcome.BRAND_ONLY,
            EligibilityOutcome.CONTEXT_ONLY,
            EligibilityOutcome.HISTORICAL_ONLY,
        )

    @property
    def supports_strong_claim(self) -> bool:
        return self.outcome is EligibilityOutcome.ELIGIBLE

    @property
    def strength_ceiling(self) -> Strength:
        return OUTCOME_CEILING[self.outcome]

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "outcome": self.outcome.value,
            "reason_codes": list(self.reason_codes),
            "signal": self.signal,
            "dimension": self.dimension,
        }


def detect_signal(observation: Any) -> str:
    """Map an observation family to a semantic signal (no verdict)."""
    explicit = _upper(_value(observation, "signal")) or _upper(
        _value(observation, "observation_family")
    )
    if explicit:
        return explicit
    outcome = _upper(_value(observation, "collection_outcome")) or _upper(
        _value(observation, "outcome")
    )
    status = _upper(_value(observation, "status"))
    if outcome in _FAILURE_OUTCOMES or status in _FAILURE_STATUSES:
        return "TIMEOUT_PROVIDER_FAILURE"
    transform = _upper(_value(observation, "transform_id"))
    if transform == "VISUAL_OCR" or _value(observation, "ocr_unavailable") is True:
        return "OCR_UNAVAILABLE"
    if transform in {"VISUAL_LOGO", "VISUAL_FAVICON"} or _value(observation, "favicon_match") is not None:
        return "LOGO_FAVICON"
    if transform in {"VISUAL_SCREENSHOT_HASH", "VISUAL_PERCEPTUAL_HASH", "VISUAL_DOM"}:
        return "SCREENSHOT_SIMILARITY"
    if transform == "VISUAL_BEHAVIORAL" or _value(observation, "dom_signature") is not None:
        return "STRUCTURAL_RESEMBLANCE"
    if _value(observation, "documented_relationship") is not None:
        return "DOCUMENTED_RELATIONSHIP"
    evidence_type = _upper(_value(observation, "evidence_type"))
    by_type = {
        "DNS_A": "DNS_RESOLUTION",
        "DNS_AAAA": "DNS_RESOLUTION",
        "DNS_NS": "DNS_RESOLUTION",
        "DNS_MX": "MX_RECORD",
        "RDAP_REGISTRATION": "RECENT_REGISTRATION",
        "CERTIFICATE_OBSERVATION": "VALID_TLS",
        "THREAT_REPORT": "INDEPENDENT_ABUSE",
        "IP_INFRASTRUCTURE": "ASN",
        "OWNERSHIP_VERIFICATION": "VERIFIED_OWNERSHIP",
        "WEBSITE_INSPECTION": "LOGIN_FORM",
    }
    if evidence_type in by_type:
        return by_type[evidence_type]
    if _value(observation, "comparison_outcome") is not None:
        return "TEMPORAL_CHANGE"
    if _value(observation, "redirect_to") is not None:
        return "REDIRECT"
    if _value(observation, "form_destination") is not None or _value(observation, "unexpected_destination") is not None:
        return "FORM_DESTINATION"
    if _value(observation, "shared_asset") is not None or _value(observation, "asset_hash") is not None:
        return "SHARED_ASSET"
    return "UNMAPPED_CONTEXT"


class RelationshipEligibilityGate:
    """Conservative, deterministic admissibility checks (DIE-10 reuse)."""

    def evaluate(self, observation: Any, *, context: Mapping[str, Any]) -> RelationshipEligibilityDecision:
        ctx = context if isinstance(context, Mapping) else {}
        signal = detect_signal(observation)
        reasons: list[str] = []
        observation_id = (
            str(_value(observation, "observation_id") or _value(observation, "fingerprint") or "unknown")
        )

        def decide(outcome: EligibilityOutcome) -> RelationshipEligibilityDecision:
            return RelationshipEligibilityDecision(
                observation_id=observation_id,
                outcome=outcome,
                reason_codes=tuple(reasons),
                signal=signal,
                dimension=signal or "CONTEXT_ONLY",
                observation=observation,
            )

        outcome = _upper(_value(observation, "collection_outcome")) or _upper(
            _value(observation, "outcome")
        )
        if not outcome:
            outcome = {
                "OBSERVED": "SUCCESS_WITH_VALUE",
                "CACHE_HIT": "SUCCESS_WITH_VALUE",
                "NO_RECORD": "SUCCESS_WITHOUT_VALUE",
                "TIMEOUT": "FAILED",
                "ERROR": "FAILED",
                "RATE_LIMITED": "FAILED",
                "BUDGET_EXHAUSTED": "UNAVAILABLE",
                "NOT_COLLECTED": "NOT_ATTEMPTED",
            }.get(_upper(_value(observation, "status")), "UNKNOWN")

        # 1. Canonical entity and exact scope.
        canonical = str(ctx.get("canonical_entity") or ctx.get("entity") or ctx.get("domain") or "").strip().lower().rstrip(".")
        observed_entity = str(
            _value(observation, "canonical_entity") or _value(observation, "entity")
            or _value(observation, "domain") or _value(observation, "scope_key") or ""
        ).strip().lower().rstrip(".")
        if canonical and observed_entity and canonical != observed_entity:
            reasons.append("ENTITY_MISMATCH")
            return decide(EligibilityOutcome.INELIGIBLE)
        observed_scope = _upper(_value(observation, "entity_scope"))
        context_scope = _upper(ctx.get("entity_scope"))
        if context_scope and observed_scope and observed_scope != "UNKNOWN" and context_scope != observed_scope:
            reasons.append("ENTITY_SCOPE_MISMATCH")
            return decide(EligibilityOutcome.INELIGIBLE)
        if not observed_scope or observed_scope == "UNKNOWN":
            reasons.append("ENTITY_SCOPE_UNKNOWN")

        # 2. Tenant boundary.
        tenant = str(ctx.get("tenant_id") or ctx.get("organization_id") or "")
        observed_tenant = str(
            _value(observation, "tenant_id") or _value(observation, "organization_id") or ""
        )
        if tenant and observed_tenant and tenant != observed_tenant:
            reasons.append("TENANT_MISMATCH")
            return decide(EligibilityOutcome.INELIGIBLE)

        # 3. Failures are unavailable, never negative or removal.
        if outcome in _FAILURE_OUTCOMES or signal == "TIMEOUT_PROVIDER_FAILURE":
            reasons.extend([f"OUTCOME_{outcome}", "NO_NEGATIVE_CONVERSION", "TIMEOUT_IS_NOT_REMOVAL"])
            return decide(EligibilityOutcome.UNAVAILABLE)

        # 4. Provenance and derivation lineage.
        provenance = _upper(_value(observation, "provenance")) or "LEGACY_UNKNOWN"
        if provenance in _BAD_PROVENANCE:
            reasons.append(f"PROVENANCE_{provenance}")
            return decide(EligibilityOutcome.INELIGIBLE)
        if provenance == "INFERRED" and _value(observation, "validated") is not True:
            reasons.append("UNVALIDATED_INFERENCE")
            return decide(EligibilityOutcome.INELIGIBLE)
        if provenance == "LEGACY_UNKNOWN":
            reasons.append("INCOMPLETE_LINEAGE")
            return decide(EligibilityOutcome.INELIGIBLE)
        if provenance == "DERIVED":
            derived = _tuple(_value(observation, "derived_from"))
            if not _value(observation, "transform_id") or not _value(observation, "transformation_version") or not derived:
                reasons.append("INCOMPLETE_DERIVATION_LINEAGE")
                return decide(EligibilityOutcome.INELIGIBLE)
            reasons.append("DERIVATION_LINEAGE_RETAINED")

        # 5. Permissions and data-use restrictions.
        restrictions = {item.upper() for item in _tuple(_value(observation, "data_use_restrictions"))}
        if _upper(_value(observation, "research_only")) == "TRUE" or _upper(_value(observation, "upstream_source")) == "WHOISDS_NRD":
            restrictions.add("RESEARCH_ONLY")
        prohibited = restrictions & _PROHIBITED_USES
        if prohibited:
            reasons.extend(sorted("RESTRICTION_" + item for item in prohibited))
            return decide(EligibilityOutcome.INELIGIBLE)
        permission = _upper(_value(observation, "permission") or _value(observation, "permission_state"))
        if "DENIED" in permission or "FORBIDDEN" in permission or "EXPIRED" in permission:
            reasons.append("PERMISSION_DENIED")
            return decide(EligibilityOutcome.INELIGIBLE)

        # 6. Freshness: expired excluded, historical timeline-only.
        freshness = _upper(_value(observation, "observation_freshness")) or _upper(
            _value(observation, "freshness")
        )
        if freshness in {"STALE", "EXPIRED"}:
            reasons.append(f"FRESHNESS_{freshness}")
            return decide(EligibilityOutcome.INELIGIBLE)
        if freshness == "HISTORICAL":
            reasons.append("HISTORICAL_ONLY")
            return decide(EligibilityOutcome.HISTORICAL_ONLY)
        if freshness not in {"CURRENT", "NOT_APPLICABLE"}:
            reasons.append("FRESHNESS_UNKNOWN")
            return decide(EligibilityOutcome.CONTEXT_ONLY)

        # 7. Compatibility: only supported, version-compatible comparators.
        comparator = _upper(ctx.get("comparator_kind") or ctx.get("temporal_kind"))
        if comparator and comparator not in _SUPPORTED_COMPARATORS:
            reasons.append("UNSUPPORTED_COMPARATOR")
            return decide(EligibilityOutcome.INELIGIBLE)
        obs_comparator = _upper(_value(observation, "comparator_kind") or _value(observation, "kind"))
        if obs_comparator and obs_comparator not in _SUPPORTED_COMPARATORS:
            reasons.append("UNSUPPORTED_COMPARATOR")
            return decide(EligibilityOutcome.INELIGIBLE)
        context_reference = str(ctx.get("reference_version") or "")
        observed_reference = str(_value(observation, "reference_version") or "")
        if context_reference and observed_reference and context_reference != observed_reference:
            reasons.append("INCOMPARABLE_REFERENCE_VERSION")
            return decide(EligibilityOutcome.INELIGIBLE)

        # 8. Signal-specific safety caps.
        if signal == "OCR_UNAVAILABLE":
            reasons.append("OCR_UNAVAILABLE")
            return decide(EligibilityOutcome.UNAVAILABLE)
        if signal in _VISUAL_TRANSFORMS or signal in {"SCREENSHOT_SIMILARITY", "LOGO_FAVICON", "SHARED_ASSET"}:
            reasons.append("VISUAL_SUPPORTING_ONLY")
            return decide(EligibilityOutcome.BRAND_ONLY)
        if signal in _SHARED_RESOURCE_SIGNALS:
            reasons.append("SHARED_RESOURCE_NO_COMMON_CONTROL")
            return decide(EligibilityOutcome.CONTEXT_ONLY)
        if signal == "VERIFIED_OWNERSHIP":
            reasons.append("OWNERSHIP_CONTEXT_ONLY_NOT_UNAUTHORIZED")
            return decide(EligibilityOutcome.CONTEXT_ONLY)
        if signal == "TEMPORAL_CHANGE":
            reasons.append("TEMPORAL_NON_OVERLAP_NOT_CO_LOCATION")
            return decide(EligibilityOutcome.HISTORICAL_ONLY)
        if signal == "INDEPENDENT_ABUSE":
            independence = _upper(_value(observation, "independence"))
            missing = [
                name for name in ("provider_record_id", "license_ref", "attribution")
                if not _value(observation, name)
            ]
            if independence != "INDEPENDENT" or missing:
                reasons.append("NOT_INDEPENDENT_ABUSE" if independence != "INDEPENDENT" else "ABUSE_LINEAGE_INCOMPLETE")
                return decide(EligibilityOutcome.CONTEXT_ONLY)
            if _value(observation, "abuse_verified") is False or _value(observation, "unvalidated") is True:
                reasons.append("UNVALIDATED_ABUSE_CLAIM")
                return decide(EligibilityOutcome.CONTEXT_ONLY)
            reasons.append("INDEPENDENT_ABUSE_LINEAGE_VERIFIED")
            return decide(EligibilityOutcome.ELIGIBLE)
        if signal == "DOCUMENTED_RELATIONSHIP":
            missing = [
                name for name in ("documented_by", "provider_record_id", "attribution")
                if not _value(observation, name)
            ]
            if missing:
                reasons.extend("MISSING_" + name.upper() for name in missing)
                return decide(EligibilityOutcome.CONTEXT_ONLY)
            reasons.append("INDEPENDENT_DOCUMENTATION_LINEAGE_VERIFIED")
            return decide(EligibilityOutcome.ELIGIBLE)
        if not _value(observation, "provider_id") and not _value(observation, "upstream_source"):
            reasons.append("UNATTRIBUTED_PROVIDER_VALUE")
            return decide(EligibilityOutcome.CONTEXT_ONLY)
        if signal in _ASSOCIATION_SIGNALS:
            reasons.append("ASSOCIATION_ELIGIBLE_NO_VERDICT")
            return decide(EligibilityOutcome.ELIGIBLE)
        reasons.append("UNMAPPED_SIGNAL_CONTEXT_ONLY")
        return decide(EligibilityOutcome.CONTEXT_ONLY)


__all__ = [
    "EligibilityOutcome",
    "OUTCOME_CEILING",
    "RelationshipEligibilityDecision",
    "RelationshipEligibilityGate",
    "detect_signal",
]
