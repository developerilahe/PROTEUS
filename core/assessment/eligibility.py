"""Evidence eligibility gate (DIE-10).

One observation at a time is admitted to a *use*, never to a verdict. An
exclusion always carries machine-readable reason codes and never becomes a
negative or an absence claim. No provider is contacted and no fixture or
generated value is promoted to evidence.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from .contract import SIGNAL_SEMANTICS

_FAILURE_OUTCOMES = frozenset({
    "FAILED", "UNAVAILABLE", "NOT_ATTEMPTED", "POLICY_BLOCKED", "UNSUPPORTED",
})
_FAILURE_STATUSES = frozenset({
    "TIMEOUT", "ERROR", "RATE_LIMITED", "BUDGET_EXHAUSTED", "NOT_COLLECTED",
})
_PROHIBITED_USES = frozenset({
    "NO_REDISTRIBUTION", "RESEARCH_ONLY", "CUSTOMER_DISPLAY_PROHIBITED",
    "DERIVED_USE_PROHIBITED", "PROHIBITED", "NO_DERIVED_USE",
})
_SUPPORTED_COMPARATORS = frozenset({
    "DNS", "RDAP", "TLS", "VISUAL", "BEHAVIORAL", "INFRASTRUCTURE",
})
_SUPPORTED_CHANGE_OUTCOMES = frozenset({
    "ADDED", "REMOVED_AUTHORITATIVE", "CHANGED", "UNCHANGED",
})
_VISUAL_TRANSFORMS = frozenset({
    "VISUAL_SCREENSHOT_HASH", "VISUAL_PERCEPTUAL_HASH", "VISUAL_LOGO",
    "VISUAL_FAVICON", "VISUAL_OCR", "VISUAL_DOM", "VISUAL_BEHAVIORAL",
})


class EvidenceUse(str, Enum):
    THREAT = "THREAT"
    BRAND_ONLY = "BRAND_ONLY"
    CONFIDENCE_ONLY = "CONFIDENCE_ONLY"
    HISTORICAL_ONLY = "HISTORICAL_ONLY"
    INELIGIBLE = "INELIGIBLE"
    UNAVAILABLE = "UNAVAILABLE"


# Backwards/forwards-friendly alias for callers naming the enum by module.
EligibilityUse = EvidenceUse
EVIDENCE_USES = tuple(item.value for item in EvidenceUse)
ELIGIBLE_USES = frozenset({
    EvidenceUse.THREAT.value,
    EvidenceUse.BRAND_ONLY.value,
    EvidenceUse.CONFIDENCE_ONLY.value,
    EvidenceUse.HISTORICAL_ONLY.value,
})


def _value(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _upper(value: Any) -> str:
    return _text(value).upper()


def _norm(value: Any) -> str:
    return _text(value).lower().rstrip(".")


def _tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value else ()
    try:
        return tuple(_text(item) for item in value if _text(item))
    except TypeError:
        return (_text(value),) if _text(value) else ()


@dataclass(frozen=True)
class EligibilityDecision:
    """Admissibility of one observation, with explicit reason codes.

    The first four fields are the public contract. ``signal``, ``dimension``
    and ``observation`` are optional lineage carriers used by the policy; they
    have safe defaults so external callers can construct the record directly.
    """

    observation_id: str
    outcome: str
    reason_codes: tuple[str, ...]
    use: EvidenceUse
    signal: str = ""
    dimension: str = "CONTEXT_ONLY"
    observation: Any = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "observation_id", _text(self.observation_id) or "unknown")
        object.__setattr__(self, "outcome", _upper(self.outcome) or "UNKNOWN")
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        try:
            use = self.use if isinstance(self.use, EvidenceUse) else EvidenceUse(_upper(self.use))
        except ValueError:
            use = EvidenceUse.INELIGIBLE
        object.__setattr__(self, "use", use)
        object.__setattr__(self, "signal", _upper(self.signal))
        object.__setattr__(self, "dimension", _upper(self.dimension) or "CONTEXT_ONLY")

    @property
    def eligible(self) -> bool:
        return self.use.value in ELIGIBLE_USES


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

    negative = _upper(_value(observation, "negative_kind"))
    if negative in {"NXDOMAIN", "NODATA", "REGISTRY_NO_RECORD", "AUTHORITATIVE_ABSENT"}:
        return "AUTHORITATIVE_NEGATIVE"
    if negative == "REPUTATION_NO_MATCH":
        return "REPUTATION_NO_MATCH"

    evidence_type = _upper(_value(observation, "evidence_type"))
    transform = _upper(_value(observation, "transform_id"))
    if transform == "VISUAL_OCR" or _value(observation, "ocr_unavailable") is True:
        return "OCR_UNAVAILABLE"
    if transform in {"VISUAL_LOGO", "VISUAL_FAVICON"} or _value(observation, "logo_match") is not None:
        return "LOGO_FAVICON"
    if transform in {"VISUAL_SCREENSHOT_HASH", "VISUAL_PERCEPTUAL_HASH", "VISUAL_DOM"}:
        return "SCREENSHOT_SIMILARITY"
    if transform in {
        "DOMAIN_AGE", "SIMILARITY", "FRESHNESS", "CLUSTER_EDGE",
        "INFRA_INTERPRETATION", "SPF_DMARC",
    } or _value(observation, "derived_from"):
        return "DERIVED_HISTORICAL_CHANGE"

    by_type = {
        "DNS_A": "DNS_RESOLUTION",
        "DNS_AAAA": "DNS_RESOLUTION",
        "DNS_MX": "MX_RECORD",
        "DNS_NS": "DNS_RESOLUTION",
        "RDAP_REGISTRATION": "RECENT_REGISTRATION",
        "CERTIFICATE_OBSERVATION": "VALID_TLS",
        "THREAT_REPORT": "INDEPENDENT_ABUSE",
        "WEBSITE_INSPECTION": "LOGIN_FORM",
        "VISUAL_ANALYSIS": "SCREENSHOT_SIMILARITY",
        "IP_INFRASTRUCTURE": "ASN",
        "OWNERSHIP_VERIFICATION": "VERIFIED_OWNERSHIP",
    }
    if evidence_type in by_type:
        if evidence_type == "RDAP_REGISTRATION" and _text(_value(observation, "registrar")):
            return "REGISTRAR"
        if evidence_type == "IP_INFRASTRUCTURE" and _value(observation, "country"):
            return "COUNTRY"
        return by_type[evidence_type]

    if _value(observation, "similarity_pct") is not None:
        return "SIMILAR_DOMAIN"
    if _value(observation, "screenshot_similarity") is not None or _value(observation, "visual_match") is not None:
        return "SCREENSHOT_SIMILARITY"
    if _value(observation, "favicon_match") is not None:
        return "LOGO_FAVICON"
    if _value(observation, "login_form") is not None:
        return "LOGIN_FORM"
    if _value(observation, "payment_form") is not None:
        return "PAYMENT_FORM"
    if _value(observation, "unexpected_destination") is not None:
        return "UNEXPECTED_DESTINATION"
    if _value(observation, "verified_ownership") is not None:
        return "VERIFIED_OWNERSHIP"
    return "UNMAPPED_CONTEXT"


class EvidenceEligibilityGate:
    """Conservative, deterministic admissibility checks.

    Order matters: identity/tenant/lineage failures are decided before any
    semantic family can acquire a use. A failed lookup is never a negative.
    """

    def evaluate(self, observation: Any, *, context: Mapping[str, Any]) -> EligibilityDecision:
        ctx = context if isinstance(context, Mapping) else {}
        signal = detect_signal(observation)
        dimension, default_use = SIGNAL_SEMANTICS.get(
            signal, ("CONTEXT_ONLY", "CONFIDENCE_ONLY")
        )
        reasons: list[str] = []
        observation_id = _text(_value(observation, "observation_id")) or _text(
            _value(observation, "fingerprint")
        ) or "unknown"

        def decide(use: EvidenceUse, outcome: str) -> EligibilityDecision:
            return EligibilityDecision(
                observation_id=observation_id,
                outcome=outcome,
                reason_codes=tuple(dict.fromkeys(reasons)),
                use=use,
                signal=signal,
                dimension=dimension,
                observation=observation,
            )

        outcome = _upper(_value(observation, "collection_outcome")) or _upper(
            _value(observation, "outcome")
        )
        if not outcome:
            status = _upper(_value(observation, "status"))
            outcome = {
                "OBSERVED": "SUCCESS_WITH_VALUE",
                "CACHE_HIT": "SUCCESS_WITH_VALUE",
                "NO_RECORD": "SUCCESS_WITHOUT_VALUE",
                "TIMEOUT": "FAILED",
                "ERROR": "FAILED",
                "RATE_LIMITED": "FAILED",
                "BUDGET_EXHAUSTED": "UNAVAILABLE",
                "NOT_COLLECTED": "NOT_ATTEMPTED",
            }.get(status, "UNKNOWN")

        # 1. Canonical entity and exact scope.
        canonical = _norm(ctx.get("canonical_entity") or ctx.get("entity") or ctx.get("domain"))
        observed_entity = _norm(
            _value(observation, "canonical_entity")
            or _value(observation, "entity")
            or _value(observation, "domain")
            or _value(observation, "scope_key")
        )
        if canonical and observed_entity and canonical != observed_entity:
            reasons.append("ENTITY_MISMATCH")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        observed_scope = _upper(_value(observation, "entity_scope"))
        context_scope = _upper(ctx.get("entity_scope"))
        if context_scope and observed_scope and observed_scope != "UNKNOWN" and context_scope != observed_scope:
            reasons.append("ENTITY_SCOPE_MISMATCH")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        if not observed_scope or observed_scope == "UNKNOWN":
            reasons.append("ENTITY_SCOPE_UNKNOWN")

        # 2. Tenant boundary.
        tenant = _text(ctx.get("organization_id") or ctx.get("tenant_id"))
        observed_tenant = _text(_value(observation, "tenant_id") or _value(observation, "organization_id"))
        if tenant and observed_tenant and tenant != observed_tenant:
            reasons.append("TENANT_MISMATCH")
            return decide(EvidenceUse.INELIGIBLE, outcome)

        # 3. Collection outcome: failures are unavailable, never negative.
        if outcome in _FAILURE_OUTCOMES or signal == "TIMEOUT_PROVIDER_FAILURE":
            reasons.extend([f"OUTCOME_{outcome}", "NO_NEGATIVE_CONVERSION"])
            return decide(EvidenceUse.UNAVAILABLE, outcome or "UNAVAILABLE")

        # 4. Provenance and lineage.
        provenance = _upper(_value(observation, "provenance")) or "LEGACY_UNKNOWN"
        if provenance in {"FIXTURE", "SYNTHETIC_DISPLAY", "GENERATED_HYPOTHESIS"}:
            reasons.append(f"PROVENANCE_{provenance}")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        if provenance == "INFERRED" and _value(observation, "validated") is not True:
            reasons.append("UNVALIDATED_INFERENCE")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        if provenance == "LEGACY_UNKNOWN":
            reasons.append("INCOMPLETE_LINEAGE")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        if provenance == "DERIVED":
            derived_from = _tuple(_value(observation, "derived_from"))
            if not _text(_value(observation, "transform_id")) or not _text(
                _value(observation, "transformation_version")
            ) or not derived_from:
                reasons.append("INCOMPLETE_DERIVATION_LINEAGE")
                return decide(EvidenceUse.INELIGIBLE, outcome)
            reasons.append("DERIVATION_LINEAGE_RETAINED")

        # 5. Permissions and data-use restrictions.
        restrictions = {item.upper() for item in _tuple(_value(observation, "data_use_restrictions"))}
        prohibited = restrictions & _PROHIBITED_USES
        if prohibited:
            reasons.extend(sorted("RESTRICTION_" + item for item in prohibited))
            return decide(EvidenceUse.INELIGIBLE, outcome)
        permission = _upper(_value(observation, "permission") or _value(observation, "permission_state"))
        if "DENIED" in permission or "FORBIDDEN" in permission or "EXPIRED" in permission:
            reasons.append("PERMISSION_DENIED")
            return decide(EvidenceUse.INELIGIBLE, outcome)

        # 6. Freshness: expired is excluded, historical is timeline-only.
        freshness = _upper(_value(observation, "observation_freshness")) or _upper(
            _value(observation, "freshness")
        )
        if freshness in {"STALE", "EXPIRED"}:
            reasons.append(f"FRESHNESS_{freshness}")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        if freshness == "HISTORICAL":
            reasons.append("HISTORICAL_ONLY")
            if default_use == "THREAT":
                return decide(EvidenceUse.CONFIDENCE_ONLY, outcome)
            return decide(EvidenceUse.HISTORICAL_ONLY, outcome)
        if freshness not in {"CURRENT", "NOT_APPLICABLE"}:
            reasons.append("FRESHNESS_UNKNOWN")
            if default_use == "THREAT":
                return decide(EvidenceUse.CONFIDENCE_ONLY, outcome)

        # 7. Compatibility: only supported, version-compatible comparators.
        comparator = _upper(ctx.get("comparator_kind") or ctx.get("temporal_kind"))
        if comparator and comparator not in _SUPPORTED_COMPARATORS:
            reasons.append("UNSUPPORTED_COMPARATOR")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        obs_comparator = _upper(_value(observation, "comparator_kind") or _value(observation, "kind"))
        if obs_comparator and obs_comparator not in _SUPPORTED_COMPARATORS:
            reasons.append("UNSUPPORTED_COMPARATOR")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        context_reference = _text(ctx.get("reference_version"))
        observed_reference = _text(_value(observation, "reference_version"))
        if context_reference and observed_reference and context_reference != observed_reference:
            reasons.append("INCOMPARABLE_REFERENCE_VERSION")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        change_outcome = _upper(_value(observation, "comparison_outcome") or _value(observation, "change_outcome"))
        if change_outcome and change_outcome not in _SUPPORTED_CHANGE_OUTCOMES:
            reasons.append(f"UNSUPPORTED_TEMPORAL_OUTCOME_{change_outcome}")
            return decide(EvidenceUse.UNAVAILABLE, outcome)

        # 8. Signal-specific safety caps.
        use = EvidenceUse(default_use)
        if signal == "OCR_UNAVAILABLE":
            reasons.append("OCR_UNAVAILABLE")
            return decide(EvidenceUse.UNAVAILABLE, outcome)
        if signal == "LOGO_FAVICON" and _value(observation, "crop_available") is False:
            reasons.append("ASSET_CROP_UNAVAILABLE")
            return decide(EvidenceUse.INELIGIBLE, outcome)
        if signal in _VISUAL_TRANSFORMS or signal in {"SCREENSHOT_SIMILARITY", "LOGO_FAVICON"}:
            reasons.append("VISUAL_SUPPORTING_ONLY")
            use = EvidenceUse.BRAND_ONLY
        if _value(observation, "observation_source_group"):
            reasons.append("SHARED_SOURCE_GROUP")
        if signal == "SIMILAR_DOMAIN" and not _text(_value(observation, "algorithm_version")):
            reasons.append("LEXICAL_LINEAGE_MISSING")
        if signal == "VALID_TLS" and _value(observation, "shared_certificate") is True:
            reasons.append("SHARED_CERTIFICATE_NO_OWNERSHIP")
        if signal in {"RECENT_REGISTRATION", "REGISTRAR", "ASN", "COUNTRY", "MX_RECORD"}:
            reasons.append("CONTEXT_ONLY_NO_MALICIOUSNESS")
        if signal == "LOGIN_FORM":
            reasons.append("PASSIVE_AUTH_BEHAVIOR_ONLY")
        if signal == "AUTHORITATIVE_NEGATIVE":
            reasons.append("SCOPED_ABSENCE_NOT_CLEAN_VINDICATION")
        if signal == "REPUTATION_NO_MATCH":
            reasons.append("NO_REPORT_IS_NOT_CLEAN_VERDICT")
        if signal == "VERIFIED_OWNERSHIP":
            reasons.append("OWNERSHIP_CONTEXT_ONLY")
            use = EvidenceUse.CONFIDENCE_ONLY
        if signal == "INDEPENDENT_ABUSE":
            independence = _upper(_value(observation, "independence"))
            if independence != "INDEPENDENT":
                reasons.append("NOT_INDEPENDENT_ABUSE")
                return decide(EvidenceUse.CONFIDENCE_ONLY, outcome)
            missing = [
                name for name in ("provider_record_id", "license_ref", "attribution")
                if not _text(_value(observation, name))
            ]
            if missing:
                reasons.extend("MISSING_" + name.upper() for name in missing)
                return decide(EvidenceUse.INELIGIBLE, outcome)
            if _value(observation, "unvalidated") is True or _value(observation, "abuse_verified") is False:
                reasons.append("UNVALIDATED_ABUSE_CLAIM")
                return decide(EvidenceUse.CONFIDENCE_ONLY, outcome)
            reasons.append("INDEPENDENT_ABUSE_LINEAGE_VERIFIED")
        if signal == "UNMAPPED_CONTEXT":
            reasons.append("UNMAPPED_SIGNAL")
            use = EvidenceUse.CONFIDENCE_ONLY
        return decide(use, outcome)


__all__ = [
    "EvidenceUse",
    "EligibilityUse",
    "EVIDENCE_USES",
    "ELIGIBLE_USES",
    "EligibilityDecision",
    "EvidenceEligibilityGate",
    "detect_signal",
]
