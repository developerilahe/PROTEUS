"""Versioned, evidence-backed assessment contract (DIE-10).

Every decision is a separate, independently explainable dimension. There is no
numeric risk score, no probability, no probability surrogate and no machine-
generated verdict. ``calibration_status`` is always ``UNCALIBRATED_POLICY``:
zero independent threat labels exist, so no weight or threshold is promoted.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Any

ASSESSMENT_POLICY_VERSION = "die10-unified-assessment-policy-v1"
POLICY_VERSION = ASSESSMENT_POLICY_VERSION
CALIBRATION_STATUS = "UNCALIBRATED_POLICY"


class BrandRelevance(str, Enum):
    STRONG = "STRONG"
    MODERATE = "MODERATE"
    WEAK = "WEAK"
    NONE_ESTABLISHED = "NONE_ESTABLISHED"
    UNKNOWN = "UNKNOWN"


class ThreatAssessment(str, Enum):
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    NO_ADVERSE_EVIDENCE_OBSERVED = "NO_ADVERSE_EVIDENCE_OBSERVED"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH_CONCERN = "HIGH_CONCERN"
    CONFIRMED_THREAT = "CONFIRMED_THREAT"


class EvidenceConfidence(str, Enum):
    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"


class InvestigationPriority(str, Enum):
    ROUTINE = "ROUTINE"
    REVIEW = "REVIEW"
    PRIORITY = "PRIORITY"
    URGENT = "URGENT"


class BusinessImpact(str, Enum):
    BRAND_IMPERSONATION_EXPOSURE = "BRAND_IMPERSONATION_EXPOSURE"
    CREDENTIAL_EXPOSURE = "CREDENTIAL_EXPOSURE"
    PAYMENT_EXPOSURE = "PAYMENT_EXPOSURE"
    CUSTOMER_TRUST_EXPOSURE = "CUSTOMER_TRUST_EXPOSURE"
    OPERATIONAL_DISRUPTION = "OPERATIONAL_DISRUPTION"
    UNKNOWN = "UNKNOWN"


# Mandatory observation-family -> semantic-dimension / admissibility mapping.
# These strings are semantics, never weights. A mapped family is not a verdict.
# Values are (dimension, admissible use) where use is an EvidenceUse value.
SIGNAL_SEMANTICS: dict[str, tuple[str, str]] = {
    "SIMILAR_DOMAIN": ("BRAND_RELEVANCE", "BRAND_ONLY"),
    "DNS_RESOLUTION": ("INFRASTRUCTURE_EXISTENCE", "CONFIDENCE_ONLY"),
    "MX_RECORD": ("MAIL_INFRASTRUCTURE", "CONFIDENCE_ONLY"),
    "VALID_TLS": ("CERT_OBSERVATION", "CONFIDENCE_ONLY"),
    "RECENT_REGISTRATION": ("REGISTRATION_CONTEXT", "CONFIDENCE_ONLY"),
    "REGISTRAR": ("REGISTRATION_CONTEXT", "CONFIDENCE_ONLY"),
    "ASN": ("INFRASTRUCTURE_CONTEXT", "CONFIDENCE_ONLY"),
    "COUNTRY": ("SOURCE_SPECIFIC_CONTEXT", "CONFIDENCE_ONLY"),
    "SCREENSHOT_SIMILARITY": ("VISUAL_RESEMBLANCE", "BRAND_ONLY"),
    "LOGO_FAVICON": ("ASSET_RESEMBLANCE", "BRAND_ONLY"),
    "LOGIN_FORM": ("AUTH_BEHAVIOR", "CONFIDENCE_ONLY"),
    "PAYMENT_FORM": ("PAYMENT_BEHAVIOR", "CONFIDENCE_ONLY"),
    "UNEXPECTED_DESTINATION": ("BEHAVIORAL_CONCERN", "CONFIDENCE_ONLY"),
    "AUTHORITATIVE_NEGATIVE": ("SCOPED_ABSENCE", "CONFIDENCE_ONLY"),
    "TIMEOUT_PROVIDER_FAILURE": ("UNAVAILABLE", "UNAVAILABLE"),
    "REPUTATION_NO_MATCH": ("NO_REPORT_OBSERVED", "CONFIDENCE_ONLY"),
    "VERIFIED_OWNERSHIP": ("OWNERSHIP_CONTEXT", "CONFIDENCE_ONLY"),
    "INDEPENDENT_ABUSE": ("SECURITY_EVIDENCE", "THREAT"),
    "DERIVED_HISTORICAL_CHANGE": ("TEMPORAL_CONTEXT", "HISTORICAL_ONLY"),
}

# Explicitly forbidden inferences. These are not probabilities or thresholds.
FORBIDDEN_INFERENCES: tuple[str, ...] = (
    "NEW_REGISTRATION_IS_NOT_MALICIOUS",
    "HTTPS_IS_NOT_MALICIOUS",
    "MX_RECORD_IS_NOT_MALICIOUS",
    "TLD_IS_NOT_MALICIOUS",
    "HOSTING_OR_COUNTRY_IS_NOT_MALICIOUS",
    "BRAND_TOKEN_IS_NOT_MALICIOUS",
    "GENERIC_LOGIN_FORM_IS_NOT_MALICIOUS",
    "INFRASTRUCTURE_CHANGE_IS_NOT_MALICIOUS",
    "SHARED_CERTIFICATE_IS_NOT_MALICIOUS_OR_OWNERSHIP",
    "SCORE_OR_VISUAL_OR_FORM_ALONE_IS_NOT_CONFIRMED_THREAT",
    "NO_ADVERSE_EVIDENCE_OBSERVED_IS_NOT_A_SAFETY_VERDICT",
    "NO_THREAT_VERDICT_IS_NOT_A_BENIGN_LABEL",
    "REPUTATION_NO_MATCH_IS_NOT_A_CLEAN_VERDICT",
    "TIMEOUT_IS_NOT_AUTHORITATIVE_REMOVAL",
    "UNKNOWN_OWNERSHIP_IS_NOT_VERIFIED_NOT_OWNED",
    "RESEMBLANCE_DOES_NOT_AUTHORIZE_OR_DEAUTHORIZE_OWNERSHIP",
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


@dataclass(frozen=True)
class UnifiedAssessment:
    """One deterministic, provenance-preserving assessment of one entity.

    ``eligible_evidence``, ``excluded_evidence``, ``supporting_evidence``,
    ``contradictory_evidence`` and ``missing_evidence`` are tuples of stable
    observation-id strings. ``correlation_groups`` and ``rule_ids`` are tuples
    of stable group-id / rule-id strings. Nothing here is a score.
    """

    assessment_id: str
    entity: str
    entity_scope: str
    organization_id: str
    investigation_id: str
    policy_version: str
    evaluated_at: str
    brand_relevance: BrandRelevance
    threat_assessment: ThreatAssessment
    evidence_confidence: EvidenceConfidence
    investigation_priority: InvestigationPriority
    ownership_state: str
    potential_impacts: tuple[BusinessImpact, ...]
    eligible_evidence: tuple[str, ...]
    excluded_evidence: tuple[str, ...]
    supporting_evidence: tuple[str, ...]
    contradictory_evidence: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    correlation_groups: tuple[str, ...]
    rule_ids: tuple[str, ...]
    explanation: str
    next_actions: tuple[str, ...]
    calibration_status: str = CALIBRATION_STATUS

    def __post_init__(self) -> None:
        for name, enum_type in (
            ("brand_relevance", BrandRelevance),
            ("threat_assessment", ThreatAssessment),
            ("evidence_confidence", EvidenceConfidence),
            ("investigation_priority", InvestigationPriority),
        ):
            current = getattr(self, name)
            if not isinstance(current, enum_type):
                object.__setattr__(
                    self, name, enum_type(str(current).split(".")[-1])
                )
        raw_impacts = self.potential_impacts
        if isinstance(raw_impacts, (str, BusinessImpact)):
            raw_impacts = (raw_impacts,)
        impacts = tuple(
            item if isinstance(item, BusinessImpact)
            else BusinessImpact(str(item).split(".")[-1])
            for item in (raw_impacts or ())
        )
        object.__setattr__(self, "potential_impacts", impacts)
        object.__setattr__(self, "eligible_evidence", _tuple_ids(self.eligible_evidence))
        object.__setattr__(self, "excluded_evidence", _tuple_ids(self.excluded_evidence))
        object.__setattr__(self, "supporting_evidence", _tuple_ids(self.supporting_evidence))
        object.__setattr__(self, "contradictory_evidence", _tuple_ids(self.contradictory_evidence))
        object.__setattr__(self, "missing_evidence", _tuple_ids(self.missing_evidence))
        object.__setattr__(self, "correlation_groups", _tuple_ids(self.correlation_groups))
        object.__setattr__(self, "rule_ids", _tuple_ids(self.rule_ids))
        object.__setattr__(self, "next_actions", _tuple_ids(self.next_actions))

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe projection; all enums render as their string values."""
        def text(value: Any) -> str:
            return str(getattr(value, "value", value))

        return {
            "assessment_id": self.assessment_id,
            "entity": self.entity,
            "entity_scope": self.entity_scope,
            "organization_id": self.organization_id,
            "investigation_id": self.investigation_id,
            "policy_version": self.policy_version,
            "evaluated_at": self.evaluated_at,
            "brand_relevance": text(self.brand_relevance),
            "threat_assessment": text(self.threat_assessment),
            "evidence_confidence": text(self.evidence_confidence),
            "investigation_priority": text(self.investigation_priority),
            "ownership_state": self.ownership_state,
            "potential_impacts": [text(item) for item in self.potential_impacts],
            "eligible_evidence": list(self.eligible_evidence),
            "excluded_evidence": list(self.excluded_evidence),
            "supporting_evidence": list(self.supporting_evidence),
            "contradictory_evidence": list(self.contradictory_evidence),
            "missing_evidence": list(self.missing_evidence),
            "correlation_groups": list(self.correlation_groups),
            "rule_ids": list(self.rule_ids),
            "explanation": self.explanation,
            "next_actions": list(self.next_actions),
            "calibration_status": self.calibration_status,
        }


def assessment_id(
    *,
    entity: str,
    policy_version: str,
    evaluated_at: str,
    decisions: tuple[str, ...],
    groups: tuple[str, ...],
) -> str:
    """Stable identity of the assessment inputs, never a risk value."""
    parts = (
        entity.strip().lower(),
        policy_version,
        evaluated_at,
        "|".join(sorted(decisions)),
        "|".join(sorted(groups)),
    )
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()
    return "ua-" + digest[:24]


__all__ = [
    "ASSESSMENT_POLICY_VERSION",
    "POLICY_VERSION",
    "CALIBRATION_STATUS",
    "FORBIDDEN_INFERENCES",
    "SIGNAL_SEMANTICS",
    "BrandRelevance",
    "ThreatAssessment",
    "EvidenceConfidence",
    "InvestigationPriority",
    "BusinessImpact",
    "UnifiedAssessment",
    "assessment_id",
]
