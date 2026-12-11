"""Pydantic schemas for PROTEUS API contracts.

SINGLE SOURCE OF TRUTH: All API request/response models are defined here.
Other modules MUST import from this file rather than defining their own models.
This ensures consistency across the API, frontend, and integration layers.

Ownership: Integration & Dashboard team maintains this file.
"""
from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from datetime import datetime
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator

from core.intelligence.assessment import legacy_assessment
from core.verification import (
    DnsState,
    EvidenceDisposition,
    EvidencePolarity,
    IntelligenceState,
    ObservationClass,
    RegistrationState,
    VerificationAssessment,
    WebsiteState,
    disposition as verification_disposition,
)

from core.ai_limits import (
    AI_MAX_FINDING_BYTES,
    AI_MAX_FINDING_DEPTH,
    AI_MAX_FINDING_KEYS,
    AI_MAX_FINDING_LIST,
    AI_MAX_FINDING_STRING,
    AI_MAX_HISTORY,
    AI_MAX_HISTORY_TEXT,
    AI_MAX_SIGNALS,
)


class ScanPass(int, Enum):
    BASELINE = 1
    DRIFT_CHECK = 2


class TakedownChannel(str, Enum):
    DOMAIN_REGISTRAR = "Domain Registrar"
    HOSTING_PROVIDER = "Hosting Provider"
    GOOGLE_SAFE_BROWSING = "Google Safe Browsing"
    MICROSOFT_DEFENDER = "Microsoft Defender SmartScreen"
    APWG = "APWG"
    NATIONAL_CERT = "National CERT / CSIRT"


class Tier(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    WATCH = "WATCH"
    LOW = "LOW"


class Status(str, Enum):
    LIVE_INFRA = "LIVE INFRA"
    FIXTURE = "FIXTURE"
    DRIFT_DETECTED = "DRIFT DETECTED"
    UNRESOLVED = "UNRESOLVED"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETE = "complete"
    FAILED = "failed"


class SignalSchema(BaseModel):
    key: str
    label: str
    points: int
    evidence: str = ""
    provenance: str = ""


class VerificationSchema(BaseModel):
    """Independent verification axes for a domain finding or candidate.

    Defaults represent legacy findings persisted before CP9.1B: verification
    was not recorded, so the states are neutral rather than fabricated.
    """

    registration: RegistrationState = RegistrationState.UNKNOWN
    dns: DnsState = DnsState.UNKNOWN
    website: WebsiteState = WebsiteState.NOT_CHECKED
    intelligence: IntelligenceState = IntelligenceState.UNAVAILABLE
    observation: ObservationClass = ObservationClass.LEGACY_UNKNOWN
    disposition: EvidenceDisposition = EvidenceDisposition.EVIDENCE_BACKED_FINDING
    eligible: bool = True
    reason: str = "Legacy finding — verification was not recorded by this scan"
    label: str = "Legacy finding — verification not recorded"
    evidence_sources: list[str] = Field(default_factory=list)
    certificate_observed: bool = False
    contradictory: bool = False
    provenance: str = "unknown"
    polarity: EvidencePolarity = EvidencePolarity.LEGACY

    @classmethod
    def from_assessment(cls, assessment: VerificationAssessment) -> "VerificationSchema":
        return cls(
            registration=assessment.registration,
            dns=assessment.dns,
            website=assessment.website,
            intelligence=assessment.intelligence,
            observation=assessment.observation,
            disposition=verification_disposition(assessment),
            eligible=assessment.eligible,
            reason=assessment.reason,
            label=assessment.label,
            evidence_sources=list(assessment.evidence_sources),
            certificate_observed=assessment.certificate_observed,
            contradictory=assessment.contradictory,
            provenance=assessment.provenance,
            polarity=assessment.polarity,
        )


class EvidenceObservationSchema(BaseModel):
    """Normalized, provider-independent observation (no raw provider payload)."""

    observation_id: str
    domain: str
    evidence_type: str
    dimension: str
    provider_id: str
    upstream_source: str
    observed_at: str | None = None
    collected_at: str | None = None
    expires_at: str | None = None
    polarity: str
    value: str | None = None
    status: str
    fingerprint: str
    request_id: str | None = None
    reliability: str | None = None
    error_class: str | None = None
    independence: str = "UNKNOWN"
    raw_ref: str | None = None
    freshness: str = "UNKNOWN"
    # DIE-03/04: independent evidence dimensions. Optional so historical
    # payloads remain readable without inventing provenance.
    collection_outcome: str | None = None
    evidence_polarity: str | None = None
    observation_freshness: str | None = None
    provenance: str | None = None
    entity_scope: str | None = None
    scope_key: str | None = None
    available_at: str | None = None
    provider_record_id: str | None = None
    derived_from: list[str] | None = None
    transformation_version: str | None = None
    transform_id: str | None = None
    negative_kind: str | None = None
    reason_code: str | None = None
    current_observation_credit: bool | None = None
    derived_at: str | None = None
    input_scope: str | list[str] | None = None
    tenant_id: str | None = None
    # DIE-07C: observation-level downstream lineage. Optional so historical
    # payloads remain readable without inventing rights or attribution.
    license_ref: str | None = None
    attribution: str | None = None
    data_use_restrictions: list[str] | None = None
    # PDEI-02: preserve bounded structured evidence metadata and uncertainty.
    comparison_parameters: dict[str, Any] = Field(default_factory=dict)
    uncertainty: list[str] = Field(default_factory=list)

    @classmethod
    def from_observation(cls, observation) -> "EvidenceObservationSchema":
        payload = observation.to_dict()
        allowed = set(cls.model_fields)
        return cls(**{key: value for key, value in payload.items() if key in allowed})


class EvidencePairSchema(BaseModel):
    left: str
    right: str
    kind: str
    dimension: str
    reason: str


class EvidenceCorrelationSchema(BaseModel):
    duplicates_collapsed: int = 0
    independence_counts: dict[str, int] = {}
    contradictions: list[EvidencePairSchema] = []
    temporal_evolutions: list[EvidencePairSchema] = []
    coverage_by_dimension: dict[str, int] = {}
    status_counts: dict[str, int] = {}

    @classmethod
    def from_result(cls, result) -> "EvidenceCorrelationSchema":
        payload = result.to_dict()
        payload.pop("observations", None)
        return cls(**payload)


class RiskContributionSchema(BaseModel):
    category: str
    signal_key: str
    points: int
    reason: str
    evidence_ids: list[str] = Field(default_factory=list)


class StructuredExplanationSchema(BaseModel):
    investigation_reason: str = ""
    supporting_observations: list[str] = Field(default_factory=list)
    risk_contributions: list[RiskContributionSchema] = Field(default_factory=list)
    confidence_contributions: list[str] = Field(default_factory=list)
    confidence_limitations: list[str] = Field(default_factory=list)
    historical_evidence: list[str] = Field(default_factory=list)
    contradictions: list[str] = Field(default_factory=list)
    shared_upstream: list[str] = Field(default_factory=list)
    unknown_dimensions: list[str] = Field(default_factory=list)
    summary: str = ""


class ThreatAssessmentSchema(BaseModel):
    """Evidence-aware assessment; NOT a statistically calibrated probability."""

    assessment_version: str = "legacy"
    threat_risk_score: int = 0
    threat_risk_tier: str = "UNDETERMINED"
    evidence_confidence_score: int = 0
    evidence_confidence_level: str = "INSUFFICIENT"
    evidence_completeness: dict[str, bool] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    contributions: list[RiskContributionSchema] = Field(default_factory=list)
    explanation: StructuredExplanationSchema = Field(
        default_factory=StructuredExplanationSchema
    )

    @classmethod
    def from_assessment(cls, assessment) -> "ThreatAssessmentSchema":
        return cls(**assessment.to_dict())


# ============================================================================
# DIE-10: additive SHADOW / EXPERIMENTAL unified assessment envelope.
#
# The unified engine is authored in parallel and may be absent or incomplete.
# Every path below fails closed to an explicit UNAVAILABLE envelope: no value
# is inferred, invented or promoted into a legacy score, tier or gate.
# ============================================================================

UNIFIED_ASSESSMENT_ENFORCEMENT = "SHADOW_EXPERIMENTAL"
UNIFIED_ASSESSMENT_UNAVAILABLE_REASON = "unified_assessment_engine_unavailable"

_SHADOW_CONCERN_RANK = {
    "INSUFFICIENT_EVIDENCE": 0,
    "NO_ADVERSE_EVIDENCE_OBSERVED": 0,
    "SUSPICIOUS": 1,
    "HIGH_CONCERN": 2,
    "CONFIRMED_THREAT": 3,
}
_LEGACY_CONCERN_RANK = {
    "UNDETERMINED": 0, "LOW": 0, "WATCH": 1, "HIGH": 2, "CRITICAL": 3,
}


def _shadow_value(value: Any, *, depth: int = 0) -> Any:
    """JSON-safe, size-bounded projection; never invents a missing value."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if value == value and abs(value) != float("inf") else None
    if isinstance(value, str):
        return value[:400]
    if isinstance(value, Enum):
        return _shadow_value(value.value, depth=depth)
    if depth >= 4:
        return "[truncated]"
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            return _shadow_value(to_dict(), depth=depth + 1)
        except Exception:  # noqa: BLE001 - fall through to structural projection
            pass
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _shadow_value(dataclasses.asdict(value), depth=depth + 1)
    if isinstance(value, Mapping):
        return {
            str(key)[:80]: _shadow_value(item, depth=depth + 1)
            for key, item in list(value.items())[:12]
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_shadow_value(item, depth=depth + 1) for item in list(value)[:12]]
    return str(value)[:200]


def _shadow_attr(value: Any, *names: str) -> Any:
    if isinstance(value, Mapping):
        for name in names:
            if name in value:
                return value[name]
        return None
    for name in names:
        if hasattr(value, name):
            return getattr(value, name)
    return None


def _shadow_string_list(value: Any, *, limit: int = 12) -> list[str]:
    projected = _shadow_value(value)
    if isinstance(projected, str):
        return [projected] if projected else []
    if isinstance(projected, list):
        return [str(item)[:160] for item in projected[:limit] if item is not None]
    return []


class UnifiedAssessmentEnvelope(BaseModel):
    """Additive, fail-closed projection of one DIE-10 unified assessment.

    Every field is optional/defaulted so historical payloads deserialize
    without a migration. ``enforcement`` is always SHADOW_EXPERIMENTAL; this
    envelope is never used by a legacy gate, tier or score.
    """

    status: str = "UNAVAILABLE"
    reason: str = UNIFIED_ASSESSMENT_UNAVAILABLE_REASON
    enforcement: str = UNIFIED_ASSESSMENT_ENFORCEMENT
    policy_version: str = "unavailable"
    calibration_status: str = "BLOCKED"
    assessment_id: str | None = None
    entity: str | None = None
    brand_relevance: Any = None
    threat_assessment: Any = None
    evidence_confidence: Any = None
    investigation_priority: Any = None
    ownership_state: str | None = None
    potential_impacts: list[str] = Field(default_factory=list)
    eligible_evidence: list[str] = Field(default_factory=list)
    excluded_evidence: list[str] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    contradictions: list[str] = Field(default_factory=list)
    correlation_groups: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    explanation: str = ""
    next_actions: list[str] = Field(default_factory=list)
    restrictions: list[str] = Field(default_factory=list)
    disagreements: list[dict[str, Any]] = Field(default_factory=list)

    @classmethod
    def unavailable(
        cls, reason: str = UNIFIED_ASSESSMENT_UNAVAILABLE_REASON
    ) -> "UnifiedAssessmentEnvelope":
        return cls(status="UNAVAILABLE", reason=str(reason)[:160])

    @classmethod
    def from_assessment(
        cls, assessment: Any, *, context: Mapping[str, Any] | None = None
    ) -> "UnifiedAssessmentEnvelope":
        ctx = dict(context or {})
        policy = _shadow_attr(assessment, "policy_version", "ASSESSMENT_POLICY_VERSION")
        calibration = _shadow_attr(assessment, "calibration_status", "CALIBRATION_STATUS")
        contradictions = _shadow_string_list(
            _shadow_attr(assessment, "contradictory_evidence", "contradictions"),
            limit=8,
        )
        return cls(
            status="AVAILABLE",
            reason="",
            policy_version=str(policy)[:120] if policy else "unavailable",
            calibration_status=str(calibration)[:80] if calibration else "UNKNOWN",
            enforcement=UNIFIED_ASSESSMENT_ENFORCEMENT,
            assessment_id=(
                str(_shadow_attr(assessment, "assessment_id"))[:80]
                if _shadow_attr(assessment, "assessment_id") else None
            ),
            entity=(
                str(_shadow_attr(assessment, "entity"))[:253]
                if _shadow_attr(assessment, "entity") else None
            ),
            brand_relevance=_shadow_value(
                _shadow_attr(assessment, "brand_relevance")
            ),
            threat_assessment=_shadow_value(
                _shadow_attr(assessment, "threat_assessment")
            ),
            evidence_confidence=_shadow_value(
                _shadow_attr(assessment, "evidence_confidence")
            ),
            investigation_priority=_shadow_value(
                _shadow_attr(assessment, "investigation_priority")
            ),
            ownership_state=(
                str(_shadow_attr(assessment, "ownership_state"))[:80]
                if _shadow_attr(assessment, "ownership_state") else None
            ),
            potential_impacts=_shadow_string_list(
                _shadow_attr(assessment, "potential_impacts")
            ),
            eligible_evidence=_shadow_string_list(
                _shadow_attr(assessment, "eligible_evidence")
            ),
            excluded_evidence=_shadow_string_list(
                _shadow_attr(assessment, "excluded_evidence")
            ),
            supporting_evidence=_shadow_string_list(
                _shadow_attr(assessment, "supporting_evidence")
            ),
            contradictory_evidence=contradictions,
            missing_evidence=_shadow_string_list(
                _shadow_attr(assessment, "missing_evidence")
            ),
            contradictions=list(contradictions),
            correlation_groups=_shadow_string_list(
                _shadow_attr(assessment, "correlation_groups")
            ),
            rule_ids=_shadow_string_list(_shadow_attr(assessment, "rule_ids")),
            explanation=str(_shadow_attr(assessment, "explanation") or "")[:600],
            next_actions=_shadow_string_list(
                _shadow_attr(assessment, "next_actions"), limit=8
            ),
            restrictions=_shadow_string_list(ctx.get("data_use_restrictions")),
        )


def _load_unified_engine() -> Any:
    """Defensive import: parallel-authored engine may be absent/incomplete."""
    try:
        from core.assessment import UnifiedAssessmentEngine  # type: ignore
    except Exception:  # noqa: BLE001 - absence is explicit unavailability
        return None
    if not callable(getattr(UnifiedAssessmentEngine, "assess", None)):
        return None
    return UnifiedAssessmentEngine


def build_unified_assessment(
    *, observations: Any, context: Mapping[str, Any] | None = None
) -> UnifiedAssessmentEnvelope:
    """Run the shadow engine on already-captured evidence only. No I/O here.

    Eligibility and correlation are performed by the engine from the supplied
    canonical observations; this bridge neither collects nor re-scores.
    """
    engine = _load_unified_engine()
    if engine is None:
        return UnifiedAssessmentEnvelope.unavailable()
    payload = list(observations or [])
    ctx = dict(context or {})
    targets = [engine]
    try:
        instance = engine()
    except Exception:  # noqa: BLE001 - class-level assess is the documented path
        instance = None
    if instance is not None and instance is not engine:
        targets.append(instance)
    for target in targets:
        for candidate_ctx in (ctx, {}):
            try:
                result = target.assess(payload, context=candidate_ctx)
            except TypeError:
                continue
            except Exception as exc:  # noqa: BLE001 - fail closed, never fabricate
                return UnifiedAssessmentEnvelope.unavailable(
                    f"engine_error:{type(exc).__name__}"
                )
            if result is None:
                return UnifiedAssessmentEnvelope.unavailable(
                    "engine_returned_no_assessment"
                )
            return UnifiedAssessmentEnvelope.from_assessment(result, context=ctx)
    return UnifiedAssessmentEnvelope.unavailable("engine_interface_unavailable")


def shadow_disagreements(
    *, legacy_tier: str, legacy_score: int | None, assessment: UnifiedAssessmentEnvelope
) -> list[dict[str, Any]]:
    """Record material shadow/legacy disagreement with reasons; never act on it."""
    if assessment.status != "AVAILABLE":
        return []
    shadow = assessment.threat_assessment
    priority = assessment.investigation_priority
    shadow_rank = _SHADOW_CONCERN_RANK.get(str(shadow), 0)
    legacy_rank = _LEGACY_CONCERN_RANK.get(str(legacy_tier), 0)
    out: list[dict[str, Any]] = []
    if abs(shadow_rank - legacy_rank) >= 2:
        out.append({
            "kind": "threat_concern_mismatch",
            "legacy_tier": str(legacy_tier),
            "legacy_score": legacy_score,
            "shadow_threat_assessment": str(shadow),
            "reason": (
                "Independent, uncalibrated shadow policy differs from the "
                "authoritative legacy tier; recorded for review only, no promotion."
            ),
        })
    if str(priority) in {"PRIORITY", "URGENT"} and legacy_rank <= 1:
        out.append({
            "kind": "investigation_priority_mismatch",
            "legacy_tier": str(legacy_tier),
            "legacy_score": legacy_score,
            "shadow_investigation_priority": str(priority),
            "reason": (
                "Shadow investigation priority exceeds legacy triage; legacy "
                "score/tier and finding gates remain authoritative in shadow mode."
            ),
        })
    return out[:4]


def scan_summary_unified_assessment(findings: Any) -> UnifiedAssessmentEnvelope:
    """Bounded, non-fabricating scan-level rollup of per-finding envelopes."""
    available = [
        envelope for envelope in (
            getattr(finding, "unified_assessment", None) for finding in findings
        )
        if isinstance(envelope, UnifiedAssessmentEnvelope)
        and envelope.status == "AVAILABLE"
    ]
    if not available:
        return UnifiedAssessmentEnvelope.unavailable("no_available_finding_assessment")
    disagreements = [
        dict(item) for envelope in available for item in envelope.disagreements[:4]
    ][:20]
    restrictions = sorted({
        str(value) for envelope in available for value in envelope.restrictions
    })[:12]
    return UnifiedAssessmentEnvelope(
        status="AVAILABLE",
        reason="",
        policy_version=available[0].policy_version,
        calibration_status=available[0].calibration_status,
        explanation=(
            "Scan-level shadow rollup only; per-finding envelopes remain "
            "authoritative for shadow review. No score or gate is changed."
        )[:600],
        restrictions=restrictions,
        disagreements=disagreements,
    )


class DiscoveryCandidateSchema(BaseModel):
    """An unverified permutation preserved for future verification/monitoring.

    Deliberately has no risk score or tier: lexical similarity alone is not
    risk evidence.
    """

    domain: str
    ascii_form: str
    registrable: str
    technique: str
    rule: str
    importance: str
    weight: int
    provenance: dict[str, str] = {}
    verification: VerificationSchema


class CandidateSchema(BaseModel):
    domain: str
    ascii_form: str
    registrable: str
    family: str
    rule: str
    technique: str
    importance: str
    weight: int
    provenance: dict[str, str] = {}


class DnsFactsSchema(BaseModel):
    a_records: list[str] = []
    aaaa_records: list[str] = []
    mx_records: list[str] = []
    ns_records: list[str] = []
    spf: str | None = None
    dmarc: str | None = None
    created_days_ago: int | None = None
    registrar: str | None = None
    asn: str | None = None
    asn_org: str | None = None
    country: str | None = None
    region: str | None = None
    netblock: str | None = None
    infra_role: str | None = None
    rdns: str | None = None
    abuse_contact: str | None = None
    past_ips: list[dict[str, str]] = []
    tls_issuer: str | None = None
    tls_subject: str | None = None
    tls_sans: list[str] = []
    tls_not_before: str | None = None
    tls_not_after: str | None = None
    tls_fingerprint: str | None = None
    tls_observed_at: str | None = None
    source: str = "OFFLINE FIXTURE"
    dns_status: str = "unknown"
    observed_at: str | None = None
    # DIE-07C: provider lineage must travel with any displayed provider value.
    # Absent values stay null; no attribution is fabricated for native data.
    provider_source: str | None = None
    asn_basis: str | None = None
    country_basis: str | None = None
    license_ref: str | None = None
    attribution: str | None = None
    # PDEI-02: preserve explicit IPinfo provider fields separately from native RDAP.
    provider_asn_domain: str | None = None
    provider_country: str | None = None
    provider_country_code: str | None = None
    provider_continent: str | None = None
    provider_observed_at: str | None = None
    provider_collected_at: str | None = None

    @property
    def is_live(self) -> bool:
        return bool(self.a_records or self.aaaa_records or self.mx_records)

    @property
    def is_mail_enabled(self) -> bool:
        return bool(self.mx_records)


class ReferenceIdentitySchema(BaseModel):
    """Identity/version of the reference used for a visual comparison."""

    brand: str
    reference_id: str
    version: str


class VisualMetricSchema(BaseModel):
    """One explicit visual comparison metric with its algorithm label."""

    name: str
    algorithm: str
    status: str = "UNAVAILABLE"
    value: float | str | None = None
    reason: str = ""
    reference_id: str | None = None
    reference_version: str | None = None


class VisualEvidenceSchema(BaseModel):
    """DIE-08: genuine visual evidence only; absence stays explicit."""

    status: str = "UNAVAILABLE"
    reason: str = "no visual comparison was performed"
    collection_status: str = "NOT_COLLECTED"
    reference: ReferenceIdentitySchema | None = None
    config: dict[str, bool] = Field(default_factory=dict)
    metrics: list[VisualMetricSchema] = Field(default_factory=list)
    ocr_text: str | None = None
    ocr_status: str = "NOT_COLLECTED"


class BehavioralEvidenceSchema(BaseModel):
    """DIE-08: behavioral facts derived only from collected inspection data."""

    status: str = "UNAVAILABLE"
    reason: str = "behavioral analysis was not performed"
    collection_status: str = "NOT_COLLECTED"
    form_categories: list[str] = Field(default_factory=list)
    forms: list[dict[str, Any]] = Field(default_factory=list)
    external_destinations: list[str] = Field(default_factory=list)
    redirects: list[dict[str, Any]] = Field(default_factory=list)


class HistoricalIntelligenceSchema(BaseModel):
    """Scan-level durable evidence projected onto a finding for display.

    All fields are additive and optional; legacy payloads deserialize with
    defaults. Only permitted, bounded data is included here.
    """

    status: str = "unavailable"
    reason: str = "durable_store_unavailable"
    timeline: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    change_summary: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    visual_history: dict[str, Any] | None = None
    reference_management: dict[str, Any] | None = None


class FindingSchema(BaseModel):
    brand: str
    candidate: CandidateSchema
    facts: DnsFactsSchema | None = None
    signals: list[SignalSchema] = []
    tier: Tier
    score: int
    similarity_pct: int
    mutation_type: str
    status: Status
    verification: VerificationSchema = Field(default_factory=VerificationSchema)
    evidence_observations: list[EvidenceObservationSchema] = Field(default_factory=list)
    evidence_correlation: EvidenceCorrelationSchema | None = None
    verification_budget: dict[str, int] = Field(default_factory=dict)
    threat_assessment: ThreatAssessmentSchema = Field(
        default_factory=lambda: ThreatAssessmentSchema(**legacy_assessment().to_dict())
    )
    # DIE-10: additive shadow envelope. Legacy score/tier/gates remain authoritative.
    unified_assessment: UnifiedAssessmentEnvelope = Field(
        default_factory=UnifiedAssessmentEnvelope
    )
    # CP9.1E: the single authoritative analyst-facing classification.
    primary_threat_tier: str = ""
    assessment_basis: str = "legacy"
    # DIE-09: additive durable-evidence projection for the history views.
    historical_intelligence: HistoricalIntelligenceSchema = Field(
        default_factory=HistoricalIntelligenceSchema
    )
    osint: dict[str, Any] = {}
    osint_matrix: dict[str, Any] = {}
    timeline: list[dict[str, Any]] = []
    dna: dict[str, Any] | None = None
    drift: bool = False
    drift_data: dict[str, Any] | None = None
    inspection: InspectionResultSchema | None = None
    confidence_score: int | None = None
    confidence_level: str | None = None
    confidence_factors: list[str] = []
    confidence_missing: list[str] = []
    business_impact: dict[str, Any] | None = None
    signal_total: int | None = None
    score_capped: bool = False
    initial_score: int | None = None
    initial_tier: Tier | None = None
    initial_signals: list[SignalSchema] | None = None


class ScanRequest(BaseModel):
    brand: str
    scan_pass: ScanPass = ScanPass.BASELINE
    online_enrich: bool = False
    inspect_websites: bool = False
    allowlist: list[str] = Field(default_factory=list)


class ScanResponse(BaseModel):
    scan_id: UUID
    status: ScanStatus
    message: str


class ScanProgress(BaseModel):
    scan_id: UUID
    organization_id: UUID | None = None
    status: ScanStatus
    progress_pct: int
    current_step: str
    domains_total: int
    domains_processed: int
    findings_so_far: int
    started_at: datetime
    updated_at: datetime
    error: str | None = None


# ============================================================================
# DIE-09: durable evidence / change detection (additive, fail-closed contracts)
# ============================================================================


class TemporalEvidenceSchema(BaseModel):
    """Explicit time axes. A missing source time stays null, never inferred."""

    proteus_first_observed_at: str | None = None
    proteus_last_observed_at: str | None = None
    source_reported_first_seen_at: str | None = None
    source_reported_last_seen_at: str | None = None
    source_observed_at: str | None = None
    registration_created_at: str | None = None
    certificate_issuance_at: str | None = None
    collected_at: str | None = None
    unknown_source_times: list[str] = Field(default_factory=list)


class ProviderLineageSchema(BaseModel):
    """Lineage that must survive normalization, hashing and aggregation."""

    provenance: list[str] = Field(default_factory=list)
    license_refs: list[str] = Field(default_factory=list)
    attribution: list[str] = Field(default_factory=list)
    data_use_restrictions: list[str] = Field(default_factory=list)
    temporal: TemporalEvidenceSchema = Field(default_factory=TemporalEvidenceSchema)


class DurableEvidenceStatusSchema(BaseModel):
    """Explicit outcome of a durable write/change-detection attempt.

    ``available=False`` always means no durable evidence was fabricated: the
    observation/artifact was not written or a comparison could not be computed.
    """

    available: bool = False
    reason: str = "durable_store_unavailable"
    accepted_observations: int = 0
    observation_ids: list[str] = Field(default_factory=list, max_length=20)
    artifact_ids: list[str] = Field(default_factory=list, max_length=20)
    denied: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    temporal: TemporalEvidenceSchema = Field(default_factory=TemporalEvidenceSchema)
    lineage: ProviderLineageSchema = Field(default_factory=ProviderLineageSchema)
    comparison: dict[str, Any] | None = None
    reference: dict[str, Any] | None = None


class DurableEvidenceRecordSchema(BaseModel):
    """A bounded history record. Never carries a raw filesystem path."""

    observation_id: str
    domain: str | None = None
    entity_type: str = "domain"
    evidence_type: str
    investigation_id: str | None = None
    observed_at: str | None = None
    collected_at: str | None = None
    source_reported_first_seen_at: str | None = None
    source_reported_last_seen_at: str | None = None
    registration_created_at: str | None = None
    certificate_issuance_at: str | None = None
    provenance: str | None = None
    data_provenance: str | None = None
    provider_id: str | None = None
    upstream_source: str | None = None
    source: str | None = None
    value: str | None = None
    freshness: str | None = None
    observation_freshness: str | None = None
    collection_outcome: str | None = None
    polarity: str | None = None
    comparison_parameters: dict[str, Any] = Field(default_factory=dict)
    uncertainty: list[str] = Field(default_factory=list)
    license_ref: str | None = None
    attribution: str | None = None
    data_use_restrictions: list[str] = Field(default_factory=list)
    status: str | None = None
    fingerprint: str | None = None


class DurableHistoryResponse(BaseModel):
    items: list[DurableEvidenceRecordSchema] = Field(default_factory=list, max_length=100)
    available: bool = False
    reason: str = "durable_store_unavailable"
    next_offset: int | None = None


class InvestigationHistoryItem(BaseModel):
    investigation_id: str
    entity_type: str = "scan"
    investigation_type: str = "scan"
    status: str | None = None
    created_at: str | None = None
    observation_count: int | None = None
    available: bool = True


class InvestigationHistoryResponse(BaseModel):
    items: list[InvestigationHistoryItem] = Field(default_factory=list, max_length=100)
    available: bool = False
    reason: str = "durable_store_unavailable"
    next_offset: int | None = None


class InvestigationComparisonResponse(BaseModel):
    investigation_a: str
    investigation_b: str
    available: bool = False
    reason: str = "comparison_unavailable"
    changes: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    temporal: TemporalEvidenceSchema = Field(default_factory=TemporalEvidenceSchema)
    lineage: ProviderLineageSchema = Field(default_factory=ProviderLineageSchema)


class LatestObservationResponse(BaseModel):
    entity_type: str
    entity: str
    evidence_type: str
    available: bool = False
    reason: str = "comparable_observation_unavailable"
    observation: DurableEvidenceRecordSchema | None = None


class HistoricalArtifactResponse(BaseModel):
    artifact_id: str
    available: bool = False
    reason: str = "artifact_unavailable"
    content_type: str | None = None
    content_base64: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    data_use_restrictions: list[str] = Field(default_factory=list)


class ReferenceVersionResponse(BaseModel):
    reference_id: str
    brand: str | None = None
    available: bool = False
    reason: str = "reference_registry_unavailable"
    versions: list[dict[str, Any]] = Field(default_factory=list, max_length=20)


class ReferenceProfileCreateRequest(BaseModel):
    """Bounded input for registering an authorised brand reference profile."""

    brand: str = Field(min_length=1, max_length=120)
    official_domains: list[str] = Field(default_factory=list, max_length=20)
    aliases: list[str] = Field(default_factory=list, max_length=20)
    source: str = Field(default="local reference fixture", max_length=128)
    permission: str = Field(min_length=1, max_length=128)
    data_use_restrictions: list[str] = Field(default_factory=list, max_length=16)


class ReferenceAssetBase64Request(BaseModel):
    """Bounded in-body asset upload. Bytes are validated before storage."""

    content_base64: str = Field(min_length=1, max_length=12 * 1024 * 1024)
    media_type: str = Field(default="image/png", max_length=64)
    purpose: str = Field(default="reference_asset", max_length=48)
    source: str = Field(default="local reference fixture", max_length=128)
    permission: str = Field(default="LOCAL_REGISTERED", max_length=128)
    data_use_restrictions: list[str] = Field(default_factory=list, max_length=16)


class ReferenceVersionCreateRequest(BaseModel):
    """Create one immutable V1/V2 version from previously stored asset IDs."""

    reference_id: str = Field(min_length=1, max_length=128)
    version: Literal["V1", "V2"]
    asset_ids: list[str] = Field(min_length=1, max_length=8)
    source: str = Field(default="local reference fixture", max_length=128)
    permission: str = Field(default="LOCAL_REGISTERED", max_length=128)
    data_use_restrictions: list[str] = Field(default_factory=list, max_length=16)


class ReferenceProfileResponse(BaseModel):
    reference_id: str
    brand: str | None = None
    version: str | None = None
    status: str = "unavailable"
    available: bool = False
    reason: str = "reference_profile_unavailable"
    official_domains: list[str] = Field(default_factory=list, max_length=20)
    aliases: list[str] = Field(default_factory=list, max_length=20)


class ReferenceAssetResponse(BaseModel):
    asset_id: str
    available: bool = False
    reason: str = "reference_asset_unavailable"
    sha256: str | None = None
    byte_length: int = 0
    media_type: str | None = None
    purpose: str = "reference_asset"


class ReferenceVersionDetailResponse(BaseModel):
    reference_id: str
    version_id: str
    version: str
    status: str = "IMMUTABLE"
    available: bool = False
    reason: str = "reference_version_unavailable"
    brand: str | None = None
    asset_hashes: dict[str, str] = Field(default_factory=dict)
    asset_ids: list[str] = Field(default_factory=list, max_length=8)
    content_fingerprint: str | None = None
    permission: str | None = None
    registered_at: str | None = None


class DurableEvidenceContextItemSchema(BaseModel):
    observation_id: str
    domain: str | None = None
    evidence_type: str
    observed_at: str | None = None
    collected_at: str | None = None
    source_reported_first_seen_at: str | None = None
    source_reported_last_seen_at: str | None = None
    provenance: str | None = None
    license_ref: str | None = None
    attribution: str | None = None
    data_use_restrictions: list[str] = Field(default_factory=list)


class ScanResults(BaseModel):
    scan_id: UUID
    brand: str
    scan_pass: ScanPass
    online_enrich: bool
    inspect_websites: bool
    generated: int
    tiers: dict[str, int]
    impact: dict[str, Any]
    findings: list[FindingSchema]
    geo: list[GeoPointSchema]
    clusters: list[ClusterSchema]
    discovery_candidates: list[DiscoveryCandidateSchema] = Field(default_factory=list)
    discovery_candidates_total: int = 0
    # Old scans have no stored total; their count is an explicitly bounded
    # lower bound (number of retained rows), not an exact value.
    discovery_candidates_total_is_exact: bool = True
    evidence_tier_counts: dict[str, int] = Field(default_factory=dict)
    # DIE-11: additive, server-generated descriptive relationship context.
    relationship_associations: RelationshipAssociationSummary | None = None
    completed_at: datetime

    @computed_field  # type: ignore[prop-decorator]
    @property
    def unified_assessment(self) -> UnifiedAssessmentEnvelope:
        """DIE-10: additive scan-level shadow rollup, derived from findings.

        Computed rather than stored so historical payloads need no migration and
        no stale rollup can be replayed as a new assessment.
        """
        return scan_summary_unified_assessment(self.findings)


class ScanHistoryItem(BaseModel):
    scan_id: UUID
    brand: str
    status: ScanStatus
    progress_pct: int
    current_step: str
    findings_count: int
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None


class ScanHistoryResponse(BaseModel):
    items: list[ScanHistoryItem]
    next_offset: int | None = None


class UserPreferences(BaseModel):
    """Typed, bounded, versionable user preferences (CP6.2)."""

    model_config = ConfigDict(extra="forbid")

    preferred_view: Literal[
        "view-triage",
        "view-constellation",
        "view-osint",
        "view-history",
        "view-url-risk",
    ] = "view-triage"
    preferred_filter: Literal[
        "ALL", "ELEVATED", "LIVE", "DRIFT", "FIXTURE", "LOW"
    ] = "ALL"
    launch_brand: str = Field(default="", max_length=120)
    launch_pass: Literal[1, 2] = 1
    launch_online: bool = False
    launch_inspect: bool = False


class UserPreferencesResponse(BaseModel):
    preferences: UserPreferences
    version: int
    updated_at: datetime
    storage_available: bool = True


class FormFieldSchema(BaseModel):
    name: str | None = None
    type: str | None = None
    autocomplete: str | None = None
    placeholder: str | None = None
    required: bool = False


class FormEvidenceSchema(BaseModel):
    form_index: int
    action: str | None = None
    method: str | None = None
    fields: list[FormFieldSchema] = []
    external_destination: bool = False
    destination_domain: str | None = None
    form_type: str | None = None  # login, payment, otp, verification, unknown


class RedirectHopSchema(BaseModel):
    from_url: str
    to_url: str
    status_code: int | None = None
    redirect_type: str  # http, client_side, meta_refresh, js_location


class ScreenshotRefSchema(BaseModel):
    kind: str  # viewport, fullpage
    path: str
    sha256: str
    timestamp: datetime
    width: int
    height: int


class ImageSchema(BaseModel):
    src: str
    alt: str | None = None
    width: int | None = None
    height: int | None = None
    is_logo_candidate: bool = False


class InspectionResultSchema(BaseModel):
    domain: str
    url: str
    final_url: str
    title: str | None = None
    visible_text: str = ""
    metadata: dict[str, str] = {}
    brand_mentions: list[str] = []
    images: list[ImageSchema] = []
    forms: list[FormEvidenceSchema] = []
    redirects: list[RedirectHopSchema] = []
    screenshots: dict[str, ScreenshotRefSchema] = {}
    errors: list[str] = []
    timestamp: datetime
    inspection_duration_ms: int


class GeoPointSchema(BaseModel):
    code: str
    name: str
    coords: list[float]
    count: int
    threats: int
    asns: list[str]
    domains: list[str]
    # CP9.1F additive modern geography fields; `threats` stays legacy.
    evidence_tier_counts: dict[str, int] = Field(default_factory=dict)
    evidence_aware_highest_severity: str | None = None
    assessment_versions: list[str] = Field(default_factory=list)
    threat_tier_basis: str = "legacy"


class ClusterSchema(BaseModel):
    ip: str
    ips: list[str] = []
    asn: str
    org: str
    country: str
    role: str
    members: list[dict[str, Any]]
    threats: int
    confidence: int
    core_confidence: int | None = None
    caveat: str
    relationship_level: str | None = None
    pivot: dict[str, Any] | None = None
    evidence: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    cores: list[dict[str, Any]] = []
    bridges: list[dict[str, Any]] = []
    cohesion: dict[str, Any] | None = None
    data_source: str | None = None
    highest_severity: str | None = None
    # CP9.1E additive evidence-aware presentation fields; legacy fields above
    # keep their original meaning for compatibility.
    evidence_aware_highest_severity: str | None = None
    threat_tier_basis: str = "legacy"
    assessment_versions: list[str] = Field(default_factory=list)


class ImpactSchema(BaseModel):
    harm_category: str
    triage_hours: float
    exposure_low: str
    exposure_high: str
    defensive_cost: str
    note: str


class ExportRequest(BaseModel):
    scan_id: UUID
    format: str  # csv, json, misp


class TakedownRequest(BaseModel):
    scan_id: UUID
    domain: str
    channel: TakedownChannel = TakedownChannel.DOMAIN_REGISTRAR


class TakedownResponse(BaseModel):
    report: str
    misp: dict[str, Any] | None = None
    error: str | None = None


def new_scan_id() -> UUID:
    return uuid4()


# ============================================================================
# URL RISK EVALUATOR
# ============================================================================


class UrlInspectRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    brand: str | None = Field(default=None, max_length=253)


class UrlRiskSignalSchema(BaseModel):
    key: str
    label: str
    points: int
    evidence: str = ""
    provenance: str = ""


class UrlRegistrationSchema(BaseModel):
    registrar: str | None = None
    registration_date: str | None = None
    expiration_date: str | None = None
    created_days_ago: int | None = None
    abuse_contact: str | None = None
    statuses: list[str] = []
    nameservers: list[str] = []


class UrlInfrastructureSchema(BaseModel):
    ips: list[str] = []
    mx_records: list[str] = []
    ns_records: list[str] = []
    spf: str | None = None
    dmarc: str | None = None
    asn: str | None = None
    asn_org: str | None = None
    country_code: str | None = None
    country_name: str | None = None
    # DIE-07A: a legacy live-facts country is retained for compatibility but
    # is explicitly unverified; it is never a physical hosting location.
    country_basis: str = "NOT_COLLECTED"
    region: str | None = None
    netblock: str | None = None
    infra_role: str | None = None
    rdns: str | None = None
    tls_issuer: str | None = None
    tls_subject: str | None = None
    tls_not_before: str | None = None
    tls_not_after: str | None = None
    tls_fingerprint: str | None = None


class RelationshipAssociationSummary(BaseModel):
    """Server-generated descriptive associations; never a verdict or score."""

    algorithm_version: str = ""
    enforcement: Literal["SHADOW_EXPERIMENTAL"] = "SHADOW_EXPERIMENTAL"
    edges_observed: int = 0
    associations: list[dict[str, Any]] = Field(default_factory=list)
    excluded_evidence: list[str] = Field(default_factory=list)
    persistence: str = "unavailable"


class UrlRiskEvaluation(BaseModel):
    url: str
    final_url: str
    hostname: str
    registrable: str
    reference_brand: str | None = None
    risk_score: int
    severity: Tier
    confidence_score: int
    confidence_level: str
    confidence_factors: list[str] = []
    confidence_missing: list[str] = []
    similarity_pct: int | None = None
    signals: list[UrlRiskSignalSchema] = []
    registration: UrlRegistrationSchema
    infrastructure: UrlInfrastructureSchema
    inspection: InspectionResultSchema
    business_impact: dict[str, Any]
    evaluated_at: datetime
    inspection_id: UUID | None = None
    durable_evidence: DurableEvidenceStatusSchema | None = None
    # DIE-10: additive shadow envelope; legacy URL risk_score/severity stay authoritative.
    unified_assessment: UnifiedAssessmentEnvelope = Field(
        default_factory=UnifiedAssessmentEnvelope
    )
    # DIE-11: additive, server-generated descriptive associations only.
    relationship_associations: RelationshipAssociationSummary | None = None


class UrlInspectionHistoryItem(BaseModel):
    inspection_id: UUID
    submitted_url: str
    hostname: str | None = None
    status: Literal["completed", "failed"]
    risk_score: int | None = None
    severity: str | None = None
    confidence_score: int | None = None
    created_at: datetime


class UrlInspectionHistoryResponse(BaseModel):
    items: list[UrlInspectionHistoryItem]
    next_offset: int | None = None


class UrlInspectionDetail(BaseModel):
    inspection_id: UUID
    submitted_url: str
    hostname: str | None = None
    registrable: str | None = None
    status: Literal["completed", "failed"]
    created_at: datetime
    evaluated_at: datetime | None = None
    failure_code: str | None = None
    failure_message: str | None = None
    result: UrlRiskEvaluation | None = None


# ============================================================================
# AI ANALYST (grounded, evidence-only)
# ============================================================================


class AiHistoryItem(BaseModel):
    role: Literal["user", "assistant"]
    text: str = Field(max_length=AI_MAX_HISTORY_TEXT)


def _walk_finding(value: Any, depth: int, state: dict[str, int]) -> None:
    if depth > AI_MAX_FINDING_DEPTH:
        raise ValueError("finding nesting is too deep")
    if isinstance(value, str):
        if len(value) > AI_MAX_FINDING_STRING:
            raise ValueError("finding contains an oversized string")
        return
    if isinstance(value, dict):
        state["keys"] += len(value)
        if state["keys"] > AI_MAX_FINDING_KEYS:
            raise ValueError("finding has too many keys")
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 256:
                raise ValueError("finding contains an invalid field name")
            _walk_finding(item, depth + 1, state)
        return
    if isinstance(value, list):
        if len(value) > AI_MAX_FINDING_LIST:
            raise ValueError("finding contains an oversized array")
        for item in value:
            _walk_finding(item, depth + 1, state)
        return
    if isinstance(value, (int, float, bool)) or value is None:
        return
    raise ValueError("finding contains an unsupported value")


def _validate_finding_payload(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("finding must be an object")
    state = {"keys": 0}
    _walk_finding(value, 0, state)
    for key in ("signals", "initial_signals"):
        signals = value.get(key)
        if signals is None:
            continue
        if not isinstance(signals, list):
            raise ValueError(f"finding.{key} must be an array")
        if len(signals) > AI_MAX_SIGNALS:
            raise ValueError(f"finding.{key} has too many entries")
    try:
        serialized = json.dumps(
            value, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("finding contains values that cannot be serialized") from exc
    if len(serialized.encode("utf-8")) > AI_MAX_FINDING_BYTES:
        raise ValueError("finding payload exceeds the size limit")
    return value


class AiExplainRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=253)
    question: str | None = Field(default=None, max_length=600)
    finding: dict[str, Any]
    history: list[AiHistoryItem] = Field(default_factory=list, max_length=AI_MAX_HISTORY)
    # Server-side lookup selector only. A scan_id is never proof of provenance:
    # the backend must authorize the scan and read its persisted state.
    scan_id: UUID | None = None

    @field_validator("finding")
    @classmethod
    def _finding_limits(cls, value: Any) -> dict[str, Any]:
        return _validate_finding_payload(value)


class AiEvidenceContext(BaseModel):
    data_origin: str
    is_offline_fixture: bool
    observed_at: str | None = None
    has_website_inspection: bool
    has_synthetic_display_data: bool
    missing_evidence: list[str] = []
    verified: bool = False


class DomainAiExplanation(BaseModel):
    provider: str
    model: str
    model_label: str
    domain: str
    in_scope: bool
    answer: str
    executive_summary: str = ""
    key_risk_drivers: list[str] = []
    infrastructure_and_registration_notes: list[str] = []
    recommended_next_steps: list[str] = []
    evidence_context: AiEvidenceContext | None = None
    # DEMO-04: execution provenance + persistence truth (previously stripped
    # by response_model filtering, so the panel could not distinguish them).
    execution: str | None = None
    assessment_persisted: bool | None = None


class AiAssistantContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    route: str | None = Field(default=None, max_length=80)


class AiAssistantRequest(BaseModel):
    message: str = Field(min_length=1, max_length=1000)
    history: list[AiHistoryItem] = Field(default_factory=list, max_length=AI_MAX_HISTORY)
    context: AiAssistantContext | None = None


class ProteusAssistantResponse(BaseModel):
    provider: str
    model: str
    model_label: str
    reply: str
    in_scope: bool


# ============================================================================
# DIE-13: evidence-grounded AI operations (advisory only).
#
# All identifiers are opaque lookup selectors. No evidence, verdict or
# assessment value is accepted from the caller: the server rebuilds context
# from authorized storage. Response fields that mark provenance are Literals,
# so AI output cannot present itself as authoritative intelligence.
# ============================================================================


class AiOperation(str, Enum):
    INVESTIGATION_SUMMARY = "investigation_summary"
    QUESTION = "question"
    HISTORICAL_COMPARISON = "historical_comparison"
    RELATIONSHIP_EXPLANATION = "relationship_explanation"
    MONITORING_ALERT = "monitoring_alert"
    RECOMMENDED_ACTIONS = "recommended_actions"
    REPORT_DRAFT = "report_draft"
    # DIE-14 advisory case operations. They never mutate case state.
    CASE_SUMMARY = "case_summary"
    CASE_PROGRESS = "case_progress"
    CASE_MISSING_INFORMATION = "case_missing_information"
    CASE_TASKS = "case_tasks"
    CASE_REPORT_DRAFT = "case_report_draft"


class AiOperationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation: AiOperation
    investigation_id: UUID | None = None
    investigation_b_id: UUID | None = None
    entity: str | None = Field(default=None, max_length=253)
    cluster_id: str | None = Field(default=None, max_length=128)
    alert_id: str | None = Field(default=None, max_length=128)
    case_id: str | None = Field(default=None, max_length=128)
    conversation_id: str | None = Field(default=None, max_length=128)
    question: str | None = Field(default=None, max_length=600)
    report_format: Literal["technical", "executive"] | None = None

    @field_validator("entity", "cluster_id", "alert_id", "case_id")
    @classmethod
    def _no_empty_selector(cls, value: str | None) -> str | None:
        return value.strip() or None if isinstance(value, str) else value


class AiOperationClaim(BaseModel):
    text: str
    support_ids: list[str] = Field(default_factory=list, max_length=16)
    basis: Literal["observed", "derived", "verdict", "inference"] = "observed"


class AiOperationResponse(BaseModel):
    provider: str
    model: str
    model_label: str
    operation: AiOperation
    ai_generated: Literal[True] = True
    authoritative: Literal[False] = False
    advisory_only: Literal[True] = True
    in_scope: bool = True
    summary: str = ""
    claims: list[AiOperationClaim] = Field(default_factory=list, max_length=16)
    unsupported_claims: list[str] = Field(default_factory=list, max_length=16)
    inferences: list[str] = Field(default_factory=list, max_length=16)
    contradictions: list[str] = Field(default_factory=list, max_length=16)
    missing_information: list[str] = Field(default_factory=list, max_length=16)
    limitations: list[str] = Field(default_factory=list, max_length=16)
    next_steps: list[str] = Field(default_factory=list, max_length=16)
    unsupported_references: list[str] = Field(default_factory=list, max_length=16)
    assessment_policy_context: dict[str, Any] = Field(default_factory=dict)
    evidence_context: dict[str, Any] = Field(default_factory=dict)
    conversation_id: str | None = None


# ============================================================================
# AUTHENTICATION (CP2)
# ============================================================================


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class UserPublic(BaseModel):
    id: UUID
    email: str
    display_name: str | None = None
    status: str
    email_verified_at: datetime | None = None
    created_at: datetime


class SessionPublic(BaseModel):
    expires_at: datetime
    idle_expires_at: datetime


class AuthResponse(BaseModel):
    user: UserPublic
    csrf_token: str
    session: SessionPublic


class InvitationAcceptRequest(BaseModel):
    token: str = Field(min_length=20, max_length=512)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    display_name: str | None = Field(default=None, max_length=120)


class PasswordResetRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class PasswordResetConfirm(BaseModel):
    token: str = Field(min_length=20, max_length=512)
    new_password: str = Field(min_length=12, max_length=256)


class MessageResponse(BaseModel):
    message: str


# ============================================================================
# MULTI-TENANCY (CP3)
# ============================================================================


class OrganizationCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    slug: str | None = Field(
        default=None,
        min_length=2,
        max_length=40,
        pattern=r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$",
    )


class OrganizationUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    slug: str | None = Field(
        default=None,
        min_length=2,
        max_length=40,
        pattern=r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$",
    )


class OrganizationPublic(BaseModel):
    id: UUID
    name: str
    slug: str
    kind: Literal["personal", "shared"]
    status: Literal["active", "inactive"]
    owner_user_id: UUID | None = None
    role: Literal["owner", "admin", "member", "viewer"]
    created_at: datetime


class MembershipPublic(BaseModel):
    user_id: UUID
    email: str
    display_name: str | None = None
    role: Literal["owner", "admin", "member", "viewer"]
    status: Literal["active", "revoked"]
    created_at: datetime


class MemberRoleUpdateRequest(BaseModel):
    role: Literal["admin", "member", "viewer"]


class OwnershipTransferRequest(BaseModel):
    user_id: UUID


class OrganizationInvitationCreateRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: Literal["admin", "member", "viewer"] = "member"


class OrganizationInvitationPublic(BaseModel):
    id: UUID
    organization_id: UUID
    email: str
    role: Literal["admin", "member", "viewer"]
    status: Literal["pending", "accepted", "revoked", "expired"]
    invited_by_user_id: UUID
    created_at: datetime
    expires_at: datetime
    accepted_at: datetime | None = None
    revoked_at: datetime | None = None
    dev_invitation_token: str | None = None
    dev_accept_url: str | None = None


class OrganizationInvitationAcceptRequest(BaseModel):
    token: str = Field(min_length=20, max_length=512)


class OwnershipTransferResponse(BaseModel):
    organization: OrganizationPublic
    previous_owner: MembershipPublic
    new_owner: MembershipPublic

# DIE-11: read-only relationship API contracts. Associations are descriptive;
# these models carry no score, probability, threat verdict or campaign claim.
class RelationshipEntityRef(BaseModel):
    kind: str
    value: str
    canonical_scope: str = ""
    key: str = ""


class RelationshipEdgeRecord(BaseModel):
    relationship_id: str | None = None
    edge_id: str | None = None
    # The graph projection supplies canonical entity values as strings; dict
    # and typed-ref forms remain valid for callers that emit structured refs.
    source_entity: str | dict[str, Any] | RelationshipEntityRef | None = None
    target_entity: str | dict[str, Any] | RelationshipEntityRef | None = None
    relationship_type: str
    strength: str | None = None
    relationship_level: str | None = None
    status: str | None = None
    direction: str | None = None
    provenance: str | None = None
    first_observed_at: Any | None = None
    last_observed_at: Any | None = None
    valid_from: Any | None = None
    valid_to: Any | None = None
    supporting_observation_ids: list[str] = Field(default_factory=list)
    correlation_group: list[str] = Field(default_factory=list)
    contradictions: list[str] = Field(default_factory=list)
    restrictions: list[str] = Field(default_factory=list)
    explanation: str = ""
    algorithm_version: str | None = None
    evidence_count: int | None = None
    enforcement: Literal["SHADOW_EXPERIMENTAL"] = "SHADOW_EXPERIMENTAL"


class RelationshipListResponse(BaseModel):
    items: list[RelationshipEdgeRecord] = Field(default_factory=list)
    next_cursor: str | None = None
    entity: str | None = None
    enforcement: Literal["SHADOW_EXPERIMENTAL"] = "SHADOW_EXPERIMENTAL"


class RelationshipClusterItem(BaseModel):
    cluster_id: str
    label: str | None = None
    status: str | None = None
    version: int | None = None
    version_id: str | None = None
    updated_at: Any | None = None
    category: str | None = None
    member_count: int | None = None
    members: list[str] = Field(default_factory=list)
    restrictions: list[str] = Field(default_factory=list)


class RelationshipClusterListResponse(BaseModel):
    items: list[RelationshipClusterItem] = Field(default_factory=list)
    next_offset: int | None = None
    enforcement: Literal["SHADOW_EXPERIMENTAL"] = "SHADOW_EXPERIMENTAL"


class RelationshipClusterDetailResponse(BaseModel):
    cluster_id: str
    cluster_key: str | None = None
    status: str | None = None
    current_version: int | None = None
    current_version_id: str | None = None
    created_at: Any | None = None
    updated_at: Any | None = None
    version: dict[str, Any] = Field(default_factory=dict)
    members: list[str] = Field(default_factory=list)
    restrictions: list[str] = Field(default_factory=list)
    category: str | None = None
    enforcement: Literal["SHADOW_EXPERIMENTAL"] = "SHADOW_EXPERIMENTAL"


class RelationshipClusterMember(BaseModel):
    edge_id: str
    membership_status: str = "ACTIVE"
    added_at: Any | None = None
    removed_at: Any | None = None
    version_id: str | None = None


class RelationshipClusterMembersResponse(BaseModel):
    items: list[RelationshipClusterMember] = Field(default_factory=list)
    next_cursor: str | None = None
    version_id: str | None = None


class RelationshipSupportingEvidence(BaseModel):
    evidence_ref: str
    source: str | None = None
    observed_at: Any | None = None
    restrictions: list[str] = Field(default_factory=list)
    reference_only: bool = True


class RelationshipEvidenceListResponse(BaseModel):
    items: list[RelationshipSupportingEvidence] = Field(default_factory=list)
    next_offset: int | None = None


class RelationshipVersionRecord(BaseModel):
    version_id: str
    version: int
    previous_version_id: str | None = None
    status: str | None = None
    content_fingerprint: str | None = None
    member_count: int | None = None
    created_at: Any | None = None
    superseded_at: Any | None = None
    restrictions: list[str] = Field(default_factory=list)


class RelationshipVersionListResponse(BaseModel):
    items: list[RelationshipVersionRecord] = Field(default_factory=list)
    next_cursor: str | None = None


class RelationshipClusterChangesResponse(BaseModel):
    from_version: int | None = None
    to_version: int | None = None
    added: list[str] = Field(default_factory=list)
    removed: list[str] = Field(default_factory=list)
    unchanged_count: int = 0
    enforcement: Literal["SHADOW_EXPERIMENTAL"] = "SHADOW_EXPERIMENTAL"


class RelationshipGraphResponse(BaseModel):
    items: list[RelationshipEdgeRecord] = Field(default_factory=list)
    next_offset: int | None = None
    enforcement: Literal["SHADOW_EXPERIMENTAL"] = "SHADOW_EXPERIMENTAL"


# ---------------------------------------------------------------------------
# DIE-12: bounded monitoring API contracts. Alerts carry evidence references
# and explicit reasons only: there is no score, probability, verdict or cluster
# size in these models. Automatic execution is never a caller-controlled field.
# ---------------------------------------------------------------------------

_MONITORING_INTERVAL = Field(default=3600, ge=60, le=604800)
_MONITORING_TEXT = Field(min_length=1, max_length=253)


class WatchlistCreateRequest(BaseModel):
    entity: str = _MONITORING_TEXT
    scope: str = Field(default="DOMAIN", min_length=1, max_length=32)
    interval_seconds: int = _MONITORING_INTERVAL
    authorization_state: Literal[
        "UNKNOWN", "PENDING", "AUTHORIZED", "UNAUTHORIZED"
    ] = "UNKNOWN"
    reference_profile_id: str = Field(default="", max_length=128)
    collection_options: dict[str, bool] = Field(default_factory=dict, max_length=12)

    model_config = ConfigDict(extra="forbid")


class WatchlistUpdateRequest(BaseModel):
    entity: str | None = Field(default=None, min_length=1, max_length=253)
    scope: str | None = Field(default=None, min_length=1, max_length=32)
    interval_seconds: int | None = Field(default=None, ge=60, le=604800)
    authorization_state: Literal[
        "UNKNOWN", "PENDING", "AUTHORIZED", "UNAUTHORIZED"
    ] | None = None
    reference_profile_id: str | None = Field(default=None, max_length=128)
    collection_options: dict[str, bool] | None = Field(default=None, max_length=12)

    model_config = ConfigDict(extra="forbid")


class WatchlistItemSchema(BaseModel):
    tenant_id: str
    item_id: str
    entity: str
    scope: str = "DOMAIN"
    policy_version: str | None = None
    authorization_state: str = "UNKNOWN"
    lifecycle: str = "ACTIVE"
    creator: str = ""
    interval: int = 3600
    reference_profile_id: str | None = None
    collection_options: dict[str, bool] = Field(default_factory=dict, max_length=12)
    automatic_execution_enabled: bool = False


class WatchlistResponse(BaseModel):
    item: WatchlistItemSchema | None = None
    available: bool = False
    reason: str = "monitoring_store_unavailable"


class WatchlistListResponse(BaseModel):
    items: list[WatchlistItemSchema] = Field(default_factory=list, max_length=100)
    available: bool = False
    reason: str = "monitoring_store_unavailable"
    next_offset: int | None = None


class ManualInvestigationRequest(BaseModel):
    note: str | None = Field(default=None, max_length=512)

    model_config = ConfigDict(extra="forbid")


class ManualInvestigationResponse(BaseModel):
    item_id: str
    entity: str
    allowed: bool = False
    reasons: list[str] = Field(default_factory=list, max_length=12)
    requested_at: str | None = None
    policy_version: str | None = None
    investigation_id: str | None = None
    available: bool = False
    reason: str = "monitoring_store_unavailable"


class ScheduleConfigRequest(BaseModel):
    interval_seconds: int = Field(default=3600, ge=60, le=604800)
    enabled: bool = False
    next_due_at: str | None = Field(default=None, max_length=64)

    model_config = ConfigDict(extra="forbid")


class ScheduleResponse(BaseModel):
    schedule: dict[str, Any] | None = None
    available: bool = False
    reason: str = "monitoring_store_unavailable"


class MonitoringJobItem(BaseModel):
    job_id: str
    item_id: str | None = None
    target: str | None = None
    status: str | None = None
    attempt: int | None = None
    due_at: str | None = None
    next_due_at: str | None = None
    error: str | None = None
    updated_at: str | None = None


class MonitoringJobStatusResponse(BaseModel):
    job: MonitoringJobItem | None = None
    available: bool = False
    reason: str = "monitoring_store_unavailable"


class MonitoringJobListResponse(BaseModel):
    items: list[MonitoringJobItem] = Field(default_factory=list, max_length=100)
    available: bool = False
    reason: str = "monitoring_store_unavailable"
    next_offset: int | None = None


class MonitoringHealthResponse(BaseModel):
    available: bool = False
    reason: str = "monitoring_components_unavailable"
    components: dict[str, str] = Field(default_factory=dict, max_length=12)
    automatic_execution_enabled: bool = False
    policy_version: str | None = None


class AlertItemSchema(BaseModel):
    alert_id: str
    item_id: str | None = None
    entity: str | None = None
    kind: str | None = None
    status: str = "OPEN"
    reason_code: str | None = None
    created_at: str | None = None
    acknowledged_at: str | None = None
    acknowledged_by: str | None = None
    evidence_refs: list[str] = Field(default_factory=list, max_length=20)
    # DEMO-02: additive presentation fields populated from the defining
    # condition/occurrence detail (never invented when absent).
    event_type: str | None = None
    category: str | None = None
    severity_category: str | None = None
    evidence_explanation: str | None = None
    uncertainty: str | None = None
    related_investigation_id: str | None = None
    first_seen_at: str | None = None
    last_seen_at: str | None = None


class AlertListResponse(BaseModel):
    items: list[AlertItemSchema] = Field(default_factory=list, max_length=100)
    available: bool = False
    reason: str = "monitoring_store_unavailable"
    next_offset: int | None = None


class AlertDetailResponse(AlertItemSchema):
    temporal: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    relationships: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    restrictions: list[str] = Field(default_factory=list, max_length=12)
    enforcement: Literal["SHADOW_EXPERIMENTAL"] = "SHADOW_EXPERIMENTAL"


class AlertAcknowledgeResponse(BaseModel):
    alert_id: str
    acknowledged: bool = False
    acknowledged_by: str | None = None
    acknowledged_at: str | None = None
    available: bool = False
    reason: str = "monitoring_store_unavailable"


class AlertLinksResponse(BaseModel):
    alert_id: str
    links: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    available: bool = False
    reason: str = "monitoring_store_unavailable"


class MonitoringHistoryItem(BaseModel):
    event_id: str | None = None
    item_id: str | None = None
    job_id: str | None = None
    alert_id: str | None = None
    event_type: str
    category: Literal["security", "operational"] = "operational"
    created_at: str | None = None
    detail: dict[str, Any] = Field(default_factory=dict)


class MonitoringHistoryResponse(BaseModel):
    items: list[MonitoringHistoryItem] = Field(default_factory=list, max_length=100)
    available: bool = False
    reason: str = "monitoring_store_unavailable"
    next_offset: int | None = None


# ============================================================================
# DIE-14 ANALYST CASES
# ============================================================================
# Case requests carry only workflow selectors and analyst text. No field may
# carry an authoritative assessment, verdict, alert acknowledgement or
# condition resolution: extra="forbid" is a hard contract boundary.

CaseStatusValue = Literal[
    "OPEN", "TRIAGING", "INVESTIGATING", "AWAITING_EVIDENCE", "RESOLVED", "CLOSED"
]
CasePriorityValue = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CaseDispositionValue = Literal[
    "insufficient_evidence", "legitimate_association",
    "suspected_impersonation", "independently_confirmed_abuse",
]
CaseEvidenceKind = Literal[
    "observation", "artifact", "investigation", "finding", "entity", "alert"
]


class CaseCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    priority: CasePriorityValue = "MEDIUM"
    assignee_id: UUID | None = None
    investigation_id: UUID | None = None
    alert_id: str | None = Field(default=None, max_length=128)
    idempotency_key: str | None = Field(default=None, max_length=128)
    metadata: dict[str, str] = Field(default_factory=dict, max_length=16)

    @field_validator("title", "description", "alert_id", "idempotency_key")
    @classmethod
    def _strip(cls, value: str | None) -> str | None:
        return value.strip() if isinstance(value, str) else value


class CaseUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    priority: CasePriorityValue | None = None
    justification: str | None = Field(default=None, max_length=500)


class CaseAssignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)
    assignee_id: UUID | None = None


class CaseTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)
    to_status: CaseStatusValue | None = None
    priority: CasePriorityValue | None = None
    disposition: CaseDispositionValue | None = None
    justification: str | None = Field(default=None, max_length=500)
    evidence_ids: list[str] = Field(default_factory=list, max_length=32)


class CaseCommentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, max_length=2000)


class CaseTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    assignee_id: UUID | None = None


class CaseTaskCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    completed: Literal[True] = True
    version: int | None = Field(default=None, ge=1)


class CaseEvidenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_kind: CaseEvidenceKind
    evidence_ref: str = Field(min_length=1, max_length=320)
    digest: str | None = Field(default=None, max_length=64)


class CaseResponse(BaseModel):
    id: str
    organization_id: str
    case_id: str
    title: str
    description: str = ""
    creator_user_id: str | None = None
    assignee_user_id: str | None = None
    status: CaseStatusValue
    priority: CasePriorityValue
    disposition: CaseDispositionValue | None = None
    justification: str | None = None
    version: int
    source_alert_id: str | None = None
    source_investigation_id: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    closed_at: str | None = None
    archived_at: str | None = None


class CaseCreateResponse(BaseModel):
    case: CaseResponse
    created: bool = True


class CaseListResponse(BaseModel):
    items: list[CaseResponse] = Field(default_factory=list, max_length=100)
    limit: int = 20
    offset: int = 0


class CaseCommentResponse(BaseModel):
    id: str
    case_id: str
    author_user_id: str | None = None
    body: str
    created_at: str | None = None


class CaseCommentListResponse(BaseModel):
    items: list[CaseCommentResponse] = Field(default_factory=list, max_length=100)


class CaseTaskResponse(BaseModel):
    id: str
    task_id: str
    case_id: str
    title: str
    description: str = ""
    assignee_user_id: str | None = None
    completed: bool = False
    completed_by_user_id: str | None = None
    completed_at: str | None = None
    version: int = 1
    created_at: str | None = None


class CaseTaskListResponse(BaseModel):
    items: list[CaseTaskResponse] = Field(default_factory=list, max_length=100)


class CaseEvidenceResponse(BaseModel):
    id: str
    case_id: str
    evidence_kind: str
    evidence_ref: str
    digest: str | None = None
    available: bool = False
    unavailable_reason: str | None = None
    created_at: str | None = None


class CaseEvidenceListResponse(BaseModel):
    items: list[CaseEvidenceResponse] = Field(default_factory=list, max_length=32)


class CaseActivityResponse(BaseModel):
    id: str
    case_id: str
    actor_user_id: str | None = None
    event_type: str
    old_state: dict[str, Any] = Field(default_factory=dict)
    new_state: dict[str, Any] = Field(default_factory=dict)
    detail: dict[str, Any] = Field(default_factory=dict)
    created_at: str | None = None


class CaseActivityListResponse(BaseModel):
    items: list[CaseActivityResponse] = Field(default_factory=list, max_length=200)


class CaseAckResponse(BaseModel):
    removed: bool = True
