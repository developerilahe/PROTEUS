"""Pydantic schemas for PROTEUS API contracts.

SINGLE SOURCE OF TRUTH: All API request/response models are defined here.
Other modules MUST import from this file rather than defining their own models.
This ensures consistency across the API, frontend, and integration layers.

Ownership: Integration & Dashboard team maintains this file.
"""
from __future__ import annotations

import json
from datetime import datetime
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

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
    completed_at: datetime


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