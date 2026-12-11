export type Tier = 'CRITICAL' | 'HIGH' | 'WATCH' | 'LOW';

export type FindingStatus =
  | 'LIVE INFRA'
  | 'FIXTURE'
  | 'DRIFT DETECTED'
  | 'UNRESOLVED';

export type ScanStatus = 'pending' | 'running' | 'complete' | 'failed';

export interface CandidateDto {
  domain: string;
  ascii_form: string;
  registrable: string;
  family: string;
  rule: string;
  technique: string;
  importance: string;
  weight: number;
  provenance: Record<string, string>;
}

export interface SignalDto {
  key: string;
  label: string;
  points: number;
  evidence: string;
  provenance?: string;
}

export interface DnsFactsDto {
  a_records: string[];
  aaaa_records: string[];
  mx_records: string[];
  ns_records: string[];
  spf: string | null;
  dmarc: string | null;
  created_days_ago: number | null;
  registrar: string | null;
  asn: string | null;
  asn_org: string | null;
  country: string | null;
  region: string | null;
  netblock: string | null;
  infra_role: string | null;
  rdns: string | null;
  abuse_contact: string | null;
  past_ips: Array<{ ip: string; seen: string }>;
  tls_issuer: string | null;
  tls_subject: string | null;
  tls_sans: string[];
  tls_not_before: string | null;
  tls_not_after: string | null;
  tls_fingerprint: string | null;
  tls_observed_at: string | null;
  source: string;
  dns_status: string;
  observed_at: string | null;
  provider_source?: string | null;
  asn_basis?: string | null;
  country_basis?: string | null;
  license_ref?: string | null;
  attribution?: string | null;
  provider_asn_domain?: string | null;
  provider_country?: string | null;
  provider_country_code?: string | null;
  provider_continent?: string | null;
  provider_observed_at?: string | null;
  provider_collected_at?: string | null;
}

export interface OsintNewsItem {
  source: string;
  type: string;
  sentiment: string;
  kind: string;
  title: string;
  summary: string;
  date: string;
  link: string;
}

export interface OsintLinkItem {
  source: string;
  url: string;
  desc: string;
}

export interface OsintMatrixSection {
  category: string;
  relevance: string;
  sources: Array<{
    name: string;
    tag: string;
    link: string;
    conclusion: string;
  }>;
}

export interface DnaDto {
  /** Domain-name lexical similarity only; never page or visual similarity. */
  similarity_pct: number;
  /** Legacy fields: null means explicitly unavailable, never "no match". */
  logo_match: boolean | null;
  login_form: boolean | null;
  visual_match: boolean | null;
  matched_phrases: string[];
  scan_pass: number;
  basis?: string;
  synthetic?: boolean;
  collection_status?: string;
  eligible_for_evidence?: boolean;
  provenance?: string;
  visual_evidence_status?: string;
  visual_evidence_reason?: string;
  lexical_similarity?: {
    value_pct: number;
    basis: string;
    collection_status?: string;
    eligible_for_evidence?: boolean;
  };
  lexical_lure_hints?: string[];
  match_status?: Partial<Record<'logo_match' | 'visual_match' | 'login_form', string>>;
  field_basis?: Record<string, {
    field: string;
    collection_status?: string;
    provenance?: string;
    eligible_for_evidence?: boolean;
    basis?: string;
  }>;
  /** DIE-08 evidence travels inside the existing DNA envelope (no schema change). */
  visual_evidence?: VisualEvidenceDto | null;
  behavioral_evidence?: BehavioralEvidenceDto | null;
}

export interface VisualMetricDto {
  name: string;
  algorithm: string;
  status: string;
  value?: number | string | null;
  reason?: string;
  reference_id?: string | null;
  reference_version?: string | null;
}

export interface VisualEvidenceDto {
  status: string;
  reason: string;
  collection_status?: string;
  reference?: {
    brand: string;
    reference_id: string;
    version: string;
  } | null;
  config?: Record<string, boolean>;
  metrics?: VisualMetricDto[];
  ocr_text?: string | null;
  ocr_status?: string;
}

export interface BehavioralEvidenceDto {
  status: string;
  reason: string;
  collection_status?: string;
  form_categories?: string[];
  forms?: FormEvidenceDto[];
  external_destinations?: string[];
  redirects?: RedirectHopDto[];
}

/* ------------------------------------------------------------------ */
/* DIE-09: durable historical intelligence                             */
/* ------------------------------------------------------------------ */

/** Analyst-facing outcome of a stored, deterministic comparison. */
export type HistoricalChangeOutcome =
  | 'ADDED'
  | 'REMOVED_AUTHORITATIVE'
  | 'CHANGED'
  | 'UNCHANGED'
  | 'UNAVAILABLE'
  | 'INCOMPARABLE'
  | 'STALE'
  | 'CONFLICTED';

export interface HistoricalTimelineEntryDto {
  /** Opaque PROTEUS investigation/scan identifier; never a filesystem path. */
  investigation_id?: string | null;
  /** When PROTEUS performed the investigation (not a source-reported time). */
  investigation_timestamp?: string | null;
  observation_type?: string | null;
  /** AVAILABLE | UNAVAILABLE | EXPIRED | STALE | NOT COLLECTED */
  availability?: string | null;
  /** PROTEUS first/last seen, kept distinct from source-reported times. */
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  source_reported_at?: string | null;
  source?: string | null;
  provenance?: string | null;
  status?: string | null;
  uncertainty?: string | null;
  synthetic?: boolean;
}

export interface HistoricalChangeDto {
  outcome: HistoricalChangeOutcome | string;
  field?: string | null;
  previous_value?: string | string[] | null;
  current_value?: string | string[] | null;
  /** Timestamp aliases: the backend comparator emits *_at. */
  previous_timestamp?: string | null;
  current_timestamp?: string | null;
  previous_at?: string | null;
  current_at?: string | null;
  previous_source?: string | null;
  current_source?: string | null;
  /** The backend comparator emits a single merged `sources` tuple. */
  sources?: string[] | null;
  source?: string | null;
  uncertainty?: string | string[] | null;
  reason?: string | null;
}

export interface HistoricalScreenshotRefDto {
  /** Opaque, tenant-scoped reference id. Raw paths/URLs are never rendered. */
  reference_id?: string | null;
  sha256?: string | null;
  captured_at?: string | null;
  /** AVAILABLE | UNAVAILABLE | EXPIRED | STALE */
  status?: string | null;
  expires_at?: string | null;
  reason?: string | null;
  width?: number | null;
  height?: number | null;
}

export interface HistoricalProfileRefDto {
  reference_id?: string | null;
  version?: string | null;
  brand?: string | null;
}

export interface VisualHistoryDto {
  status?: string | null;
  reason?: string | null;
  previous?: HistoricalScreenshotRefDto | null;
  current?: HistoricalScreenshotRefDto | null;
  reference_profile?: HistoricalProfileRefDto | null;
  comparable_differences?: string[] | null;
  /** Differences are shown only when both captures are AVAILABLE. */
  comparable?: boolean | null;
}

export interface ApprovedAssetMetadataDto {
  asset_id?: string | null;
  sha256?: string | null;
  approved_at?: string | null;
  approved_by?: string | null;
  license_ref?: string | null;
  permission?: string | null;
}

export interface ReferenceProfileVersionDto {
  version?: string | null;
  created_at?: string | null;
  source?: string | null;
  permission?: string | null;
  asset_hash?: string | null;
  approved?: boolean | null;
}

export interface ReferenceManagementDto {
  status?: string | null;
  reason?: string | null;
  active_profile?: HistoricalProfileRefDto | null;
  available_versions?: ReferenceProfileVersionDto[] | null;
  approved_asset?: ApprovedAssetMetadataDto | null;
  selection_basis?: string | null;
}

export interface HistoricalIntelligenceDto {
  status?: string | null;
  reason?: string | null;
  timeline?: HistoricalTimelineEntryDto[] | null;
  change_summary?: HistoricalChangeDto[] | null;
  visual_history?: VisualHistoryDto | null;
  reference_management?: ReferenceManagementDto | null;
}

export interface DriftDataDto {
  before: string;
  after: string;
  first_seen: string;
  observed_at: string;
  basis?: string;
  synthetic?: boolean;
}

export interface TimelineEventDto {
  time: string;
  kind: string;
  event: string;
  source?: string;
  synthetic?: boolean;
  observed_at?: string;
  valid_from?: string;
  valid_to?: string;
}

export interface BusinessImpactDto {
  impact_level: string;
  harm_categories: string[];
  financial_exposure_level: string;
  reputation_damage_potential: string;
  affected_stakeholders: string[];
  recommended_remediation: string[];
  summary: string;
}

export interface ScreenshotRefDto {
  kind: string;
  /** Opaque reference; never a filesystem path. */
  path: string;
  sha256: string;
  timestamp: string;
  width: number;
  height: number;
}

export interface ImageDto {
  src: string;
  alt: string | null;
  width: number | null;
  height: number | null;
  is_logo_candidate: boolean;
}

export interface FormFieldDto {
  name: string | null;
  type: string | null;
  autocomplete: string | null;
  placeholder: string | null;
  required: boolean;
}

export interface FormEvidenceDto {
  form_index: number;
  action: string | null;
  method: string | null;
  fields: FormFieldDto[];
  external_destination: boolean;
  destination_domain: string | null;
  form_type: string | null;
}

export interface RedirectHopDto {
  from_url: string;
  to_url: string;
  status_code: number | null;
  redirect_type: string;
}

export interface InspectionResultDto {
  domain: string;
  url: string;
  final_url: string;
  title: string | null;
  visible_text: string;
  metadata: Record<string, string>;
  brand_mentions: string[];
  images: ImageDto[];
  forms: FormEvidenceDto[];
  redirects: RedirectHopDto[];
  screenshots: Record<string, ScreenshotRefDto>;
  errors: string[];
  timestamp: string;
  inspection_duration_ms: number;
}

export interface VerificationDto {
  registration: 'REGISTERED' | 'NOT_REGISTERED' | 'UNKNOWN';
  dns: 'RESOLVING' | 'NON_RESOLVING' | 'UNKNOWN';
  website: 'ACTIVE' | 'INACTIVE' | 'NOT_CHECKED' | 'UNKNOWN';
  intelligence: 'REPORTED_ABUSE' | 'NO_KNOWN_REPORT' | 'UNAVAILABLE' | 'CONFLICTING';
  observation:
    | 'CURRENT_OBSERVATION'
    | 'HISTORICAL_OBSERVATION'
    | 'GENERATED_ONLY'
    | 'INCONCLUSIVE'
    | 'LEGACY_UNKNOWN';
  disposition: 'EVIDENCE_BACKED_FINDING' | 'DISCOVERY_CANDIDATE';
  eligible: boolean;
  reason: string;
  label: string;
  evidence_sources?: string[];
  certificate_observed?: boolean;
  contradictory?: boolean;
  provenance?: string;
  polarity?: 'POSITIVE' | 'NEGATIVE' | 'INCONCLUSIVE' | 'GENERATED_ONLY' | 'LEGACY';
}

export interface RiskContributionDto {
  category: string;
  signal_key: string;
  points: number;
  reason: string;
  evidence_ids?: string[];
}

export interface ThreatAssessmentDto {
  assessment_version: string;
  threat_risk_score: number;
  threat_risk_tier: string;
  evidence_confidence_score: number;
  evidence_confidence_level: string;
  evidence_completeness?: Record<string, boolean>;
  limitations?: string[];
  contributions?: RiskContributionDto[];
  explanation?: {
    summary?: string;
    investigation_reason?: string;
    confidence_limitations?: string[];
    historical_evidence?: string[];
    contradictions?: string[];
    shared_upstream?: string[];
    unknown_dimensions?: string[];
  };
}

export interface EvidenceObservationDto {
  observation_id: string;
  domain: string;
  evidence_type: string;
  dimension: string;
  provider_id: string;
  upstream_source: string;
  observed_at?: string | null;
  collected_at?: string | null;
  expires_at?: string | null;
  polarity: string;
  value?: string | null;
  status: string;
  fingerprint: string;
  independence?: string;
  error_class?: string | null;
  freshness?: string;
  collection_outcome?: string | null;
  observation_freshness?: string | null;
  provenance?: string | null;
  /** DIE-07C: observation-level lineage; absent for legacy observations. */
  license_ref?: string | null;
  attribution?: string | null;
  data_use_restrictions?: string[] | null;
  comparison_parameters?: Record<string, unknown>;
  uncertainty?: string[];
}

export interface EvidenceCorrelationDto {
  duplicates_collapsed?: number;
  independence_counts?: Record<string, number>;
  contradictions?: Array<{ kind: string; dimension: string; reason: string }>;
  temporal_evolutions?: Array<{ kind: string; dimension: string; reason: string }>;
  coverage_by_dimension?: Record<string, number>;
}

/* ------------------------------------------------------------------ */
/* DIE-10: shadow-only unified assessment                              */
/* ------------------------------------------------------------------ */

/**
 * Client mirror of the backend `UnifiedAssessmentEnvelope` (core/schemas.py).
 * The envelope is optional and fail-closed: when it is absent or UNAVAILABLE
 * the UI renders explicit UNAVAILABLE rows instead of inventing values. Nothing
 * here feeds the legacy score, tier or takedown eligibility.
 */
export type Die10ShadowValue =
  | string
  | number
  | boolean
  | Record<string, unknown>
  | unknown[]
  | null;

export interface Die10DisagreementDto {
  kind?: string | null;
  legacy_tier?: string | null;
  legacy_score?: number | null;
  shadow_threat_assessment?: string | null;
  shadow_investigation_priority?: string | null;
  reason?: string | null;
}

export interface Die10AssessmentDto {
  status?: string;
  reason?: string;
  /** Always SHADOW_EXPERIMENTAL in the current backend. */
  enforcement?: string;
  policy_version?: string;
  calibration_status?: string;
  assessment_id?: string | null;
  entity?: string | null;
  brand_relevance?: Die10ShadowValue;
  threat_assessment?: Die10ShadowValue;
  evidence_confidence?: Die10ShadowValue;
  investigation_priority?: Die10ShadowValue;
  ownership_state?: string | null;
  potential_impacts?: string[];
  eligible_evidence?: string[];
  excluded_evidence?: string[];
  supporting_evidence?: string[];
  contradictory_evidence?: string[];
  missing_evidence?: string[];
  contradictions?: string[];
  correlation_groups?: string[];
  rule_ids?: string[];
  explanation?: string;
  next_actions?: string[];
  restrictions?: string[];
  disagreements?: Die10DisagreementDto[];
  /** Not in the current envelope; rendered when a future backend supplies it. */
  evaluated_at?: string | null;
}

export interface DiscoveryCandidateDto {
  domain: string;
  ascii_form: string;
  registrable: string;
  technique: string;
  rule: string;
  importance: string;
  weight: number;
  provenance: Record<string, string>;
  verification: VerificationDto;
}

export interface FindingDto {
  brand: string;
  /**
   * Derived client-side from candidate.domain. The current API does not emit a
   * top-level domain field; normalization adds it without inventing a value.
   */
  domain: string;
  candidate: CandidateDto;
  facts: DnsFactsDto | null;
  signals: SignalDto[];
  tier: Tier;
  score: number;
  similarity_pct: number;
  mutation_type: string;
  status: FindingStatus;
  /** Optional for scans persisted before CP9.1B; absent means "not recorded". */
  verification?: VerificationDto;
  evidence_observations?: EvidenceObservationDto[];
  evidence_correlation?: EvidenceCorrelationDto | null;
  verification_budget?: Record<string, number>;
  /** DIE-09: durable historical intelligence; absent means not collected. */
  historical_intelligence?: HistoricalIntelligenceDto | null;
  /** DIE-10 shadow envelope; absent means no unified assessment was supplied. */
  unified_assessment?: Die10AssessmentDto | null;
  /** DIE-11 relationship workspace; absent means derive from existing scan data. */
  relationship_intelligence?: RelationshipIntelligenceDto | null;
  threat_assessment?: ThreatAssessmentDto;
  /** CP9.1E: authoritative analyst-facing tier for modern findings. */
  primary_threat_tier?: string;
  assessment_basis?: 'legacy' | 'evidence_aware' | string;
  osint: {
    intel?: OsintNewsItem[];
    links?: Record<string, OsintLinkItem[]>;
    live_enrich_requested?: boolean;
    source?: string;
  };
  osint_matrix: {
    sections?: OsintMatrixSection[];
    conclusions?: Record<string, string>;
  };
  timeline: TimelineEventDto[];
  dna: DnaDto | null;
  drift: boolean;
  drift_data: DriftDataDto | null;
  inspection: InspectionResultDto | null;
  confidence_score: number | null;
  confidence_level: string | null;
  confidence_factors: string[];
  confidence_missing: string[];
  business_impact: BusinessImpactDto | null;
  signal_total: number | null;
  score_capped: boolean;
  initial_score: number | null;
  initial_tier: Tier | null;
  initial_signals: SignalDto[] | null;
}

export interface ClusterMemberDto {
  domain: string;
  tier: Tier;
  score: number;
  membership_level?: string;
  membership_class?: string;
  membership_confidence?: number;
  membership_strength?: number;
  connected_to?: string[];
  membership_evidence?: ClusterEdgeDto[];
}

export interface ClusterEdgeDto {
  from?: string;
  to?: string;
  indicator: string;
  value: string | number | null;
  weight: number;
  strength?: string;
  provenance?: string;
  values?: Array<string | number>;
  strengths?: string[];
}

export interface ClusterCoreDto {
  id: number;
  members: string[];
  confidence: number;
  level: string;
  source?: string;
}

export interface ClusterBridgeDto {
  from: string;
  to: string;
  from_core: number | null;
  to_core: number | null;
  edges: ClusterEdgeDto[];
  strength: number;
  independent_indicators: number;
  confidence: number;
  level: string;
}

export interface ClusterCohesionDto {
  confidence: number;
  level: string;
  method: string;
  core_count: number;
  bridge_count: number;
  bottleneck_strength: number;
}

export interface ClusterDto {
  ip: string;
  ips: string[];
  asn: string;
  org: string;
  country: string;
  role: string;
  /** DIE-11: stable opaque id and category when a backend supplies them. */
  cluster_id?: string | null;
  relationship_category?: string | null;
  members: ClusterMemberDto[];
  threats: number;
  highest_severity?: string;
  evidence_aware_highest_severity?: string | null;
  threat_tier_basis?: string;
  assessment_versions?: string[];
  confidence: number;
  core_confidence: number | null;
  relationship_level: string;
  caveat: string;
  pivot?: ClusterEdgeDto & { indicator: string; value: string | number | null };
  evidence: ClusterEdgeDto[];
  edges: ClusterEdgeDto[];
  cores: ClusterCoreDto[];
  bridges: ClusterBridgeDto[];
  cohesion: ClusterCohesionDto | null;
  data_source: string;
}

export interface GeoPointDto {
  code: string;
  name: string;
  coords: [number, number];
  count: number;
  threats: number;
  asns: string[];
  domains: string[];
  evidence_tier_counts?: Record<string, number>;
  evidence_aware_highest_severity?: string | null;
  assessment_versions?: string[];
  threat_tier_basis?: string;
}

export interface ImpactDto {
  /** Optional: not every scan emits modelled impact metrics. */
  harm_category?: string;
  triage_hours?: number;
  exposure_low?: string;
  exposure_high?: string;
  defensive_cost?: string;
  note?: string;
  /** Emitted by the current backend instead of the legacy metric fields. */
  business_impact?: string;
}

export interface ScanResultsDto {
  scan_id: string;
  brand: string;
  scan_pass: 1 | 2;
  online_enrich: boolean;
  inspect_websites: boolean;
  generated: number;
  tiers: Record<Tier, number>;
  impact: ImpactDto;
  findings: FindingDto[];
  geo: GeoPointDto[];
  clusters: ClusterDto[];
  discovery_candidates?: DiscoveryCandidateDto[];
  discovery_candidates_total?: number;
  discovery_candidates_total_is_exact?: boolean;
  /** CP9.1E: modern tier counts; legacy `tiers` remains for compatibility. */
  evidence_tier_counts?: Record<string, number>;
  completed_at: string;
}

export interface ScanProgressDto {
  scan_id: string;
  organization_id?: string | null;
  status: ScanStatus;
  progress_pct: number;
  current_step: string;
  domains_total: number;
  domains_processed: number;
  findings_so_far: number;
  started_at?: string;
  updated_at?: string;
  error?: string | null;
}

export interface ScanHistoryItemDto {
  scan_id: string;
  brand: string;
  status: ScanStatus;
  progress_pct: number;
  current_step: string;
  findings_count: number;
  created_at: string;
  started_at?: string | null;
  completed_at?: string | null;
}

export interface ScanHistoryResponseDto {
  items: ScanHistoryItemDto[];
  next_offset: number | null;
}

export interface ScanRequestDto {
  brand: string;
  scan_pass: 1 | 2;
  online_enrich: boolean;
  inspect_websites: boolean;
  allowlist?: string[];
}

export interface ScanResponseDto {
  scan_id: string;
  status: ScanStatus;
  message: string;
}

/** API response shape: current backend has no top-level finding.domain. */
export type FindingApiDto = Omit<FindingDto, 'domain'> & { domain?: string };

export type ScanResultsApiDto = Omit<ScanResultsDto, 'findings'> & {
  findings: FindingApiDto[];
};

/* ------------------------------------------------------------------ */
/* URL risk evaluator                                                  */
/* ------------------------------------------------------------------ */

export interface UrlRiskEvaluationDto {
  url: string;
  final_url: string;
  hostname: string;
  registrable: string;
  reference_brand: string | null;
  risk_score: number;
  severity: Tier;
  confidence_score: number;
  confidence_level: string;
  confidence_factors: string[];
  confidence_missing: string[];
  similarity_pct: number | null;
  signals: SignalDto[];
  registration: {
    registrar: string | null;
    registration_date: string | null;
    expiration_date: string | null;
    created_days_ago: number | null;
    abuse_contact: string | null;
    statuses: string[];
    nameservers: string[];
  };
  infrastructure: {
    ips: string[];
    mx_records: string[];
    ns_records: string[];
    spf: string | null;
    dmarc: string | null;
    asn: string | null;
    asn_org: string | null;
    country_code: string | null;
    country_name: string | null;
    region: string | null;
    netblock: string | null;
    infra_role: string | null;
    rdns: string | null;
    tls_issuer: string | null;
    tls_subject: string | null;
    tls_not_before: string | null;
    tls_not_after: string | null;
    tls_fingerprint: string | null;
  };
  inspection: InspectionResultDto;
  business_impact: BusinessImpactDto;
  evaluated_at: string;
}

/* ------------------------------------------------------------------ */
/* AI analyst                                                          */
/* ------------------------------------------------------------------ */

export interface AiHistoryItemDto {
  role: 'user' | 'assistant';
  text: string;
}

export interface AiEvidenceContextDto {
  data_origin: string;
  is_offline_fixture: boolean;
  observed_at: string | null;
  has_website_inspection: boolean;
  has_synthetic_display_data: boolean;
  missing_evidence: string[];
  verified: boolean;
}

/* DIE-13: contextual AI presentation contracts. All fields are additive and
   optional; a missing value is never a clean answer or a detection verdict. */

export type AiStateCode =
  | 'READY'
  | 'INSUFFICIENT_EVIDENCE'
  | 'AI_UNAVAILABLE'
  | 'QUOTA_EXHAUSTED'
  | 'RESTRICTED_CONTEXT'
  | 'INVALID_PROVIDER_RESPONSE'
  | 'UNSUPPORTED_QUESTION';

export type AiContextSource =
  | 'investigation'
  | 'history'
  | 'relationships'
  | 'monitoring'
  | 'report';

export interface AiCitationDto {
  /** Opaque observation reference; never a filesystem path or a raw URL. */
  observation_id: string;
  label?: string | null;
  permitted?: boolean | null;
  provider?: string | null;
  provenance?: string | null;
}

export interface AiStateDto {
  code?: string | null;
  status?: string | null;
  reason?: string | null;
  detail?: string | null;
}

export interface DomainAiExplanationDto {
  provider: string;
  model: string;
  model_label: string;
  domain: string;
  in_scope: boolean;
  answer: string;
  executive_summary: string;
  key_risk_drivers: string[];
  infrastructure_and_registration_notes: string[];
  recommended_next_steps: string[];
  evidence_context?: AiEvidenceContextDto;
  /** Forward-compatible state and structure; absent means the legacy shape. */
  state?: AiStateDto | null;
  citations?: AiCitationDto[] | null;
  observed_facts?: string[] | null;
  interpretations?: string[] | null;
  missing_information?: string[] | null;
  unified_assessment_explanation?: string | null;
  report_draft?: string | null;
  /** UIX-FINAL: true only when the assessment was durably persisted server-side. */
  assessment_persisted?: boolean | null;
  /** DEMO-04: execution provenance — "provider" (real provider call) or "stub" (deterministic test endpoint). */
  execution?: string | null;
}

/** DIE-13/DIE-14: advisory AI operation readback. Never authoritative. */
export interface AiOperationClaimDto {
  text: string;
  support_ids?: string[] | null;
  basis?: string | null;
}

export interface AiOperationResponseDto {
  operation?: string | null;
  provider?: string | null;
  model_label?: string | null;
  summary?: string | null;
  claims?: AiOperationClaimDto[] | null;
  unsupported_claims?: string[] | null;
  inferences?: string[] | null;
  contradictions?: string[] | null;
  missing_information?: string[] | null;
  limitations?: string[] | null;
  next_steps?: string[] | null;
  evidence_context?: Record<string, unknown> | null;
  in_scope?: boolean | null;
  advisory_only?: boolean | null;
  authoritative?: boolean | null;
  /** Additive backend readback; absent means no explanation was supplied. */
  explanation?: string | null;
  relationships?: AiOperationClaimDto[] | null;
}

export interface ProteusAssistantResponseDto {
  provider: string;
  model: string;
  model_label: string;
  reply: string;
  in_scope: boolean;
}

/* ------------------------------------------------------------------ */
/* DIE-11: relationship investigation workspace                        */
/* ------------------------------------------------------------------ */

/**
 * All DIE-11 fields are optional. The current backend does not emit them, so
 * the UI derives a bounded view from existing scan data when they are absent.
 * No field here is a probability, a common-control claim or an attribution.
 */
export interface RelationshipEntityDto {
  /** Canonical entity identifier (domain, IP, ASN label, ...). */
  entity: string;
  entity_type?: string | null;
  /** SHARED_IP | SHARED_ASN | SHARED_REGISTRAR | SHARED_CERTIFICATE | ... */
  category: string;
  first_observed_at?: string | null;
  last_observed_at?: string | null;
  /** Context only: never establishes ownership or common control. */
  ownership_context?: string | null;
  evidence_available?: boolean | null;
  evidence_ids?: string[] | null;
  provenance?: string | null;
  /** Common hosting/CDN provider labels can be hidden as infrastructure hubs. */
  is_common_infrastructure_hub?: boolean | null;
  temporal_state?: 'CURRENT' | 'HISTORICAL' | string | null;
  synthetic?: boolean;
}

export interface RelationshipExplanationDto {
  supporting_observations?: string[] | null;
  provenance?: string[] | null;
  shared_resource_limitations?: string[] | null;
  correlation_groups?: string[] | null;
  contradictions?: string[] | null;
  missing_evidence?: string[] | null;
  explanation?: string | null;
  status?: string | null;
  reason?: string | null;
}

export interface InvestigationClusterDto {
  /** Stable, opaque identifier; derived deterministically when backend omits it. */
  cluster_id?: string | null;
  category?: string | null;
  membership?: string[] | null;
  version_history?: string[] | null;
  /** Descriptive category only (e.g. WEAK / MODERATE / STRONG), never a probability. */
  relationship_strength?: string | null;
  uncertainty?: string | null;
  status?: string | null;
}

/** Structured entity reference; descriptive only, never an ownership claim. */
export interface RelationshipEntityRefDto {
  kind?: string | null;
  value?: string | null;
  canonical_scope?: string | null;
  key?: string | null;
}

export interface RelationshipEdgeDto {
  from: string;
  to: string;
  category: string;
  /** Backend projection: canonical string, structured ref, or raw dict. */
  source_entity?: string | RelationshipEntityRefDto | Record<string, unknown> | null;
  target_entity?: string | RelationshipEntityRefDto | Record<string, unknown> | null;
  temporal_state?: 'CURRENT' | 'HISTORICAL' | string;
  evidence_available?: boolean;
  provenance?: string | null;
  /** Descriptive weight, not a probability. */
  weight?: number | string | null;
}

export interface RelationshipGraphDto {
  canonical_entity: string;
  nodes?: RelationshipEntityDto[] | null;
  edges?: RelationshipEdgeDto[] | null;
  status?: string | null;
  reason?: string | null;
}

export interface RelationshipIntelligenceDto {
  canonical_entity?: string | null;
  related_entities?: RelationshipEntityDto[] | null;
  explanation?: RelationshipExplanationDto | null;
  cluster?: InvestigationClusterDto | null;
  graph?: RelationshipGraphDto | null;
  status?: string | null;
  reason?: string | null;
}

/* ------------------------------------------------------------------ */
/* DIE-12: controlled monitoring dashboard and alert inbox             */
/* ------------------------------------------------------------------ */

/**
 * These DTOs are additive and optional. A missing value is never a clean
 * result, a disabled global control always wins over a per-watch flag, and
 * no field is a probability or a detection verdict.
 */
export interface MonitoringActivationDto {
  status?: string | null;
  enabled?: boolean | null;
  globally_enabled?: boolean | null;
  reason?: string | null;
  evaluated_at?: string | null;
}

export interface MonitoringScopeDto {
  approved?: boolean | null;
  approval_status?: string | null;
  scope_id?: string | null;
  domains?: string[] | null;
  brands?: string[] | null;
  permission?: string | null;
}

export interface MonitoringReferenceProfileDto {
  reference_id?: string | null;
  brand?: string | null;
  version?: string | null;
  approved?: boolean | null;
  status?: string | null;
}

export interface MonitoringCollectionOptionsDto {
  dns?: boolean | null;
  registration?: boolean | null;
  website?: boolean | null;
  visual?: boolean | null;
  behavioral?: boolean | null;
  threat_intel?: boolean | null;
  [key: string]: boolean | null | undefined;
}

export interface MonitoringResourceLimitsDto {
  max_investigations_per_day?: number | null;
  max_domains_per_investigation?: number | null;
  max_concurrent_jobs?: number | null;
  max_requests_per_minute?: number | null;
  max_visual_captures?: number | null;
  [key: string]: number | null | undefined;
}

export interface MonitoringQuotaDto {
  period?: string | null;
  used?: number | null;
  limit?: number | null;
  remaining?: number | null;
  unit?: string | null;
  reset_at?: string | null;
  status?: string | null;
}

export interface WatchedEntityDto {
  /** Backend `WatchlistItemSchema` fields. */
  item_id?: string | null;
  entity?: string | null;
  scope?: string | null;
  authorization_state?: string | null;
  lifecycle?: string | null;
  policy_version?: string | null;
  /** Backend interval is in seconds; `interval_minutes` is a client alias. */
  interval?: number | null;
  reference_profile_id?: string | null;
  automatic_execution_enabled?: boolean | null;
  /** Local aliases kept for grouped dashboard envelopes. */
  watch_id?: string | null;
  brand?: string | null;
  status?: string | null;
  enabled?: boolean | null;
  paused?: boolean | null;
  interval_minutes?: number | null;
  approved_scope?: MonitoringScopeDto | null;
  reference_profile?: MonitoringReferenceProfileDto | null;
  collection_options?: MonitoringCollectionOptionsDto | null;
  resource_limits?: MonitoringResourceLimitsDto | null;
  next_investigation_at?: string | null;
  last_investigation_at?: string | null;
  last_investigation_status?: string | null;
  created_at?: string | null;
}

export interface MonitoringJobDto {
  job_id?: string | null;
  /** Backend aliases: `item_id`, `target`, `attempt`. */
  item_id?: string | null;
  target?: string | null;
  attempt?: number | null;
  updated_at?: string | null;
  watch_id?: string | null;
  entity?: string | null;
  kind?: string | null;
  status?: string | null;
  due_at?: string | null;
  next_due_at?: string | null;
  attempted_at?: string | null;
  attempts?: number | null;
  error?: string | null;
}

export interface MonitoringHistoryItemDto {
  /** Backend `MonitoringHistoryItem` fields are kept alongside local aliases. */
  event_id?: string | null;
  item_id?: string | null;
  job_id?: string | null;
  alert_id?: string | null;
  event_type?: string | null;
  category?: 'security' | 'operational' | string | null;
  created_at?: string | null;
  detail?: Record<string, unknown> | null;
  investigation_id?: string | null;
  entity?: string | null;
  brand?: string | null;
  status?: string | null;
  completed_at?: string | null;
  started_at?: string | null;
  findings_count?: number | null;
}

export interface MonitoringAlertDto {
  /** Backend `AlertItemSchema` fields. */
  alert_id?: string | null;
  item_id?: string | null;
  entity?: string | null;
  kind?: string | null;
  status?: string | null;
  reason_code?: string | null;
  created_at?: string | null;
  acknowledged_at?: string | null;
  acknowledged_by?: string | null;
  evidence_refs?: string[] | null;
  summary?: string | null;
  uncertainty?: string[] | string | null;
  family?: string | null;
  severity_category?: string | null;
  fingerprint?: string | null;
  investigation_id?: string | null;
  /** Local aliases for richer dashboard envelopes. */
  id?: string | null;
  event_type?: string | null;
  category?: string | null;
  state?: string | null;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
  occurrence_count?: number | null;
  evidence_explanation?: string | null;
  related_investigation_id?: string | null;
  related_scan_id?: string | null;
}

export interface MonitoringEnvelopeDto {
  /** Backend `MonitoringHealthResponse` fields. */
  available?: boolean | null;
  components?: Record<string, string> | null;
  automatic_execution_enabled?: boolean | null;
  policy_version?: string | null;
  /** List-response alias used by watchlist endpoints. */
  items?: WatchedEntityDto[] | null;
  next_offset?: number | null;
  status?: string | null;
  reason?: string | null;
  global_enabled?: boolean | null;
  activation?: MonitoringActivationDto | null;
  entities?: WatchedEntityDto[] | null;
  watches?: WatchedEntityDto[] | null;
  watchlists?: WatchedEntityDto[] | null;
  jobs?: MonitoringJobDto[] | null;
  quotas?: MonitoringQuotaDto[] | null;
  history?: MonitoringHistoryItemDto[] | null;
  alerts?: MonitoringAlertDto[] | null;
  generated_at?: string | null;
}

export interface MonitoringAlertsEnvelopeDto {
  status?: string | null;
  reason?: string | null;
  available?: boolean | null;
  alerts?: MonitoringAlertDto[] | null;
  /** Backend `AlertListResponse` uses `items`. */
  items?: MonitoringAlertDto[] | null;
  next_offset?: number | null;
  generated_at?: string | null;
}

/* ------------------------------------------------------------------ */
/* DIE-14B: organization AI configuration (additive)                  */
/* ------------------------------------------------------------------ */

/**
 * Server readback only. Deliberately no key, ciphertext, secret reference,
 * URL or endpoint field: credentials are write-only and never returned.
 */
export type OrgAiMode = 'DISABLED' | 'MANAGED' | 'BYOK';

export interface OrgAiModelOptionDto {
  /** Opaque server-approved model id; never a caller-supplied URL. */
  id: string;
  label?: string | null;
}

export interface OrgAiProviderOptionDto {
  /** Opaque id from the server allowlist; never a caller-supplied URL. */
  id: string;
  label?: string | null;
  models: OrgAiModelOptionDto[];
}

/** Safe metadata only: counts, period and reset time. No prompts or secrets. */
export interface OrgAiUsageDto {
  period?: string | null;
  requests_used?: number | null;
  requests_limit?: number | null;
  tokens_used?: number | null;
  reset_at?: string | null;
  status?: string | null;
}

export interface OrgAiSettingsDto {
  mode: OrgAiMode;
  version: number;
  availability?: string | null;
  reason?: string | null;
  provider?: string | null;
  model?: string | null;
  /** Stored-credential metadata only; never a value, ciphertext or secret. */
  credential_configured?: boolean;
  external_ai_authorized?: boolean;
  managed_enabled?: boolean;
  /** Server-supplied allowlists; arbitrary endpoints are not accepted. */
  allowed_providers?: OrgAiProviderOptionDto[];
  usage?: OrgAiUsageDto | null;
  updated_at?: string | null;
}

/* ------------------------------------------------------------------ */
/* DIE-14D: Contextual AI investigation assistant                      */
/* ------------------------------------------------------------------ */

export interface AiChatMessageDto {
  turn_id: string;
  role: 'user' | 'assistant';
  text: string;
  timestamp: string | null;
  evidence_ids?: string[];
  validated?: boolean;
  citations?: AiCitationDto[] | null;
}

export interface AiChatRequestDto {
  /** Opaque investigation identifier. */
  investigation_id: string;
  /** Optional conversation identifier; when omitted a new conversation is created. */
  conversation_id?: string | null;
  /** Free-text analyst question; never treated as evidence. */
  question: string;
}

export interface AiChatResponseDto {
  provider: string;
  model: string;
  model_label: string;
  operation: string;
  ai_generated: boolean;
  authoritative: boolean;
  advisory_only: boolean;
  in_scope: boolean;
  summary: string | null;
  key_risk_drivers: string[];
  evidence_context: Record<string, unknown> | null;
  citations: AiCitationDto[] | null;
  /** Turn-level payload for conversation history. */
  turn: AiChatMessageDto;
  /** Opaque conversation identifier; echoes request value when supplied. */
  conversation_id: string | null;
  /** Current conversation turn count. */
  turn_count: number;
}

/* ------------------------------------------------------------------ */
/* End of PEEP-05D types                                              */
/* ------------------------------------------------------------------ */
