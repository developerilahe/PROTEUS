export type Tier = 'CRITICAL' | 'HIGH' | 'WATCH' | 'LOW';

export type FindingStatus =
  | 'LIVE INFRA'
  | 'FIXTURE'
  | 'DRIFT DETECTED'
  | 'UNRESOLVED';

export type ScanStatus = 'pending' | 'running' | 'complete' | 'failed';

export const TIER_ORDER: Record<Tier, number> = {
  CRITICAL: 0,
  HIGH: 1,
  WATCH: 2,
  LOW: 3,
};

export interface Candidate {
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

export interface Signal {
  key: string;
  label: string;
  points: number;
  evidence: string;
  provenance: string;
}

export interface PastIp {
  ip: string;
  seen: string;
}

export interface DnsFacts {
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
  past_ips: PastIp[];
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
  is_live: boolean;
  is_mail_enabled: boolean;
}

export interface Finding {
  brand: string;
  candidate: Candidate;
  facts: DnsFacts | null;
  signals: Signal[];
  tier: Tier;
  score: number;
  similarity_pct: number;
  mutation_type: string;
}

export interface FormFieldSchema {
  name: string | null;
  type: string | null;
  autocomplete: string | null;
  placeholder: string | null;
  required: boolean;
}

export interface FormEvidenceSchema {
  form_index: number;
  action: string | null;
  method: string | null;
  fields: FormFieldSchema[];
  external_destination: boolean;
  destination_domain: string | null;
  form_type: string | null;
}

export interface RedirectHopSchema {
  from_url: string;
  to_url: string;
  status_code: number | null;
  redirect_type: string;
}

export interface ScreenshotRefSchema {
  kind: string;
  path: string;
  sha256: string;
  timestamp: string;
  width: number;
  height: number;
}

export interface ImageSchema {
  src: string;
  alt: string | null;
  width: number | null;
  height: number | null;
  is_logo_candidate: boolean;
}

export interface InspectionResultSchema {
  domain: string;
  url: string;
  final_url: string;
  title: string | null;
  visible_text: string;
  metadata: Record<string, string>;
  brand_mentions: string[];
  images: ImageSchema[];
  forms: FormEvidenceSchema[];
  redirects: RedirectHopSchema[];
  screenshots: Record<string, ScreenshotRefSchema>;
  errors: string[];
  timestamp: string;
  inspection_duration_ms: number;
}

export interface BusinessImpact {
  impact_level: string;
  harm_categories: string[];
  financial_exposure_level: string;
  reputation_damage_potential: string;
  affected_stakeholders: string[];
  recommended_remediation: string[];
  summary: string;
}

export interface FindingSchema {
  brand: string;
  candidate: Candidate;
  facts: DnsFacts | null;
  signals: Signal[];
  tier: Tier;
  score: number;
  similarity_pct: number;
  mutation_type: string;
  status: FindingStatus;
  osint: Record<string, unknown>;
  osint_matrix: Record<string, unknown>;
  timeline: Array<Record<string, unknown>>;
  dna: Record<string, unknown> | null;
  drift: boolean;
  drift_data: Record<string, unknown> | null;
  inspection: InspectionResultSchema | null;
  confidence_score: number | null;
  confidence_level: string | null;
  confidence_factors: string[];
  confidence_missing: string[];
  business_impact: BusinessImpact | null;
  signal_total: number | null;
  score_capped: boolean;
  initial_score: number | null;
  initial_tier: Tier | null;
  initial_signals: Signal[] | null;
}

export interface GeoPointSchema {
  code: string;
  name: string;
  coords: [number, number];
  count: number;
  threats: number;
  asns: string[];
  domains: string[];
}

export interface ClusterSchema {
  ip: string;
  ips: string[];
  asn: string;
  org: string;
  country: string;
  role: string;
  members: Array<Record<string, unknown>>;
  threats: number;
  confidence: number;
  core_confidence: number | null;
  caveat: string;
  relationship_level: string | null;
  pivot: Record<string, unknown> | null;
  evidence: Array<Record<string, unknown>>;
  edges: Array<Record<string, unknown>>;
  cores: Array<Record<string, unknown>>;
  bridges: Array<Record<string, unknown>>;
  cohesion: Record<string, unknown> | null;
  data_source: string | null;
  highest_severity: string | null;
}

export interface ImpactSchema {
  harm_category: string;
  triage_hours: number;
  exposure_low: string;
  exposure_high: string;
  defensive_cost: string;
  note: string;
}

export interface ScanRequest {
  brand: string;
  scan_pass: 1 | 2;
  online_enrich: boolean;
  inspect_websites: boolean;
  allowlist: string[];
}

export interface ScanResults {
  scan_id: string;
  brand: string;
  scan_pass: 1 | 2;
  online_enrich: boolean;
  inspect_websites: boolean;
  generated: number;
  tiers: Record<Tier, number>;
  impact: ImpactSchema;
  findings: FindingSchema[];
  geo: GeoPointSchema[];
  clusters: ClusterSchema[];
  completed_at: string;
}

export interface ScanJob {
  scan_id: string;
  request: ScanRequest;
  state: ScanStatus;
  progress_pct: number;
  current_step: string;
  domains_total: number;
  domains_processed: number;
  findings_so_far: number;
  results: ScanResults | null;
  error: string | null;
  started_at: string | null;
  updated_at: string | null;
  completed_at: string | null;
}

export type LookupStatus =
  | 'found'
  | 'no_records'
  | 'lookup_failed'
  | 'source_unavailable'
  | 'not_collected';

export interface LookupResult<T> {
  status: LookupStatus;
  data?: T | null;
  source?: string | null;
  checked_at?: string | null;
  detail?: string | null;
}

export interface Registration {
  registration_date?: string | null;
  expiration_date?: string | null;
  registrar?: string | null;
  abuse_contact?: string | null;
  domain_statuses?: string[];
  nameservers?: string[];
}

export interface Certificate {
  names: string[];
  issuer?: string | null;
  subject?: string | null;
  fingerprint?: string | null;
  not_before?: string | null;
  not_after?: string | null;
  logged_at?: string | null;
}

export interface Reputation {
  malicious?: number | null;
  suspicious?: number | null;
  harmless?: number | null;
  undetected?: number | null;
  matched_url_count?: number | null;
  last_analysis_at?: string | null;
}

export interface DnsEnrichment {
  a: LookupResult<string[]>;
  aaaa: LookupResult<string[]>;
  mx: LookupResult<string[]>;
  ns: LookupResult<string[]>;
  txt: LookupResult<string[]>;
  spf: LookupResult<string[]>;
  dmarc: LookupResult<string[]>;
}

export interface NetworkRegistration {
  name?: string | null;
  handle?: string | null;
  start_address?: string | null;
  end_address?: string | null;
  country_code?: string | null;
  country_name?: string | null;
  region_name?: string | null;
  asn?: string | null;
  asn_org?: string | null;
  netblock?: string | null;
  infra_role?: string | null;
  abuse_contact?: string | null;
  latitude?: number | null;
  longitude?: number | null;
}

export interface IpInfrastructure {
  address: string;
  registration: LookupResult<NetworkRegistration>;
  ptr: LookupResult<string[]>;
}

export interface DomainEnrichment {
  domain: string;
  registrable: string;
  rdap: LookupResult<Registration>;
  dns: DnsEnrichment;
  reputation: LookupResult<Reputation>;
  certificates: LookupResult<Certificate[]>;
  infrastructure: IpInfrastructure[];
  collection_note?: string | null;
}
