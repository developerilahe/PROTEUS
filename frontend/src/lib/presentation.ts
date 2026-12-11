import type {
  AiCitationDto,
  AiContextSource,
  AiEvidenceContextDto,
  AiStateCode,
  AiStateDto,
  BehavioralEvidenceDto,
  ClusterDto,
  DomainAiExplanationDto,
  Die10AssessmentDto,
  Die10ShadowValue,
  DnsFactsDto,
  FindingDto,
  FindingStatus,
  HistoricalIntelligenceDto,
  HistoricalScreenshotRefDto,
  InvestigationClusterDto,
  MonitoringActivationDto,
  MonitoringAlertDto,
  MonitoringAlertsEnvelopeDto,
  MonitoringCollectionOptionsDto,
  MonitoringEnvelopeDto,
  MonitoringJobDto,
  MonitoringQuotaDto,
  MonitoringReferenceProfileDto,
  MonitoringResourceLimitsDto,
  MonitoringScopeDto,
  RelationshipEdgeDto,
  RelationshipEntityDto,
  RelationshipExplanationDto,
  RelationshipGraphDto,
  RelationshipIntelligenceDto,
  VisualEvidenceDto,
  VisualHistoryDto,
  WatchedEntityDto,
} from '../types/proteus-api.ts';

const FRESHNESS_DAYS = 7;
const FUTURE_TOLERANCE_MS = 5 * 60 * 1000;

/** DIE-03: shared label for values that were never collected. */
export const NOT_COLLECTED = 'NOT COLLECTED';

const PROVIDER_OUTAGE_STATUSES = [
  'timeout', 'servfail', 'refused', 'lookup_failed', 'source_unavailable',
];

type FreshnessState =
  | 'missing'
  | 'invalid'
  | 'future'
  | 'stale'
  | 'current';

function classifyTimestamp(value: string | null | undefined): FreshnessState {
  if (!value) return 'missing';
  const timestamp = Date.parse(value);
  if (Number.isNaN(timestamp)) return 'invalid';
  const now = Date.now();
  if (timestamp > now + FUTURE_TOLERANCE_MS) return 'future';
  if (now - timestamp > FRESHNESS_DAYS * 24 * 60 * 60 * 1000) return 'stale';
  return 'current';
}

export function formatTimestamp(value: string | null | undefined): string {
  if (!value) return '';
  const timestamp = Date.parse(value);
  if (Number.isNaN(timestamp)) return value;
  return `${new Date(timestamp).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

export function formatStatusLabel(status: FindingStatus | string): string {
  switch (status) {
    case 'LIVE INFRA':
      return 'Active Site';
    case 'FIXTURE':
      return 'Fixture';
    case 'DRIFT DETECTED':
      return 'Sudden Change';
    case 'UNRESOLVED':
      return 'Unresolved';
    default:
      return String(status);
  }
}

/**
 * DEMO-04: synthetic fixture findings must never look live-verified.
 * Detection uses server-recorded provenance only (candidate provenance or
 * fixture fact source), never the display status string.
 */
export function isSyntheticFinding(finding: FindingDto): boolean {
  const provenance = (finding.candidate as { provenance?: Record<string, unknown> } | undefined)?.provenance;
  if (provenance?.data_provenance === 'synthetic_fixture') return true;
  const source = (finding.facts as { source?: string } | null | undefined)?.source;
  return source === 'synthetic' || source === 'fixture';
}

export function findingStatusLabel(finding: FindingDto): string {
  if (isSyntheticFinding(finding)) return 'Fixture — not live verified';
  return formatStatusLabel(finding.status);
}

export function formatRiskLevel(score: number, status?: FindingStatus | string): string {
  if (status === 'FIXTURE') return 'Fixture / Modeled';
  if (score >= 75) return 'Critical';
  if (score >= 55) return 'High';
  if (score >= 35) return 'Watch';
  return 'Low';
}

/** CP9.1E: one authoritative analyst-facing tier, never silently defaulting to LOW. */
export function primaryTier(finding: FindingDto): string {
  return (
    finding.primary_threat_tier ||
    finding.threat_assessment?.threat_risk_tier ||
    finding.tier
  );
}

export function isLegacyAssessment(finding: FindingDto): boolean {
  // Absence of modern assessment metadata means a historical finding.
  if (finding.assessment_basis) return finding.assessment_basis === 'legacy';
  if (finding.threat_assessment) {
    return finding.threat_assessment.assessment_version === 'legacy';
  }
  return true;
}

export function formatPrimaryTier(finding: FindingDto): string {
  const tier = primaryTier(finding);
  if (tier === 'UNDETERMINED') return 'Undetermined — insufficient evidence';
  return tier.charAt(0) + tier.slice(1).toLowerCase();
}

/** Short label for compact list/row surfaces; full text stays in the title. */
export function formatPrimaryTierShort(finding: FindingDto): string {
  const tier = primaryTier(finding);
  if (tier === 'UNDETERMINED') return 'UNDET';
  if (tier === 'CRITICAL') return 'CRIT';
  return tier.charAt(0) + tier.slice(1).toLowerCase();
}

/** CP9.1F: one map/globe severity policy, modern-first with legacy fallback. */
export function geoThreatLevel(geo: {
  threats?: number;
  evidence_aware_highest_severity?: string | null;
  threat_tier_basis?: string;
}): string {
  if (geo.evidence_aware_highest_severity) return geo.evidence_aware_highest_severity;
  const threats = geo.threats ?? 0;
  return threats > 3 ? 'CRITICAL' : threats > 0 ? 'HIGH' : 'LOW';
}

export function geoThreatLabel(geo: {
  threats?: number;
  evidence_aware_highest_severity?: string | null;
  threat_tier_basis?: string;
}): string {
  const tier = geoThreatLevel(geo);
  return geo.threat_tier_basis && geo.threat_tier_basis !== 'legacy'
    ? `${tier} (${geo.threat_tier_basis})`
    : `${tier} (legacy)`;
}

export function isLiveFinding(finding: FindingDto): boolean {
  if (finding.status === 'FIXTURE') return false;
  if (finding.status === 'LIVE INFRA' || finding.status === 'DRIFT DETECTED') {
    return true;
  }
  const facts = finding.facts;
  return Boolean(
    facts &&
      facts.source === 'LIVE PUBLIC' &&
      (facts.a_records.length ||
        facts.aaaa_records.length ||
        facts.mx_records.length)
  );
}

export function getPrimaryIp(finding: FindingDto): string {
  return finding.facts?.a_records?.[0] ?? 'No active IP';
}

export function describeVerification(finding: FindingDto): string {
  const verification = finding.verification;
  if (!verification || verification.observation === 'LEGACY_UNKNOWN') {
    return 'Verification not recorded for this finding.';
  }
  if (verification.label) return verification.label;
  return 'Domain observation recorded.';
}

function _liveTakeaway(finding: FindingDto): string {
  if (finding.score >= 75) {
    return 'Live lookalike closely matching the brand with active impersonation indicators.';
  }
  if (finding.score >= 55) {
    return 'Resolves to an active server and warrants closer review.';
  }
  return 'Low-risk candidate with no immediate signs of abuse.';
}

export function getPlainTakeaway(finding: FindingDto): string {
  if (finding.status === 'FIXTURE') {
    return 'Fixture demonstration data; this is not a live observation.';
  }
  if (finding.status === 'DRIFT DETECTED') {
    return 'A genuine observed change was recorded between scans.';
  }
  const verification = finding.verification;
  if (!verification || verification.observation === 'LEGACY_UNKNOWN') {
    // Do not assert a hosting fact when verification was never recorded.
    return isLiveFinding(finding)
      ? _liveTakeaway(finding)
      : 'Verification not recorded for this finding.';
  }
  if (verification.observation === 'GENERATED_ONLY') {
    return 'Generated candidate — not independently observed.';
  }
  if (verification.observation === 'INCONCLUSIVE') {
    return 'Verification inconclusive — no usable observation from the configured providers.';
  }
  if (verification.observation === 'HISTORICAL_OBSERVATION') {
    return 'Historical observation only — current activity is unknown.';
  }
  if (verification.dns === 'NON_RESOLVING') {
    return 'No DNS resolution observed at verification time.';
  }
  if (verification.registration === 'NOT_REGISTERED') {
    return 'The registry reports this domain as not registered.';
  }
  if (!isLiveFinding(finding)) {
    if (verification.registration === 'REGISTERED') {
      return 'Registration verified; no active hosting observed at verification time.';
    }
    return 'Domain observation recorded; current activity not verified.';
  }
  return _liveTakeaway(finding);
}

export function getRecommendedStep(finding: FindingDto): string {
  if (finding.status === 'FIXTURE') {
    return 'Demonstration only. Do not treat as live evidence or initiate takedown.';
  }
  const verification = finding.verification;
  if (verification) {
    if (verification.observation === 'GENERATED_ONLY') {
      return 'Not independently observed. Verify the domain before triage.';
    }
    if (verification.observation === 'INCONCLUSIVE') {
      return 'Verification inconclusive. Re-check when provider coverage is restored.';
    }
    if (verification.observation === 'HISTORICAL_OBSERVATION') {
      return 'Historical evidence only. Re-check current state before taking action.';
    }
    if (!verification.eligible) {
      return 'Review verification evidence before taking action.';
    }
  }
  if (!isLiveFinding(finding)) {
    return 'Review verification evidence before taking action.';
  }
  if (finding.score >= 55) {
    return 'Inspect the site and prepare a takedown notice if unauthorized.';
  }
  return 'Keep on watch and re-check for changes.';
}

export function describeDnsFreshness(facts: DnsFactsDto | null): string {
  if (!facts) return 'No DNS facts available';
  if (facts.source === 'OFFLINE FIXTURE') return 'Fixture DNS (not live)';
  if (facts.source !== 'LIVE PUBLIC') return 'Unavailable (non-live source)';
  if (facts.dns_status === 'nxdomain') return 'No match observed (NXDOMAIN)';
  if (facts.dns_status === 'nodata') return 'No match observed (NODATA)';
  if (facts.dns_status !== 'resolved') {
    // An outage is not a clean no-match, and an unqueried source is not a
    // negative result. Keep the three states visibly distinct.
    if (PROVIDER_OUTAGE_STATUSES.includes(facts.dns_status)) {
      return `Unavailable — provider outage (${facts.dns_status}); no result collected`;
    }
    if (facts.dns_status === 'not_collected') {
      return `${NOT_COLLECTED} (query not performed)`;
    }
    return `Unavailable (${facts.dns_status})`;
  }
  const state = classifyTimestamp(facts.observed_at);
  if (state === 'missing') return 'Unknown freshness (no observation timestamp)';
  if (state === 'invalid') return 'Unknown freshness (invalid observation timestamp)';
  if (state === 'future') return 'Unknown freshness (future observation timestamp)';
  if (state === 'stale') return `Stale (observed ${formatTimestamp(facts.observed_at)})`;
  return `Observed ${formatTimestamp(facts.observed_at)}`;
}

export function describeTlsFreshness(facts: DnsFactsDto | null): string {
  if (!facts) return 'No TLS facts available';
  if (facts.source === 'OFFLINE FIXTURE') return 'Fixture TLS (not live)';
  if (facts.source !== 'LIVE PUBLIC') return 'Unavailable (non-live source)';
  if (!facts.tls_fingerprint) return 'No TLS fingerprint';
  const state = classifyTimestamp(facts.tls_observed_at);
  if (state === 'missing') return 'Unknown freshness (no TLS observation timestamp)';
  if (state === 'invalid') return 'Unknown freshness (invalid TLS observation timestamp)';
  if (state === 'future') return 'Unknown freshness (future TLS observation timestamp)';
  if (state === 'stale') return `Stale (observed ${formatTimestamp(facts.tls_observed_at)})`;
  return `Observed ${formatTimestamp(facts.tls_observed_at)}`;
}

export type ThreatIntelKind =
  | 'match'
  | 'no_match'
  | 'unavailable'
  | 'stale'
  | 'unknown';

export interface ThreatIntelEvidence {
  kind: ThreatIntelKind;
  text: string;
}

export function threatIntelEvidence(finding: FindingDto): ThreatIntelEvidence {
  const factors = finding.confidence_factors ?? [];
  const missing = finding.confidence_missing ?? [];
  const signalEvidence = (finding.signals ?? [])
    .filter((signal) => signal.provenance === 'threat_intel')
    .map((signal) => signal.evidence)
    .filter(Boolean);

  // A queried clean result and a provider outage are different states; an
  // outage must never be rendered as a reputation no-match.
  const stale = missing.find((value) => /threat-intelligence.*stale/i.test(value));
  if (stale) return { kind: 'stale', text: stale };

  const unavailable = missing.find((value) =>
    /threat-intelligence.*(not provided|unavailable)|third-party threat intelligence/i.test(value)
  );
  if (unavailable) return { kind: 'unavailable', text: unavailable };

  const noMatch = factors.find((value) =>
    /no reports observed|queried \(no reports/i.test(value)
  );
  if (noMatch) return { kind: 'no_match', text: noMatch };

  const hit = [...factors, ...signalEvidence].find((value) =>
    !/no reports|no malicious|not observed|clean result/i.test(value) &&
    /threat-intelligence hit|reputation provider corroborates|malicious|blocklist/i.test(value)
  );
  if (hit) return { kind: 'match', text: hit };

  return {
    kind: 'unknown',
    text: 'No threat-intelligence evidence supplied by the backend.',
  };
}

// --- DIE-03: targeted honesty labels for live investigations ----------------
// These helpers keep synthetic/fixture values distinct from observations
// without changing the existing layout or design of the workbench.

export type DnaMatchField = 'logo_match' | 'visual_match' | 'login_form';

interface DnaPresentationLike {
  synthetic?: boolean;
  collection_status?: string;
  eligible_for_evidence?: boolean;
  match_status?: Partial<Record<DnaMatchField, string>>;
  logo_match?: boolean | null;
  visual_match?: boolean | null;
  login_form?: boolean | null;
}

export function describeDnaMatch(
  dna: DnaPresentationLike | null | undefined,
  field: DnaMatchField
): string {
  if (!dna) return NOT_COLLECTED;
  const status = dna.match_status?.[field];
  if (status) return status;
  // A legacy boolean is only meaningful when the backend explicitly says it
  // was collected and is eligible as evidence. Synthetic/demo values never are.
  const collected =
    dna.collection_status === 'OBSERVED' && dna.eligible_for_evidence === true;
  if (!collected || dna.synthetic) return NOT_COLLECTED;
  return dna[field] ? 'Observed' : NOT_COLLECTED;
}

export function describeHistoricalIp(facts: DnsFactsDto | null | undefined): string {
  if (!facts) return NOT_COLLECTED;
  if (facts.source !== 'LIVE PUBLIC') {
    return 'Unavailable (fixture history is not collected)';
  }
  const rows = facts.past_ips ?? [];
  if (!rows.length) return 'No historical IP observations recorded';
  return rows
    .map((past) => `${past.ip}${past.seen ? ` (observed ${past.seen.slice(0, 10)})` : ''}`)
    .join(' · ');
}

interface OsintSourcePresentationLike {
  collection_status?: string;
  link_kind?: string;
  tag?: string;
}

export function describeOsintSource(
  source: OsintSourcePresentationLike | null | undefined
): string {
  if (!source) return NOT_COLLECTED;
  if (source.collection_status === NOT_COLLECTED || source.link_kind === 'external_lookup') {
    return 'External lookup — NOT COLLECTED';
  }
  return source.tag || NOT_COLLECTED;
}

export function describeFinancialEstimate(value: string | null | undefined): string {
  if (!value) return 'Not calculated';
  if (/hypothetical|modeled|estimate/i.test(value)) return value;
  return `${value} (hypothetical estimate)`;
}

interface HistoricalEventLike {
  temporal_status?: string;
  time?: string;
  source?: string;
}

export function describeHistoricalStatus(
  event: HistoricalEventLike | null | undefined
): string {
  if (!event) return NOT_COLLECTED;
  const status = event.temporal_status || 'historical observation';
  return event.source ? `${status} (source: ${event.source})` : status;
}

// --- DIE-07A: targeted intelligence presentation ---------------------------
// Additive helpers only: they do not redesign or restyle the workbench. Each
// category is a separate block so a value from one source is never presented
// as a fact from another. Missing values stay explicitly unavailable.

export interface IntelligenceRow {
  label: string;
  value: string;
}

export interface IntelligenceCategory {
  key: string;
  label: string;
  rows: IntelligenceRow[];
}

interface ObservationPresentationLike {
  evidence_type?: string | null;
  provider_id?: string | null;
  upstream_source?: string | null;
  status?: string | null;
  value?: string | null;
  observed_at?: string | null;
  collected_at?: string | null;
  freshness?: string | null;
  observation_freshness?: string | null;
  provenance?: string | null;
  license_ref?: string | null;
  attribution?: string | null;
  data_use_restrictions?: string[] | null;
  comparison_parameters?: Record<string, unknown> | null;
  uncertainty?: string[] | null;
}

export function formatEvidenceProvenanceBadge(input: {
  provenance?: string | null;
  data_provenance?: string | null;
  freshness?: string | null;
  observation_freshness?: string | null;
  status?: string | null;
}): string {
  const prov = String(input.provenance ?? input.data_provenance ?? 'UNKNOWN').toUpperCase();
  const fresh = String(input.observation_freshness ?? input.freshness ?? 'UNKNOWN').toUpperCase();
  const parts: string[] = [];
  if (prov === 'FIXTURE' || prov === 'SYNTHETIC_DISPLAY' || prov === 'GENERATED_HYPOTHESIS') {
    parts.push(`SYNTHETIC (${prov})`);
  } else if (prov === 'PROVIDER_REPORTED') {
    parts.push('PROVIDER_REPORTED');
  } else if (prov === 'DIRECT_OBSERVATION') {
    parts.push('DIRECT_OBSERVATION');
  } else {
    parts.push(prov);
  }
  if (fresh === 'HISTORICAL' || fresh === 'STALE' || fresh === 'CURRENT') {
    parts.push(fresh);
  } else {
    parts.push('FRESHNESS_UNKNOWN');
  }
  if (input.status && COLLECTION_FAILURE_STATUSES.includes(String(input.status).toLowerCase())) {
    parts.push(`UNAVAILABLE (${String(input.status).toUpperCase()})`);
  }
  return parts.join(' · ');
}

const COLLECTION_FAILURE_STATUSES = [
  'timeout', 'servfail', 'refused', 'error', 'failed', 'unavailable',
  'lookup_failed', 'rate_limited', 'not_collected', 'policy_blocked',
  'budget_exhausted', 'source_unavailable',
];

/** Honesty note: neither field is a claim about site ownership or hosting. */
export const INTELLIGENCE_SCOPE_NOTE =
  'ASN organizations identify network operators, not website owners. Country / region fields are provider-reported and are not physical hosting locations.';

function presentValue(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === '') return NOT_COLLECTED;
  return String(value);
}

function presentList(values: string[] | null | undefined): string {
  if (!values || !values.length) return NOT_COLLECTED;
  return values.join(', ');
}

function observationRows(finding: FindingDto): string[] {
  const observations = (finding.evidence_observations ?? []) as ObservationPresentationLike[];
  if (!observations.length) {
    return ['Provider observations: No evidence observations supplied by the backend'];
  }
  return observations.slice(0, 12).map((observation) => {
    const kind = observation.evidence_type ? `[${observation.evidence_type}] ` : '';
    const provider = presentValue(observation.provider_id);
    const source = presentValue(observation.upstream_source);
    const provenance = presentValue(observation.provenance);
    const badge = formatEvidenceProvenanceBadge(observation);
    const status = presentValue(observation.status);
    const val = observation.value ? ` · value: ${observation.value}` : '';
    const observed = observation.observed_at
      ? ` · observed ${formatTimestamp(observation.observed_at)}`
      : ' · observation time unknown';
    const collected = observation.collected_at
      ? ` · collected ${formatTimestamp(observation.collected_at)}`
      : '';
    const licence = observation.license_ref
      ? ` · licence: ${observation.license_ref}`
      : '';
    const restrictions = observation.data_use_restrictions?.length
      ? ` · use: ${observation.data_use_restrictions.join(', ')}`
      : '';
    return `${kind}${provider} · source: ${source} · provenance: ${provenance} · ${badge} · status: ${status}${val}${observed}${collected}${licence}${restrictions}`;
  });
}

function collectionFailureRows(finding: FindingDto): string[] {
  const failures = (finding.confidence_missing ?? []).slice(0, 5);
  for (const observation of (finding.evidence_observations ?? []) as ObservationPresentationLike[]) {
    const status = (observation.status ?? '').toLowerCase();
    if (COLLECTION_FAILURE_STATUSES.includes(status)) {
      failures.push(`${presentValue(observation.provider_id)}: ${status} (no result collected)`);
    }
  }
  if (!failures.length) {
    return ['No collection failures reported (not proof of complete coverage)'];
  }
  return [...new Set(failures)].slice(0, 8);
}

/**
 * Seven separated, read-only groups. Registration, DNS and email security are
 * not merged with infrastructure or ASN identity; a failed lookup is never
 * rendered as a clean no-match.
 */
export function buildIntelligenceCategories(finding: FindingDto): IntelligenceCategory[] {
  const facts = finding.facts;
  const rows = (entries: Array<[string, string]>): IntelligenceRow[] =>
    entries.map(([label, value]) => ({ label, value }));

  const country = presentValue(facts?.country);
  const region = presentValue(facts?.region);
  const location = country === NOT_COLLECTED
    ? region
    : region === NOT_COLLECTED
      ? country
      : `${country} / ${region}`;

  const tlsValidity = facts?.tls_not_before || facts?.tls_not_after
    ? `${presentValue(facts?.tls_not_before)} → ${presentValue(facts?.tls_not_after)}`
    : NOT_COLLECTED;

  const observations = (finding.evidence_observations ?? []) as ObservationPresentationLike[];
  const regObs = observations.find(
    (item) => String(item.evidence_type ?? '').toUpperCase() === 'RDAP_REGISTRATION'
  );
  const regParams = (regObs?.comparison_parameters ?? {}) as Record<string, unknown>;
  const regExtraRows: Array<[string, string]> = [];
  if (regParams.created) {
    regExtraRows.push(['Registration created', String(regParams.created)]);
  }
  if (regParams.expires) {
    regExtraRows.push(['Registration expires', String(regParams.expires)]);
  }
  if (Array.isArray(regParams.status) && regParams.status.length) {
    regExtraRows.push(['Registration status', regParams.status.map(String).join(', ')]);
  }
  if (Array.isArray(regParams.nameserver) && regParams.nameserver.length) {
    regExtraRows.push(['Registration nameservers', regParams.nameserver.map(String).join(', ')]);
  }
  if (regParams.whoisserver) {
    regExtraRows.push(['WHOIS server', String(regParams.whoisserver)]);
  }

  const infraExtraRows: Array<[string, string]> = [];
  if (facts?.provider_asn_domain) {
    infraExtraRows.push(['ASN domain (provider-reported)', facts.provider_asn_domain]);
  }
  if (facts?.provider_country || facts?.provider_country_code) {
    const providerLoc = [facts.provider_country, facts.provider_country_code, facts.provider_continent]
      .filter(Boolean)
      .join(' / ');
    infraExtraRows.push([
      'Provider country / continent (not a hosting location)',
      providerLoc,
    ]);
  }
  if (facts?.asn_basis) {
    infraExtraRows.push(['ASN provenance basis', facts.asn_basis]);
  }

  return [
    {
      key: 'registration',
      label: 'Registration',
      rows: rows([
        ['Registrar', presentValue(facts?.registrar)],
        ['Registration age', facts?.created_days_ago == null
          ? NOT_COLLECTED
          : `${facts.created_days_ago} days`],
        ['Country / region (provider-reported, not a hosting location)', location],
        ...regExtraRows,
      ]),
    },
    {
      key: 'dns',
      label: 'DNS',
      rows: rows([
        ['A records', presentList(facts?.a_records)],
        ['AAAA records', presentList(facts?.aaaa_records)],
        ['Nameservers', presentList(facts?.ns_records)],
        ['DNS freshness', describeDnsFreshness(facts)],
      ]),
    },
    {
      key: 'email_security',
      label: 'Email security',
      rows: rows([
        ['MX records', presentList(facts?.mx_records)],
        ['SPF', presentValue(facts?.spf)],
        ['DMARC', presentValue(facts?.dmarc)],
      ]),
    },
    {
      key: 'ip_infrastructure',
      label: 'IP infrastructure',
      rows: rows([
        ['ASN', presentValue(facts?.asn)],
        ['ASN organization (network operator, not website owner)', presentValue(facts?.asn_org)],
        ['Netblock', presentValue(facts?.netblock)],
        ['Reverse DNS', presentValue(facts?.rdns)],
        ['Infrastructure role', presentValue(facts?.infra_role)],
        ['Abuse contact', presentValue(facts?.abuse_contact)],
        ['Historical IPs', describeHistoricalIp(facts)],
        ...infraExtraRows,
      ]),
    },
    {
      key: 'certificates',
      label: 'Certificates',
      rows: rows([
        ['Issuer', presentValue(facts?.tls_issuer)],
        ['Subject', presentValue(facts?.tls_subject)],
        ['Subject alternative names', presentList(facts?.tls_sans)],
        ['Validity', tlsValidity],
        ['Fingerprint', presentValue(facts?.tls_fingerprint)],
        ['TLS freshness', describeTlsFreshness(facts)],
      ]),
    },
    {
      key: 'source_provenance',
      label: 'Source provenance',
      rows: [
        ...observationRows(finding).map((text) => ({ label: 'Observation', value: text })),
        ...(() => {
          const f = finding.facts as {
            provider_source?: string | null;
            license_ref?: string | null;
            attribution?: string | null;
          } | null | undefined;
          const rows: Array<{ label: string; value: string }> = [];
          if (f?.provider_source) {
            rows.push({ label: 'Provider-reported source', value: f.provider_source });
          }
          if (f?.license_ref) {
            rows.push({ label: 'Licence', value: f.license_ref });
          }
          if (f?.attribution) {
            rows.push({ label: 'Attribution', value: f.attribution });
          }
          return rows;
        })(),
      ],
    },
    {
      key: 'collection_failures',
      label: 'Collection failures',
      rows: collectionFailureRows(finding).map((text) => ({ label: 'Failure / gap', value: text })),
    },
  ];
}

// --- DIE-08: source-attributed visual / behavioral presentation -------------
// Every value is tied to an explicit backend status or algorithm label. No
// similarity is rendered as a threat probability and no synthetic DNA is
// presented as observed page content.

export const VISUAL_EVIDENCE_SCOPE_NOTE =
  'Similarity values are method outputs with algorithm labels, not threat probabilities, cloned-page probabilities or brand DNA. Domain-name lexical similarity is a string heuristic, not visual evidence.';

/** Domain-name lexical score, explicitly distinguished from visual evidence. */
export function describeLexicalSimilarity(finding: FindingDto): string {
  const dna = finding.dna;
  if (!dna) return NOT_COLLECTED;
  const value = dna.lexical_similarity?.value_pct ?? dna.similarity_pct;
  if (typeof value !== 'number') return NOT_COLLECTED;
  return `Domain-name lexical similarity ${value}% — not visual evidence, not a threat probability`;
}

function presentEvidenceStatus(
  status: string | undefined,
  reason: string | undefined
): string {
  const state = status || NOT_COLLECTED;
  return reason ? `${state} — ${reason}` : state;
}

function presentMetricValue(value: number | string | null | undefined): string {
  if (value === null || value === undefined || value === '') return 'no value collected';
  if (typeof value === 'number') return `similarity ${(value * 100).toFixed(1)}%`;
  return String(value);
}

/** Visual intelligence rows: methods, reference identity, OCR and lexical context. */
export function buildVisualIntelligence(finding: FindingDto): IntelligenceCategory[] {
  const evidence: VisualEvidenceDto | null | undefined = finding.dna?.visual_evidence;
  const rows: IntelligenceRow[] = [];
  rows.push({
    label: 'Evidence status',
    value: evidence
      ? presentEvidenceStatus(evidence.status, evidence.reason)
      : `${NOT_COLLECTED} (backend supplied no visual evidence)`,
  });
  rows.push({
    label: 'Reference identity / version',
    value: evidence?.reference
      ? `${evidence.reference.reference_id} · version ${evidence.reference.version} (${evidence.reference.brand})`
      : `${NOT_COLLECTED} (no registered reference selected)`,
  });

  const metrics = evidence?.metrics ?? [];
  if (!metrics.length) {
    rows.push({ label: 'Methods', value: `${NOT_COLLECTED} (no method results)` });
  } else {
    for (const metric of metrics) {
      rows.push({
        label: `${metric.name} (${metric.algorithm})`,
        value: `${metric.status} · ${presentMetricValue(metric.value)}${metric.reason ? ` · ${metric.reason}` : ''}`,
      });
    }
  }

  rows.push({
    label: 'OCR-derived text',
    value: evidence?.ocr_text
      ? evidence.ocr_text
      : `${NOT_COLLECTED}${evidence?.ocr_status ? ` (${evidence.ocr_status})` : ''}`,
  });
  rows.push({ label: 'Lexical context', value: describeLexicalSimilarity(finding) });
  rows.push({ label: 'Logo match', value: describeDnaMatch(finding.dna, 'logo_match') });
  rows.push({ label: 'Visual match', value: describeDnaMatch(finding.dna, 'visual_match') });
  rows.push({ label: 'Login form (DNA field)', value: describeDnaMatch(finding.dna, 'login_form') });

  return [{ key: 'visual_intelligence', label: 'Visual intelligence', rows }];
}

/** Behavioral intelligence rows from collected form/redirect observations only. */
export function buildBehavioralIntelligence(finding: FindingDto): IntelligenceCategory[] {
  const evidence: BehavioralEvidenceDto | null | undefined = finding.dna?.behavioral_evidence;
  const available = evidence?.status === 'OBSERVED' || evidence?.status === 'AVAILABLE';
  const rows: IntelligenceRow[] = [
    {
      label: 'Evidence status',
      value: evidence
        ? presentEvidenceStatus(evidence.status, evidence.reason)
        : `${NOT_COLLECTED} (backend supplied no behavioral evidence)`,
    },
    {
      label: 'Form categories',
      value: available ? presentList(evidence?.form_categories) : NOT_COLLECTED,
    },
    {
      label: 'Destination relationships',
      value: !available
        ? NOT_COLLECTED
        : evidence?.external_destinations?.length
          ? `External form destinations: ${presentList(evidence.external_destinations)}`
          : 'No external form destinations in the collected forms',
    },
    {
      label: 'Redirect hops',
      value: available
        ? `${evidence?.redirects?.length ?? 0} collected redirect hop(s)`
        : NOT_COLLECTED,
    },
  ];
  return [{ key: 'behavioral_intelligence', label: 'Behavioral intelligence', rows }];
}

/** Attribution that must travel with displayed provider data, when required. */
export function attributionNotice(finding: FindingDto): string | null {
  const observations = (finding.evidence_observations ?? []) as ObservationPresentationLike[];
  const sources = observations.flatMap((observation) => [
    String(observation.provider_id ?? '').toLowerCase(),
    String(observation.upstream_source ?? '').toLowerCase(),
    String(observation.license_ref ?? '').toLowerCase(),
    String(observation.attribution ?? '').toLowerCase(),
    ...(observation.data_use_restrictions ?? []).map((item) => String(item).toLowerCase()),
  ]);
  const facts = finding.facts as { license_ref?: string | null; attribution?: string | null } | null | undefined;
  sources.push(String(facts?.license_ref ?? '').toLowerCase());
  const notices: string[] = [];
  if (
    facts?.attribution
    && /cc by-sa 4\.0/i.test(facts.attribution)
  ) {
    notices.push('IPinfo Lite data: CC BY-SA 4.0 - attribution and share-alike apply.');
  } else if (sources.some((source) => source.includes('ipinfo') || source.includes('cc-by-sa'))) {
    notices.push('IPinfo Lite data: CC BY-SA 4.0 — attribution and share-alike apply.');
  }
  if (sources.some((source) => source.includes('whoisjson'))) {
    notices.push('WhoisJSON data: attribute where feasible.');
  }
  return notices.length ? notices.join(' ') : null;
}

// --- DIE-09: durable historical / temporal intelligence -------------------
// Additive, read-only presentation. PROTEUS investigation and first-seen /
// last-seen times are kept separate from source-reported times. A failed,
// unavailable or expired observation is never rendered as a removal, a clean
// result or proof of safety; change labels are not attack claims.

export const HISTORICAL_INTELLIGENCE_SCOPE_NOTE =
  'Historical views show stored observations and deterministic comparisons. PROTEUS investigation / first-seen / last-seen times are distinct from source-reported times. Unavailable, expired, stale and conflicted observations are never removals or proof of safety; change labels are not attack claims, and visual similarity is not a threat probability.';

const HISTORICAL_UNAVAILABLE_STATES = [
  'unavailable', 'not_collected', 'expired', 'timeout', 'servfail', 'refused',
  'error', 'failed', 'lookup_failed', 'rate_limited', 'policy_blocked',
  'budget_exhausted', 'source_unavailable',
];

function isHistoricalUnavailable(status: string | null | undefined): boolean {
  return HISTORICAL_UNAVAILABLE_STATES.includes(String(status ?? '').trim().toLowerCase());
}

function historicalValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return NOT_COLLECTED;
  if (Array.isArray(value)) return value.length ? value.join(', ') : NOT_COLLECTED;
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

/**
 * Only an opaque reference token is ever rendered. Anything path-like or
 * URL-like is withheld, so raw filesystem paths and tenant identifiers cannot
 * leak through a screenshot or asset reference.
 */
export function opaqueReferenceId(value: string | null | undefined): string {
  const id = historicalValue(value);
  if (id === NOT_COLLECTED) return id;
  if (/[/\\]|[a-z]+:\/\//i.test(id) || /file:/i.test(id) || id.includes('..')) {
    return 'WITHHELD — opaque reference only';
  }
  return id;
}

function historicalTimestamp(value: string | null | undefined, label: string): string {
  return value ? `${label} ${formatTimestamp(value)}` : `${label} ${NOT_COLLECTED}`;
}

function historicalStatus(
  status: string | null | undefined,
  reason: string | null | undefined
): string {
  const state = historicalValue(status);
  if (isHistoricalUnavailable(status)) {
    return `${state} — no result collected, not a removal or safety finding${reason ? ` (${reason})` : ''}`;
  }
  return reason ? `${state} — ${reason}` : state;
}

function historicalIntelligence(finding: FindingDto): HistoricalIntelligenceDto | null {
  return finding.historical_intelligence ?? null;
}

/** PROTEUS-side times only; source-reported times are display-only. */
function timelineOrderKey(entry: {
  investigation_timestamp?: string | null;
  first_seen_at?: string | null;
  last_seen_at?: string | null;
}): string | null {
  return entry.investigation_timestamp || entry.first_seen_at || entry.last_seen_at || null;
}

const CHANGE_OUTCOME_LABELS: Record<string, string> = {
  ADDED: 'Added (observed)',
  REMOVED_AUTHORITATIVE: 'Removed — authoritative evidence',
  CHANGED: 'Changed',
  UNCHANGED: 'Unchanged',
  UNAVAILABLE: 'Unavailable — not a clean result',
  INCOMPARABLE: 'Incomparable — no conclusion',
  STALE: 'Stale — not current',
  CONFLICTED: 'Conflicted — sources disagree',
};

export function formatChangeOutcome(outcome: string | null | undefined): string {
  const key = String(outcome ?? '').trim().toUpperCase();
  return CHANGE_OUTCOME_LABELS[key] ?? `Unclassified outcome (${historicalValue(outcome)})`;
}

export function buildHistoricalTimeline(finding: FindingDto): IntelligenceCategory[] {
  const entries = [...(historicalIntelligence(finding)?.timeline ?? [])];
  if (!entries.length) {
    return [{
      key: 'historical_timeline',
      label: 'Evidence timeline',
      rows: [{ label: 'Timeline', value: `${NOT_COLLECTED} (no stored investigation observations)` }],
    }];
  }
  const ordered = entries
    .map((entry, index) => ({ entry, index, key: timelineOrderKey(entry) }))
    .sort((a, b) => {
      const aTime = a.key ? Date.parse(a.key) : Number.NaN;
      const bTime = b.key ? Date.parse(b.key) : Number.NaN;
      const aValid = Number.isFinite(aTime);
      const bValid = Number.isFinite(bTime);
      if (aValid && bValid && aTime !== bTime) return bTime - aTime;
      if (aValid !== bValid) return aValid ? -1 : 1;
      return a.index - b.index;
    });
  const rows = ordered.map(({ entry, index }, rank) => {
    const availability = historicalValue(entry.availability);
    const availabilityNote = isHistoricalUnavailable(entry.availability)
      ? ' (no result collected; not a removal)'
      : '';
    const observation = historicalValue(entry.observation_type);
    const source = historicalValue(entry.source);
    const provenance = historicalValue(entry.provenance);
    const status = entry.status ? ` · status ${historicalValue(entry.status)}` : '';
    const uncertainty = entry.uncertainty ? ` · uncertainty: ${entry.uncertainty}` : '';
    const synthetic = entry.synthetic ? ' · SYNTHETIC — not an observation' : '';
    const when = entry.investigation_timestamp
      ? historicalTimestamp(entry.investigation_timestamp, 'at')
      : entry.first_seen_at
        ? historicalTimestamp(entry.first_seen_at, 'first-seen')
        : historicalTimestamp(entry.last_seen_at, 'last-seen');
    return {
      label: `#${rank + 1} Investigation ${when}`,
      value: [
        observation,
        `availability ${availability}${availabilityNote}`,
        historicalTimestamp(entry.first_seen_at, 'PROTEUS first-seen'),
        historicalTimestamp(entry.last_seen_at, 'PROTEUS last-seen'),
        historicalTimestamp(entry.source_reported_at, 'source-reported'),
        `source ${source}`,
        `provenance ${provenance}`,
      ].join(' · ') + status + uncertainty + synthetic,
    };
  });
  return [{ key: 'historical_timeline', label: 'Evidence timeline', rows }];
}

export function buildChangeSummary(finding: FindingDto): IntelligenceCategory[] {
  const changes = historicalIntelligence(finding)?.change_summary ?? [];
  const rows: IntelligenceRow[] = changes.length
    ? changes.map((change, index) => {
        const outcome = formatChangeOutcome(change.outcome);
        const uncertainty = historicalValue(change.uncertainty) === NOT_COLLECTED
          ? ' · uncertainty: none stated'
          : ` · uncertainty: ${historicalValue(change.uncertainty)}`;
        const reason = change.reason ? ` · reason: ${change.reason}` : '';
        const sources = change.sources?.length
          ? historicalValue(change.sources)
          : `${historicalValue(change.previous_source)} → ${historicalValue(change.current_source)}`;
        const source = change.source ? ` · source: ${change.source}` : '';
        return {
          label: `${index + 1}. ${historicalValue(change.field)} — ${outcome}`,
          value: [
            historicalValue(change.previous_value),
            historicalValue(change.current_value),
          ].join(' → ') +
            ` · timestamps ${historicalValue(change.previous_timestamp ?? change.previous_at)} → ${historicalValue(change.current_timestamp ?? change.current_at)}` +
            ` · sources ${sources}` +
            source + reason + uncertainty,
        };
      })
    : [{ label: 'Change summary', value: `${NOT_COLLECTED} (no stored comparison available)` }];
  const status = historicalIntelligence(finding)?.status;
  if (status) {
    rows.unshift({
      label: 'Comparison status',
      value: historicalStatus(status, historicalIntelligence(finding)?.reason),
    });
  }
  return [{ key: 'historical_change_summary', label: 'Change summary', rows }];
}

function screenshotRefRow(ref: HistoricalScreenshotRefDto | null | undefined, label: string): IntelligenceRow {
  if (!ref) return { label, value: `${NOT_COLLECTED} (no screenshot reference supplied)` };
  const parts = [
    `reference ${opaqueReferenceId(ref.reference_id)}`,
    historicalTimestamp(ref.captured_at, 'captured'),
    `status ${historicalValue(ref.status)}${isHistoricalUnavailable(ref.status) ? ' (no result collected; not a removal)' : ''}`,
  ];
  if (ref.expires_at) parts.push(historicalTimestamp(ref.expires_at, 'expires'));
  if (ref.sha256) parts.push(`sha256 ${ref.sha256}`);
  if (ref.reason) parts.push(`reason: ${ref.reason}`);
  return { label, value: parts.join(' · ') };
}

export function buildVisualHistory(finding: FindingDto): IntelligenceCategory[] {
  const history: VisualHistoryDto | null = historicalIntelligence(finding)?.visual_history ?? null;
  if (!history) {
    return [{
      key: 'historical_visual_history',
      label: 'Visual history',
      rows: [{ label: 'Evidence status', value: `${NOT_COLLECTED} (backend supplied no visual history)` }],
    }];
  }
  const previousAvailable = history.previous?.status === 'AVAILABLE';
  const currentAvailable = history.current?.status === 'AVAILABLE';
  const comparable = previousAvailable && currentAvailable && history.comparable !== false;
  const differences = comparable && history.comparable_differences?.length
    ? history.comparable_differences.join('; ')
    : `${NOT_COLLECTED} (comparison requires two AVAILABLE captures; descriptive differences only, not a threat probability)`;
  const profile = history.reference_profile;
  const availability = [
    `previous ${historicalValue(history.previous?.status)}`,
    `current ${historicalValue(history.current?.status)}`,
  ].join(' · ');
  const rows: IntelligenceRow[] = [
    { label: 'Evidence status', value: historicalStatus(history.status, history.reason) },
    screenshotRefRow(history.previous, 'Previous screenshot reference'),
    screenshotRefRow(history.current, 'Current screenshot reference'),
    {
      label: 'Reference profile version',
      value: profile
        ? `${opaqueReferenceId(profile.reference_id)} · version ${historicalValue(profile.version)} (${historicalValue(profile.brand)})`
        : `${NOT_COLLECTED} (no registered reference profile selected)`,
    },
    { label: 'Comparable visual differences', value: differences },
    { label: 'Availability / expiry', value: `${availability}${history.reason ? ` · reason: ${history.reason}` : ''}` },
  ];
  return [{ key: 'historical_visual_history', label: 'Visual history', rows }];
}

export function buildReferenceManagement(finding: FindingDto): IntelligenceCategory[] {
  const management = historicalIntelligence(finding)?.reference_management ?? null;
  if (!management) {
    return [{
      key: 'historical_reference_management',
      label: 'Reference management',
      rows: [{ label: 'Active profile', value: `${NOT_COLLECTED} (backend supplied no reference management data)` }],
    }];
  }
  const profile = management.active_profile;
  const versions = (management.available_versions ?? []).map((version) => {
    const details = [
      `version ${historicalValue(version.version)}`,
      `created ${historicalValue(version.created_at)}`,
      `source ${historicalValue(version.source)}`,
      `permission ${historicalValue(version.permission)}`,
      `asset hash ${historicalValue(version.asset_hash)}`,
      version.approved ? 'approved' : 'approval not recorded',
    ];
    return details.join(' · ');
  });
  const asset = management.approved_asset;
  const approved = asset
    ? [
        `asset ${opaqueReferenceId(asset.asset_id)}`,
        `sha256 ${historicalValue(asset.sha256)}`,
        `approved ${historicalValue(asset.approved_at)}`,
        `approver ${historicalValue(asset.approved_by)}`,
        `licence ${historicalValue(asset.license_ref)}`,
        `permission ${historicalValue(asset.permission)}`,
      ].join(' · ')
    : `${NOT_COLLECTED} (no approved asset metadata supplied)`;
  const rows: IntelligenceRow[] = [
    {
      label: 'Active profile',
      value: profile
        ? `${opaqueReferenceId(profile.reference_id)} · version ${historicalValue(profile.version)} (${historicalValue(profile.brand)})`
        : `${NOT_COLLECTED} (no active profile selected)`,
    },
    {
      label: 'Available versions',
      value: versions.length ? versions.join('; ') : `${NOT_COLLECTED} (no other versions available)`,
    },
    { label: 'Approved asset metadata', value: approved },
    { label: 'Selection basis', value: historicalValue(management.selection_basis) },
    { label: 'Status', value: historicalStatus(management.status, management.reason) },
  ];
  return [{ key: 'historical_reference_management', label: 'Reference management', rows }];
}

/** Four separated, read-only groups for the Historical tab and AI panel. */
export function buildHistoricalIntelligence(finding: FindingDto): IntelligenceCategory[] {
  return [
    ...buildHistoricalTimeline(finding),
    ...buildChangeSummary(finding),
    ...buildVisualHistory(finding),
    ...buildReferenceManagement(finding),
  ];
}

// --- DIE-10: shadow-only unified assessment -------------------------------
// Additive read-only presentation of the backend `UnifiedAssessmentEnvelope`.
// Every field is optional and missing values stay explicitly UNAVAILABLE; no
// row feeds the legacy score, tier or takedown decision, and no value is
// described as a detection verdict.

export const DIE10_SHADOW_LABEL = 'SHADOW / EXPERIMENTAL — UNCALIBRATED';
export const DIE10_ASSESSMENT_SCOPE_NOTE =
  'DIE-10 unified assessment is a read-only shadow experiment. Values are provisional labels and triage hints, not detection verdicts or measured outcomes. Independent labels are unavailable, so calibration is not established. The legacy score, tier and takedown rules are unchanged.';
export const DIE10_UNAVAILABLE = 'UNAVAILABLE — no value supplied by the backend';

const DIE10_UNCALIBRATED_CLAIM =
  /(\b\d+(?:\.\d+)?\s*%|\b\d+(?:\.\d+)?\s*\/\s*100\b)[\s\S]{0,80}\b(probab\w*|likelihood|certaint\w*|phish\w*|fraud\w*|compromis\w*)/i;
const DIE10_WITHHELD = 'WITHHELD — uncalibrated numeric claim cannot be shown as a detection verdict';

/** Backend prose must not turn an uncalibrated number into a verdict claim. */
export function presentAssessmentValue(value: Die10ShadowValue | undefined): string {
  if (value === null || value === undefined || value === '') return DIE10_UNAVAILABLE;
  if (typeof value === 'number') return 'WITHHELD — uncalibrated numeric value';
  if (Array.isArray(value)) {
    return value.length
      ? value.slice(0, 8).map((item) => presentAssessmentValue(item as Die10ShadowValue)).join(' · ')
      : DIE10_UNAVAILABLE;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value).slice(0, 8)
      .map(([key, item]) => `${key}: ${presentAssessmentValue(item as Die10ShadowValue)}`);
    return entries.length ? entries.join(' · ') : DIE10_UNAVAILABLE;
  }
  const text = String(value);
  return DIE10_UNCALIBRATED_CLAIM.test(text) ? DIE10_WITHHELD : text;
}

export function unifiedAssessment(finding: FindingDto): Die10AssessmentDto | null {
  const candidate = finding.unified_assessment;
  return candidate && typeof candidate === 'object' ? candidate : null;
}

/** The backend enforces SHADOW_EXPERIMENTAL; anything else stays shadow-labelled. */
export function isShadowAssessment(assessment: Die10AssessmentDto | null): boolean {
  if (!assessment) return true;
  const enforcement = String(assessment.enforcement ?? '').trim().toUpperCase();
  return enforcement !== 'ACTIVE' || String(assessment.status ?? '').toUpperCase() !== 'AVAILABLE';
}

function die10List(values: string[] | undefined): string {
  return values?.length
    ? values.slice(0, 8).map((item) => presentAssessmentValue(item)).join(' · ')
    : DIE10_UNAVAILABLE;
}

function die10IdList(values: string[] | undefined, prefix: string): string {
  return values?.length
    ? values.slice(0, 8).map((id) => `${prefix} ${presentAssessmentValue(id)}`).join(' · ')
    : `${DIE10_UNAVAILABLE} (no ids supplied)`;
}

export function die10EvidenceExplanation(finding: FindingDto): IntelligenceRow[] {
  const assessment = unifiedAssessment(finding);
  const contradictions = assessment?.contradictions ?? [];
  const conflicting = die10IdList(assessment?.contradictory_evidence, 'Observation');
  return [
    { label: 'Supporting evidence', value: die10IdList(assessment?.supporting_evidence, 'Observation') },
    {
      label: 'Conflicting evidence',
      value: contradictions.length
        ? `${conflicting} · contradictions: ${die10List(contradictions)}`
        : conflicting,
    },
    {
      label: 'Unavailable evidence',
      value: `Missing — no result collected; not a clean result. ${die10IdList(assessment?.missing_evidence, 'Observation')}`,
    },
    {
      label: 'Excluded evidence',
      value: `Excluded from this assessment. ${die10IdList(assessment?.excluded_evidence, 'Observation')}`,
    },
    { label: 'Eligible evidence', value: die10IdList(assessment?.eligible_evidence, 'Observation') },
    { label: 'Explanation (shadow)', value: presentAssessmentValue(assessment?.explanation) },
  ];
}

function die10ProvenanceRows(finding: FindingDto): IntelligenceRow[] {
  const assessment = unifiedAssessment(finding);
  const disagreements = assessment?.disagreements ?? [];
  return [
    { label: 'Status', value: presentAssessmentValue(assessment?.status) },
    { label: 'Reason', value: presentAssessmentValue(assessment?.reason) },
    { label: 'Enforcement', value: presentAssessmentValue(assessment?.enforcement) },
    { label: 'Policy version', value: presentAssessmentValue(assessment?.policy_version) },
    {
      label: 'Evaluated at',
      value: assessment?.evaluated_at
        ? formatTimestamp(assessment.evaluated_at)
        : `${DIE10_UNAVAILABLE} (current envelope omits a timestamp)`,
    },
    {
      label: 'Calibration status',
      value: presentAssessmentValue(assessment?.calibration_status ?? 'UNCALIBRATED — no independent labels'),
    },
    { label: 'Assessment ID', value: presentAssessmentValue(assessment?.assessment_id) },
    { label: 'Rule IDs', value: die10List(assessment?.rule_ids) },
    { label: 'Restrictions', value: die10List(assessment?.restrictions) },
    {
      label: 'Shadow / legacy disagreements',
      value: disagreements.length
        ? disagreements.slice(0, 4)
          .map((item) => `${item.kind ?? 'unclassified'}: ${item.reason ?? 'no reason recorded'}`)
          .join(' · ')
        : 'None recorded',
    },
    {
      label: 'Calibration note',
      value: 'No independent threat labels are available; precision and recall remain UNKNOWN.',
    },
  ];
}

/** Seven concise, separated shadow sections in a fixed analyst-facing order. */
export function buildUnifiedAssessment(finding: FindingDto): IntelligenceCategory[] {
  const assessment = unifiedAssessment(finding);
  return [
    {
      key: 'die10_brand_relevance',
      label: 'Brand relevance',
      rows: [
        { label: 'Relevance (shadow)', value: presentAssessmentValue(assessment?.brand_relevance) },
        { label: 'Lexical similarity (existing field)', value: describeLexicalSimilarity(finding) },
        {
          label: 'Interpretation',
          value: 'Brand association / lexical resemblance only; supporting context, not an ownership or detection claim.',
        },
      ],
    },
    {
      key: 'die10_threat_assessment',
      label: 'Threat assessment',
      rows: [
        { label: 'Concern (shadow)', value: presentAssessmentValue(assessment?.threat_assessment) },
        {
          label: 'Existing production classification',
          value: `${formatPrimaryTier(finding)} · ${isLegacyAssessment(finding) ? 'legacy heuristic (compatibility)' : 'evidence-aware'}`,
        },
        {
          label: 'Scope',
          value: 'Shadow concern label never overrides the production score, tier or takedown decision.',
        },
      ],
    },
    {
      key: 'die10_evidence_confidence',
      label: 'Evidence confidence',
      rows: [
        { label: 'Confidence (shadow)', value: presentAssessmentValue(assessment?.evidence_confidence) },
        {
          label: 'Interpretation',
          value: 'Descriptor of coverage and corroboration, not a verdict.',
        },
      ],
    },
    {
      key: 'die10_investigation_priority',
      label: 'Investigation priority',
      rows: [
        { label: 'Priority (shadow)', value: presentAssessmentValue(assessment?.investigation_priority) },
        { label: 'Next actions (shadow)', value: die10List(assessment?.next_actions) },
        {
          label: 'Use',
          value: 'Triage ordering hint only; does not change the production tier or initiate takedown.',
        },
      ],
    },
    {
      key: 'die10_ownership_context',
      label: 'Ownership context',
      rows: [
        { label: 'Ownership state (shadow)', value: presentAssessmentValue(assessment?.ownership_state) },
        { label: 'Potential impacts (shadow)', value: die10List(assessment?.potential_impacts) },
        {
          label: 'Authority note',
          value: 'Only verified ownership or explicit authorization is authoritative. Lexical, registration, TLS and visual resemblance never establish ownership; conflicted, expired or revoked context is not a clean result.',
        },
      ],
    },
    {
      key: 'die10_evidence_explanation',
      label: 'Evidence explanation',
      rows: die10EvidenceExplanation(finding),
    },
    {
      key: 'die10_provenance',
      label: 'Assessment provenance',
      rows: die10ProvenanceRows(finding),
    },
  ];
}

// --- DIE-11: bounded relationship investigation workspace ----------------
// Additive and read-only. Relationships are shared-resource associations, not
// common control, ownership or attribution. Every value is a descriptive
// category; uncalibrated numeric/verdict prose is withheld, unavailable data
// stays unavailable, and an unconfirmed cluster is never a verified operation.

export const DIE11_MAX_GRAPH_NODES = 12;

export const RELATIONSHIP_SCOPE_NOTE =
  'Relationships are observed shared-resource associations (IP, ASN, registrar, certificate, nameserver or stored cluster membership). Shared infrastructure does not establish common control, ownership or attribution. An unconfirmed cluster is not a verified coordinated operation, and no value here is a threat probability. Unavailable, stale and conflicting observations are never clean results.';
export const RELATIONSHIP_UNAVAILABLE = 'UNAVAILABLE — no relationship data supplied by the backend';
export const RELATIONSHIP_CLUSTER_UNCONFIRMED = 'UNCONFIRMED — shared-resource association only';
export const RELATIONSHIP_NONE_RECORDED = 'NONE RECORDED — not proof of complete coverage';
const RELATIONSHIP_WITHHELD = 'WITHHELD — uncalibrated numeric or verdict claim cannot be shown';

const RELATIONSHIP_UNCALIBRATED_CLAIM =
  /(?:\b\d+(?:\.\d+)?\s*%|\b\d+(?:\.\d+)?\s*\/\s*\d+)[\s\S]{0,80}\b(?:probab\w*|likelihood|chance|certaint\w*|confidence|malicious|compromis\w*)|\b(?:confirmed\s+malicious|common[- ]control\s+probab\w*|threat[- ]probab\w*|probab\w*\s+of\s+(?:phish\w*|fraud|compromis\w*)|camp[ai]ign)\b/i;

/** Backend prose must not turn an uncalibrated number into a verdict claim. */
export function presentRelationshipValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return RELATIONSHIP_UNAVAILABLE;
  if (typeof value === 'number') return RELATIONSHIP_WITHHELD;
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  if (Array.isArray(value)) {
    return value.length
      ? value.slice(0, 8).map((item) => presentRelationshipValue(item)).join(' · ')
      : RELATIONSHIP_NONE_RECORDED;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).slice(0, 8)
      .map(([key, item]) => `${key}: ${presentRelationshipValue(item)}`);
    return entries.length ? entries.join(' · ') : RELATIONSHIP_UNAVAILABLE;
  }
  const text = String(value);
  return RELATIONSHIP_UNCALIBRATED_CLAIM.test(text) ? RELATIONSHIP_WITHHELD : text;
}

const RELATIONSHIP_CATEGORY_LABELS: Record<string, string> = {
  SHARED_IP: 'Shared IP address',
  SHARED_HISTORICAL_IP: 'Shared historical IP',
  SHARED_ASN: 'Shared network (ASN)',
  SHARED_REGISTRAR: 'Shared registrar',
  SHARED_CERTIFICATE: 'Shared TLS certificate',
  SHARED_NAMESERVER: 'Shared nameserver',
  CLUSTER_MEMBERSHIP: 'Stored cluster membership',
  UNCLASSIFIED: 'Unclassified relationship',
};

export function formatRelationshipCategory(category: string | null | undefined): string {
  const key = String(category ?? '').trim().toUpperCase();
  return RELATIONSHIP_CATEGORY_LABELS[key] ?? `Unclassified (${presentRelationshipValue(category)})`;
}

export function formatObservedWindow(first: string | null, last: string | null): string {
  return `First observed ${first ? formatTimestamp(first) : NOT_COLLECTED} · Last observed ${last ? formatTimestamp(last) : NOT_COLLECTED}`;
}

export function describeEvidenceAvailability(available: boolean | null | undefined): string {
  if (available === true) return 'Evidence available (permitted references only)';
  if (available === false) return 'Unavailable — no result collected, not a clean result';
  return `${NOT_COLLECTED} (availability not recorded)`;
}

export function describeOwnershipContext(context: string | null | undefined): string {
  if (!context) return 'UNKNOWN — ownership not established';
  return `${presentRelationshipValue(context)} (context only, not proof of ownership)`;
}

const HUB_PATTERNS = [
  /\bcloudflare\b/i, /\bcloudfront\b/i, /\bamazon\b|\baws\b/i, /\bgoogle\b/i,
  /\bmicrosoft\b|\bazure\b/i, /\bakamai\b/i, /\bfastly\b/i, /\bdigicert\b/i,
  /\blet'?s encrypt\b/i, /\bsquarespace\b/i, /\bshopify\b/i, /\bwordpress\.com\b/i,
];

export function isCommonInfrastructureHub(
  entity: string | null | undefined,
  flagged?: boolean | null
): boolean {
  if (flagged === true) return true;
  const text = String(entity ?? '');
  return HUB_PATTERNS.some((pattern) => pattern.test(text));
}

interface RelationshipEvidenceLike {
  observation_id?: string;
  provider_id?: string;
  upstream_source?: string;
  evidence_type?: string;
  status?: string;
  provenance?: string | null;
  license_ref?: string | null;
  attribution?: string | null;
  data_use_restrictions?: string[] | null;
  observed_at?: string | null;
  synthetic?: boolean;
  collection_status?: string;
}

const AVAILABLE_EVIDENCE_STATUSES = ['available', 'observed', 'ok', 'success', 'current', 'eligible'];

/** Only collected, non-synthetic, display-permitted references may be opened. */
export function isRelationshipEvidencePermitted(
  observation: RelationshipEvidenceLike | null | undefined
): boolean {
  if (!observation) return false;
  if (observation.synthetic === true) return false;
  if (!AVAILABLE_EVIDENCE_STATUSES.includes(String(observation.status ?? '').trim().toLowerCase())) {
    return false;
  }
  if (String(observation.collection_status ?? '').toUpperCase() === NOT_COLLECTED) return false;
  const restrictions = (observation.data_use_restrictions ?? []).join(' ').toLowerCase();
  return !/no_customer_display|internal_only|withhold|do_not_display/.test(restrictions);
}

export interface RelationshipEvidenceRow {
  id: string;
  label: string;
  value: string;
  detail: string;
  permitted: boolean;
}

export function relationshipEvidenceRows(finding: FindingDto): RelationshipEvidenceRow[] {
  const observations = (finding.evidence_observations ?? []) as RelationshipEvidenceLike[];
  return observations.slice(0, DIE11_MAX_GRAPH_NODES).map((observation) => {
    const id = observation.observation_id ?? 'unidentified observation';
    const detail = [
      `provenance ${presentRelationshipValue(observation.provenance)}`,
      `provider ${presentRelationshipValue(observation.provider_id)}`,
      `upstream ${presentRelationshipValue(observation.upstream_source)}`,
      observation.license_ref ? `licence ${presentRelationshipValue(observation.license_ref)}` : '',
    ].filter(Boolean).join(' · ');
    const permitted = isRelationshipEvidencePermitted(observation);
    return {
      id,
      label: id,
      value: [
        presentRelationshipValue(observation.evidence_type),
        presentRelationshipValue(observation.status),
        observation.observed_at ? formatTimestamp(observation.observed_at) : NOT_COLLECTED,
      ].join(' · '),
      detail: permitted
        ? detail
        : 'WITHHELD — no collectable, display-permitted reference supplied',
      permitted,
    };
  });
}

function observationWindow(finding: FindingDto): { first: string | null; last: string | null } {
  const historical = finding.historical_intelligence?.timeline ?? [];
  const times = [
    ...finding.timeline.map((event) => event.time),
    ...historical.map((entry) => entry.first_seen_at ?? ''),
    ...historical.map((entry) => entry.last_seen_at ?? ''),
    finding.facts?.observed_at ?? '',
    finding.facts?.tls_observed_at ?? '',
  ].filter((value): value is string => Boolean(value)).sort();
  return { first: times[0] ?? null, last: times[times.length - 1] ?? null };
}

function sharedCategory(
  finding: FindingDto,
  other: FindingDto,
  clusters: ClusterDto[] | null | undefined
): string | null {
  const membersIn = (cluster: ClusterDto, domain: string): boolean =>
    (cluster.members ?? []).some((member) =>
      member.domain === domain || String(member) === domain);
  if ((clusters ?? []).some((cluster) =>
    membersIn(cluster, finding.domain) && membersIn(cluster, other.domain))) {
    return 'CLUSTER_MEMBERSHIP';
  }
  const ownIps = finding.facts?.a_records ?? [];
  if (ownIps.some((ip) => (other.facts?.a_records ?? []).includes(ip))) return 'SHARED_IP';
  const ownAsn = String(finding.facts?.asn_org ?? '').trim();
  if (ownAsn && ownAsn === String(other.facts?.asn_org ?? '').trim()) return 'SHARED_ASN';
  const ownRegistrar = String(finding.facts?.registrar ?? '').trim();
  if (ownRegistrar && ownRegistrar === String(other.facts?.registrar ?? '').trim()) {
    return 'SHARED_REGISTRAR';
  }
  const ownFingerprint = String(finding.facts?.tls_fingerprint ?? '').trim();
  if (ownFingerprint && ownFingerprint === String(other.facts?.tls_fingerprint ?? '').trim()) {
    return 'SHARED_CERTIFICATE';
  }
  if ((finding.facts?.ns_records ?? []).some((ns) => (other.facts?.ns_records ?? []).includes(ns))) {
    return 'SHARED_NAMESERVER';
  }
  if ((finding.facts?.past_ips ?? []).some((past) =>
    (other.facts?.a_records ?? []).includes(past.ip))) {
    return 'SHARED_HISTORICAL_IP';
  }
  return null;
}

function relatedEntity(finding: FindingDto, other: FindingDto, category: string): RelationshipEntityDto {
  const window = observationWindow(other);
  return {
    entity: other.domain,
    entity_type: 'domain',
    category,
    first_observed_at: window.first,
    last_observed_at: window.last,
    ownership_context: other.unified_assessment?.ownership_state ?? null,
    evidence_available: (other.evidence_observations?.length ?? 0) > 0 || (other.signals?.length ?? 0) > 0,
    evidence_ids: (other.evidence_observations ?? []).slice(0, 8).map((item) => item.observation_id),
    provenance: other.facts?.provider_source ?? other.facts?.source ?? null,
    is_common_infrastructure_hub: isCommonInfrastructureHub(other.domain) ||
      isCommonInfrastructureHub(other.facts?.asn_org),
    temporal_state: 'CURRENT',
    synthetic: other.status === 'FIXTURE',
  };
}

function stableClusterId(cluster: ClusterDto): string {
  let hash = 5381;
  const basis = `${cluster.ip}|${cluster.asn}|${cluster.org}`;
  for (let index = 0; index < basis.length; index += 1) {
    hash = ((hash << 5) + hash + basis.charCodeAt(index)) | 0;
  }
  return `cl-${(hash >>> 0).toString(16).padStart(8, '0')}`;
}

function categoricalStrength(value: unknown): string {
  const text = String(value ?? '').trim().toUpperCase();
  if (!text) return RELATIONSHIP_UNAVAILABLE;
  if (/^(STRONG|MODERATE|WEAK|UNDETERMINED)$/.test(text)) return text;
  return `UNDETERMINED — ${presentRelationshipValue(text)}`;
}

function buildCluster(
  finding: FindingDto,
  backend: RelationshipIntelligenceDto | null,
  clusters: ClusterDto[] | null | undefined
): InvestigationClusterDto {
  if (backend?.cluster) {
    const cluster = backend.cluster;
    return {
      cluster_id: presentRelationshipValue(cluster.cluster_id),
      category: presentRelationshipValue(cluster.category),
      membership: (cluster.membership ?? []).map((member) => presentRelationshipValue(member)),
      version_history: (cluster.version_history ?? []).map((version) => presentRelationshipValue(version)),
      relationship_strength: categoricalStrength(cluster.relationship_strength),
      uncertainty: cluster.uncertainty
        ? presentRelationshipValue(cluster.uncertainty)
        : 'No uncertainty statement supplied',
      status: cluster.status ? presentRelationshipValue(cluster.status) : RELATIONSHIP_CLUSTER_UNCONFIRMED,
    };
  }
  const ip = finding.facts?.a_records?.[0] ?? '';
  const matched = (clusters ?? []).find((cluster) =>
    (cluster.members ?? []).some((member) =>
      member.domain === finding.domain || String(member) === finding.domain) ||
    (Boolean(ip) && (cluster.ips ?? []).includes(ip)) ||
    (Boolean(finding.facts?.asn) && cluster.asn === finding.facts?.asn)
  );
  if (!matched) {
    return {
      cluster_id: RELATIONSHIP_UNAVAILABLE,
      category: RELATIONSHIP_UNAVAILABLE,
      membership: [],
      version_history: [],
      relationship_strength: RELATIONSHIP_UNAVAILABLE,
      uncertainty: 'No investigation cluster supplied for this entity',
      status: RELATIONSHIP_CLUSTER_UNCONFIRMED,
    };
  }
  return {
    cluster_id: matched.cluster_id ?? stableClusterId(matched),
    category: presentRelationshipValue(matched.relationship_category ?? matched.relationship_level ?? 'UNCLASSIFIED'),
    membership: (matched.members ?? []).map((member) => member.domain ?? String(member)),
    version_history: (matched.assessment_versions ?? []).map((version) => presentRelationshipValue(version)),
    relationship_strength: categoricalStrength(matched.cohesion?.level ?? matched.relationship_level),
    uncertainty: matched.caveat
      ? presentRelationshipValue(matched.caveat)
      : 'No uncertainty statement supplied by the backend',
    status: RELATIONSHIP_CLUSTER_UNCONFIRMED,
  };
}

export function buildRelationshipExplanation(
  finding: FindingDto,
  backend: RelationshipExplanationDto | null | undefined,
  entities: RelationshipEntityDto[]
): RelationshipExplanationDto {
  const observations = (finding.evidence_observations ?? []) as RelationshipEvidenceLike[];
  const support = backend?.supporting_observations ??
    observations.map((item) => `${item.observation_id ?? 'unidentified'} · ${item.provider_id ?? 'provider not supplied'} · ${item.evidence_type ?? 'type not supplied'} (${item.status ?? 'status not supplied'})`);
  const provenance = backend?.provenance ??
    observations.map((item) => `${item.provider_id ?? 'provider not supplied'}: ${item.upstream_source ?? 'upstream not supplied'} · ${item.provenance ?? 'provenance not supplied'}${item.license_ref ? ` · licence ${item.license_ref}` : ''}`);
  const limitations = backend?.shared_resource_limitations ?? [
    'Shared IP, ASN, registrar, certificate or nameserver values can reflect common hosting or infrastructure providers; they do not establish common control or ownership.',
    ...(finding.threat_assessment?.explanation?.shared_upstream ?? []).map((item) =>
      `Shared upstream: ${presentRelationshipValue(item)}`),
  ];
  const correlationGroups = backend?.correlation_groups ??
    (finding.unified_assessment?.correlation_groups ?? []).map((item) => presentRelationshipValue(item));
  const contradictions = backend?.contradictions ?? [
    ...(finding.evidence_correlation?.contradictions ?? []).map((item) =>
      `${item.kind}: ${item.dimension} — ${presentRelationshipValue(item.reason)}`),
    ...(finding.threat_assessment?.explanation?.contradictions ?? []).map((item) => presentRelationshipValue(item)),
  ];
  const missing = backend?.missing_evidence ?? [
    ...(finding.confidence_missing ?? []).map((item) =>
      `Missing — no result collected; not a clean result. ${presentRelationshipValue(item)}`),
    ...(finding.unified_assessment?.missing_evidence ?? []).map((item) =>
      `Missing — no result collected; not a clean result. ${presentRelationshipValue(item)}`),
  ];
  const text = backend?.explanation ??
    (entities.length
      ? 'Associations are derived from shared infrastructure or stored cluster membership in this scan only.'
      : RELATIONSHIP_UNAVAILABLE);
  const list = (values: string[] | null | undefined): string[] =>
    values?.length
      ? values.slice(0, 8).map((value) => presentRelationshipValue(value))
      : [RELATIONSHIP_NONE_RECORDED];
  return {
    supporting_observations: list(support),
    provenance: list(provenance),
    shared_resource_limitations: list(limitations),
    correlation_groups: list(correlationGroups),
    contradictions: list(contradictions),
    missing_evidence: list(missing),
    explanation: presentRelationshipValue(text),
    status: presentRelationshipValue(backend?.status ?? 'DERIVED FROM EXISTING SCAN DATA'),
    reason: presentRelationshipValue(backend?.reason ?? 'No backend relationship envelope supplied'),
  };
}

export interface RelationshipWorkspace {
  canonical: string;
  related: RelationshipEntityDto[];
  explanation: RelationshipExplanationDto;
  cluster: InvestigationClusterDto;
  graph: RelationshipGraphDto;
  categories: string[];
  status: string;
}

/** Bounded (<= 12 nodes) workspace; backend data wins, otherwise scan data is derived. */
export function buildRelationshipWorkspace(
  finding: FindingDto,
  findings: FindingDto[] = [],
  clusters: ClusterDto[] = []
): RelationshipWorkspace {
  const backend = finding.relationship_intelligence ?? null;
  const canonical = backend?.canonical_entity ?? finding.domain;
  const supplied = (backend?.related_entities ?? []).slice(0, DIE11_MAX_GRAPH_NODES);
  const derived: RelationshipEntityDto[] = [];
  if (!supplied.length) {
    for (const other of findings) {
      if (other.domain === finding.domain || other.domain === canonical) continue;
      const category = sharedCategory(finding, other, clusters);
      // Historical-only overlap gets its own explicitly labelled node below.
      if (!category || category === 'SHARED_HISTORICAL_IP') continue;
      derived.push(relatedEntity(finding, other, category));
      if (derived.length >= DIE11_MAX_GRAPH_NODES) break;
    }
    // Historical overlap is a separate, explicitly labelled node so the
    // current/historical toggle never silently promotes an old observation.
    for (const past of (finding.facts?.past_ips ?? []).slice(0, DIE11_MAX_GRAPH_NODES - derived.length)) {
      for (const other of findings) {
        if (other.domain === finding.domain || !(other.facts?.a_records ?? []).includes(past.ip)) continue;
        derived.push({
          entity: `${other.domain} (historical IP)`,
          entity_type: 'domain',
          category: 'SHARED_HISTORICAL_IP',
          first_observed_at: past.seen ?? null,
          last_observed_at: past.seen ?? null,
          ownership_context: other.unified_assessment?.ownership_state ?? null,
          evidence_available: false,
          evidence_ids: [],
          provenance: other.facts?.provider_source ?? other.facts?.source ?? null,
          is_common_infrastructure_hub: isCommonInfrastructureHub(other.facts?.asn_org),
          temporal_state: 'HISTORICAL',
          synthetic: other.status === 'FIXTURE',
        });
        if (derived.length >= DIE11_MAX_GRAPH_NODES) break;
      }
      if (derived.length >= DIE11_MAX_GRAPH_NODES) break;
    }
  }
  const related = (supplied.length ? supplied : derived).map((entity) => ({
    ...entity,
    category: presentRelationshipValue(entity.category),
    ownership_context: entity.ownership_context
      ? presentRelationshipValue(entity.ownership_context)
      : null,
    provenance: entity.provenance ? presentRelationshipValue(entity.provenance) : null,
  }));
  const graph: RelationshipGraphDto = backend?.graph?.nodes?.length
    ? {
        canonical_entity: backend.graph.canonical_entity ?? canonical,
        nodes: (backend.graph.nodes ?? []).slice(0, DIE11_MAX_GRAPH_NODES),
        edges: (backend.graph.edges ?? []).slice(0, DIE11_MAX_GRAPH_NODES * 2),
        status: presentRelationshipValue(backend.graph.status ?? 'AVAILABLE'),
        reason: presentRelationshipValue(backend.graph.reason ?? 'Backend relationship graph supplied'),
      }
    : {
        canonical_entity: canonical,
        nodes: related,
        edges: related.map((entity) => ({
          from: canonical,
          to: entity.entity,
          category: entity.category,
          temporal_state: entity.temporal_state ?? 'CURRENT',
          evidence_available: entity.evidence_available ?? false,
          provenance: entity.provenance ?? null,
        })),
        status: presentRelationshipValue('DERIVED FROM EXISTING SCAN DATA'),
        reason: presentRelationshipValue(
          related.length
            ? 'Shared infrastructure / stored cluster membership in this scan only'
            : 'No related entities supplied or derivable'
        ),
      };
  return {
    canonical,
    related,
    explanation: buildRelationshipExplanation(finding, backend?.explanation, related),
    cluster: buildCluster(finding, backend, clusters),
    graph,
    categories: [...new Set(related.map((entity) => entity.category))].sort(),
    status: presentRelationshipValue(backend?.status ?? (related.length ? 'AVAILABLE (DERIVED)' : RELATIONSHIP_UNAVAILABLE)),
  };
}

export interface RelationshipGraphFilter {
  categories?: string[] | null;
  hideCommonHubs?: boolean;
  temporalState?: string;
}

/** All filtering is pure and bounded so the graph and the table share one state. */
export function filterRelationshipGraph(
  graph: RelationshipGraphDto,
  filter: RelationshipGraphFilter
): RelationshipGraphDto {
  const categories = filter.categories;
  const allowed = (category: string): boolean =>
    !categories || categories.length === 0 || categories.includes(category);
  const temporal = filter.temporalState ?? 'CURRENT';
  const nodes = (graph.nodes ?? []).filter((node) => {
    if (!allowed(node.category)) return false;
    if ((node.temporal_state ?? 'CURRENT') !== temporal) return false;
    if (filter.hideCommonHubs && isCommonInfrastructureHub(node.entity, node.is_common_infrastructure_hub)) {
      return false;
    }
    return true;
  });
  const names = new Set(nodes.map((node) => node.entity));
  names.add(graph.canonical_entity);
  const edges = (graph.edges ?? []).filter((edge) =>
    allowed(edge.category) &&
    (edge.temporal_state ?? 'CURRENT') === temporal &&
    names.has(edge.from) && names.has(edge.to)
  );
  return { ...graph, nodes, edges };
}

export function edgesForEntity(graph: RelationshipGraphDto, entity: string): RelationshipEdgeDto[] {
  return (graph.edges ?? []).filter((edge) => edge.from === entity || edge.to === entity);
}

export interface RelationshipGraphLayoutNode extends RelationshipEntityDto {
  x: number;
  y: number;
}

export interface RelationshipGraphLayoutEdge {
  edge: RelationshipEdgeDto;
  fromX: number;
  fromY: number;
  toX: number;
  toY: number;
}

/** Deterministic radial layout on a 360x260 viewBox; no physics or animation. */
export function layoutRelationshipGraph(graph: RelationshipGraphDto): {
  nodes: RelationshipGraphLayoutNode[];
  edges: RelationshipGraphLayoutEdge[];
} {
  const centre = { x: 180, y: 130 };
  const positions = new Map<string, { x: number; y: number }>();
  positions.set(graph.canonical_entity, centre);
  const others = (graph.nodes ?? []).slice(0, DIE11_MAX_GRAPH_NODES);
  others.forEach((node, index) => {
    const angle = -Math.PI / 2 + (index * 2 * Math.PI) / Math.max(1, others.length);
    positions.set(node.entity, {
      x: Math.round(centre.x + 120 * Math.cos(angle)),
      y: Math.round(centre.y + 88 * Math.sin(angle)),
    });
  });
  const nodes = others.map((node) => ({ ...node, ...(positions.get(node.entity) ?? centre) }));
  const edges = (graph.edges ?? []).slice(0, DIE11_MAX_GRAPH_NODES * 2).flatMap((edge) => {
    const from = positions.get(edge.from);
    const to = positions.get(edge.to);
    if (!from || !to) return [];
    return [{ edge, fromX: from.x, fromY: from.y, toX: to.x, toY: to.y }];
  });
  return { nodes, edges };
}

// --- DIE-12: controlled monitoring dashboard and alert inbox --------------
// Additive and read-only. The global control always wins over a per-watch
// flag, an uncalibrated numeric claim is never a detection verdict, and a
// collapsed alert group is displayed once with its occurrence count.

export const MONITORING_SCOPE_NOTE =
  'Monitoring covers only approved, in-scope entities. Internet-wide brand discovery is NOT claimed and remains gated. Similarity, scores and triage labels are method outputs, not threat probabilities or detection verdicts.';
export const MONITORING_UNAVAILABLE = 'UNAVAILABLE — no value supplied by the backend';
export const MONITORING_WITHHELD =
  'WITHHELD — uncalibrated numeric or probability claim cannot be shown as a detection verdict';
export const MONITORING_NOT_APPROVED =
  'NOT APPROVED — no approved scope recorded; no monitoring is claimed for this entity';
export const MONITORING_ENDPOINTS = {
  overview: '/api/monitoring/overview',
  health: '/api/monitoring/health',
  alerts: '/api/monitoring/alerts',
  jobs: '/api/monitoring/jobs',
  history: '/api/monitoring/history',
  watchlist: '/api/monitoring/watchlists',
  watch: (id: string) => `/api/monitoring/watchlists/${encodeURIComponent(id)}`,
  pause: (id: string) => `${MONITORING_ENDPOINTS.watch(id)}/pause`,
  resume: (id: string) => `${MONITORING_ENDPOINTS.watch(id)}/resume`,
  acknowledge: (id: string) =>
    `/api/monitoring/alerts/${encodeURIComponent(id)}/acknowledge`,
};

const MONITORING_UNCALIBRATED_CLAIM =
  /(?:\b\d+(?:\.\d+)?\s*%|\b\d+(?:\.\d+)?\s*\/\s*\d+)[\s\S]{0,80}\b(?:probab\w*|likelihood|chance|certaint\w*|confidence|malicious|phish\w*|fraud|compromis\w*)|\b(?:threat[- ]probab\w*|probab\w*\s+of\s+(?:phish\w*|fraud|compromis\w*)|confirmed\s+malicious)\b/i;

/** Prose supplied by a backend must not become an uncalibrated verdict. */
export function presentMonitoringText(value: unknown): string {
  if (value === null || value === undefined || value === '') return MONITORING_UNAVAILABLE;
  if (Array.isArray(value)) {
    return value.length
      ? value.slice(0, 8).map((item) => presentMonitoringText(item)).join(' · ')
      : MONITORING_UNAVAILABLE;
  }
  if (typeof value === 'object') {
    return Object.entries(value as Record<string, unknown>)
      .slice(0, 8)
      .map(([key, item]) => `${key}: ${presentMonitoringText(item)}`)
      .join(' · ') || MONITORING_UNAVAILABLE;
  }
  const text = String(value);
  return MONITORING_UNCALIBRATED_CLAIM.test(text) ? MONITORING_WITHHELD : text;
}

export type MonitoringActivation = 'ENABLED' | 'DISABLED' | 'PAUSED' | 'UNAVAILABLE';
export type WatchedEntityState = 'ACTIVE' | 'PAUSED' | 'DISABLED' | 'UNAVAILABLE';
export type MonitoringAlertKind = 'security' | 'operational' | 'unclassified';
export type MonitoringAlertState = 'new' | 'acknowledged' | 'resolved';

function monitoringBoolean(value: boolean | null | undefined): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

/** A disabled or unavailable global control can never be rendered as active. */
export function monitoringActivation(
  envelope: MonitoringEnvelopeDto | null | undefined
): MonitoringActivation {
  const activation: MonitoringActivationDto | null = envelope?.activation ?? null;
  if (
    !activation &&
    !envelope?.status &&
    envelope?.automatic_execution_enabled === undefined &&
    envelope?.available === undefined
  ) {
    return 'UNAVAILABLE';
  }
  const status = String(activation?.status ?? envelope?.status ?? '').trim().toUpperCase();
  const flagged = monitoringBoolean(activation?.globally_enabled)
    ?? monitoringBoolean(activation?.enabled)
    ?? monitoringBoolean(envelope?.global_enabled)
    ?? monitoringBoolean(envelope?.automatic_execution_enabled);
  if (status === 'DISABLED' || flagged === false) return 'DISABLED';
  if (envelope?.available === false || status === 'UNAVAILABLE') return 'UNAVAILABLE';
  if (status === 'PAUSED') return 'PAUSED';
  if (status === 'ENABLED' || flagged === true) return 'ENABLED';
  return 'UNAVAILABLE';
}

export function formatMonitoringActivation(
  activation: MonitoringActivation,
  reason?: string | null
): string {
  const base =
    activation === 'ENABLED'
      ? 'ENABLED — approved scope only; no internet-wide discovery claimed'
      : activation === 'DISABLED'
        ? 'DISABLED — global monitoring control is off'
        : activation === 'PAUSED'
          ? 'PAUSED — no investigations scheduled while paused'
          : `${MONITORING_UNAVAILABLE} (global monitoring status)`;
  return reason ? `${base} · reason: ${presentMonitoringText(reason)}` : base;
}

/** The global envelope overrides any per-watch "enabled" flag. */
export function watchedEntityState(
  entity: WatchedEntityDto,
  activation: MonitoringActivation
): WatchedEntityState {
  if (activation === 'DISABLED') return 'DISABLED';
  if (activation === 'PAUSED') return 'PAUSED';
  if (activation === 'UNAVAILABLE') return 'UNAVAILABLE';
  const status = String(entity.status ?? entity.lifecycle ?? '').trim().toUpperCase();
  if (status === 'DISABLED' || entity.enabled === false) return 'DISABLED';
  if (status === 'PAUSED' || entity.paused === true) return 'PAUSED';
  if (status === 'ACTIVE' || entity.enabled === true) return 'ACTIVE';
  return 'UNAVAILABLE';
}

export function formatWatchedEntityState(
  state: WatchedEntityState,
  activation: MonitoringActivation
): string {
  if (activation === 'DISABLED') return 'Disabled — global monitoring control is off';
  if (activation === 'PAUSED') return 'Paused — no investigations scheduled';
  if (activation === 'UNAVAILABLE') return `${MONITORING_UNAVAILABLE} (global status)`;
  if (state === 'ACTIVE') return 'Enabled — approved scope only';
  if (state === 'PAUSED') return 'Paused — no investigations scheduled';
  if (state === 'DISABLED') return 'Disabled for this watch';
  return `${MONITORING_UNAVAILABLE} (watch status)`;
}

export function monitoredEntities(envelope: MonitoringEnvelopeDto | null | undefined): WatchedEntityDto[] {
  return (envelope?.entities ?? envelope?.watches ?? envelope?.watchlists ?? envelope?.items ?? []).filter(
    (entity): entity is WatchedEntityDto => Boolean(entity) && typeof entity === 'object'
  );
}

export function formatMonitoringInterval(minutes: number | null | undefined): string {
  if (typeof minutes !== 'number' || !Number.isFinite(minutes) || minutes <= 0) {
    return `${NOT_COLLECTED} (no valid interval supplied)`;
  }
  return `Every ${minutes} minutes`;
}

function monitoringTimestamp(value: string | null | undefined, label: string): string {
  return value ? `${label} ${formatTimestamp(value)}` : `${label} ${NOT_COLLECTED}`;
}

export function describeMonitoringScope(scope: MonitoringScopeDto | null | undefined): string {
  if (!scope) return `${MONITORING_UNAVAILABLE} (no scope supplied)`;
  const approved =
    scope.approved === true || String(scope.approval_status ?? '').trim().toUpperCase() === 'APPROVED';
  if (!approved) return MONITORING_NOT_APPROVED;
  const entries = [...(scope.domains ?? []), ...(scope.brands ?? [])].filter(Boolean);
  const details = [
    entries.length ? entries.join(', ') : 'no scope entries supplied',
    scope.scope_id ? `scope ${opaqueReferenceId(scope.scope_id)}` : '',
    scope.permission ? `permission ${presentMonitoringText(scope.permission)}` : '',
  ].filter(Boolean);
  return `Approved scope: ${details.join(' · ')}`;
}

/** Backend authorization state is the authority; UNKNOWN is never approval. */
export function describeMonitoringAuthorization(
  state: string | null | undefined,
  scope?: string | null
): string {
  const key = String(state ?? '').trim().toUpperCase();
  const scopeLabel = scope ? ` · scope ${presentMonitoringText(scope)}` : '';
  if (key === 'AUTHORIZED') return `Authorized${scopeLabel}`;
  if (key === 'PENDING') return `PENDING — authorization not recorded${scopeLabel}`;
  if (key === 'UNAUTHORIZED') return `UNAUTHORIZED — monitoring not permitted${scopeLabel}`;
  return `${MONITORING_NOT_APPROVED}${scopeLabel}`;
}

export function describeMonitoringReferenceProfile(
  profile: MonitoringReferenceProfileDto | null | undefined,
  fallbackId?: string | null
): string {
  if (!profile && fallbackId) {
    return `reference ${opaqueReferenceId(fallbackId)} · version ${NOT_COLLECTED} · brand ${NOT_COLLECTED} · approval not recorded`;
  }
  if (!profile) return `${NOT_COLLECTED} (no registered reference selected)`;
  const parts = [
    `reference ${opaqueReferenceId(profile.reference_id)}`,
    `version ${profile.version ?? NOT_COLLECTED}`,
    `brand ${profile.brand ?? NOT_COLLECTED}`,
    profile.approved === true ? 'approved' : 'approval not recorded',
    profile.status ? `status ${presentMonitoringText(profile.status)}` : '',
  ].filter(Boolean);
  return parts.join(' · ');
}

export function describeMonitoringCollectionOptions(
  options: MonitoringCollectionOptionsDto | null | undefined
): string {
  if (!options) return `${NOT_COLLECTED} (no collection options supplied)`;
  const labels: Array<[string, string]> = [
    ['dns', 'DNS'],
    ['registration', 'Registration'],
    ['website', 'Website'],
    ['visual', 'Visual'],
    ['behavioral', 'Behavioral'],
    ['threat_intel', 'Threat intelligence'],
  ];
  return labels
    .map(([key, label]) => {
      const value = options[key];
      return `${label} ${value === true ? 'on' : value === false ? 'off' : NOT_COLLECTED}`;
    })
    .join(' · ');
}

export function describeMonitoringResourceLimits(
  limits: MonitoringResourceLimitsDto | null | undefined
): string {
  if (!limits) return `${NOT_COLLECTED} (no resource limits supplied)`;
  const entries = Object.entries(limits)
    .filter(([, value]) => typeof value === 'number' && Number.isFinite(value))
    .slice(0, 8)
    .map(([key, value]) => `${key} ${String(value)}`);
  return entries.length ? entries.join(' · ') : `${NOT_COLLECTED} (no numeric limits supplied)`;
}

export interface MonitoringEntityRow {
  id: string;
  entity: string;
  state: string;
  interval: string;
  nextInvestigation: string;
  lastInvestigation: string;
  scope: string;
  profile: string;
  collection: string;
  limits: string;
}

export function buildMonitoringEntityRows(
  envelope: MonitoringEnvelopeDto | null | undefined
): MonitoringEntityRow[] {
  const activation = monitoringActivation(envelope);
  return monitoredEntities(envelope).map((entity, index) => {
    // Backend intervals are seconds; only the minutes label is analyst-facing.
    const minutes = entity.interval_minutes
      ?? (typeof entity.interval === 'number' && Number.isFinite(entity.interval)
        ? entity.interval / 60
        : null);
    return {
      id: entity.item_id ?? entity.watch_id ?? `watch-${index + 1}`,
      entity: presentMonitoringText(entity.entity ?? entity.brand),
      state: formatWatchedEntityState(watchedEntityState(entity, activation), activation),
      interval: formatMonitoringInterval(minutes),
      nextInvestigation: monitoringTimestamp(entity.next_investigation_at, 'Next investigation'),
      lastInvestigation: monitoringTimestamp(entity.last_investigation_at, 'Last investigation'),
      scope: entity.approved_scope
        ? describeMonitoringScope(entity.approved_scope)
        : entity.authorization_state
          ? describeMonitoringAuthorization(entity.authorization_state, entity.scope)
          : describeMonitoringScope(null),
      profile: describeMonitoringReferenceProfile(
        entity.reference_profile,
        entity.reference_profile_id
      ),
      collection: describeMonitoringCollectionOptions(entity.collection_options),
      limits: describeMonitoringResourceLimits(entity.resource_limits),
    };
  });
}

const MONITORING_OVERDUE_STATUSES = ['overdue', 'late', 'missed'];
const MONITORING_FAILED_STATUSES = ['failed', 'error', 'errored'];

export function formatMonitoringJobStatus(status: string | null | undefined): string {
  const key = String(status ?? '').trim().toLowerCase();
  if (MONITORING_OVERDUE_STATUSES.includes(key)) {
    return 'OVERDUE — scheduled time passed; no result collected';
  }
  if (MONITORING_FAILED_STATUSES.includes(key)) {
    return 'FAILED — no result collected; not a clean result';
  }
  if (!key) return MONITORING_UNAVAILABLE;
  return `Unclassified job status (${presentMonitoringText(status)})`;
}

export function isOverdueOrFailedJob(job: MonitoringJobDto): boolean {
  const key = String(job.status ?? '').trim().toLowerCase();
  return MONITORING_OVERDUE_STATUSES.includes(key) || MONITORING_FAILED_STATUSES.includes(key);
}

export interface MonitoringJobRow {
  id: string;
  entity: string;
  kind: string;
  status: string;
  due: string;
  error: string;
}

export function buildMonitoringJobRows(
  envelope: MonitoringEnvelopeDto | null | undefined
): MonitoringJobRow[] {
  const jobs = (envelope?.jobs ?? []).filter((job): job is MonitoringJobDto => Boolean(job));
  return jobs.map((job, index) => ({
    id: job.job_id ?? `job-${index + 1}`,
    entity: presentMonitoringText(job.entity ?? job.target ?? job.item_id ?? job.watch_id),
    kind: presentMonitoringText(job.kind ?? job.item_id),
    status: formatMonitoringJobStatus(job.status),
    due: monitoringTimestamp(job.due_at ?? job.next_due_at ?? job.updated_at, 'Due'),
    error: job.error ? presentMonitoringText(job.error) : 'No error reported',
  }));
}

export function describeMonitoringQuota(quota: MonitoringQuotaDto | null | undefined): string {
  if (!quota) return `${MONITORING_UNAVAILABLE} (no quota supplied)`;
  const valid = (value: number | null | undefined): value is number =>
    typeof value === 'number' && Number.isFinite(value);
  const used = valid(quota.used) ? quota.used : null;
  const limit = valid(quota.limit) ? quota.limit : null;
  const remaining = valid(quota.remaining)
    ? quota.remaining
    : used !== null && limit !== null
      ? limit - used
      : null;
  const parts = [
    quota.period ? `period ${presentMonitoringText(quota.period)}` : 'period not supplied',
    used !== null ? `used ${used}` : `${NOT_COLLECTED} (usage not supplied)`,
    limit !== null ? `limit ${limit}` : `${NOT_COLLECTED} (limit not supplied)`,
    remaining !== null
      ? `remaining capacity ${remaining}${valid(quota.remaining) ? '' : ' (derived from used and limit)'}`
      : `${NOT_COLLECTED} (remaining capacity not supplied)`,
    quota.unit ? `unit ${presentMonitoringText(quota.unit)}` : '',
    monitoringTimestamp(quota.reset_at, 'Resets'),
    quota.status ? `status ${presentMonitoringText(quota.status)}` : '',
  ].filter(Boolean);
  return parts.join(' · ');
}

export interface MonitoringHistoryRow {
  id: string;
  investigation: string;
  entity: string;
  status: string;
  completed: string;
  findings: string;
}

export function buildMonitoringHistory(
  envelope: MonitoringEnvelopeDto | null | undefined
): MonitoringHistoryRow[] {
  const history = envelope?.history ?? [];
  return history.filter((item): item is NonNullable<typeof item> => Boolean(item)).map((item, index) => {
    const id = item.investigation_id ?? item.event_id ?? item.alert_id ?? item.job_id;
    const detail = item.detail ?? {};
    const detailEntity = typeof detail.entity === 'string' ? detail.entity : null;
    const category = item.category ? ` · ${presentMonitoringText(item.category)}` : '';
    return {
      id: id ?? `investigation-${index + 1}`,
      investigation: opaqueReferenceId(id),
      entity: presentMonitoringText(detailEntity ?? item.entity ?? item.brand),
      status: `${presentMonitoringText(item.status ?? item.event_type)}${category}`,
      completed: monitoringTimestamp(item.completed_at ?? item.created_at ?? item.started_at, 'Completed'),
      findings: typeof item.findings_count === 'number'
        ? `${item.findings_count} findings`
        : `${NOT_COLLECTED} (finding count not supplied)`,
    };
  });
}

/** Only an opaque id is rendered; path-like values are withheld. */
export function monitoringInvestigationId(value: string | null | undefined): string {
  return opaqueReferenceId(value);
}

export function classifyMonitoringAlert(alert: MonitoringAlertDto): MonitoringAlertKind {
  const explicit = String(alert.kind ?? alert.category ?? '').trim().toUpperCase();
  const severity = String(alert.severity_category ?? '').trim().toLowerCase();
  if (/OPERATIONAL|OPS|SCHEDULER|COLLECTION|PROVIDER|QUOTA|RATE_LIMIT|BUDGET/.test(explicit)) {
    return 'operational';
  }
  if (explicit === 'SECURITY' || /SECURITY/.test(severity)) return 'security';
  if (severity === 'operational') return 'operational';
  const event = String(alert.event_type ?? alert.reason_code ?? '').trim().toUpperCase();
  if (/^(OPS_|OPERATIONAL_)/.test(event)) return 'operational';
  if (/^(SECURITY_|ALERT_)/.test(event)) return 'security';
  // Informational or unlabelled events are never silently filed as security.
  return 'unclassified';
}

export function monitoringAlertState(alert: MonitoringAlertDto): MonitoringAlertState {
  const raw = String(alert.status ?? alert.state ?? '').trim().toUpperCase();
  if (/RESOLVED/.test(raw)) return 'resolved';
  if (/ACK/.test(raw)) return 'acknowledged';
  return 'new';
}

function monitoringAlertKey(alert: MonitoringAlertDto): string {
  const id = String(alert.alert_id ?? alert.id ?? '').trim();
  if (id) return `id:${opaqueReferenceId(id)}`;
  return [
    'signature',
    String(alert.entity ?? ''),
    String(alert.event_type ?? ''),
    classifyMonitoringAlert(alert),
    String(alert.first_seen_at ?? ''),
  ].join('|');
}

export interface MonitoringAlertRow {
  key: string;
  id: string;
  entity: string;
  eventType: string;
  kind: MonitoringAlertKind;
  state: MonitoringAlertState;
  firstSeen: string;
  lastSeen: string;
  occurrenceCount: number | null;
  evidence: string;
  uncertainty: string;
  investigationId: string;
  duplicatesCollapsed: number;
}

function earliest(values: string[]): string {
  const valid = values.filter(Boolean).sort();
  return valid[0] ?? '';
}

function latest(values: string[]): string {
  const valid = values.filter(Boolean).sort();
  return valid[valid.length - 1] ?? '';
}

/** One row per alert identity; repeated records become an occurrence count. */
export function dedupeMonitoringAlerts(
  alerts: MonitoringAlertDto[] | null | undefined
): MonitoringAlertRow[] {
  const groups = new Map<string, MonitoringAlertDto[]>();
  for (const alert of alerts ?? []) {
    if (!alert || typeof alert !== 'object') continue;
    const key = monitoringAlertKey(alert);
    const group = groups.get(key);
    if (group) group.push(alert);
    else groups.set(key, [alert]);
  }
  return [...groups.entries()].map(([key, group]) => {
    const first = group.find((alert) => alert.alert_id ?? alert.id) ?? group[0];
    const counts = group
      .map((alert) => (typeof alert.occurrence_count === 'number' ? alert.occurrence_count : null))
      .filter((value): value is number => value !== null && Number.isFinite(value));
    const evidence = group
      .map((alert) => alert.evidence_explanation ?? alert.summary)
      .find(Boolean)
      ?? group.map((alert) => alert.evidence_refs?.join(' · ')).find(Boolean);
    const uncertainty = group.map((alert) => alert.uncertainty).find(Boolean);
    const investigation = group
      .map((alert) => alert.related_investigation_id ?? alert.investigation_id ?? alert.related_scan_id)
      .find(Boolean);
    const states = group.map(monitoringAlertState);
    const state: MonitoringAlertState = states.includes('acknowledged')
      ? 'acknowledged'
      : states.includes('resolved')
        ? 'resolved'
        : 'new';
    return {
      key,
      id: monitoringInvestigationId(first.alert_id ?? first.id),
      entity: presentMonitoringText(first.entity),
      eventType: presentMonitoringText(first.event_type ?? first.reason_code),
      kind: classifyMonitoringAlert(first),
      state,
      firstSeen: earliest(group.map((alert) => alert.first_seen_at ?? alert.created_at ?? '')),
      lastSeen: latest(group.map((alert) =>
        alert.last_seen_at ?? alert.acknowledged_at ?? alert.first_seen_at ?? alert.created_at ?? '')),
      occurrenceCount: counts.length ? Math.max(...counts) : null,
      evidence: evidence ? presentMonitoringText(evidence) : `${NOT_COLLECTED} (no evidence explanation supplied)`,
      uncertainty: uncertainty
        ? presentMonitoringText(uncertainty)
        : 'No uncertainty statement supplied',
      investigationId: investigation
        ? monitoringInvestigationId(investigation)
        : `${NOT_COLLECTED} (no related investigation)`,
      duplicatesCollapsed: group.length - 1,
    };
  });
}

export function formatAlertOccurrences(row: MonitoringAlertRow): string {
  const count = row.occurrenceCount === null
    ? `${NOT_COLLECTED} (occurrence count not supplied)`
    : `${row.occurrenceCount} occurrence${row.occurrenceCount === 1 ? '' : 's'}`;
  return row.duplicatesCollapsed > 0
    ? `${count} · deduplicated (${row.duplicatesCollapsed} duplicate record(s) collapsed)`
    : count;
}

export interface MonitoringAlertInbox {
  security: MonitoringAlertRow[];
  operational: MonitoringAlertRow[];
  unclassified: MonitoringAlertRow[];
  newCount: number;
  acknowledgedCount: number;
  resolvedCount: number;
}

/** Operational failures never share a list with security alerts. */
export function buildAlertInbox(
  alerts: MonitoringAlertDto[] | null | undefined
): MonitoringAlertInbox {
  const rows = dedupeMonitoringAlerts(alerts);
  return {
    security: rows.filter((row) => row.kind === 'security'),
    operational: rows.filter((row) => row.kind === 'operational'),
    unclassified: rows.filter((row) => row.kind === 'unclassified'),
    newCount: rows.filter((row) => row.state === 'new').length,
    acknowledgedCount: rows.filter((row) => row.state === 'acknowledged').length,
    resolvedCount: rows.filter((row) => row.state === 'resolved').length,
  };
}

export function monitoringAlerts(
  overview: MonitoringEnvelopeDto | null | undefined,
  inbox: MonitoringAlertsEnvelopeDto | null | undefined
): MonitoringAlertDto[] {
  if (inbox?.alerts?.length) return inbox.alerts;
  if (inbox?.items?.length) return inbox.items;
  return overview?.alerts ?? [];
}

export interface MonitoringMutationContext {
  activation: MonitoringActivation;
  organizationId: string | null | undefined;
  csrfToken: string | null | undefined;
  kind?: 'watch' | 'alert';
}

/** Watch mutations require an enabled (or paused) global control, org and CSRF. */
export function canMutateMonitoring(context: MonitoringMutationContext): boolean {
  if (!context.organizationId || !context.csrfToken) return false;
  if (context.kind === 'watch') {
    return context.activation === 'ENABLED' || context.activation === 'PAUSED';
  }
  return context.activation !== 'UNAVAILABLE';
}

/** Mirrors the existing CSRF/auth pattern: cookies via apiFetch, header on writes. */
export function monitoringRequestHeaders(options: {
  organizationId?: string | null;
  csrfToken?: string | null;
  mutation?: boolean;
}): Record<string, string> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (options.organizationId) headers['X-Organization-Id'] = options.organizationId;
  if (options.mutation) {
    headers['Content-Type'] = 'application/json';
    if (options.csrfToken) headers['X-CSRF-Token'] = options.csrfToken;
  }
  return headers;
}

// --- DIE-13: contextual AI, citations and answer-state presentation -------
// Additive and read-only. AI prose is interpretation, never observed evidence.
// Only authorized, display-permitted observations become clickable citations;
// every state stays explicit instead of degrading into a clean answer.

export const DIE13_AI_SCOPE_NOTE =
  'AI output is analysis only, not observed evidence or a detection verdict. Observed facts, AI interpretation, recommendations and missing information are shown separately. No value here is a threat probability or a claim of confirmed maliciousness.';
export const DIE13_REPORT_DRAFT_NOTE =
  'Editable draft only. Nothing here is submitted, saved or distributed by the application; verify every statement against the dossier before any external use.';
export const DIE13_SHADOW_EXPLANATION_LABEL =
  `Unified assessment explanation — ${DIE10_SHADOW_LABEL}`;

export const AI_STATE_LABELS: Record<AiStateCode, string> = {
  READY: 'AI ANALYSIS AVAILABLE',
  INSUFFICIENT_EVIDENCE: 'INSUFFICIENT EVIDENCE',
  AI_UNAVAILABLE: 'AI UNAVAILABLE',
  QUOTA_EXHAUSTED: 'QUOTA EXHAUSTED',
  RESTRICTED_CONTEXT: 'RESTRICTED CONTEXT',
  INVALID_PROVIDER_RESPONSE: 'INVALID PROVIDER RESPONSE',
  UNSUPPORTED_QUESTION: 'UNSUPPORTED QUESTION',
};

const AI_STATE_MESSAGES: Record<AiStateCode, string> = {
  READY: 'AI analysis is available. Treat every statement as interpretation and verify it against the collected evidence.',
  INSUFFICIENT_EVIDENCE: 'Not enough authorized evidence was supplied to support an interpretation. No conclusion is offered; collect or verify evidence first.',
  AI_UNAVAILABLE: 'The AI provider could not be reached. No interpretation was produced; the collected evidence is unchanged.',
  QUOTA_EXHAUSTED: 'The AI provider quota or rate limit was reached. No interpretation was produced; retry later.',
  RESTRICTED_CONTEXT: 'This context is not permitted for AI sharing. No provider request was made and no interpretation was produced.',
  INVALID_PROVIDER_RESPONSE: 'The AI reply did not match the expected response shape and was discarded. No interpretation is shown.',
  UNSUPPORTED_QUESTION: 'This question is outside the domain-scoped, defensive remit. No interpretation was produced.',
};

export interface AiStateNotice {
  code: AiStateCode;
  label: string;
  message: string;
}

export function aiStateNotice(code: AiStateCode): AiStateNotice {
  return { code, label: AI_STATE_LABELS[code], message: AI_STATE_MESSAGES[code] };
}

const AI_STATE_CODES = new Set<string>(Object.keys(AI_STATE_LABELS));

export interface AiStateInput {
  explicit?: AiStateDto | null;
  httpStatus?: number | null;
  detail?: string | null;
  parseFailed?: boolean;
  inScope?: boolean | null;
  evidenceContext?: Pick<AiEvidenceContextDto, 'missing_evidence' | 'verified'> | null;
  answerPresent?: boolean;
}

function aiStateFromText(text: string): AiStateCode | null {
  if (/quota|rate limit|\b429\b/i.test(text)) return 'QUOTA_EXHAUSTED';
  if (/restrict|unauthor|forbidden|not permitted|no externally shareable|policy_blocked|\b403\b/i.test(text)) {
    return 'RESTRICTED_CONTEXT';
  }
  if (/unsupported|out of scope|not supported|scope guard/i.test(text)) return 'UNSUPPORTED_QUESTION';
  if (/invalid|malformed|unparseable|could not be parsed|schema mismatch/i.test(text)) {
    return 'INVALID_PROVIDER_RESPONSE';
  }
  if (/insufficient|not enough evidence|not enough authorized evidence|no permitted evidence/i.test(text)) {
    return 'INSUFFICIENT_EVIDENCE';
  }
  if (/unavailable|not configured|timeout|timed out|upstream|provider|\b502\b|\b503\b|\b504\b/i.test(text)) {
    return 'AI_UNAVAILABLE';
  }
  return null;
}

/** Backend state wins; HTTP status and failure text map to explicit states only. */
export function classifyAiState(input: AiStateInput): AiStateCode {
  const explicit = input.explicit ?? null;
  const code = String(explicit?.code ?? '').trim().toUpperCase();
  if (AI_STATE_CODES.has(code) && code !== 'READY') return code as AiStateCode;
  const fromExplicit = aiStateFromText(
    [explicit?.status, explicit?.reason, explicit?.detail].filter(Boolean).join(' ')
  );
  if (fromExplicit) return fromExplicit;
  if (input.parseFailed) return 'INVALID_PROVIDER_RESPONSE';
  const status = input.httpStatus ?? null;
  if (status === 429) return 'QUOTA_EXHAUSTED';
  if (status === 403) return 'RESTRICTED_CONTEXT';
  if (status === 400 || status === 422) {
    return aiStateFromText(String(input.detail ?? '')) ?? 'INVALID_PROVIDER_RESPONSE';
  }
  if (status !== null && status >= 500) return 'AI_UNAVAILABLE';
  const fromDetail = aiStateFromText(String(input.detail ?? ''));
  if (fromDetail) return fromDetail;
  if (input.inScope === false) return 'UNSUPPORTED_QUESTION';
  if (
    input.answerPresent === false &&
    (input.evidenceContext?.verified === false ||
      (input.evidenceContext?.missing_evidence?.length ?? 0) > 0)
  ) {
    return 'INSUFFICIENT_EVIDENCE';
  }
  return 'READY';
}

const AI_UNCALIBRATED_CLAIM =
  /(?:\b\d+(?:\.\d+)?\s*%|\b\d+(?:\.\d+)?\s*\/\s*\d+)[\s\S]{0,80}\b(?:probab\w*|likelihood|chance|certaint\w*|confidence|malicious|phish\w*|fraud|compromis\w*)|\b(?:confirmed\s+malicious|threat[- ]probab\w*|probab\w*\s+of\s+(?:phish\w*|fraud|compromis\w*))\b/i;
const AI_WITHHELD = 'WITHHELD — uncalibrated probability or confirmed-maliciousness claim';

/** No AI-supplied prose may become a probability or a verdict. */
export function presentAiText(value: unknown): string {
  if (value === null || value === undefined || value === '') return '';
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => presentAiText(item)).filter(Boolean).join(' · ');
  }
  if (typeof value === 'object') {
    return Object.entries(value as Record<string, unknown>).slice(0, 8)
      .map(([key, item]) => `${key}: ${presentAiText(item)}`).join(' · ');
  }
  if (typeof value === 'number') return String(value);
  const text = String(value);
  return AI_UNCALIBRATED_CLAIM.test(text) ? AI_WITHHELD : text;
}

/** A reply without the expected shape is discarded, not partially rendered. */
export function isDomainAiExplanation(value: unknown): value is DomainAiExplanationDto {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Partial<DomainAiExplanationDto>;
  return typeof candidate.domain === 'string' && candidate.domain.length > 0 &&
    typeof candidate.answer === 'string' &&
    typeof candidate.in_scope === 'boolean' &&
    typeof candidate.provider === 'string' &&
    typeof candidate.model_label === 'string';
}

/** Deterministic fields only: these are collected facts, not AI outputs. */
export function buildObservedFacts(finding: FindingDto): string[] {
  const timeline = finding.historical_intelligence?.timeline ?? [];
  const workspace = buildRelationshipWorkspace(finding);
  return [
    `Verification: ${describeVerification(finding)}`,
    `DNS: ${describeDnsFreshness(finding.facts ?? null)}`,
    `TLS: ${describeTlsFreshness(finding.facts ?? null)}`,
    `Normalized observations: ${finding.evidence_observations?.length ?? 0} collected record(s); absence is not a clean result.`,
    `Stored historical timeline: ${timeline.length} observation(s); unavailable entries are not removals.`,
    `Relationship workspace: ${workspace.related.length} shared-resource association(s); shared resources do not establish common control.`,
  ];
}

/**
 * Collected intelligence grouped by its real source. Purely deterministic:
 * these rows come from persisted observations, never from AI output.
 */
export function buildCollectedIntelligence(finding: FindingDto): AiAnswerSection[] {
  const facts = finding.facts ?? null;
  const provenance = observationRows(finding);
  for (const observation of (finding.evidence_observations ?? []) as ObservationPresentationLike[]) {
    const attribution = observation.attribution ?? '';
    if (/ipinfo/i.test(attribution) && /cc\s*by-sa\s*4\.0/i.test(attribution)) {
      const label = 'IPinfo Lite data: CC BY-SA 4.0';
      if (!provenance.some((row) => row.includes(label))) provenance.push(label);
    }
  }
  return [
    { key: 'source-provenance', label: 'Source provenance', items: provenance },
    {
      key: 'ip-infrastructure',
      label: 'IP infrastructure',
      items: [
        `ASN: ${presentValue(facts?.asn)}`,
        `ASN organization (network operator, not website owner): ${presentValue(facts?.asn_org)}`,
      ],
    },
    {
      key: 'registration',
      label: 'Registration',
      items: [
        `Country / region (provider-reported, not a hosting location): ${presentValue(facts?.country)}`,
        ...((finding.evidence_observations ?? []) as ObservationPresentationLike[])
          .filter((obs) => {
            const source = String(obs.upstream_source ?? '').toLowerCase();
            return source.includes('rdap') || source.includes('whois');
          })
          .slice(0, 4)
          .map((obs) => `${presentValue(obs.provider_id)} · source: ${presentValue(obs.upstream_source)} · provenance: ${presentValue(obs.provenance)} · status: ${presentValue(obs.status)}`),
      ],
    },
  ];
}

export interface AiAnswerSection {
  key: string;
  label: string;
  items: string[];
}

/** Four separated sections plus an optional, explicitly shadow-labelled one. */
export function buildAiAnswerSections(
  response: DomainAiExplanationDto,
  finding: FindingDto
): AiAnswerSection[] {
  const facts = (response.observed_facts ?? []).map(presentAiText).filter(Boolean);
  const interpretations: string[] = [];
  for (const item of [
    response.executive_summary,
    response.answer,
    ...(response.interpretations ?? []),
    ...(response.key_risk_drivers ?? []),
    ...(response.infrastructure_and_registration_notes ?? []),
  ]) {
    const text = presentAiText(item);
    if (text) interpretations.push(text);
  }
  const recommendations = (response.recommended_next_steps ?? [])
    .map(presentAiText).filter(Boolean);
  const missing = [
    ...(response.missing_information ?? []),
    ...(response.evidence_context?.missing_evidence ?? []),
    ...(finding.confidence_missing ?? []),
  ].map((item) => `Missing — no result collected; not a clean result. ${presentAiText(item)}`);

  const sections: AiAnswerSection[] = [
    {
      // DEMO-02 hierarchy: executive assessment first, then observed facts,
      // suspicious indicators, recommendations, and limitations last.
      key: 'executive_assessment',
      label: 'Executive assessment (AI interpretation — not evidence)',
      items: interpretations.slice(0, 1).length ? interpretations.slice(0, 1) : ['No executive assessment supplied.'],
    },
    {
      key: 'observed_facts',
      label: 'Observed facts (collected evidence)',
      items: facts.length ? facts : buildObservedFacts(finding),
    },
    {
      key: 'suspicious_indicators',
      label: 'Suspicious indicators & AI interpretation (unverified, not evidence)',
      items: interpretations.slice(1).length ? interpretations.slice(1) : ['No further AI interpretation supplied.'],
    },
    {
      key: 'recommendations',
      label: 'Recommended analyst verification (review before acting)',
      items: recommendations.length ? recommendations : ['No recommendations supplied.'],
    },
    {
      key: 'missing_information',
      label: 'Evidence limitations / missing information',
      items: missing.length
        ? [...new Set(missing)].slice(0, 12)
        : ['No missing-information statement supplied (not proof of complete coverage).'],
    },
  ];
  const shadow = presentAiText(response.unified_assessment_explanation ?? '');
  if (shadow) {
    sections.push({
      key: 'shadow_explanation',
      label: DIE13_SHADOW_EXPLANATION_LABEL,
      items: [`${DIE10_SHADOW_LABEL} — ${shadow}`],
    });
  }
  return sections;
}

export interface AiCitationRow {
  id: string;
  anchor: string;
  label: string;
  detail: string;
}

function citationAnchor(id: string): string {
  const opaque = opaqueReferenceId(id);
  const safe = opaque.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 48);
  return `ai-evidence-${safe || 'reference'}`;
}

/** Only collected, non-synthetic, display-permitted observations are linkable. */
export function buildAiCitations(
  finding: FindingDto,
  citations: AiCitationDto[] | null | undefined
): AiCitationRow[] {
  const observations = (finding.evidence_observations ?? []) as RelationshipEvidenceLike[];
  const permitted = observations.filter((observation) =>
    isRelationshipEvidencePermitted(observation));
  const describe = (observation: RelationshipEvidenceLike): string => [
    presentRelationshipValue(observation.provider_id ?? 'provider not supplied'),
    presentRelationshipValue(observation.evidence_type ?? 'type not supplied'),
    presentRelationshipValue(observation.upstream_source ?? 'upstream not supplied'),
  ].join(' · ');

  let selected: Array<{ id: string; label: string; detail: string }>;
  const requested = (citations ?? []).filter((citation) => citation?.permitted !== false);
  if (requested.length) {
    selected = requested.flatMap((citation) => {
      const match = permitted.find((item) =>
        String(item.observation_id ?? '') === String(citation.observation_id ?? ''));
      if (!match) return [];
      return [{
        id: String(match.observation_id),
        label: presentAiText(citation.label ?? opaqueReferenceId(match.observation_id ?? null)) ||
          opaqueReferenceId(match.observation_id ?? null),
        detail: describe(match),
      }];
    });
  } else {
    selected = permitted.slice(0, 8).map((observation) => ({
      id: String(observation.observation_id ?? 'unidentified observation'),
      label: opaqueReferenceId(observation.observation_id ?? 'unidentified observation'),
      detail: describe(observation),
    }));
  }
  const seen = new Set<string>();
  return selected.slice(0, 8).flatMap((row) => {
    const anchor = citationAnchor(row.id);
    if (seen.has(anchor)) return [];
    seen.add(anchor);
    return [{ ...row, anchor }];
  });
}

/** Local, editable draft text. Never submitted, saved or distributed. */
export function buildAiReportDraft(
  response: DomainAiExplanationDto,
  finding: FindingDto
): string {
  const lines = [
    'PROTEUS AI REPORT DRAFT — NOT SUBMITTED OR DISTRIBUTED',
    `Domain: ${finding.domain}`,
    '',
    DIE13_AI_SCOPE_NOTE,
    '',
  ];
  const supplied = presentAiText(response.report_draft ?? '');
  if (supplied) lines.push(supplied, '');
  for (const section of buildAiAnswerSections(response, finding)) {
    lines.push(`${section.label.toUpperCase()}:`);
    lines.push(...section.items.map((item) => `- ${item}`));
    lines.push('');
  }
  const citations = buildAiCitations(finding, response.citations ?? null);
  lines.push('AUTHORIZED EVIDENCE CITATIONS (permitted references only):');
  lines.push(...(citations.length
    ? citations.map((row) => `- [${row.id}] ${row.label} — ${row.detail}`)
    : ['- NONE RECORDED — not proof of complete coverage']));
  lines.push('');
  lines.push(`Unified assessment: ${DIE10_SHADOW_LABEL}. Not a detection verdict.`);
  lines.push(DIE13_REPORT_DRAFT_NOTE);
  return lines.join('\n');
}

/** Context-specific suggested questions; no answer is implied by a question. */
export const AI_CONTEXT_QUESTIONS: Record<AiContextSource, string[]> = {
  investigation: [
    'Which statements are observed facts and which are AI interpretations?',
  ],
  history: [
    'Summarize the stored timeline and separate observations from comparisons.',
    'Which history entries are unavailable or stale, and what should I verify next?',
  ],
  relationships: [
    'Explain the shared-resource relationships and their limitations.',
    'Which related entities are infrastructure hubs or historical-only associations?',
  ],
  monitoring: [
    'Summarize the monitoring alerts and state what evidence is missing.',
    'Which alerts are operational failures rather than security findings?',
  ],
  report: [
    'Draft a neutral report from the collected evidence and list what is missing.',
    'Which draft statements are observations and which are interpretations?',
  ],
};
