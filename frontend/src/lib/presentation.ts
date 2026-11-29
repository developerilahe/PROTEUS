import type {
  BehavioralEvidenceDto,
  DnsFactsDto,
  FindingDto,
  FindingStatus,
  VisualEvidenceDto,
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
  provider_id?: string | null;
  upstream_source?: string | null;
  status?: string | null;
  observed_at?: string | null;
  provenance?: string | null;
  license_ref?: string | null;
  attribution?: string | null;
  data_use_restrictions?: string[] | null;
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
  return observations.slice(0, 8).map((observation) => {
    const provider = presentValue(observation.provider_id);
    const source = presentValue(observation.upstream_source);
    const provenance = presentValue(observation.provenance);
    const status = presentValue(observation.status);
    const observed = observation.observed_at
      ? ` observed ${formatTimestamp(observation.observed_at)}`
      : '';
    const licence = observation.license_ref
      ? ` · licence: ${observation.license_ref}`
      : '';
    const restrictions = observation.data_use_restrictions?.length
      ? ` · use: ${observation.data_use_restrictions.join(', ')}`
      : '';
    return `${provider} · source: ${source} · provenance: ${provenance} · status: ${status}${observed}${licence}${restrictions}`;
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
