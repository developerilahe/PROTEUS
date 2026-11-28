import type {
  DnsFactsDto,
  FindingDto,
  FindingStatus,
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
  if (dna.synthetic || dna.collection_status === NOT_COLLECTED) return NOT_COLLECTED;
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
