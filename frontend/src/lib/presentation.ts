import type {
  DnsFactsDto,
  FindingDto,
  FindingStatus,
} from '../types/proteus-api.ts';

const FRESHNESS_DAYS = 7;
const FUTURE_TOLERANCE_MS = 5 * 60 * 1000;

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

export function getPlainTakeaway(finding: FindingDto): string {
  if (finding.status === 'FIXTURE') {
    return 'Fixture demonstration data; this is not a live observation.';
  }
  if (!isLiveFinding(finding)) {
    return 'No active hosting is currently observed for this candidate.';
  }
  if (finding.status === 'DRIFT DETECTED') {
    return 'A genuine observed change was recorded between scans.';
  }
  if (finding.score >= 75) {
    return 'Live lookalike closely matching the brand with active impersonation indicators.';
  }
  if (finding.score >= 55) {
    return 'Resolves to an active server and warrants closer review.';
  }
  return 'Low-risk candidate with no immediate signs of abuse.';
}

export function getRecommendedStep(finding: FindingDto): string {
  if (finding.status === 'FIXTURE') {
    return 'Demonstration only. Do not treat as live evidence or initiate takedown.';
  }
  if (!isLiveFinding(finding)) {
    return 'No action needed now. Monitor for future activation.';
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
  if (facts.dns_status === 'nxdomain') return 'NXDOMAIN observed (no records)';
  if (facts.dns_status === 'nodata') return 'No record observed (NODATA)';
  if (facts.dns_status !== 'resolved') {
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

  const hit = [...factors, ...signalEvidence].find((value) =>
    /threat-intelligence hit|reputation provider corroborates|malicious|blocklist/i.test(value)
  );
  if (hit) return { kind: 'match', text: hit };

  const noMatch = factors.find((value) =>
    /no reports observed|queried \(no reports/i.test(value)
  );
  if (noMatch) return { kind: 'no_match', text: noMatch };

  const stale = missing.find((value) => /threat-intelligence.*stale/i.test(value));
  if (stale) return { kind: 'stale', text: stale };

  const unavailable = missing.find((value) =>
    /threat-intelligence.*(not provided|unavailable)|third-party threat intelligence/i.test(value)
  );
  if (unavailable) return { kind: 'unavailable', text: unavailable };

  return {
    kind: 'unknown',
    text: 'No threat-intelligence evidence supplied by the backend.',
  };
}
