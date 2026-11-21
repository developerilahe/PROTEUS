import { sortFindings } from './scoring.ts';
import type { ClusterSchema, FindingSchema } from './types.ts';

export const CSV_COLUMNS = [
  'domain', 'ascii_form', 'registrable', 'family', 'technique',
  'importance', 'weight', 'rule', 'tier', 'score', 'similarity_pct',
  'mutation_type', 'a_record', 'mx', 'spf', 'dmarc', 'age_days',
  'registrar', 'confidence_score', 'confidence_level', 'confidence_factors',
  'confidence_missing', 'impact_level', 'impact_harm_categories',
  'impact_financial', 'impact_reputation', 'initial_score', 'initial_tier',
  'facts_source', 'dns_status', 'observed_at', 'tls_observed_at',
  'inspected', 'score_capped', 'reasons',
];

function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

function reasonsFor(f: FindingSchema): string {
  return f.signals
    .map((s) => `${s.key}:${s.points}${s.provenance ? `[${s.provenance}]` : ''}`)
    .join(' | ');
}

export function exportCsv(findings: FindingSchema[]): string {
  const lines = [CSV_COLUMNS.join(',')];
  for (const f of sortFindings(findings)) {
    const facts = f.facts;
    const impact = f.business_impact;
    const row: Record<string, string> = {
      domain: f.candidate.domain,
      ascii_form: f.candidate.ascii_form,
      registrable: f.candidate.registrable,
      family: f.candidate.family,
      technique: f.candidate.technique,
      importance: f.candidate.importance,
      weight: String(f.candidate.weight),
      rule: f.candidate.rule,
      tier: f.tier,
      score: String(f.score),
      similarity_pct: String(f.similarity_pct),
      mutation_type: f.mutation_type,
      a_record: facts && facts.a_records.length ? '1' : '0',
      mx: facts && facts.mx_records.length ? '1' : '0',
      spf: facts?.spf ? '1' : '0',
      dmarc: facts?.dmarc ? '1' : '0',
      age_days:
        facts && facts.created_days_ago !== null ? String(facts.created_days_ago) : '',
      registrar: facts?.registrar ?? '',
      confidence_score: f.confidence_score !== null ? String(f.confidence_score) : '',
      confidence_level: f.confidence_level ?? '',
      confidence_factors: (f.confidence_factors ?? []).join('; '),
      confidence_missing: (f.confidence_missing ?? []).join('; '),
      impact_level: impact?.impact_level ?? '',
      impact_harm_categories: (impact?.harm_categories ?? []).join('; '),
      impact_financial: impact?.financial_exposure_level ?? '',
      impact_reputation: impact?.reputation_damage_potential ?? '',
      initial_score: f.initial_score !== null ? String(f.initial_score) : '',
      initial_tier: f.initial_tier ?? '',
      facts_source: facts?.source ?? '',
      dns_status: facts?.dns_status ?? '',
      observed_at: facts?.observed_at ?? '',
      tls_observed_at: facts?.tls_observed_at ?? '',
      inspected: f.inspection ? '1' : '0',
      score_capped: f.score_capped ? '1' : '0',
      reasons: reasonsFor(f),
    };
    lines.push(CSV_COLUMNS.map((col) => escapeCsvCell(row[col] ?? '')).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function exportJson(
  findings: FindingSchema[],
  brand: string,
  clusters?: ClusterSchema[]
): string {
  const ordered = sortFindings(findings);
  const records = ordered.map((f) => ({
    domain: f.candidate.domain,
    ascii_form: f.candidate.ascii_form,
    registrable: f.candidate.registrable,
    family: f.candidate.family,
    rule: f.candidate.rule,
    technique: f.candidate.technique,
    importance: f.candidate.importance,
    weight: f.candidate.weight,
    provenance: f.candidate.provenance,
    tier: f.tier,
    score: f.score,
    similarity_pct: f.similarity_pct,
    mutation_type: f.mutation_type,
    facts: f.facts
      ? {
          a_records: f.facts.a_records,
          aaaa_records: f.facts.aaaa_records,
          mx_records: f.facts.mx_records,
          ns_records: f.facts.ns_records,
          spf: f.facts.spf,
          dmarc: f.facts.dmarc,
          created_days_ago: f.facts.created_days_ago,
          registrar: f.facts.registrar,
          asn: f.facts.asn,
          asn_org: f.facts.asn_org,
          country: f.facts.country,
          region: f.facts.region,
          netblock: f.facts.netblock,
          infra_role: f.facts.infra_role,
          rdns: f.facts.rdns,
          abuse_contact: f.facts.abuse_contact,
          past_ips: f.facts.past_ips,
          tls: {
            issuer: f.facts.tls_issuer,
            subject_cn: f.facts.tls_subject,
            san_list: f.facts.tls_sans,
            not_before: f.facts.tls_not_before,
            not_after: f.facts.tls_not_after,
            sha256_prefix: f.facts.tls_fingerprint,
            observed_at: f.facts.tls_observed_at,
          },
          source: f.facts.source,
          dns_status: f.facts.dns_status,
          observed_at: f.facts.observed_at,
        }
      : null,
    signals: f.signals,
    inspection: f.inspection,
    confidence_score: f.confidence_score,
    confidence_level: f.confidence_level,
    confidence_factors: f.confidence_factors,
    confidence_missing: f.confidence_missing,
    business_impact: f.business_impact,
    signal_total: f.signal_total,
    score_capped: f.score_capped,
    initial_score: f.initial_score,
    initial_tier: f.initial_tier,
    initial_signals: f.initial_signals,
  }));

  const payload: Record<string, unknown> = {
    brand,
    count: ordered.length,
    findings: records,
  };
  if (clusters !== undefined) {
    payload.clusters = clusters;
  }
  return JSON.stringify(payload, null, 2);
}

function recipientFor(channel: string, f: FindingSchema): string {
  const facts = f.facts;
  const map: Record<string, string> = {
    'Domain Registrar': `Registrar abuse desk — ${facts?.registrar ?? 'unknown'}`,
    'Hosting Provider': `Hosting abuse desk — ${facts?.asn_org ?? 'unknown'} (${facts?.abuse_contact ?? 'N/A'})`,
    'Google Safe Browsing': 'Google Safe Browsing — https://safebrowsing.google.com/',
    'Microsoft Defender SmartScreen':
      'Microsoft — https://www.microsoft.com/wdsi/support/report-unsafe-site',
    APWG: 'APWG eCrime Exchange — https://apwg.org/reportphishing/',
    'National CERT / CSIRT': 'National CERT/CSIRT abuse intake',
  };
  return map[channel] ?? channel;
}

export function generateTakedownReport(
  f: FindingSchema,
  channel = 'Domain Registrar'
): string {
  const facts = f.facts;
  const now = new Date().toISOString().replace(/\.\d{3}Z$/, '+00:00');
  const evidence = f.signals
    .map((s) => `  - ${s.label} (+${s.points})${s.evidence ? ` — ${s.evidence}` : ''}`)
    .join('\n');

  return `PROTEUS TAKEDOWN REQUEST
========================================
Generated (UTC): ${now}
Channel: ${channel}
Recipient: ${recipientFor(channel, f)}

TARGET
  Domain:            ${f.candidate.domain}
  ASCII / Punycode:  ${f.candidate.ascii_form}
  Registrable:       ${f.candidate.registrable}
  Technique:         ${f.candidate.technique} (${f.candidate.importance}, weight ${f.candidate.weight}/100)
  Mutation type:     ${f.mutation_type}
  Name similarity:   ${f.similarity_pct}%
  Risk tier:         ${f.tier} (score ${f.score}/100)

HOSTING & REGISTRATION
  Registrar:         ${facts?.registrar ?? 'N/A'}
  Domain age:        ${facts && facts.created_days_ago !== null ? `${facts.created_days_ago} days` : 'N/A'}
  A records:         ${facts?.a_records.length ? facts.a_records.join(', ') : 'N/A'}
  MX records:        ${facts?.mx_records.length ? facts.mx_records.join(', ') : 'N/A'}
  NS records:        ${facts?.ns_records.length ? facts.ns_records.join(', ') : 'N/A'}
  ASN:               ${facts?.asn ?? 'N/A'} (${facts?.asn_org ?? 'N/A'})
  Netblock:          ${facts?.netblock ?? 'N/A'}
  Country:           ${facts?.country ?? 'N/A'}
  Infra role:        ${facts?.infra_role ?? 'N/A'}
  rDNS:              ${facts?.rdns ?? 'N/A'}
  Abuse contact:     ${facts?.abuse_contact ?? 'N/A'}

TLS
  Issuer:            ${facts?.tls_issuer ?? 'N/A'}
  Subject CN:        ${facts?.tls_subject ?? 'N/A'}
  SANs:              ${facts?.tls_sans.length ? facts.tls_sans.join(', ') : 'N/A'}
  Valid from:        ${facts?.tls_not_before ?? 'N/A'}
  Valid to:          ${facts?.tls_not_after ?? 'N/A'}
  SHA-256 prefix:    ${facts?.tls_fingerprint ?? 'N/A'}

EVIDENCE (explainable signals)
${evidence}

REQUESTED ACTION
  1. Suspend or sinkhole the domain pending abuse review.
  2. Preserve registration, DNS, and TLS records for the retention period.
  3. Confirm receipt and provide a case reference.

LEGAL / SAFETY NOTE
  This report is generated from defensive brand-protection analysis.
  All telemetry is fixture-derived unless explicitly tagged LIVE PUBLIC.
  No unauthorized access, scanning, or payload interaction was performed.

Signature: PROTEUS / Lookalike Sentinel — automated brand protection
`;
}

export function generateMispEvent(f: FindingSchema): Record<string, unknown> {
  const facts = f.facts;
  const attributes: Array<Record<string, unknown>> = [
    { type: 'domain', category: 'Network activity', to_ids: true, value: f.candidate.domain },
    {
      type: 'domain',
      category: 'Network activity',
      to_ids: true,
      value: f.candidate.ascii_form,
    },
  ];
  if (facts) {
    for (const ip of facts.a_records) {
      attributes.push({ type: 'ip-dst', category: 'Network activity', to_ids: true, value: ip });
    }
    if (facts.asn) {
      attributes.push({ type: 'AS', category: 'Network activity', to_ids: false, value: facts.asn });
    }
    if (facts.tls_fingerprint && facts.tls_fingerprint !== 'N/A') {
      attributes.push({
        type: 'x509-fingerprint-sha256',
        category: 'Network activity',
        to_ids: false,
        value: facts.tls_fingerprint.replace(/:/g, ''),
      });
    }
  }
  return {
    Event: {
      info: `PROTEUS lookalike: ${f.candidate.domain} — ${f.candidate.technique} (${f.tier} ${f.score})`,
      distribution: '0',
      threat_level_id: f.tier === 'CRITICAL' ? '1' : '2',
      analysis: '1',
      date: new Date().toISOString().slice(0, 10),
      published: false,
      Attribute: attributes,
      Tag: [
        { name: 'brand-abuse' },
        { name: 'lookalike-domain' },
        { name: `technique:${f.candidate.technique}` },
        { name: `tier:${f.tier.toLowerCase()}` },
        { name: 'tlp:amber' },
      ],
    },
  };
}
