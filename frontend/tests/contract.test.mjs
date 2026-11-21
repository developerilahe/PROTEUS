import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  buildScanRequest,
  isActiveScanStatus,
  isTerminalScanStatus,
  normalizeScanResults,
} from '../src/api/normalize.ts';
import { FINDING_FILTERS, filterFindings } from '../src/lib/filter.ts';
import {
  describeDnsFreshness,
  describeTlsFreshness,
  formatRiskLevel,
  formatStatusLabel,
  isLiveFinding,
  threatIntelEvidence,
} from '../src/lib/presentation.ts';

const FRESH = new Date(Date.now() - 60_000).toISOString();
const STALE = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString();

function candidate(domain) {
  return {
    domain,
    ascii_form: domain,
    registrable: domain,
    family: 'keyword',
    rule: 'brand_plus_token',
    technique: 'combosquatting',
    importance: 'High',
    weight: 70,
    provenance: { rule: 'test' },
  };
}

function facts(overrides = {}) {
  return {
    a_records: ['203.0.113.10'],
    aaaa_records: [],
    mx_records: [],
    ns_records: ['ns1.example'],
    spf: null,
    dmarc: null,
    created_days_ago: 10,
    registrar: 'Example Registrar',
    asn: 'AS1',
    asn_org: 'Example Org',
    country: 'US',
    region: null,
    netblock: '203.0.113.0/24',
    infra_role: 'VPS Provider',
    rdns: null,
    abuse_contact: null,
    past_ips: [{ ip: '192.0.2.1', seen: '2026-01-01T00:00:00+00:00' }],
    tls_issuer: 'Example CA',
    tls_subject: 'fixture.example',
    tls_sans: ['fixture.example'],
    tls_not_before: '2020-01-01T00:00:00+00:00',
    tls_not_after: '2021-01-01T00:00:00+00:00',
    tls_fingerprint: 'AA:BB',
    tls_observed_at: FRESH,
    source: 'OFFLINE FIXTURE',
    dns_status: 'fixture',
    observed_at: null,
    ...overrides,
  };
}

function finding(overrides = {}) {
  return {
    brand: 'acmecorp.com',
    candidate: candidate('fixture.example'),
    facts: facts(),
    signals: [
      {
        key: 'threat_intel_flagged',
        label: 'Threat intelligence hit',
        points: 16,
        evidence: '2 detections (VirusTotal, observed 2026-01-01T00:00:00+00:00)',
        provenance: 'threat_intel',
      },
    ],
    tier: 'HIGH',
    score: 62,
    similarity_pct: 96,
    mutation_type: 'Homoglyph',
    status: 'FIXTURE',
    osint: { intel: [], links: {} },
    osint_matrix: { sections: [], conclusions: {} },
    timeline: [],
    dna: null,
    drift: false,
    drift_data: null,
    inspection: {
      domain: 'fixture.example',
      url: 'https://fixture.example/',
      final_url: 'https://fixture.example/',
      title: 'Fixture page',
      visible_text: 'Demo',
      metadata: {},
      brand_mentions: [],
      images: [],
      forms: [],
      redirects: [],
      screenshots: {
        viewport: {
          kind: 'viewport',
          path: 'opaque-ref-1',
          sha256: 'abc',
          timestamp: '2026-01-01T00:00:00+00:00',
          width: 1280,
          height: 720,
        },
      },
      errors: [],
      timestamp: '2026-01-01T00:00:00+00:00',
      inspection_duration_ms: 10,
    },
    confidence_score: 40,
    confidence_level: 'LOW',
    confidence_factors: ['Fixture DNS data (synthetic; not live corroboration)'],
    confidence_missing: ['Third-party threat intelligence not provided'],
    business_impact: {
      impact_level: 'MODERATE',
      harm_categories: ['Brand Deception'],
      financial_exposure_level: 'LOW',
      reputation_damage_potential: 'HIGH',
      affected_stakeholders: ['Security Operations'],
      recommended_remediation: ['Monitor'],
      summary: 'Per-finding impact summary.',
    },
    signal_total: 70,
    score_capped: false,
    initial_score: 55,
    initial_tier: 'WATCH',
    initial_signals: null,
    ...overrides,
  };
}

function cluster(overrides = {}) {
  return {
    ip: '203.0.113.10',
    ips: ['203.0.113.10', '198.51.100.20'],
    asn: 'AS1',
    org: 'Example Org',
    country: 'US',
    role: 'VPS Provider',
    members: [
      {
        domain: 'fixture.example',
        tier: 'HIGH',
        score: 62,
        membership_class: 'core',
        membership_confidence: 48,
        connected_to: ['other.example'],
      },
    ],
    threats: 1,
    highest_severity: 'HIGH',
    confidence: 21,
    core_confidence: 48,
    relationship_level: 'strong_cores_with_weak_links',
    caveat: 'Co-location does not prove common ownership.',
    evidence: [
      { indicator: 'ip', value: '203.0.113.10', values: ['203.0.113.10'], weight: 20 },
    ],
    edges: [
      {
        from: 'fixture.example',
        to: 'other.example',
        indicator: 'nameserver',
        value: 'ns1.example',
        weight: 15,
        strength: 'shared_authoritative_ns',
        provenance: 'current',
      },
    ],
    cores: [
      { id: 0, members: ['fixture.example', 'other.example'], confidence: 48, level: 'strong', source: 'fixture' },
    ],
    bridges: [
      {
        from: 'fixture.example',
        to: 'other.example',
        from_core: 0,
        to_core: 1,
        edges: [],
        strength: 18,
        independent_indicators: 2,
        confidence: 21,
        level: 'weak',
      },
    ],
    cohesion: {
      confidence: 21,
      level: 'weak',
      method: 'maximum-spanning-tree bottleneck across strong cores',
      core_count: 2,
      bridge_count: 1,
      bottleneck_strength: 18,
    },
    data_source: 'fixture',
    ...overrides,
  };
}

function apiResults() {
  return {
    scan_id: '11111111-1111-1111-1111-111111111111',
    brand: 'acmecorp.com',
    scan_pass: 1,
    online_enrich: false,
    inspect_websites: true,
    generated: 1,
    tiers: { CRITICAL: 0, HIGH: 1, WATCH: 0, LOW: 0 },
    impact: {
      harm_category: 'Aggregate',
      triage_hours: 1.5,
      exposure_low: '$1,000',
      exposure_high: '$3,000',
      defensive_cost: '$500',
      note: 'Modeled aggregate, not per finding.',
    },
    findings: [
      // The API omits top-level domain; normalization must derive it.
      { ...finding(), domain: undefined },
    ],
    geo: [],
    clusters: [cluster()],
    completed_at: '2026-01-01T00:00:00+00:00',
  };
}

test('normalizes current API findings and preserves every current field', () => {
  const raw = apiResults();
  const normalized = normalizeScanResults(raw);
  const f = normalized.findings[0];
  assert.equal(f.domain, 'fixture.example');
  assert.equal(raw.findings[0].domain, undefined, 'input must not be mutated');
  assert.equal(f.status, 'FIXTURE');
  assert.equal(f.confidence_score, 40);
  assert.equal(f.confidence_level, 'LOW');
  assert.equal(f.score, 62);
  assert.notEqual(f.score, f.confidence_score);
  assert.deepEqual(f.confidence_factors, [
    'Fixture DNS data (synthetic; not live corroboration)',
  ]);
  assert.deepEqual(f.confidence_missing, [
    'Third-party threat intelligence not provided',
  ]);
  assert.equal(f.business_impact.impact_level, 'MODERATE');
  assert.equal(f.business_impact.summary, 'Per-finding impact summary.');
  assert.equal(normalized.impact.harm_category, 'Aggregate');
  assert.notEqual(f.business_impact.summary, normalized.impact.note);
  assert.equal(f.initial_score, 55);
  assert.equal(f.initial_tier, 'WATCH');
  assert.equal(f.facts.tls_observed_at, FRESH);
  assert.equal(f.facts.tls_not_before, '2020-01-01T00:00:00+00:00');
  assert.equal(f.inspection.screenshots.viewport.path, 'opaque-ref-1');
  assert.equal(normalized.impact.triage_hours, 1.5);
});

test('preserves full cluster model including cores, bridges, cohesion, edges, and provenance', () => {
  const cluster = normalizeScanResults(apiResults()).clusters[0];
  assert.deepEqual(cluster.ips, ['203.0.113.10', '198.51.100.20']);
  assert.equal(cluster.relationship_level, 'strong_cores_with_weak_links');
  assert.equal(cluster.core_confidence, 48);
  assert.equal(cluster.cohesion.confidence, 21);
  assert.equal(cluster.cohesion.method, 'maximum-spanning-tree bottleneck across strong cores');
  assert.equal(cluster.cores[0].source, 'fixture');
  assert.equal(cluster.bridges[0].strength, 18);
  assert.equal(cluster.edges[0].provenance, 'current');
  assert.equal(cluster.members[0].membership_class, 'core');
  assert.equal(cluster.data_source, 'fixture');
});

test('does not invent confidence or impact when the backend returns null', () => {
  const raw = apiResults();
  raw.findings[0] = {
    ...raw.findings[0],
    facts: null,
    confidence_score: null,
    confidence_level: null,
    confidence_factors: [],
    confidence_missing: [],
    business_impact: null,
    initial_score: null,
    initial_tier: null,
    inspection: null,
  };
  const f = normalizeScanResults(raw).findings[0];
  assert.equal(f.facts, null);
  assert.equal(f.confidence_score, null);
  assert.equal(f.confidence_level, null);
  assert.equal(f.business_impact, null);
  assert.equal(f.initial_score, null);
  assert.equal(f.inspection, null);
});

test('status and risk labels contain no obsolete SAFE/PRECRIME semantics', () => {
  assert.equal(formatStatusLabel('FIXTURE'), 'Fixture');
  assert.equal(formatStatusLabel('LIVE INFRA'), 'Active Site');
  assert.equal(formatStatusLabel('DRIFT DETECTED'), 'Sudden Change');
  assert.equal(formatStatusLabel('UNRESOLVED'), 'Unresolved');
  assert.equal(formatRiskLevel(20), 'Low');
  assert.equal(formatRiskLevel(20, 'FIXTURE'), 'Fixture / Modeled');
  assert.doesNotMatch(formatStatusLabel('FIXTURE'), /safe|precrime/i);
  assert.doesNotMatch(formatRiskLevel(20), /safe/i);
});

test('FIXTURE findings are not treated as live', () => {
  const f = normalizeScanResults(apiResults()).findings[0];
  assert.equal(isLiveFinding(f), false);
  const live = { ...f, status: 'LIVE INFRA' };
  assert.equal(isLiveFinding(live), true);
});

test('DNS freshness distinguishes fixture, unavailable, unknown, stale, and observed', () => {
  assert.match(describeDnsFreshness(facts()), /Fixture/i);
  assert.match(describeDnsFreshness(facts({ source: 'LIVE PUBLIC', dns_status: 'timeout' })), /Unavailable/i);
  assert.match(describeDnsFreshness(facts({ source: 'LIVE PUBLIC', dns_status: 'resolved', observed_at: null })), /Unknown freshness/i);
  assert.match(describeDnsFreshness(facts({ source: 'LIVE PUBLIC', dns_status: 'resolved', observed_at: STALE })), /Stale/i);
  assert.match(describeDnsFreshness(facts({ source: 'LIVE PUBLIC', dns_status: 'resolved', observed_at: FRESH })), /Observed/i);
  assert.match(describeDnsFreshness(facts({ source: 'LIVE PUBLIC', dns_status: 'nxdomain' })), /NXDOMAIN/i);
});

test('TLS observation time is represented separately from validity metadata', () => {
  const current = facts({ source: 'LIVE PUBLIC', dns_status: 'resolved', observed_at: FRESH });
  assert.match(describeTlsFreshness(current), /Observed/i);
  assert.equal(current.tls_not_before, '2020-01-01T00:00:00+00:00');
  assert.match(
    describeTlsFreshness(facts({ source: 'LIVE PUBLIC', tls_observed_at: null })),
    /Unknown freshness/i
  );
  assert.match(
    describeTlsFreshness(facts({ source: 'LIVE PUBLIC', tls_observed_at: STALE })),
    /Stale/i
  );
});

test('threat-intelligence evidence distinguishes match, no-match, unavailable, and stale', () => {
  const base = normalizeScanResults(apiResults()).findings[0];
  assert.equal(
    threatIntelEvidence({ ...base, confidence_factors: ['Threat-intelligence queried (no reports observed)'], confidence_missing: [] }).kind,
    'no_match'
  );
  assert.equal(
    threatIntelEvidence({ ...base, confidence_factors: ['Threat-intelligence hit reported by VirusTotal at 2026-01-01'], confidence_missing: [] }).kind,
    'match'
  );
  assert.equal(
    threatIntelEvidence({ ...base, confidence_factors: [], confidence_missing: ['Third-party threat intelligence not provided'] }).kind,
    'unavailable'
  );
  assert.equal(
    threatIntelligenceStale(base),
    'stale'
  );
  assert.equal(
    threatIntelEvidence({ ...base, confidence_factors: [], confidence_missing: [] }).kind,
    'unknown'
  );
});

function threatIntelligenceStale(base) {
  return threatIntelEvidence({
    ...base,
    confidence_factors: [],
    confidence_missing: ['Threat-intelligence evidence is stale'],
  }).kind;
}

test('filters select current statuses and contain no obsolete SAFE/PRECRIME modes', () => {
  const base = normalizeScanResults(apiResults()).findings[0];
  const findings = [
    { ...base, domain: 'fixture.example', status: 'FIXTURE', tier: 'HIGH' },
    { ...base, domain: 'live.example', candidate: candidate('live.example'), status: 'LIVE INFRA', tier: 'HIGH' },
    { ...base, domain: 'drift.example', candidate: candidate('drift.example'), status: 'DRIFT DETECTED', tier: 'WATCH' },
    { ...base, domain: 'low.example', candidate: candidate('low.example'), status: 'UNRESOLVED', tier: 'LOW' },
  ];
  assert.deepEqual(
    filterFindings(findings, 'FIXTURE', '').map((f) => f.domain),
    ['fixture.example']
  );
  assert.deepEqual(
    filterFindings(findings, 'LIVE', '').map((f) => f.domain),
    ['live.example']
  );
  assert.deepEqual(
    filterFindings(findings, 'DRIFT', '').map((f) => f.domain),
    ['drift.example']
  );
  assert.deepEqual(
    filterFindings(findings, 'LOW', '').map((f) => f.domain),
    ['low.example']
  );
  assert.deepEqual(
    filterFindings(findings, 'ALL', 'drift.example').map((f) => f.domain),
    ['drift.example']
  );
  assert.equal(FINDING_FILTERS.some((f) => /safe|precrime/i.test(f.id)), false);
});

test('scan request contains only current FastAPI fields', () => {
  const request = buildScanRequest(' Example.com ', 1, false, false);
  assert.deepEqual(request, {
    brand: 'Example.com',
    scan_pass: 1,
    online_enrich: false,
    inspect_websites: false,
  });
  assert.equal('max_candidates' in request, false);
});

test('scan lifecycle status helpers match the current API states', () => {
  assert.equal(isTerminalScanStatus('complete'), true);
  assert.equal(isTerminalScanStatus('failed'), true);
  assert.equal(isTerminalScanStatus('pending'), false);
  assert.equal(isActiveScanStatus('running'), true);
  assert.equal(isActiveScanStatus('complete'), false);
});

test('frontend source contains no obsolete PRECRIME/SAFE/legacy-enrichment assumptions', () => {
  const root = fileURLToPath(new URL('../src/', import.meta.url));

  function walk(dir) {
    return readdirSync(dir).flatMap((entry) => {
      const full = join(dir, entry);
      return statSync(full).isDirectory() ? walk(full) : [full];
    });
  }

  const obsolete =
    /\bPRECRIME\b|\bprecrime\b|\bpreCrime\b|status\s*===\s*['"]SAFE['"]|status\s*===\s*['"]PRECRIME['"]|\bis_live\b|\bis_mail_enabled\b|\benrichment\b/;

  for (const file of walk(root)) {
    const text = readFileSync(file, 'utf8');
    assert.doesNotMatch(text, obsolete, `obsolete assumption found in ${file}`);
  }
});
