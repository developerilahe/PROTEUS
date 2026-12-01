// DIE-07A: targeted, honest intelligence presentation. Read-only where the UI
// component is concerned; the presentation helpers are exercised directly.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  INTELLIGENCE_SCOPE_NOTE,
  NOT_COLLECTED,
  attributionNotice,
  buildIntelligenceCategories,
} from '../src/lib/presentation.ts';

const root = fileURLToPath(new URL('../', import.meta.url));
const panel = readFileSync(join(root, 'src/components/DomainAiPanel.tsx'), 'utf8');
const FRESH = new Date(Date.now() - 60_000).toISOString();
const STALE = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString();

function finding(overrides = {}) {
  return {
    brand: 'acmecorp.com',
    domain: 'acmecorp.example',
    candidate: { domain: 'acmecorp.example', provenance: {} },
    facts: null,
    signals: [],
    tier: 'WATCH', score: 40, similarity_pct: 90,
    status: 'UNRESOLVED',
    confidence_missing: [],
    evidence_observations: [],
    ...overrides,
  };
}

function facts(overrides = {}) {
  return {
    a_records: [], aaaa_records: [], mx_records: [], ns_records: [],
    spf: null, dmarc: null, created_days_ago: null, registrar: null,
    asn: null, asn_org: null, country: null, region: null, netblock: null,
    infra_role: null, rdns: null, abuse_contact: null, past_ips: [],
    tls_issuer: null, tls_subject: null, tls_sans: [], tls_not_before: null,
    tls_not_after: null, tls_fingerprint: null, tls_observed_at: null,
    source: 'OFFLINE FIXTURE', dns_status: 'not_collected', observed_at: null,
    ...overrides,
  };
}

function categories(input) {
  return Object.fromEntries(
    buildIntelligenceCategories(input).map((category) => [category.key, category])
  );
}

function row(category, labelFragment) {
  return category.rows.find((item) => item.label.includes(labelFragment));
}

test('seven separated categories replace a single undifferentiated fact dump', () => {
  const result = buildIntelligenceCategories(finding());
  assert.deepEqual(result.map((item) => item.key), [
    'registration', 'dns', 'email_security', 'ip_infrastructure',
    'certificates', 'source_provenance', 'collection_failures',
  ]);
  assert.equal(new Set(result.map((item) => item.label)).size, 7);
});

test('values stay in their own category', () => {
  const grouped = categories(finding({
    facts: facts({
      source: 'LIVE PUBLIC', dns_status: 'resolved', observed_at: FRESH,
      registrar: 'Stub Registrar', created_days_ago: 42, country: 'US',
      a_records: ['203.0.113.10'], mx_records: ['mail.example'],
      spf: 'v=spf1 -all', dmarc: 'v=DMARC1; p=reject',
      asn: 'AS64500', asn_org: 'Stub Network Operator', netblock: '203.0.113.0/24',
      tls_issuer: 'Stub CA', tls_fingerprint: 'fp-1', tls_observed_at: FRESH,
    }),
  }));
  assert.equal(row(grouped.registration, 'Registrar').value, 'Stub Registrar');
  assert.equal(row(grouped.dns, 'A records').value, '203.0.113.10');
  assert.equal(row(grouped.email_security, 'MX records').value, 'mail.example');
  assert.equal(row(grouped.email_security, 'SPF').value, 'v=spf1 -all');
  assert.equal(row(grouped.ip_infrastructure, 'ASN organization').value, 'Stub Network Operator');
  assert.equal(row(grouped.certificates, 'Issuer').value, 'Stub CA');
  assert.ok(!grouped.registration.rows.some((item) => item.value === '203.0.113.10'));
  assert.ok(!grouped.ip_infrastructure.rows.some((item) => item.value === 'Stub Registrar'));
});

test('ASN organization and country are never mislabelled as owner or hosting', () => {
  const grouped = categories(finding({ facts: facts({ asn_org: 'Stub Net', country: 'US' }) }));
  for (const category of Object.values(grouped)) {
    for (const item of category.rows) {
      if (/owner/i.test(item.label)) {
        assert.match(item.label, /not website owner/i, item.label);
      }
      if (/hosting location/i.test(item.label)) {
        assert.match(item.label, /not a hosting location/i, item.label);
      }
      assert.doesNotMatch(item.label, /physical hosting location/i);
    }
  }
  assert.match(row(grouped.ip_infrastructure, 'ASN organization').label, /network operator, not website owner/);
  assert.match(row(grouped.registration, 'Country').label, /not a hosting location/);
  assert.match(INTELLIGENCE_SCOPE_NOTE, /not website owners/);
  assert.match(INTELLIGENCE_SCOPE_NOTE, /not physical hosting locations/);
});

test('unavailable values stay unavailable instead of being inferred', () => {
  const grouped = categories(finding());
  assert.equal(row(grouped.registration, 'Registrar').value, NOT_COLLECTED);
  assert.equal(row(grouped.registration, 'Registration age').value, NOT_COLLECTED);
  assert.equal(row(grouped.registration, 'Country').value, NOT_COLLECTED);
  assert.equal(row(grouped.ip_infrastructure, 'ASN organization').value, NOT_COLLECTED);
  assert.equal(row(grouped.certificates, 'Issuer').value, NOT_COLLECTED);
  assert.equal(row(grouped.dns, 'A records').value, NOT_COLLECTED);
  assert.equal(row(grouped.email_security, 'DMARC').value, NOT_COLLECTED);
});

test('freshness and collection failures are separated from clean no-matches', () => {
  const current = categories(finding({
    facts: facts({ source: 'LIVE PUBLIC', dns_status: 'resolved', observed_at: FRESH }),
  }));
  assert.match(row(current.dns, 'DNS freshness').value, /^Observed /);

  const stale = categories(finding({
    facts: facts({
      source: 'LIVE PUBLIC', dns_status: 'resolved', observed_at: STALE,
      tls_fingerprint: 'fp-1', tls_observed_at: STALE,
    }),
  }));
  assert.match(row(stale.dns, 'DNS freshness').value, /^Stale /);
  assert.match(row(stale.certificates, 'TLS freshness').value, /^Stale /);

  const outages = categories(finding({
    confidence_missing: ['Third-party threat intelligence unavailable during this scan'],
    evidence_observations: [{
      provider_id: 'virustotal', upstream_source: 'VirusTotal',
      status: 'timeout', provenance: 'PROVIDER_REPORTED',
      observation_id: 'o1', domain: 'acmecorp.example', evidence_type: 'THREAT_REPORT',
      dimension: 'INTELLIGENCE', polarity: 'INCONCLUSIVE', fingerprint: 'f1',
    }],
  }));
  assert.ok(outages.collection_failures.rows.some((item) => /unavailable during this scan/.test(item.value)));
  assert.ok(outages.collection_failures.rows.some((item) => /virustotal: timeout/.test(item.value)));
  assert.ok(!outages.dns.rows.some((item) => /no-match/i.test(item.value)));
});

test('source provenance is explicit and attribution is conditional', () => {
  const grouped = categories(finding({
    evidence_observations: [{
      provider_id: 'ipinfo_lite', upstream_source: 'IPinfo Lite',
      status: 'OBSERVED', provenance: 'PROVIDER_REPORTED',
      observed_at: FRESH, observation_id: 'o2', domain: 'acmecorp.example',
      evidence_type: 'IP_INFRASTRUCTURE', dimension: 'INTELLIGENCE',
      polarity: 'POSITIVE', fingerprint: 'f2',
    }],
  }));
  assert.equal(grouped.source_provenance.rows.length, 1);
  assert.match(grouped.source_provenance.rows[0].value, /ipinfo_lite/);
  assert.match(grouped.source_provenance.rows[0].value, /provenance: PROVIDER_REPORTED/);
  assert.match(attributionNotice(finding({ evidence_observations: grouped.source_provenance.rows.length ? [{
    provider_id: 'ipinfo_lite', upstream_source: 'IPinfo Lite',
  }] : [] })), /CC BY-SA 4\.0/);
  assert.match(attributionNotice(finding({
    evidence_observations: [{ provider_id: 'whoisjson', upstream_source: 'WhoisJSON' }],
  })), /attribute where feasible/);
  assert.equal(attributionNotice(finding({
    evidence_observations: [{ provider_id: 'native_dns', upstream_source: 'System DNS' }],
  })), null);
  assert.match(categories(finding()).source_provenance.rows[0].value, /No evidence observations/);
});

test('panel uses the existing design system without a redesign', () => {
  assert.match(panel, /Collected Intelligence \(by source\)/);
  assert.match(panel, /buildIntelligenceCategories\(finding\)/);
  assert.match(panel, /attributionNotice\(finding\)/);
  assert.match(panel, /INTELLIGENCE_SCOPE_NOTE/);
  assert.match(panel, /className="ai-result-card"/);
  assert.match(panel, /className="ai-block"/);
  assert.match(panel, /className="ai-bullet-list"/);
  assert.doesNotMatch(panel, /dangerouslySetInnerHTML/);
  assert.match(panel, /role="status" aria-live="polite"/);
});
