// DIE-07B: investigation -> persisted intelligence display workflow.
// The harness is the repository's existing node:test + mocked-fetch browser
// stand-in (see api-reliability.test.mjs). There is no live backend and no real
// browser/DOM here; a real-browser workflow would require a disposable backend
// and a DOM-capable runner and is explicitly NOT claimed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { apiFetch } from '../src/api/client.ts';
import {
  buildScanRequest,
  isActiveScanStatus,
  isTerminalScanStatus,
  normalizeScanResults,
} from '../src/api/normalize.ts';
import {
  INTELLIGENCE_SCOPE_NOTE,
  attributionNotice,
  buildIntelligenceCategories,
} from '../src/lib/presentation.ts';
import { subscribeUnauthorized } from '../src/app/auth/sessionEvents.ts';

const ORG = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
const SCAN_ID = 'b78a2bbc-1b70-4b25-a5b1-8673ff241801';
const OBSERVED = new Date(Date.now() - 60_000).toISOString();

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function withMockBrowser(handler) {
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const entry = {
      url: String(url),
      method: (init.method || 'GET').toUpperCase(),
      headers: Object.fromEntries(new Headers(init.headers || {}).entries()),
      body: init.body ? JSON.parse(String(init.body)) : undefined,
      credentials: init.credentials,
    };
    calls.push(entry);
    return handler(entry, calls.length);
  };
  return { calls, restore: () => { globalThis.fetch = originalFetch; } };
}

function finding(overrides = {}) {
  return {
    brand: 'acmecorp.example',
    candidate: {
      domain: 'acmecorp-login.example', ascii_form: 'acmecorp-login.example',
      registrable: 'example.com', family: 'combosquat', rule: 'suffix_addition',
      technique: 'combosquatting', importance: 'High', weight: 70, provenance: {},
    },
    facts: {
      a_records: ['8.8.8.8'], aaaa_records: [], mx_records: [], ns_records: [],
      spf: null, dmarc: null, created_days_ago: 12, registrar: 'Controlled Registrar',
      asn: 'AS15169', asn_org: 'Google LLC', country: 'US', region: null,
      netblock: '8.8.8.0/24', infra_role: null, rdns: 'dns.google',
      abuse_contact: null, past_ips: [], tls_issuer: null, tls_subject: null,
      tls_sans: [], tls_not_before: null, tls_not_after: null, tls_fingerprint: null,
      tls_observed_at: null, source: 'LIVE PUBLIC', dns_status: 'resolved',
      observed_at: OBSERVED,
    },
    signals: [], tier: 'WATCH', score: 42, similarity_pct: 94,
    mutation_type: 'Suffix token addition', status: 'LIVE INFRA',
    confidence_factors: [], confidence_missing: [],
    evidence_observations: [{
      provider_id: 'ipinfo_lite', upstream_source: 'IPinfo Lite',
      provenance: 'PROVIDER_REPORTED', observed_at: OBSERVED,
      observation_id: 'obs-1', domain: '8.8.8.8', evidence_type: 'IP_INFRASTRUCTURE',
      dimension: 'INTELLIGENCE', polarity: 'POSITIVE', fingerprint: 'fp-1',
      status: 'OBSERVED', value: 'AS15169',
    }],
    threat_assessment: { assessment_version: 'cp91d-1', threat_risk_tier: 'WATCH' },
    verification: { observation: 'CURRENT_OBSERVATION', dns: 'RESOLVING' },
    ...overrides,
  };
}

function resultsPayload() {
  return {
    scan_id: SCAN_ID, brand: 'acmecorp.example', scan_pass: 1,
    online_enrich: true, inspect_websites: false, generated: 1,
    tiers: { WATCH: 1 }, impact: {}, findings: [finding()], geo: [], clusters: [],
    evidence_tier_counts: { WATCH: 1 }, completed_at: OBSERVED,
  };
}

function categoriesFor(findingDto) {
  return Object.fromEntries(
    buildIntelligenceCategories(findingDto).map((category) => [category.key, category])
  );
}

function row(category, labelFragment) {
  return category.rows.find((item) => item.label.includes(labelFragment));
}

async function loadPersistedIntelligence(mock) {
  const request = buildScanRequest('  acmecorp.example ', 1, true, false);
  const start = await apiFetch('/api/scan', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(request),
  });
  assert.equal(start.status, 200);
  const started = await start.json();
  assert.equal(started.scan_id, SCAN_ID);

  let statusPayload;
  do {
    const statusResponse = await apiFetch(`/api/scan/${SCAN_ID}/status`, {
      headers: { 'X-Organization-Id': ORG },
    });
    assert.equal(statusResponse.status, 200);
    statusPayload = await statusResponse.json();
  } while (isActiveScanStatus(statusPayload.status));
  assert.equal(statusPayload.organization_id, ORG);
  assert.ok(isTerminalScanStatus(statusPayload.status));

  const resultsResponse = await apiFetch(`/api/scan/${SCAN_ID}/results`, {
    headers: { 'X-Organization-Id': ORG },
  });
  assert.equal(resultsResponse.status, 200);
  const normalized = normalizeScanResults(await resultsResponse.json());
  return { request, statusPayload, normalized };
}

test('complete investigation displays persisted intelligence with accurate ASN and country labels', async () => {
  const mock = withMockBrowser((call) => {
    if (call.url === '/api/scan' && call.method === 'POST') {
      return jsonResponse({ scan_id: SCAN_ID, status: 'pending', message: 'started' });
    }
    if (call.url.endsWith('/status')) {
      return jsonResponse({
        scan_id: SCAN_ID, organization_id: ORG, status: 'complete',
        progress_pct: 100, current_step: 'persisting results',
        domains_total: 1, domains_processed: 1, findings_so_far: 1,
        started_at: OBSERVED, updated_at: OBSERVED, error: null,
      });
    }
    if (call.url.endsWith('/results')) return jsonResponse(resultsPayload());
    if (call.url.startsWith('/api/scans?')) {
      return jsonResponse({
        items: [{ scan_id: SCAN_ID, brand: 'acmecorp.example', status: 'complete',
          progress_pct: 100, current_step: 'done', findings_count: 1,
          created_at: OBSERVED, started_at: OBSERVED, completed_at: OBSERVED }],
        next_offset: null,
      });
    }
    return jsonResponse({ detail: 'not found' }, 404);
  });
  try {
    const { request, normalized } = await loadPersistedIntelligence(mock);
    assert.deepEqual(request, {
      brand: 'acmecorp.example', scan_pass: 1, online_enrich: true, inspect_websites: false,
    });
    assert.equal(normalized.findings[0].domain, 'acmecorp-login.example');

    const grouped = categoriesFor(normalized.findings[0]);
    const asn = row(grouped.ip_infrastructure, 'ASN organization');
    const country = row(grouped.registration, 'Country');
    assert.equal(asn.value, 'Google LLC');
    assert.match(asn.label, /network operator, not website owner/);
    assert.equal(country.value, 'US');
    assert.match(country.label, /not a (physical )?hosting location/);
    assert.match(INTELLIGENCE_SCOPE_NOTE, /not website owners/);
    assert.match(attributionNotice(normalized.findings[0]), /CC BY-SA 4\.0/);
    assert.match(row(grouped.source_provenance, 'Observation').value, /PROVIDER_REPORTED/);
    assert.ok(!grouped.registration.rows.some((item) => item.value === 'Google LLC'));

    const historyResponse = await apiFetch('/api/scans?limit=20&offset=0', {
      headers: { 'X-Organization-Id': ORG },
    });
    assert.equal(historyResponse.status, 200);
    const history = await historyResponse.json();
    assert.equal(history.items[0].scan_id, SCAN_ID);
    assert.equal(history.items[0].findings_count, 1);
  } finally {
    mock.restore();
  }
});

test('refresh of the persisted scan preserves normalized intelligence', async () => {
  const mock = withMockBrowser((call) => {
    if (call.url === '/api/scan' && call.method === 'POST') {
      return jsonResponse({ scan_id: SCAN_ID, status: 'pending', message: 'started' });
    }
    if (call.url.endsWith('/status')) {
      return jsonResponse({
        scan_id: SCAN_ID, organization_id: ORG, status: 'complete', progress_pct: 100,
        current_step: 'done', domains_total: 1, domains_processed: 1,
        findings_so_far: 1, started_at: OBSERVED, updated_at: OBSERVED, error: null,
      });
    }
    if (call.url.endsWith('/results')) return jsonResponse(resultsPayload());
    return jsonResponse({ detail: 'not found' }, 404);
  });
  try {
    const first = await loadPersistedIntelligence(mock);
    const secondResponse = await apiFetch(`/api/scan/${SCAN_ID}/results`, {
      headers: { 'X-Organization-Id': ORG },
    });
    const second = normalizeScanResults(await secondResponse.json());
    assert.deepEqual(second, first.normalized);
    assert.deepEqual(
      categoriesFor(second.findings[0]),
      categoriesFor(first.normalized.findings[0]),
    );
    assert.equal(second.findings[0].facts.asn, 'AS15169');
  } finally {
    mock.restore();
  }
});

test('foreign-tenant denial is contained without expiring the session', async () => {
  const source = readFileSync(new URL('../src/app/pages/ScanPage.tsx', import.meta.url), 'utf8');
  assert.match(source, /statusRes\.status === 403 \|\| statusRes\.status === 404/);
  assert.match(source, /setScanResults\(null\)/);
  assert.match(source, /switchOrganization\(statusPayload\.organization_id\)/);

  const mock = withMockBrowser(() => jsonResponse({ detail: 'Scan not found' }, 404));
  let unauthorized = 0;
  const unsubscribe = subscribeUnauthorized(() => { unauthorized += 1; });
  try {
    const denied = await apiFetch(`/api/scan/${SCAN_ID}/results`, {
      headers: { 'X-Organization-Id': ORG },
    });
    assert.equal(denied.status, 404);
    assert.equal(unauthorized, 0);
    assert.equal(mock.calls[0].credentials, 'include');
  } finally {
    unsubscribe();
    mock.restore();
  }
});
