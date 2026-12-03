import assert from 'node:assert/strict';
import test from 'node:test';

import { apiFetch, isCrossOriginUrl, resolveApiUrl } from '../src/api/client.ts';
import {
  AuthApiError,
  acceptInvitation,
  confirmPasswordReset,
  fetchMe,
  login,
  logout,
  readCsrfToken,
  requestPasswordReset,
} from '../src/api/auth.ts';
import {
  createInvitation,
  createOrganization,
  deactivateOrganization,
  fetchOrganizations,
  removeMember,
  transferOwnership,
  updateMemberRole,
  updateOrganization,
} from '../src/api/organizations.ts';
import {
  buildScanRequest,
  isActiveScanStatus,
  isTerminalScanStatus,
  normalizeFinding,
  normalizeScanResults,
} from '../src/api/normalize.ts';
import {
  formatRiskLevel,
  formatStatusLabel,
  getPlainTakeaway,
  getPrimaryIp,
  getRecommendedStep,
} from '../src/lib/presentation.ts';

function jsonResponse(body, status = 200) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function withMockBrowser({ cookie = '', handler }) {
  const originalFetch = globalThis.fetch;
  const originalDocument = globalThis.document;
  const calls = [];

  globalThis.document = { cookie };
  globalThis.fetch = async (url, init = {}) => {
    const headers = Object.fromEntries(new Headers(init.headers || {}).entries());
    const entry = {
      url: String(url),
      method: (init.method || 'GET').toUpperCase(),
      headers,
      credentials: init.credentials,
      body: init.body ? JSON.parse(String(init.body)) : undefined,
    };
    calls.push(entry);
    return handler(entry);
  };

  return {
    calls,
    restore() {
      globalThis.fetch = originalFetch;
      globalThis.document = originalDocument;
    },
  };
}

test('readCsrfToken supports development and __Host- cookie names', () => {
  const originalDocument = globalThis.document;
  try {
    globalThis.document = { cookie: 'other=1; proteus_csrf=dev-token%3D1' };
    assert.equal(readCsrfToken(), 'dev-token=1');

    globalThis.document = { cookie: '__Host-proteus_csrf=prod-token%2F2' };
    assert.equal(readCsrfToken(), 'prod-token/2');

    globalThis.document = { cookie: '' };
    assert.equal(readCsrfToken(), null);
  } finally {
    globalThis.document = originalDocument;
  }
});

test('auth client handles 200 session, 401 unauthenticated null, and 500 server failure', async () => {
  const sessionPayload = {
    user: {
      id: 'u-1',
      email: 'analyst@example.com',
      display_name: 'Analyst',
      status: 'active',
      email_verified_at: '2026-01-01T00:00:00Z',
      created_at: '2026-01-01T00:00:00Z',
    },
    csrf_token: 'csrf-123',
    session: {
      expires_at: '2026-02-01T00:00:00Z',
      idle_expires_at: '2026-01-02T00:00:00Z',
    },
  };

  const mock = withMockBrowser({
    cookie: 'proteus_csrf=csrf-123',
    handler: async (call) => {
      if (call.url === '/api/auth/me' && call.headers['x-case'] === undefined) {
        if (mock.calls.length === 1) return jsonResponse(sessionPayload, 200);
        if (mock.calls.length === 2) return jsonResponse({ detail: 'Not authenticated' }, 401);
        return new Response('Upstream error', { status: 502, headers: { 'content-type': 'text/plain' } });
      }
      return jsonResponse({}, 404);
    },
  });

  try {
    const me = await fetchMe();
    assert.equal(me?.user.email, 'analyst@example.com');
    assert.equal(mock.calls[0].credentials, 'include');
    assert.equal(mock.calls[0].headers['x-csrf-token'], undefined);

    const anon = await fetchMe();
    assert.equal(anon, null);

    await assert.rejects(
      () => fetchMe(),
      (err) => err instanceof AuthApiError && err.status === 502 && err.message === 'Request failed'
    );
  } finally {
    mock.restore();
  }
});

test('auth mutations attach CSRF header, JSON payloads, and surface backend detail errors', async () => {
  const mock = withMockBrowser({
    cookie: 'proteus_csrf=tok-xyz',
    handler: async (call) => {
      if (call.url === '/api/auth/login') {
        if (call.body?.password === 'wrong') {
          return jsonResponse({ detail: 'Invalid email or password' }, 401);
        }
        return jsonResponse({
          user: {
            id: 'u-1',
            email: call.body.email,
            display_name: null,
            status: 'active',
            email_verified_at: null,
            created_at: '2026-01-01T00:00:00Z',
          },
          csrf_token: 'tok-xyz',
          session: { expires_at: '2026-02-01T00:00:00Z', idle_expires_at: '2026-01-02T00:00:00Z' },
        });
      }
      if (call.url === '/api/auth/logout') return new Response(null, { status: 204 });
      if (call.url === '/api/auth/invitations/accept') return jsonResponse({ user: { id: 'u-2' }, csrf_token: 'new', session: {} }, 201);
      if (call.url === '/api/auth/password-reset/request') return jsonResponse({ message: 'Accepted' }, 202);
      if (call.url === '/api/auth/password-reset/confirm') return new Response(null, { status: 204 });
      return jsonResponse({ detail: 'Not found' }, 404);
    },
  });

  try {
    await assert.rejects(
      () => login('analyst@example.com', 'wrong'),
      (err) => err instanceof AuthApiError && err.status === 401 && err.message === 'Invalid email or password'
    );
    const okLogin = await login('analyst@example.com', 'correct-pass');
    assert.equal(okLogin.user.email, 'analyst@example.com');

    await logout();
    await acceptInvitation({ token: 'inv-1', email: 'new@example.com', password: 'pw', display_name: 'New' });
    const resetRes = await requestPasswordReset('analyst@example.com');
    assert.equal(resetRes.message, 'Accepted');
    await confirmPasswordReset('rst-1', 'new-secret');

    for (const call of mock.calls) {
      assert.equal(call.method, 'POST');
      assert.equal(call.credentials, 'include');
      assert.equal(call.headers['x-csrf-token'], 'tok-xyz');
      if (call.body !== undefined) {
        assert.equal(call.headers['content-type'], 'application/json');
      } else {
        assert.equal(call.headers['content-type'], undefined);
      }
    }
    assert.deepEqual(mock.calls.at(-1)?.body, { token: 'rst-1', new_password: 'new-secret' });
  } finally {
    mock.restore();
  }
});

test('organization client sends CSRF tokens and handles 204 & error responses cleanly', async () => {
  const mock = withMockBrowser({
    cookie: '__Host-proteus_csrf=org-csrf',
    handler: async (call) => {
      if (call.url === '/api/organizations' && call.method === 'GET') {
        return jsonResponse([{ id: 'org-1', name: 'SecOps', slug: 'secops', kind: 'shared', status: 'active', owner_user_id: 'u-1', role: 'owner', created_at: '2026-01-01T00:00:00Z' }]);
      }
      if (call.url === '/api/organizations' && call.method === 'POST') {
        return jsonResponse({ id: 'org-2', name: call.body.name, slug: call.body.slug ?? 'team', kind: 'shared', status: 'active', owner_user_id: 'u-1', role: 'owner', created_at: '2026-01-01T00:00:00Z' }, 201);
      }
      if (call.url === '/api/organizations/org-2' && call.method === 'PATCH') {
        return jsonResponse({ id: 'org-2', name: call.body.name, slug: 'team', kind: 'shared', status: 'active', owner_user_id: 'u-1', role: 'owner', created_at: '2026-01-01T00:00:00Z' });
      }
      if (call.url === '/api/organizations/org-2/invitations' && call.method === 'POST') {
        return jsonResponse({ detail: 'Role not permitted' }, 403);
      }
      if (call.url === '/api/organizations/org-2/members/u-2' && call.method === 'PATCH') {
        return jsonResponse({ user_id: 'u-2', email: 'm@example.com', display_name: null, role: call.body.role, status: 'active', created_at: '2026-01-01T00:00:00Z' });
      }
      if (call.url === '/api/organizations/org-2/members/u-2' && call.method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      if (call.url === '/api/organizations/org-2/transfer-ownership') {
        return jsonResponse({ ok: true });
      }
      if (call.url === '/api/organizations/org-2/deactivate') {
        return jsonResponse({ id: 'org-2', status: 'inactive' });
      }
      return jsonResponse({ detail: 'Unhandled' }, 500);
    },
  });

  try {
    const orgs = await fetchOrganizations();
    assert.equal(orgs.length, 1);
    assert.equal(mock.calls[0].headers['x-csrf-token'], undefined);

    const created = await createOrganization('Blue Team', 'blue-team');
    assert.equal(created.slug, 'blue-team');
    await updateOrganization('org-2', { name: 'Blue Team Renamed' });

    await assert.rejects(
      () => createInvitation('org-2', 'x@example.com', 'admin'),
      (err) => err instanceof AuthApiError && err.status === 403 && err.message === 'Role not permitted'
    );

    const updatedMember = await updateMemberRole('org-2', 'u-2', 'member');
    assert.equal(updatedMember.role, 'member');
    await removeMember('org-2', 'u-2');
    await transferOwnership('org-2', 'u-3');
    const deactivated = await deactivateOrganization('org-2');
    assert.equal(deactivated.status, 'inactive');

    for (const call of mock.calls.slice(1)) {
      assert.equal(call.headers['x-csrf-token'], 'org-csrf');
      assert.equal(call.credentials, 'include');
    }
  } finally {
    mock.restore();
  }
});

test('scan lifecycle progress, empty results, and failure states behave consistently', () => {
  const req = buildScanRequest('  acmecorp.com  ', 2, false, false);
  assert.deepEqual(req, {
    brand: 'acmecorp.com',
    scan_pass: 2,
    online_enrich: false,
    inspect_websites: false,
  });

  const timeline = [
    { status: 'pending', progress_pct: 0, domains_total: 40, domains_processed: 0 },
    { status: 'running', progress_pct: 45, domains_total: 40, domains_processed: 18 },
    { status: 'complete', progress_pct: 100, domains_total: 40, domains_processed: 40 },
    { status: 'failed', progress_pct: 60, error: 'Database session timeout' },
  ];

  assert.equal(isActiveScanStatus(timeline[0].status), true);
  assert.equal(isTerminalScanStatus(timeline[0].status), false);
  assert.equal(isActiveScanStatus(timeline[1].status), true);
  assert.equal(isTerminalScanStatus(timeline[2].status), true);
  assert.equal(isActiveScanStatus(timeline[2].status), false);
  assert.equal(isTerminalScanStatus(timeline[3].status), true);
  assert.equal(timeline[3].error, 'Database session timeout');

  const emptyNormalized = normalizeScanResults({
    scan_id: 'scan-empty',
    brand: 'acmecorp.com',
    scan_pass: 1,
    online_enrich: false,
    inspect_websites: false,
    generated: 40,
    tiers: { CRITICAL: 0, HIGH: 0, WATCH: 0, LOW: 0 },
    impact: {
      harm_category: 'Low Immediate Exposure',
      triage_hours: 0,
      exposure_low: '$0',
      exposure_high: '$0',
      defensive_cost: '$0',
      note: 'No active findings.',
    },
    findings: [],
    geo: [],
    clusters: [],
    completed_at: '2026-01-01T00:00:00Z',
  });

  assert.deepEqual(emptyNormalized.findings, []);
  assert.deepEqual(emptyNormalized.clusters, []);
  assert.deepEqual(emptyNormalized.geo, []);
  assert.equal(emptyNormalized.generated, 40);
});

test('finding normalization and presentation handle unresolved and drift states cleanly', () => {
  const baseCandidate = {
    domain: 'acmec0rp.com',
    ascii_form: 'acmec0rp.com',
    registrable: 'acmec0rp.com',
    family: 'homoglyph',
    rule: 'digit_sub',
    technique: 'homoglyph',
    importance: 'High',
    weight: 70,
    provenance: {},
  };

  const unresolved = normalizeFinding({
    brand: 'acmecorp.com',
    candidate: baseCandidate,
    facts: null,
    signals: [],
    tier: 'LOW',
    score: 22,
    similarity_pct: 91,
    mutation_type: 'Homoglyph',
    status: 'UNRESOLVED',
    osint: {},
    osint_matrix: {},
    timeline: [],
    dna: null,
    drift: false,
    drift_data: null,
    inspection: null,
    confidence_score: null,
    confidence_level: null,
    confidence_factors: [],
    confidence_missing: [],
    business_impact: null,
    signal_total: null,
    score_capped: false,
    initial_score: null,
    initial_tier: null,
    initial_signals: null,
  });

  assert.equal(unresolved.domain, 'acmec0rp.com');
  assert.equal(getPrimaryIp(unresolved), 'No active IP');
  assert.equal(formatStatusLabel(unresolved.status), 'Unresolved');
  assert.equal(formatRiskLevel(unresolved.score, unresolved.status), 'Low');
  // CP9.1B: legacy findings without verification must not assert a hosting fact.
  assert.match(getPlainTakeaway(unresolved), /Verification not recorded/);
  assert.match(getRecommendedStep(unresolved), /Review verification evidence/);

  const drift = {
    ...unresolved,
    status: 'DRIFT DETECTED',
    score: 82,
    tier: 'CRITICAL',
    drift: true,
  };
  assert.equal(formatStatusLabel(drift.status), 'Sudden Change');
  assert.equal(formatRiskLevel(drift.score, drift.status), 'Critical');
  assert.match(getPlainTakeaway(drift), /observed change/);
  assert.match(getRecommendedStep(drift), /takedown notice/i);
});

test('apiFetch keeps relative /api paths in dev/same-origin and omits credentials/custom headers on cross-origin Railway URLs', async () => {
  const originalWindow = globalThis.window;
  const mock = withMockBrowser({
    cookie: '',
    handler: async () => jsonResponse({ ok: true }, 200),
  });

  try {
    globalThis.window = { location: { origin: 'https://ais-dev-example.run.app' } };
    assert.equal(resolveApiUrl('/api/scan'), '/api/scan');
    assert.equal(resolveApiUrl('/assets/logo.png'), '/assets/logo.png');
    assert.equal(isCrossOriginUrl('/api/scan'), false);
    assert.equal(isCrossOriginUrl('https://proteus.up.railway.app/api/ai/assistant'), true);

    const devRes = await apiFetch('/api/ai/assistant', {
      method: 'POST',
      body: JSON.stringify({ message: 'status' }),
    });
    assert.equal(devRes.status, 200);
    assert.equal(mock.calls[0].url, '/api/ai/assistant');
    assert.equal(mock.calls[0].headers['content-type'], 'application/json');
    assert.equal(mock.calls[0].headers['x-csrf-token'], undefined);
    assert.equal(mock.calls[0].credentials, 'include');

    const prodRes = await apiFetch('https://proteus.up.railway.app/api/ai/assistant', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': 'stale-token',
        'X-Organization-Id': 'org-1',
      },
      body: JSON.stringify({ message: 'status' }),
    });
    assert.equal(prodRes.status, 200);
    assert.equal(mock.calls[1].url, 'https://proteus.up.railway.app/api/ai/assistant');
    assert.equal(mock.calls[1].headers['content-type'], 'application/json');
    assert.equal(mock.calls[1].headers['x-csrf-token'], undefined);
    assert.equal(mock.calls[1].headers['x-organization-id'], undefined);
    assert.equal(mock.calls[1].credentials, 'omit');
  } finally {
    globalThis.window = originalWindow;
    mock.restore();
  }
});
