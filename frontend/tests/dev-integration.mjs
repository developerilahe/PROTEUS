// Development integration probe. Not part of `npm test`.
//
// Requires the real FastAPI backend on 127.0.0.1:8000 (with PostgreSQL running)
// and the Vite dev server on 127.0.0.1:3000. Run with:
//   npm --prefix frontend run test:integration
//
// Always verifies SPA serving, proxy routing, and CP2-CP4 unauthenticated JSON
// rejection. When PROTEUS_TEST_EMAIL and PROTEUS_TEST_PASSWORD are set, logs in
// via /api/auth/login and exercises an offline-fixture scan end-to-end
// (online_enrich=false, inspect_websites=false) without touching external hosts.
import assert from 'node:assert/strict';

const BASE = (process.env.PROTEUS_FRONTEND_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
const TEST_EMAIL = process.env.PROTEUS_TEST_EMAIL || '';
const TEST_PASSWORD = process.env.PROTEUS_TEST_PASSWORD || '';
const TEST_ORG_ID = process.env.PROTEUS_ORGANIZATION_ID || '';

class CookieJar {
  constructor() {
    this.cookies = new Map();
  }

  absorb(res) {
    const setCookies =
      typeof res.headers.getSetCookie === 'function'
        ? res.headers.getSetCookie()
        : res.headers.get('set-cookie')
          ? [res.headers.get('set-cookie')]
          : [];
    for (const raw of setCookies) {
      if (!raw) continue;
      const [pair] = raw.split(';');
      const idx = pair.indexOf('=');
      if (idx <= 0) continue;
      const name = pair.slice(0, idx).trim();
      const val = pair.slice(idx + 1).trim();
      if (val) {
        this.cookies.set(name, val);
      } else {
        this.cookies.delete(name);
      }
    }
  }

  header() {
    return Array.from(this.cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  csrfToken() {
    const raw =
      this.cookies.get('proteus_csrf') || this.cookies.get('__Host-proteus_csrf') || '';
    return raw ? decodeURIComponent(raw) : '';
  }
}

const jar = new CookieJar();

async function req(path, init = {}) {
  const headers = new Headers(init.headers || {});
  const cookieHeader = jar.header();
  if (cookieHeader && !headers.has('cookie')) {
    headers.set('cookie', cookieHeader);
  }
  const method = (init.method || 'GET').toUpperCase();
  if (method !== 'GET' && !headers.has('origin')) {
    headers.set('origin', BASE);
  }
  const csrf = jar.csrfToken();
  if (method !== 'GET' && csrf && !headers.has('x-csrf-token')) {
    headers.set('x-csrf-token', csrf);
  }

  const res = await fetch(BASE + path, { ...init, headers });
  jar.absorb(res);
  const text = await res.text();
  return { res, text, ct: res.headers.get('content-type') || '' };
}

function isJson(ct) {
  return /application\/json/i.test(ct);
}

const report = { checks: [], scanId: null, organizationId: null, authenticatedMode: false };

function record(name, detail) {
  report.checks.push({ name, ...detail });
  console.log(`PASS ${name}${detail ? ` :: ${JSON.stringify(detail)}` : ''}`);
}

// 1. React entry document through Vite
{
  const { res, text, ct } = await req('/');
  assert.equal(res.status, 200);
  assert.match(ct, /text\/html/i);
  assert.match(text, /<div id="root"><\/div>/);
  assert.match(text, /\/src\/main\.tsx/);
  record('vite serves React entry document', { status: res.status, contentType: ct });
}

// 2. Non-API routes use Vite SPA fallback
{
  const { res, text, ct } = await req('/workbench');
  assert.equal(res.status, 200);
  assert.match(ct, /text\/html/i);
  assert.match(text, /<div id="root"><\/div>/);
  record('SPA fallback serves index.html for /workbench', { status: res.status });
}

// 3. Unauthenticated API calls must reach FastAPI as JSON 401 (never SPA HTML)
{
  const { res, text, ct } = await req('/api/scan/00000000-0000-0000-0000-000000000000/status');
  assert.equal(res.status, 401);
  assert.ok(isJson(ct), `expected JSON, got ${ct}`);
  assert.doesNotMatch(text, /<div id="root">/);
  record('unauthenticated scan status rejected as JSON 401', { status: res.status, contentType: ct });
}

{
  const { res, text, ct } = await req('/api/scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      brand: 'acmecorp.com',
      scan_pass: 1,
      online_enrich: false,
      inspect_websites: false,
    }),
  });
  assert.equal(res.status, 401);
  assert.ok(isJson(ct), `expected JSON, got ${ct}`);
  assert.doesNotMatch(text, /<div id="root">/);
  record('unauthenticated POST /api/scan rejected as JSON 401', { status: res.status });
}

if (!TEST_EMAIL || !TEST_PASSWORD) {
  console.log(
    'SKIP authenticated scan/export integration checks :: Set PROTEUS_TEST_EMAIL and PROTEUS_TEST_PASSWORD to run authenticated fixture scan checks.'
  );
  console.log(JSON.stringify({ summary: report }, null, 2));
  process.exit(0);
}

report.authenticatedMode = true;

// 4. Authenticate via /api/auth/login
{
  const { res, text, ct } = await req('/api/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: TEST_EMAIL, password: TEST_PASSWORD }),
  });
  assert.equal(res.status, 200, `Login failed (${res.status}): ${text}`);
  assert.ok(isJson(ct));
  assert.ok(jar.cookies.has('proteus_session') || jar.cookies.has('__Host-proteus_session'));
  assert.ok(jar.csrfToken(), 'expected CSRF cookie after login');
  record('authenticated via /api/auth/login', { status: res.status });
}

// 5. Select active organization
{
  const { res, text, ct } = await req('/api/organizations');
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  const orgs = JSON.parse(text);
  assert.ok(Array.isArray(orgs) && orgs.length > 0, 'expected at least one active organization');
  const chosen = TEST_ORG_ID ? orgs.find((o) => o.id === TEST_ORG_ID) : orgs[0];
  assert.ok(chosen, `organization ${TEST_ORG_ID} not found`);
  report.organizationId = chosen.id;
  record('loaded active organization', { organizationId: chosen.id, role: chosen.role });
}

// 6. Unknown scan ID as authenticated user returns JSON 404
{
  const { res, text, ct } = await req('/api/scan/00000000-0000-0000-0000-000000000000/status');
  assert.equal(res.status, 404, text);
  assert.ok(isJson(ct));
  assert.doesNotMatch(text, /<div id="root">/);
  record('unknown scan status returns JSON 404', { status: res.status });
}

// 7. Fixture scan creation through the proxy
{
  const { res, text, ct } = await req('/api/scan', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-organization-id': report.organizationId,
    },
    body: JSON.stringify({
      brand: 'acmecorp.com',
      scan_pass: 1,
      online_enrich: false,
      inspect_websites: false,
    }),
  });
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  const body = JSON.parse(text);
  assert.ok(body.scan_id);
  assert.ok(['pending', 'running'].includes(body.status));
  report.scanId = body.scan_id;
  record('fixture scan created via /api/scan', { status: res.status, scanStatus: body.status });
}

// 8. Status polling through the proxy
{
  let last;
  for (let i = 0; i < 240; i++) {
    const { res, text, ct } = await req(`/api/scan/${report.scanId}/status`);
    assert.equal(res.status, 200, text);
    assert.ok(isJson(ct));
    last = JSON.parse(text);
    if (last.status === 'complete' || last.status === 'failed') break;
    await new Promise((r) => setTimeout(r, 250));
  }
  assert.equal(last.status, 'complete', JSON.stringify(last));
  assert.equal(typeof last.progress_pct, 'number');
  assert.ok(last.domains_total > 0);
  assert.ok(last.domains_processed <= last.domains_total);
  record('scan status polling completed', {
    finalStatus: last.status,
    progress: `${last.domains_processed}/${last.domains_total}`,
  });
}

// 9. Results retrieval through the proxy
let results;
{
  const { res, text, ct } = await req(`/api/scan/${report.scanId}/results`);
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  results = JSON.parse(text);
  assert.equal(results.scan_id, report.scanId);
  assert.ok(Array.isArray(results.findings) && results.findings.length > 0);
  assert.ok(results.findings.every((f) => f.candidate && f.candidate.domain));
  assert.ok('impact' in results && 'clusters' in results);
  record('results retrieved from /api/scan/{id}/results', {
    findings: results.findings.length,
    clusters: results.clusters.length,
    tiers: results.tiers,
  });
}

const domain = results.findings[0].candidate.domain;

// 10. CSV / JSON / MISP / Takedown exports through the proxy
{
  const { res, text, ct } = await req(`/api/export/csv?scan_id=${report.scanId}`);
  assert.equal(res.status, 200, text);
  assert.match(ct, /text\/csv|csv|octet-stream/i);
  const header = text.split(/\r?\n/)[0];
  assert.match(header, /domain/);
  assert.match(header, /confidence_score/);
  record('CSV export succeeded', { columns: header.split(',').length });
}

{
  const { res, text, ct } = await req(`/api/export/json?scan_id=${report.scanId}`);
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  const body = JSON.parse(text);
  assert.ok(Array.isArray(body.findings));
  assert.ok(Array.isArray(body.clusters));
  record('JSON export succeeded', { findings: body.findings.length });
}

{
  const { res, text, ct } = await req(
    `/api/export/misp/${encodeURIComponent(domain)}?scan_id=${report.scanId}`
  );
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  const body = JSON.parse(text);
  assert.ok(body.Event || body.event || body.Attribute || body.attributes);
  record('MISP export succeeded', { status: res.status });
}

{
  const { res, text, ct } = await req(
    `/api/takedown/${encodeURIComponent(domain)}?channel=${encodeURIComponent('Domain Registrar')}&scan_id=${report.scanId}`
  );
  assert.ok([200, 400, 404, 409, 422].includes(res.status), text);
  assert.ok(isJson(ct));
  assert.doesNotMatch(text, /<div id="root">/);
  record('takedown endpoint returned structured API JSON', { status: res.status });
}

// 11. Screenshot 404 & scan validation error checks
{
  const { res, text, ct } = await req(
    `/api/screenshot/${report.scanId}/opaque-reference-that-does-not-exist`
  );
  assert.equal(res.status, 404);
  assert.ok(isJson(ct));
  assert.doesNotMatch(text, /<div id="root">/);
  record('missing screenshot ref returns JSON 404', { status: res.status });
}

{
  const { res, text, ct } = await req('/api/scan', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-organization-id': report.organizationId,
    },
    body: JSON.stringify({ brand: '', scan_pass: 9 }),
  });
  assert.ok([400, 422].includes(res.status), text);
  assert.ok(isJson(ct));
  assert.doesNotMatch(text, /<div id="root">/);
  record('input validation error returns JSON 4xx', { status: res.status });
}

console.log(JSON.stringify({ summary: report }, null, 2));
