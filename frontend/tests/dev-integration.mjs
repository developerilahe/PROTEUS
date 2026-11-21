// Development-only integration probe. Not part of `node --test tests`.
//
// Requires the real FastAPI backend on 127.0.0.1:8000 and the Vite dev server
// on 127.0.0.1:3000. Run with: npm run test:integration
//
// The scan uses the offline fixture path (online_enrich=false,
// inspect_websites=false) so results are repeatable and do not depend on
// public domains. A live SCAN with website inspection is intentionally not
// triggered here because it would contact external hosts and create
// screenshots; the screenshot route is tested for a missing reference.
import assert from 'node:assert/strict';

const BASE = 'http://127.0.0.1:3000';

async function req(path, init) {
  const res = await fetch(BASE + path, init);
  const text = await res.text();
  return { res, text, ct: res.headers.get('content-type') || '' };
}

function isJson(ct) {
  return /application\/json/i.test(ct);
}

const report = { checks: [], scanId: null };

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

// 2. Unknown API route must hit FastAPI, not the SPA fallback
{
  const { res, text, ct } = await req('/api/scan/00000000-0000-0000-0000-000000000000/status');
  assert.equal(res.status, 404);
  assert.ok(isJson(ct), `expected JSON, got ${ct}`);
  assert.doesNotMatch(text, /<div id="root">/);
  record('unknown API path proxied to FastAPI (JSON 404)', { status: res.status, contentType: ct });
}

// 3. Scan creation through the proxy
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
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  const body = JSON.parse(text);
  assert.ok(body.scan_id);
  assert.ok(['pending', 'running'].includes(body.status));
  report.scanId = body.scan_id;
  record('scan creation reaches /api/scan', { status: res.status, scanStatus: body.status });
}

// 4. Status polling through the proxy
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
  record('scan status polling reaches /api/scan/{id}/status', {
    finalStatus: last.status,
    progress: `${last.domains_processed}/${last.domains_total}`,
    steps: last.current_step,
  });
}

// 5. Results retrieval through the proxy
let results;
{
  const { res, text, ct } = await req(`/api/scan/${report.scanId}/results`);
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  results = JSON.parse(text);
  assert.equal(results.scan_id, report.scanId);
  assert.ok(Array.isArray(results.findings));
  assert.ok(results.findings.length > 0);
  assert.ok(results.findings.every((f) => f.candidate && f.candidate.domain));
  assert.ok('impact' in results && 'clusters' in results);
  record('results retrieval reaches /api/scan/{id}/results', {
    status: res.status,
    findings: results.findings.length,
    clusters: results.clusters.length,
    tiers: results.tiers,
  });
}

const domain = results.findings[0].candidate.domain;

// 6. CSV export through the proxy
{
  const { res, text, ct } = await req(`/api/export/csv?scan_id=${report.scanId}`);
  assert.equal(res.status, 200, text);
  assert.match(ct, /text\/csv|csv|octet-stream/i);
  const header = text.split(/\r?\n/)[0];
  assert.match(header, /domain/);
  assert.match(header, /confidence_score/);
  record('CSV export reaches /api/export/csv', { status: res.status, columns: header.split(',').length });
}

// 7. JSON export through the proxy
{
  const { res, text, ct } = await req(`/api/export/json?scan_id=${report.scanId}`);
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  const body = JSON.parse(text);
  assert.ok(Array.isArray(body.findings));
  assert.ok(Array.isArray(body.clusters));
  record('JSON export reaches /api/export/json', {
    status: res.status,
    findings: body.findings.length,
  });
}

// 8. MISP export through the proxy
{
  const { res, text, ct } = await req(
    `/api/export/misp/${encodeURIComponent(domain)}?scan_id=${report.scanId}`
  );
  assert.equal(res.status, 200, text);
  assert.ok(isJson(ct));
  const body = JSON.parse(text);
  assert.ok(body.Event || body.event || body.Attribute || body.attributes);
  record('MISP export reaches /api/export/misp/{domain}', { status: res.status });
}

// 9. Takedown endpoint through the proxy. FastAPI may reject a non-eligible
// finding; the requirement is that the request reaches FastAPI and surfaces a
// structured error rather than Vite HTML or fabricated success.
{
  const { res, text, ct } = await req(
    `/api/takedown/${encodeURIComponent(domain)}?channel=${encodeURIComponent('Domain Registrar')}&scan_id=${report.scanId}`
  );
  assert.ok([200, 400, 404, 409, 422].includes(res.status), text);
  assert.ok(isJson(ct), `expected JSON, got ${ct}`);
  assert.doesNotMatch(text, /<div id="root">/);
  record('takedown reaches /api/takedown/{domain} and surfaces API status', {
    status: res.status,
    body: text.slice(0, 160),
  });
}

// 10. Screenshot route through the proxy (no valid ref in offline scan)
{
  const { res, text, ct } = await req(
    `/api/screenshot/${report.scanId}/opaque-reference-that-does-not-exist`
  );
  assert.equal(res.status, 404);
  assert.ok(isJson(ct), `expected JSON, got ${ct}`);
  assert.doesNotMatch(text, /<div id="root">/);
  record('screenshot path reaches /api/screenshot/{scan_id}/{reference_id}', {
    status: res.status,
  });
}

// 11. Input validation errors are surfaced from FastAPI, not masked
{
  const { res, text, ct } = await req('/api/scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ brand: '', scan_pass: 9 }),
  });
  assert.ok([400, 422].includes(res.status), text);
  assert.ok(isJson(ct));
  assert.doesNotMatch(text, /<div id="root">/);
  record('API validation errors surface as JSON', { status: res.status });
}

// 12. Non-API routes still use Vite SPA fallback
{
  const { res, text, ct } = await req('/workbench');
  assert.equal(res.status, 200);
  assert.match(ct, /text\/html/i);
  assert.match(text, /<div id="root"><\/div>/);
  record('SPA fallback still serves index.html for non-API routes', { status: res.status });
}

console.log(JSON.stringify({ summary: report }, null, 2));
