import test from 'node:test';
import assert from 'node:assert/strict';

const VITE = 'http://127.0.0.1:3000';
const FASTAPI = 'http://127.0.0.1:8000';
const MISSING_SCAN = '00000000-0000-0000-0000-000000000000';

async function get(url, init = {}) {
  const res = await fetch(url, {
    ...init,
    signal: AbortSignal.timeout(3000),
  });
  return {
    status: res.status,
    contentType: res.headers.get('content-type') || '',
    text: await res.text(),
  };
}

async function serversAreUp() {
  try {
    const [vite, api] = await Promise.all([
      get(`${VITE}/`),
      get(`${FASTAPI}/openapi.json`),
    ]);
    return (
      vite.status === 200 &&
      api.status === 200 &&
      /PROTEUS/i.test(api.text)
    );
  } catch {
    return false;
  }
}

test('dev proxy forwards /api to FastAPI instead of the SPA fallback', async (t) => {
  if (!(await serversAreUp())) {
    t.skip('Vite (3000) and/or FastAPI (8000) are not running');
    return;
  }

  const proxied = await get(`${VITE}/api/scan/${MISSING_SCAN}/status`);
  // CP4 requires authentication before scan reads; the proxy must still return
  // FastAPI JSON, never the SPA fallback.
  assert.equal(proxied.status, 401);
  assert.match(proxied.contentType, /application\/json/i);
  assert.doesNotMatch(proxied.text, /<div id="root">/);

  const spa = await get(`${VITE}/not-an-api-route`);
  assert.equal(spa.status, 200);
  assert.match(spa.contentType, /text\/html/i);
  assert.match(spa.text, /<div id="root"><\/div>/);
});

test('dev proxy surfaces FastAPI validation errors as JSON', async (t) => {
  if (!(await serversAreUp())) {
    t.skip('Vite (3000) and/or FastAPI (8000) are not running');
    return;
  }

  const res = await get(`${VITE}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: 'http://127.0.0.1:3000' },
    body: JSON.stringify({ email: 'x' }),
  });
  assert.equal(res.status, 422);
  assert.match(res.contentType, /application\/json/i);
  assert.doesNotMatch(res.text, /<div id="root">/);
});
