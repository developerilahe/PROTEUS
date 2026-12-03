import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import configFactory from '../vite.config.ts';

function buildConfig() {
  return typeof configFactory === 'function' ? configFactory() : configFactory;
}

test('Vite proxies the real /api routes to FastAPI without rewriting paths', () => {
  const config = buildConfig();
  const proxy = config.server?.proxy;

  assert.ok(proxy, 'server.proxy must be configured');
  assert.deepEqual(Object.keys(proxy), ['/api']);

  const apiProxy = proxy['/api'];
  assert.equal(apiProxy.target, 'https://proteus.up.railway.app');
  assert.equal(apiProxy.changeOrigin, true);
  assert.equal(apiProxy.secure, true);
  assert.equal('rewrite' in apiProxy, false, 'paths must be preserved unchanged');
});

test('the proxy target is server-side configurable without a VITE_ variable', () => {
  const original = process.env.PROTEUS_API_TARGET;
  process.env.PROTEUS_API_TARGET = 'http://127.0.0.1:9123';
  try {
    assert.equal(buildConfig().server.proxy['/api'].target, 'http://127.0.0.1:9123');
  } finally {
    if (original === undefined) {
      delete process.env.PROTEUS_API_TARGET;
    } else {
      process.env.PROTEUS_API_TARGET = original;
    }
  }
});

test('every API path used by the frontend is covered by the /api proxy prefix', () => {
  const root = fileURLToPath(new URL('../src/', import.meta.url));
  const required = [
    '/api/scan',
    '/api/scan/',
    '/api/export/csv',
    '/api/export/json',
    '/api/export/misp/',
    '/api/takedown/',
    '/api/screenshot/',
  ];

  function walk(dir) {
    return readdirSync(dir).flatMap((entry) => {
      const full = join(dir, entry);
      return statSync(full).isDirectory() ? walk(full) : [full];
    });
  }

  const sources = walk(root)
    .filter((file) => /\.(ts|tsx|js)$/.test(file))
    .map((file) => readFileSync(file, 'utf8'))
    .join('\n');

  for (const path of required) {
    assert.ok(sources.includes(path), `frontend source is missing ${path}`);
    assert.ok(path.startsWith('/api/'), `${path} is not under the proxied prefix`);
  }

  // Any literal absolute path in a fetch() call must be an /api path.
  const fetched = [...sources.matchAll(/(?:apiFetch|fetch)\(\s*[`'"](\/[^`'"]*)/g)].map(
    (m) => m[1]
  );
  assert.ok(fetched.length > 0, 'expected at least one API call');
  for (const path of fetched) {
    assert.ok(path.startsWith('/api/'), `fetch(${path}) would bypass the API proxy`);
  }
});

test('Vite dev server keeps its existing port and host binding', () => {
  const config = buildConfig();
  assert.equal(config.server.port, 3000);
  assert.equal(config.server.host, '0.0.0.0');
});
