import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

test('experimental discovery route is gated and authenticated', () => {
  const router = source('../src/app/router.tsx');
  const app = source('../src/App.tsx');
  assert.match(router, /name: 'experimental-discovery'/);
  assert.match(router, /path === '\/experimental-discovery'/);
  assert.match(app, /case 'experimental-discovery':[\s\S]*ProtectedRoute/);
});

test('experimental discovery page separates replay, sources and evidence', () => {
  const page = source('../src/app/pages/ExperimentalDiscoveryPage.tsx');
  assert.match(page, /REPLAY — retained observations/);
  assert.match(page, /LIVE — bounded requests; cache hits labelled/);
  assert.match(page, /X-Organization-Id/);
  assert.match(page, /X-CSRF-Token/);
  assert.match(page, /Observed candidates/);
  assert.match(page, /Predictive hypotheses — existence UNKNOWN/);
  assert.match(page, /generation.current/);
  assert.match(page, /NO_THREAT_VERDICT|threat_verdict/);
});

test('backend experimental discovery is disabled in production', () => {
  const route = source('../../core/experimental/discovery.py');
  assert.match(route, /PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY/);
  assert.match(route, /PROTEUS_ENV/);
  assert.match(route, /production/);
  assert.match(route, /require_csrf/);
  assert.match(route, /require_trusted_origin/);
  assert.match(route, /DISCOVERY_LIMITER/);
});
