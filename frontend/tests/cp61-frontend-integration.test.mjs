import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
  DEFAULT_SCAN_FILTER,
  DEFAULT_SCAN_VIEW,
  SCAN_VIEWS,
  loginTarget,
  normalizeScanFilter,
  normalizeScanView,
  safeReturnPath,
} from '../src/app/scanViewState.ts';
import {
  isPublicAuthPath,
  reportUnauthorized,
  resetUnauthorizedCoalescing,
  subscribeUnauthorized,
} from '../src/app/auth/sessionEvents.ts';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

test('F-2: URL view/filter values are validated against the real UI', () => {
  assert.ok(SCAN_VIEWS.includes('view-triage'));
  assert.ok(SCAN_VIEWS.includes('view-url-risk'));
  assert.equal(normalizeScanView('view-osint'), 'view-osint');
  assert.equal(normalizeScanView('map'), DEFAULT_SCAN_VIEW);
  assert.equal(normalizeScanView(''), DEFAULT_SCAN_VIEW);
  assert.equal(normalizeScanFilter('ELEVATED'), 'ELEVATED');
  assert.equal(normalizeScanFilter('high'), DEFAULT_SCAN_FILTER);
  assert.ok(!SCAN_VIEWS.some((v) => /token|prompt|secret|key/i.test(v)));
});

test('protected-route return destinations cannot become open redirects', () => {
  const deepLink = '/scan/123?view=view-constellation&filter=ELEVATED';
  assert.equal(safeReturnPath(deepLink), deepLink);
  assert.equal(safeReturnPath('//evil.example'), null);
  assert.equal(safeReturnPath('https://evil.example'), null);
  assert.equal(safeReturnPath('/\\evil.example'), null);
  assert.equal(safeReturnPath(null), null);
  assert.equal(
    loginTarget(deepLink),
    `/login?next=${encodeURIComponent(deepLink)}`
  );
});

test('401 reporting is public-endpoint aware and coalesced', () => {
  assert.equal(isPublicAuthPath('/api/auth/login'), true);
  assert.equal(isPublicAuthPath('/api/auth/me'), true);
  assert.equal(isPublicAuthPath('/api/auth/password-reset/request'), true);
  assert.equal(isPublicAuthPath('/api/auth/invitations/accept'), true);
  assert.equal(isPublicAuthPath('/api/scans'), false);
  assert.equal(isPublicAuthPath('/api/scan/123/results'), false);

  resetUnauthorizedCoalescing();
  let calls = 0;
  const unsubscribe = subscribeUnauthorized(() => {
    calls += 1;
  });
  reportUnauthorized();
  reportUnauthorized();
  assert.equal(calls, 1, 'concurrent 401s must not trigger duplicate redirects');
  unsubscribe();
});

test('API client handles 401 centrally and leaves 403/429 to callers', () => {
  const client = source('../src/api/client.ts');
  assert.match(client, /response\.status === 401/);
  assert.match(client, /reportUnauthorized\(\)/);
  assert.doesNotMatch(client, /status === 403|status === 429/);
  assert.match(client, /credentials: 'include'/);
});

test('protected routes and login destination restoration are wired', () => {
  const guard = source('../src/app/auth/ProtectedRoute.tsx');
  assert.match(guard, /status === 'loading'/);
  assert.match(guard, /loginTarget\(destination\)/);
  assert.match(guard, /safeReturnPath/);
  assert.match(guard, /Redirect to=/);

  const app = source('../src/App.tsx');
  assert.equal((app.match(/<ProtectedRoute>/g) ?? []).length >= 3, true);
  const login = source('../src/app/pages/LoginPage.tsx');
  assert.match(login, /safeReturnPath\(new URLSearchParams\(search\)\.get\('next'\)\)/);
});

test('F-2: scan page synchronises view/filter through pushable query params', () => {
  const page = source('../src/app/pages/ScanPage.tsx');
  assert.match(page, /useQueryParam\('view'/);
  assert.match(page, /useQueryParam\('filter'/);
  assert.match(page, /history: 'push'/);
  assert.match(page, /normalizeScanView\(viewParam\)/);
  assert.match(page, /normalizeScanFilter\(filterParam\)/);
  assert.match(page, /onViewChange=\{setViewParam\}/);
  assert.match(page, /onFilterChange=\{setFilterParam\}/);

  const router = source('../src/app/router.tsx');
  assert.match(router, /window\.history\.pushState/);
  assert.match(router, /window\.history\.replaceState/);
});

test('F-3: scan context is organization-scoped and wired into the workbench', () => {
  const storage = source('../src/app/scanContext.ts');
  assert.match(storage, /function scoped\(key: string/);
  assert.match(storage, /clearOrganizationScanState/);
  assert.match(storage, /clearAllScanState/);
  const workbench = source('../src/components/ProteusWorkbench.tsx');
  for (const fn of [
    'setLastScanId',
    'saveScanContext',
    'loadScanContext',
    'saveLaunchPrefs',
    'loadLaunchPrefs',
  ]) {
    assert.match(workbench, new RegExp(fn), `missing ${fn} wiring`);
  }
  assert.match(workbench, /clearOrganizationScanState\(previous\)/);
});

test('component API calls use the central client; static loaders do not', () => {
  for (const path of [
    '../src/app/pages/ScanPage.tsx',
    '../src/components/DomainAiPanel.tsx',
    '../src/components/FloatingAiAssistant.tsx',
    '../src/components/ProteusWorkbench.tsx',
    '../src/components/UrlRiskEvaluator.tsx',
  ]) {
    const text = source(path);
    assert.ok(text.includes('apiFetch('), `${path} must use apiFetch`);
    assert.doesNotMatch(text, /(^|[^a-zA-Z])fetch\(/, `${path} has a raw fetch call`);
  }
});
