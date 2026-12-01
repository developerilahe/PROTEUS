import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const workbench = readFileSync(
  new URL('../src/components/ProteusWorkbench.tsx', import.meta.url),
  'utf8'
);
const urlRisk = readFileSync(
  new URL('../src/components/UrlRiskEvaluator.tsx', import.meta.url),
  'utf8'
);

test('scan creation sends the active organization and CSRF header', () => {
  assert.match(workbench, /X-Organization-Id/);
  assert.match(workbench, /readCsrfToken/);
  assert.match(workbench, /headers: apiHeaders\(true\)/);
  assert.match(workbench, /credentials: 'include'/);
});

test('scan launch is refused without an authenticated organization', () => {
  assert.match(
    workbench,
    /if \(!user \|\| !organizationId\) \{[\s\S]*Sign in and select an organization/
  );
  assert.match(workbench, /disabled=\{[^}]*!user \|\| !organizationId/);
});

test('scan history loads from the persisted API', () => {
  assert.match(workbench, /\/api\/scans\?limit=10/);
  assert.match(workbench, /setScanHistory/);
  assert.match(workbench, /Recent scans/);
});

test('organization switching clears tenant scan state', () => {
  assert.match(workbench, /previousOrganizationRef/);
  assert.match(workbench, /setCurrentData\(null\)/);
  assert.match(workbench, /setCurrentScanId\(null\)/);
});

test('URL evaluation sends organization context and lists saved checks', () => {
  assert.match(urlRisk, /X-Organization-Id/);
  assert.match(urlRisk, /\/api\/url-inspections\?limit=5/);
  assert.match(urlRisk, /readCsrfToken/);
  assert.match(urlRisk, /Sign in and select an organization/);
});

test('no authorization decision is persisted in browser storage', () => {
  assert.doesNotMatch(workbench, /localStorage[^\n]*(role|permission|authorization)/i);
  assert.doesNotMatch(urlRisk, /localStorage/);
});
