import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

test('one shared current-investigation resolver: route wins, then last scan', () => {
  const hook = source('../src/app/investigations/useCurrentInvestigation.ts');
  // Route scan id is parsed from the path and is authoritative.
  assert.match(hook, /const SCAN_PATH = \/\^\\\/scan\\\/\(\[0-9a-fA-F-\]\{36\}\)/);
  assert.match(hook, /if \(routeScanId\) \{\s*return \{ scanId: routeScanId, source: 'route'/);
  // Fallback is the organization-scoped last scan (convenience, not auth proof).
  assert.match(hook, /getLastScanId\(organizationId\)/);
  assert.match(hook, /source: 'recent'/);
  assert.match(hook, /never an authorization proof/);
});

test('floating AI chat uses the shared resolver and is honest about its source', () => {
  const chat = source('../src/ProteusBottomRightChat.tsx');
  assert.match(chat, /useCurrentInvestigation\(\)/);
  assert.match(chat, /source === "recent"\s*\?\s*"last investigation"/);
  assert.match(chat, /"investigation assistant"/);
  // No second, divergent route parser.
  assert.doesNotMatch(chat, /function investigationIdFromRoute/);
  assert.doesNotMatch(chat, /useOrganizations/);
});

test('shell mounts the chat only on workspace routes and passes no route prop', () => {
  // UIX-05: AppLayout owns the mount (every AppLayout route is a workspace
  // route; public pages use PublicLayout and never mount the assistant).
  const layout = source('../src/app/layouts/AppLayout.tsx');
  assert.match(layout, /<ProteusBottomRightChat inShell \/>/);
  const app = source('../src/App.tsx');
  assert.doesNotMatch(app, /<ProteusBottomRightChat/);
  assert.doesNotMatch(app, /<ProteusBottomRightChat route=/);
});
