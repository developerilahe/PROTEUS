import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

test('history and settings are protected application routes', () => {
  const router = source('../src/app/router.tsx');
  assert.match(router, /if \(path === '\/history'\) return \{ name: 'history' \}/);
  assert.match(router, /if \(path === '\/settings'\) return \{ name: 'settings' \}/);
  assert.match(router, /history: 'Scan history - PROTEUS'/);
  const app = source('../src/App.tsx');
  assert.match(app, /<HistoryPage \/>/);
  assert.match(app, /<SettingsPage \/>/);
  assert.equal((app.match(/<ProtectedRoute>/g) ?? []).length >= 5, true);
});

test('history is organization-scoped with stale-request protection', () => {
  const page = source('../src/app/pages/HistoryPage.tsx');
  assert.match(page, /\/api\/scans\?limit=/);
  assert.match(page, /'X-Organization-Id': organizationId/);
  assert.match(page, /AbortController/);
  assert.match(page, /requestId\.current/);
  assert.match(page, /append \? \[...previous, ...data\.items\]/);
  assert.match(page, /Loading scan history/);
  assert.match(page, /No scans have been saved/);
  assert.match(page, /Could not load scan history/);
  assert.match(page, /to=\{`\/scan\/\$\{encodeURIComponent\(item\.scan_id\)\}`\}/);
});

test('preferences client is authenticated and CSRF-protected', () => {
  const client = source('../src/api/preferences.ts');
  assert.match(client, /apiFetch\('\/api\/preferences'/);
  assert.match(client, /method: 'PUT'/);
  assert.match(client, /'X-CSRF-Token', csrf/);
  assert.match(client, /storage_available/);
  assert.doesNotMatch(client, /localStorage/);
});

test('settings page loads, validates and saves typed preferences only', () => {
  const page = source('../src/app/pages/SettingsPage.tsx');
  assert.match(page, /fetchPreferences\(\)/);
  assert.match(page, /savePreferences\(form\)/);
  assert.match(page, /Preferences saved/);
  assert.match(page, /Could not save preferences/);
  assert.match(page, /SCAN_VIEWS/);
  assert.match(page, /FINDING_FILTERS/);
  assert.doesNotMatch(page, /new-password|delete account|billing|subscription/i);
});

test('preferences take effect only as CP6.1 defaults', () => {
  const page = source('../src/app/pages/ScanPage.tsx');
  assert.match(page, /fetchPreferences\(\)/);
  assert.match(page, /useQueryParam\('view', defaultView/);
  assert.match(page, /useQueryParam\('filter', defaultFilter/);
  assert.match(page, /launchPrefs=\{\{/);
  const workbench = source('../src/components/ProteusWorkbench.tsx');
  assert.match(workbench, /loadLaunchPrefs\(organizationId\) \?\? launchPrefs/);
});

test('migration 0010 adds user-scoped RLS and no destructive operations', () => {
  const root = new URL('../../', import.meta.url);
  const migration = readFileSync(new URL('migrations/versions/0010_user_preferences.py', root), 'utf8');
  assert.match(migration, /down_revision = "0009_cp54_idempotency"/);
  assert.match(migration, /ENABLE ROW LEVEL SECURITY/);
  assert.match(migration, /FORCE ROW LEVEL SECURITY/);
  assert.match(migration, /user_id = public\.current_user_id\(\)/);
  assert.match(migration, /GRANT SELECT, INSERT, UPDATE ON public\.user_preferences TO proteus_app/);
  assert.doesNotMatch(migration, /DROP TABLE|TRUNCATE|DELETE FROM/);
});

test('preferences schema is bounded and typed', () => {
  const schema = source('../../core/schemas.py');
  assert.match(schema, /class UserPreferences\(BaseModel\)/);
  assert.match(schema, /extra="forbid"/);
  assert.match(schema, /max_length=120/);
  assert.match(schema, /Literal\[1, 2\]/);
});
