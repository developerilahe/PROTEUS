// UIX-04: Assets workspace model, organization tabs, monitoring entities
// restructure + alert filter, case->investigation linking, dashboard
// semantics (Investigation activity, truncation honesty, brand prefill).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const assets = () => source('../src/app/pages/AssetsPage.tsx');
const sidebar = () => source('../src/app/layouts/AppSidebar.tsx');
const orgs = () => source('../src/app/pages/OrganizationsPage.tsx');
const monitoring = () => source('../src/app/pages/MonitoringPage.tsx');
const cases = () => source('../src/app/pages/CasesPage.tsx');
const dashboard = () => source('../src/app/pages/DashboardPage.tsx');
const router = () => source('../src/app/router.tsx');
const app = () => source('../src/App.tsx');

test('Assets: real nav entry + route, canonical models only', () => {
  assert.match(sidebar(), /to: '\/assets', label: 'Assets'/);
  assert.match(router(), /path === '\/assets'/);
  assert.match(app(), /<AssetsPage \/>/);
  const a = assets();
  // Reused contracts: protected domains, monitoring overview, scans, cases, alerts.
  assert.match(a, /fetchDomains/);
  assert.match(a, /fetchDomains\(organizationId\)/);
});

test('Assets aggregates protected domains + watches without a second registry', () => {
  const a = assets();
  assert.match(a, /MONITORING_ENDPOINTS\.overview/);
  assert.match(a, /monitoredEntities\(overview\)/);
  assert.match(a, /\/api\/scans\?limit=100&offset=0/);
  assert.match(a, /CASE_ENDPOINTS\.list/);
  assert.match(a, /dedupeMonitoringAlerts/);
  // Verification + monitoring states come from the records, not invented.
  assert.match(a, /verification_status/);
  assert.match(a, /watchedEntityState/);
  assert.match(a, /formatWatchedEntityState/);
  // Honest empty state with a supported next step.
  assert.match(a, /kind="no-records"/);
  assert.match(a, /Open organization settings/);
});

test('Assets detail: supported actions only, candidates kept distinct', () => {
  const a = assets();
  assert.match(a, /Start investigation/);
  assert.match(a, /dashboard\?brand=/);
  assert.match(a, /View monitoring/);
  assert.match(a, /View reports/);
  assert.match(a, /Domain verification/);
  assert.match(a, /Suspicious candidate domains from investigations are not assets/);
  assert.match(a, /selected\.protectedDomain/);
});

test('Organizations: section tabs keep panels mounted (no state loss)', () => {
  const o = orgs();
  for (const [id, label] of [
    ['overview', 'Overview'],
    ['assets', 'Protected assets'],
    ['members', 'Members & invitations'],
    ['configuration', 'Configuration'],
  ]) {
    assert.ok(o.includes(`['${id}', '${label}']`), `missing org tab ${label}`);
  }
  assert.match(o, /hidden=\{orgTab !== 'assets'\}/);
  assert.match(o, /hidden=\{orgTab !== 'configuration'\}/);
  assert.match(o, /hidden=\{orgTab !== 'overview'\}/);
  assert.match(o, /hidden=\{orgTab !== 'members'\}/);
  // Existing managers preserved inside their tabs.
  assert.match(o, /<DomainManagement/);
  assert.match(o, /<OrganizationAiSettings/);
  assert.match(o, /<IntegrationSettings/);
  assert.match(o, /Assets workspace/);
});

test('Monitoring entities: primary columns + config details, mobile cards', () => {
  const m = monitoring();
  assert.match(m, /entities-table/);
  assert.match(m, /<summary>Configuration<\/summary>/);
  assert.match(m, /data-label="Last investigation"/);
  assert.match(m, /data-label="Next investigation"/);
  assert.match(m, /colSpan=\{6\}/);
  assert.match(m, /\/assets\?asset=/);
  // Technical columns demoted into the details block, still rendered.
  assert.match(m, /Approved scope/);
  assert.match(m, /Resource limits/);
  const css = source('../src/styles/app-shell.css');
  assert.match(css, /\.entities-table thead \{/);
  assert.match(css, /@media \(max-width: 640px\)/);
});

test('Alerts: category filter over the three existing tables', () => {
  const m = monitoring();
  assert.match(m, /alertKindFilter/);
  assert.match(m, /value="operational">Operational failures/);
  assert.match(m, /alertKindFilter === 'all' \|\| alertKindFilter === 'security'/);
  assert.match(m, /alertKindFilter === 'all' \|\| alertKindFilter === 'operational'/);
  assert.match(m, /alertKindFilter === 'all' \|\| alertKindFilter === 'unclassified'/);
});

test('Case detail: linked investigations are navigable', () => {
  const c = cases();
  assert.match(c, /\/investigation\/i\.test\(kind\)/);
  assert.match(c, /<Link to=\{`\/scan\/\$\{encodeURIComponent\(reference\)\}`\}>/);
});

test('Dashboard semantics: Investigation activity + truncation honesty + prefill', () => {
  const d = dashboard();
  assert.match(d, /title="Investigation activity"/);
  assert.doesNotMatch(d, /title="Detection activity"/);
  assert.match(d, /scansTruncated/);
  assert.match(d, /next_offset != null/);
  assert.match(d, /first 100 saved investigations/);
  assert.match(d, /useQueryParam\('brand', ''\)/);
  assert.match(d, /CASE_ENDPOINTS\.list\}\?limit=100/);
});
