// UIX-03: intelligence dashboard grounding, cases create/selects, monitoring
// banner/disclosures, reports filter/chips, URL heading hierarchy, AI
// availability failure state, dossier disclosures, seeder canonical counts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const dashboard = () => source('../src/app/pages/DashboardPage.tsx');
const cases = () => source('../src/app/pages/CasesPage.tsx');
const monitoring = () => source('../src/app/pages/MonitoringPage.tsx');
const reports = () => source('../src/app/pages/ReportsPage.tsx');
const chat = () => source('../src/ProteusBottomRightChat.tsx');
const dossier = () => source('../src/components/workbench/DossierPane.tsx');

test('dashboard metrics derive from existing org-scoped endpoints', () => {
  const d = dashboard();
  for (const marker of [
    '/api/scans?limit=100&offset=0',
    'CASE_ENDPOINTS.list',
    'MONITORING_ENDPOINTS.overview',
    'MONITORING_ENDPOINTS.alerts',
    '/api/reports',
    '/results',
    'buildAlertInbox',
    'monitoredEntities',
    'monitoringActivation',
    'formatMonitoringActivation',
  ]) {
    assert.ok(d.includes(marker), `dashboard missing data source ${marker}`);
  }
  // Honest unavailable states instead of fabricated zeros.
  assert.match(d, /status: 'unavailable'/);
  assert.match(d, /kind="unavailable"/);
  assert.match(d, /kind="no-records"/);
  assert.match(d, /X-Organization-Id/);
  // Raw payloads are normalized before domain rendering (candidate.domain).
  assert.match(d, /normalizeScanResults/);
});

test('dashboard widgets: attention, priority findings, activity, recent reports', () => {
  const d = dashboard();
  for (const title of ['Open cases', 'Unread alerts', 'Monitored entities', 'Priority findings', 'Investigation activity', 'Recent investigations', 'Recent reports']) {
    assert.ok(d.includes(title), `missing widget ${title}`);
  }
  assert.match(d, /evidence_observations/);
  assert.match(d, /to=\{`\/scan\/\$\{encodeURIComponent\(scanId\)\}`\}/);
});

test('cases: create-case workflow over existing POST, selectable records', () => {
  const c = cases();
  assert.match(c, /const createCase/);
  assert.match(c, /method: 'POST'/);
  assert.match(c, /CASE_ENDPOINTS\.list/);
  assert.match(c, /'Idempotency-Key': crypto\.randomUUID\(\)/);
  assert.match(c, /investigation_id: newCaseInvestigation/);
  assert.match(c, /<option value="CRITICAL">Critical<\/option>/);
  assert.match(c, /alertOptions/);
  assert.match(c, /investigationOptions/);
  assert.match(c, /MONITORING_ENDPOINTS\.alerts/);
  // Manual reference fallback stays when no records are loaded.
  assert.match(c, /alertOptions\.length > 0/);
  // Technical explanations in disclosures, strings preserved.
  assert.match(c, /<summary>Queue ordering<\/summary>/);
  assert.match(c, /<summary>How alert linking works<\/summary>/);
  assert.match(c, /Stable order: priority/);
  assert.match(c, /idempotency key is derived/);
});

test('monitoring: status banner + diagnostics disclosures, states distinct', () => {
  const m = monitoring();
  assert.match(m, /<StatusBanner/);
  assert.match(m, /Monitoring is \$\{activation\}/);
  assert.match(m, /<summary>Quota details<\/summary>/);
  assert.match(m, /<summary>History details<\/summary>/);
  assert.match(m, /activation === 'ENABLED' \? 'success'/);
});

test('reports: status chips and supported status filter', () => {
  const r = reports();
  assert.match(r, /<StatusChip tone=\{reportTone\(report\.status\)\}/);
  assert.match(r, /statusFilter/);
  assert.match(r, /All statuses/);
  assert.match(r, /visibleReports/);
});

test('URL check: single evaluator heading level, no nested section title', () => {
  const page = source('../src/app/pages/UrlCheckPage.tsx');
  assert.doesNotMatch(page, /title="URL risk"/);
  const ev = source('../src/components/UrlRiskEvaluator.tsx');
  assert.match(ev, /<h2 className="view-heading">URL Risk/);
  assert.doesNotMatch(ev, /<h3 className="view-heading">/);
});

test('AI panel: availability failure is explicit and retryable', () => {
  const c = chat();
  assert.match(c, /availabilityFailed/);
  assert.match(c, /status unavailable/);
  assert.match(c, /setAvailabilityAttempt/);
  assert.match(c, />\s*Retry\s*</);
  assert.match(c, /Chat stays off until the status is known/);
});

test('dossier: legacy/shadow detail demoted to disclosures, synthetic labelled', () => {
  const d = dossier();
  assert.match(d, /<summary>Legacy scoring detail<\/summary>/);
  assert.match(d, /<summary>Experimental assessment detail<\/summary>/);
  assert.match(d, /Synthetic fixture evidence/);
  assert.match(d, /\/synthetic\/i\.test\(obs\.provenance/);
  // Honesty strings preserved.
  assert.match(d, /legacy heuristic value \(compatibility\)/);
});

test('seeders use canonical counts (len(findings)), not hardcoded 1', () => {
  const create = source('../../scripts/create_demo_data.py');
  assert.match(create, /findings_count = len\(findings_data\)/);
  assert.match(create, /tier_counts: dict\[str, int\] = \{\}/);
  assert.match(create, /:domains_total, :domains_total, :findings_count/);
  assert.doesNotMatch(create, /'completed', 100, 'completed', 1, 1, 1/);
  const live = source('../../scripts/setup_live_demo.py');
  assert.match(live, /Canonical aggregates \(UIX-03\)/);
  assert.match(live, /SET findings_so_far=:n/);
  const setup = source('../../scripts/setup_demo_data.py');
  assert.match(setup, /Canonical aggregates \(UIX-03\)/);
  assert.match(setup, /COUNT\(\*\) AS n FROM public\.scan_findings/);
});
