// UIX-05: AI delivery reliability (timeout+recovery), unified availability,
// shell-owned assistant mount, AI Analyst/report bounds, UIX-04 residuals
// (canonical watchlist endpoints, truncation honesty).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const chat = () => source('../src/ProteusBottomRightChat.tsx');
const layout = () => source('../src/app/layouts/AppLayout.tsx');
const app = () => source('../src/App.tsx');
const settings = () => source('../src/app/pages/OrganizationSettingsPage.tsx');
const panel = () => source('../src/components/DomainAiPanel.tsx');

test('chat send is bounded with server-readback recovery (no blind re-ask)', () => {
  const c = chat();
  assert.match(c, /CHAT_TIMEOUT_MS = 290_000/);
  assert.match(c, /new AbortController\(\)/);
  assert.match(c, /signal: controller\.signal/);
  assert.match(c, /AbortError/);
  assert.match(c, /restoreConversation/);
  assert.match(c, /turn\.text === question/);
  assert.match(c, /contextRef\.current !== sendContext/);
  assert.match(c, /Response recovered from the saved conversation/);
  assert.match(c, /may duplicate it/);
  // Slow-response honesty.
  assert.match(c, /CHAT_SLOW_HINT_MS = 20_000/);
  assert.match(c, /Still waiting for the provider/);
});

test('chat availability uses unified orgAiStatus semantics', () => {
  const c = chat();
  assert.match(c, /normalizeOrgAiSettings/);
  assert.match(c, /orgAiStatus\(/);
  assert.match(c, /orgAiStatusNotice/);
  assert.match(c, /aiStatus === "AVAILABLE"/);
  // Failures stay explicit with retry (UIX-04 behaviour retained).
  assert.match(c, /availabilityFailed/);
  assert.match(c, /setAvailabilityAttempt/);
});

test('chat UX: suggested questions, expand, Escape, context label', () => {
  const c = chat();
  for (const q of [
    'What are the strongest observed risk indicators?',
    'What evidence is missing?',
    'Explain the infrastructure relationships.',
    'Summarize this investigation for management.',
    'What should an analyst verify next?',
  ]) {
    assert.ok(c.includes(q), `missing suggestion: ${q}`);
  }
  assert.match(c, /Suggested questions/);
  assert.match(c, /Expand PROTEUS AI chat panel/);
  assert.match(c, /event\.key === "Escape"/);
  assert.match(c, /source === "recent"/);
  assert.match(c, /"last investigation"/);
  assert.match(c, /"investigation assistant"/);
});

test('shell owns the assistant mount; no route list or DOM detection', () => {
  const lay = layout();
  assert.match(lay, /<ProteusBottomRightChat inShell \/>/);
  assert.doesNotMatch(app(), /<ProteusBottomRightChat/);
  assert.doesNotMatch(app(), /AI_ASSISTANT_ROUTES/);
  const c = chat();
  assert.doesNotMatch(c, /MutationObserver/);
  assert.doesNotMatch(c, /querySelector\("\.app-shell"\)/);
  assert.match(c, /\{!inShell && \(/);
});

test('organization AI settings: single authoritative status line', () => {
  const s = settings();
  // Mode explanation is suppressed exactly when it would contradict AVAILABLE.
  assert.match(s, /stateSummary\.status !== 'AVAILABLE'/);
  assert.match(s, /Stored mode is Disabled; the server currently reports AI as available/);
  assert.match(s, /data-testid="org-ai-status"/);
});

test('AI Analyst: provider bound raised to measured latency envelope', () => {
  const p = panel();
  assert.match(p, /setTimeout\(\(\) => controller\.abort\(\), 290000\)/);
  assert.doesNotMatch(p, /setTimeout\(\(\) => controller\.abort\(\), 28000\)/);
});

test('AI answer sections keep separated semantics with clearer labels', async () => {
  const { buildAiAnswerSections } = await import('../src/lib/presentation.ts');
  const response = {
    provider: 'kilo', model: 'm', model_label: 'm', domain: 'acme.example.com',
    in_scope: true, answer: 'A', executive_summary: 'Exec summary',
    key_risk_drivers: ['Driver one'], infrastructure_and_registration_notes: ['Infra note'],
    recommended_next_steps: ['Verify hosting'], observed_facts: ['DNS resolved'],
    interpretations: ['Interp'], missing_information: ['Whois missing'],
  };
  const finding = { domain: 'acme.example.com', evidence_observations: [], confidence_missing: [] };
  const sections = buildAiAnswerSections(response, finding);
  assert.deepEqual(sections.map((s) => s.key), [
    'executive_assessment', 'observed_facts', 'suspicious_indicators', 'recommendations', 'missing_information',
  ]);
  assert.match(sections[0].label, /Executive assessment/);
  assert.match(sections[2].label, /AI interpretation/);
  assert.match(sections[3].label, /Recommended analyst verification/);
  assert.match(sections[4].label, /Evidence limitations/);
  // Deterministic facts never absorb AI interpretation text.
  assert.doesNotMatch(sections[1].items.join(' '), /Exec summary/);
});

test('report generation is bounded with readback recovery; brand title shown', () => {
  const r = source('../src/components/SavedInvestigationReport.tsx');
  assert.match(r, /290000/);
  assert.match(r, /AbortError/);
  assert.match(r, /Report recovered from saved reports/);
  assert.match(r, /investigationLabel/);
  assert.match(r, /Stored title:/);
  const wb = source('../src/components/ProteusWorkbench.tsx');
  assert.match(wb, /investigationLabel=\{currentData\?\.brand\}/);
});

test('dossier keeps AI panel mounted across tab switches', () => {
  const d = source('../src/components/workbench/DossierPane.tsx');
  assert.match(d, /hidden=\{dossierTab !== 'tab-ai'\}/);
  assert.match(d, /Synthetic fixture evidence/);
  assert.match(d, /<summary>Experimental assessment detail<\/summary>/);
});

test('canonical watchlist endpoints (plural) everywhere', () => {
  const presentation = source('../src/lib/presentation.ts');
  assert.match(presentation, /watchlist: '\/api\/monitoring\/watchlists'/);
  assert.match(presentation, /watchlists\/\$\{encodeURIComponent\(id\)\}/);
  assert.doesNotMatch(presentation, /\/api\/monitoring\/watches\//);
});

test('pagination honesty: dashboard + assets disclose truncation', () => {
  const dash = source('../src/app/pages/DashboardPage.tsx');
  assert.match(dash, /first 100 saved investigations/);
  assert.match(dash, /casesTruncated/);
  const assetsPage = source('../src/app/pages/AssetsPage.tsx');
  assert.match(assetsPage, /scansTruncated/);
  assert.match(assetsPage, /first 100 saved scans/);
});
