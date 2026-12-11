// UIX-02R targeted corrections: URL evaluator styling scope, single AI entry
// point via shared bus, finding-selection disambiguation, visual refinements,
// monitoring scope disclosure, brand-derived report titles.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const evaluator = () => source('../src/components/UrlRiskEvaluator.tsx');
const workbenchCss = () => source('../src/proteus/workbench.css');
const chat = () => source('../src/ProteusBottomRightChat.tsx');
const layout = () => source('../src/app/layouts/AppLayout.tsx');
const workbench = () => source('../src/components/ProteusWorkbench.tsx');

test('URL evaluator: component-scoped styles fill the standalone mount', () => {
  const cssPath = new URL('../src/styles/url-risk.css', import.meta.url);
  assert.ok(existsSync(cssPath), 'styles/url-risk.css missing');
  const css = readFileSync(cssPath, 'utf8');
  assert.match(css, /\.url-risk-evaluator \.url-risk-form \{/);
  assert.match(css, /\.url-risk-evaluator \.url-risk-field:focus-within/);
  assert.match(css, /\.url-risk-evaluator \.url-risk-submit/);
  assert.match(css, /@media \(max-width: 900px\)/);
  // Root class + accessible validation wiring on the component itself.
  const ev = evaluator();
  assert.match(ev, /className="view active url-risk-evaluator"/);
  assert.match(ev, /aria-invalid=\{Boolean\(error\)\}/);
  assert.match(ev, /id="url-risk-error"[^>]*role="alert"/);
  // Embedded workbench styling is preserved, not replaced.
  assert.match(workbenchCss(), /#proteus-workbench \.url-risk-form \{/);
  assert.match(workbenchCss(), /#proteus-workbench \.url-risk-field \{/);
  // Loaded globally (component root scope, so landing embed is unaffected
  // where the ID-scoped workbench rules already apply).
  assert.match(source('../src/index.css'), /styles\/url-risk\.css/);
});

test('URL evaluator logic and contract unchanged', () => {
  const ev = evaluator();
  assert.match(ev, /apiFetch\('\/api\/inspect-url'/);
  assert.match(ev, /apiFetch\('\/api\/url-inspections\?limit=5'/);
  assert.match(ev, /'X-Organization-Id'/);
});

test('single AI entry point in shell via shared bus, no DOM-click forwarding', () => {
  const bus = source('../src/app/assistant/assistantBus.ts');
  assert.match(bus, /assistantBus|ASSISTANT_OPEN_EVENT/);
  assert.match(bus, /proteus:assistant:open/);
  assert.match(bus, /export function requestAssistantOpen/);
  assert.match(bus, /export function onAssistantOpenRequest/);
  const lay = layout();
  assert.match(lay, /requestAssistantOpen\(\)/);
  assert.doesNotMatch(lay, /querySelector<HTMLElement>/);
  assert.doesNotMatch(lay, /Open PROTEUS AI chat/);
  const c = chat();
  assert.match(c, /onAssistantOpenRequest/);
  assert.match(c, /setOpen\(\(prev\) => !prev\)/);
  // Floating trigger suppressed only inside the shell; panel + API intact.
  // UIX-05: shell-owned mount replaces DOM detection.
  assert.doesNotMatch(c, /MutationObserver/);
  assert.match(c, /inShell/);
  assert.match(c, /\{!inShell && \(/);
  assert.match(c, /\/api\/ai\/chat/);
  assert.match(c, /ai\/conversations/);
});

test('finding selection disambiguates duplicate domains by position', () => {
  const wb = workbench();
  assert.match(wb, /selectedFindingKey/);
  assert.match(wb, /lastIndexOf\('::'\)/);
  assert.match(wb, /const index = findings\.indexOf\(f\)/);
  assert.match(wb, /const isActive = activeFinding === f;/);
  assert.match(wb, /filteredFindings\.indexOf\(activeFinding/);
  // Domain-only flows (restore/takedown) keep their fallback.
  assert.match(wb, /findings\.find\(\(f\) => f\.domain === selectedDomain\)/);
  assert.match(wb, /setSelectedFindingKey\(null\)/);
});

test('visual refinements: calmer empty states, no button halo, readable notes', () => {
  const shell = source('../src/styles/shell.css');
  assert.match(shell, /\.state-block \{[\s\S]*?padding: var\(--sp-6\) var\(--sp-6\);/);
  assert.doesNotMatch(source('../src/styles/auth.css'), /0 0 20px var\(--accent-halo\)/);
  assert.doesNotMatch(workbenchCss(), /0 0 24px rgba\(14, 165, 233/);
  assert.doesNotMatch(workbenchCss(), /0 0 32px rgba\(56, 189, 248/);
  const pages = source('../src/styles/app-pages.css');
  assert.match(pages, /\.quiet-note \{[\s\S]*?color: var\(--text-dim\);/);
  // Phone finding rows wrap the full domain instead of clipping it.
  assert.match(workbenchCss(), /@media \(max-width: 640px\) \{\s*#proteus-workbench \.f-domain \{/);
});

test('monitoring scope note lives in a disclosure, text preserved', () => {
  const mon = source('../src/app/pages/MonitoringPage.tsx');
  assert.match(mon, /<details className="ui-page-note">/);
  assert.match(mon, /About monitoring scope/);
  assert.match(mon, /\{MONITORING_SCOPE_NOTE\}/);
});

test('report titles prefer investigation brand, identifiers preserved', () => {
  const reports = source('../src/app/pages/ReportsPage.tsx');
  assert.match(reports, /brandByScanId/);
  assert.match(reports, /apiFetch\('\/api\/scans\?limit=100&offset=0'/);
  assert.match(reports, /report\.title \|\| report\.report_id/);
  assert.match(reports, /Investigation \$\{report\.investigation_id\}/);
  assert.match(reports, /encodeURIComponent\(report\.report_id\)/);
});
