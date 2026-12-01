// DIE-14: case workspace, report-draft UI gap, relationship readback and the
// DIE-07C legacy class collision. Source assertions follow the existing node
// test style; pure helpers are executed directly.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
  CASE_ENDPOINTS,
  CASE_SCOPE_NOTE,
  alertToCaseKey,
  allowedTransitions,
  caseAssignee,
  caseEvidenceTimeline,
  caseId,
  casePriority,
  caseStatus,
  caseTaskSummary,
  checkDisposition,
  filterCases,
  findingForCase,
  orderCases,
  presentCaseText,
} from '../src/lib/cases.ts';
import { AI_STATE_LABELS, aiStateNotice, presentAiText } from '../src/lib/presentation.ts';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const casesPage = () => source('../src/app/pages/CasesPage.tsx');
const panel = () => source('../src/components/DomainAiPanel.tsx');
const dossier = () => source('../src/components/workbench/DossierPane.tsx');
const monitoring = () => source('../src/app/pages/MonitoringPage.tsx');

const caseRow = (overrides = {}) => ({
  case_id: 'case-1',
  title: 'Impersonation case',
  status: 'IN_PROGRESS',
  priority: 'HIGH',
  assignee: 'analyst-a',
  updated_at: '2026-11-30T10:00:00Z',
  ...overrides,
});

test('case queue renders bounded details with stable ordering and filters', () => {
  const rows = [
    caseRow({ case_id: 'case-late-low', priority: 'LOW', updated_at: '2026-11-30T12:00:00Z' }),
    caseRow({ case_id: 'case-old-critical', priority: 'CRITICAL', updated_at: '2026-11-29T00:00:00Z' }),
    caseRow({ case_id: 'case-new-high', priority: 'HIGH', updated_at: '2026-11-30T11:00:00Z' }),
  ];
  assert.deepEqual(orderCases(rows).map((item) => item.case_id), [
    'case-old-critical', 'case-new-high', 'case-late-low',
  ]);
  assert.deepEqual(
    filterCases(rows, { status: 'IN_PROGRESS', priority: 'HIGH', assignee: 'analyst-a' })
      .map((item) => item.case_id),
    ['case-new-high']
  );
  assert.deepEqual(filterCases(rows, { status: 'ALL', priority: 'ALL', assignee: 'ALL' }), orderCases(rows));
  assert.equal(filterCases(rows, { status: 'CLOSED', priority: 'ALL', assignee: 'ALL' }).length, 0);
  assert.equal(caseStatus(null), 'UNAVAILABLE — no value supplied by the backend');
  assert.equal(casePriority({}), 'UNAVAILABLE — no value supplied by the backend');
  assert.equal(caseAssignee({}), 'UNASSIGNED');
  assert.equal(caseId({ id: 'opaque-2' }), 'opaque-2');

  const page = casesPage();
  for (const label of [
    'Case queue', 'Stable order', 'Linked investigations', 'Linked alerts',
    'Linked findings', 'Linked entities', 'Evidence and historical timeline',
    'Investigation tasks and internal comments', 'Analyst disposition',
    'Status transitions', 'Activity and audit history', 'AI analyst (case context)',
  ]) {
    assert.ok(page.includes(label), `missing case UI: ${label}`);
  }
  assert.match(page, /CASE_ENDPOINTS\.list/);
  assert.match(page, /caseAiContext\(detail\)/);
  assert.match(page, /caseId=\{selectedId\}/);
  assert.match(page, /CASE_SCOPE_NOTE/);
  assert.match(CASE_SCOPE_NOTE, /Nothing here takes autonomous action/);
});

test('evidence timeline, tasks and comments are derived only from readback', () => {
  const detail = caseRow({
    evidence: [
      { evidence_id: 'obs-new', observed_at: '2026-11-30T00:00:00Z', label: 'Later observation' },
      { evidence_id: 'obs-old', observed_at: '2026-11-20T00:00:00Z', label: 'Earlier observation' },
    ],
    tasks: [{ title: 'Verify hosting', completed: true }, { title: 'Review DNS', status: 'OPEN' }],
  });
  assert.deepEqual(caseEvidenceTimeline(detail).map((row) => row.reference), ['obs-old', 'obs-new']);
  assert.equal(caseTaskSummary(detail), '1 of 2 completed');
  assert.equal(caseTaskSummary({}), 'NONE RECORDED — not proof of complete coverage');
  assert.equal(caseEvidenceTimeline({})[0]?.observed, undefined);

  const page = casesPage();
  assert.match(page, /caseEvidenceTimeline\(detail\)/);
  assert.match(page, /New internal case comment/);
  assert.match(page, /CASE_ENDPOINTS\.comments/);
  assert.match(page, /CASE_ENDPOINTS\.tasks/);
  assert.match(page, /New investigation task/);
  assert.match(page, /audit_history/);
});

test('disposition needs justification and evidence; transitions are bounded', () => {
  assert.equal(checkDisposition('', 'detailed reason', ['obs-1']).valid, false);
  assert.equal(checkDisposition('FALSE_POSITIVE', 'short', ['obs-1']).valid, false);
  assert.equal(checkDisposition('FALSE_POSITIVE', 'A sufficiently detailed reason', []).valid, false);
  assert.equal(checkDisposition('FALSE_POSITIVE', 'A sufficiently detailed reason', ['obs-1']).valid, true);
  assert.deepEqual(allowedTransitions('CLOSED'), ['OPEN']);
  assert.deepEqual(allowedTransitions('REOPENED'), ['IN_PROGRESS', 'ESCALATED', 'CLOSED']);
  assert.deepEqual(allowedTransitions('IN_PROGRESS'), ['PENDING_REVIEW', 'ESCALATED', 'CLOSED']);
  assert.deepEqual(allowedTransitions('OPEN'), ['TRIAGING', 'INVESTIGATING', 'CLOSED']);
  assert.deepEqual(allowedTransitions('CLOSED'), ['OPEN']);
  assert.equal(allowedTransitions('UNKNOWN').length, 0);

  const page = casesPage();
  assert.match(page, /Disposition justification/);
  assert.match(page, /Evidence supporting disposition/);
  assert.match(page, /disabled=\{!dispositionCheck\.valid/);
  assert.match(page, /Reopen case/);
  assert.match(page, /Escalate case/);
  assert.match(page, /CASE_ENDPOINTS\.disposition/);
  assert.match(page, /CASE_ENDPOINTS\.transitions/);
  assert.doesNotMatch(page, /automatic disposition|auto-close/i);
});

test('alert-to-case action is analyst-triggered and idempotent', () => {
  assert.equal(alertToCaseKey('alert-9', 'case-1'), 'alert-case:alert-9:case-1');
  assert.equal(alertToCaseKey('alert-9', 'case-1'), alertToCaseKey('alert-9', 'case-1'));
  assert.notEqual(alertToCaseKey('alert-9', 'case-1'), alertToCaseKey('alert-9', 'case-2'));
  assert.equal(alertToCaseKey(''), '');
  assert.equal(CASE_ENDPOINTS.alertToCase, '/api/alerts/to-case');

  const page = casesPage();
  assert.match(page, /Idempotency-Key/);
  assert.match(page, /alertToCaseKey\(alertId, alertTargetCase\)/);
  assert.match(page, /CASE_ENDPOINTS\.alertToCase/);

  const inbox = monitoring();
  assert.match(inbox, /Create case/);
  assert.match(inbox, /alertToCaseKey\(row\.id\)/);
  assert.match(inbox, /'Idempotency-Key': idempotencyKey/);
  assert.match(inbox, /status === 409/);
});

test('report draft is editable, explicit and local-only', () => {
  const ai = panel();
  assert.match(ai, /Takedown Report — editable local draft/);
  assert.match(ai, /Open Takedown Report draft/);
  assert.match(ai, /<textarea/);
  assert.match(ai, /value=\{reportDraft\}/);
  assert.match(ai, /onChange=\{\(event\) => setReportDraft\(event\.target\.value\)\}/);
  assert.match(ai, /LOCAL ONLY/);
  assert.match(ai, /no submit or distribution action/);
  assert.doesNotMatch(ai, /onSubmit=\{[^}]*reportDraft/);
  assert.match(dossier(), /Takedown Report \(local draft\)/);
  assert.match(dossier(), /reportDraftRequestNonce/);
});

test('DIE-13 cards use distinct classes; the baseline card semantics remain', () => {
  const ai = panel();
  for (const className of ['ai-state-card', 'ai-answer-card', 'ai-citation-card', 'ai-report-card']) {
    assert.match(ai, new RegExp(`className="${className}"`), `missing ${className}`);
  }
  assert.doesNotMatch(ai, /className="ai-result-card" role="status"/);
  assert.doesNotMatch(ai, /className="ai-result-card" role="group" aria-label="Contextual AI answer"/);
  assert.doesNotMatch(ai, /className="ai-result-card" role="group" aria-label="Authorized evidence citations"/);
  assert.doesNotMatch(ai, /className="ai-result-card" role="group" aria-label="Editable report draft"/);
  // The three baseline cards and the collected-intelligence card use the
  // legacy class; DIE-13 additions use distinct classes.
  assert.equal((ai.match(/className="ai-result-card"/g) ?? []).length, 4);
  assert.match(ai, /aria-label="Collected Intelligence \(by source\)"/);
  assert.match(ai, /aria-label="Visual and behavioral evidence"/);
  assert.match(ai, /aria-label="Historical intelligence"/);
  assert.match(ai, /aria-label="Unified assessment \(shadow\)"/);
});

test('relationship explanations render from operations readback or stay unavailable', () => {
  const d = dossier();
  assert.match(d, /if \(requestedFor !== requestKey \|\| !entity \|\| !organizationId\) return/);
  assert.match(d, /onClick=\{\(\) => setRequestedFor\(requestKey\)\}/);
  assert.match(d, /CASE_ENDPOINTS\.operations/);
  assert.match(d, /operation: 'relationship_explanation'/);
  assert.match(d, /data\?\.summary \|\| data\?\.explanation/);
  assert.match(d, /response\.explanation \?\? response\.summary/);
  assert.match(d, /hasReadback/);
  assert.match(d, /UNAVAILABLE — no permitted stored relationship explanation/);
  assert.match(d, /No explanation is inferred/);
  assert.match(d, /claims\.length \? presentRelationshipValue\(claims\)/);
  assert.match(d, /response\.claims \?\? \[\]/);
  assert.match(d, /advisory only/);
});

test('organization AI mutations carry optimistic configuration version', () => {
  const settings = readFileSync(new URL('../src/app/pages/OrganizationSettingsPage.tsx', import.meta.url), 'utf8');
  assert.match(settings, /version: settings\.version/);
  assert.match(settings, /credential\(organizationId\)\}\?version=\$\{settings\.version\}/);
});

test('DIE-13 states and no-probability wording remain intact', () => {
  for (const code of Object.keys(AI_STATE_LABELS)) {
    assert.doesNotMatch(aiStateNotice(code).message, /\d+\s*%|probab\w*|likelihood/i, code);
  }
  assert.match(presentAiText('85% probability of phishing'), /^WITHHELD/);
  assert.match(presentAiText('Confirmed malicious domain'), /^WITHHELD/);
  assert.equal(presentAiText('Verify the DNS record.'), 'Verify the DNS record.');
  assert.match(presentCaseText('72/100 likelihood of compromise'), /^WITHHELD/);
  assert.match(presentCaseText(null), /^UNAVAILABLE/);
  const finding = findingForCase(caseRow({ domain: 'acme-login.example' }));
  assert.equal(finding.domain, 'acme-login.example');
  assert.equal(finding.status, 'UNRESOLVED');
  assert.doesNotMatch(JSON.stringify(finding), /\d+\s*%/);
});
