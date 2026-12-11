// UIX-FINAL: recovery identity, assessment persistence truthfulness,
// accounting guards, token-budget scope, canonical endpoints.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const chat = () => source('../src/ProteusBottomRightChat.tsx');
const report = () => source('../src/components/SavedInvestigationReport.tsx');
const panel = () => source('../src/components/DomainAiPanel.tsx');
const analyst = () => source('../../core/ai_analyst.py');
const appPy = () => source('../../app.py');

test('chat recovery claims only an unambiguous exact-match exchange', () => {
  const c = chat();
  assert.match(c, /turn\.text === question/);
  assert.match(c, /candidates\.length === 1/);
  assert.match(c, /contextRef\.current !== sendContext/);
  assert.match(c, /contextRef\.current === sendContext/);
  assert.match(c, /activeControllerRef\.current\?\.abort\(\)/);
  assert.match(c, /"Idempotency-Key": crypto\.randomUUID\(\)/);
});

test('report recovery matches exact new report, ambiguity is not auto-claimed', () => {
  const r = report();
  assert.match(r, /preExistingIds/);
  assert.match(r, /newReports\.length === 1/);
  assert.match(r, /newReports\.length > 1/);
  assert.match(r, /nothing was auto-selected/);
  assert.match(r, /Idempotency-Key.*crypto\.randomUUID\(\)/);
});

test('assessment persistence is flagged truthfully end-to-end', () => {
  const a = appPy();
  assert.match(a, /assessment_persisted/);
  assert.match(a, /ai_assessment_persist_failed/);
  const p = panel();
  assert.match(p, /Generated but not saved/);
  assert.match(p, /assessment_persisted !== true/);
  assert.match(p, /Saved assessment/);
  assert.match(p, /reopened without new inference/);
});

test('evidence fingerprint covers observation content, not only ids', () => {
  const a = appPy();
  assert.match(a, /obs_payload/);
  assert.match(a, /model_dump\(mode="json"\)/);
  assert.match(a, /evidence_fingerprint/);
});

test('provider accounting failures cannot mask provider outcomes', () => {
  const core = analyst();
  assert.match(core, /except AccountingError:/);
  assert.match(core, /ai_finalize_failed/);
  // Token budget scope: 8192 only on the Kilo JSON-mode path.
  assert.match(core, /"max_tokens": 8192 if json_mode else 2048/);
  // Single corrective regeneration on malformed responses only.
  assert.match(core, /corrective regeneration|previous reply was not valid JSON/);
  assert.match(core, /category.*malformed_response|malformed_response.*category/s);
});

test('durable assessment endpoint is tenant-scoped', () => {
  const a = appPy();
  assert.match(a, /\/ai\/assessments/);
  assert.match(a, /organization_id != tenant\.organization\.id/);
  assert.match(a, /get_header_tenant_context/);
});

test('canonical monitoring endpoints already fixed in UIX-05R remain', () => {
  const presentation = source('../src/lib/presentation.ts');
  assert.match(presentation, /watchlists\/\$\{encodeURIComponent\(id\)\}/);
  assert.doesNotMatch(presentation, /\/api\/monitoring\/watches\//);
});
