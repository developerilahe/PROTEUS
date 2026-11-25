import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const panel = readFileSync(join(root, 'src/components/DomainAiPanel.tsx'), 'utf8');
const types = readFileSync(join(root, 'src/types/proteus-api.ts'), 'utf8');

test('fixture disclaimer uses trusted backend provenance', () => {
  assert.match(panel, /currentAnalysis\?\.evidence_context/);
  assert.match(panel, /is_offline_fixture/);
  assert.match(panel, /Offline fixture or synthetic sample telemetry/);
  assert.match(panel, /role="status" aria-live="polite"/);
});

test('model label fallback is neutral', () => {
  assert.match(panel, /model_label \|\| 'AI model'/);
  assert.doesNotMatch(panel, /model \|\| 'configured model'/);
});

test('quick questions encourage evidence and uncertainty', () => {
  assert.match(panel, /What evidence is missing and what should I verify next\?/);
  assert.match(panel, /Which findings are observed versus inferred\?/);
});

test('organization and CSRF request behavior preserved', () => {
  assert.match(panel, /X-Organization-Id/);
  assert.match(panel, /X-CSRF-Token/);
  assert.match(panel, /credentials: 'include'/);
  assert.match(panel, /cacheKey/);
});

test('existing error rendering and safe text output preserved', () => {
  assert.match(panel, /ai-error-box/);
  assert.doesNotMatch(panel, /dangerouslySetInnerHTML/);
});

test('evidence context type is additive', () => {
  assert.match(types, /interface AiEvidenceContextDto/);
  assert.match(types, /evidence_context\?: AiEvidenceContextDto/);
  assert.match(types, /verified: boolean;/);
});

test('scan selector is sent but provenance is never frontend-declared', () => {
  assert.match(panel, /scan_id: scanId \|\| undefined/);
  assert.doesNotMatch(panel, /data_origin: ['"]live/);
  assert.match(panel, /isUnverifiedAnalysis/);
  assert.match(panel, /Unverified evidence/);
});
