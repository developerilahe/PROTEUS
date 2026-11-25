import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { aiCacheKey, isCurrentRequest } from '../src/lib/ai-cache.ts';

const root = new URL('../', import.meta.url);
const panel = readFileSync(new URL('src/components/DomainAiPanel.tsx', root), 'utf8');

const SCAN_A = '11111111-1111-1111-1111-111111111111';
const SCAN_B = '22222222-2222-2222-2222-222222222222';
const identity = (over = {}) => ({
  userId: 'user-1', organizationId: 'org-1', domain: 'example.com', scanId: SCAN_A, ...over,
});

test('scan A and scan B of the same domain use different cache identities', () => {
  const a = aiCacheKey(identity({ scanId: SCAN_A }));
  const b = aiCacheKey(identity({ scanId: SCAN_B }));
  assert.notEqual(a, b);
  assert.equal(JSON.parse(a)[3], SCAN_A);
  assert.equal(JSON.parse(b)[3], SCAN_B);
});

test('verified live evidence from scan A is not displayed for fixture scan B', () => {
  const cache = new Map();
  cache.set(aiCacheKey(identity({ scanId: SCAN_A })), {
    verified: true, data_origin: 'live_telemetry', is_offline_fixture: false,
  });
  const forB = cache.get(aiCacheKey(identity({ scanId: SCAN_B })));
  assert.equal(forB, undefined);
});

test('verified live evidence from scan A is not displayed for unresolved scan B', () => {
  const cache = new Map();
  cache.set(aiCacheKey(identity({ scanId: SCAN_A })), {
    verified: true, data_origin: 'live_telemetry',
  });
  assert.equal(cache.get(aiCacheKey(identity({ scanId: SCAN_B }))), undefined);
});

test('switching back to scan A reuses its own cached answer', () => {
  const cache = new Map();
  const keyA = aiCacheKey(identity({ scanId: SCAN_A }));
  cache.set(keyA, { answer: 'from A' });
  cache.set(aiCacheKey(identity({ scanId: SCAN_B })), { answer: 'from B' });
  assert.deepEqual(cache.get(keyA), { answer: 'from A' });
  assert.deepEqual(cache.get(aiCacheKey(identity({ scanId: SCAN_B }))), { answer: 'from B' });
});

test('cache entries remain isolated by organization', () => {
  const a = aiCacheKey(identity({ organizationId: 'org-1' }));
  const b = aiCacheKey(identity({ organizationId: 'org-2' }));
  assert.notEqual(a, b);
});

test('cache entries remain isolated by user', () => {
  const a = aiCacheKey(identity({ userId: 'user-1' }));
  const b = aiCacheKey(identity({ userId: 'user-2' }));
  assert.notEqual(a, b);
});

test('missing scan IDs cannot reuse verified scan-specific evidence', () => {
  const noScan = aiCacheKey(identity({ scanId: null }));
  const withScan = aiCacheKey(identity({ scanId: SCAN_A }));
  assert.notEqual(noScan, withScan);
  assert.equal(JSON.parse(noScan)[3], 'no-scan');
  const cache = new Map([[withScan, { verified: true, data_origin: 'live_telemetry' }]]);
  assert.equal(cache.get(noScan), undefined);
  assert.equal(aiCacheKey(identity({ scanId: undefined })), noScan);
});

test('identities with delimiter-like characters cannot collide', () => {
  const a = aiCacheKey(identity({ userId: 'u:1', organizationId: 'o', domain: 'a:b' }));
  const b = aiCacheKey(identity({ userId: 'u', organizationId: '1:o', domain: 'a:b' }));
  assert.notEqual(a, b);
});

test('in-flight response from scan A cannot be applied after switching to scan B', () => {
  const seqA = 1;
  const seqB = 2; // incremented by the scan-change effect
  assert.equal(isCurrentRequest(seqB, seqA), false);
  assert.equal(isCurrentRequest(seqB, seqB), true);
});

test('in-flight follow-up response from scan A cannot overwrite scan B', () => {
  const followUpA = 4;
  const afterSwitch = 5;
  assert.equal(isCurrentRequest(afterSwitch, followUpA), false);
  assert.equal(isCurrentRequest(afterSwitch, afterSwitch), true);
});

test('component guards every response and invalidates on identity change', () => {
  assert.match(panel, /requestSeqRef\.current \+= 1/);
  assert.match(panel, /const requestSeq = \+\+requestSeqRef\.current/);
  assert.match(panel, /const isStillCurrent = \(\) =>/);
  assert.match(panel, /if \(!isStillCurrent\(\)\) return;/);
  assert.match(panel, /isCurrentRequest\(requestSeqRef\.current, requestSeq\)/);
  assert.match(panel, /activeRequestRef\.current\?\.abort\(\)/);
});

test('switching scans resets loading and error state', () => {
  assert.match(
    panel,
    /useEffect\(\(\) => \{\s*requestSeqRef\.current \+= 1;[\s\S]*?setError\(null\);[\s\S]*?setQuestionInput\(''\);[\s\S]*?setLoading\(false\);[\s\S]*?\}, \[cacheKey\]\);/
  );
});

test('fixture and unverified disclaimers remain correct', () => {
  assert.match(panel, /Offline fixture or synthetic sample telemetry/);
  assert.match(panel, /Unverified evidence/);
  assert.match(panel, /verified === false/);
  assert.match(panel, /data_origin === 'unresolved'/);
});

test('model-label fallback and evidence-focused quick questions remain intact', () => {
  assert.match(panel, /model_label \|\| 'AI model'/);
  assert.match(panel, /What evidence is missing and what should I verify next\?/);
  assert.match(panel, /observed versus inferred/);
});

test('organization headers, CSRF and scan_id submission remain intact', () => {
  assert.match(panel, /'X-Organization-Id': organizationId/);
  assert.match(panel, /headers\['X-CSRF-Token'\] = csrf/);
  assert.match(panel, /credentials: 'include'/);
  assert.match(panel, /scan_id: scanId \|\| undefined/);
});
