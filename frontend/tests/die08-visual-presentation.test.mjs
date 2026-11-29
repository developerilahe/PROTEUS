// DIE-08: runtime contract for the visual / behavioral presentation helpers.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  NOT_COLLECTED,
  VISUAL_EVIDENCE_SCOPE_NOTE,
  buildBehavioralIntelligence,
  buildVisualIntelligence,
  describeDnaMatch,
  describeLexicalSimilarity,
} from '../src/lib/presentation.ts';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..', '..');
const finding = (overrides = {}) => ({
  brand: 'acmecorp.com',
  domain: 'acmecorp-verify.test',
  candidate: { domain: 'acmecorp-verify.test', ascii_form: 'acmecorp-verify.test', registrable: 'acmecorp-verify.test', family: 'keyword', rule: 'token', technique: 'combosquatting', importance: 'High', weight: 70, provenance: {} },
  facts: null,
  signals: [],
  tier: 'WATCH', score: 60, similarity_pct: 91, mutation_type: 'token',
  status: 'LIVE INFRA', confidence_factors: [], confidence_missing: [],
  dna: null, osint: {}, osint_matrix: {}, timeline: [], drift: false,
  drift_data: null, inspection: null, confidence_score: null, confidence_level: null,
  business_impact: null, signal_total: null, score_capped: false,
  initial_score: null, initial_tier: null, initial_signals: null,
  ...overrides,
});

test('synthetic logo/visual/login DNA is never presented as an observation', () => {
  const dna = { logo_match: true, visual_match: true, login_form: true, synthetic: true, collection_status: NOT_COLLECTED, match_status: { logo_match: NOT_COLLECTED, visual_match: NOT_COLLECTED, login_form: NOT_COLLECTED } };
  for (const field of ['logo_match', 'visual_match', 'login_form']) {
    assert.equal(describeDnaMatch(dna, field), NOT_COLLECTED);
  }
  // Even a legacy boolean without explicit evidence eligibility stays unavailable.
  assert.equal(describeDnaMatch({ logo_match: true }, 'logo_match'), NOT_COLLECTED);
});

test('lexical similarity is explicitly labelled, never as threat or visual evidence', () => {
  const text = describeLexicalSimilarity(finding({
    dna: { similarity_pct: 91, lexical_similarity: { value_pct: 91, basis: 'domain-name lexical similarity' }, logo_match: null, visual_match: null, login_form: null, matched_phrases: [], scan_pass: 1 },
  }));
  assert.match(text, /Domain-name lexical similarity 91%/);
  assert.match(text, /not visual evidence/);
  assert.match(text, /not a threat probability/);
  assert.doesNotMatch(text, /clone probability|threat probability \d/);
});

test('visual card attributes methods, reference identity and unavailable reasons', () => {
  const visual = buildVisualIntelligence(finding({
    dna: {
      similarity_pct: 91, logo_match: null, visual_match: null, login_form: null,
      matched_phrases: [], scan_pass: 1,
      visual_evidence: {
        status: 'UNAVAILABLE',
        reason: 'reference_not_registered',
        reference: { brand: 'acmecorp.com', reference_id: 'tenant-1/acmecorp.com', version: 'v3' },
        metrics: [
          { name: 'screenshot_hash', algorithm: 'screenshot-sha256 v1', status: 'UNAVAILABLE', value: null, reason: 'Screenshot not supplied' },
          { name: 'structural', algorithm: 'perceptual-hash-comparison v1', status: 'BLOCKED', value: null, reason: 'Disabled by configuration' },
        ],
        ocr_text: null,
        ocr_status: 'UNAVAILABLE (Screenshot not supplied)',
      },
    },
  }));
  assert.equal(visual.length, 1);
  assert.equal(visual[0].label, 'Visual intelligence');
  const text = visual[0].rows.map((row) => `${row.label}: ${row.value}`).join('\n');
  assert.match(text, /tenant-1\/acmecorp.com · version v3/);
  assert.match(text, /screenshot-sha256 v1/);
  assert.match(text, /reference_not_registered/);
  assert.match(text, /OCR-derived text: NOT COLLECTED/);
  assert.match(text, /Domain-name lexical similarity 91%/);
  assert.doesNotMatch(text, /Uses Brand Logo: Yes|Visual Clone: Yes/);
});

test('behavioral card shows form categories and destination relationships from evidence', () => {
  const behavioral = buildBehavioralIntelligence(finding({
    dna: {
      behavioral_evidence: {
        status: 'OBSERVED',
        reason: 'Static signals only; not proof of credential harvesting',
        form_categories: ['login', 'otp'],
        external_destinations: ['drop.example'],
        redirects: [{ from_url: 'https://acmecorp-verify.test/', to_url: 'https://drop.example/', redirect_type: 'http', status_code: null }],
      },
    },
  }));
  const text = behavioral[0].rows.map((row) => `${row.label}: ${row.value}`).join('\n');
  assert.match(text, /login, otp/);
  assert.match(text, /drop.example/);
  assert.match(text, /1 collected redirect hop/);
});

test('unavailable behavioral evidence is explicit, not a clean result', () => {
  const text = buildBehavioralIntelligence(finding({
    dna: { behavioral_evidence: { status: 'UNAVAILABLE', reason: 'feature_disabled' } },
  }))[0].rows.map((row) => row.value).join('\n');
  assert.match(text, /UNAVAILABLE — feature_disabled/);
  assert.doesNotMatch(text, /No external form destinations/);
});

test('AI panel renders both source-attributed cards with the scope note', () => {
  const panel = readFileSync(join(ROOT, 'frontend/src/components/DomainAiPanel.tsx'), 'utf8');
  assert.match(panel, /buildVisualIntelligence\(finding\)/);
  assert.match(panel, /buildBehavioralIntelligence\(finding\)/);
  assert.match(panel, /VISUAL_EVIDENCE_SCOPE_NOTE/);
  assert.match(VISUAL_EVIDENCE_SCOPE_NOTE, /not threat probabilities/);
});
