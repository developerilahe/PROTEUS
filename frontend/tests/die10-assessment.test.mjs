// DIE-10 shadow assessment presentation + DIE-09C history-page follow-up.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { normalizeFinding } from '../src/api/normalize.ts';
import {
  DIE10_ASSESSMENT_SCOPE_NOTE,
  DIE10_SHADOW_LABEL,
  DIE10_UNAVAILABLE,
  buildUnifiedAssessment,
  die10EvidenceExplanation,
  isShadowAssessment,
  presentAssessmentValue,
  unifiedAssessment,
} from '../src/lib/presentation.ts';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

function finding(overrides = {}) {
  return {
    brand: 'acmecorp.com',
    domain: 'acmecorp-login.example',
    candidate: { domain: 'acmecorp-login.example' },
    facts: null,
    signals: [],
    tier: 'WATCH',
    score: 47,
    similarity_pct: 96,
    status: 'UNRESOLVED',
    dna: null,
    confidence_factors: [],
    confidence_missing: [],
    ...overrides,
  };
}

// Mirrors the backend UnifiedAssessmentEnvelope projection (core/schemas.py).
const ENVELOPE = {
  status: 'AVAILABLE',
  reason: '',
  enforcement: 'SHADOW_EXPERIMENTAL',
  policy_version: 'die10-unified-assessment-policy-v1',
  calibration_status: 'UNCALIBRATED_POLICY',
  assessment_id: 'ua-abc123',
  entity: 'acmecorp-login.example',
  brand_relevance: 'STRONG',
  threat_assessment: 'SUSPICIOUS',
  evidence_confidence: 'LOW',
  investigation_priority: 'PRIORITY',
  ownership_state: 'UNKNOWN',
  potential_impacts: ['CREDENTIAL_EXPOSURE'],
  eligible_evidence: ['obs-1'],
  supporting_evidence: ['obs-2'],
  contradictory_evidence: ['obs-3'],
  excluded_evidence: ['obs-4'],
  missing_evidence: ['obs-5'],
  contradictions: ['registration conflict'],
  correlation_groups: ['group-1'],
  rule_ids: ['R1'],
  explanation: 'Shadow policy output; legacy tier unchanged.',
  next_actions: ['Verify hosting'],
  restrictions: ['NO_CUSTOMER_DISPLAY'],
  disagreements: [{ kind: 'threat_concern_mismatch', reason: 'review only' }],
  evaluated_at: '2026-11-30T05:40:00Z',
};

const SECTION_LABELS = [
  'Brand relevance',
  'Threat assessment',
  'Evidence confidence',
  'Investigation priority',
  'Ownership context',
  'Evidence explanation',
  'Assessment provenance',
];

function rowsOf(sections, key) {
  return sections.find((section) => section.key === key).rows;
}

function allValues(sections) {
  return sections.flatMap((section) => section.rows.map((row) => `${row.label}: ${row.value}`));
}

test('all seven DIE-10 sections render in a fixed order', () => {
  const sections = buildUnifiedAssessment(finding({ unified_assessment: ENVELOPE }));
  assert.deepEqual(sections.map((section) => section.label), SECTION_LABELS);
  assert.match(rowsOf(sections, 'die10_brand_relevance')[0].value, /STRONG/);
  assert.match(rowsOf(sections, 'die10_threat_assessment')[0].value, /SUSPICIOUS/);
  assert.match(rowsOf(sections, 'die10_evidence_confidence')[0].value, /LOW/);
  assert.match(rowsOf(sections, 'die10_investigation_priority')[0].value, /PRIORITY/);
  assert.match(rowsOf(sections, 'die10_ownership_context')[0].value, /UNKNOWN/);
});

test('absent or UNAVAILABLE envelope yields explicit UNAVAILABLE, never invented values', () => {
  const sections = buildUnifiedAssessment(finding());
  assert.equal(unifiedAssessment(finding()), null);
  assert.deepEqual(sections.map((section) => section.label), SECTION_LABELS);
  for (const key of [
    'die10_brand_relevance',
    'die10_threat_assessment',
    'die10_evidence_confidence',
    'die10_investigation_priority',
    'die10_ownership_context',
  ]) {
    assert.match(rowsOf(sections, key)[0].value, /UNAVAILABLE/);
  }
  const provenance = rowsOf(sections, 'die10_provenance');
  assert.match(provenance[0].value, /UNAVAILABLE/);
  assert.match(provenance[5].value, /UNCALIBRATED/);
  for (const row of die10EvidenceExplanation(finding()).slice(0, 4)) {
    assert.match(row.value, /UNAVAILABLE/);
  }
  const unavailableEnvelope = buildUnifiedAssessment(finding({
    unified_assessment: { status: 'UNAVAILABLE', reason: 'unified_assessment_engine_unavailable' },
  }));
  assert.match(rowsOf(unavailableEnvelope, 'die10_brand_relevance')[0].value, /UNAVAILABLE/);
  assert.match(rowsOf(unavailableEnvelope, 'die10_provenance')[1].value, /engine_unavailable/);
});

test('shadow labeling is authoritative and shown on both surfaces', () => {
  assert.match(DIE10_SHADOW_LABEL, /SHADOW/);
  assert.match(DIE10_SHADOW_LABEL, /EXPERIMENTAL/);
  assert.match(DIE10_ASSESSMENT_SCOPE_NOTE, /shadow experiment/);
  assert.match(DIE10_ASSESSMENT_SCOPE_NOTE, /calibration is not established/);
  assert.equal(isShadowAssessment(null), true);
  assert.equal(isShadowAssessment(ENVELOPE), true);
  assert.equal(isShadowAssessment({ status: 'AVAILABLE', enforcement: 'ACTIVE' }), false);

  const dossier = source('../src/components/workbench/DossierPane.tsx');
  assert.match(dossier, /\['tab-assessment', 'Assessment'\]/);
  assert.match(dossier, /DIE10_SHADOW_LABEL/);
  assert.match(dossier, /DIE10_ASSESSMENT_SCOPE_NOTE/);
  assert.match(dossier, /buildUnifiedAssessment\(activeFinding\)/);

  const ai = source('../src/components/DomainAiPanel.tsx');
  assert.match(ai, /aria-label="Unified assessment \(shadow\)"/);
  assert.match(ai, /DIE10_SHADOW_LABEL/);
  assert.match(ai, /buildUnifiedAssessment\(finding\)/);
});

test('no uncalibrated number is presented as a phishing/fraud/compromise verdict', () => {
  assert.equal(presentAssessmentValue(null), DIE10_UNAVAILABLE);
  assert.equal(presentAssessmentValue('Low coverage'), 'Low coverage');
  assert.match(presentAssessmentValue('85% probability of phishing'), /^WITHHELD/);
  assert.match(presentAssessmentValue('72/100 certainty of compromise'), /^WITHHELD/);
  assert.match(presentAssessmentValue('90% likelihood of fraud'), /^WITHHELD/);
  assert.match(presentAssessmentValue(85), /^WITHHELD/);

  const poisoned = finding({
    unified_assessment: {
      status: 'AVAILABLE',
      enforcement: 'SHADOW_EXPERIMENTAL',
      brand_relevance: '85% probability of phishing',
      threat_assessment: '72/100 certainty of compromise',
      evidence_confidence: '90% likelihood of fraud',
      investigation_priority: '98% chance of fraud',
    },
  });
  const text = allValues(buildUnifiedAssessment(poisoned)).join(' ');
  assert.doesNotMatch(text, /\d+(?:\.\d+)?\s*%\s+(?:probability|likelihood|certainty)/i);
  assert.doesNotMatch(text, /\d+\s*\/\s*100\s+(?:probability|likelihood|certainty)/i);
  assert.equal((text.match(/WITHHELD/g) ?? []).length >= 4, true);

  // The one inherited lexical row keeps its existing explicit negation.
  const withDna = finding({ dna: { similarity_pct: 96 } });
  const lexical = rowsOf(buildUnifiedAssessment(withDna), 'die10_brand_relevance')[1].value;
  assert.match(lexical, /not a threat probability/);
  const ownText = allValues(buildUnifiedAssessment(withDna)).filter(
    (value) => !value.startsWith('Lexical similarity')
  ).join(' ');
  assert.doesNotMatch(ownText, /probab\w*|likelihood|certaint\w*|phish\w*|fraud\w*|compromis\w*/i);
});

test('supporting, conflicting, unavailable and excluded evidence stay distinct', () => {
  const rows = die10EvidenceExplanation(finding({ unified_assessment: ENVELOPE }));
  assert.deepEqual(rows.slice(0, 4).map((row) => row.label), [
    'Supporting evidence',
    'Conflicting evidence',
    'Unavailable evidence',
    'Excluded evidence',
  ]);
  assert.match(rows[0].value, /Observation obs-2/);
  assert.match(rows[1].value, /Observation obs-3/);
  assert.match(rows[1].value, /contradictions: registration conflict/);
  assert.match(rows[2].value, /Missing — no result collected; not a clean result/);
  assert.match(rows[2].value, /Observation obs-5/);
  assert.match(rows[3].value, /^Excluded from this assessment/);
  assert.match(rows[3].value, /Observation obs-4/);
  assert.match(rows[4].value, /Observation obs-1/);
  assert.match(rows[5].value, /legacy tier unchanged/);
});

test('provenance shows policy version, timestamp and calibration status', () => {
  const rows = rowsOf(buildUnifiedAssessment(finding({ unified_assessment: ENVELOPE })), 'die10_provenance');
  const byLabel = Object.fromEntries(rows.map((row) => [row.label, row.value]));
  assert.equal(byLabel['Policy version'], 'die10-unified-assessment-policy-v1');
  assert.equal(byLabel['Evaluated at'], '2026-11-30 05:40:00 UTC');
  assert.equal(byLabel['Calibration status'], 'UNCALIBRATED_POLICY');
  assert.equal(byLabel.Enforcement, 'SHADOW_EXPERIMENTAL');
  assert.equal(byLabel['Assessment ID'], 'ua-abc123');
  assert.equal(byLabel['Rule IDs'], 'R1');
  assert.match(byLabel['Shadow / legacy disagreements'], /threat_concern_mismatch: review only/);
  assert.match(byLabel['Calibration note'], /precision and recall remain UNKNOWN/);
  // The current backend envelope omits evaluated_at; the row must stay honest.
  const withoutTimestamp = { ...ENVELOPE };
  delete withoutTimestamp.evaluated_at;
  const honest = rowsOf(buildUnifiedAssessment(finding({ unified_assessment: withoutTimestamp })), 'die10_provenance');
  assert.match(honest.find((row) => row.label === 'Evaluated at').value, /UNAVAILABLE/);
});

test('legacy production risk model is unchanged by the shadow section', () => {
  const legacy = buildUnifiedAssessment(finding());
  assert.match(rowsOf(legacy, 'die10_threat_assessment')[1].value, /Watch · legacy heuristic \(compatibility\)/);
  const modern = buildUnifiedAssessment(finding({
    primary_threat_tier: 'HIGH',
    assessment_basis: 'evidence_aware',
    threat_assessment: { threat_risk_tier: 'HIGH' },
  }));
  assert.match(rowsOf(modern, 'die10_threat_assessment')[1].value, /High · evidence-aware/);

  const dossier = source('../src/components/workbench/DossierPane.tsx');
  assert.match(dossier, /Legacy heuristic \{activeFinding\.score\}\/100/);
  assert.match(dossier, /formatPrimaryTier\(activeFinding\)/);
  assert.match(dossier, /isLiveThreat \? 'Recommended' : 'Not required'/);
});

test('shadow envelope survives API normalization', () => {
  const normalized = normalizeFinding(finding({ unified_assessment: ENVELOPE }));
  assert.deepEqual(unifiedAssessment(normalized), ENVELOPE);
});

test('history gate is transient and organization loading has a terminal error', () => {
  // DIE-09C browser evidence sampled "Checking session…" at domcontentloaded;
  // the gate is a loading state, not a stuck authenticated page.
  const gate = source('../src/app/auth/ProtectedRoute.tsx');
  assert.match(gate, /status === 'loading'/);
  assert.match(gate, /Checking session/);
  assert.match(gate, /if \(!user\)/);
  assert.match(gate, /<Redirect to=\{loginTarget\(destination\)\} \/>/);

  const history = source('../src/app/pages/HistoryPage.tsx');
  assert.match(history, /organizationStatus === 'ready' && organizationId/);
  assert.match(history, /'X-Organization-Id': organizationId/);
  assert.match(history, /organizationStatus === 'error'/);
  assert.match(history, /Could not load organizations/);
  assert.match(history, /setLoading\(false\)/);
  assert.doesNotMatch(history, /status === 'loading'[\s\S]{0,80}Checking session/);
});
