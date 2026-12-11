// DIE-13: contextual AI — citations, fact/interpretation separation, states,
// shadow labeling, report drafts and no probability/verdict wording.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
  AI_STATE_LABELS,
  DIE13_AI_SCOPE_NOTE,
  DIE13_SHADOW_EXPLANATION_LABEL,
  aiStateNotice,
  buildAiAnswerSections,
  buildAiCitations,
  buildAiReportDraft,
  classifyAiState,
  isDomainAiExplanation,
  presentAiText,
} from '../src/lib/presentation.ts';

function source(path) {
  return readFileSync(new URL(path, import.meta.url), 'utf8');
}

function finding(overrides = {}) {
  return {
    brand: 'acme',
    domain: 'acme-login.example',
    candidate: { domain: 'acme-login.example' },
    facts: null,
    signals: [],
    tier: 'WATCH',
    score: 47,
    similarity_pct: 96,
    status: 'UNRESOLVED',
    dna: null,
    timeline: [],
    osint: {},
    drift: false,
    drift_data: null,
    inspection: null,
    confidence_factors: [],
    confidence_missing: [],
    ...overrides,
  };
}

const observation = (overrides = {}) => ({
  observation_id: 'obs-1',
  domain: 'acme-login.example',
  evidence_type: 'DNS',
  dimension: 'dns',
  provider_id: 'native_dns',
  upstream_source: 'System DNS',
  observed_at: '2026-11-30T00:00:00Z',
  polarity: 'POSITIVE',
  fingerprint: 'fp-1',
  status: 'AVAILABLE',
  provenance: 'PROVIDER_REPORTED',
  synthetic: false,
  ...overrides,
});

const response = {
  provider: 'Google Gemini',
  model: 'test-model',
  model_label: 'AI model',
  domain: 'acme-login.example',
  in_scope: true,
  answer: 'Lexical resemblance is a triage hint; verify the collected DNS record.',
  executive_summary: 'Triage summary from AI.',
  key_risk_drivers: ['Registration age not collected'],
  infrastructure_and_registration_notes: ['MX records not collected'],
  recommended_next_steps: ['Verify current hosting before acting'],
  evidence_context: {
    data_origin: 'unverified',
    is_offline_fixture: false,
    observed_at: null,
    has_website_inspection: false,
    has_synthetic_display_data: false,
    missing_evidence: ['Threat intelligence not provided by the scan'],
    verified: false,
  },
};

test('citations are clickable only for authorized, display-permitted evidence', () => {
  const withheld = observation({
    observation_id: 'obs-2',
    status: 'NOT COLLECTED',
  });
  const synthetic = observation({
    observation_id: 'obs-3',
    synthetic: true,
  });
  const restricted = observation({
    observation_id: 'obs-4',
    data_use_restrictions: ['internal_only'],
  });
  const pathLike = observation({
    observation_id: 'C:\\tenant\\secrets\\obs-5',
  });
  const rows = buildAiCitations(
    finding({ evidence_observations: [observation(), withheld, synthetic, restricted, pathLike] }),
    null
  );

  assert.deepEqual(rows.map((row) => row.id), ['obs-1', 'C:\\tenant\\secrets\\obs-5']);
  assert.equal(rows[0].anchor, 'ai-evidence-obs-1');
  assert.match(rows[0].detail, /native_dns/);
  assert.match(rows[1].label, /WITHHELD|opaque reference/i);
  assert.doesNotMatch(rows[1].anchor, /tenant|secrets|C:/i);

  // Explicit backend citations cannot widen authorization.
  assert.deepEqual(
    buildAiCitations(finding({ evidence_observations: [observation()] }), [
      { observation_id: 'obs-1', permitted: false },
      { observation_id: 'missing-obs' },
      { observation_id: 'obs-1', permitted: true },
    ]).map((row) => row.id),
    ['obs-1']
  );
  assert.deepEqual(buildAiCitations(finding(), null), []);

  const panel = source('../src/components/DomainAiPanel.tsx');
  assert.match(panel, /href=\{`#\$\{row\.anchor\}`\}/);
  assert.match(panel, /id=\{row\.anchor\}/);
  assert.match(panel, /aria-label=\{`Open authorized evidence \$\{row\.label\}`\}/);
  assert.match(panel, /display-permitted observations are shown/);
});

test('observed facts are separated from interpretations, recommendations and missing information', () => {
  const sections = buildAiAnswerSections(response, finding({ confidence_missing: ['Whois unavailable'] }));
  assert.deepEqual(sections.map((section) => section.key), [
    'executive_assessment',
    'observed_facts',
    'suspicious_indicators',
    'recommendations',
    'missing_information',
  ]);
  const byKey = Object.fromEntries(sections.map((section) => [section.key, section.items.join(' ')]));
  assert.match(byKey.observed_facts, /Verification:/);
  assert.doesNotMatch(byKey.observed_facts, /Triage summary from AI/);
  assert.match(byKey.executive_assessment, /Triage summary from AI/);
  assert.match(byKey.suspicious_indicators, /Registration age not collected/);
  assert.doesNotMatch(byKey.suspicious_indicators, /Verify current hosting/);
  assert.match(byKey.recommendations, /Verify current hosting before acting/);
  assert.match(byKey.missing_information, /Threat intelligence not provided/);
  assert.match(byKey.missing_information, /Whois unavailable/);
  assert.match(byKey.missing_information, /not a clean result/);

  const supplied = buildAiAnswerSections(
    { ...response, observed_facts: ['DNS resolved at 2026-11-30 00:00:00 UTC'] },
    finding()
  );
  assert.deepEqual(supplied[1].items, ['DNS resolved at 2026-11-30 00:00:00 UTC']);
  assert.match(supplied[0].label, /^Executive assessment/);
  assert.match(supplied[1].label, /^Observed facts/);
  assert.match(supplied[2].label, /AI interpretation/);
});

test('all AI states have explicit, non-verdict labels and messages', () => {
  for (const code of Object.keys(AI_STATE_LABELS)) {
    const notice = aiStateNotice(code);
    assert.equal(notice.code, code);
    assert.equal(notice.label, AI_STATE_LABELS[code]);
    assert.ok(notice.message.length > 20, code);
    assert.doesNotMatch(notice.message, /\d+\s*%|probab\w*|likelihood|confirmed malicious/i, code);
    assert.equal(classifyAiState({ explicit: { code } }), code);
  }

  assert.equal(classifyAiState({ httpStatus: 429, detail: 'quota reached' }), 'QUOTA_EXHAUSTED');
  assert.equal(classifyAiState({ httpStatus: 403, detail: 'forbidden' }), 'RESTRICTED_CONTEXT');
  assert.equal(classifyAiState({ httpStatus: 422, detail: 'no externally shareable evidence' }), 'RESTRICTED_CONTEXT');
  assert.equal(classifyAiState({ httpStatus: 503, detail: 'upstream error' }), 'AI_UNAVAILABLE');
  assert.equal(classifyAiState({ parseFailed: true }), 'INVALID_PROVIDER_RESPONSE');
  assert.equal(classifyAiState({ inScope: false }), 'UNSUPPORTED_QUESTION');
  assert.equal(
    classifyAiState({
      answerPresent: false,
      evidenceContext: { verified: false, missing_evidence: ['DNS not collected'] },
    }),
    'INSUFFICIENT_EVIDENCE'
  );
  assert.equal(classifyAiState({}), 'READY');

  const panel = source('../src/components/DomainAiPanel.tsx');
  assert.match(panel, /classifyAiState\(activeStateInput\)/);
  assert.match(panel, /showStateNotice/);
  assert.match(panel, /\{notice\.label\}/);
  assert.match(panel, /\{notice\.message\}/);
  assert.match(panel, /role="status" aria-live="polite"/);
});

test('invalid provider responses are discarded, never partially rendered', () => {
  assert.equal(isDomainAiExplanation(response), true);
  assert.equal(isDomainAiExplanation(null), false);
  assert.equal(isDomainAiExplanation({ answer: 'partial' }), false);
  assert.equal(isDomainAiExplanation({ ...response, in_scope: 'yes' }), false);
  assert.equal(isDomainAiExplanation({ ...response, domain: '' }), false);

  const panel = source('../src/components/DomainAiPanel.tsx');
  assert.match(panel, /parseFailed \|\| !isDomainAiExplanation\(data\)/);
  assert.match(panel, /Invalid provider response/);
  assert.match(panel, /setAiStateInput\(\{ parseFailed: true, detail \}\)/);
});

test('unified assessment explanations are labelled SHADOW / EXPERIMENTAL / UNCALIBRATED', () => {
  assert.match(DIE13_SHADOW_EXPLANATION_LABEL, /SHADOW/);
  assert.match(DIE13_SHADOW_EXPLANATION_LABEL, /EXPERIMENTAL/);
  assert.match(DIE13_SHADOW_EXPLANATION_LABEL, /UNCALIBRATED/);

  const sections = buildAiAnswerSections(
    { ...response, unified_assessment_explanation: 'Shadow triage hint.' },
    finding()
  );
  const shadow = sections.find((section) => section.key === 'shadow_explanation');
  assert.ok(shadow, 'shadow explanation section must exist');
  for (const word of ['SHADOW', 'EXPERIMENTAL', 'UNCALIBRATED']) {
    assert.match(shadow.label, new RegExp(word));
    assert.match(shadow.items.join(' '), new RegExp(word));
  }

  const panel = source('../src/components/DomainAiPanel.tsx');
  assert.match(panel, /aria-label="Unified assessment \(shadow\)"/);
  assert.match(panel, /DIE10_SHADOW_LABEL/);
  assert.match(panel, /buildUnifiedAssessment\(finding\)/);
  const dossier = source('../src/components/workbench/DossierPane.tsx');
  assert.match(dossier, /DIE10_SHADOW_LABEL/);
  assert.match(dossier, /buildUnifiedAssessment\(activeFinding\)/);
});

test('no probability or confirmed-maliciousness wording survives AI prose', () => {
  assert.match(presentAiText('85% probability of phishing'), /^WITHHELD/);
  assert.match(presentAiText('72/100 likelihood of compromise'), /^WITHHELD/);
  assert.match(presentAiText('Confirmed malicious domain'), /^WITHHELD/);
  assert.equal(presentAiText('Verify the DNS record.'), 'Verify the DNS record.');
  assert.equal(presentAiText(null), '');
  assert.match(DIE13_AI_SCOPE_NOTE, /No value here is a threat probability/i);

  const poisoned = {
    ...response,
    answer: '85% probability of phishing',
    executive_summary: '90% likelihood of fraud',
    key_risk_drivers: ['72/100 chance of compromise'],
    recommended_next_steps: ['Confirmed malicious — take it down'],
    unified_assessment_explanation: '65% probability of phishing',
  };
  const text = buildAiAnswerSections(poisoned, finding())
    .flatMap((section) => section.items).join(' ');
  assert.doesNotMatch(text, /\d+(?:\.\d+)?\s*%\s+(?:probability|likelihood|chance)/i);
  assert.doesNotMatch(text, /\d+\s*\/\s*\d+\s+(?:probability|likelihood|chance)/i);
  assert.doesNotMatch(text, /confirmed malicious/i);
  assert.equal((text.match(/WITHHELD/g) ?? []).length >= 5, true);

  const panel = source('../src/components/DomainAiPanel.tsx');
  assert.match(panel, /presentAiText\(turn\.response\.answer\)/);
  assert.doesNotMatch(panel, /dangerouslySetInnerHTML/);
});

test('report drafts are editable local text and never auto-submitted or distributed', () => {
  const draft = buildAiReportDraft(response, finding());
  assert.match(draft, /NOT SUBMITTED OR DISTRIBUTED/);
  assert.match(draft, /Domain: acme-login\.example/);
  assert.match(draft, /OBSERVED FACTS/);
  assert.match(draft, /AI INTERPRETATION/);
  assert.match(draft, /MISSING INFORMATION/);
  assert.match(draft, /AUTHORIZED EVIDENCE CITATIONS/);
  assert.match(draft, /SHADOW \/ EXPERIMENTAL — UNCALIBRATED/);
  assert.match(draft, /Editable draft only/);
  assert.doesNotMatch(draft, /\d+\s*%/);

  const supplied = buildAiReportDraft(
    { ...response, report_draft: '98% probability of phishing' },
    finding()
  );
  assert.match(supplied, /WITHHELD — uncalibrated probability/);
  assert.doesNotMatch(supplied, /98%\s*probability/i);

  const panel = source('../src/components/DomainAiPanel.tsx');
  assert.match(panel, /<textarea/);
  assert.match(panel, /value=\{reportDraft\}/);
  assert.match(panel, /onChange=\{\(event\) => setReportDraft\(event\.target\.value\)\}/);
  assert.match(panel, /no submit or distribution action/);
  assert.doesNotMatch(panel, /onSubmit=\{[^}]*reportDraft/);
});

test('contextual entry points cover all five views and keep the existing design system', () => {
  const dossier = source('../src/components/workbench/DossierPane.tsx');
  for (const label of [
    'Ask AI about these investigation details',
    'Ask AI about this historical timeline',
    'Ask AI about relationships',
    'Ask AI about monitoring alerts',
    'Ask AI about these reports',
  ]) {
    assert.ok(dossier.includes(label), `missing entry point: ${label}`);
  }
  assert.match(dossier, /contextSource=\{aiContextSource\}/);
  assert.match(dossier, /setAiContextSource\(source\)/);

  const types = source('../src/types/proteus-api.ts');
  for (const value of ['investigation', 'history', 'relationships', 'monitoring', 'report']) {
    assert.match(types, new RegExp(`\\| '${value}'`));
  }
  assert.match(types, /interface AiCitationDto/);
  assert.match(types, /citations\?: AiCitationDto/);
  assert.match(types, /state\?: AiStateDto/);

  const panel = source('../src/components/DomainAiPanel.tsx');
  assert.match(panel, /AI_CONTEXT_QUESTIONS\[contextSource\]/);
  assert.match(panel, /className="ai-result-card"/);
  assert.match(panel, /className="ai-block"/);
  assert.match(panel, /className="ai-bullet-list"/);
  assert.match(panel, /className="ai-ask-input"/);
});
