// PEEP-05A: evidence-grounded investigation output must be presentable in the existing AI panel.
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildAiAnswerSections, buildAiCitations, buildAiReportDraft } from '../src/lib/presentation.ts';

const finding = {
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
  confidence_missing: ['Registration evidence stale'],
  evidence_observations: [{
    observation_id: 'ev-product-dns',
    domain: 'acme-login.example',
    evidence_type: 'DNS',
    dimension: 'dns',
    provider_id: 'native_dns',
    upstream_source: 'System DNS',
    observed_at: '2026-12-04T08:00:00Z',
    polarity: 'POSITIVE',
    fingerprint: 'fp-1',
    status: 'AVAILABLE',
    provenance: 'PROVIDER_REPORTED',
    synthetic: false,
  }],
};

const analysis = {
  provider: 'fixture-transport',
  model: 'fixture-transport',
  model_label: 'fixture-transport',
  domain: 'acme-login.example',
  in_scope: true,
  answer: 'Collected evidence requires analyst review.',
  executive_summary: 'Collected evidence requires analyst review.',
  observed_facts: ['network: a_record 192.0.2.10'],
  interpretations: [
    'Credential form was collected.',
    'Visual similarity is not proof of impersonation.',
    'A lookalike scenario remains unverified.',
    'No financial loss is established.',
    'acme',
  ],
  key_risk_drivers: ['Credential form was collected.'],
  infrastructure_and_registration_notes: ['Visual similarity is not proof of impersonation.'],
  recommended_next_steps: ['Verify current DNS with authorized sources.'],
  missing_information: ['Registration evidence is stale.'],
  citations: [{ observation_id: 'ev-product-dns', permitted: true }],
  ai_generated: true,
  authoritative: false,
  advisory_only: true,
  model_id: 'fixture-transport',
  prompt_version: 'peep05a-investigation-v1',
  evidence_snapshot_id: '23cc51841644259b5743d5fcf2391e1f2b8c4e2a4ae5b171831cf6edd157ef09',
  generated_at: '2026-12-04T10:19:24Z',
  fresh: true,
};

test('PEEP-05A structured investigation fields are presented without becoming facts', () => {
  const sections = buildAiAnswerSections(analysis, finding);
  const byKey = Object.fromEntries(sections.map((section) => [section.key, section.items.join(' ')]));
  assert.match(byKey.observed_facts, /a_record 192\.0\.2\.10/);
  assert.match(byKey.suspicious_indicators, /Credential form/);
  assert.match(byKey.suspicious_indicators, /Visual similarity is not proof/);
  assert.match(byKey.recommendations, /Verify current DNS/);
  assert.match(byKey.missing_information, /Registration evidence is stale/);
  assert.doesNotMatch(byKey.observed_facts, /lookalike scenario/);
  assert.match(byKey.missing_information, /Missing/);
});

test('PEEP-05A evidence citations resolve only to authorized observations', () => {
  const rows = buildAiCitations(finding, analysis.citations);
  assert.deepEqual(rows.map((row) => row.id), ['ev-product-dns']);
  assert.match(rows[0].detail, /native_dns/);
});

test('PEEP-05A report draft remains an editable advisory artifact', () => {
  const draft = buildAiReportDraft(analysis, finding);
  assert.equal(typeof draft, 'string');
  assert.match(draft, /analyst review/);
});
