// CP9.1A characterization of current frontend presentation behavior.
// These tests PASS against production code and document what it does today.
// Future CP9.1B expectations are recorded in tests/cp91a/specs/future_behavior.json.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { normalizeFinding, normalizeScanResults } from '../src/api/normalize.ts';
import { filterFindings } from '../src/lib/filter.ts';
import {
  describeDnsFreshness,
  describeTlsFreshness,
  describeVerification,
  formatPrimaryTier,
  formatPrimaryTierShort,
  geoThreatLabel,
  geoThreatLevel,
  formatRiskLevel,
  formatStatusLabel,
  getPlainTakeaway,
  isLegacyAssessment,
  isLiveFinding,
  primaryTier,
  threatIntelEvidence,
} from '../src/lib/presentation.ts';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..', '..');
const FRESH = new Date(Date.now() - 60_000).toISOString();
const STALE = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString();

function facts(overrides = {}) {
  return {
    a_records: [], aaaa_records: [], mx_records: [], ns_records: [],
    spf: null, dmarc: null, created_days_ago: null, registrar: null,
    asn: null, asn_org: null, country: null, region: null, netblock: null,
    infra_role: null, rdns: null, abuse_contact: null, past_ips: [],
    tls_issuer: null, tls_subject: null, tls_sans: [], tls_not_before: null,
    tls_not_after: null, tls_fingerprint: null, tls_observed_at: null,
    source: 'OFFLINE FIXTURE', dns_status: 'not_collected', observed_at: null,
    ...overrides,
  };
}

function finding(overrides = {}) {
  return {
    brand: 'acmecorp.com',
    candidate: {
      domain: 'acmecorp-4uth.example', ascii_form: 'acmecorp-4uth.example',
      registrable: 'acmecorp-4uth.example', family: 'keyword',
      rule: 'append_token', technique: 'suffix_addition',
      importance: 'High', weight: 70, provenance: {},
    },
    facts: null,
    signals: [],
    tier: 'WATCH', score: 47, similarity_pct: 96,
    mutation_type: 'Suffix token addition', status: 'UNRESOLVED',
    confidence_factors: [], confidence_missing: [],
    ...overrides,
  };
}

function verification(overrides = {}) {
  return {
    registration: 'UNKNOWN', dns: 'UNKNOWN', website: 'NOT_CHECKED',
    intelligence: 'UNAVAILABLE', observation: 'GENERATED_ONLY',
    disposition: 'DISCOVERY_CANDIDATE', eligible: false,
    reason: 'No existence observation', label: 'Generated candidate — not independently observed',
    evidence_sources: [], provenance: 'unknown',
    ...overrides,
  };
}

// CP9.1B activation: the CP9.1A characterization expected the misleading
// "No active hosting is currently observed" wording. These assertions now
// encode the corrected behavior; the old wording must never be asserted again.
test('unresolved finding no longer asserts a hosting fact', () => {
  const unresolved = finding({
    score: 84, tier: 'CRITICAL', status: 'UNRESOLVED',
    verification: verification({
      observation: 'INCONCLUSIVE',
      label: 'Verification inconclusive — no usable observation',
    }),
  });
  assert.equal(formatStatusLabel('UNRESOLVED'), 'Unresolved');
  assert.equal(formatRiskLevel(84, 'UNRESOLVED'), 'Critical');
  assert.equal(isLiveFinding(unresolved), false);
  assert.equal(
    getPlainTakeaway(unresolved),
    'Verification inconclusive — no usable observation from the configured providers.'
  );
});

test('generated-only candidate is explicitly labelled as unverified', () => {
  const generatedOnly = finding({
    score: 75, tier: 'CRITICAL', status: 'UNRESOLVED',
    verification: verification(),
    signals: [{ key: 'technique_baseline', provenance: 'heuristic', points: 45, label: '', evidence: '' }],
  });
  assert.equal(isLiveFinding(generatedOnly), false);
  assert.equal(getPlainTakeaway(generatedOnly), 'Generated candidate — not independently observed.');
});

test('DNS evidence present with live source changes activity and takeaway', () => {
  const live = finding({
    status: 'LIVE INFRA', tier: 'HIGH', score: 58,
    facts: facts({
      source: 'LIVE PUBLIC', dns_status: 'resolved',
      a_records: ['203.0.113.10'], observed_at: FRESH,
    }),
  });
  assert.equal(isLiveFinding(live), true);
  assert.equal(getPlainTakeaway(live), 'Resolves to an active server and warrants closer review.');
  assert.match(describeDnsFreshness(live.facts), /^Observed /);
});

test('registration evidence without live records is not represented as active', () => {
  const registered = finding({
    status: 'UNRESOLVED',
    verification: verification({
      observation: 'CURRENT_OBSERVATION', disposition: 'EVIDENCE_BACKED_FINDING',
      registration: 'REGISTERED', eligible: true, label: 'Registration verified',
    }),
    facts: facts({
      source: 'LIVE PUBLIC', dns_status: 'not_collected',
      registrar: 'Stub Registrar', created_days_ago: 45, observed_at: FRESH,
    }),
  });
  assert.equal(isLiveFinding(registered), false);
  assert.equal(
    getPlainTakeaway(registered),
    'Registration verified; no active hosting observed at verification time.'
  );
});

test('historical CT evidence is freshness-labelled but not current activity', () => {
  const historical = finding({
    status: 'UNRESOLVED',
    verification: verification({
      observation: 'HISTORICAL_OBSERVATION', disposition: 'EVIDENCE_BACKED_FINDING',
      eligible: true, label: 'Historical observation — current activity unknown',
    }),
    facts: facts({
      source: 'LIVE PUBLIC', dns_status: 'not_collected',
      tls_issuer: 'Stub CT Log', tls_fingerprint: 'stub-fingerprint',
      tls_observed_at: STALE, observed_at: STALE,
    }),
  });
  assert.match(describeTlsFreshness(historical.facts), /^Stale \(observed /);
  assert.equal(isLiveFinding(historical), false);
  assert.equal(
    getPlainTakeaway(historical),
    'Historical observation only — current activity is unknown.'
  );
});

test('missing evidence is described explicitly', () => {
  assert.equal(describeDnsFreshness(null), 'No DNS facts available');
  assert.equal(describeTlsFreshness(null), 'No TLS facts available');
  const noTimestamp = finding({
    facts: facts({ source: 'LIVE PUBLIC', dns_status: 'resolved', a_records: ['203.0.113.10'] }),
  });
  assert.equal(describeDnsFreshness(noTimestamp.facts), 'Unknown freshness (no observation timestamp)');
});

test('provider errors surface through confidence factors, not as safety', () => {
  const outage = finding({
    confidence_missing: ['Third-party threat intelligence unavailable during this scan'],
    confidence_factors: [],
  });
  assert.deepEqual(threatIntelEvidence(outage), {
    kind: 'unavailable',
    text: 'Third-party threat intelligence unavailable during this scan',
  });
  const rateLimited = finding({ confidence_factors: [], confidence_missing: [] });
  assert.equal(threatIntelEvidence(rateLimited).kind, 'unknown');
});

test('fixture provenance remains distinct from live evidence', () => {
  const fixture = finding({
    status: 'FIXTURE', score: 90, tier: 'CRITICAL',
    facts: facts({ source: 'OFFLINE FIXTURE', dns_status: 'fixture', a_records: ['203.0.113.10'] }),
  });
  assert.equal(formatStatusLabel('FIXTURE'), 'Fixture');
  assert.equal(formatRiskLevel(90, 'FIXTURE'), 'Fixture / Modeled');
  assert.equal(isLiveFinding(fixture), false);
  assert.equal(
    getPlainTakeaway(fixture),
    'Fixture demonstration data; this is not a live observation.'
  );
});

test('risk tier rendering follows current score thresholds', () => {
  assert.equal(formatRiskLevel(75), 'Critical');
  assert.equal(formatRiskLevel(55), 'High');
  assert.equal(formatRiskLevel(35), 'Watch');
  assert.equal(formatRiskLevel(0), 'Low');
  assert.equal(formatStatusLabel('DRIFT DETECTED'), 'Sudden Change');
});

test('future behavior spec is activated by CP9.1B in the UI', () => {
  const spec = JSON.parse(readFileSync(join(ROOT, 'tests', 'cp91a', 'specs', 'future_behavior.json'), 'utf8'));
  assert.equal(spec['activated_by'], 'CP9.1B');
  assert.equal(getPlainTakeaway(finding()), 'Verification not recorded for this finding.');
});

test('evidence-aware threat assessment survives API normalization', () => {
  const threatAssessment = {
    assessment_version: 'cp91d-1',
    threat_risk_score: 38,
    threat_risk_tier: 'WATCH',
    evidence_confidence_score: 45,
    evidence_confidence_level: 'MEDIUM',
    evidence_completeness: { registration: false, dns: true, website: false, intelligence: false },
    limitations: ['contradictory observations retained'],
    contributions: [{ category: 'REPORTED_ABUSE', signal_key: 'confirmed_abuse_report', points: 30, reason: 'Attributed report', evidence_ids: ['obs-1'] }],
    explanation: { summary: 'Threat tier WATCH from 38 provisional points.' },
  };
  const normalized = normalizeFinding({ ...finding(), threat_assessment: threatAssessment });
  assert.equal(normalized.threat_assessment.threat_risk_tier, 'WATCH');
  assert.equal(normalized.threat_assessment.explanation.summary, 'Threat tier WATCH from 38 provisional points.');
  assert.equal(normalized.threat_assessment.contributions[0].evidence_ids[0], 'obs-1');
});

test('normalized evidence observations survive API normalization', () => {
  const evidence = {
    observation_id: 'obs-1', domain: 'acmecorp.example', evidence_type: 'DNS_A',
    dimension: 'DNS', provider_id: 'dns', upstream_source: 'System DNS',
    observed_at: '2026-01-15T12:00:00+00:00', collected_at: '2026-01-15T12:01:00+00:00',
    polarity: 'POSITIVE', value: '203.0.113.10', status: 'CACHE_HIT',
    fingerprint: 'fp-1', independence: 'UNKNOWN',
  };
  const normalized = normalizeFinding({
    ...finding(),
    evidence_observations: [evidence],
    evidence_correlation: { duplicates_collapsed: 1, contradictions: [], independence_counts: { SHARED_UPSTREAM: 1 } },
    verification_budget: { requests: 8, cache_hits: 1 },
  });
  assert.equal(normalized.evidence_observations[0].status, 'CACHE_HIT');
  assert.equal(normalized.evidence_correlation.duplicates_collapsed, 1);
  assert.equal(normalized.verification_budget.requests, 8);
});

test('verification label and discovery candidates survive normalization', () => {
  const generated = finding({
    verification: verification(),
    status: 'UNRESOLVED',
  });
  assert.equal(describeVerification(generated), 'Generated candidate — not independently observed');
  assert.equal(describeVerification(finding()), 'Verification not recorded for this finding.');

  const normalized = normalizeScanResults({
    scan_id: '00000000-0000-0000-0000-000000000001',
    brand: 'acmecorp.com',
    scan_pass: 1,
    online_enrich: false,
    inspect_websites: false,
    generated: 21,
    tiers: {},
    impact: {},
    findings: [],
    geo: [],
    clusters: [],
    discovery_candidates: [{
      domain: 'acmecorp-4uth.example',
      ascii_form: 'acmecorp-4uth.example',
      registrable: 'acmecorp-4uth.example',
      technique: 'suffix_addition',
      rule: 'append_token',
      importance: 'High',
      weight: 70,
      provenance: { source: 'permutation' },
      verification: verification(),
    }],
    discovery_candidates_total: 2,
    completed_at: '2026-01-15T12:00:00Z',
  });
  assert.equal(normalized.discovery_candidates.length, 1);
  assert.equal(normalized.discovery_candidates_total, 2);
  assert.equal(normalized.discovery_candidates[0].verification.observation, 'GENERATED_ONLY');
});

// --- CP9.1E: primary classification across finding kinds -------------------

function modernFinding(tier, confidence = 'MEDIUM') {
  return {
    ...finding(),
    primary_threat_tier: tier,
    assessment_basis: 'evidence_aware',
    threat_assessment: {
      assessment_version: 'cp91d-1',
      threat_risk_tier: tier,
      threat_risk_score: 30,
      evidence_confidence_level: confidence,
      explanation: { summary: `Threat tier ${tier}.` },
    },
  };
}

test('modern findings use the evidence-aware tier as primary', () => {
  const modern = modernFinding('WATCH');
  assert.equal(primaryTier(modern), 'WATCH');
  assert.equal(formatPrimaryTier(modern), 'Watch');
  assert.equal(isLegacyAssessment(modern), false);
  assert.equal(filterFindings([modern], 'ELEVATED', '').length, 0);
});

test('legacy findings keep their stored tier and are labelled legacy', () => {
  const legacy = { ...finding(), tier: 'HIGH', score: 70 };
  assert.equal(primaryTier(legacy), 'HIGH');
  assert.equal(isLegacyAssessment(legacy), true);
  assert.equal(filterFindings([legacy], 'ELEVATED', '').length, 1);
});

test('negative-only findings are not shown as low or safe', () => {
  const negative = modernFinding('UNDETERMINED');
  assert.equal(primaryTier(negative), 'UNDETERMINED');
  assert.equal(formatPrimaryTier(negative), 'Undetermined — insufficient evidence');
  assert.equal(filterFindings([negative], 'LOW', '').length, 0);
});

test('conflicting and generated-only findings remain distinct', () => {
  const conflicting = modernFinding('WATCH');
  conflicting.evidence_correlation = {
    contradictions: [{ kind: 'CONTRADICTORY', dimension: 'REGISTRATION', reason: 'conflict' }],
  };
  assert.equal(conflicting.evidence_correlation.contradictions.length, 1);
  const generated = normalizeFinding({
    ...finding(),
    verification: verification({ observation: 'GENERATED_ONLY' }),
  });
  assert.equal(generated.verification.observation, 'GENERATED_ONLY');
  assert.notEqual(primaryTier(generated), 'ACTIVE');
});

test('compact tier labels keep finding rows single-line', () => {
  assert.equal(formatPrimaryTierShort(modernFinding('UNDETERMINED')), 'UNDET');
  assert.equal(formatPrimaryTierShort(modernFinding('CRITICAL')), 'CRIT');
  assert.equal(formatPrimaryTierShort(modernFinding('WATCH')), 'Watch');
  assert.ok(formatPrimaryTierShort(modernFinding('UNDETERMINED')).length <= 5);
});

test('map severity prefers evidence-aware geo fields', () => {
  const modernGeo = {
    threats: 0, count: 1,
    evidence_aware_highest_severity: 'HIGH',
    threat_tier_basis: 'evidence_aware',
  };
  assert.equal(geoThreatLevel(modernGeo), 'HIGH');
  assert.match(geoThreatLabel(modernGeo), /evidence_aware/);
  const legacyGeo = { threats: 4, count: 4 };
  assert.equal(geoThreatLevel(legacyGeo), 'CRITICAL');
  assert.match(geoThreatLabel(legacyGeo), /legacy/);
  const undetermined = { threats: 0, count: 1, evidence_aware_highest_severity: null };
  assert.equal(geoThreatLevel(undetermined), 'LOW');
});

test('candidate total exactness is represented after normalization', () => {
  const normalized = normalizeScanResults({
    scan_id: '00000000-0000-0000-0000-000000000003',
    brand: 'acmecorp.com', scan_pass: 1, online_enrich: false,
    inspect_websites: false, generated: 21, tiers: {}, impact: {},
    findings: [], geo: [], clusters: [],
    discovery_candidates: [], discovery_candidates_total: 9,
    discovery_candidates_total_is_exact: true,
    completed_at: '2026-01-15T12:00:00Z',
  });
  assert.equal(normalized.discovery_candidates_total, 9);
  assert.equal(normalized.discovery_candidates_total_is_exact, true);
});

test('modern tier counts survive scan normalization', () => {
  const normalized = normalizeScanResults({
    scan_id: '00000000-0000-0000-0000-000000000002',
    brand: 'acmecorp.com', scan_pass: 1, online_enrich: false,
    inspect_websites: false, generated: 21, tiers: { WATCH: 1 },
    impact: {}, findings: [modernFinding('HIGH')], geo: [], clusters: [],
    evidence_tier_counts: { HIGH: 1 }, completed_at: '2026-01-15T12:00:00Z',
  });
  assert.equal(normalized.evidence_tier_counts.HIGH, 1);
});
