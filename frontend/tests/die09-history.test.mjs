// DIE-09: runtime contract for historical intelligence presentation helpers.
// No live network, no provider activation and no DOM runner: helpers and UI
// wiring are asserted with the repository's existing node:test pattern.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  HISTORICAL_INTELLIGENCE_SCOPE_NOTE,
  buildChangeSummary,
  buildHistoricalIntelligence,
  buildHistoricalTimeline,
  buildReferenceManagement,
  buildVisualHistory,
  formatChangeOutcome,
  opaqueReferenceId,
} from '../src/lib/presentation.ts';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..', '..');
const finding = (historical_intelligence = null, overrides = {}) => ({
  brand: 'acmecorp.example',
  domain: 'acmecorp-verify.example',
  candidate: {
    domain: 'acmecorp-verify.example', ascii_form: 'acmecorp-verify.example',
    registrable: 'example.com', family: 'combosquat', rule: 'token',
    technique: 'combosquatting', importance: 'High', weight: 70, provenance: {},
  },
  facts: null, signals: [], tier: 'WATCH', score: 60, similarity_pct: 91,
  mutation_type: 'token', status: 'LIVE INFRA',
  confidence_factors: [], confidence_missing: [], dna: null, osint: {},
  osint_matrix: {}, timeline: [], drift: false, drift_data: null,
  inspection: null, confidence_score: null, confidence_level: null,
  business_impact: null, signal_total: null, score_capped: false,
  initial_score: null, initial_tier: null, initial_signals: null,
  historical_intelligence,
  ...overrides,
});
const rowsText = (categories) =>
  categories.flatMap((category) => category.rows).map((row) => `${row.label}: ${row.value}`).join('\n');

test('timeline is ordered by PROTEUS investigation time, not source-reported time', () => {
  const categories = buildHistoricalTimeline(finding({
    timeline: [
      { investigation_timestamp: '2026-11-20T10:00:00Z', source_reported_at: '2026-11-29T10:00:00Z', observation_type: 'DNS', availability: 'AVAILABLE' },
      { investigation_timestamp: '2026-11-28T10:00:00Z', source_reported_at: '2026-11-01T10:00:00Z', observation_type: 'TLS', availability: 'AVAILABLE' },
      { first_seen_at: '2026-11-27T10:00:00Z', observation_type: 'REGISTRATION', availability: 'STALE' },
      { investigation_timestamp: '2026-11-25T10:00:00Z', observation_type: 'SCREENSHOT', availability: 'UNAVAILABLE' },
      { investigation_timestamp: 'not-a-date', observation_type: 'UNKNOWN', availability: 'NOT COLLECTED' },
    ],
  }));
  const rows = categories[0].rows;
  assert.equal(rows.length, 5);
  for (const [index, stamp] of ['2026-11-28', '2026-11-27', '2026-11-25', '2026-11-20'].entries()) {
    assert.match(rows[index].label, new RegExp(stamp));
  }
  assert.match(rows[4].label, /not-a-date/);
  const text = rowsText(categories);
  assert.match(text, /PROTEUS first-seen/);
  assert.match(text, /PROTEUS last-seen/);
  assert.match(text, /source-reported/);
  assert.match(text, /availability UNAVAILABLE \(no result collected; not a removal\)/);
});

test('all eight change outcomes have explicit, non-speculative labels', () => {
  const expected = {
    ADDED: 'Added (observed)',
    REMOVED_AUTHORITATIVE: 'Removed — authoritative evidence',
    CHANGED: 'Changed',
    UNCHANGED: 'Unchanged',
    UNAVAILABLE: 'Unavailable — not a clean result',
    INCOMPARABLE: 'Incomparable — no conclusion',
    STALE: 'Stale — not current',
    CONFLICTED: 'Conflicted — sources disagree',
  };
  for (const [outcome, label] of Object.entries(expected)) {
    assert.equal(formatChangeOutcome(outcome), label);
    const text = rowsText(buildChangeSummary(finding({
      change_summary: [{
        outcome, field: 'a_records', previous_value: '192.0.2.1', current_value: '192.0.2.2',
        previous_timestamp: '2026-11-01T00:00:00Z', current_timestamp: '2026-11-20T00:00:00Z',
        previous_source: 'source-a', current_source: 'source-b',
        uncertainty: 'single provider', reason: 'stored comparison',
      }],
    })));
    assert.match(text, new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
    assert.match(text, /a_records/);
    assert.match(text, /192\.0\.2\.1 → 192\.0\.2\.2/);
    assert.match(text, /2026-11-01.*→.*2026-11-20/);
    assert.match(text, /source-a → source-b/);
    assert.match(text, /uncertainty: single provider/);
  }
  assert.match(formatChangeOutcome('OTHER'), /Unclassified outcome/);
  const unavailable = rowsText(buildChangeSummary(finding({
    change_summary: [{ outcome: 'UNAVAILABLE', field: 'tls_fingerprint', uncertainty: 'provider timeout' }],
  })));
  assert.doesNotMatch(unavailable, /Remov|proof of safety|no change observed/);
});

test('backend comparator aliases (previous_at / sources / uncertainty list) render', () => {
  const text = rowsText(buildChangeSummary(finding({
    change_summary: [{
      outcome: 'REMOVED_AUTHORITATIVE', field: 'a_records',
      previous_value: ['192.0.2.1'], current_value: null,
      previous_at: '2026-11-01T00:00:00Z', current_at: '2026-11-20T00:00:00Z',
      sources: ['provider-a', 'provider-b'], uncertainty: ['single snapshot'],
      reason: 'authoritative negative',
    }],
  })));
  assert.match(text, /192\.0\.2\.1 → NOT COLLECTED/);
  assert.match(text, /2026-11-01.*→.*2026-11-20/);
  assert.match(text, /sources provider-a, provider-b/);
  assert.match(text, /uncertainty: single snapshot/);
  assert.match(text, /authoritative negative/);
});

test('unavailable and expired visual references never become removals or raw paths', () => {
  const text = rowsText(buildVisualHistory(finding({
    visual_history: {
      status: 'UNAVAILABLE', reason: 'previous capture expired',
      previous: { reference_id: '/var/lib/proteus/tenant-9/prev.png', status: 'EXPIRED', captured_at: '2026-11-01T00:00:00Z', expires_at: '2026-11-08T00:00:00Z' },
      current: { reference_id: 'C:\\secrets\\current.png', status: 'UNAVAILABLE', reason: 'provider timeout' },
      reference_profile: { reference_id: 'prof-acme-4f2a', version: 'v4', brand: 'acmecorp.example' },
      comparable_differences: ['header changed'],
    },
  })));
  assert.doesNotMatch(text, /\/var\/lib|C:\\secrets|tenant-9\/prev/);
  assert.match(text, /WITHHELD — opaque reference only/);
  assert.match(text, /prof-acme-4f2a · version v4/);
  assert.match(text, /Comparable visual differences: NOT COLLECTED/);
  assert.match(text, /previous EXPIRED · current UNAVAILABLE/);
  assert.match(text, /no result collected; not a removal/);
  assert.doesNotMatch(text, /threat probability \d/);
});

test('reference management shows active profile, versions and approved asset metadata', () => {
  const text = rowsText(buildReferenceManagement(finding({
    reference_management: {
      status: 'AVAILABLE', selection_basis: 'tenant-scoped highest approved version',
      active_profile: { reference_id: 'prof-acme-4f2a', version: 'v4', brand: 'acmecorp.example' },
      available_versions: [
        { version: 'v4', created_at: '2026-11-20T00:00:00Z', source: 'approved intake', permission: 'granted', asset_hash: 'sha256:aaa', approved: true },
        { version: 'v3', created_at: '2026-10-02T00:00:00Z', source: 'approved intake', permission: 'granted', asset_hash: 'sha256:bbb', approved: true },
      ],
      approved_asset: { asset_id: 'asset-acme-77bc', sha256: 'sha256:aaa', approved_at: '2026-11-20T00:00:00Z', approved_by: 'reviewer-1', license_ref: 'internal-approved', permission: 'granted' },
    },
  })));
  assert.match(text, /prof-acme-4f2a · version v4/);
  assert.match(text, /version v4.*created 2026-11-20/);
  assert.match(text, /version v3.*created 2026-10-02/);
  assert.match(text, /asset asset-acme-77bc/);
  assert.match(text, /sha256:aaa/);
  assert.match(text, /licence internal-approved/);
  assert.match(text, /tenant-scoped highest approved version/);
});

test('opaque reference guard withholds anything path-like or URL-like', () => {
  assert.equal(opaqueReferenceId('shot-prev-9f3c'), 'shot-prev-9f3c');
  for (const unsafe of ['tenant-9/shot.png', 'C:\\data\\shot.png', '/api/screenshot/abc', 'https://host/shot', '../shot', 'file:///shot']) {
    assert.match(opaqueReferenceId(unsafe), /WITHHELD/);
  }
  assert.equal(opaqueReferenceId(null), 'NOT COLLECTED');
});

test('missing history stays explicitly unavailable across all four views', () => {
  const text = rowsText(buildHistoricalIntelligence(finding()));
  assert.equal(buildHistoricalIntelligence(finding()).length, 4);
  assert.match(text, /no stored investigation observations/);
  assert.match(text, /no stored comparison available/);
  assert.match(text, /backend supplied no visual history/);
  assert.match(text, /backend supplied no reference management data/);
  assert.doesNotMatch(text, /Remov|safe|attack confirmed/);
});

test('scope note keeps time provenance, removal, attack and similarity caveats', () => {
  assert.match(HISTORICAL_INTELLIGENCE_SCOPE_NOTE, /distinct from source-reported times/);
  assert.match(HISTORICAL_INTELLIGENCE_SCOPE_NOTE, /never removals or proof of safety/);
  assert.match(HISTORICAL_INTELLIGENCE_SCOPE_NOTE, /not attack claims/);
  assert.match(HISTORICAL_INTELLIGENCE_SCOPE_NOTE, /not a threat probability/);
});

test('UI surfaces render the four historical groups with the scope note', () => {
  const dossier = readFileSync(join(ROOT, 'frontend/src/components/workbench/DossierPane.tsx'), 'utf8');
  assert.match(dossier, /'tab-history'/);
  assert.match(dossier, /\['tab-history', 'History'\]/);
  assert.match(dossier, /buildHistoricalIntelligence\(activeFinding\)/);
  assert.match(dossier, /HISTORICAL_INTELLIGENCE_SCOPE_NOTE/);
  const panel = readFileSync(join(ROOT, 'frontend/src/components/DomainAiPanel.tsx'), 'utf8');
  assert.match(panel, /buildHistoricalIntelligence\(finding\)/);
  assert.match(panel, /aria-label="Historical intelligence"/);
  assert.match(panel, /HISTORICAL_INTELLIGENCE_SCOPE_NOTE/);
});
