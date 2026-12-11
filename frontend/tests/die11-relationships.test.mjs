// DIE-11 relationship investigation workspace: bounded graph, filters,
// accessible fallback and explicit unavailable/contradictory states.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { normalizeFinding } from '../src/api/normalize.ts';
import {
  DIE11_MAX_GRAPH_NODES,
  RELATIONSHIP_CLUSTER_UNCONFIRMED,
  RELATIONSHIP_NONE_RECORDED,
  RELATIONSHIP_SCOPE_NOTE,
  RELATIONSHIP_UNAVAILABLE,
  buildRelationshipWorkspace,
  describeEvidenceAvailability,
  describeOwnershipContext,
  edgesForEntity,
  filterRelationshipGraph,
  formatObservedWindow,
  formatRelationshipCategory,
  isCommonInfrastructureHub,
  isRelationshipEvidencePermitted,
  layoutRelationshipGraph,
  presentRelationshipValue,
  relationshipEvidenceRows,
} from '../src/lib/presentation.ts';

const source = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');

function finding(overrides = {}) {
  return {
    brand: 'acme.com',
    domain: 'acme-login.example',
    candidate: { domain: 'acme-login.example' },
    facts: null,
    signals: [],
    tier: 'WATCH',
    score: 47,
    similarity_pct: 90,
    status: 'UNRESOLVED',
    dna: null,
    confidence_factors: [],
    confidence_missing: [],
    timeline: [],
    osint: {},
    osint_matrix: {},
    drift: false,
    drift_data: null,
    inspection: null,
    confidence_score: null,
    confidence_level: null,
    business_impact: null,
    signal_total: null,
    score_capped: false,
    initial_score: null,
    initial_tier: null,
    initial_signals: null,
    ...overrides,
  };
}

function peer(domain, overrides = {}) {
  return finding({ domain, candidate: { domain }, ...overrides });
}

const CLUSTER = {
  ip: '198.51.100.1',
  ips: ['198.51.100.1'],
  asn: 'AS64500',
  org: 'Example Hosting',
  country: 'US',
  role: 'shared hosting',
  members: [{ domain: 'acme-login.example' }, { domain: 'acme-support.example' }],
  threats: 2,
  relationship_level: 'MODERATE',
  caveat: 'Shared hosting only; control not established',
  assessment_versions: ['v1', 'v2'],
  cohesion: { level: 'MODERATE' },
  data_source: 'scan',
  evidence: [],
  edges: [],
  cores: [],
  bridges: [],
};

function relatedFixture() {
  const canonical = finding({
    facts: {
      a_records: ['198.51.100.1'],
      asn_org: 'Example Hosting',
      registrar: 'Example Registrar',
      ns_records: ['ns1.example.net'],
      past_ips: [],
      tls_fingerprint: 'fp-canonical',
      source: 'LIVE PUBLIC',
    },
  });
  const inCluster = peer('acme-support.example', {
    facts: { a_records: ['198.51.100.1'], asn_org: 'Example Hosting', ns_records: [], past_ips: [] },
    signals: [{ key: 'dns', label: 'dns', points: 1, evidence: 'observed' }],
    timeline: [{ time: '2026-11-01T00:00:00Z', kind: 'dns', event: 'observed' }],
    unified_assessment: { ownership_state: 'UNKNOWN' },
  });
  const sameIp = peer('acme-help.example', {
    facts: { a_records: ['198.51.100.1'], asn_org: 'Other Host', ns_records: [], past_ips: [] },
    evidence_observations: [{
      observation_id: 'obs-1', status: 'AVAILABLE', provider_id: 'provider-a',
      upstream_source: 'dns', evidence_type: 'dns', provenance: 'collected',
    }],
  });
  return { canonical, inCluster, sameIp, cluster: CLUSTER };
}

test('additive DIE-11 DTOs are optional and survive API normalization', () => {
  const envelope = {
    canonical_entity: 'acme-login.example',
    related_entities: [{ entity: 'peer.example', category: 'SHARED_IP' }],
    cluster: { cluster_id: 'cl-stable' },
  };
  assert.deepEqual(
    normalizeFinding(finding({ relationship_intelligence: envelope })).relationship_intelligence,
    envelope
  );
  assert.equal(normalizeFinding(finding()).relationship_intelligence, undefined);

  const types = source('../src/types/proteus-api.ts');
  for (const name of [
    'RelationshipEntityDto', 'RelationshipExplanationDto', 'InvestigationClusterDto',
    'RelationshipGraphDto', 'RelationshipIntelligenceDto',
  ]) {
    assert.match(types, new RegExp(`interface ${name}\\b`));
  }
  assert.match(types, /relationship_intelligence\?: RelationshipIntelligenceDto \| null/);
  assert.match(types, /cluster_id\?: string \| null/);
});

test('derived workspace exposes canonical entity, categories, windows and evidence context', () => {
  const { canonical, inCluster, sameIp, cluster } = relatedFixture();
  const workspace = buildRelationshipWorkspace(canonical, [canonical, inCluster, sameIp], [cluster]);

  assert.equal(workspace.canonical, 'acme-login.example');
  assert.deepEqual(workspace.related.map((item) => item.entity), [
    'acme-support.example', 'acme-help.example',
  ]);
  assert.deepEqual(workspace.related.map((item) => item.category), [
    'CLUSTER_MEMBERSHIP', 'SHARED_IP',
  ]);
  assert.deepEqual(workspace.categories, ['CLUSTER_MEMBERSHIP', 'SHARED_IP']);
  assert.match(workspace.related[0].first_observed_at, /2026-11-01/);
  assert.equal(workspace.related[1].evidence_available, true);
  assert.match(workspace.related[0].ownership_context, /UNKNOWN/);
  assert.equal(workspace.graph.canonical_entity, workspace.canonical);
  assert.equal(edgesForEntity(workspace.graph, workspace.canonical).length, 2);

  assert.match(formatObservedWindow('2026-11-01T00:00:00Z', null), /2026-11-01 00:00:00 UTC/);
  assert.match(formatObservedWindow(null, null), /NOT COLLECTED/);
  assert.equal(formatRelationshipCategory('SHARED_IP'), 'Shared IP address');
  assert.equal(describeEvidenceAvailability(true), 'Evidence available (permitted references only)');
  assert.match(describeEvidenceAvailability(false), /not a clean result/);
  assert.match(describeEvidenceAvailability(undefined), /NOT COLLECTED/);
  assert.match(describeOwnershipContext(null), /UNKNOWN — ownership not established/);
  assert.match(describeOwnershipContext('OWNED'), /not proof of ownership/);
});

test('graph layout is deterministic, centred and bounded', () => {
  const { canonical, cluster } = relatedFixture();
  const many = Array.from({ length: 20 }, (_, index) =>
    peer(`acme-${index}.example`, {
      facts: { a_records: ['198.51.100.1'], ns_records: [], past_ips: [] },
    })
  );
  const workspace = buildRelationshipWorkspace(canonical, [canonical, ...many], [cluster]);
  assert.equal(DIE11_MAX_GRAPH_NODES, 12);
  assert.ok(workspace.graph.nodes.length <= DIE11_MAX_GRAPH_NODES);
  assert.ok(workspace.graph.edges.length <= DIE11_MAX_GRAPH_NODES * 2);

  const layout = layoutRelationshipGraph(workspace.graph);
  assert.deepEqual(layout, layoutRelationshipGraph(workspace.graph));
  assert.equal(layout.nodes.length, workspace.graph.nodes.length);
  assert.ok(layout.nodes.every((node) => node.x >= 0 && node.x <= 360 && node.y >= 0 && node.y <= 260));
  assert.ok(layout.edges.every((edge) => edge.fromX >= 0 && edge.fromX <= 360 && edge.toY <= 260));
  const empty = layoutRelationshipGraph({ canonical_entity: 'x.example', nodes: [], edges: [] });
  assert.deepEqual(empty, { nodes: [], edges: [] });
});

test('filters cover relationship types, hub hiding and historical vs current', () => {
  const graph = {
    canonical_entity: 'acme.example',
    nodes: [
      { entity: 'cloudflare-edge.example', category: 'SHARED_ASN', is_common_infrastructure_hub: true, temporal_state: 'CURRENT' },
      { entity: 'acme-login.example', category: 'SHARED_IP', temporal_state: 'CURRENT' },
      { entity: 'acme-archive.example', category: 'SHARED_HISTORICAL_IP', temporal_state: 'HISTORICAL' },
    ],
    edges: [
      { from: 'acme.example', to: 'cloudflare-edge.example', category: 'SHARED_ASN', temporal_state: 'CURRENT' },
      { from: 'acme.example', to: 'acme-login.example', category: 'SHARED_IP', temporal_state: 'CURRENT' },
      { from: 'acme.example', to: 'acme-archive.example', category: 'SHARED_HISTORICAL_IP', temporal_state: 'HISTORICAL' },
    ],
  };
  const names = (filter) => filterRelationshipGraph(graph, filter).nodes.map((node) => node.entity);
  assert.deepEqual(names({ temporalState: 'CURRENT' }), ['cloudflare-edge.example', 'acme-login.example']);
  assert.deepEqual(names({ temporalState: 'CURRENT', hideCommonHubs: true }), ['acme-login.example']);
  assert.deepEqual(names({ temporalState: 'HISTORICAL' }), ['acme-archive.example']);
  assert.deepEqual(names({ temporalState: 'CURRENT', categories: ['SHARED_IP'] }), ['acme-login.example']);
  assert.equal(filterRelationshipGraph(graph, { hideCommonHubs: true }).edges.length, 1);
  assert.equal(edgesForEntity(graph, 'acme.example').length, 3);

  assert.equal(isCommonInfrastructureHub('Cloudflare edge', false), true);
  assert.equal(isCommonInfrastructureHub('acme-login.example', false), false);
  assert.equal(isCommonInfrastructureHub('unknown.example', true), true);
});

test('historical overlap is labelled historical and is never promoted to current', () => {
  const canonical = finding({
    facts: { a_records: ['198.51.100.2'], ns_records: [], past_ips: [{ ip: '203.0.113.9', seen: '2026-10-01T00:00:00Z' }] },
  });
  const oldPeer = peer('acme-old.example', {
    facts: { a_records: ['203.0.113.9'], ns_records: [], past_ips: [] },
  });
  const workspace = buildRelationshipWorkspace(canonical, [canonical, oldPeer], []);
  assert.equal(workspace.related.length, 1);
  assert.equal(workspace.related[0].category, 'SHARED_HISTORICAL_IP');
  assert.equal(workspace.related[0].temporal_state, 'HISTORICAL');
  assert.equal(filterRelationshipGraph(workspace.graph, { temporalState: 'CURRENT' }).nodes.length, 0);
  assert.equal(filterRelationshipGraph(workspace.graph, { temporalState: 'HISTORICAL' }).nodes.length, 1);
});

test('unavailable and contradictory states are explicit, never clean results', () => {
  const { canonical, cluster } = relatedFixture();
  const workspace = buildRelationshipWorkspace(finding({
    ...canonical,
    confidence_missing: ['threat-intelligence not provided'],
    evidence_correlation: { contradictions: [{ kind: 'registration', dimension: 'registration', reason: 'registrar conflict' }] },
  }), [], [cluster]);

  assert.match(workspace.cluster.cluster_id, /^cl-[0-9a-f]{8}$/);
  assert.match(workspace.cluster.relationship_strength, /MODERATE/);
  assert.match(workspace.cluster.status, new RegExp(RELATIONSHIP_CLUSTER_UNCONFIRMED.slice(0, 11)));
  assert.match(workspace.explanation.contradictions.join(' '), /registrar conflict/);
  assert.match(workspace.explanation.missing_evidence.join(' '), /no result collected; not a clean result/);
  assert.match(workspace.explanation.supporting_observations.join(' '), /NONE RECORDED/);
  assert.match(workspace.explanation.correlation_groups.join(' '), /NONE RECORDED/);

  const empty = buildRelationshipWorkspace(finding(), [], []);
  assert.equal(empty.related.length, 0);
  assert.match(empty.status, new RegExp(RELATIONSHIP_UNAVAILABLE.slice(0, 11)));
  assert.match(empty.cluster.cluster_id, /UNAVAILABLE/);
  assert.match(empty.cluster.status, /UNCONFIRMED/);
  assert.match(empty.explanation.explanation, /UNAVAILABLE/);
  assert.match(empty.explanation.missing_evidence.join(' '), /NONE RECORDED/);
  assert.equal(RELATIONSHIP_NONE_RECORDED, 'NONE RECORDED — not proof of complete coverage');

  const rows = relationshipEvidenceRows(finding({
    evidence_observations: [
      { observation_id: 'ok-1', status: 'AVAILABLE', provider_id: 'p', upstream_source: 'dns', evidence_type: 'dns' },
      { observation_id: 'bad-1', status: 'UNAVAILABLE', provider_id: 'p', upstream_source: 'dns', evidence_type: 'dns' },
      { observation_id: 'syn-1', status: 'AVAILABLE', synthetic: true },
      { observation_id: 'res-1', status: 'AVAILABLE', data_use_restrictions: ['NO_CUSTOMER_DISPLAY'] },
      { observation_id: 'uncollected-1', status: 'AVAILABLE', collection_status: 'NOT COLLECTED' },
    ],
  }));
  assert.deepEqual(rows.filter((row) => row.permitted).map((row) => row.id), ['ok-1']);
  assert.match(rows[1].detail, /WITHHELD/);
  assert.equal(isRelationshipEvidencePermitted({ status: 'AVAILABLE', synthetic: true }), false);
  assert.equal(isRelationshipEvidencePermitted(null), false);
});

test('backend envelope wins and uncalibrated verdict prose is withheld', () => {
  const envelope = {
    canonical_entity: 'acme.example',
    related_entities: [{ entity: 'peer.example', category: 'SHARED_IP', evidence_available: true }],
    explanation: {
      explanation: '85% probability of a confirmed malicious campaign',
      supporting_observations: ['obs-1'],
      contradictions: ['registration conflict'],
      missing_evidence: ['obs-2'],
      correlation_groups: ['group-1'],
      shared_resource_limitations: ['shared hosting'],
    },
    cluster: {
      cluster_id: 'cl-stable', category: 'SHARED_INFRASTRUCTURE',
      relationship_strength: '87% probability of common control',
      uncertainty: 'small sample',
    },
    graph: {
      canonical_entity: 'acme.example',
      nodes: [{ entity: 'peer.example', category: 'SHARED_IP', temporal_state: 'CURRENT' }],
      edges: [{ from: 'acme.example', to: 'peer.example', category: 'SHARED_IP', temporal_state: 'CURRENT' }],
    },
  };
  const workspace = buildRelationshipWorkspace(finding({ relationship_intelligence: envelope }), [], []);
  assert.equal(workspace.canonical, 'acme.example');
  assert.equal(workspace.related[0].entity, 'peer.example');
  assert.equal(workspace.cluster.cluster_id, 'cl-stable');
  assert.equal(workspace.graph.nodes.length, 1);

  const text = JSON.stringify(workspace);
  assert.doesNotMatch(text, /campaign/i);
  assert.doesNotMatch(text, /confirmed malicious/i);
  assert.doesNotMatch(text, /\d+(?:\.\d+)?\s*%\s*(?:probability|likelihood|chance|certainty)/i);
  assert.match(workspace.explanation.explanation, /^WITHHELD/);
  assert.match(workspace.cluster.relationship_strength, /UNDETERMINED/);
  assert.match(presentRelationshipValue('90% likelihood of fraud'), /^WITHHELD/);
  assert.match(presentRelationshipValue(null), /UNAVAILABLE/);
  assert.match(RELATIONSHIP_SCOPE_NOTE, /no value here is a threat probability/);
  assert.match(RELATIONSHIP_SCOPE_NOTE, /does not establish common control/);
});

test('DossierPane adds only the Relationships tab with graph, fallback and guards', () => {
  const dossier = source('../src/components/workbench/DossierPane.tsx');
  assert.match(dossier, /\['tab-relationships', 'Relationships'\]/);
  assert.match(dossier, /dossierTab === 'tab-relationships'/);
  assert.match(dossier, /<RelationshipsPanel/);
  assert.match(dossier, /<svg[\s\S]{0,200}role="img"/);
  assert.match(dossier, /<line/);
  assert.match(dossier, /aria-label="Relationship type filters"/);
  assert.match(dossier, /Hide common infrastructure hubs/);
  assert.match(dossier, /Show historical relationships/);
  assert.match(dossier, /<table/);
  assert.match(dossier, /<caption/);
  assert.match(dossier, /scope="col"/);
  assert.match(dossier, /Open supporting evidence/);
  assert.match(dossier, /aria-expanded=/);
  assert.match(dossier, /filterRelationshipGraph\(/);
  assert.match(dossier, /layoutRelationshipGraph\(/);
  assert.match(dossier, /edgesForEntity\(/);
  assert.match(dossier, /RELATIONSHIP_SCOPE_NOTE/);

  // Other tabs and the production risk model stay untouched.
  assert.match(dossier, /\['tab-history', 'Domain history'\]/);
  assert.match(dossier, /\['tab-osint', 'Actions & Links'\]/);
  assert.match(dossier, /buildUnifiedAssessment\(activeFinding\)/);
  assert.match(dossier, /isLiveThreat \? 'Recommended' : 'Not required'/);
  assert.doesNotMatch(dossier, /campaign/i);
  assert.doesNotMatch(dossier, /\d+(?:\.\d+)?\s*%\s*(?:probability|likelihood|chance)/i);
});
