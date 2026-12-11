// DIE-12 monitoring dashboard and alert inbox: global activation authority,
// deduplicated alerts, operational separation, bounded mutations, quota and
// unavailable states, and no probability wording.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
  MONITORING_ENDPOINTS,
  MONITORING_SCOPE_NOTE,
  MONITORING_UNAVAILABLE,
  MONITORING_WITHHELD,
  buildAlertInbox,
  buildMonitoringEntityRows,
  buildMonitoringHistory,
  buildMonitoringJobRows,
  canMutateMonitoring,
  classifyMonitoringAlert,
  dedupeMonitoringAlerts,
  describeMonitoringCollectionOptions,
  describeMonitoringQuota,
  describeMonitoringReferenceProfile,
  describeMonitoringResourceLimits,
  describeMonitoringScope,
  formatAlertOccurrences,
  formatMonitoringActivation,
  formatMonitoringInterval,
  formatMonitoringJobStatus,
  formatWatchedEntityState,
  monitoredEntities,
  monitoringActivation,
  monitoringAlerts,
  monitoringInvestigationId,
  monitoringRequestHeaders,
  presentMonitoringText,
  watchedEntityState,
} from '../src/lib/presentation.ts';

const source = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');

function overview(overrides = {}) {
  return {
    status: 'AVAILABLE',
    activation: { status: 'ENABLED', globally_enabled: true },
    entities: [{
      watch_id: 'watch-1',
      entity: 'acme.com',
      status: 'ACTIVE',
      enabled: true,
      interval_minutes: 360,
      approved_scope: { approved: true, domains: ['acme.com'] },
      reference_profile: { reference_id: 'ref-1', version: '2', brand: 'Acme', approved: true },
      collection_options: { dns: true, visual: false },
      resource_limits: { max_investigations_per_day: 24 },
      next_investigation_at: '2026-12-01T00:00:00Z',
      last_investigation_at: '2026-11-30T00:00:00Z',
    }],
    jobs: [{ job_id: 'job-1', entity: 'acme.com', status: 'overdue', due_at: '2026-11-30T06:00:00Z' }],
    quotas: [{ period: '2026-11', used: 80, limit: 100, unit: 'requests' }],
    history: [{ investigation_id: 'inv-1', entity: 'acme.com', status: 'COMPLETE', completed_at: '2026-11-29T00:00:00Z', findings_count: 2 }],
    ...overrides,
  };
}

function alert(overrides = {}) {
  return {
    alert_id: 'alert-1',
    entity: 'acme-login.example',
    event_type: 'NEW_LOOKALIKE',
    kind: 'security',
    state: 'new',
    first_seen_at: '2026-11-29T10:00:00Z',
    last_seen_at: '2026-11-29T12:00:00Z',
    occurrence_count: 3,
    evidence_explanation: 'New domain observed with matching login form.',
    uncertainty: 'Ownership not established.',
    related_investigation_id: 'inv-42',
    ...overrides,
  };
}

test('additive DIE-12 DTOs are client contracts only', () => {
  const types = source('../src/types/proteus-api.ts');
  for (const name of [
    'MonitoringActivationDto', 'MonitoringScopeDto', 'MonitoringReferenceProfileDto',
    'MonitoringCollectionOptionsDto', 'MonitoringResourceLimitsDto', 'MonitoringQuotaDto',
    'WatchedEntityDto', 'MonitoringJobDto', 'MonitoringHistoryItemDto',
    'MonitoringAlertDto', 'MonitoringEnvelopeDto', 'MonitoringAlertsEnvelopeDto',
  ]) {
    assert.match(types, new RegExp(`interface ${name}\\b`));
  }
  assert.match(types, /globally_enabled\?: boolean \| null/);
  assert.match(types, /occurrence_count\?: number \| null/);
  assert.match(types, /approved_scope\?: MonitoringScopeDto \| null/);
  assert.match(MONITORING_SCOPE_NOTE, /Internet-wide brand discovery is NOT claimed and remains gated/);
  assert.match(MONITORING_SCOPE_NOTE, /not threat probabilities or detection verdicts/);
});

test('backend monitoring schemas are consumed through stable aliases', () => {
  const backendShaped = {
    available: true,
    automatic_execution_enabled: false,
    policy_version: 'die12-monitoring-alert-policy-v1',
    items: [{
      item_id: 'item-1',
      entity: 'acme.com',
      scope: 'DOMAIN',
      authorization_state: 'AUTHORIZED',
      lifecycle: 'ACTIVE',
      interval: 7200,
      reference_profile_id: 'ref-9',
      collection_options: { dns: true },
    }],
    jobs: [{ job_id: 'job-b', item_id: 'item-1', target: 'acme.com', status: 'failed', attempt: 2 }],
    history: [{
      event_id: 'event-1', event_type: 'SCHEDULE_MISSED', category: 'operational',
      created_at: '2026-11-30T00:00:00Z', detail: { entity: 'acme.com' },
    }],
  };
  // The backend's default automatic_execution_enabled=false is authoritative.
  assert.equal(monitoringActivation(backendShaped), 'DISABLED');
  const enabled = { ...backendShaped, automatic_execution_enabled: true };
  const row = buildMonitoringEntityRows(enabled)[0];
  assert.equal(row.id, 'item-1');
  assert.equal(row.interval, 'Every 120 minutes');
  assert.match(row.scope, /Authorized · scope DOMAIN/);
  assert.match(row.profile, /reference ref-9/);
  assert.equal(row.state, 'Enabled — approved scope only');
  assert.match(buildMonitoringJobRows(enabled)[0].entity, /acme.com/);
  assert.match(buildMonitoringHistory(enabled)[0].status, /SCHEDULE_MISSED · operational/);

  const backendAlert = alert({
    alert_id: 'ac-1', event_type: null, reason_code: 'COLLECTION_TIMEOUT',
    severity_category: 'operational', status: 'OPEN', kind: 'OPERATIONAL',
    created_at: '2026-11-29T09:00:00Z', evidence_explanation: null,
    summary: 'Provider timed out; no result collected.',
    evidence_refs: ['obs-1'], uncertainty: ['provider coverage unknown'],
    related_investigation_id: null, investigation_id: 'inv-9',
  });
  const alertRow = dedupeMonitoringAlerts([backendAlert])[0];
  assert.equal(alertRow.kind, 'operational');
  assert.equal(alertRow.state, 'new');
  assert.equal(alertRow.eventType, 'COLLECTION_TIMEOUT');
  assert.match(alertRow.firstSeen, /2026-11-29/);
  assert.match(alertRow.evidence, /Provider timed out/);
  assert.match(alertRow.uncertainty, /provider coverage unknown/);
  assert.equal(alertRow.investigationId, 'inv-9');
  assert.equal(
    monitoringAlerts(overview(), { items: [alert({ alert_id: 'list-1' })] })[0].alert_id,
    'list-1'
  );
});

test('global disablement always wins over per-watch enabled flags', () => {
  const disabled = overview({
    activation: { status: 'DISABLED', globally_enabled: false, reason: 'operator switch off' },
  });
  assert.equal(monitoringActivation(disabled), 'DISABLED');
  const row = buildMonitoringEntityRows(disabled)[0];
  assert.equal(row.state, 'Disabled — global monitoring control is off');
  assert.doesNotMatch(row.state, /active/i);
  assert.doesNotMatch(formatMonitoringActivation('DISABLED'), /active/i);
  assert.match(formatMonitoringActivation('DISABLED', 'operator switch off'), /operator switch off/);

  const contradictory = overview({
    activation: { status: 'ENABLED', globally_enabled: false },
  });
  assert.equal(monitoringActivation(contradictory), 'DISABLED');
  assert.equal(watchedEntityState(monitoredEntities(contradictory)[0], 'DISABLED'), 'DISABLED');

  const paused = overview({ activation: { status: 'PAUSED', globally_enabled: true } });
  assert.equal(monitoringActivation(paused), 'PAUSED');
  assert.equal(buildMonitoringEntityRows(paused)[0].state, 'Paused — no investigations scheduled');
  assert.equal(watchedEntityState(monitoredEntities(overview())[0], 'ENABLED'), 'ACTIVE');
  assert.equal(formatWatchedEntityState('ACTIVE', 'ENABLED'), 'Enabled — approved scope only');
});

test('dashboard renders monitored entities, schedule, scope, collection and limits', () => {
  const rows = buildMonitoringEntityRows(overview());
  assert.equal(rows.length, 1);
  assert.equal(rows[0].entity, 'acme.com');
  assert.equal(rows[0].interval, 'Every 360 minutes');
  assert.match(rows[0].nextInvestigation, /Next investigation 2026-12-01/);
  assert.match(rows[0].lastInvestigation, /Last investigation 2026-11-30/);
  assert.match(rows[0].scope, /Approved scope: acme.com/);
  assert.match(rows[0].profile, /reference ref-1 · version 2 · brand Acme · approved/);
  assert.match(rows[0].collection, /DNS on/);
  assert.match(rows[0].collection, /Visual off/);
  assert.match(rows[0].collection, /Registration NOT COLLECTED/);
  assert.match(rows[0].limits, /max_investigations_per_day 24/);

  assert.equal(formatMonitoringInterval(0), 'NOT COLLECTED (no valid interval supplied)');
  assert.equal(
    describeMonitoringScope({ approved: true, domains: ['acme.com'] }),
    'Approved scope: acme.com'
  );
  assert.match(describeMonitoringScope(null), /UNAVAILABLE/);
  assert.match(describeMonitoringScope({ approved: false }), /NOT APPROVED/);
  assert.match(describeMonitoringReferenceProfile(null), /no registered reference selected/);
  assert.match(describeMonitoringCollectionOptions(null), /NOT COLLECTED/);
  assert.match(describeMonitoringResourceLimits(null), /NOT COLLECTED/);
  assert.equal(monitoringInvestigationId('/etc/tenant/inv-1'), 'WITHHELD — opaque reference only');
  assert.equal(buildMonitoringHistory(overview())[0].investigation, 'inv-1');
});

test('overdue and failed jobs are labelled without becoming clean results', () => {
  const rows = buildMonitoringJobRows(overview({
    jobs: [
      { job_id: 'j1', status: 'overdue' },
      { job_id: 'j2', status: 'failed', error: 'provider timeout' },
      { job_id: 'j3', status: 'pending' },
    ],
  }));
  assert.equal(rows.length, 3);
  assert.match(rows[0].status, /OVERDUE — scheduled time passed; no result collected/);
  assert.match(rows[1].status, /FAILED — no result collected; not a clean result/);
  assert.match(rows[1].error, /provider timeout/);
  assert.equal(formatMonitoringJobStatus(null), MONITORING_UNAVAILABLE);
  assert.match(formatMonitoringJobStatus('unknown-state'), /Unclassified job status/);
});

test('quota display shows usage and remaining capacity without inventing values', () => {
  assert.match(describeMonitoringQuota({ period: '2026-11', used: 80, limit: 100, remaining: 20 }), /remaining capacity 20/);
  assert.doesNotMatch(describeMonitoringQuota({ period: '2026-11', used: 80, limit: 100, remaining: 20 }), /derived/);
  const derived = describeMonitoringQuota({ period: '2026-11', used: 80, limit: 100 });
  assert.match(derived, /remaining capacity 20 \(derived from used and limit\)/);
  assert.doesNotMatch(derived, /%/);
  const missing = describeMonitoringQuota({ period: '2026-11', used: 80 });
  assert.match(missing, /limit not supplied/);
  assert.match(missing, /remaining capacity not supplied/);
  assert.match(describeMonitoringQuota(null), /no quota supplied/);
});

test('alert dedupe displays one row with occurrence count and opaque investigation link', () => {
  const duplicate = alert({
    first_seen_at: '2026-11-28T08:00:00Z',
    last_seen_at: '2026-11-30T08:00:00Z',
    state: 'acknowledged',
  });
  const rows = dedupeMonitoringAlerts([alert(), duplicate]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].occurrenceCount, 3);
  assert.equal(rows[0].duplicatesCollapsed, 1);
  assert.equal(rows[0].state, 'acknowledged');
  assert.equal(rows[0].firstSeen, '2026-11-28T08:00:00Z');
  assert.equal(rows[0].lastSeen, '2026-11-30T08:00:00Z');
  assert.match(formatAlertOccurrences(rows[0]), /3 occurrences · deduplicated \(1 duplicate record\(s\) collapsed\)/);
  assert.equal(rows[0].investigationId, 'inv-42');
  assert.equal(
    dedupeMonitoringAlerts([alert({ alert_id: null, related_investigation_id: '/private/inv' })])[0].investigationId,
    'WITHHELD — opaque reference only'
  );
  const unknownCount = dedupeMonitoringAlerts([alert({ occurrence_count: null })])[0];
  assert.match(formatAlertOccurrences(unknownCount), /NOT COLLECTED \(occurrence count not supplied\)/);
});

test('operational failures are separated from security and unclassified alerts', () => {
  const alerts = [
    alert(),
    alert({ alert_id: 'alert-ops', kind: 'operational', event_type: 'COLLECTION_TIMEOUT', state: 'acknowledged' }),
    alert({ alert_id: 'alert-unknown', kind: null, event_type: 'DOMAIN_CHANGED' }),
    alert({ alert_id: 'alert-prefix', kind: null, event_type: 'OPS_QUOTA_EXHAUSTED' }),
  ];
  const inbox = buildAlertInbox(alerts);
  assert.deepEqual(inbox.security.map((row) => row.id), ['alert-1']);
  assert.deepEqual(inbox.operational.map((row) => row.id), ['alert-ops', 'alert-prefix']);
  assert.deepEqual(inbox.unclassified.map((row) => row.id), ['alert-unknown']);
  assert.equal(inbox.newCount, 3);
  assert.equal(inbox.acknowledgedCount, 1);
  assert.equal(classifyMonitoringAlert(alert()), 'security');
  assert.equal(classifyMonitoringAlert(alert({ kind: 'OPERATIONAL_FAILURE' })), 'operational');
  assert.equal(classifyMonitoringAlert(alert({ kind: null, event_type: 'PHISHING' })), 'unclassified');
  assert.equal(buildAlertInbox([alert({ status: 'RESOLVED' })]).resolvedCount, 1);
  assert.equal(
    monitoringAlerts(overview({ alerts: [alert()] }), { alerts: [] })[0].alert_id,
    'alert-1'
  );
  assert.equal(
    monitoringAlerts(overview(), { alerts: [alert({ alert_id: 'inbox-1' })] })[0].alert_id,
    'inbox-1'
  );
});

test('pause, resume and interval mutations require CSRF, auth header and global control', () => {
  const enabled = canMutateMonitoring({
    activation: 'ENABLED', organizationId: 'org-1', csrfToken: 'csrf-1', kind: 'watch',
  });
  assert.equal(enabled, true);
  assert.equal(canMutateMonitoring({ activation: 'DISABLED', organizationId: 'org-1', csrfToken: 'csrf-1', kind: 'watch' }), false);
  assert.equal(canMutateMonitoring({ activation: 'UNAVAILABLE', organizationId: 'org-1', csrfToken: 'csrf-1', kind: 'watch' }), false);
  assert.equal(canMutateMonitoring({ activation: 'ENABLED', organizationId: null, csrfToken: 'csrf-1', kind: 'watch' }), false);
  assert.equal(canMutateMonitoring({ activation: 'ENABLED', organizationId: 'org-1', csrfToken: null, kind: 'watch' }), false);

  const read = monitoringRequestHeaders({ organizationId: 'org-1', csrfToken: 'csrf-1' });
  assert.equal(read['X-Organization-Id'], 'org-1');
  assert.equal(read['X-CSRF-Token'], undefined);
  assert.equal(read['Content-Type'], undefined);
  const write = monitoringRequestHeaders({ organizationId: 'org-1', csrfToken: 'csrf-1', mutation: true });
  assert.equal(write['X-CSRF-Token'], 'csrf-1');
  assert.equal(write['Content-Type'], 'application/json');

  assert.equal(MONITORING_ENDPOINTS.pause('watch-1'), '/api/monitoring/watchlists/watch-1/pause');
  assert.equal(MONITORING_ENDPOINTS.resume('watch-1'), '/api/monitoring/watchlists/watch-1/resume');
  assert.equal(MONITORING_ENDPOINTS.acknowledge('alert 1'), '/api/monitoring/alerts/alert%201/acknowledge');

  const page = source('../src/app/pages/MonitoringPage.tsx');
  for (const fragment of [
    'readCsrfToken()', 'apiFetch(', 'monitoringRequestHeaders(', 'mutation: true',
    'MONITORING_ENDPOINTS.pause(', 'MONITORING_ENDPOINTS.resume(', 'MONITORING_ENDPOINTS.acknowledge(',
    'Save interval', 'Pause', 'Resume', 'Acknowledge', 'disabled=', 'interval_seconds',
  ]) {
    assert.ok(page.includes(fragment), `missing monitoring control fragment: ${fragment}`);
  }
  assert.ok(page.includes('X-Organization-Id') || page.includes('monitoringRequestHeaders'));
  assert.doesNotMatch(page, /https?:\/\//, 'no external network call is made by the monitoring page');
});

test('unavailable states are explicit and never become active or clean results', () => {
  assert.equal(monitoringActivation(null), 'UNAVAILABLE');
  assert.equal(monitoringActivation({ status: 'UNAVAILABLE' }), 'UNAVAILABLE');
  assert.match(formatMonitoringActivation('UNAVAILABLE'), /UNAVAILABLE — no value supplied by the backend/);
  assert.equal(buildMonitoringEntityRows(null).length, 0);
  assert.equal(buildMonitoringJobRows(null).length, 0);
  assert.equal(buildMonitoringHistory(null).length, 0);
  assert.deepEqual(buildAlertInbox([]).security, []);
  assert.match(dedupeMonitoringAlerts([alert({ evidence_explanation: null })])[0].evidence, /NOT COLLECTED/);
  assert.match(dedupeMonitoringAlerts([alert({ uncertainty: null })])[0].uncertainty, /No uncertainty statement supplied/);
  const page = source('../src/app/pages/MonitoringPage.tsx');
  assert.match(page, /Monitoring data is UNAVAILABLE for this workspace/);
  assert.match(page, /No watched entities recorded/);
  assert.match(page, /No overdue or failed jobs reported/);
  assert.match(page, /Monitoring is not available in this deployment/);
  assert.match(page, /You do not have access to this workspace/);
});

test('similarity and score prose is never converted into a probability or verdict', () => {
  assert.equal(
    presentMonitoringText('There is a 92% chance this domain is phishing'),
    MONITORING_WITHHELD
  );
  assert.equal(
    presentMonitoringText('87/100 confidence it is malicious'),
    MONITORING_WITHHELD
  );
  assert.equal(presentMonitoringText('lexical similarity 87'), 'lexical similarity 87');
  assert.equal(presentMonitoringText(null), MONITORING_UNAVAILABLE);
  assert.match(MONITORING_WITHHELD, /not .*detection verdict|detection verdict/);
  const page = source('../src/app/pages/MonitoringPage.tsx');
  assert.match(page, /MONITORING_SCOPE_NOTE/);
  assert.match(page, /No similarity or score is a threat probability/);
  assert.doesNotMatch(page, /probability of (phish|malicious|compromise)/i);
});
