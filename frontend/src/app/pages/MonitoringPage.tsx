/** DIE-12: authenticated, organization-scoped monitoring dashboard and alert inbox. */
import { useCallback, useEffect, useState, type ReactNode } from 'react';

import { apiFetch } from '../../api/client.ts';
import { readCsrfToken } from '../../api/auth.ts';
import { CASE_ENDPOINTS, alertToCaseKey } from '../../lib/cases.ts';
import {
  MONITORING_ENDPOINTS,
  MONITORING_SCOPE_NOTE,
  buildAlertInbox,
  buildMonitoringEntityRows,
  buildMonitoringHistory,
  buildMonitoringJobRows,
  canMutateMonitoring,
  dedupeMonitoringAlerts,
  describeMonitoringQuota,
  formatAlertOccurrences,
  formatMonitoringActivation,
  formatTimestamp,
  monitoredEntities,
  monitoringActivation,
  monitoringAlerts,
  monitoringRequestHeaders,
  presentMonitoringText,
  watchedEntityState,
  type MonitoringAlertRow,
  type MonitoringMutationContext,
} from '../../lib/presentation.ts';
import type {
  MonitoringAlertsEnvelopeDto,
  MonitoringEnvelopeDto,
  MonitoringQuotaDto,
  WatchedEntityDto,
} from '../../types/proteus-api.ts';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { StatusBanner } from '../ui/primitives.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { Link, useLocation } from '../router.tsx';

const INTERVAL_OPTIONS = [60, 180, 360, 720, 1440];

function isOpaqueId(value: string): boolean {
  return Boolean(value) && !/WITHHELD|NOT COLLECTED|UNAVAILABLE/.test(value);
}

function AlertTable({
  title,
  description,
  rows,
  activation,
  pending,
  onAcknowledge,
  canAcknowledge,
  onAlertToCase,
  caseLinks,
  investigationLabels,
}: {
  title: string;
  description: string;
  rows: MonitoringAlertRow[];
  activation: MonitoringMutationContext['activation'];
  pending: string | null;
  onAcknowledge: (row: MonitoringAlertRow) => void;
  canAcknowledge: boolean;
  onAlertToCase: (row: MonitoringAlertRow) => void;
  caseLinks: Record<string, { id: string; label: string }>;
  investigationLabels: Record<string, string>;
}): ReactNode {
  return (
    <section aria-labelledby={`monitoring-alerts-${title.replace(/\s+/g, '-').toLowerCase()}`}>
      <div className="section-title" id={`monitoring-alerts-${title.replace(/\s+/g, '-').toLowerCase()}`}>
        {title}
      </div>
      <p className="quiet-note">{description}</p>
      <div className="table-scroll"><table className="app-table">
        <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
          {title} — accessible list view of the deduplicated alert inbox
        </caption>
        <thead>
          <tr>
            <th scope="col" style={{ textAlign: 'left' }}>Entity</th>
            <th scope="col" style={{ textAlign: 'left' }}>Event type</th>
            <th scope="col" style={{ textAlign: 'left' }}>State</th>
            <th scope="col" style={{ textAlign: 'left' }}>Evidence explanation</th>
            <th scope="col" style={{ textAlign: 'left' }}>Occurrences</th>
            <th scope="col" style={{ textAlign: 'left' }}>First occurrence</th>
            <th scope="col" style={{ textAlign: 'left' }}>Last occurrence</th>
            <th scope="col" style={{ textAlign: 'left' }}>Uncertainty</th>
            <th scope="col" style={{ textAlign: 'left' }}>Related investigation</th>
            <th scope="col" style={{ textAlign: 'left' }}>Case</th>
            <th scope="col" style={{ textAlign: 'left' }}>Action</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={11}>
                No {title.toLowerCase()} recorded. This is not proof of complete coverage.
              </td>
            </tr>
          ) : (
            rows.map((row) => (
              <tr key={row.key} style={{ borderTop: '1px solid var(--border)' }}>
                <td>{row.entity}</td>
                <td>{row.eventType}</td>
                <td>
                  {row.state === 'new' ? 'New' : row.state === 'resolved' ? 'Resolved' : 'Acknowledged'}
                </td>
                <td>{row.evidence}</td>
                <td>{formatAlertOccurrences(row)}</td>
                <td>{row.firstSeen ? formatTimestamp(row.firstSeen) : 'NOT COLLECTED'}</td>
                <td>{row.lastSeen ? formatTimestamp(row.lastSeen) : 'NOT COLLECTED'}</td>
                <td>{row.uncertainty}</td>
                <td>
                  {(() => {
                    const match = row.investigationId.match(
                      /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i,
                    );
                    if (!match) return row.investigationId;
                    const uuid = match[0];
                    return (
                      <a className="intel-link" href={`/scan/${uuid}`}>
                        {investigationLabels[uuid] ?? `Investigation ${uuid.slice(0, 8)}…`}
                      </a>
                    );
                  })()}
                </td>
                <td>
                  {caseLinks[row.id] ? (
                    <a className="intel-link" href={`/cases?case=${encodeURIComponent(caseLinks[row.id].id)}`}>
                      {caseLinks[row.id].label}
                    </a>
                  ) : (
                    'No case recorded'
                  )}
                </td>
                <td>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {row.state === 'new' && isOpaqueId(row.id) ? (
                      <button
                        type="button"
                        className="btn-inline-action"
                        disabled={!canAcknowledge || pending === `ack:${row.key}`}
                        onClick={() => onAcknowledge(row)}
                      >
                        {pending === `ack:${row.key}` ? 'Acknowledging…' : 'Acknowledge'}
                      </button>
                    ) : null}
                    {isOpaqueId(row.id) && !caseLinks[row.id] ? (
                      <button
                        type="button"
                        className="btn-inline-action"
                        disabled={pending === `case:${row.key}`}
                        onClick={() => onAlertToCase(row)}
                      >
                        {pending === `case:${row.key}` ? 'Creating case…' : 'Create case'}
                      </button>
                    ) : null}
                    {!isOpaqueId(row.id) && row.state !== 'new' ? 'No action available' : null}
                  </div>
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table></div>
      {activation === 'DISABLED' && (
        <p className="quiet-note">Monitoring is globally disabled; acknowledgement remains an inbox action only.</p>
      )}
    </section>
  );
}

export function MonitoringPage(): ReactNode {
  const { activeOrganization, status: organizationStatus } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;
  const [overview, setOverview] = useState<MonitoringEnvelopeDto | null>(null);
  const [alertsEnvelope, setAlertsEnvelope] = useState<MonitoringAlertsEnvelopeDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [onlyNew, setOnlyNew] = useState(false);
  const [alertKindFilter, setAlertKindFilter] = useState<'all' | 'security' | 'operational' | 'unclassified'>('all');
  const [draftIntervals, setDraftIntervals] = useState<Record<string, number>>({});
  const [caseLinks, setCaseLinks] = useState<Record<string, { id: string; label: string }>>({});
  const [investigationLabels, setInvestigationLabels] = useState<Record<string, string>>({});

  // Sidebar "Alerts" deep-links to #alert-inbox; scroll once data has
  // rendered (the section exists immediately, its tables fill in async).
  // Hash-only navigation re-renders via useLocation, so the hash value
  // itself is the effect dependency.
  useLocation();
  const currentHash = typeof window !== 'undefined' ? window.location.hash : '';
  useEffect(() => {
    if (loading || currentHash !== '#alert-inbox') return;
    document.getElementById('alert-inbox')?.scrollIntoView({ block: 'start' });
  }, [loading, currentHash]);

  const load = useCallback(async () => {    if (!organizationId) return;
    const headers = monitoringRequestHeaders({ organizationId });
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    try {
      const [overviewResponse, alertsResponse] = await Promise.all([
        apiFetch(MONITORING_ENDPOINTS.overview, { headers, signal: controller.signal }),
        apiFetch(MONITORING_ENDPOINTS.alerts, { headers, signal: controller.signal }),
      ]);
      if (!overviewResponse.ok || !alertsResponse.ok) {
        const status = !overviewResponse.ok ? overviewResponse.status : alertsResponse.status;
        setError(
          status === 403
            ? 'You do not have access to this workspace.'
            : status === 404 || status === 501
              ? 'Monitoring is not available in this deployment.'
              : 'Could not load monitoring data.'
        );
        return;
      }
      setOverview((await overviewResponse.json()) as MonitoringEnvelopeDto);
      setAlertsEnvelope((await alertsResponse.json()) as MonitoringAlertsEnvelopeDto);
      // DEMO-02: resolve alert -> case labels from persisted cases so the
      // inbox shows a human-readable, linked case title instead of a UUID.
      try {
        const casesResponse = await apiFetch(`${CASE_ENDPOINTS.list}?limit=100`, {
          headers, signal: controller.signal,
        });
        if (casesResponse.ok) {
          const payload = (await casesResponse.json()) as {
            cases?: Array<Record<string, unknown>>;
            items?: Array<Record<string, unknown>>;
          };
          const resolved: Record<string, { id: string; label: string }> = {};
          for (const item of payload.cases ?? payload.items ?? []) {
            const alertId = typeof item.source_alert_id === 'string' ? item.source_alert_id : '';
            const caseId = String(item.case_id ?? item.id ?? '');
            if (alertId && caseId) {
              const title = typeof item.title === 'string' && item.title.trim() ? item.title.trim() : null;
              resolved[alertId] = { id: caseId, label: title ?? `Case ${caseId.slice(0, 8)}` };
            }
          }
          setCaseLinks((previous) => ({ ...resolved, ...previous }));
        }
      } catch {
        // Case labels are supplementary; inbox remains usable without them.
      }
      // DEMO-03: resolve related-investigation UUIDs to authoritative scan
      // titles (brand) where available; fallback is a short linked label.
      try {
        const scansResponse = await apiFetch('/api/scans?limit=100&offset=0', {
          headers, signal: controller.signal,
        });
        if (scansResponse.ok) {
          const payload = (await scansResponse.json()) as {
            items?: Array<Record<string, unknown>>;
          };
          const labels: Record<string, string> = {};
          for (const item of payload.items ?? []) {
            const id = String(item.scan_id ?? item.id ?? '');
            const brand = typeof item.brand === 'string' ? item.brand : '';
            if (id && brand) labels[id] = brand;
          }
          setInvestigationLabels(labels);
        }
      } catch {
        // Labels are supplementary; linked short labels remain available.
      }
    } catch (caught) {
      if (!(caught instanceof Error && caught.name === 'AbortError')) {
        setError('Could not load monitoring data.');
      }
    } finally {
      setLoading(false);
    }
  }, [organizationId]);

  useEffect(() => {
    setOverview(null);
    setAlertsEnvelope(null);
    setError(null);
    if (organizationStatus === 'ready' && organizationId) {
      void load();
    } else if (organizationStatus === 'error') {
      setLoading(false);
      setError('Could not load organizations. Select a workspace to view monitoring.');
    } else if (organizationStatus === 'ready') {
      setLoading(false);
    }
  }, [organizationId, organizationStatus, load]);

  const activation = monitoringActivation(overview);
  const activationLabel = formatMonitoringActivation(
    activation,
    overview?.activation?.reason ?? overview?.reason
  );
  const entities = monitoredEntities(overview);
  const entityRows = buildMonitoringEntityRows(overview);
  const jobRows = buildMonitoringJobRows(overview);
  const workQueue = jobRows.filter((row) => /OVERDUE|FAILED/.test(row.status));
  const historyRows = buildMonitoringHistory(overview);
  const alerts = monitoringAlerts(overview, alertsEnvelope);
  const inbox = buildAlertInbox(alerts);
  const alertRows = dedupeMonitoringAlerts(alerts).filter((row) => !onlyNew || row.state === 'new');
  const csrfToken = readCsrfToken();

  const watchContext: MonitoringMutationContext = {
    activation,
    organizationId,
    csrfToken,
    kind: 'watch',
  };
  const alertContext: MonitoringMutationContext = {
    activation,
    organizationId,
    csrfToken,
    kind: 'alert',
  };

  async function mutate(
    path: string,
    method: 'POST' | 'PATCH',
    body: Record<string, unknown>,
    context: MonitoringMutationContext,
    key: string,
    success: string
  ): Promise<void> {
    if (!canMutateMonitoring(context)) {
      setActionError('This change is unavailable without an active workspace, CSRF token and monitoring control.');
      return;
    }
    setPending(key);
    setActionError(null);
    try {
      const response = await apiFetch(path, {
        method,
        headers: monitoringRequestHeaders({
          organizationId: context.organizationId,
          csrfToken: context.csrfToken,
          mutation: true,
        }),
        body: JSON.stringify(body),
      });
      if (!response.ok) {
        setActionError(
          response.status === 403
            ? 'You do not have access to this workspace.'
            : 'The monitoring change could not be saved.'
        );
        return;
      }
      await load();
      setActionError(success);
    } catch {
      setActionError('The monitoring change could not be saved.');
    } finally {
      setPending(null);
    }
  }

  const acknowledge = (row: MonitoringAlertRow): void => {
    void mutate(
      MONITORING_ENDPOINTS.acknowledge(row.id),
      'POST',
      {},
      alertContext,
      `ack:${row.key}`,
      'Alert acknowledged.'
    );
  };

  /** DIE-14: analyst-triggered, deterministic idempotency; no automatic action. */
  const createCaseFromAlert = async (row: MonitoringAlertRow): Promise<void> => {
    if (!canMutateMonitoring(alertContext)) {
      setActionError('This change is unavailable without an active workspace, CSRF token and monitoring control.');
      return;
    }
    const idempotencyKey = alertToCaseKey(row.id);
    if (!idempotencyKey) return;
    setPending(`case:${row.key}`);
    setActionError(null);
    try {
      const response = await apiFetch(CASE_ENDPOINTS.alertToCase, {
        method: 'POST',
        headers: {
          ...monitoringRequestHeaders({
            organizationId,
            csrfToken,
            mutation: true,
          }),
          'Idempotency-Key': idempotencyKey,
        },
        body: JSON.stringify({
          title: `Alert case: ${row.entity || row.id}`,
          alert_id: row.id,
        }),
      });
      if (response.status === 409) {
        setActionError('This alert is already linked to a case; no duplicate was created.');
        return;
      }
      if (!response.ok) {
        setActionError('A case could not be created from this alert.');
        return;
      }
      const linked = (await response.json()) as {
        case_id?: string; caseId?: string; id?: string; title?: string;
        case?: { case_id?: string; id?: string; title?: string };
      };
      const caseIdValue =
        linked.case_id ?? linked.caseId ?? linked.id ?? linked.case?.case_id ?? linked.case?.id;
      const caseTitle = linked.title ?? linked.case?.title;
      if (caseIdValue) {
        setCaseLinks((previous) => ({
          ...previous,
          [row.id]: { id: caseIdValue, label: caseTitle ?? `Alert case: ${row.entity || row.id}` },
        }));
      }
      setActionError(caseIdValue ? `Alert linked to case: ${caseTitle ?? `Alert case: ${row.entity || row.id}`}.` : 'Case action recorded.');
    } catch {
      setActionError('A case could not be created from this alert.');
    } finally {
      setPending(null);
    }
  };

  return (
    <AppLayout context="Monitoring">
      <div className="app-page">
      <section className="auth-card" aria-labelledby="monitoring-title">
        <h1 id="monitoring-title" className="auth-title">Monitoring</h1>
        <p className="auth-lede">
          Approved-scope watch status, investigation schedule, resource usage and the alert inbox.
        </p>
        <details className="ui-page-note">
          <summary>About monitoring scope</summary>
          <p className="quiet-note">{MONITORING_SCOPE_NOTE}</p>
        </details>
        {!loading && !error && (
          <StatusBanner
            tone={activation === 'ENABLED' ? 'success' : activation === 'UNAVAILABLE' ? 'danger' : 'warning'}
            title={`Monitoring is ${activation}`}
          >
            {activationLabel}
          </StatusBanner>
        )}

        {error && <p className="auth-error" role="alert">{error}</p>}
        {actionError && <p className="auth-note" role="status">{actionError}</p>}
        {loading && <p className="auth-note" role="status">Loading monitoring data…</p>}
        {!loading && !error && (!overview || overview.status === 'UNAVAILABLE' || overview.available === false) && (
          <p className="auth-note" role="status">
            Monitoring data is UNAVAILABLE for this workspace. No status or quota is inferred.
          </p>
        )}
      </section>

      <section className="auth-card" aria-labelledby="monitoring-status-title">
        <h2 id="monitoring-status-title" className="auth-title">Activation and monitored entities</h2>
        <div className="data-block">
          <div className="data-row">
            <span className="data-label">Global control</span>
            <span>{activationLabel}</span>
          </div>
          <div className="data-row">
            <span className="data-label">Generated</span>
            <span>{overview?.generated_at ? formatTimestamp(overview.generated_at) : 'NOT COLLECTED'}</span>
          </div>
        </div>

        <div className="table-scroll"><table className="app-table entities-table">
          <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
            Watched brands and entities; global disablement overrides every per-watch flag
          </caption>
          <thead>
            <tr>
              <th scope="col" style={{ textAlign: 'left' }}>Entity</th>
              <th scope="col" style={{ textAlign: 'left' }}>Status</th>
              <th scope="col" style={{ textAlign: 'left' }}>Last investigation</th>
              <th scope="col" style={{ textAlign: 'left' }}>Next investigation</th>
              <th scope="col" style={{ textAlign: 'left' }}>Configuration</th>
              <th scope="col" style={{ textAlign: 'left' }}>Watch controls</th>
            </tr>
          </thead>
          <tbody>
            {entityRows.length === 0 ? (
              <tr>
                <td colSpan={6}>
                  No watched entities recorded. Discovery is not internet-wide and remains gated.
                </td>
              </tr>
            ) : (
              entityRows.map((row, index) => {
                const entity: WatchedEntityDto | undefined = entities[index];
                const current = entity?.interval_minutes;
                const draft = draftIntervals[row.id]
                  ?? (typeof current === 'number' && INTERVAL_OPTIONS.includes(current)
                    ? current
                    : INTERVAL_OPTIONS[0]);
                const entityState = entity ? watchedEntityState(entity, activation) : 'UNAVAILABLE';
                const canWatch = canMutateMonitoring(watchContext);
                const entityName = entity?.entity || entity?.brand || '';
                return (
                  <tr key={row.id} style={{ borderTop: '1px solid var(--border)' }}>
                    <td data-label="Entity">
                      {entityName && entityName.includes('.') ? (
                        <Link to={`/assets?asset=${encodeURIComponent(entityName)}`}>{row.entity}</Link>
                      ) : (
                        row.entity
                      )}
                    </td>
                    <td data-label="Status">{row.state}</td>
                    <td data-label="Last investigation">{row.lastInvestigation}</td>
                    <td data-label="Next investigation">{row.nextInvestigation}</td>
                    <td data-label="Configuration">
                      <details className="mon-entity-config">
                        <summary>Configuration</summary>
                        <dl className="dash-facts">
                          <div><dt>Interval</dt><dd>{row.interval}</dd></div>
                          <div><dt>Approved scope</dt><dd>{row.scope}</dd></div>
                          <div><dt>Reference profile</dt><dd>{row.profile}</dd></div>
                          <div><dt>Collection options</dt><dd>{row.collection}</dd></div>
                          <div><dt>Resource limits</dt><dd>{row.limits}</dd></div>
                        </dl>
                      </details>
                    </td>
                    <td data-label="Watch controls">
                      {canWatch && isOpaqueId(row.id) ? (
                        <>
                          <label className="auth-field">
                            <span>Interval (minutes)</span>
                            <select
                              value={draft}
                              onChange={(event) =>
                                setDraftIntervals((previous) => ({
                                  ...previous,
                                  [row.id]: Number(event.target.value),
                                }))
                              }
                            >
                              {INTERVAL_OPTIONS.map((minutes) => (
                                <option key={minutes} value={minutes}>{minutes}</option>
                              ))}
                            </select>
                          </label>
                          <button
                            type="button"
                            className="btn-inline-action"
                            disabled={pending === `interval:${row.id}`}
                            onClick={() =>
                              void mutate(
                                MONITORING_ENDPOINTS.watch(row.id),
                                'PATCH',
                                { interval_seconds: draft * 60 },
                                watchContext,
                                `interval:${row.id}`,
                                'Monitoring interval saved.'
                              )
                            }
                          >
                            {pending === `interval:${row.id}` ? 'Saving…' : 'Save interval'}
                          </button>
                          <button
                            type="button"
                            className="btn-inline-action"
                            disabled={pending === `watch:${row.id}`}
                            onClick={() =>
                              void mutate(
                                entityState === 'PAUSED'
                                  ? MONITORING_ENDPOINTS.resume(row.id)
                                  : MONITORING_ENDPOINTS.pause(row.id),
                                'POST',
                                {},
                                watchContext,
                                `watch:${row.id}`,
                                entityState === 'PAUSED' ? 'Watch resumed.' : 'Watch paused.'
                              )
                            }
                          >
                            {pending === `watch:${row.id}`
                              ? 'Saving…'
                              : entityState === 'PAUSED' ? 'Resume' : 'Pause'}
                          </button>
                        </>
                      ) : (
                        'Controls unavailable while global monitoring is off or access is missing.'
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table></div>
      </section>

      <section className="auth-card" aria-labelledby="monitoring-queue-title">
        <h2 id="monitoring-queue-title" className="auth-title">Overdue and failed investigations</h2>
        <div className="table-scroll"><table className="app-table">
          <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
            Operational work queue; a failed collection is never a clean security result
          </caption>
          <thead>
            <tr>
              <th scope="col" style={{ textAlign: 'left' }}>Job</th>
              <th scope="col" style={{ textAlign: 'left' }}>Entity</th>
              <th scope="col" style={{ textAlign: 'left' }}>Kind</th>
              <th scope="col" style={{ textAlign: 'left' }}>Status</th>
              <th scope="col" style={{ textAlign: 'left' }}>Due</th>
              <th scope="col" style={{ textAlign: 'left' }}>Error</th>
            </tr>
          </thead>
          <tbody>
            {workQueue.length === 0 ? (
              <tr>
                <td colSpan={6}>
                  No overdue or failed jobs reported. This is not proof of complete coverage.
                </td>
              </tr>
            ) : (
              workQueue.map((job) => (
                <tr key={job.id} style={{ borderTop: '1px solid var(--border)' }}>
                  <td>{job.id}</td>
                  <td>{job.entity}</td>
                  <td>{job.kind}</td>
                  <td>{job.status}</td>
                  <td>{job.due}</td>
                  <td>{job.error}</td>
                </tr>
              ))
            )}
          </tbody>
        </table></div>
      </section>

      <section className="auth-card" aria-labelledby="monitoring-capacity-title">
        <h2 id="monitoring-capacity-title" className="auth-title">Quota and remaining capacity</h2>
        <details className="ui-page-note">
          <summary>Quota details</summary>
        <div className="table-scroll"><table className="app-table">
          <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
            Backend-reported usage only; no quota value is treated as a detection signal
          </caption>
          <thead>
            <tr>
              <th scope="col" style={{ textAlign: 'left' }}>Quota</th>
              <th scope="col" style={{ textAlign: 'left' }}>Usage / capacity</th>
            </tr>
          </thead>
          <tbody>
            {(overview?.quotas ?? []).length === 0 ? (
              <tr>
                <td colSpan={2}>No quota supplied by the backend.</td>
              </tr>
            ) : (
              (overview?.quotas ?? []).map((quota: MonitoringQuotaDto, index: number) => (
                <tr key={quota.period ?? `quota-${index + 1}`} style={{ borderTop: '1px solid var(--border)' }}>
                  <td>{presentMonitoringText(quota.period)}</td>
                  <td>{describeMonitoringQuota(quota)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table></div>
        </details>
      </section>

      <section className="auth-card" aria-labelledby="monitoring-history-title">
        <h2 id="monitoring-history-title" className="auth-title">Monitoring history</h2>
        <details className="ui-page-note">
          <summary>History details</summary>
        {historyRows.length === 0 ? (
          <p className="auth-note">No stored monitoring investigations in this workspace.</p>
        ) : (
          <ul className="history-list">
            {historyRows.map((row) => (
              <li key={row.id} className="history-item">
                {isOpaqueId(row.investigation) && row.investigation !== 'WITHHELD — opaque reference only' ? (
                  <Link to={`/scan/${encodeURIComponent(row.investigation)}`} className="history-link">
                    {row.investigation}
                  </Link>
                ) : (
                  <span className="history-link">{row.investigation}</span>
                )}
                <span className="history-meta">
                  {row.entity} · {row.status} · {row.completed} · {row.findings}
                </span>
              </li>
            ))}
          </ul>
        )}
        </details>
      </section>

      <section className="auth-card" id="alert-inbox" aria-labelledby="monitoring-inbox-title">
        <h2 id="monitoring-inbox-title" className="auth-title">Alert inbox</h2>
        <p className="auth-lede">
          {inbox.newCount} new · {inbox.acknowledgedCount} acknowledged. Repeated events are shown once with an
          occurrence count.
        </p>
        <label className="auth-check">
          <input
            type="checkbox"
            checked={onlyNew}
            onChange={(event) => setOnlyNew(event.target.checked)}
          />
          <span>Show only new alerts</span>
        </label>
        <label className="quiet-note">
          Category{' '}
          <select
            value={alertKindFilter}
            onChange={(event) => setAlertKindFilter(event.target.value as typeof alertKindFilter)}
          >
            <option value="all">All categories</option>
            <option value="security">Security alerts</option>
            <option value="operational">Operational failures</option>
            <option value="unclassified">Unclassified events</option>
          </select>
        </label>
        {(alertKindFilter === 'all' || alertKindFilter === 'security') && (
        <AlertTable
          title="Security alerts"
          description="Security-relevant events on approved, in-scope entities. No similarity or score is a threat probability."
          rows={alertRows.filter((row) => row.kind === 'security')}
          activation={activation}
          pending={pending}
          onAcknowledge={acknowledge}
          canAcknowledge={canMutateMonitoring(alertContext)}
          onAlertToCase={(row) => void createCaseFromAlert(row)}
          caseLinks={caseLinks}
          investigationLabels={investigationLabels}
        />
        )}
        {(alertKindFilter === 'all' || alertKindFilter === 'operational') && (
        <AlertTable
          title="Operational failures"
          description="Scheduler, collection, provider, quota and other operational failures are shown separately from security alerts."
          rows={alertRows.filter((row) => row.kind === 'operational')}
          activation={activation}
          pending={pending}
          onAcknowledge={acknowledge}
          canAcknowledge={canMutateMonitoring(alertContext)}
          onAlertToCase={(row) => void createCaseFromAlert(row)}
          caseLinks={caseLinks}
          investigationLabels={investigationLabels}
        />
        )}
        {(alertKindFilter === 'all' || alertKindFilter === 'unclassified') && (
        <AlertTable
          title="Unclassified events"
          description="Events without an explicit category are withheld from both lists until their category is supplied."
          rows={alertRows.filter((row) => row.kind === 'unclassified')}
          activation={activation}
          pending={pending}
          onAcknowledge={acknowledge}
          canAcknowledge={canMutateMonitoring(alertContext)}
          onAlertToCase={(row) => void createCaseFromAlert(row)}
          caseLinks={caseLinks}
          investigationLabels={investigationLabels}
        />
        )}
      </section>
      </div>
    </AppLayout>
  );
}
