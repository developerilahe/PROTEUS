/**
 * Overview (UIX-03): intelligence dashboard over existing organization-scoped
 * endpoints only — scans, monitoring overview/alerts, cases, reports.
 * Every number derives from a live readback; a failed read renders an
 * explicit unavailable state, never a fabricated zero.
 */

import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { ArrowRight, Globe2 } from 'lucide-react';

import { readCsrfToken } from '../../api/auth.ts';
import { apiFetch } from '../../api/client.ts';
import { buildScanRequest, normalizeScanResults } from '../../api/normalize.ts';
import { CASE_ENDPOINTS, caseStatus } from '../../lib/cases.ts';
import {
  MONITORING_ENDPOINTS,
  buildAlertInbox,
  formatMonitoringActivation,
  monitoredEntities,
  monitoringActivation,
  monitoringAlerts,
} from '../../lib/presentation.ts';
import type {
  FindingDto,
  MonitoringAlertsEnvelopeDto,
  MonitoringEnvelopeDto,
  ScanHistoryResponseDto,
  ScanResultsApiDto,
  ScanStatus,
} from '../../types/proteus-api.ts';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { Link, navigate, useQueryParam } from '../router.tsx';
import { PageHeader, Section, StatusBanner, StatusChip } from '../ui/primitives.tsx';
import { EmptyState, ErrorState, LoadingSkeleton } from '../ui/states.tsx';

const SCAN_STATUS: Record<ScanStatus, string> = {
  pending: 'Queued',
  running: 'Running',
  complete: 'Complete',
  failed: 'Failed',
};

type LoadState<T> =
  | { status: 'loading' }
  | { status: 'ready'; data: T }
  | { status: 'unavailable' };

const LOADING: LoadState<never> = { status: 'loading' };

export function DashboardPage(): ReactNode {
  const { activeOrganization, status } = useOrganizations();

  return (
    <AppLayout>
      <div className="app-page scan-dashboard">
        <PageHeader
          title="Overview"
          description={activeOrganization ? activeOrganization.name : undefined}
        />
        {status === 'ready' && activeOrganization ? (
          <DashboardBody key={activeOrganization.id} organizationId={activeOrganization.id} />
        ) : status === 'ready' ? (
          <p>Select a workspace in <Link to="/organizations">Organizations</Link> to start a scan.</p>
        ) : status === 'error' ? (
          <ErrorState title="Could not load your workspaces" />
        ) : (
          <LoadingSkeleton label="Loading your workspace" lines={3} />
        )}
      </div>
    </AppLayout>
  );
}

function orgHeaders(organizationId: string): Record<string, string> {
  return { 'X-Organization-Id': organizationId, Accept: 'application/json' };
}

async function fetchJson<T>(organizationId: string, path: string): Promise<T> {
  const response = await apiFetch(path, {
    headers: orgHeaders(organizationId),
    credentials: 'include',
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return (await response.json()) as T;
}

interface AttentionData {
  openCases: number;
  newAlerts: number;
  monitoredEntities: number;
  monitoringLabel: string;
}

function tierRank(tier: string | undefined): number {
  switch ((tier ?? '').toUpperCase()) {
    case 'CRITICAL': return 0;
    case 'HIGH': return 1;
    case 'WATCH': return 2;
    default: return 3;
  }
}

function DashboardBody({ organizationId }: { organizationId: string }): ReactNode {
  const [prefillBrand] = useQueryParam('brand', '');
  const [items, setItems] = useState<ScanHistoryResponseDto['items']>([]);
  const [scansState, setScansState] = useState<LoadState<ScanHistoryResponseDto['items']>>(LOADING);
  const [scansTruncated, setScansTruncated] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [brand, setBrand] = useState(prefillBrand);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [attention, setAttention] = useState<LoadState<AttentionData>>(LOADING);
  const [priority, setPriority] = useState<LoadState<Array<{ scanId: string; brand: string; finding: FindingDto }>>>(LOADING);
  const [reports, setReports] = useState<LoadState<Array<{ report_id: string; title: string; status: string; investigation_id: string }>>>(LOADING);
  const [casesTruncated, setCasesTruncated] = useState(false);

  // Scans (recent investigations + activity + brand map for reports).
  useEffect(() => {
    const controller = new AbortController();
    setScansState(LOADING);
    apiFetch('/api/scans?limit=100&offset=0', {
      headers: orgHeaders(organizationId),
      credentials: 'include',
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return (await response.json()) as ScanHistoryResponseDto;
      })
      .then((data) => {
        if (controller.signal.aborted) return;
        setItems(data.items);
        setScansTruncated(data.next_offset != null);
        setScansState({ status: 'ready', data: data.items });
      })
      .catch(() => {
        if (!controller.signal.aborted) setScansState({ status: 'unavailable' });
      });
    return () => controller.abort();
  }, [organizationId, attempt]);

  // Attention strip: cases + monitoring overview + alert inbox (independent).
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const [casesResult, overviewResult, alertsResult] = await Promise.allSettled([
        fetchJson<unknown>(organizationId, `${CASE_ENDPOINTS.list}?limit=100`),
        fetchJson<MonitoringEnvelopeDto>(organizationId, MONITORING_ENDPOINTS.overview),
        fetchJson<MonitoringAlertsEnvelopeDto>(organizationId, MONITORING_ENDPOINTS.alerts),
      ]);
      if (cancelled) return;
      if (casesResult.status === 'rejected' || overviewResult.status === 'rejected') {
        setAttention({ status: 'unavailable' });
        return;
      }
      const payload = casesResult.value as { cases?: unknown[]; items?: unknown[]; next_offset?: number | null } | unknown[];
      const caseRows = (Array.isArray(payload) ? payload : payload.cases ?? payload.items ?? []) as Array<Record<string, unknown>>;
      setCasesTruncated(!Array.isArray(payload) && payload.next_offset != null);
      const overview = overviewResult.value;
      const alertsEnv = alertsResult.status === 'fulfilled' ? alertsResult.value : null;
      const inbox = buildAlertInbox(monitoringAlerts(overview, alertsEnv));
      setAttention({
        status: 'ready',
        data: {
          openCases: caseRows.filter((row) => !/CLOSED|RESOLVED/i.test(caseStatus(row as never))).length,
          newAlerts: inbox.newCount,
          monitoredEntities: monitoredEntities(overview).length,
          monitoringLabel: formatMonitoringActivation(
            monitoringActivation(overview),
            overview.activation?.reason ?? overview.reason
          ),
        },
      });
    })();
    return () => { cancelled = true; };
  }, [organizationId, attempt]);

  // Recent reports (newest first from the API).
  useEffect(() => {
    let cancelled = false;
    fetchJson<Array<{ report_id: string; title: string; status: string; investigation_id: string }>>(
      organizationId,
      '/api/reports'
    )
      .then((data) => {
        if (!cancelled) setReports({ status: 'ready', data: Array.isArray(data) ? data.slice(0, 5) : [] });
      })
      .catch(() => {
        if (!cancelled) setReports({ status: 'unavailable' });
      });
    return () => { cancelled = true; };
  }, [organizationId, attempt]);

  // Priority findings from the most recent completed investigation.
  const latestComplete = useMemo(
    () => items.find((item) => item.status === 'complete') ?? null,
    [items]
  );
  useEffect(() => {
    if (!latestComplete) {
      setPriority({ status: scansState.status === 'ready' ? 'ready' : scansState.status, data: [] } as LoadState<never>);
      return;
    }
    let cancelled = false;
    setPriority(LOADING);
    fetchJson<ScanResultsApiDto>(
      organizationId,
      `/api/scan/${encodeURIComponent(latestComplete.scan_id)}/results`
    )
      .then((raw) => {
        if (cancelled) return;
        const results = normalizeScanResults(raw);
        const findings = [...(results.findings ?? [])]
          .sort((a, b) => tierRank(a.tier) - tierRank(b.tier) || (b.score ?? 0) - (a.score ?? 0))
          .slice(0, 5)
          .map((finding) => ({ scanId: latestComplete.scan_id, brand: latestComplete.brand, finding }));
        setPriority({ status: 'ready', data: findings });
      })
      .catch(() => {
        if (!cancelled) setPriority({ status: 'unavailable' });
      });
    return () => { cancelled = true; };
    // scansState.status gates the empty case; items identity drives refetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [organizationId, latestComplete?.scan_id]);

  const activity = useMemo(() => {
    const byDay = new Map<string, number>();
    for (const item of items) {
      const day = item.created_at.slice(0, 10);
      byDay.set(day, (byDay.get(day) ?? 0) + 1);
    }
    const days: Array<{ day: string; count: number }> = [];
    const today = new Date();
    for (let offset = 13; offset >= 0; offset -= 1) {
      const date = new Date(today);
      date.setUTCDate(today.getUTCDate() - offset);
      const key = date.toISOString().slice(0, 10);
      days.push({ day: key, count: byDay.get(key) ?? 0 });
    }
    return days;
  }, [items]);

  async function handleStart(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const target = brand.trim();
    if (!target || starting) return;
    setStarting(true);
    setStartError(null);
    try {
      const response = await apiFetch('/api/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Organization-Id': organizationId,
          'X-CSRF-Token': readCsrfToken() || '',
        },
        credentials: 'include',
        body: JSON.stringify(buildScanRequest(target, 1, true, false)),
      });
      if (!response.ok) throw new Error('Could not start scan');
      const data = (await response.json()) as { scan_id: string };
      navigate(`/scan/${encodeURIComponent(data.scan_id)}`);
    } catch {
      setStartError('Could not start the scan. Check the domain and try again.');
      setStarting(false);
    }
  }

  const attentionTone = (value: LoadState<AttentionData>): ReactNode => {
    if (value.status === 'loading') return '…';
    if (value.status === 'unavailable') return 'Unavailable';
    return null;
  };

  return (
    <>
      <div className="dash-stats" aria-label="Attention summary">
        <Link to="/cases" className="dash-stat">
          <span className="dash-stat-label">Open cases</span>
          <span className="dash-stat-value">
            {attention.status === 'ready' ? attention.data.openCases : attentionTone(attention)}
          </span>
        </Link>
        <Link to="/monitoring#alert-inbox" className="dash-stat">
          <span className="dash-stat-label">Unread alerts</span>
          <span className="dash-stat-value">
            {attention.status === 'ready' ? attention.data.newAlerts : attentionTone(attention)}
          </span>
        </Link>
        <Link to="/monitoring" className="dash-stat">
          <span className="dash-stat-label">Monitored entities</span>
          <span className="dash-stat-value">
            {attention.status === 'ready' ? attention.data.monitoredEntities : attentionTone(attention)}
          </span>
        </Link>
        <Link to="/monitoring" className="dash-stat">
          <span className="dash-stat-label">Monitoring</span>
          <span className="dash-stat-value dash-stat-value--small">
            {attention.status === 'ready' ? attention.data.monitoringLabel : attentionTone(attention)}
          </span>
        </Link>
      </div>
      {casesTruncated && (
        <p className="quiet-note">Open-case count covers the first 100 cases; older cases are not included.</p>
      )}

      <Section title="New scan" description="Find lookalike domains for a brand you protect.">
        <form onSubmit={handleStart}>
          <label htmlFor="dashboard-target">Target domain</label>
          <div className="scan-dashboard-form-row">
            <input
              id="dashboard-target"
              type="text"
              value={brand}
              onChange={(event) => setBrand(event.target.value)}
              placeholder="example.com"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              disabled={starting}
              required
            />
            <button type="submit" className="auth-submit" disabled={!brand.trim() || starting}>
              {starting ? 'Starting…' : 'Start scan'} <ArrowRight size={17} aria-hidden="true" />
            </button>
          </div>
          {startError && <StatusBanner tone="danger">{startError}</StatusBanner>}
        </form>
      </Section>

      <div className="dash-grid">
        <Section title="Priority findings">
          {priority.status === 'loading' ? (
            <LoadingSkeleton label="Loading priority findings" lines={3} />
          ) : priority.status === 'unavailable' ? (
            <EmptyState
              kind="unavailable"
              title="Priority findings unavailable"
              description="The latest investigation could not be read. Open Investigations to review findings directly."
              action={<Link to="/history" className="btn-inline-action">Open investigations</Link>}
            />
          ) : priority.data.length === 0 ? (
            <EmptyState
              kind="no-records"
              title="No completed investigations yet"
              description="Priority findings appear here after a scan completes."
            />
          ) : (
            <ul className="dash-list">
              {priority.data.map(({ scanId, finding }, index) => (
                <li key={`${scanId}-${index}`}>
                  <Link to={`/scan/${encodeURIComponent(scanId)}`} className="dash-list-link">
                    <span className="dash-list-domain">{finding.domain}</span>
                    <StatusChip tone={finding.tier === 'CRITICAL' || finding.tier === 'HIGH' ? 'warning' : 'neutral'}>
                      {finding.tier}
                    </StatusChip>
                    <span className="dash-list-meta">
                      Score {finding.score ?? '—'} · {(finding.evidence_observations?.length ?? 0) > 0 ? 'Evidence recorded' : 'No evidence recorded'}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Section>

        <Section title="Investigation activity">
          {scansState.status === 'loading' ? (
            <LoadingSkeleton label="Loading investigation activity" lines={3} />
          ) : scansState.status === 'unavailable' ? (
            <EmptyState kind="unavailable" title="Activity unavailable" description="Saved investigations could not be read." />
          ) : items.length === 0 ? (
            <EmptyState kind="no-records" title="No investigations yet" description="Activity appears here once investigations are saved for this organization." />
          ) : (
            <>
              <div className="dash-bars" role="img" aria-label={`Investigations per day for the last 14 days, ${items.length} saved in total`}>
                {activity.map(({ day, count }) => (
                  <span
                    key={day}
                    className="dash-bar"
                    title={`${day}: ${count} investigation(s)`}
                    style={{ height: `${count === 0 ? 4 : Math.max(12, (count / Math.max(1, ...activity.map((d) => d.count))) * 72)}px` }}
                  />
                ))}
              </div>
              <p className="quiet-note">
                Investigations per day · last 14 days (scan start times).{' '}
                {scansTruncated
                  ? 'Based on the first 100 saved investigations — older history is not included in these counts.'
                  : `${items.length} saved investigation(s) in scope.`}
              </p>
            </>
          )}
        </Section>
      </div>

      <div className="dash-grid">
        <Section
          title="Recent investigations"
          actions={<Link to="/history">View scan history <ArrowRight size={15} aria-hidden="true" /></Link>}
        >
          <div className="scan-dashboard-recent">
            {scansState.status === 'unavailable' && (
              <ErrorState title="Could not load recent scans" onRetry={() => setAttempt((value) => value + 1)} />
            )}
            {scansState.status === 'loading' && <LoadingSkeleton label="Loading recent scans" lines={2} />}
            {scansState.status === 'ready' && items.length === 0 && (
              <EmptyState kind="no-records" title="No scans yet" description="Your scans will appear here after you start one." />
            )}
            {scansState.status === 'ready' && items.length > 0 && (
              <ul>
                {items.slice(0, 5).map((item) => {
                  const date = new Date(item.created_at);
                  return (
                    <li key={item.scan_id}>
                      <Link to={`/scan/${encodeURIComponent(item.scan_id)}`} className="scan-dashboard-result">
                        <Globe2 size={18} className="scan-dashboard-result-icon" aria-hidden="true" />
                        <span className="scan-dashboard-result-domain">
                          <strong>{item.brand}</strong>
                          <time dateTime={item.created_at}>{date.toLocaleDateString(undefined, { dateStyle: 'medium' })}</time>
                        </span>
                        <span className="scan-dashboard-result-count">{item.findings_count} {item.findings_count === 1 ? 'finding' : 'findings'}</span>
                        <span className="scan-dashboard-status" data-status={item.status}>{SCAN_STATUS[item.status] ?? item.status}</span>
                        <ArrowRight size={16} aria-hidden="true" />
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </Section>

        <Section
          title="Recent reports"
          actions={<Link to="/reports">View all reports <ArrowRight size={15} aria-hidden="true" /></Link>}
        >
          {reports.status === 'loading' ? (
            <LoadingSkeleton label="Loading recent reports" lines={2} />
          ) : reports.status === 'unavailable' ? (
            <EmptyState kind="unavailable" title="Reports unavailable" description="The report list could not be read." />
          ) : reports.data.length === 0 ? (
            <EmptyState kind="no-records" title="No reports yet" description="Reports created from investigations appear here." />
          ) : (
            <ul className="dash-list">
              {reports.data.map((report) => {
                const brandForReport = items.find((item) => item.scan_id === report.investigation_id)?.brand;
                return (
                  <li key={report.report_id}>
                    <Link to={`/scan/${encodeURIComponent(report.investigation_id)}?view=view-report`} className="dash-list-link">
                      <span className="dash-list-domain">{brandForReport ?? report.title}</span>
                      <StatusChip tone={report.status === 'draft' ? 'warning' : 'neutral'}>{report.status}</StatusChip>
                    </Link>
                  </li>
                );
              })}
            </ul>
          )}
        </Section>
      </div>
    </>
  );
}
