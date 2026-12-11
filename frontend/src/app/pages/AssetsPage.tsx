/**
 * Protected Assets workspace (UIX-04).
 *
 * Aggregates existing canonical records only — no second registry:
 *   - Protected domains (domain-ownership API, per organization)
 *   - Monitoring watch entities (monitoring overview)
 *   - Investigations (scans by brand), cases and alerts matched by
 *     domain/entity where the records carry them.
 *
 * Protected assets (domains you own/are authorized for) are visually and
 * semantically distinct from suspicious candidate domains discovered during
 * investigations; candidates never appear here.
 */

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { ArrowRight } from 'lucide-react';
import { fetchDomains, type ProtectedDomain } from '../../api/organizations.ts';
import { apiFetch } from '../../api/client.ts';
import { CASE_ENDPOINTS, caseId } from '../../lib/cases.ts';
import {
  MONITORING_ENDPOINTS,
  dedupeMonitoringAlerts,
  formatMonitoringActivation,
  monitoredEntities,
  monitoringActivation,
  monitoringAlerts,
  watchedEntityState,
  formatWatchedEntityState,
} from '../../lib/presentation.ts';
import type {
  MonitoringAlertsEnvelopeDto,
  MonitoringEnvelopeDto,
  ScanHistoryResponseDto,
  WatchedEntityDto,
} from '../../types/proteus-api.ts';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { Link, useQueryParam } from '../router.tsx';
import { PageHeader, Section, StatusChip } from '../ui/primitives.tsx';
import { EmptyState, ErrorState, LoadingSkeleton } from '../ui/states.tsx';

interface Asset {
  key: string;
  name: string;
  protectedDomain?: ProtectedDomain;
  watch?: WatchedEntityDto;
}

interface ScanLike {
  scan_id: string;
  brand: string;
  status: string;
  findings_count: number;
  created_at: string;
}

const normalize = (value: string): string => value.trim().toLowerCase().replace(/\.$/, '');

export function AssetsPage(): ReactNode {
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;
  const [assetParam, setAssetParam] = useQueryParam('asset', '');
  const [domains, setDomains] = useState<ProtectedDomain[]>([]);
  const [watches, setWatches] = useState<WatchedEntityDto[]>([]);
  const [activation, setActivation] = useState<'ENABLED' | 'DISABLED' | 'PAUSED' | 'UNAVAILABLE'>('UNAVAILABLE');
  const [activationLabel, setActivationLabel] = useState<string | null>(null);
  const [scans, setScans] = useState<ScanLike[]>([]);
  const [scansTruncated, setScansTruncated] = useState(false);
  const [cases, setCases] = useState<Array<{ id: string; names: string[] }>>([]);
  const [alertCounts, setAlertCounts] = useState<Record<string, number>>({});
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (!organizationId) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setFailed(false);
    (async () => {
      const headers = { 'X-Organization-Id': organizationId, Accept: 'application/json' };
      const [domainsResult, overviewResult, scansResult, casesResult, alertsResult] =
        await Promise.allSettled([
          fetchDomains(organizationId),
          apiFetch(MONITORING_ENDPOINTS.overview, { headers, credentials: 'include' }).then(
            async (r) => (r.ok ? ((await r.json()) as MonitoringEnvelopeDto) : Promise.reject(new Error(String(r.status))))
          ),
          apiFetch('/api/scans?limit=100&offset=0', { headers, credentials: 'include' }).then(
            async (r) => (r.ok ? ((await r.json()) as ScanHistoryResponseDto) : Promise.reject(new Error(String(r.status))))
          ),
          apiFetch(`${CASE_ENDPOINTS.list}?limit=100`, { headers, credentials: 'include' }).then(
            async (r) => (r.ok ? await r.json() : Promise.reject(new Error(String(r.status))))
          ),
          apiFetch(MONITORING_ENDPOINTS.alerts, { headers, credentials: 'include' }).then(
            async (r) => (r.ok ? ((await r.json()) as MonitoringAlertsEnvelopeDto) : Promise.reject(new Error(String(r.status))))
          ),
        ]);
      if (cancelled) return;
      setLoading(false);
      if (domainsResult.status === 'rejected') {
        setFailed(true);
        return;
      }
      setDomains(domainsResult.value);
      if (overviewResult.status === 'fulfilled') {
        const overview = overviewResult.value;
        setWatches(monitoredEntities(overview));
        const act = monitoringActivation(overview);
        setActivation(act);
        setActivationLabel(formatMonitoringActivation(act, overview.activation?.reason ?? overview.reason));
      }
      if (scansResult.status === 'fulfilled') {
        setScansTruncated(scansResult.value.next_offset != null);
        setScans(scansResult.value.items.map((i) => ({ scan_id: i.scan_id, brand: i.brand, status: i.status, findings_count: i.findings_count, created_at: i.created_at })));
      }
      if (casesResult.status === 'fulfilled') {
        const payload = casesResult.value as { cases?: Array<Record<string, unknown>>; items?: Array<Record<string, unknown>> } | unknown[];
        const rows = (Array.isArray(payload) ? payload : payload.cases ?? payload.items ?? []) as Array<Record<string, unknown>>;
        setCases(rows.map((row) => ({
          id: caseId(row as never),
          names: [
            typeof row.domain === 'string' ? row.domain : '',
            typeof row.entity === 'string' ? row.entity : '',
            ...((row.entities as Array<{ entity?: string }> | undefined) ?? []).map((e) => e.entity ?? ''),
          ].filter(Boolean),
        })));
      }
      if (alertsResult.status === 'fulfilled') {
        const counts: Record<string, number> = {};
        for (const row of dedupeMonitoringAlerts(monitoringAlerts(null, alertsResult.value))) {
          const key = normalize(row.entity);
          if (key) counts[key] = (counts[key] ?? 0) + 1;
        }
        setAlertCounts(counts);
      }
    })();
    return () => { cancelled = true; };
  }, [organizationId, attempt]);

  const assets = useMemo<Asset[]>(() => {
    const byKey = new Map<string, Asset>();
    for (const domain of domains) {
      const name = domain.normalized_domain || domain.domain;
      byKey.set(normalize(name), { key: normalize(name), name, protectedDomain: domain });
    }
    for (const watch of watches) {
      const name = watch.entity || watch.brand || '';
      if (!name) continue;
      const key = normalize(name);
      const existing = byKey.get(key);
      if (existing) existing.watch = watch;
      else byKey.set(key, { key, name, watch });
    }
    return [...byKey.values()].sort((a, b) => a.name.localeCompare(b.name));
  }, [domains, watches]);

  const selected = assetParam ? assets.find((asset) => asset.key === normalize(assetParam)) ?? null : null;

  const scansFor = (name: string) =>
    scans.filter((scan) => normalize(scan.brand) === normalize(name));
  const casesFor = (name: string) =>
    cases.filter((entry) => entry.names.some((n) => normalize(n) === normalize(name)));

  if (loading) {
    return (
      <AppLayout context="Assets">
        <div className="app-page">
          <PageHeader title="Assets" description="Protected domains and monitored entities for the active organization." />
          <LoadingSkeleton label="Loading assets" lines={4} />
        </div>
      </AppLayout>
    );
  }

  return (
    <AppLayout context="Assets">
      <div className="app-page">
        <PageHeader
          title="Assets"
          description="Protected domains and monitored entities for the active organization. Suspicious candidate domains from investigations are not assets."
          note="An asset is a domain this organization protects or monitors. Candidate lookalike domains discovered during investigations are not listed here; they appear only inside investigations."
        />

        {failed ? (
          <ErrorState
            title="Assets unavailable"
            description="Protected domains could not be read for this organization."
            onRetry={() => setAttempt((value) => value + 1)}
          />
        ) : assets.length === 0 ? (
          <EmptyState
            kind="no-records"
            title="No protected assets yet"
            description="Register and verify a protected domain, or add a monitored entity, and it will appear here."
            detail="Protected domains are managed under Organization → Protected assets (domain verification). Monitored entities come from the monitoring watchlist."
            action={<Link to="/organizations" className="btn-inline-action">Open organization settings</Link>}
          />
        ) : (
          <>
            <Section title="Protected assets" description={`${assets.length} asset(s)${activationLabel ? ` · Monitoring: ${activationLabel}` : ''}${scansTruncated ? ' · Investigation counts cover the first 100 saved scans' : ''}`}>
              <div className="table-scroll">
                <table className="app-table">
                  <thead>
                    <tr>
                      <th scope="col">Asset</th>
                      <th scope="col">Ownership</th>
                      <th scope="col">Monitoring</th>
                      <th scope="col">Investigations</th>
                      <th scope="col">Findings (recorded)</th>
                      <th scope="col">Cases</th>
                      <th scope="col">Alerts</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assets.map((asset) => {
                      const assetScans = scansFor(asset.name);
                      const assetCases = casesFor(asset.name);
                      return (
                        <tr key={asset.key}>
                          <td>
                            <button
                              type="button"
                              className="btn-inline-action"
                              onClick={() => setAssetParam(asset.key)}
                              aria-current={selected?.key === asset.key ? 'true' : undefined}
                            >
                              {asset.name}
                            </button>
                          </td>
                          <td>
                            {asset.protectedDomain ? (
                              <StatusChip tone={asset.protectedDomain.verification_status.startsWith('VERIFIED') ? 'success' : 'warning'}>
                                {asset.protectedDomain.verification_status}
                              </StatusChip>
                            ) : (
                              <StatusChip tone="muted">Not registered</StatusChip>
                            )}
                          </td>
                          <td>
                            {asset.watch
                              ? formatWatchedEntityState(watchedEntityState(asset.watch, activation), activation)
                              : 'Not monitored'}
                          </td>
                          <td>{assetScans.length}</td>
                          <td>{assetScans.reduce((sum, s) => sum + (s.findings_count ?? 0), 0)}</td>
                          <td>{assetCases.length}</td>
                          <td>{alertCounts[asset.key] ?? 0}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Section>

            {selected && (
              <Section title={selected.name}>
                <div className="dash-grid">
                  <div>
                    <h3 className="ui-section-title">Ownership &amp; verification</h3>
                    {selected.protectedDomain ? (
                      <dl className="dash-facts">
                        <div><dt>Status</dt><dd>{selected.protectedDomain.verification_status}</dd></div>
                        <div><dt>Scope</dt><dd>{selected.protectedDomain.scope}</dd></div>
                        <div><dt>Method</dt><dd>{selected.protectedDomain.verification_method ?? 'Not recorded'}</dd></div>
                        <div><dt>Verified at</dt><dd>{selected.protectedDomain.verified_at ?? 'Not verified'}</dd></div>
                        <div><dt>Last checked</dt><dd>{selected.protectedDomain.last_checked_at ?? 'Not recorded'}</dd></div>
                      </dl>
                    ) : (
                      <p className="quiet-note">Not registered as a protected domain. Register and verify ownership under Organization → Protected assets before treating it as an owned asset.</p>
                    )}
                  </div>
                  <div>
                    <h3 className="ui-section-title">Monitoring</h3>
                    {selected.watch ? (
                      <dl className="dash-facts">
                        <div><dt>State</dt><dd>{formatWatchedEntityState(watchedEntityState(selected.watch, activation), activation)}</dd></div>
                        <div><dt>Last investigation</dt><dd>{selected.watch.last_investigation_at ?? 'Not recorded'}</dd></div>
                        <div><dt>Next investigation</dt><dd>{selected.watch.next_investigation_at ?? 'Not scheduled'}</dd></div>
                        <div><dt>Reference profile</dt><dd>{selected.watch.reference_profile_id ?? 'Not configured'}</dd></div>
                      </dl>
                    ) : (
                      <p className="quiet-note">Not on the monitoring watchlist.</p>
                    )}
                  </div>
                </div>

                <h3 className="ui-section-title" style={{ marginTop: 16 }}>Investigations</h3>
                {scansFor(selected.name).length === 0 ? (
                  <p className="quiet-note">No investigations recorded for this asset.</p>
                ) : (
                  <ul className="dash-list">
                    {scansFor(selected.name).map((scan) => (
                      <li key={scan.scan_id}>
                        <Link to={`/scan/${encodeURIComponent(scan.scan_id)}`} className="dash-list-link">
                          <span className="dash-list-domain">{scan.brand}</span>
                          <span className="dash-list-meta">{scan.created_at.slice(0, 10)} · {scan.findings_count} finding(s) · {scan.status}</span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}

                <h3 className="ui-section-title" style={{ marginTop: 16 }}>Cases &amp; alerts</h3>
                {casesFor(selected.name).length === 0 && (alertCounts[selected.key] ?? 0) === 0 ? (
                  <p className="quiet-note">No linked cases or alerts for this asset.</p>
                ) : (
                  <ul className="dash-list">
                    {casesFor(selected.name).map((entry) => (
                      <li key={entry.id}>
                        <Link to={`/cases?case=${encodeURIComponent(entry.id)}`} className="dash-list-link">
                          <span className="dash-list-domain">Case {entry.id.slice(0, 8)}…</span>
                        </Link>
                      </li>
                    ))}
                    {(alertCounts[selected.key] ?? 0) > 0 && (
                      <li>
                        <Link to="/monitoring#alert-inbox" className="dash-list-link">
                          <span className="dash-list-domain">{alertCounts[selected.key]} alert(s)</span>
                          <ArrowRight size={15} aria-hidden="true" />
                        </Link>
                      </li>
                    )}
                  </ul>
                )}

                <div className="dash-actions-row">
                  <Link to={`/dashboard?brand=${encodeURIComponent(selected.name)}`} className="btn-inline-action">
                    Start investigation
                  </Link>
                  <Link to="/monitoring" className="btn-inline-action">View monitoring</Link>
                  <Link to="/reports" className="btn-inline-action">View reports</Link>
                  <Link to="/organizations" className="btn-inline-action">Domain verification</Link>
                </div>
              </Section>
            )}
          </>
        )}
      </div>
    </AppLayout>
  );
}
