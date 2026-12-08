/**
 * Workspace route: `/scan/{id}`.
 *
 * This is the canonical home of a scan. Because the id lives in the path, a
 * refresh, a shared link and the back button all reconstruct the same
 * workspace by re-reading the scan from the API instead of dropping the user
 * back on the launch form.
 */

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { ChevronDown, ChevronUp, Globe } from 'lucide-react';
import { apiFetch } from '../../api/client.ts';
import { normalizeScanResults } from '../../api/normalize.ts';
import { fetchPreferences, type UserPreferences } from '../../api/preferences.ts';
import { useAuth } from '../auth/AuthProvider.tsx';
import { D3ThreatMap } from '../../components/D3ThreatMap.tsx';
import { ProteusWorkbench } from '../../components/ProteusWorkbench.tsx';
import { SavedInvestigationReport } from '../../components/SavedInvestigationReport.tsx';
import { AIConversationPanel } from '../../components/AIConversationPanel.tsx';
import { DEMO_EXAMPLE_SCAN } from '../../data/demoExampleScan.ts';
import type {
  ScanProgressDto,
  ScanResultsApiDto,
  ScanResultsDto,
} from '../../types/proteus-api.ts';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { navigate, useQueryParam } from '../router.tsx';
import {
  DEFAULT_SCAN_FILTER,
  DEFAULT_SCAN_VIEW,
  normalizeScanFilter,
  normalizeScanView,
} from '../scanViewState.ts';
import { clearOrganizationScanState, setLastScanId } from '../scanContext.ts';

export function ScanPage({ scanId }: { scanId: string }): ReactNode {
  const { activeOrganization, status: organizationStatus, switchOrganization } = useOrganizations();
  const { user } = useAuth();
  const initialOrganization = useRef<string | null>(activeOrganization?.id ?? null);
  const organizationId = activeOrganization?.id ?? null;

  // CP6.2: server preferences supply defaults only when the URL has no explicit
  // view/filter. Preference failures never block a scan page.
  const [preferences, setPreferences] = useState<UserPreferences>({
    preferred_view: DEFAULT_SCAN_VIEW,
    preferred_filter: DEFAULT_SCAN_FILTER,
    launch_brand: '',
    launch_pass: 1,
    launch_online: false,
    launch_inspect: false,
  });
  useEffect(() => {
    if (!user) return;
    let active = true;
    fetchPreferences()
      .then((response) => {
        if (active && response.storage_available) setPreferences(response.preferences);
      })
      .catch(() => {
        // Offline/shared-without-migration: application defaults remain in use.
      });
    return () => {
      active = false;
    };
  }, [user?.id]);

  const defaultView = normalizeScanView(preferences.preferred_view);
  const defaultFilter = normalizeScanFilter(preferences.preferred_filter);

  // F-2: view/filter are URL state. Invalid values fall back safely; changes
  // push history so Back/Forward restores the previous view and filter.
  const [viewParam, setViewParam] = useQueryParam('view', defaultView, {
    history: 'push',
  });
  const [filterParam, setFilterParam] = useQueryParam('filter', defaultFilter, {
    history: 'push',
  });
  const view = normalizeScanView(viewParam);
  const filter = normalizeScanFilter(filterParam);

  const [mapExpanded, setMapExpanded] = useState<boolean>(true);
  const [scanResults, setScanResults] = useState<ScanResultsDto | null>(() =>
    scanId === 'demo-example-com' ? DEMO_EXAMPLE_SCAN : null
  );
  const [mapStatus, setMapStatus] = useState<string | null>(null);
  // The scan's owning organization, confirmed by the server before UI renders.
  const [authorizedOrg, setAuthorizedOrg] = useState<string | null>(null);

  useEffect(() => {
    const current = activeOrganization?.id ?? null;
    if (!initialOrganization.current) {
      initialOrganization.current = current;
      return;
    }
    if (current && current !== initialOrganization.current) {
      // Invalidate the previous workspace's convenience state; the new
      // organization's data is fetched only after server authorization.
      clearOrganizationScanState(initialOrganization.current);
      initialOrganization.current = current;
    }
  }, [activeOrganization?.id]);

  useEffect(() => {
    if (scanId === 'demo-example-com') {
      setScanResults(DEMO_EXAMPLE_SCAN);
      setMapStatus(null);
      return;
    }

    if (organizationStatus !== 'ready' || !organizationId) return;

    let cancelled = false;
    let pollTimer: number | null = null;
    setScanResults(null);
    setAuthorizedOrg(null);
    setMapStatus('Loading geographic threat distribution…');

    const headers: Record<string, string> = {};
    if (organizationId) headers['X-Organization-Id'] = organizationId;

    const loadResults = async () => {
      try {
        const statusRes = await apiFetch(
          `/api/scan/${encodeURIComponent(scanId)}/status`,
          { headers, credentials: 'include' }
        );
        if (cancelled) return;
        if (statusRes.status === 403 || statusRes.status === 404) {
          setScanResults(null);
          setMapStatus('This scan is not available in the selected workspace.');
          return;
        }
        if (!statusRes.ok) {
          setMapStatus('Geographic telemetry unavailable until scan results load.');
          return;
        }
        const statusPayload = (await statusRes.json()) as ScanProgressDto;
        if (cancelled) return;

        // The server reports the scan's owning organization. Align the active
        // workspace before rendering any results so no other workspace's data
        // can flash under the wrong organization header.
        if (statusPayload.organization_id && statusPayload.organization_id !== organizationId) {
          switchOrganization(statusPayload.organization_id);
          return;
        }
        setAuthorizedOrg(statusPayload.organization_id ?? organizationId);

        if (statusPayload.status === 'pending' || statusPayload.status === 'running') {
          setMapStatus(
            `Scan in progress (${statusPayload.progress_pct}%) — mapping infrastructure…`
          );
          pollTimer = window.setTimeout(() => {
            if (!cancelled) void loadResults();
          }, 900);
          return;
        }

        if (statusPayload.status === 'failed') {
          setMapStatus(statusPayload.error || 'Scan failed before mapping locations.');
          return;
        }

        const resultsRes = await apiFetch(
          `/api/scan/${encodeURIComponent(scanId)}/results`,
          { headers, credentials: 'include' }
        );
        if (cancelled) return;
        if (resultsRes.status === 403 || resultsRes.status === 404) {
          setScanResults(null);
          setMapStatus('This scan is not available in the selected workspace.');
          return;
        }
        if (!resultsRes.ok) {
          setMapStatus('Could not load geographic findings for this scan.');
          return;
        }
        const normalized = normalizeScanResults(
          (await resultsRes.json()) as ScanResultsApiDto
        );
        if (!cancelled) {
          setScanResults(normalized);
          setMapStatus(null);
          setLastScanId(scanId, organizationId);
        }
      } catch {
        if (!cancelled) {
          setMapStatus('Geographic threat map waiting on API connection.');
        }
      }
    };

    void loadResults();

    return () => {
      cancelled = true;
      if (pollTimer !== null) {
        window.clearTimeout(pollTimer);
      }
    };
  }, [scanId, organizationId, organizationStatus, switchOrganization]);

  const scanReady = scanId === 'demo-example-com' || authorizedOrg === organizationId;
  const geoPoints = scanResults?.geo ?? [];
  const totalMappedDomains = geoPoints.reduce((sum, g) => sum + g.count, 0);

  if (!scanReady) {
    return (
      <AppLayout context="Scan workspace">
        <section className="auth-card" aria-label="Preparing scan workspace">
          <p className="auth-note" role="status">
            {mapStatus ?? 'Confirming workspace access…'}
          </p>
        </section>
      </AppLayout>
    );
  }

  return (
    <AppLayout context={scanResults?.brand ? `Scan · ${scanResults.brand}` : 'Scan workspace'}>
      {organizationId && authorizedOrg === organizationId && (
        <>
          <SavedInvestigationReport
            key={`${organizationId}:${scanId}`}
            organizationId={organizationId}
            investigationId={scanId}
          />
          <AIConversationPanel
            key={`${organizationId}:${scanId}:chat`}
            organizationId={organizationId}
            investigationId={scanId}
            contextSource="investigation"
          />
        </>
      )}
      <section className="scan-threat-map-panel" aria-label="Geographic Threat Map">
        <div className="scan-threat-map-bar">
          <div className="scan-threat-map-heading">
            <span className="scan-threat-map-kicker">
              <Globe size={12} aria-hidden="true" />
              Threat Map
            </span>
            <span className="scan-threat-map-summary">
              {geoPoints.length} {geoPoints.length === 1 ? 'country' : 'countries'} ·{' '}
              {totalMappedDomains} mapped {totalMappedDomains === 1 ? 'domain' : 'domains'}
            </span>
          </div>
          <button
            type="button"
            className="scan-threat-map-toggle"
            aria-expanded={mapExpanded}
            onClick={() => setMapExpanded((prev) => !prev)}
          >
            <span>{mapExpanded ? 'Hide Threat Map' : 'Show Threat Map'}</span>
            {mapExpanded ? (
              <ChevronUp size={14} aria-hidden="true" />
            ) : (
              <ChevronDown size={14} aria-hidden="true" />
            )}
          </button>
        </div>

        {mapExpanded && (
          <D3ThreatMap
            geo={geoPoints}
            findings={scanResults?.findings ?? []}
            statusMessage={mapStatus}
          />
        )}
      </section>

      <ProteusWorkbench
        initialScanId={scanId}
        view={view}
        filter={filter}
        onViewChange={setViewParam}
        onFilterChange={setFilterParam}
        launchPrefs={{
          brand: preferences.launch_brand,
          pass: preferences.launch_pass,
          online: preferences.launch_online,
          inspect: preferences.launch_inspect,
        }}
        onScanStart={(nextId) =>
          navigate(`/scan/${encodeURIComponent(nextId)}`, { replace: true })
        }
        onExitDashboard={() => navigate('/')}
        onBackTo3D={() => navigate('/how-it-works')}
      />
    </AppLayout>
  );
}
