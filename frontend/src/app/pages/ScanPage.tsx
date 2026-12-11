/**
 * Workspace route: `/scan/{id}`.
 *
 * This is the canonical home of a scan. Because the id lives in the path, a
 * refresh, a shared link and the back button all reconstruct the same
 * workspace by re-reading the scan from the API instead of dropping the user
 * back on the launch form.
 */

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { apiFetch } from '../../api/client.ts';
import { fetchPreferences, type UserPreferences } from '../../api/preferences.ts';
import { useAuth } from '../auth/AuthProvider.tsx';
import { ProteusWorkbench } from '../../components/ProteusWorkbench.tsx';
import type { ScanProgressDto } from '../../types/proteus-api.ts';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { Link, navigate, useQueryParam } from '../router.tsx';
import {
  DEFAULT_SCAN_FILTER,
  DEFAULT_SCAN_VIEW,
  normalizeScanFilter,
  normalizeScanView,
} from '../scanViewState.ts';
import { clearOrganizationScanState } from '../scanContext.ts';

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

  const [workspaceStatus, setWorkspaceStatus] = useState<string | null>(null);
  // The scan's owning organization, confirmed by the server before UI renders.
  const [access, setAccess] = useState<{ scanId: string; organizationId: string } | null>(null);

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
      setWorkspaceStatus(null);
      return;
    }

    if (organizationStatus !== 'ready' || !organizationId) return;

    let cancelled = false;
    setAccess(null);
    setWorkspaceStatus('Confirming workspace access…');

    const headers: Record<string, string> = { 'X-Organization-Id': organizationId };

    // The workbench owns scan polling and result loading; this page only proves
    // the active organization owns the scan before mounting it, so a deep link
    // can never render another workspace's data under the wrong header.
    void (async () => {
      try {
        const statusRes = await apiFetch(
          `/api/scan/${encodeURIComponent(scanId)}/status`,
          { headers, credentials: 'include' }
        );
        if (cancelled) return;
        if (statusRes.status === 403 || statusRes.status === 404) {
          setWorkspaceStatus('This scan is not available in the selected workspace.');
          return;
        }
        if (!statusRes.ok) {
          setWorkspaceStatus('Could not confirm access to this scan.');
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
        setAccess({ scanId, organizationId });
        setWorkspaceStatus(null);
      } catch {
        if (!cancelled) setWorkspaceStatus('Could not confirm access to this scan.');
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [scanId, organizationId, organizationStatus, switchOrganization]);

  const scanReady = scanId === 'demo-example-com' ||
    (organizationStatus === 'ready' && access?.scanId === scanId && access.organizationId === organizationId);

  if (!scanReady) {
    return (
      <AppLayout context="Scan workspace">
        <div className="app-page app-page--narrow">
          <section className="auth-card" aria-label="Preparing scan workspace">
            <p className="auth-note" role="status">
              {workspaceStatus ?? (organizationStatus === 'error'
                ? 'Could not load your workspaces.'
                : organizationStatus === 'ready' && !organizationId
                  ? 'Select a workspace to open this scan.'
                  : 'Confirming workspace access…')}
            </p>
            <Link to="/dashboard">Back to dashboard</Link>
          </section>
        </div>
      </AppLayout>
    );
  }

  return (
    <AppLayout scanView={view}>
      <div className="scan-page">
        <ProteusWorkbench
          key={scanId}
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
            navigate(`/scan/${encodeURIComponent(nextId)}`)
          }
        />
      </div>
    </AppLayout>
  );
}
