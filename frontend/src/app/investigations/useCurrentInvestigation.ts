/**
 * The one "current investigation" the workspace is working on.
 *
 * Resolution order:
 *   1. the scan id in the route (`/scan/:id`) - authoritative;
 *   2. otherwise the last scan opened in the active organization
 *      (sessionStorage convenience, never an authorization proof).
 *
 * Consumers (dossier, AI chat, dashboard) share this so context does not
 * silently diverge between pages. Every scan read is still re-authorized by
 * the server.
 */
import { useLocation } from '../router.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { getLastScanId } from '../scanContext.ts';

export type InvestigationSource = 'route' | 'recent';

export interface CurrentInvestigation {
  scanId: string | null;
  source: InvestigationSource | null;
  organizationId: string | null;
}

const SCAN_PATH = /^\/scan\/([0-9a-fA-F-]{36})(?:\/|$)/;

export function scanIdFromPath(pathname: string): string | null {
  const match = pathname.match(SCAN_PATH);
  return match ? match[1] : null;
}

export function useCurrentInvestigation(): CurrentInvestigation {
  const { pathname } = useLocation();
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;

  const routeScanId = scanIdFromPath(pathname);
  if (routeScanId) {
    return { scanId: routeScanId, source: 'route', organizationId };
  }
  const recentScanId = getLastScanId(organizationId);
  if (recentScanId) {
    return { scanId: recentScanId, source: 'recent', organizationId };
  }
  return { scanId: null, source: null, organizationId };
}
