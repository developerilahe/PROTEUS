/**
 * Legacy `/dashboard` address: forward to the last scan of the *active*
 * organization only. Storage is a convenience, never an authorization proof;
 * the destination page re-fetches and the server re-authorizes the scan.
 */
import type { ReactNode } from 'react';

import { Redirect } from '../router.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { getLastScanId } from '../scanContext.ts';

export function DashboardRedirect(): ReactNode {
  const { activeOrganization, status } = useOrganizations();
  if (status === 'loading' || status === 'idle') {
    return (
      <div className="auth-loading" role="status" aria-live="polite">
        <span className="sr-only">Loading workspace…</span>
      </div>
    );
  }
  const last = getLastScanId(activeOrganization?.id ?? null);
  return <Redirect to={last ? `/scan/${encodeURIComponent(last)}` : '/history'} />;
}
