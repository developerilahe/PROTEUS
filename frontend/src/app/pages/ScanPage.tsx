/**
 * Workspace route: `/scan/{id}`.
 *
 * This is the canonical home of a scan. Because the id lives in the path, a
 * refresh, a shared link and the back button all reconstruct the same
 * workspace by re-reading the scan from the API instead of dropping the user
 * back on the launch form.
 */

import { useEffect, useRef, type ReactNode } from 'react';
import { ProteusWorkbench } from '../../components/ProteusWorkbench.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { navigate } from '../router.tsx';

export function ScanPage({ scanId }: { scanId: string }): ReactNode {
  const { activeOrganization } = useOrganizations();
  const initialOrganization = useRef<string | null>(activeOrganization?.id ?? null);

  useEffect(() => {
    const current = activeOrganization?.id ?? null;
    if (!initialOrganization.current) {
      initialOrganization.current = current;
      return;
    }
    if (current && current !== initialOrganization.current) {
      // A scan belongs to one organization. Leave the workspace rather than
      // showing the previous organization's data under a new selection.
      navigate('/', { replace: true });
    }
  }, [activeOrganization?.id]);

  return (
    <AppLayout context="Scan workspace">
      <ProteusWorkbench
        initialScanId={scanId}
        onScanStart={(nextId) =>
          navigate(`/scan/${encodeURIComponent(nextId)}`, { replace: true })
        }
        onExitDashboard={() => navigate('/')}
        onBackTo3D={() => navigate('/how-it-works')}
      />
    </AppLayout>
  );
}
