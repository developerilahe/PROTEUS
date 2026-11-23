/**
 * Public home route: 3D hero, interactive example dashboard, scanner, then the
 * capability/packaging sections.
 *
 * A scan started here navigates to `/scan/{id}` once the backend returns an
 * id, so the workspace is addressable, refreshable and shareable.
 */

import type { ReactNode } from 'react';
import { ProteusVoxelHero } from '../../components/ProteusVoxelHero.tsx';
import { DemoDashboardPreview } from '../../components/DemoDashboardPreview.tsx';
import { ProteusLandingSections } from '../../components/ProteusLandingSections.tsx';
import { ProteusWorkbench } from '../../components/ProteusWorkbench.tsx';
import { navigate } from '../router.tsx';

function scrollToScanner(): void {
  document
    .getElementById('proteus-workbench')
    ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  window.setTimeout(() => {
    const input = document.getElementById('brand-input') as HTMLInputElement | null;
    input?.focus();
  }, 350);
}

export function HomePage(): ReactNode {
  return (
    <>
      <h1 className="sr-only">PROTEUS — brand impersonation and phishing detection</h1>

      <ProteusVoxelHero />

      <DemoDashboardPreview onJumpToScanner={scrollToScanner} />

      <ProteusWorkbench
        onScanStart={(scanId) => navigate(`/scan/${encodeURIComponent(scanId)}`)}
        onBackTo3D={() => navigate('/how-it-works')}
      />

      <ProteusLandingSections
        onSelectScanner={scrollToScanner}
        onOpenHowItWorks={() => navigate('/how-it-works')}
      />
    </>
  );
}
