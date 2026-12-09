/**
 * Public home route: kinetic 3D hero, interactive specimen,
 * scanner workbench, and minimal editorial architecture/licensing index.
 *
 * A scan started here navigates to `/scan/{id}` once the backend returns an
 * id, so the workspace is addressable, refreshable and shareable.
 */

import { useEffect, type ReactNode } from 'react';
import { ProteusVoxelHero } from '../../components/ProteusVoxelHero.tsx';
import { DemoDashboardPreview } from '../../components/DemoDashboardPreview.tsx';
import { ProteusLandingSections } from '../../components/ProteusLandingSections.tsx';
import { ProteusWorkbench } from '../../components/ProteusWorkbench.tsx';
import { ScannerCenterpiece } from '../../components/ScannerCenterpiece.tsx';
import { ScrollDepthStage } from '../../components/ScrollDepthStage.tsx';
import { navigate } from '../router.tsx';

function scrollToSpecimen(): void {
  document
    .getElementById('demo-dashboard')
    ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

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
  useEffect(() => {
    if (window.location.hash === '#proteus-workbench') {
      window.setTimeout(scrollToScanner, 120);
    }
  }, []);

  return (
    <div className="proteus-home-canvas">
      <ScrollDepthStage />

      <ProteusVoxelHero onScrollToSpecimen={scrollToSpecimen} />

      <DemoDashboardPreview onJumpToScanner={scrollToScanner} />

      <div className="proteus-scanner-band">
        <ScannerCenterpiece>
          <ProteusWorkbench
            onScanStart={(scanId) => navigate(`/scan/${encodeURIComponent(scanId)}`)}
            onBackTo3D={() => navigate('/how-it-works')}
          />
        </ScannerCenterpiece>
      </div>

      <ProteusLandingSections
        onSelectScanner={scrollToScanner}
        onOpenHowItWorks={() => navigate('/how-it-works')}
      />
    </div>
  );
}
