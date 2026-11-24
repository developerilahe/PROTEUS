import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Reveal } from './Reveal.tsx';
import { DomainPulseStream } from './DomainPulseStream.tsx';

interface ScannerCenterpieceProps {
  children: ReactNode;
}

export function ScannerCenterpiece({ children }: ScannerCenterpieceProps): ReactNode {
  const bandRef = useRef<HTMLDivElement | null>(null);
  const [isDashboardOpen, setIsDashboardOpen] = useState<boolean>(false);

  // Watch #proteus-workbench class changes (is-launch <-> is-dashboard) without modifying ProteusWorkbench.tsx
  useEffect(() => {
    const band = bandRef.current;
    if (!band) return;

    const syncMode = () => {
      const wb = band.querySelector('#proteus-workbench');
      const dash = Boolean(wb && wb.classList.contains('is-dashboard'));
      setIsDashboardOpen(dash);
    };

    syncMode();

    const wbEl = band.querySelector('#proteus-workbench');
    if (!wbEl || typeof MutationObserver === 'undefined') return;

    const observer = new MutationObserver(syncMode);
    observer.observe(wbEl, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  return (
    <div ref={bandRef} className="scanner-centerpiece">
      <div className="scanner-calm-stage" aria-hidden="true" />

      <div className="scanner-centerpiece-inner">
        <Reveal delayMs={40} direction="scale" className="scanner-workbench-col">
          <div className="scanner-workbench-slot">{children}</div>
        </Reveal>
        <Reveal delayMs={100} className="scanner-stream-col">
          <DomainPulseStream paused={isDashboardOpen} />
        </Reveal>
      </div>
    </div>
  );
}
