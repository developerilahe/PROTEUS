import type { ReactNode } from 'react';
import { Reveal } from './Reveal.tsx';

interface ScannerCenterpieceProps {
  children: ReactNode;
}

export function ScannerCenterpiece({ children }: ScannerCenterpieceProps): ReactNode {
  return (
    <div className="scanner-centerpiece">
      <div className="scanner-centerpiece-inner">
        <Reveal delayMs={40} direction="scale" className="scanner-workbench-col">
          <div className="scanner-workbench-slot">{children}</div>
        </Reveal>
      </div>
    </div>
  );
}
