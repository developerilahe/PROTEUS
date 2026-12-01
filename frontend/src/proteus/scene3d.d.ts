import type { BrandProfileKey } from './scenario-data.d.ts';
import type { ScreenCoord } from './sceneMath.d.ts';

export type ProjectedCoord = ScreenCoord;

export interface ProteusScene3DOptions {
  initialStep?: number;
  initialBrand?: BrandProfileKey;
  onSelectNode?: (nodeId: string) => void;
  onHoverNode?: (nodeId: string | null) => void;
  onError?: (error: Error) => void;
  onFrameProject?: (
    nodeCoords: Record<string, ProjectedCoord>,
    packetCoords: Record<string, ProjectedCoord>
  ) => void;
}

export interface ProteusScene3DHandle {
  setStep: (index: number, focusCamera?: boolean) => void;
  setBrandProfile: (brandKey: BrandProfileKey) => void;
  playScrollEntrance: (stepIndex?: number) => void;
  dispose: () => void;
}

export function createProteusScene3D(
  mountEl: HTMLElement,
  options?: ProteusScene3DOptions
): ProteusScene3DHandle;
