import {
  useEffect,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react';
import { ArrowRight, ArrowUpRight } from 'lucide-react';
import {
  createHowItWorksScene,
  HOW_IT_WORKS_STAGES,
  type HowItWorksSceneHandle,
} from '../proteus/howItWorksScene.ts';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';

interface HowItWorksShowcase3DProps {
  onOpenWalkthrough?: () => void;
  onStartScan?: () => void;
  embedded?: boolean;
}

export function HowItWorksShowcase3D({
  onOpenWalkthrough,
  onStartScan,
  embedded = false,
}: HowItWorksShowcase3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<HowItWorksSceneHandle | null>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const disposal = useThreeDisposal();

  const [activeIdx, setActiveIdx] = useState<number>(0);
  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);

  const currentStage = HOW_IT_WORKS_STAGES[activeIdx];
  const railStyle = { '--arch-idx': activeIdx } as CSSProperties;

  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    const handle = createHowItWorksScene(el, {
      initialStage: 0,
    });
    if (!handle) {
      setWebglUnavailable(true);
      return;
    }

    sceneRef.current = handle;
    const unregister = disposal.registerHandle(handle);

    return () => {
      unregister();
      sceneRef.current = null;
    };
  }, [disposal]);

  const selectStage = (idx: number) => {
    setActiveIdx(idx);
    sceneRef.current?.setStage(idx);
  };

  const handleStageKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % HOW_IT_WORKS_STAGES.length;
    else if (e.key === 'ArrowLeft')
      nextIdx = (idx - 1 + HOW_IT_WORKS_STAGES.length) % HOW_IT_WORKS_STAGES.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = HOW_IT_WORKS_STAGES.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    selectStage(nextIdx);
    tabRefs.current[nextIdx]?.focus();
  };

  return (
    <div className={`proteus-arch-rail hiw-showcase ${embedded ? 'is-embedded' : ''}`} style={railStyle}>
      <div className="proteus-arch-stops" role="tablist" aria-label="Architecture stages">
        {HOW_IT_WORKS_STAGES.map((stage, idx) => {
          const isActive = idx === activeIdx;
          return (
            <button
              key={stage.index}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              type="button"
              role="tab"
              aria-selected={isActive}
              className={`proteus-arch-stop ${isActive ? 'is-active' : ''}`}
              onClick={() => selectStage(idx)}
              onMouseEnter={() => selectStage(idx)}
              onKeyDown={(e) => handleStageKeyDown(e, idx)}
            >
              <span className="proteus-arch-stop-num">{stage.index}</span>
              <span className="proteus-arch-stop-label">{stage.label}</span>
            </button>
          );
        })}
      </div>

      <div className="proteus-arch-track" aria-hidden="true">
        <div className="proteus-arch-glider" />
      </div>

      <div className="hiw-stage-grid" role="tabpanel" aria-live="polite">
        <div className="hiw-stage-viewport">
          <div ref={mountRef} className={`hiw-canvas-mount ${webglUnavailable ? 'is-hidden' : ''}`} />
          {webglUnavailable && (
            <div className="hiw-canvas-fallback">
              <span className="hiw-fallback-index">{currentStage.index}</span>
              <span className="hiw-fallback-label">{currentStage.label}</span>
            </div>
          )}
        </div>

        <div key={currentStage.index} className="hiw-stage-readout">
          <span className="proteus-arch-stage-num">{currentStage.index}</span>
          <h3 className="proteus-arch-stage-title">{currentStage.title}</h3>
          <div className="hiw-telemetry-tags">
            {currentStage.tags.map((tag, tagIdx) => (
              <span key={tag} className="hiw-telemetry-tag">
                {tagIdx > 0 && <span className="hiw-tag-sep" aria-hidden="true">·</span>}
                {tag}
              </span>
            ))}
          </div>

          <div className="hiw-stage-actions">
            {onOpenWalkthrough && (
              <button
                type="button"
                className="studio-btn-telemetry"
                onClick={onOpenWalkthrough}
              >
                <span>Open Full 3D Walkthrough</span>
                <ArrowUpRight size={14} className="studio-btn-icon" aria-hidden="true" />
              </button>
            )}
            {onStartScan && (
              <button
                type="button"
                className="studio-btn-primary"
                onClick={onStartScan}
              >
                <span>Scan Domain</span>
                <ArrowRight size={14} className="studio-btn-icon" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
