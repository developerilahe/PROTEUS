import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowLeft, ChevronLeft, ChevronRight, Pause, Play } from 'lucide-react';
import { createProteusScene3D } from '../proteus/scene3d.js';
import type { ProjectedCoord, ProteusScene3DHandle } from '../proteus/scene3d.d.ts';
import { BRAND_PROFILES, WALKTHROUGH_STEPS } from '../proteus/scenario-data.js';
import type { BrandProfileKey } from '../proteus/scenario-data.d.ts';

interface ProteusBriefing3DProps {
  onBackHome?: () => void;
}

export function ProteusBriefing3D({ onBackHome }: ProteusBriefing3DProps) {
  const sectionRef = useRef<HTMLElement | null>(null);
  const mountRef = useRef<HTMLDivElement | null>(null);
  const engineRef = useRef<ProteusScene3DHandle | null>(null);
  const hasAutoStartedRef = useRef<boolean>(false);
  const nodeRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const latestCoordsRef = useRef<{
    nodeCoords: Record<string, ProjectedCoord>;
  }>({ nodeCoords: {} });

  const brandKey: BrandProfileKey = 'example.com';
  const [stepIndex, setStepIndex] = useState<number>(1);
  const [autoplay, setAutoplay] = useState<boolean>(true);

  const brand = BRAND_PROFILES[brandKey];
  const step = WALKTHROUGH_STEPS[stepIndex];
  const activeLabels = step.labels(brand);

  const syncProjectedPositions = useCallback(() => {
    const { nodeCoords } = latestCoordsRef.current;

    Object.entries(nodeRefs.current).forEach(([nodeId, el]) => {
      if (!el) return;
      const pos = nodeCoords[nodeId];
      if (pos && pos.visible) {
        el.style.display = 'block';
        el.style.transform = `translate3d(${pos.x}px, ${pos.y}px, 0) translate(-50%, -100%)`;
      } else {
        el.style.display = 'none';
      }
    });
  }, []);

  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    const engine = createProteusScene3D(el, {
      initialStep: 1,
      onSelectNode: (nodeId) => {
        setAutoplay(false);
        const matchIdx = WALKTHROUGH_STEPS.findIndex((s) => s.activeNodes.includes(nodeId));
        if (matchIdx !== -1) {
          setStepIndex(matchIdx);
          engine.setStep(matchIdx, true);
        }
      },
      onFrameProject: (nodeCoords) => {
        latestCoordsRef.current = { nodeCoords };
        syncProjectedPositions();
      },
    });
    engineRef.current = engine;

    const onKeyDown = (e: KeyboardEvent) => {
      const activeEl = document.activeElement;
      const activeTag = activeEl?.tagName;
      if (
        activeTag === 'INPUT' ||
        activeTag === 'TEXTAREA' ||
        activeTag === 'SELECT' ||
        activeEl?.getAttribute('role') === 'listbox'
      ) {
        return;
      }
      if (e.key === 'ArrowRight') {
        setAutoplay(false);
        setStepIndex((prev) => {
          const next = Math.min(WALKTHROUGH_STEPS.length - 1, prev + 1);
          engine.setStep(next, true);
          return next;
        });
      } else if (e.key === 'ArrowLeft') {
        setAutoplay(false);
        setStepIndex((prev) => {
          const next = Math.max(0, prev - 1);
          engine.setStep(next, true);
          return next;
        });
      } else if (/^[1-7]$/.test(e.key)) {
        const idx = Number(e.key) - 1;
        if (idx >= 0 && idx < WALKTHROUGH_STEPS.length) {
          setAutoplay(false);
          setStepIndex(idx);
          engine.setStep(idx, true);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);

    const sectionEl = sectionRef.current;
    let observer: IntersectionObserver | null = null;
    if (sectionEl && typeof IntersectionObserver !== 'undefined') {
      observer = new IntersectionObserver(
        (entries) => {
          const entry = entries[0];
          if (!entry) return;
          if (entry.isIntersecting && !hasAutoStartedRef.current) {
            hasAutoStartedRef.current = true;
            setStepIndex(1);
            engine.playScrollEntrance(1);
            setAutoplay(true);
          } else if (!entry.isIntersecting && hasAutoStartedRef.current) {
            setAutoplay(false);
          }
        },
        { threshold: 0.35 }
      );
      observer.observe(sectionEl);
    }

    return () => {
      observer?.disconnect();
      window.removeEventListener('keydown', onKeyDown);
      engine.dispose();
      engineRef.current = null;
    };
  }, [syncProjectedPositions]);

  useEffect(() => {
    syncProjectedPositions();
  }, [stepIndex, syncProjectedPositions]);

  useEffect(() => {
    if (!autoplay) return;
    const timer = window.setInterval(() => {
      setStepIndex((prev) => {
        const next = (prev + 1) % WALKTHROUGH_STEPS.length;
        engineRef.current?.setStep(next, true);
        return next;
      });
    }, 6500);
    return () => window.clearInterval(timer);
  }, [autoplay]);

  const goToStep = (idx: number) => {
    setAutoplay(false);
    const bounded = Math.max(0, Math.min(WALKTHROUGH_STEPS.length - 1, idx));
    setStepIndex(bounded);
    engineRef.current?.setStep(bounded, true);
  };

  return (
    <section
      ref={sectionRef}
      id="proteus-briefing"
      aria-label="PROTEUS — How It Works"
    >
      {/* 100% Full-Bleed 3D Canvas */}
      <div ref={mountRef} className="pb-canvas" />

      {onBackHome && (
        <button
          type="button"
          className="pb-back-btn"
          onClick={onBackHome}
        >
          <ArrowLeft size={14} aria-hidden="true" />
          <span>Home</span>
        </button>
      )}

      <a href="#about-us" className="pb-about-jump">
        <span>About Us</span>
      </a>

      {/* Top-Center Section Title */}
      <header className="pb-header-box">
        <h1 className="pb-header-title">How It Works</h1>
      </header>

      {/* Projected 3D Stage Node Callouts */}
      {activeLabels.slice(0, 2).map((lbl) => (
        <div
          key={lbl.nodeId}
          ref={(el) => {
            nodeRefs.current[lbl.nodeId] = el;
          }}
          className={`pb-node-pill ${lbl.tone ? `is-${lbl.tone}` : ''}`}
          style={{ display: 'none' }}
        >
          <div className="pb-node-pill-title">{lbl.title}</div>
          <div className="pb-node-pill-detail">{lbl.detail}</div>
        </div>
      ))}

      {/* Target Domain Indicator */}
      <aside className="pb-telemetry-card" aria-label="Target domain">
        <div className="pb-tel-only-row">
          <span className="pb-tel-only-label">Domain:</span>
          <strong className="pb-tel-only-domain">{brandKey}</strong>
        </div>
      </aside>

      {/* Bottom Playback Controls */}
      <nav className="pb-bottom-bar" aria-label="Walkthrough controls">
        <button
          type="button"
          className="pb-ctrl-btn"
          disabled={stepIndex === 0}
          onClick={() => goToStep(stepIndex - 1)}
          aria-label="Previous"
        >
          <ChevronLeft size={14} aria-hidden="true" />
        </button>

        <div className="pb-dashes" role="group" aria-label="Slide progress">
          {WALKTHROUGH_STEPS.map((s, idx) => (
            <button
              key={s.id}
              type="button"
              onClick={() => goToStep(idx)}
              className={`pb-dash ${stepIndex === idx ? 'is-active' : ''}`}
              aria-label={s.headline}
            />
          ))}
        </div>

        <span className="pb-sep" aria-hidden="true" />

        <button
          type="button"
          onClick={() => setAutoplay((v) => !v)}
          className={`pb-ctrl-btn ${autoplay ? 'is-active' : ''}`}
        >
          {autoplay ? <Pause size={12} aria-hidden="true" /> : <Play size={12} aria-hidden="true" />}
          <span>{autoplay ? 'Pause' : 'Autoplay'}</span>
        </button>

        <button
          type="button"
          disabled={stepIndex === WALKTHROUGH_STEPS.length - 1}
          onClick={() => goToStep(stepIndex + 1)}
          className="pb-ctrl-btn is-primary"
        >
          <span>Next</span>
          <ChevronRight size={14} aria-hidden="true" />
        </button>
      </nav>
    </section>
  );
}
