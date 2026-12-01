import { useCallback, useEffect, useRef, useState, type CSSProperties, type FocusEvent, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import {
  ArrowLeft,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Pause,
  Play,
  X,
} from 'lucide-react';
import { createProteusScene3D } from '../proteus/scene3d.js';
import type { ProjectedCoord, ProteusScene3DHandle } from '../proteus/scene3d.d.ts';
import { areProjectedCoordsEqual, findStepIndexForNode } from '../proteus/sceneMath.js';
import {
  BRAND_PROFILES,
  NODE_META,
  WALKTHROUGH_STEPS,
} from '../proteus/scenario-data.js';
import type { BrandProfileKey } from '../proteus/scenario-data.d.ts';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';
import { useFocusTracking } from '../app/hooks/useFocusTracking.ts';

interface ProteusBriefing3DProps {
  onBackHome?: () => void;
}

const SCENARIO_KEYS: BrandProfileKey[] = [
  'example.com',
  'pashabank.az',
  'acmecorp.com',
];

function normalizeTone(tone?: string): string | undefined {
  return tone === 'sage' ? 'blue' : tone;
}

export function ProteusBriefing3D({ onBackHome }: ProteusBriefing3DProps) {
  const sectionRef = useRef<HTMLElement | null>(null);
  const mountRef = useRef<HTMLDivElement | null>(null);
  const engineRef = useRef<ProteusScene3DHandle | null>(null);
  const hasAutoStartedRef = useRef<boolean>(false);
  const nodeRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const committedCoordsRef = useRef<Record<string, ProjectedCoord>>({});
  const latestCoordsRef = useRef<Record<string, ProjectedCoord>>({});
  const scenarioRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const stepRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const detailsBtnRef = useRef<HTMLButtonElement | null>(null);
  const disposal = useThreeDisposal();

  const [brandKey, setBrandKey] = useState<BrandProfileKey>('example.com');
  const [stepIndex, setStepIndex] = useState<number>(1);
  const [autoplay, setAutoplay] = useState<boolean>(true);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [traceExpanded, setTraceExpanded] = useState<boolean>(false);
  const [signalsEntered, setSignalsEntered] = useState<boolean>(false);
  const traceExpandedRef = useRef<boolean>(false);
  traceExpandedRef.current = traceExpanded;
  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);
  const [commandFocusActive, setCommandFocusActive] = useState<boolean>(false);

  const { focusedControlId } = useFocusTracking({
    scopeRef: sectionRef,
    activeClassName: 'is-focused',
  });

  const brand = BRAND_PROFILES[brandKey];
  const step = WALKTHROUGH_STEPS[stepIndex];
  const isScoringPhase = stepIndex === 4 || step.id === 'step-5';
  const activeLabels = step.labels(brand);
  const constantMetrics = step.constantMetrics(brand);
  const trace = step.traceCard(brand);
  const hoveredMeta = hoveredNodeId ? NODE_META[hoveredNodeId] : null;

  const syncProjectedPositions = useCallback((force = false) => {
    const nodeCoords = latestCoordsRef.current;
    const refs = nodeRefs.current;
    const committed = committedCoordsRef.current;

    for (const nodeId in refs) {
      const el = refs[nodeId];
      if (!el) {
        delete committed[nodeId];
        continue;
      }
      const pos = nodeCoords[nodeId];
      const prev = committed[nodeId];
      if (!force && pos && prev && areProjectedCoordsEqual(prev, pos)) {
        continue;
      }
      if (pos && pos.visible) {
        el.style.display = 'flex';
        el.style.transform = `translate3d(${pos.x}px, ${pos.y}px, 0) translate(-50%, -100%)`;
        if (prev) {
          prev.x = pos.x;
          prev.y = pos.y;
          prev.visible = true;
        } else {
          committed[nodeId] = { x: pos.x, y: pos.y, visible: true };
        }
      } else {
        el.style.display = 'none';
        if (prev) {
          prev.x = 0;
          prev.y = 0;
          prev.visible = false;
        } else {
          committed[nodeId] = { x: 0, y: 0, visible: false };
        }
      }
    }
  }, []);

  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    let engine: ProteusScene3DHandle | null = null;
    try {
      engine = createProteusScene3D(el, {
        initialStep: 1,
        initialBrand: 'example.com',
        onSelectNode: (nodeId) => {
          setAutoplay(false);
          const matchIdx = findStepIndexForNode(WALKTHROUGH_STEPS, nodeId, NODE_META);
          if (matchIdx !== -1) {
            setStepIndex(matchIdx);
            engine?.setStep(matchIdx, true);
          }
        },
        onHoverNode: (nodeId) => {
          setHoveredNodeId(nodeId);
        },
        onError: () => {
          setWebglUnavailable(true);
        },
        onFrameProject: (nodeCoords) => {
          latestCoordsRef.current = nodeCoords;
          syncProjectedPositions(false);
        },
      });
    } catch {
      setWebglUnavailable(true);
    }
    engineRef.current = engine;
    const unregisterEngine = disposal.registerHandle(engine);

    const onKeyDown = (e: KeyboardEvent) => {
      const activeEl = document.activeElement as HTMLElement | null;
      const activeTag = activeEl?.tagName;
      if (
        activeTag === 'INPUT' ||
        activeTag === 'TEXTAREA' ||
        activeTag === 'SELECT' ||
        activeEl?.getAttribute('role') === 'listbox'
      ) {
        return;
      }
      if (e.key === 'Escape' && traceExpandedRef.current) {
        e.preventDefault();
        setTraceExpanded(false);
        window.requestAnimationFrame(() => detailsBtnRef.current?.focus());
        return;
      }
      if (activeEl?.closest('.pb-scenario-tabs') || activeEl?.closest('.pb-step-rail')) {
        return;
      }
      if (e.key === 'ArrowRight') {
        setAutoplay(false);
        setStepIndex((prev) => {
          const next = Math.min(WALKTHROUGH_STEPS.length - 1, prev + 1);
          engineRef.current?.setStep(next, true);
          return next;
        });
      } else if (e.key === 'ArrowLeft') {
        setAutoplay(false);
        setStepIndex((prev) => {
          const next = Math.max(0, prev - 1);
          engineRef.current?.setStep(next, true);
          return next;
        });
      } else if (/^[1-7]$/.test(e.key)) {
        const idx = Number(e.key) - 1;
        if (idx >= 0 && idx < WALKTHROUGH_STEPS.length) {
          setAutoplay(false);
          setStepIndex(idx);
          engineRef.current?.setStep(idx, true);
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
            engine?.playScrollEntrance(1);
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
      unregisterEngine();
      engineRef.current = null;
    };
  }, [syncProjectedPositions, disposal]);

  useEffect(() => {
    syncProjectedPositions(true);
  }, [stepIndex, brandKey, syncProjectedPositions]);

  const signalCount = trace.signals?.length ?? 0;
  useEffect(() => {
    if (!traceExpanded || signalCount === 0) {
      setSignalsEntered(false);
      return;
    }

    const reducedMotion =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reducedMotion) {
      setSignalsEntered(true);
      return;
    }

    setSignalsEntered(false);
    let raf1 = 0;
    let raf2 = 0;
    raf1 = window.requestAnimationFrame(() => {
      raf2 = window.requestAnimationFrame(() => {
        setSignalsEntered(true);
      });
    });

    return () => {
      if (raf1 !== 0) window.cancelAnimationFrame(raf1);
      if (raf2 !== 0) window.cancelAnimationFrame(raf2);
    };
  }, [traceExpanded, stepIndex, brandKey, signalCount]);

  useEffect(() => {
    const sectionEl = sectionRef.current;
    if (!sectionEl) return;

    if (!isScoringPhase) {
      sectionEl.style.removeProperty('--pb-amber-pulse');
      return;
    }

    let rafId = 0;
    let disposed = false;
    const motionQuery =
      typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-reduced-motion: reduce)')
        : null;
    let reducedMotion = motionQuery?.matches ?? false;
    let isDocHidden = typeof document !== 'undefined' ? document.hidden : false;
    const startMs = typeof performance !== 'undefined' ? performance.now() : 0;

    const stopPulseLoop = () => {
      if (rafId !== 0) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    const tickAmberPulse = (now: number) => {
      rafId = 0;
      if (disposed || isDocHidden || reducedMotion) return;
      const elapsedSec = Math.max(0, (now - startMs) * 0.001);
      const pulse = 0.5 + 0.5 * Math.sin(elapsedSec * 4.2);
      sectionEl.style.setProperty('--pb-amber-pulse', pulse.toFixed(4));
      rafId = window.requestAnimationFrame(tickAmberPulse);
    };

    const startPulseLoop = () => {
      if (disposed || isDocHidden || rafId !== 0) return;
      if (reducedMotion) {
        sectionEl.style.setProperty('--pb-amber-pulse', '0.65');
        return;
      }
      rafId = window.requestAnimationFrame(tickAmberPulse);
    };

    const onVisibilityChange = () => {
      isDocHidden = document.hidden;
      if (isDocHidden) {
        stopPulseLoop();
      } else {
        startPulseLoop();
      }
    };

    const onMotionChange = (ev: MediaQueryListEvent) => {
      reducedMotion = ev.matches;
      if (reducedMotion) {
        stopPulseLoop();
        sectionEl.style.setProperty('--pb-amber-pulse', '0.65');
      } else {
        startPulseLoop();
      }
    };

    document.addEventListener('visibilitychange', onVisibilityChange);
    motionQuery?.addEventListener?.('change', onMotionChange);
    startPulseLoop();

    return () => {
      disposed = true;
      stopPulseLoop();
      document.removeEventListener('visibilitychange', onVisibilityChange);
      motionQuery?.removeEventListener?.('change', onMotionChange);
      sectionEl.style.removeProperty('--pb-amber-pulse');
    };
  }, [isScoringPhase]);

  useEffect(() => {
    if (!autoplay || commandFocusActive) return;
    const timer = window.setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      setStepIndex((prev) => {
        const next = (prev + 1) % WALKTHROUGH_STEPS.length;
        engineRef.current?.setStep(next, true);
        return next;
      });
    }, 6500);
    return () => window.clearInterval(timer);
  }, [autoplay, commandFocusActive]);

  const goToStep = (idx: number) => {
    setAutoplay(false);
    const bounded = Math.max(0, Math.min(WALKTHROUGH_STEPS.length - 1, idx));
    setStepIndex(bounded);
    engineRef.current?.setStep(bounded, true);
  };

  const selectBrand = (nextKey: BrandProfileKey) => {
    setBrandKey(nextKey);
    engineRef.current?.setBrandProfile(nextKey);
  };

  const handleCommandStripFocus = () => {
    setCommandFocusActive(true);
  };

  const handleCommandStripBlur = (e: FocusEvent<HTMLElement>) => {
    const next = e.relatedTarget as Node | null;
    if (next && e.currentTarget.contains(next)) return;
    setCommandFocusActive(false);
  };

  const handleScenarioKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % SCENARIO_KEYS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + SCENARIO_KEYS.length) % SCENARIO_KEYS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = SCENARIO_KEYS.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    selectBrand(SCENARIO_KEYS[nextIdx]);
    scenarioRefs.current[nextIdx]?.focus();
  };

  const handleStepKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = Math.min(WALKTHROUGH_STEPS.length - 1, idx + 1);
    else if (e.key === 'ArrowLeft') nextIdx = Math.max(0, idx - 1);
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = WALKTHROUGH_STEPS.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    goToStep(nextIdx);
    stepRefs.current[nextIdx]?.focus();
  };

  return (
    <section
      ref={sectionRef}
      id="proteus-briefing"
      data-phase={isScoringPhase ? 'scoring' : step.id}
      aria-label="PROTEUS — How It Works"
    >
      {/* Full-Bleed 3D Architectural Canvas */}
      <div
        ref={mountRef}
        className={`pb-canvas${webglUnavailable ? ' is-hidden' : ''}`}
        aria-hidden={webglUnavailable}
      />

      {/* Soft Corner & Edge Contrast Vignettes */}
      <div className="pb-vignette-top" aria-hidden="true" />
      <div className="pb-vignette-bottom" aria-hidden="true" />

      {/* Graceful Architectural Fallback when WebGL is unavailable */}
      {webglUnavailable && (
        <div className="pb-fallback-stage" role="region" aria-label="Interactive pipeline overview">
          <div className="pb-fallback-grid">
            {WALKTHROUGH_STEPS.map((s, idx) => {
              const isCurrent = idx === stepIndex;
              return (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => goToStep(idx)}
                  className={`pb-fallback-node${isCurrent ? ' is-active' : ''}`}
                >
                  <span className="pb-fallback-idx">{s.index} · {s.shortLabel}</span>
                  <span className="pb-fallback-name">{s.headline}</span>
                  <span className="pb-fallback-desc">{s.transitionCue}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Clean Single-Row Top Bar: Brand / Phase Counter — Understated Domain Tabs + Nav */}
      <header
        className="pb-topbar"
        onFocusCapture={handleCommandStripFocus}
        onBlurCapture={handleCommandStripBlur}
      >
        <div className="pb-topbar-left">
          {onBackHome && (
            <button
              type="button"
              data-focus-id="topbar-home"
              className={`pb-nav-link${focusedControlId === 'topbar-home' ? ' is-focused' : ''}`}
              onClick={onBackHome}
            >
              <ArrowLeft size={14} aria-hidden="true" />
              <span>Home</span>
            </button>
          )}
          {onBackHome && <span className="pb-nav-divider" aria-hidden="true" />}
          <div className="pb-phase-counter" aria-label="Active phase counter">
            <span className="pb-phase-num">{step.index}</span>
            <span className="pb-phase-total">/ {WALKTHROUGH_STEPS.length.toString().padStart(2, '0')}</span>
          </div>
        </div>

        <div className="pb-topbar-right">
          <nav className="pb-scenario-tabs" aria-label="Scenario domain">
            {SCENARIO_KEYS.map((key, idx) => {
              const focusId = `scenario-${key}`;
              return (
                <button
                  key={key}
                  ref={(el) => {
                    scenarioRefs.current[idx] = el;
                  }}
                  type="button"
                  data-focus-id={focusId}
                  onClick={() => selectBrand(key)}
                  onKeyDown={(e) => handleScenarioKeyDown(e, idx)}
                  className={`pb-scenario-tab${brandKey === key ? ' is-active' : ''}${
                    focusedControlId === focusId ? ' is-focused' : ''
                  }`}
                  aria-pressed={brandKey === key}
                >
                  {key}
                </button>
              );
            })}
          </nav>
          <span className="pb-nav-divider" aria-hidden="true" />
          <a
            href="#about-us"
            data-focus-id="topbar-about"
            className={`pb-nav-link${focusedControlId === 'topbar-about' ? ' is-focused' : ''}`}
          >
            <span>About Us</span>
          </a>
        </div>
      </header>

      {/* Open Top-Left Editorial Phase Headline Block (Leaves 3D Center Unobstructed) */}
      <div className="pb-hero-copy">
        <div className="pb-kicker">{step.tag}</div>
        <h1 className="pb-title">{step.headline}</h1>
        <p className="pb-subtitle">{step.subtitle}</p>
        <p className="pb-transition-cue">{step.transitionCue}</p>
      </div>

      {/* Projected Minimal Leader Callouts Over Active 3D Modules */}
      {!webglUnavailable &&
        activeLabels.slice(0, 2).map((lbl) => {
          const labelTone = normalizeTone(lbl.tone);
          return (
            <div
              key={lbl.nodeId}
              ref={(el) => {
                nodeRefs.current[lbl.nodeId] = el;
              }}
              className={`pb-node-anchor ${labelTone ? `is-${labelTone}` : ''}`}
              style={{ display: 'none' }}
            >
              <div className="pb-node-card">
                {lbl.stage && <div className="pb-node-stage">{lbl.stage}</div>}
                <div className="pb-node-title">{lbl.title}</div>
                <div className="pb-node-detail">{lbl.detail}</div>
              </div>
              <span className="pb-node-stem" aria-hidden="true" />
            </div>
          );
        })}

      {/* Restructured Bottom-Right Findings Drawer (Zero Nested Boxes / Zero Table Clutter) */}
      {traceExpanded && (
        <aside className="pb-trace-drawer" aria-label="Stage evidence trace">
          <div className="pb-trace-head">
            <div className="pb-trace-meta-line">
              <span>{trace.tag}</span>
              <span aria-hidden="true">·</span>
              <span className="pb-trace-prov">{trace.provenance}</span>
            </div>
            <button
              type="button"
              className="pb-trace-close"
              onClick={() => {
                setTraceExpanded(false);
                window.requestAnimationFrame(() => detailsBtnRef.current?.focus());
              }}
              aria-label="Close stage details"
            >
              <X size={14} aria-hidden="true" />
            </button>
          </div>

          <h2 className="pb-trace-title">{trace.title}</h2>

          {trace.stats.length > 0 && (
            <div className="pb-trace-stats">
              {trace.stats.map((st) => {
                const statTone = normalizeTone(st.tone);
                return (
                  <div key={st.label} className="pb-trace-stat">
                    <strong className={statTone ? `is-${statTone}` : ''}>{st.value}</strong>
                    <span>{st.label}</span>
                  </div>
                );
              })}
            </div>
          )}

          {(trace.rows.length > 0 || (trace.signals && trace.signals.length > 0) || trace.bar) && (
            <div className="pb-trace-body">
              {(trace.rows.length > 0 || trace.bar) && (
                <dl className="pb-trace-rows">
                  {trace.rows.map((row) => {
                    const rowTone = normalizeTone(row.tone);
                    return (
                      <div key={row.k} className="pb-trace-row">
                        <dt>{row.k}</dt>
                        <dd className={rowTone ? `is-${rowTone}` : ''}>{row.v}</dd>
                      </div>
                    );
                  })}
                  {trace.bar && (
                    <div className="pb-trace-row">
                      <dt>{trace.bar.label}</dt>
                      <dd className={normalizeTone(trace.bar.tone) ? `is-${normalizeTone(trace.bar.tone)}` : ''}>
                        {trace.bar.valueText}
                      </dd>
                    </div>
                  )}
                </dl>
              )}

              {trace.signals && trace.signals.length > 0 && (
                <div className={`pb-trace-signals${signalsEntered ? ' is-entered' : ''}`}>
                  {trace.signals.map((sig, idx) => {
                    const sigTone = normalizeTone(sig.tone);
                    return (
                      <div
                        key={`${step.id}-${brandKey}-${sig.label}`}
                        className="pb-trace-signal-row pb-signal-slide-enter"
                        style={{ '--sig-idx': idx } as CSSProperties}
                      >
                        <span>{sig.label}</span>
                        <strong className={sigTone ? `is-${sigTone}` : ''}>{sig.weight}</strong>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {trace.note && <p className="pb-trace-note">{trace.note}</p>}
        </aside>
      )}

      {/* Uncluttered Bottom Telemetry Line + Unified Architectural Control Dock */}
      <footer className="pb-footer">
        <div className="pb-constant-strip" aria-live="polite">
          {hoveredMeta ? (
            <div className="pb-hover-inline">
              <span className="pb-hover-inline-code">{hoveredMeta.stageCode}</span>
              <span className="pb-metric-sep" aria-hidden="true">·</span>
              <span className="pb-hover-inline-title">{hoveredMeta.title}</span>
              <span className="pb-metric-sep" aria-hidden="true">—</span>
              <span className="pb-hover-inline-desc">{hoveredMeta.summary}</span>
            </div>
          ) : (
            <div className="pb-metrics-strip">
              {constantMetrics.map((m, idx) => {
                const metricTone = normalizeTone(m.tone);
                return (
                  <div key={m.label} className="pb-metric-item">
                    {idx > 0 && <span className="pb-metric-sep" aria-hidden="true">·</span>}
                    <span className="pb-metric-label">{m.label}</span>
                    <span className={`pb-metric-val${metricTone ? ` is-${metricTone}` : ''}`}>
                      {m.value}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <nav
          className={`pb-dock${commandFocusActive ? ' is-focus-within' : ''}`}
          aria-label="Walkthrough command strip"
          onFocusCapture={handleCommandStripFocus}
          onBlurCapture={handleCommandStripBlur}
        >
          <div className="pb-step-rail" role="group" aria-label="Pipeline stages">
            {WALKTHROUGH_STEPS.map((s, idx) => {
              const isActive = stepIndex === idx;
              const focusId = `step-${s.id}`;
              return (
                <button
                  key={s.id}
                  ref={(el) => {
                    stepRefs.current[idx] = el;
                  }}
                  type="button"
                  data-focus-id={focusId}
                  onClick={() => goToStep(idx)}
                  onKeyDown={(e) => handleStepKeyDown(e, idx)}
                  className={`pb-step-btn${isActive ? ' is-active' : ''}${
                    focusedControlId === focusId ? ' is-focused' : ''
                  }`}
                  aria-label={`${s.index} ${s.shortLabel}: ${s.headline}`}
                  aria-current={isActive ? 'step' : undefined}
                  title={`${s.index} · ${s.shortLabel}`}
                >
                  <span className="pb-step-idx">{s.index}</span>
                  {isActive && <span className="pb-step-label">{s.shortLabel}</span>}
                </button>
              );
            })}
          </div>

          <span className="pb-sep" aria-hidden="true" />

          <div className="pb-actions-group">
            <button
              ref={detailsBtnRef}
              type="button"
              data-focus-id="ctrl-details"
              onClick={() => setTraceExpanded((v) => !v)}
              className={`pb-ctrl-btn${traceExpanded ? ' is-active' : ''}${
                focusedControlId === 'ctrl-details' ? ' is-focused' : ''
              }`}
              aria-expanded={traceExpanded}
            >
              {traceExpanded ? (
                <ChevronDown size={13} aria-hidden="true" />
              ) : (
                <ChevronUp size={13} aria-hidden="true" />
              )}
              <span>Details</span>
            </button>

            <button
              type="button"
              data-focus-id="ctrl-autoplay"
              onClick={() => setAutoplay((v) => !v)}
              className={`pb-ctrl-btn${autoplay ? ' is-active' : ''}${
                focusedControlId === 'ctrl-autoplay' ? ' is-focused' : ''
              }`}
              aria-pressed={autoplay}
            >
              {autoplay ? <Pause size={12} aria-hidden="true" /> : <Play size={12} aria-hidden="true" />}
              <span>{autoplay ? 'Pause' : 'Autoplay'}</span>
            </button>

            <span className="pb-sep-sm" aria-hidden="true" />

            <button
              type="button"
              data-focus-id="ctrl-prev"
              className={`pb-ctrl-icon-btn${focusedControlId === 'ctrl-prev' ? ' is-focused' : ''}`}
              disabled={stepIndex === 0}
              onClick={() => goToStep(stepIndex - 1)}
              aria-label="Previous step"
            >
              <ChevronLeft size={15} aria-hidden="true" />
            </button>

            <button
              type="button"
              data-focus-id="ctrl-next"
              disabled={stepIndex === WALKTHROUGH_STEPS.length - 1}
              onClick={() => goToStep(stepIndex + 1)}
              className={`pb-ctrl-btn is-primary${
                focusedControlId === 'ctrl-next' ? ' is-focused' : ''
              }`}
            >
              <span>Next</span>
              <ChevronRight size={14} aria-hidden="true" />
            </button>
          </div>
        </nav>
      </footer>
    </section>
  );
}
