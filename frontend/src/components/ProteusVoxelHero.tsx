import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowDown, ArrowRight } from 'lucide-react';
import {
  createVoxelTypingScene,
  type KineticTypingHandle,
} from '../proteus/voxelTypingScene.ts';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';

interface ProteusVoxelHeroProps {
  onInvestigateDomain?: () => void;
  onInspectSampleCase?: () => void;
}

interface GlyphSwapCase {
  id: string;
  ruleLabel: string;
  vectorTag: string;
  baseDomain: string;
  lookalikeDomain: string;
  highlightIndices: number[];
  asciiForm: string;
  note: string;
}

const GLYPH_SWAP_CASES: readonly GlyphSwapCase[] = [
  {
    id: 'homoglyph-l1',
    ruleLabel: 'l -> 1',
    vectorTag: 'HOMOGLYPH',
    baseDomain: 'example.com',
    lookalikeDomain: 'examp1e.com',
    highlightIndices: [5],
    asciiForm: 'examp1e.com',
    note: 'Digit 1 replaces lowercase l inside primary token.',
  },
  {
    id: 'kerning-mrn',
    ruleLabel: 'm -> rn',
    vectorTag: 'VISUAL DIGRAPH',
    baseDomain: 'acmecorp.com',
    lookalikeDomain: 'acrnecorp.com',
    highlightIndices: [2, 3],
    asciiForm: 'acrnecorp.com',
    note: 'Adjacent r+n pair imitates m at standard UI font sizes.',
  },
  {
    id: 'idn-cyrillic',
    ruleLabel: 'a -> а (U+0430)',
    vectorTag: 'IDN HOMOGRAPH',
    baseDomain: 'pashabank.az',
    lookalikeDomain: 'pashabаnk.az',
    highlightIndices: [6],
    asciiForm: 'xn--pashabnk-u8a.az',
    note: 'Cyrillic small letter а triggers punycode resolution.',
  },
];

function renderDomainWithHighlights(domain: string, indices: number[]) {
  const set = new Set(indices);
  return Array.from(domain).map((ch, idx) =>
    set.has(idx) ? (
      <span key={`${idx}-${ch}`} className="voxel-glyph-confusable">
        {ch}
      </span>
    ) : (
      <span key={`${idx}-${ch}`}>{ch}</span>
    )
  );
}

export function ProteusVoxelHero({
  onInvestigateDomain,
  onInspectSampleCase,
}: ProteusVoxelHeroProps) {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const mountRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<KineticTypingHandle | null>(null);
  const timeoutRef = useRef<number | null>(null);
  const runIdRef = useRef<number>(0);
  const activeCaseIdxRef = useRef<number>(0);
  const heroVisibleRef = useRef<boolean>(true);
  const manualPinnedRef = useRef<boolean>(false);
  const disposal = useThreeDisposal();

  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);
  const [activeCaseIdx, setActiveCaseIdx] = useState<number>(0);
  const [phase, setPhase] = useState<'base' | 'decomposed'>('decomposed');

  const clearScheduled = useCallback(() => {
    if (timeoutRef.current !== null) {
      window.clearTimeout(timeoutRef.current);
      timeoutRef.current = null;
    }
  }, []);

  const syncSceneCase = useCallback((idx: number, mode: 'base' | 'decomposed') => {
    const item = GLYPH_SWAP_CASES[idx] ?? GLYPH_SWAP_CASES[0];
    if (mode === 'base') {
      sceneRef.current?.setText(`${item.baseDomain}\n${item.ruleLabel}`, []);
    } else {
      sceneRef.current?.setText(
        `${item.lookalikeDomain}\n${item.ruleLabel}`,
        item.highlightIndices
      );
    }
  }, []);

  const playFromCase = useCallback(
    (startIdx: number) => {
      clearScheduled();
      const myRun = ++runIdRef.current;

      const reducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

      if (reducedMotion || manualPinnedRef.current) {
        activeCaseIdxRef.current = startIdx;
        setActiveCaseIdx(startIdx);
        setPhase('decomposed');
        syncSceneCase(startIdx, 'decomposed');
        return;
      }

      const schedule = (fn: () => void, ms: number) => {
        timeoutRef.current = window.setTimeout(() => {
          if (runIdRef.current !== myRun) return;
          fn();
        }, ms);
      };

      const runCycle = (idx: number) => {
        if (runIdRef.current !== myRun) return;
        activeCaseIdxRef.current = idx;
        if (!heroVisibleRef.current || (typeof document !== 'undefined' && document.hidden)) {
          return;
        }
        setActiveCaseIdx(idx);
        setPhase('base');
        syncSceneCase(idx, 'base');

        schedule(() => {
          setPhase('decomposed');
          syncSceneCase(idx, 'decomposed');
          schedule(() => {
            const nextIdx = (idx + 1) % GLYPH_SWAP_CASES.length;
            runCycle(nextIdx);
          }, 2600);
        }, 900);
      };

      runCycle(startIdx);
    },
    [clearScheduled, syncSceneCase]
  );

  // Subtle GPU-composited mouse-tracking parallax on overlay & hero stage layers
  useEffect(() => {
    const stageEl = stageRef.current;
    if (!stageEl || typeof window === 'undefined') return;
    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (reducedMotion) return;

    let targetX = 0;
    let targetY = 0;
    let currentX = 0;
    let currentY = 0;
    let lastCommittedX = Number.NaN;
    let lastCommittedY = Number.NaN;
    let targetScroll = 0;
    let currentScroll = 0;
    let lastCommittedScroll = Number.NaN;
    let rafId = 0;
    let cachedRect: DOMRect | null = null;
    let stageHeight = Math.max(1, stageEl.clientHeight || window.innerHeight || 720);
    let inViewport = true;
    let docHidden = typeof document !== 'undefined' ? document.hidden : false;

    const flush = () => {
      rafId = 0;
      if (docHidden || !inViewport) return;
      currentX += (targetX - currentX) * 0.14;
      currentY += (targetY - currentY) * 0.14;
      currentScroll += (targetScroll - currentScroll) * 0.18;

      if (Math.abs(currentX - lastCommittedX) > 0.0005) {
        lastCommittedX = currentX;
        stageEl.style.setProperty('--hero-px', currentX.toFixed(4));
      }
      if (Math.abs(currentY - lastCommittedY) > 0.0005) {
        lastCommittedY = currentY;
        stageEl.style.setProperty('--hero-py', currentY.toFixed(4));
      }
      if (Math.abs(currentScroll - lastCommittedScroll) > 0.0005) {
        lastCommittedScroll = currentScroll;
        stageEl.style.setProperty('--hero-scroll', currentScroll.toFixed(4));
        sceneRef.current?.setScrollProgress(currentScroll);
      }

      if (
        inViewport &&
        !docHidden &&
        (Math.abs(targetX - currentX) > 0.002 ||
          Math.abs(targetY - currentY) > 0.002 ||
          Math.abs(targetScroll - currentScroll) > 0.002)
      ) {
        rafId = window.requestAnimationFrame(flush);
      }
    };

    const schedule = () => {
      if (!rafId && inViewport && !docHidden) rafId = window.requestAnimationFrame(flush);
    };

    const onPointerMove = (e: PointerEvent) => {
      if (docHidden || !inViewport) return;
      if (!cachedRect) cachedRect = stageEl.getBoundingClientRect();
      if (!cachedRect.width || !cachedRect.height) return;
      targetX = ((e.clientX - cachedRect.left) / cachedRect.width - 0.5) * 2;
      targetY = ((e.clientY - cachedRect.top) / cachedRect.height - 0.5) * 2;
      schedule();
    };

    const onPointerLeave = () => {
      targetX = 0;
      targetY = 0;
      schedule();
    };

    const onScroll = () => {
      cachedRect = null;
      const scrollY = window.scrollY || window.pageYOffset || 0;
      targetScroll = Math.max(0, Math.min(1, scrollY / stageHeight));
      schedule();
    };

    const onResize = () => {
      cachedRect = null;
      stageHeight = Math.max(1, stageEl.clientHeight || window.innerHeight || 720);
      onScroll();
    };

    const onVisibilityChange = () => {
      docHidden = document.hidden;
      if (docHidden) {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        clearScheduled();
      } else if (inViewport) {
        onScroll();
        if (sceneRef.current && !manualPinnedRef.current) {
          playFromCase(activeCaseIdxRef.current);
        }
      }
    };

    let io: IntersectionObserver | null = null;
    if (typeof IntersectionObserver !== 'undefined') {
      io = new IntersectionObserver(
        (entries) => {
          const nextInViewport = entries[0]?.isIntersecting ?? true;
          if (nextInViewport === inViewport) return;
          inViewport = nextInViewport;
          heroVisibleRef.current = inViewport;
          if (!inViewport) {
            if (rafId) {
              window.cancelAnimationFrame(rafId);
              rafId = 0;
            }
            clearScheduled();
          } else if (!docHidden) {
            onScroll();
            if (sceneRef.current && !manualPinnedRef.current) {
              playFromCase(activeCaseIdxRef.current);
            }
          }
        },
        { threshold: 0.01 }
      );
      io.observe(stageEl);
    }

    onScroll();
    stageEl.addEventListener('pointermove', onPointerMove, { passive: true });
    stageEl.addEventListener('pointerleave', onPointerLeave, { passive: true });
    window.addEventListener('resize', onResize, { passive: true });
    window.addEventListener('scroll', onScroll, { passive: true });
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange);
    }

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      io?.disconnect();
      stageEl.removeEventListener('pointermove', onPointerMove);
      stageEl.removeEventListener('pointerleave', onPointerLeave);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('scroll', onScroll);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
    };
  }, [clearScheduled, playFromCase]);

  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    const initial = GLYPH_SWAP_CASES[0];
    let handle: KineticTypingHandle | null = null;
    try {
      handle = createVoxelTypingScene(
        el,
        `${initial.lookalikeDomain}\n${initial.ruleLabel}`,
        {
          onContextLost: () => setWebglUnavailable(true),
          onContextRestored: () => setWebglUnavailable(false),
        }
      );
      handle?.setHighlightIndices(initial.highlightIndices);
    } catch {
      handle = null;
    }

    if (!handle) {
      setWebglUnavailable(true);
      return;
    }

    sceneRef.current = handle;
    const unregisterHandle = disposal.registerHandle(handle);

    let cancelled = false;
    const readyPromise =
      document.fonts && document.fonts.ready
        ? Promise.race([
            document.fonts.ready,
            new Promise<void>((resolve) => window.setTimeout(resolve, 300)),
          ])
        : Promise.resolve();

    void readyPromise.then(() => {
      if (!cancelled) {
        playFromCase(0);
      }
    });

    if (document.fonts && document.fonts.ready) {
      void document.fonts.ready.then(() => {
        if (!cancelled) {
          handle.refreshFont();
        }
      });
    }

    return () => {
      cancelled = true;
      runIdRef.current += 1;
      clearScheduled();
      unregisterHandle();
      sceneRef.current = null;
    };
  }, [playFromCase, clearScheduled, disposal]);

  const handleSelectCase = (idx: number) => {
    manualPinnedRef.current = true;
    runIdRef.current += 1;
    clearScheduled();
    activeCaseIdxRef.current = idx;
    setActiveCaseIdx(idx);
    setPhase('decomposed');
    syncSceneCase(idx, 'decomposed');
  };

  const handleInvestigate = () => {
    if (onInvestigateDomain) {
      onInvestigateDomain();
      return;
    }
    document
      .getElementById('proteus-workbench')
      ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  };

  const handleInspectSample = () => {
    if (onInspectSampleCase) {
      onInspectSampleCase();
      return;
    }
    document
      .getElementById('demo-dashboard')
      ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const activeCase = GLYPH_SWAP_CASES[activeCaseIdx] ?? GLYPH_SWAP_CASES[0];

  return (
    <section
      id="proteus-intro"
      className="voxel-hero"
      aria-label="PROTEUS Domain Impersonation Investigation"
    >
      <div ref={stageRef} className="voxel-stage">
        <div className="voxel-stage-atmosphere" aria-hidden="true" />
        <div
          ref={mountRef}
          className={`voxel-canvas ${webglUnavailable ? 'is-hidden' : ''}`}
        />

        {webglUnavailable && (
          <div className="voxel-fallback-wordmark" aria-hidden="true">
            <span className="voxel-fallback-domain">
              {phase === 'base'
                ? activeCase.baseDomain
                : renderDomainWithHighlights(
                    activeCase.lookalikeDomain,
                    activeCase.highlightIndices
                  )}
            </span>
            <span className="voxel-fallback-rule">{activeCase.ruleLabel}</span>
          </div>
        )}

        <div className="voxel-hero-grid">
          <div className="voxel-hero-copy">
            <h1 className="voxel-hero-title">
              Find the domains impersonating your brand.
            </h1>
            <p className="voxel-hero-subhead">
              Generate lookalike permutations, verify live DNS/RDAP/TLS evidence, and trace shared infrastructure.
            </p>
            <div className="voxel-hero-actions">
              <button
                type="button"
                className="studio-btn-primary"
                onClick={handleInvestigate}
              >
                <span>Investigate a domain</span>
                <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
              </button>
              <button
                type="button"
                className="studio-btn-obsidian"
                onClick={handleInspectSample}
              >
                <span>Inspect sample case</span>
                <ArrowDown size={14} className="studio-btn-icon" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div
            className="voxel-glyph-telemetry"
            aria-label="Interactive glyph-swap permutation examples"
          >
            <div className="voxel-glyph-readout">
              <span className="voxel-glyph-vector">{activeCase.vectorTag}</span>
              <div className="voxel-glyph-transform">
                <span className="voxel-glyph-base">{activeCase.baseDomain}</span>
                <span className="voxel-glyph-arrow" aria-hidden="true">
                  →
                </span>
                <span className="voxel-glyph-variant">
                  {renderDomainWithHighlights(
                    activeCase.lookalikeDomain,
                    activeCase.highlightIndices
                  )}
                </span>
              </div>
              <div className="voxel-glyph-meta">
                <span>{activeCase.asciiForm}</span>
                <span aria-hidden="true">·</span>
                <span>{activeCase.note}</span>
              </div>
            </div>

            <div className="voxel-glyph-tabs" role="tablist" aria-label="Glyph substitution examples">
              {GLYPH_SWAP_CASES.map((item, idx) => {
                const isSelected = idx === activeCaseIdx;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="tab"
                    aria-selected={isSelected}
                    className={`voxel-glyph-tab${isSelected ? ' is-active' : ''}`}
                    onClick={() => handleSelectCase(idx)}
                  >
                    <span className="voxel-glyph-tab-rule">{item.ruleLabel}</span>
                    <span className="voxel-glyph-tab-domain">{item.lookalikeDomain}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
