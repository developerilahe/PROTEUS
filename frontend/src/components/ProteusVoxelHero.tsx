import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowDown } from 'lucide-react';
import {
  createVoxelTypingScene,
  type KineticTypingHandle,
} from '../proteus/voxelTypingScene.ts';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';

interface ProteusVoxelHeroProps {
  onScrollToSpecimen?: () => void;
}

interface HeroSlide {
  id: string;
  headline: string;
  holdMs: number;
  typeMs: number;
  appendFromPrev?: boolean;
  wordFrames?: string[];
}

const HERO_SLIDES: HeroSlide[] = [
  {
    id: '01',
    headline: 'PROTEUS',
    holdMs: 700,
    typeMs: 52,
  },
  {
    id: '02',
    headline: 'PROTEUS\nby entropy.',
    holdMs: 1950,
    typeMs: 44,
    appendFromPrev: true,
  },
  {
    id: '03',
    headline: 'DECEPTION HAS\nA PATTERN.',
    holdMs: 2150,
    typeMs: 145,
    wordFrames: ['DECEPTION', 'DECEPTION HAS', 'DECEPTION HAS\nA', 'DECEPTION HAS\nA PATTERN.'],
  },
];

export function ProteusVoxelHero({ onScrollToSpecimen }: ProteusVoxelHeroProps) {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const mountRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<KineticTypingHandle | null>(null);
  const timeoutRef = useRef<number | null>(null);
  const runIdRef = useRef<number>(0);
  const activeSlideIdxRef = useRef<number>(0);
  const heroVisibleRef = useRef<boolean>(true);
  const disposal = useThreeDisposal();

  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);

  const clearScheduled = useCallback(() => {
    if (timeoutRef.current !== null) {
      window.clearTimeout(timeoutRef.current);
      timeoutRef.current = null;
    }
  }, []);

  const playFromSlide = useCallback(
    (startIdx: number) => {
      clearScheduled();
      const myRun = ++runIdRef.current;

      const schedule = (fn: () => void, ms: number) => {
        timeoutRef.current = window.setTimeout(() => {
          if (runIdRef.current !== myRun) return;
          fn();
        }, ms);
      };

      const runSlide = (idx: number, prevHeadline: string) => {
        if (runIdRef.current !== myRun) return;
        activeSlideIdxRef.current = idx;
        if (!heroVisibleRef.current || (typeof document !== 'undefined' && document.hidden)) {
          return;
        }
        const slide = HERO_SLIDES[idx];

        const typeStep = (len: number) => {
          if (runIdRef.current !== myRun) return;
          const next = slide.headline.slice(0, len);
          sceneRef.current?.setText(next);

          if (len < slide.headline.length) {
            const ch = slide.headline[len];
            const delay = ch === '\n' ? 95 : slide.typeMs;
            schedule(() => typeStep(len + 1), delay);
          } else {
            schedule(() => {
              const nextIdx = (idx + 1) % HERO_SLIDES.length;
              runSlide(nextIdx, slide.headline);
            }, slide.holdMs);
          }
        };

        const runWordFrames = (frameIdx: number) => {
          if (runIdRef.current !== myRun) return;
          const frames = slide.wordFrames;
          if (!frames || frameIdx >= frames.length) {
            schedule(() => {
              const nextIdx = (idx + 1) % HERO_SLIDES.length;
              runSlide(nextIdx, slide.headline);
            }, slide.holdMs);
            return;
          }
          sceneRef.current?.setText(frames[frameIdx]);
          schedule(() => runWordFrames(frameIdx + 1), slide.typeMs);
        };

        if (
          slide.appendFromPrev &&
          prevHeadline &&
          slide.headline.startsWith(prevHeadline)
        ) {
          const startLen = Math.min(slide.headline.length, prevHeadline.length + 1);
          typeStep(startLen);
        } else if (slide.wordFrames && slide.wordFrames.length > 0) {
          runWordFrames(0);
        } else {
          // Lock up the full wide-extended PROTEUS wordmark immediately without collapsing to 'P'
          sceneRef.current?.setText(slide.headline);
          schedule(() => {
            const nextIdx = (idx + 1) % HERO_SLIDES.length;
            runSlide(nextIdx, slide.headline);
          }, slide.holdMs);
        }
      };

      sceneRef.current?.setText(HERO_SLIDES[startIdx].headline);
      runSlide(startIdx, '');
    },
    [clearScheduled]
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
        if (sceneRef.current) playFromSlide(activeSlideIdxRef.current);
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
            if (sceneRef.current) playFromSlide(activeSlideIdxRef.current);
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
  }, [clearScheduled, playFromSlide]);

  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    let handle: KineticTypingHandle | null = null;
    try {
      handle = createVoxelTypingScene(el, 'PROTEUS', {
        onContextLost: () => setWebglUnavailable(true),
        onContextRestored: () => setWebglUnavailable(false),
      });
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
        playFromSlide(0);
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
  }, [playFromSlide, clearScheduled, disposal]);

  const handleScrollCue = () => {
    if (onScrollToSpecimen) {
      onScrollToSpecimen();
      return;
    }
    document
      .getElementById('demo-dashboard')
      ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <section
      id="proteus-intro"
      className="voxel-hero"
      aria-label="PROTEUS Brand Intelligence Hero"
    >
      <h1 className="sr-only">PROTEUS — Catch lookalike domains before phishing hits.</h1>
      <div ref={stageRef} className="voxel-stage">
        <div className="voxel-stage-atmosphere" aria-hidden="true" />
        <div
          ref={mountRef}
          className={`voxel-canvas ${webglUnavailable ? 'is-hidden' : ''}`}
        />

        {webglUnavailable && (
          <div className="voxel-fallback-wordmark" aria-hidden="true">
            <span>DECEPTION HAS</span>
            <span>A PATTERN.</span>
          </div>
        )}

        <div className="voxel-hero-eyebrow" aria-hidden="true">
          <span className="voxel-eyebrow-rule" />
          <span className="voxel-eyebrow-text">BRAND IMPERSONATION INTELLIGENCE</span>
          <span className="voxel-eyebrow-rule" />
        </div>

        <button
          type="button"
          className="voxel-scroll-cue"
          onClick={handleScrollCue}
          aria-label="Explore the example.com demo specimen (static demo data)"
        >
          <span className="voxel-scroll-cue-stem" aria-hidden="true" />
          <span className="voxel-scroll-cue-label">Explore Demo</span>
          <ArrowDown size={13} className="voxel-scroll-cue-icon" aria-hidden="true" />
        </button>
      </div>
    </section>
  );
}
