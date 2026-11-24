import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowDown } from 'lucide-react';
import {
  createVoxelTypingScene,
  type KineticTypingHandle,
} from '../proteus/voxelTypingScene.ts';

interface ProteusVoxelHeroProps {
  onScrollToSpecimen?: () => void;
}

interface HeroSlide {
  id: string;
  headline: string;
  holdMs: number;
  typeMs: number;
  appendFromPrev?: boolean;
}

const HERO_SLIDES: HeroSlide[] = [
  {
    id: '01',
    headline: 'PROTEUS',
    holdMs: 750,
    typeMs: 52,
  },
  {
    id: '02',
    headline: 'PROTEUS\nby entropy.',
    holdMs: 1850,
    typeMs: 44,
    appendFromPrev: true,
  },
  {
    id: '03',
    headline: 'DECEPTION HAS\nA PATTERN.',
    holdMs: 2150,
    typeMs: 42,
  },
];

export function ProteusVoxelHero({
  onScrollToSpecimen,
}: ProteusVoxelHeroProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<KineticTypingHandle | null>(null);
  const timeoutRef = useRef<number | null>(null);
  const runIdRef = useRef<number>(0);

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

        if (
          slide.appendFromPrev &&
          prevHeadline &&
          slide.headline.startsWith(prevHeadline)
        ) {
          const startLen = Math.min(slide.headline.length, prevHeadline.length + 1);
          typeStep(startLen);
        } else if (prevHeadline) {
          sceneRef.current?.setText('');
          schedule(() => typeStep(1), 150);
        } else {
          typeStep(1);
        }
      };

      sceneRef.current?.setText('');
      runSlide(startIdx, '');
    },
    [clearScheduled]
  );

  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    const handle = createVoxelTypingScene(el, '', {
      onContextLost: () => setWebglUnavailable(true),
      onContextRestored: () => setWebglUnavailable(false),
    });

    if (!handle) {
      setWebglUnavailable(true);
      return;
    }

    sceneRef.current = handle;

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
      handle.dispose();
      sceneRef.current = null;
    };
  }, [playFromSlide, clearScheduled]);

  return (
    <section
      id="proteus-intro"
      className="voxel-hero"
      aria-label="PROTEUS Brand Intelligence Hero"
    >
      <h1 className="sr-only">PROTEUS — Deception has a pattern.</h1>
      <div className="voxel-stage">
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
          onClick={onScrollToSpecimen}
          aria-label="Scroll to interactive specimen"
        >
          <span className="voxel-scroll-label">SCROLL</span>
          <span className="voxel-scroll-line" aria-hidden="true" />
          <ArrowDown size={14} className="voxel-scroll-icon" aria-hidden="true" />
        </button>
      </div>
    </section>
  );
}
