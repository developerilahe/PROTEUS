import { useCallback, useEffect, useRef, useState } from 'react';
import {
  createVoxelTypingScene,
  type KineticTypingHandle,
} from '../proteus/voxelTypingScene.ts';

interface ProteusVoxelHeroProps {
  onOpenHowItWorks?: () => void;
}

interface HeroSlide {
  headline: string;
  holdMs: number;
  typeMs: number;
  appendFromPrev?: boolean;
}

// 3D hero sequence: type "PROTEUS" at top, append "by entropy." beneath it, then switch to "DECEPTION HAS A PATTERN."
const HERO_SLIDES: HeroSlide[] = [
  {
    headline: 'PROTEUS',
    holdMs: 700,
    typeMs: 52,
  },
  {
    headline: 'PROTEUS\nby entropy.',
    holdMs: 1850,
    typeMs: 44,
    appendFromPrev: true,
  },
  {
    headline: 'DECEPTION HAS\nA PATTERN.',
    holdMs: 2050,
    typeMs: 42,
  },
];

export function ProteusVoxelHero({ onOpenHowItWorks }: ProteusVoxelHeroProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<KineticTypingHandle | null>(null);
  const timeoutRef = useRef<number | null>(null);
  const runIdRef = useRef<number>(0);

  const [slideIndex, setSlideIndex] = useState<number>(0);

  const clearScheduled = useCallback(() => {
    if (timeoutRef.current !== null) {
      window.clearTimeout(timeoutRef.current);
      timeoutRef.current = null;
    }
  }, []);

  // Plays slides from a given index; runIdRef cancels stale timers on manual jumps or unmount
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
        setSlideIndex(idx);

        // Reveal characters sequentially with a short pause on line breaks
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
          // Keep existing headline intact and type the new line right beneath it
          const startLen = Math.min(slide.headline.length, prevHeadline.length + 1);
          typeStep(startLen);
        } else if (prevHeadline) {
          // Retire all previous letters together in one depth sweep before typing the next slide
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

    const handle = createVoxelTypingScene(el, '');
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
      <div ref={mountRef} className="voxel-canvas" />

      {onOpenHowItWorks && (
        <div className="voxel-top-nav">
          <a
            href="/how-it-works"
            className="voxel-how-link"
            onClick={(e) => {
              e.preventDefault();
              onOpenHowItWorks();
            }}
          >
            How It Works
          </a>
        </div>
      )}

      {/* Minimal Bottom Slide Indicator */}
      <nav className="voxel-bottom-dock" aria-label="Intro sequence">
        <div className="voxel-slide-dots" role="group" aria-label="Intro slides">
          {HERO_SLIDES.map((s, idx) => (
            <button
              key={s.headline}
              type="button"
              className={`voxel-slide-dot ${slideIndex === idx ? 'is-active' : ''}`}
              onClick={() => playFromSlide(idx)}
              aria-label={`Show message ${idx + 1}`}
            />
          ))}
        </div>
      </nav>
    </section>
  );
}
