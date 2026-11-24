import { useEffect, useRef } from 'react';
import {
  createScrollDepthStage,
  type ScrollDepthHandle,
} from '../proteus/scrollDepthScene.ts';

export function ScrollDepthStage() {
  const bgLayerRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<ScrollDepthHandle | null>(null);

  useEffect(() => {
    const bgLayer = bgLayerRef.current;
    if (!bgLayer) return;

    const handle = createScrollDepthStage(bgLayer);
    sceneRef.current = handle;

    let vh = window.innerHeight || 900;
    let docHeight = Math.max(
      1,
      document.documentElement.scrollHeight - vh
    );

    const syncMetrics = () => {
      vh = window.innerHeight || 900;
      docHeight = Math.max(
        1,
        document.documentElement.scrollHeight - vh
      );
    };

    const syncScroll = () => {
      const scrollTop = window.scrollY || window.pageYOffset || 0;
      const progress = Math.max(0, Math.min(1, scrollTop / docHeight));
      const visibility = Math.max(
        0,
        Math.min(1, (scrollTop - vh * 0.22) / (vh * 0.5))
      );
      sceneRef.current?.setScrollState(progress, visibility);
    };

    const onResize = () => {
      syncMetrics();
      syncScroll();
    };

    const onPointerMove = (e: PointerEvent) => {
      const w = window.innerWidth || 1;
      const h = window.innerHeight || 1;
      const nx = (e.clientX / w - 0.5) * 2;
      const ny = (e.clientY / h - 0.5) * 2;
      sceneRef.current?.setPointerNormalized(nx, ny);
    };

    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(onResize);
      ro.observe(document.documentElement);
    }

    syncMetrics();
    syncScroll();

    window.addEventListener('scroll', syncScroll, { passive: true });
    window.addEventListener('resize', onResize, { passive: true });
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    return () => {
      ro?.disconnect();
      window.removeEventListener('scroll', syncScroll);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('pointermove', onPointerMove);
      handle?.dispose();
      sceneRef.current = null;
    };
  }, []);

  return (
    <div
      ref={bgLayerRef}
      className="scroll-depth-back"
      aria-hidden="true"
    />
  );
}
