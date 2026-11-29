import { useEffect, useRef } from 'react';
import {
  createScrollDepthStage,
  type ScrollDepthHandle,
} from '../proteus/scrollDepthScene.ts';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';

export function ScrollDepthStage() {
  const bgLayerRef = useRef<HTMLDivElement | null>(null);
  const frontLayerRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<ScrollDepthHandle | null>(null);
  const disposal = useThreeDisposal();

  useEffect(() => {
    const bgLayer = bgLayerRef.current;
    const frontLayer = frontLayerRef.current;
    if (!bgLayer) return;

    const handle = createScrollDepthStage(bgLayer, frontLayer);
    sceneRef.current = handle;
    const unregisterHandle = disposal.registerHandle(handle);

    let vh = window.innerHeight || 900;
    let vw = window.innerWidth || 1280;
    let docHeight = Math.max(
      1,
      document.documentElement.scrollHeight - vh
    );

    let rafId = 0;
    let metricsDirty = false;
    let scrollDirty = true;
    let pointerDirty = false;
    let lastPx = vw * 0.5;
    let lastPy = vh * 0.5;

    const flush = () => {
      rafId = 0;
      if (metricsDirty) {
        metricsDirty = false;
        vh = window.innerHeight || 900;
        vw = window.innerWidth || 1280;
        docHeight = Math.max(1, document.documentElement.scrollHeight - vh);
        scrollDirty = true;
      }
      if (scrollDirty) {
        scrollDirty = false;
        const scrollTop = window.scrollY || window.pageYOffset || 0;
        const progress = Math.max(0, Math.min(1, scrollTop / docHeight));
        const visibility = Math.max(
          0,
          Math.min(1, (scrollTop - vh * 0.45) / (vh * 0.45))
        );
        sceneRef.current?.setScrollState(progress, visibility);
      }
      if (pointerDirty) {
        pointerDirty = false;
        const nx = (lastPx / (vw || 1) - 0.5) * 2;
        const ny = (lastPy / (vh || 1) - 0.5) * 2;
        sceneRef.current?.setPointerNormalized(nx, ny);
      }
    };

    const scheduleFlush = () => {
      if (rafId) return;
      rafId = window.requestAnimationFrame(flush);
    };

    const onScroll = () => {
      scrollDirty = true;
      scheduleFlush();
    };

    const onResize = () => {
      metricsDirty = true;
      scheduleFlush();
    };

    const onPointerMove = (e: PointerEvent) => {
      lastPx = e.clientX;
      lastPy = e.clientY;
      pointerDirty = true;
      scheduleFlush();
    };

    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(onResize);
      ro.observe(document.documentElement);
    }

    // Track visible foreground WebGL canvases so multiple WebGL loops never run concurrently
    const activeForeground = new Set<Element>();
    const syncSuppression = () => {
      sceneRef.current?.setSuppressed(activeForeground.size > 0);
    };

    let sectionObserver: IntersectionObserver | null = null;
    const observedEls = new Set<Element>();
    if (typeof IntersectionObserver !== 'undefined') {
      sectionObserver = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (entry.isIntersecting) {
              activeForeground.add(entry.target);
            } else {
              activeForeground.delete(entry.target);
            }
          }
          syncSuppression();
        },
        { threshold: 0.04 }
      );
    }

    const refreshObservedWebglTargets = () => {
      if (!sectionObserver) return;
      const targets = document.querySelectorAll(
        '#proteus-intro, #demo-workbench-shell .geo-globe-mount, .hiw-canvas-mount, .ea-canvas-mount'
      );
      const nextSet = new Set(targets);
      for (const el of Array.from(observedEls)) {
        if (!nextSet.has(el)) {
          sectionObserver.unobserve(el);
          observedEls.delete(el);
          activeForeground.delete(el);
        }
      }
      for (const el of targets) {
        if (!observedEls.has(el)) {
          observedEls.add(el);
          sectionObserver.observe(el);
        }
      }
      syncSuppression();
    };

    refreshObservedWebglTargets();

    let domObserver: MutationObserver | null = null;
    const observeRoot =
      document.querySelector('.proteus-home-canvas') ??
      document.getElementById('demo-dashboard');
    if (observeRoot && typeof MutationObserver !== 'undefined') {
      domObserver = new MutationObserver(refreshObservedWebglTargets);
      domObserver.observe(observeRoot, { childList: true, subtree: true });
    }

    flush();

    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onResize, { passive: true });
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      ro?.disconnect();
      domObserver?.disconnect();
      sectionObserver?.disconnect();
      activeForeground.clear();
      observedEls.clear();
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('pointermove', onPointerMove);
      unregisterHandle();
      sceneRef.current = null;
    };
  }, [disposal]);

  return (
    <>
      <div
        ref={bgLayerRef}
        className="scroll-depth-back"
        aria-hidden="true"
      />
      <div
        ref={frontLayerRef}
        className="scroll-depth-front"
        aria-hidden="true"
      />
    </>
  );
}
