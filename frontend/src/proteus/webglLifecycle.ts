export interface WebGLCapabilities {
  available: boolean;
  software: boolean;
  maxDpr: number;
}

export type WebGLRole = 'foreground' | 'background';

export interface WebGLLoopState {
  canAnimate: boolean;
  isVisible: boolean;
  isDocHidden: boolean;
  reducedMotion: boolean;
  isPrimary: boolean;
}

export interface WebGLLoopGateOptions {
  element: HTMLElement;
  role: WebGLRole;
  threshold?: number | number[];
  onStateChange?: (state: WebGLLoopState) => void;
}

export interface WebGLLoopGateHandle {
  canAnimate: () => boolean;
  isVisible: () => boolean;
  isDocHidden: () => boolean;
  isReducedMotion: () => boolean;
  isPrimary: () => boolean;
  setPaused: (paused: boolean) => void;
  setContextLost: (lost: boolean) => void;
  markActive: () => void;
  dispose: () => void;
}

let cachedWebGLCapabilities: WebGLCapabilities | null = null;

/**
 * Probes WebGL availability and software-renderer fallback once per session
 * so multiple 3D mounts never allocate duplicate throwaway probe contexts.
 */
export function getWebGLCapabilities(): WebGLCapabilities {
  if (cachedWebGLCapabilities) {
    return cachedWebGLCapabilities;
  }

  if (typeof document === 'undefined') {
    cachedWebGLCapabilities = { available: false, software: true, maxDpr: 1 };
    return cachedWebGLCapabilities;
  }

  try {
    const probe = document.createElement('canvas');
    const gl = probe.getContext('webgl2') || probe.getContext('webgl');
    if (!gl) {
      cachedWebGLCapabilities = { available: false, software: true, maxDpr: 1 };
      return cachedWebGLCapabilities;
    }

    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param) || '');
    gl.getExtension('WEBGL_lose_context')?.loseContext();

    const software = /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
    cachedWebGLCapabilities = {
      available: true,
      software,
      maxDpr: software ? 1 : 1.5,
    };
  } catch {
    cachedWebGLCapabilities = { available: false, software: true, maxDpr: 1 };
  }

  return cachedWebGLCapabilities;
}

interface InternalGateEntry {
  id: number;
  role: WebGLRole;
  isVisible: boolean;
  intersectionRatio: number;
  externalPaused: boolean;
  contextLost: boolean;
  disposed: boolean;
  activationSeq: number;
  lastState: WebGLLoopState | null;
  onStateChange?: (state: WebGLLoopState) => void;
}

const activeGates = new Set<InternalGateEntry>();
let nextGateId = 1;
let activationCounter = 1;

let globalDocHidden =
  typeof document !== 'undefined' ? Boolean(document.hidden) : false;
let globalReducedMotion =
  typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
    : false;
let globalListenersAttached = false;
let motionMq: MediaQueryList | null = null;

function isGateEligible(entry: InternalGateEntry): boolean {
  return (
    !entry.disposed &&
    entry.isVisible &&
    !entry.contextLost &&
    !entry.externalPaused
  );
}

function statesEqual(a: WebGLLoopState | null, b: WebGLLoopState): boolean {
  return (
    a !== null &&
    a.canAnimate === b.canAnimate &&
    a.isVisible === b.isVisible &&
    a.isDocHidden === b.isDocHidden &&
    a.reducedMotion === b.reducedMotion &&
    a.isPrimary === b.isPrimary
  );
}

function pickPrimaryForegroundId(): number | null {
  let winner: InternalGateEntry | null = null;
  for (const entry of activeGates) {
    if (entry.role !== 'foreground' || !isGateEligible(entry)) continue;
    if (!winner) {
      winner = entry;
      continue;
    }
    const ratioDelta = entry.intersectionRatio - winner.intersectionRatio;
    if (ratioDelta > 0.08) {
      winner = entry;
    } else if (
      Math.abs(ratioDelta) <= 0.08 &&
      entry.activationSeq > winner.activationSeq
    ) {
      winner = entry;
    }
  }
  return winner ? winner.id : null;
}

function hasVisibleForegroundGate(): boolean {
  for (const entry of activeGates) {
    if (entry.role === 'foreground' && !entry.disposed && entry.isVisible && !entry.contextLost) {
      return true;
    }
  }
  return false;
}

function computeGateState(
  entry: InternalGateEntry,
  primaryFgId: number | null,
  anyFgVisible: boolean
): WebGLLoopState {
  const isPrimary =
    entry.role === 'foreground'
      ? primaryFgId === entry.id
      : !anyFgVisible && isGateEligible(entry);
  const canAnimate =
    isGateEligible(entry) &&
    !globalDocHidden &&
    !globalReducedMotion &&
    isPrimary;

  return {
    canAnimate,
    isVisible: entry.isVisible,
    isDocHidden: globalDocHidden,
    reducedMotion: globalReducedMotion,
    isPrimary,
  };
}

function reconcileGates(): void {
  const primaryFgId = pickPrimaryForegroundId();
  const anyFgVisible = hasVisibleForegroundGate();

  for (const entry of Array.from(activeGates)) {
    if (entry.disposed) continue;
    const nextState = computeGateState(entry, primaryFgId, anyFgVisible);
    if (!statesEqual(entry.lastState, nextState)) {
      entry.lastState = nextState;
      entry.onStateChange?.(nextState);
    }
  }
}

function onGlobalVisibilityChange(): void {
  if (typeof document === 'undefined') return;
  globalDocHidden = document.hidden;
  reconcileGates();
}

function onGlobalMotionChange(e: MediaQueryListEvent): void {
  globalReducedMotion = e.matches;
  reconcileGates();
}

function attachGlobalListeners(): void {
  if (globalListenersAttached) return;
  globalListenersAttached = true;

  if (typeof document !== 'undefined') {
    globalDocHidden = Boolean(document.hidden);
    document.addEventListener('visibilitychange', onGlobalVisibilityChange);
  }
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    motionMq = window.matchMedia('(prefers-reduced-motion: reduce)');
    globalReducedMotion = motionMq.matches;
    motionMq.addEventListener('change', onGlobalMotionChange);
  }
}

function detachGlobalListenersIfEmpty(): void {
  if (!globalListenersAttached || activeGates.size > 0) return;
  globalListenersAttached = false;
  if (typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', onGlobalVisibilityChange);
  }
  motionMq?.removeEventListener('change', onGlobalMotionChange);
  motionMq = null;
}

/**
 * Coordinates IntersectionObserver, document.hidden, prefers-reduced-motion,
 * and single-primary foreground WebGL loop exclusivity across scenes.
 */
export function createWebGLLoopGate(
  options: WebGLLoopGateOptions
): WebGLLoopGateHandle {
  attachGlobalListeners();

  const entry: InternalGateEntry = {
    id: nextGateId++,
    role: options.role,
    isVisible: true,
    intersectionRatio: 1,
    externalPaused: false,
    contextLost: false,
    disposed: false,
    activationSeq: activationCounter++,
    lastState: null,
    onStateChange: options.onStateChange,
  };

  activeGates.add(entry);

  let intersectionObserver: IntersectionObserver | null = null;
  if (typeof IntersectionObserver !== 'undefined') {
    intersectionObserver = new IntersectionObserver(
      (entries) => {
        if (entry.disposed) return;
        const obsEntry = entries[0];
        if (!obsEntry) return;
        const nextVisible = obsEntry.isIntersecting;
        const nextRatio = obsEntry.isIntersecting ? obsEntry.intersectionRatio : 0;
        if (
          entry.isVisible === nextVisible &&
          Math.abs(entry.intersectionRatio - nextRatio) < 0.04
        ) {
          return;
        }
        entry.isVisible = nextVisible;
        entry.intersectionRatio = nextRatio;
        if (nextVisible) {
          entry.activationSeq = activationCounter++;
        }
        reconcileGates();
      },
      {
        threshold: options.threshold ?? [0, 0.04, 0.25, 0.5],
      }
    );
    intersectionObserver.observe(options.element);
  }

  reconcileGates();

  const getCurrentState = (): WebGLLoopState => {
    if (entry.lastState) return entry.lastState;
    return computeGateState(
      entry,
      pickPrimaryForegroundId(),
      hasVisibleForegroundGate()
    );
  };

  return {
    canAnimate: () => getCurrentState().canAnimate,
    isVisible: () => entry.isVisible,
    isDocHidden: () => globalDocHidden,
    isReducedMotion: () => globalReducedMotion,
    isPrimary: () => getCurrentState().isPrimary,
    setPaused(paused: boolean) {
      if (entry.disposed || entry.externalPaused === paused) return;
      entry.externalPaused = paused;
      if (!paused) {
        entry.activationSeq = activationCounter++;
      }
      reconcileGates();
    },
    setContextLost(lost: boolean) {
      if (entry.disposed || entry.contextLost === lost) return;
      entry.contextLost = lost;
      if (!lost) {
        entry.activationSeq = activationCounter++;
      }
      reconcileGates();
    },
    markActive() {
      if (entry.disposed) return;
      entry.activationSeq = activationCounter++;
      reconcileGates();
    },
    dispose() {
      if (entry.disposed) return;
      entry.disposed = true;
      entry.onStateChange = undefined;
      intersectionObserver?.disconnect();
      intersectionObserver = null;
      activeGates.delete(entry);
      detachGlobalListenersIfEmpty();
      reconcileGates();
    },
  };
}
