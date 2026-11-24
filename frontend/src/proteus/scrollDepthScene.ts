import * as THREE from 'three';

export interface ScrollDepthHandle {
  setScrollState: (progress: number, visibility: number) => void;
  setPointerNormalized: (nx: number, ny: number) => void;
  dispose: () => void;
}

// Pre-allocated scratch transforms (zero per-frame allocations)
const _instMatrix = new THREE.Matrix4();
const _instPos = new THREE.Vector3();
const _instQuat = new THREE.Quaternion();
const _instEuler = new THREE.Euler();
const _instScale = new THREE.Vector3();

interface InstanceSpec {
  baseX: number;
  startY: number;
  yTravel: number;
  z: number;
  scale: number;
  phase: number;
  rotX: number;
  rotY: number;
  rotZ: number;
}

const INSTANCE_SPECS: readonly InstanceSpec[] = [
  {
    baseX: 3.9,
    startY: 2.2,
    yTravel: -5.4,
    z: -10.5,
    scale: 2.25,
    phase: 0.4,
    rotX: 0.14,
    rotY: -0.2,
    rotZ: 0.08,
  },
  {
    baseX: -4.2,
    startY: -2.6,
    yTravel: 4.8,
    z: -14.0,
    scale: 2.85,
    phase: 2.1,
    rotX: -0.11,
    rotY: 0.16,
    rotZ: -0.07,
  },
];

function detectSoftwareWebGL(): boolean {
  try {
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl2') || c.getContext('webgl');
    if (!gl) return true;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param) || '');
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
}

export function createScrollDepthStage(
  backContainer: HTMLElement
): ScrollDepthHandle | null {
  const swGl = detectSoftwareWebGL();
  const maxDpr = swGl ? 1 : 1.5;

  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({
      antialias: !swGl,
      alpha: true,
      powerPreference: 'high-performance',
      stencil: false,
      depth: true,
    });
  } catch {
    return null;
  }

  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, maxDpr));
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.setClearColor(0x000000, 0);

  const canvas = renderer.domElement;
  canvas.style.width = '100%';
  canvas.style.height = '100%';
  canvas.style.display = 'block';
  canvas.setAttribute('aria-hidden', 'true');
  backContainer.appendChild(canvas);

  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(0x07080a, 0.022);

  const camera = new THREE.PerspectiveCamera(40, 1, 0.5, 60);
  camera.position.set(0, 0, 8);

  // Calm dark-obsidian lighting with subtle sky-cyan rim depth
  const ambient = new THREE.AmbientLight(0x64748b, 0.55);
  const keyLight = new THREE.DirectionalLight(0xe0f2fe, 1.25);
  keyLight.position.set(-5, 7, 6);
  const cyanRim = new THREE.DirectionalLight(0x38bdf8, 1.45);
  cyanRim.position.set(7, -3, -5);
  const indigoFill = new THREE.DirectionalLight(0x818cf8, 0.7);
  indigoFill.position.set(-6, -5, 2);
  scene.add(ambient, keyLight, cyanRim, indigoFill);

  // Single low-poly geometry + single InstancedMesh (2 cohesive 3D octahedra)
  const geometry = new THREE.OctahedronGeometry(1, 0);
  const material = new THREE.MeshStandardMaterial({
    color: 0x0a1628,
    roughness: 0.28,
    metalness: 0.78,
    emissive: 0x072038,
    emissiveIntensity: 0.48,
    flatShading: true,
    transparent: true,
    opacity: 0.74,
  });

  const instancedMesh = new THREE.InstancedMesh(
    geometry,
    material,
    INSTANCE_SPECS.length
  );
  instancedMesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
  scene.add(instancedMesh);

  // ============================================================
  // STATE INITIALIZATION (BEFORE RESIZE) & RESOURCE-SAFE LOOP
  // ============================================================
  let reducedMotion =
    typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false;
  const motionMq =
    typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)')
      : null;

  let docHidden = typeof document !== 'undefined' ? document.hidden : false;
  let targetScroll = 0;
  let currentScroll = 0;
  let targetVis = 0;
  let currentVis = 0;
  let lastAppliedOp = -1;
  let targetNx = 0;
  let targetNy = 0;
  let currentNx = 0;
  let currentNy = 0;
  let elapsed = 0;
  let rafId = 0;
  let disposed = false;
  let lastTime = performance.now();

  let width = 1;
  let height = 1;
  let aspectFactor = 1;

  const resize = () => {
    const rect = backContainer.getBoundingClientRect();
    width = Math.max(1, Math.round(rect.width || window.innerWidth || 1));
    height = Math.max(1, Math.round(rect.height || window.innerHeight || 1));
    const aspect = width / height;
    aspectFactor = Math.max(0.58, Math.min(1.15, aspect / 1.45));

    camera.aspect = aspect;
    camera.updateProjectionMatrix();

    const dpr = Math.min(window.devicePixelRatio || 1, maxDpr);
    renderer.setPixelRatio(dpr);
    renderer.setSize(width, height, false);
  };
  resize();

  let resizeObserver: ResizeObserver | null = null;
  if (typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(resize);
    resizeObserver.observe(backContainer);
  } else {
    window.addEventListener('resize', resize);
  }

  const renderFrame = (dt: number) => {
    if (disposed) return;

    if (!reducedMotion) {
      elapsed += dt;
      currentScroll = THREE.MathUtils.damp(currentScroll, targetScroll, 5.8, dt);
      currentVis = THREE.MathUtils.damp(currentVis, targetVis, 7.0, dt);
      currentNx = THREE.MathUtils.damp(currentNx, targetNx, 3.8, dt);
      currentNy = THREE.MathUtils.damp(currentNy, targetNy, 3.8, dt);
    } else {
      currentScroll = targetScroll;
      currentVis = targetVis;
      currentNx = 0;
      currentNy = 0;
    }

    const op = Math.round(currentVis * 1000) / 1000;
    if (Math.abs(op - lastAppliedOp) >= 0.002) {
      backContainer.style.opacity = op.toFixed(3);
      lastAppliedOp = op;
    }

    if (currentVis <= 0.002) {
      return;
    }

    camera.position.set(currentNx * 0.45, -currentNy * 0.35, 8);
    camera.lookAt(0, 0, -12);

    const responsiveScale = width < 768 ? 0.72 : 1;

    for (let i = 0; i < INSTANCE_SPECS.length; i++) {
      const spec = INSTANCE_SPECS[i];
      const swayX = reducedMotion
        ? 0
        : Math.sin(elapsed * 0.24 + spec.phase) * 0.32;
      const swayY = reducedMotion
        ? 0
        : Math.cos(elapsed * 0.2 + spec.phase) * 0.22;

      const x =
        spec.baseX * aspectFactor +
        swayX +
        (i === 0 ? -currentScroll * 1.15 : currentScroll * 1.05);
      const y = spec.startY + currentScroll * spec.yTravel + swayY;

      _instPos.set(x, y, spec.z);
      _instEuler.set(
        spec.phase + elapsed * spec.rotX + currentScroll * 1.6 + currentNy * 0.18,
        spec.phase + elapsed * spec.rotY + currentScroll * 1.9 + currentNx * 0.22,
        elapsed * spec.rotZ
      );
      _instQuat.setFromEuler(_instEuler);
      _instScale.setScalar(spec.scale * responsiveScale);

      _instMatrix.compose(_instPos, _instQuat, _instScale);
      instancedMesh.setMatrixAt(i, _instMatrix);
    }
    instancedMesh.instanceMatrix.needsUpdate = true;

    renderer.render(scene, camera);
  };

  renderFrame(0);

  const shouldRun = () => !disposed && !docHidden && !reducedMotion;

  const stopLoop = () => {
    if (rafId) {
      window.cancelAnimationFrame(rafId);
      rafId = 0;
    }
  };

  const tick = (now: number) => {
    if (!shouldRun()) {
      rafId = 0;
      return;
    }
    const dt = Math.min(0.05, Math.max(0.001, (now - lastTime) * 0.001));
    lastTime = now;
    renderFrame(dt);
    rafId = window.requestAnimationFrame(tick);
  };

  const startLoop = () => {
    if (!shouldRun() || rafId) return;
    lastTime = performance.now();
    rafId = window.requestAnimationFrame(tick);
  };

  const onMotionChange = (e: MediaQueryListEvent) => {
    reducedMotion = e.matches;
    if (reducedMotion) {
      stopLoop();
      renderFrame(0);
    } else {
      startLoop();
    }
  };
  motionMq?.addEventListener('change', onMotionChange);

  const onVisibilityChange = () => {
    docHidden = document.hidden;
    if (docHidden) {
      stopLoop();
    } else {
      startLoop();
    }
  };
  document.addEventListener('visibilitychange', onVisibilityChange);

  startLoop();

  return {
    setScrollState(progress: number, visibility: number) {
      targetScroll = Math.max(0, Math.min(1, progress));
      targetVis = Math.max(0, Math.min(1, visibility));
      if (reducedMotion && !disposed && !docHidden) {
        renderFrame(0);
      }
    },
    setPointerNormalized(nx: number, ny: number) {
      targetNx = Math.max(-1, Math.min(1, nx));
      targetNy = Math.max(-1, Math.min(1, ny));
    },
    dispose() {
      disposed = true;
      stopLoop();
      motionMq?.removeEventListener('change', onMotionChange);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      if (resizeObserver) {
        resizeObserver.disconnect();
      } else {
        window.removeEventListener('resize', resize);
      }

      geometry.dispose();
      material.dispose();
      instancedMesh.dispose();
      renderer.dispose();
      const gl = renderer.getContext();
      gl?.getExtension('WEBGL_lose_context')?.loseContext();
      if (canvas.parentElement === backContainer) {
        backContainer.removeChild(canvas);
      }
    },
  };
}
