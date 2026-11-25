import * as THREE from 'three';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { createThreeDisposalService } from '../hooks/useThreeDisposal.ts';

// Pre-allocated scratch helpers (zero-GC in animation loop)
const _vA = new THREE.Vector3();
const _cExtrude = new THREE.Color();
const _raycaster = new THREE.Raycaster();
_raycaster.layers.set(1);
const _pointerNdc = new THREE.Vector2();
const _hoverHits: THREE.Intersection[] = [];

const PALETTE = {
  bg: 0x07080a,
  face: 0xf8fafc,
  subFace: 0xa5b4fc,
  extrudeTop: 0x38bdf8,
  extrudeMid: 0x151921,
  extrudeBottom: 0x07080a,
  cursor: 0x38bdf8,
  obsidian: 0x0b0f17,
  titanium: 0x182132,
  collar: 0x223047,
  halo: 0x818cf8,
};

const FONT_SPEC_BOLD = '800 172px "Syne", "Manrope", system-ui, sans-serif';
const FONT_SPEC_SUB = '500 172px "Manrope", system-ui, sans-serif';
const SUBLINE_SCALE = 0.36;
const WORLD_PER_PX = 1 / 26;
const EXTRUDE_LAYERS = 4;
const EXTRUDE_STEP_Z = 0.24;

interface WebGLCaps {
  available: boolean;
  software: boolean;
}

function detectWebGLCaps(): WebGLCaps {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
    if (!gl) return { available: false, software: true };
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param) || '');
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return {
      available: true,
      software: /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu),
    };
  } catch {
    return { available: false, software: true };
  }
}

/**
 * Restrained architectural spring-settle curve with tactile overshoot.
 */
function smoothSettle(t: number): number {
  if (t <= 0) return 0;
  if (t >= 1) return 1;
  const inv = 1 - t;
  const base = 1 - inv * inv * inv;
  const settle = Math.sin(t * Math.PI * 1.15) * 0.042 * inv;
  return base + settle;
}

interface GlyphAsset {
  texture: THREE.CanvasTexture | null;
  planeW: number;
  planeH: number;
  advance: number;
  isSpace: boolean;
}

let sharedMeasureCtx: CanvasRenderingContext2D | null = null;
function getMeasureCtx(): CanvasRenderingContext2D | null {
  if (sharedMeasureCtx) return sharedMeasureCtx;
  const c = document.createElement('canvas');
  c.width = 64;
  c.height = 64;
  sharedMeasureCtx = c.getContext('2d');
  return sharedMeasureCtx;
}

function measureKernedAdvance(
  prevChar: string | null,
  ch: string,
  fontSpec = FONT_SPEC_BOLD,
  extraTrack = 0
): number {
  const ctx = getMeasureCtx();
  if (!ctx) return ch === ' ' ? 1.8 : 4.2;
  ctx.font = fontSpec;
  if (!prevChar || prevChar === '\n' || prevChar === ' ') {
    return ctx.measureText(ch).width * WORLD_PER_PX + extraTrack;
  }
  const pairW = ctx.measureText(prevChar + ch).width;
  const prevW = ctx.measureText(prevChar).width;
  return Math.max(0.8, (pairW - prevW) * WORLD_PER_PX + extraTrack);
}

const glyphAssetCache = new Map<string, GlyphAsset>();

function createGlyphAsset(
  ch: string,
  maxAnisotropy: number,
  variant: 'bold' | 'sub' = 'bold'
): GlyphAsset {
  const cacheKey = `${variant}:${ch}`;
  const cached = glyphAssetCache.get(cacheKey);
  if (cached) return cached;

  const fontSpec = variant === 'sub' ? FONT_SPEC_SUB : FONT_SPEC_BOLD;

  if (ch === ' ') {
    const advance = measureKernedAdvance(null, ' ', fontSpec);
    const spaceAsset: GlyphAsset = {
      texture: null,
      planeW: 0,
      planeH: 0,
      advance,
      isSpace: true,
    };
    glyphAssetCache.set(cacheKey, spaceAsset);
    return spaceAsset;
  }

  const canvasW = 320;
  const canvasH = 320;
  const canvas = document.createElement('canvas');
  canvas.width = canvasW;
  canvas.height = canvasH;
  const ctx = canvas.getContext('2d');

  if (!ctx) {
    return {
      texture: null,
      planeW: 4,
      planeH: 4,
      advance: 4,
      isSpace: true,
    };
  }

  ctx.clearRect(0, 0, canvasW, canvasH);
  ctx.font = fontSpec;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'alphabetic';
  ctx.fillStyle = '#ffffff';
  ctx.fillText(ch, canvasW * 0.5, canvasH * 0.66);

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.anisotropy = maxAnisotropy;
  texture.minFilter = THREE.LinearMipmapLinearFilter;
  texture.magFilter = THREE.LinearFilter;
  texture.needsUpdate = true;

  const advance = measureKernedAdvance(null, ch, fontSpec);
  const asset: GlyphAsset = {
    texture,
    planeW: canvasW * WORLD_PER_PX,
    planeH: canvasH * WORLD_PER_PX,
    advance,
    isSpace: false,
  };
  glyphAssetCache.set(cacheKey, asset);
  return asset;
}

interface LetterActor {
  id: number;
  char: string;
  lineIndex: number;
  variant: 'bold' | 'sub';
  baseScale: number;
  group: THREE.Group | null;
  frontMat: THREE.MeshBasicMaterial | null;
  extrudeMats: THREE.MeshPhysicalMaterial[];
  advance: number;
  targetX: number;
  targetY: number;
  progress: number;
  springOffsetZ: number;
  springVelZ: number;
  hoverOffsetZ: number;
  hoverVelZ: number;
  hoverScale: number;
  hoverScaleVel: number;
  hoverTiltX: number;
  hoverTiltY: number;
  hoverGlow: number;
  exiting: boolean;
  isNewline: boolean;
  tiltX: number;
  tiltY: number;
}

interface WaveImpulse {
  x: number;
  startTime: number;
  strength: number;
}

export interface KineticTypingHandle {
  setText: (text: string) => void;
  refreshFont: () => void;
  setScrollProgress: (progress: number) => void;
  dispose: () => void;
}

export interface KineticSceneOptions {
  onContextLost?: () => void;
  onContextRestored?: () => void;
}

export function createVoxelTypingScene(
  mountEl: HTMLElement,
  initialText = '',
  options: KineticSceneOptions = {}
): KineticTypingHandle | null {
  const glCaps = detectWebGLCaps();
  if (!glCaps.available) return null;
  const isSoftwareGl = glCaps.software;

  const prefersReducedMotion =
    typeof window !== 'undefined' &&
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      powerPreference: 'high-performance',
    });
  } catch {
    return null;
  }

  const disposal = createThreeDisposalService();
  const getCappedDpr = () =>
    isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 1.5);

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(PALETTE.bg);
  scene.fog = new THREE.FogExp2(PALETTE.bg, 0.0044);

  let viewportW = Math.max(320, mountEl.clientWidth || 1280);
  let viewportH = Math.max(320, mountEl.clientHeight || 720);

  const camera = new THREE.PerspectiveCamera(38, viewportW / viewportH, 0.1, 350);
  camera.position.set(0, 0.6, 56);

  renderer.setSize(viewportW, viewportH);
  renderer.setPixelRatio(getCappedDpr());
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.08;
  renderer.domElement.style.display = 'block';
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  mountEl.appendChild(renderer.domElement);

  const pmrem = new THREE.PMREMGenerator(renderer);
  const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environment = envTex;
  scene.environmentIntensity = 0.72;
  pmrem.dispose();

  // Studio 3-point + reactive architectural rim lighting
  const hemiLight = new THREE.HemisphereLight(0xb8d0f2, 0x05070a, 0.45);
  scene.add(hemiLight);

  const keyLight = new THREE.DirectionalLight(0xeef6ff, 1.55);
  keyLight.position.set(18, 26, 28);
  scene.add(keyLight);

  const cyanRimLight = new THREE.PointLight(0x38bdf8, 11.5, 115, 1.25);
  cyanRimLight.position.set(12, 8, -12);
  scene.add(cyanRimLight);

  const indigoRimLight = new THREE.PointLight(0x818cf8, 7.2, 115, 1.35);
  indigoRimLight.position.set(-22, -4, -18);
  scene.add(indigoRimLight);

  // Selective bloom EffectComposer (hardware GL only, restrained HDR threshold)
  let composer: EffectComposer | null = null;
  let renderPass: RenderPass | null = null;
  let bloomPass: UnrealBloomPass | null = null;
  let outputPass: OutputPass | null = null;

  if (!isSoftwareGl) {
    try {
      composer = new EffectComposer(renderer);
      composer.setPixelRatio(getCappedDpr());
      composer.setSize(viewportW, viewportH);
      renderPass = new RenderPass(scene, camera);
      bloomPass = new UnrealBloomPass(
        new THREE.Vector2(
          Math.max(160, Math.floor(viewportW * 0.5)),
          Math.max(160, Math.floor(viewportH * 0.5))
        ),
        0.38,
        0.36,
        0.86
      );
      outputPass = new OutputPass();
      composer.addPass(renderPass);
      composer.addPass(bloomPass);
      composer.addPass(outputPass);
    } catch {
      composer?.dispose();
      bloomPass?.dispose();
      renderPass?.dispose();
      outputPass?.dispose();
      composer = null;
      renderPass = null;
      bloomPass = null;
      outputPass = null;
    }
  }

  const maxAnisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy());
  const sharedPlaneGeo = new THREE.PlaneGeometry(1, 1);

  const createGlowDotTexture = (): THREE.CanvasTexture | null => {
    const size = 48;
    const c = document.createElement('canvas');
    c.width = size;
    c.height = size;
    const ctx = c.getContext('2d');
    if (!ctx) return null;
    const h = size * 0.5;
    const grad = ctx.createRadialGradient(h, h, 0, h, h, h);
    grad.addColorStop(0.0, 'rgba(255, 255, 255, 1)');
    grad.addColorStop(0.38, 'rgba(125, 211, 252, 0.72)');
    grad.addColorStop(1.0, 'rgba(56, 189, 248, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, size, size);
    const tex = new THREE.CanvasTexture(c);
    tex.colorSpace = THREE.SRGBColorSpace;
    tex.needsUpdate = true;
    return tex;
  };
  const glowTex = createGlowDotTexture();

  // ============================================================
  // 3D GROUNDED OBSIDIAN STAGE & TELEMETRY-WAVE MESH (UNOBSTRUCTED HERO)
  // ============================================================
  const backdropGroup = new THREE.Group();
  scene.add(backdropGroup);

  // Low-profile grounded dark-obsidian horizon deck seated strictly in the floor plane
  const stageDeckGeo = new THREE.CylinderGeometry(42, 46, 0.85, 48);
  const stageDeckMat = new THREE.MeshPhysicalMaterial({
    color: PALETTE.obsidian,
    roughness: 0.44,
    metalness: 0.72,
    clearcoat: 0.55,
    clearcoatRoughness: 0.22,
  });
  const stageDeck = new THREE.Mesh(stageDeckGeo, stageDeckMat);
  stageDeck.position.set(0, -13.8, -38);
  backdropGroup.add(stageDeck);

  const stageRimGeo = new THREE.TorusGeometry(42.2, 0.06, 6, 64);
  const stageRimMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: prefersReducedMotion ? 0.34 : 0,
    depthWrite: false,
  });
  const stageRim = new THREE.Mesh(stageRimGeo, stageRimMat);
  stageRim.rotation.x = Math.PI * 0.5;
  stageRim.position.set(0, -13.34, -38);
  backdropGroup.add(stageRim);

  const stageOuterGeo = new THREE.TorusGeometry(54, 0.04, 6, 64);
  const stageOuterMat = new THREE.MeshBasicMaterial({
    color: 0x818cf8,
    transparent: true,
    opacity: prefersReducedMotion ? 0.18 : 0,
    depthWrite: false,
  });
  const stageOuterRing = new THREE.Mesh(stageOuterGeo, stageOuterMat);
  stageOuterRing.rotation.x = Math.PI * 0.5;
  stageOuterRing.position.set(0, -13.55, -42);
  backdropGroup.add(stageOuterRing);

  const WAVE_COLS = isSoftwareGl ? 28 : 42;
  const WAVE_ROWS = isSoftwareGl ? 10 : 14;
  const waveVertexCount = WAVE_COLS * WAVE_ROWS;
  const wavePositions = new Float32Array(waveVertexCount * 3);
  const waveColors = new Float32Array(waveVertexCount * 3);
  const waveBaseXZ = new Float32Array(waveVertexCount * 2);

  for (let r = 0; r < WAVE_ROWS; r++) {
    const rz = r / (WAVE_ROWS - 1);
    const zPos = -14 - rz * 58;
    for (let c = 0; c < WAVE_COLS; c++) {
      const idx = r * WAVE_COLS + c;
      const rx = c / (WAVE_COLS - 1) - 0.5;
      const xPos = rx * 136;
      waveBaseXZ[idx * 2] = xPos;
      waveBaseXZ[idx * 2 + 1] = zPos;
      wavePositions[idx * 3] = xPos;
      wavePositions[idx * 3 + 1] = -11.4;
      wavePositions[idx * 3 + 2] = zPos;
      waveColors[idx * 3] = 0.12;
      waveColors[idx * 3 + 1] = 0.42;
      waveColors[idx * 3 + 2] = 0.68;
    }
  }

  const waveGeo = new THREE.BufferGeometry();
  const wavePosAttr = new THREE.BufferAttribute(wavePositions, 3);
  wavePosAttr.setUsage(THREE.DynamicDrawUsage);
  const waveColAttr = new THREE.BufferAttribute(waveColors, 3);
  waveColAttr.setUsage(THREE.DynamicDrawUsage);
  waveGeo.setAttribute('position', wavePosAttr);
  waveGeo.setAttribute('color', waveColAttr);

  const rowSegCount = WAVE_ROWS * (WAVE_COLS - 1);
  const colSegCount = (WAVE_ROWS - 1) * WAVE_COLS;
  const lineIndices = new Uint16Array((rowSegCount + colSegCount) * 2);
  let lPtr = 0;
  for (let r = 0; r < WAVE_ROWS; r++) {
    const rowStart = r * WAVE_COLS;
    for (let c = 0; c < WAVE_COLS - 1; c++) {
      lineIndices[lPtr++] = rowStart + c;
      lineIndices[lPtr++] = rowStart + c + 1;
    }
  }
  for (let r = 0; r < WAVE_ROWS - 1; r++) {
    const rowStart = r * WAVE_COLS;
    const nextRowStart = (r + 1) * WAVE_COLS;
    for (let c = 0; c < WAVE_COLS; c++) {
      lineIndices[lPtr++] = rowStart + c;
      lineIndices[lPtr++] = nextRowStart + c;
    }
  }
  const waveLineGeo = new THREE.BufferGeometry();
  waveLineGeo.setAttribute('position', wavePosAttr);
  waveLineGeo.setAttribute('color', waveColAttr);
  waveLineGeo.setIndex(new THREE.BufferAttribute(lineIndices, 1));

  const waveLineMat = new THREE.LineBasicMaterial({
    vertexColors: true,
    transparent: true,
    opacity: prefersReducedMotion ? 0.42 : 0,
    depthWrite: false,
  });
  const waveLines = new THREE.LineSegments(waveLineGeo, waveLineMat);
  backdropGroup.add(waveLines);

  const wavePointMat = new THREE.PointsMaterial({
    size: 0.58,
    map: glowTex ?? undefined,
    vertexColors: true,
    transparent: true,
    opacity: prefersReducedMotion ? 0.9 : 0,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
    sizeAttenuation: true,
  });
  const wavePoints = new THREE.Points(waveGeo, wavePointMat);
  backdropGroup.add(wavePoints);

  let hoveredActorId: number | null = null;

  // Pre-allocated zero-GC ring buffer of keystroke / glyph arrival impulses into telemetry wave
  const MAX_WAVE_IMPULSES = 6;
  const waveImpulses: WaveImpulse[] = Array.from({ length: MAX_WAVE_IMPULSES }, () => ({
    x: 0,
    startTime: -999,
    strength: 0,
  }));
  let waveImpulseCursor = 0;
  let elapsedTotal = 0;

  function emitWaveImpulse(x: number, strength = 1.0) {
    if (prefersReducedMotion) return;
    const slot = waveImpulses[waveImpulseCursor];
    slot.x = x;
    slot.startTime = elapsedTotal;
    slot.strength = strength;
    waveImpulseCursor = (waveImpulseCursor + 1) % MAX_WAVE_IMPULSES;
  }

  const updateTelemetryWave = (t: number) => {
    for (let r = 0; r < WAVE_ROWS; r++) {
      const depthNorm = r / (WAVE_ROWS - 1);
      const depthFade = 1 - depthNorm * 0.48;
      for (let c = 0; c < WAVE_COLS; c++) {
        const idx = r * WAVE_COLS + c;
        const x = waveBaseXZ[idx * 2];
        const z = waveBaseXZ[idx * 2 + 1];
        const edgeFade = 1 - Math.pow(Math.abs(c / (WAVE_COLS - 1) - 0.5) * 2, 2.4) * 0.62;

        const w1 = Math.sin(x * 0.075 + t * 0.85) * 1.55;
        const w2 = Math.cos(z * 0.1 - t * 0.62 + x * 0.03) * 1.05;

        let impulseLift = 0;
        for (let k = 0; k < MAX_WAVE_IMPULSES; k++) {
          const imp = waveImpulses[k];
          const age = t - imp.startTime;
          if (age < 0 || age > 1.8 || imp.strength <= 0) continue;
          const radius = age * 28;
          const dist = Math.abs(Math.hypot((x - imp.x) * 0.72, z + 26) - radius);
          const env = Math.exp(-age * 1.85) * Math.exp(-(dist * dist) / 22);
          impulseLift += Math.cos(dist * 0.55) * env * imp.strength * 1.95;
        }

        const crest = (w1 + w2) * 0.5 + 1.3 + Math.max(0, impulseLift) * 0.65;
        const normCrest = Math.max(0, Math.min(1, crest / 2.6));

        wavePositions[idx * 3 + 1] =
          -11.2 + depthNorm * 5.8 + (w1 + w2) * 1.05 + impulseLift;

        const intensity = (0.42 + normCrest * 0.72) * depthFade * edgeFade;
        waveColors[idx * 3] = (0.12 + normCrest * 0.28) * intensity;
        waveColors[idx * 3 + 1] = (0.46 + normCrest * 0.48) * intensity;
        waveColors[idx * 3 + 2] = (0.78 + normCrest * 0.22) * intensity;
      }
    }
    wavePosAttr.needsUpdate = true;
    waveColAttr.needsUpdate = true;
  };
  updateTelemetryWave(0);

  const textGroup = new THREE.Group();
  textGroup.position.z = -14;
  scene.add(textGroup);

  // Sleek low-profile horizontal baseline cursor accent (no vertical bars cutting across text)
  const cursorGeo = new THREE.BoxGeometry(1.55, 0.16, 0.55);
  const cursorMat = new THREE.MeshPhysicalMaterial({
    color: PALETTE.cursor,
    emissive: new THREE.Color(PALETTE.cursor),
    emissiveIntensity: 1.35,
    roughness: 0.16,
    metalness: 0.45,
    clearcoat: 0.85,
    clearcoatRoughness: 0.12,
    transparent: true,
    opacity: 0.92,
    toneMapped: false,
  });
  const cursorMesh = new THREE.Mesh(cursorGeo, cursorMat);
  cursorMesh.position.set(0, -2.4, 0.2);
  textGroup.add(cursorMesh);

  let nextActorId = 1;
  let activeText = '';
  let activeActors: LetterActor[] = [];
  const exitingActors: LetterActor[] = [];

  let targetCamX = 0;
  let targetCamY = 0.6;
  let targetTiltX = 0;
  let targetTiltY = 0;
  let targetGroupZ = -14;
  let scrollProgress = 0;
  let cursorTargetX = 0;
  let cursorTargetY = 0;
  let cursorTargetScale = 1;

  const extrudeColorTop = new THREE.Color(PALETTE.extrudeTop);
  const extrudeColorMid = new THREE.Color(PALETTE.extrudeMid);
  const extrudeColorBottom = new THREE.Color(PALETTE.extrudeBottom);

  function buildLetterActor(
    ch: string,
    prevChar: string | null,
    lineIndex: number,
    isSubLine: boolean
  ): LetterActor {
    const id = nextActorId++;
    const variant: 'bold' | 'sub' = isSubLine ? 'sub' : 'bold';
    const baseScale = isSubLine ? SUBLINE_SCALE : 1;

    if (ch === '\n' || ch === '\r') {
      return {
        id,
        char: ch,
        lineIndex,
        variant,
        baseScale,
        group: null,
        frontMat: null,
        extrudeMats: [],
        advance: 0,
        targetX: 0,
        targetY: 0,
        progress: 1,
        springOffsetZ: 0,
        springVelZ: 0,
        hoverOffsetZ: 0,
        hoverVelZ: 0,
        hoverScale: 1,
        hoverScaleVel: 0,
        hoverTiltX: 0,
        hoverTiltY: 0,
        hoverGlow: 0,
        exiting: false,
        isNewline: true,
        tiltX: 0,
        tiltY: 0,
      };
    }

    const asset = createGlyphAsset(ch, maxAnisotropy, variant);
    const fontSpec = variant === 'sub' ? FONT_SPEC_SUB : FONT_SPEC_BOLD;
    const rawAdvance = measureKernedAdvance(
      prevChar,
      ch,
      fontSpec,
      isSubLine ? 0.52 : -0.18
    );
    const kernedAdvance = rawAdvance * baseScale;

    if (asset.isSpace || !asset.texture) {
      return {
        id,
        char: ch,
        lineIndex,
        variant,
        baseScale,
        group: null,
        frontMat: null,
        extrudeMats: [],
        advance: kernedAdvance,
        targetX: 0,
        targetY: 0,
        progress: 1,
        springOffsetZ: 0,
        springVelZ: 0,
        hoverOffsetZ: 0,
        hoverVelZ: 0,
        hoverScale: 1,
        hoverScaleVel: 0,
        hoverTiltX: 0,
        hoverTiltY: 0,
        hoverGlow: 0,
        exiting: false,
        isNewline: false,
        tiltX: 0,
        tiltY: 0,
      };
    }

    const group = new THREE.Group();
    const extrudeMats: THREE.MeshPhysicalMaterial[] = [];
    const layerCount = isSubLine ? 3 : EXTRUDE_LAYERS;

    // Tactile dark-obsidian & cyan metallic MeshPhysicalMaterial Z-extrusion stack
    for (let i = layerCount; i >= 1; i--) {
      const ratio = i / layerCount;
      if (ratio < 0.35) {
        _cExtrude.copy(extrudeColorTop).lerp(extrudeColorMid, ratio / 0.35);
      } else {
        _cExtrude.copy(extrudeColorMid).lerp(extrudeColorBottom, (ratio - 0.35) / 0.65);
      }

      const eMat = new THREE.MeshPhysicalMaterial({
        map: asset.texture,
        color: _cExtrude,
        roughness: 0.28 + ratio * 0.14,
        metalness: 0.68,
        clearcoat: 0.62,
        clearcoatRoughness: 0.18,
        emissive: i === 1 ? extrudeColorTop : extrudeColorBottom,
        emissiveIntensity: i === 1 ? 0.24 : 0.04,
        alphaTest: 0.36,
        transparent: false,
        side: THREE.FrontSide,
      });
      const eMesh = new THREE.Mesh(sharedPlaneGeo, eMat);
      eMesh.scale.set(asset.planeW, asset.planeH, 1);
      eMesh.position.z = -i * EXTRUDE_STEP_Z;
      group.add(eMesh);
      extrudeMats.push(eMat);
    }

    // Crisp luminous front glyph face for razor-sharp readability & spring hover raycasting
    const frontMat = new THREE.MeshBasicMaterial({
      map: asset.texture,
      color: isSubLine ? PALETTE.subFace : PALETTE.face,
      transparent: true,
      depthWrite: false,
      alphaTest: 0.01,
      opacity: prefersReducedMotion ? 1 : 0,
    });
    const frontMesh = new THREE.Mesh(sharedPlaneGeo, frontMat);
    frontMesh.scale.set(asset.planeW, asset.planeH, 1);
    frontMesh.position.z = 0.025;
    frontMesh.renderOrder = 4;
    frontMesh.userData.actorId = id;
    frontMesh.layers.enable(1);
    group.add(frontMesh);

    if (!prefersReducedMotion) {
      group.position.z = 36;
      group.scale.setScalar(baseScale * 0.82);
    } else {
      group.scale.setScalar(baseScale);
    }
    textGroup.add(group);

    return {
      id,
      char: ch,
      lineIndex,
      variant,
      baseScale,
      group,
      frontMat,
      extrudeMats,
      advance: kernedAdvance,
      targetX: 0,
      targetY: 0,
      progress: prefersReducedMotion ? 1 : 0,
      springOffsetZ: prefersReducedMotion ? 0 : 1.4,
      springVelZ: prefersReducedMotion ? 0 : -5.5,
      hoverOffsetZ: 0,
      hoverVelZ: 0,
      hoverScale: 1,
      hoverScaleVel: 0,
      hoverTiltX: 0,
      hoverTiltY: 0,
      hoverGlow: 0,
      exiting: false,
      isNewline: false,
      tiltX: -0.15,
      tiltY: 0.28,
    };
  }

  function layoutActors() {
    const lines: LetterActor[][] = [[]];
    for (const actor of activeActors) {
      if (actor.isNewline) {
        lines.push([]);
      } else {
        lines[lines.length - 1].push(actor);
      }
    }

    const isProteusLockup = activeText.startsWith('PROTEUS');
    const lineHeight = 6.8;
    const totalLines = lines.length;
    const startY = isProteusLockup
      ? totalLines > 1
        ? 2.1
        : 0
      : ((totalLines - 1) * lineHeight) * 0.5;

    let maxLineWidth = isProteusLockup ? 28 : 0;

    for (let li = 0; li < totalLines; li++) {
      const line = lines[li];
      let lineWidth = 0;
      for (const a of line) {
        lineWidth += a.advance;
      }
      maxLineWidth = Math.max(maxLineWidth, lineWidth);

      let cursorX = -lineWidth * 0.5;
      const lineY =
        isProteusLockup && li > 0
          ? startY - 4.45 * li
          : startY - li * lineHeight;
      const lineScale =
        isProteusLockup && li > 0 ? SUBLINE_SCALE : 1;

      for (const a of line) {
        const centerX = cursorX + a.advance * 0.5;
        a.targetX = centerX;
        a.targetY = lineY;
        if (a.group && a.progress === 0 && a.group.position.x === 0 && a.group.position.y === 0) {
          a.group.position.x = centerX;
          a.group.position.y = lineY;
        }
        cursorX += a.advance;
      }

      if (li === totalLines - 1) {
        cursorTargetX = cursorX + 0.85 * lineScale;
        cursorTargetY = lineY - 2.35 * lineScale;
        cursorTargetScale = lineScale;
      }
    }

    if (activeActors.length === 0) {
      cursorTargetX = 0;
      cursorTargetY = -2.35;
      cursorTargetScale = 1;
    }

    const aspect = Math.max(0.5, viewportW / Math.max(1, viewportH));
    const fovRad = THREE.MathUtils.degToRad(camera.fov * 0.5);
    const targetWidthFill = viewportW < 640 ? 0.76 : 0.46;
    const targetHeightFill = totalLines > 1 ? 0.32 : 0.21;
    const desiredSpan = Math.max(28, maxLineWidth);
    const desiredHeight = totalLines > 1 ? 14.5 : 7.5;
    const horizDist =
      desiredSpan / (2 * targetWidthFill * Math.tan(fovRad) * aspect);
    const vertDist =
      desiredHeight / (2 * targetHeightFill * Math.tan(fovRad));
    const neededDist = Math.max(74, horizDist, vertDist);
    targetGroupZ = Math.min(-16, 56 - neededDist);
  }

  function setScrollProgress(progress: number) {
    scrollProgress = Math.max(0, Math.min(1, progress));
  }

  function retireActor(actor: LetterActor) {
    if (!actor.group) return;
    actor.exiting = true;
    actor.progress = 0;
    exitingActors.push(actor);
  }

  function setText(nextRaw: string) {
    const next = (nextRaw || '').slice(0, 48);
    if (next === activeText) return;

    const isProteusLockup = next.startsWith('PROTEUS');
    const oldActors = activeActors;
    const newActors: LetterActor[] = [];
    const maxLen = Math.max(oldActors.length, next.length);
    let spawnedAny = false;

    let prevChar: string | null = null;
    let lineIndex = 0;
    for (let i = 0; i < maxLen; i++) {
      const oldA = oldActors[i];
      const nextCh = next[i];
      const isSubLine = isProteusLockup && lineIndex > 0;
      const expectedVariant: 'bold' | 'sub' = isSubLine ? 'sub' : 'bold';

      if (oldA && oldA.char === nextCh && oldA.variant === expectedVariant) {
        newActors.push(oldA);
        prevChar = nextCh;
      } else {
        if (oldA) {
          retireActor(oldA);
        }
        if (nextCh !== undefined) {
          newActors.push(buildLetterActor(nextCh, prevChar, lineIndex, isSubLine));
          prevChar = nextCh;
          spawnedAny = true;
        }
      }
      if (nextCh === '\n') {
        lineIndex += 1;
        prevChar = null;
      }
    }

    activeActors = newActors;
    activeText = next;
    layoutActors();

    if (spawnedAny) {
      emitWaveImpulse(cursorTargetX, 0.95);
    }
  }

  function refreshFont() {
    for (const asset of glyphAssetCache.values()) {
      asset.texture?.dispose();
    }
    glyphAssetCache.clear();

    const prev = activeText;
    for (const a of activeActors) {
      if (a.group) {
        textGroup.remove(a.group);
        a.frontMat?.dispose();
        for (const m of a.extrudeMats) m.dispose();
      }
    }
    activeActors = [];
    activeText = '';
    if (prev) {
      const isProteusLockup = prev.startsWith('PROTEUS');
      let prevChar: string | null = null;
      let lineIndex = 0;
      const rebuilt: LetterActor[] = [];
      for (const ch of prev) {
        const isSubLine = isProteusLockup && lineIndex > 0;
        const actor = buildLetterActor(ch, prevChar, lineIndex, isSubLine);
        actor.progress = 1;
        actor.springOffsetZ = 0;
        actor.springVelZ = 0;
        if (actor.group && actor.frontMat) {
          actor.group.position.z = 0;
          actor.group.scale.setScalar(actor.baseScale);
          actor.group.rotation.set(0, 0, 0);
          actor.frontMat.opacity = 1;
        }
        rebuilt.push(actor);
        if (ch === '\n') {
          lineIndex += 1;
          prevChar = null;
        } else {
          prevChar = ch;
        }
      }
      activeActors = rebuilt;
      activeText = prev;
      layoutActors();
      for (const a of activeActors) {
        if (a.group) {
          a.group.position.x = a.targetX;
          a.group.position.y = a.targetY;
        }
      }
    }
  }

  if (initialText) {
    setText(initialText);
    for (const a of activeActors) {
      a.progress = 1;
      a.springOffsetZ = 0;
      a.springVelZ = 0;
      if (a.group && a.frontMat) {
        a.group.position.set(a.targetX, a.targetY, 0);
        a.group.rotation.set(0, 0, 0);
        a.group.scale.setScalar(a.baseScale);
        a.frontMat.opacity = 1;
      }
    }
  }

  let cachedRect: DOMRect | null = null;
  function invalidateRect() {
    cachedRect = null;
  }

  let pointerNormX = 0;
  let pointerNormY = 0;
  let lastRaycastAt = 0;

  function updateVoxelHover(now: number) {
    if (prefersReducedMotion || now - lastRaycastAt < 28) return;
    lastRaycastAt = now;

    _raycaster.setFromCamera(_pointerNdc, camera);
    _hoverHits.length = 0;
    _raycaster.intersectObjects(textGroup.children, true, _hoverHits);

    let nextActorId: number | null = null;

    for (let i = 0; i < _hoverHits.length; i++) {
      const ud = _hoverHits[i].object.userData;
      if (typeof ud.actorId === 'number') {
        nextActorId = ud.actorId;
        break;
      }
    }

    if (nextActorId !== hoveredActorId && nextActorId !== null) {
      for (let i = 0; i < activeActors.length; i++) {
        if (activeActors[i].id === nextActorId) {
          emitWaveImpulse(activeActors[i].targetX, 0.36);
          break;
        }
      }
    }

    hoveredActorId = nextActorId;
  }

  function onPointerMove(e: PointerEvent) {
    if (!cachedRect) {
      cachedRect = renderer.domElement.getBoundingClientRect();
    }
    if (!cachedRect.width || !cachedRect.height) return;
    const nx = (e.clientX - cachedRect.left) / cachedRect.width - 0.5;
    const ny = (e.clientY - cachedRect.top) / cachedRect.height - 0.5;
    pointerNormX = nx * 2;
    pointerNormY = ny * 2;

    if (!prefersReducedMotion) {
      targetCamX = nx * 8.2;
      targetCamY = 0.6 - ny * 4.6;
      targetTiltY = nx * 0.088;
      targetTiltX = ny * 0.056;
    }

    _pointerNdc.set(nx * 2, -ny * 2);
    updateVoxelHover(performance.now());
  }

  function onPointerLeave() {
    pointerNormX = 0;
    pointerNormY = 0;
    hoveredActorId = null;
    targetCamX = 0;
    targetCamY = 0.6;
    targetTiltX = 0;
    targetTiltY = 0;
  }

  mountEl.addEventListener('pointermove', onPointerMove, { passive: true });
  mountEl.addEventListener('pointerleave', onPointerLeave, { passive: true });
  if (typeof window !== 'undefined') {
    window.addEventListener('scroll', invalidateRect, { passive: true });
  }

  let disposed = false;
  let contextLost = false;
  let frameId = 0;
  let isVisible = true;
  const timer = new THREE.Timer();
  if (typeof document !== 'undefined') {
    timer.connect(document);
  }

  function cancelScheduledLoop() {
    if (frameId) {
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      frameId = 0;
    }
  }

  function startLoop() {
    if (disposed || contextLost || isDocHidden || !isVisible || frameId) return;
    timer.reset();
    frameId = requestAnimationFrame(tick);
  }

  function handleContextLost(e: Event) {
    e.preventDefault();
    contextLost = true;
    cancelScheduledLoop();
    options.onContextLost?.();
  }

  function handleContextRestored() {
    contextLost = false;
    options.onContextRestored?.();
    startLoop();
  }

  renderer.domElement.addEventListener('webglcontextlost', handleContextLost);
  renderer.domElement.addEventListener('webglcontextrestored', handleContextRestored);

  function afterDraw(cb: () => void) {
    if (disposed || contextLost || isDocHidden || !isVisible) return;
    const gl = renderer.getContext() as WebGL2RenderingContext;
    const sync = gl && gl.fenceSync ? gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0) : null;
    if (sync && gl.flush) {
      gl.flush();
      const poll = () => {
        if (disposed || contextLost || isDocHidden || !isVisible) {
          gl.deleteSync(sync);
          frameId = 0;
          return;
        }
        const status = gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (status === gl.UNSIGNALED) frameId = window.setTimeout(poll, 5);
        else {
          gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 65);
        }
      };
      frameId = window.setTimeout(poll, 5);
    } else {
      frameId = window.setTimeout(cb, 65);
    }
  }

  function tick(timestamp?: number) {
    frameId = 0;
    if (disposed || contextLost || isDocHidden || !isVisible) return;
    timer.update(timestamp);
    const dt = Math.min(0.033, Math.max(0.001, timer.getDelta()));
    elapsedTotal += dt;

    // Critically damped pointer camera parallax revealing sculpted obsidian extrusions
    camera.position.x = THREE.MathUtils.damp(camera.position.x, targetCamX, 5.2, dt);
    camera.position.y = THREE.MathUtils.damp(camera.position.y, targetCamY, 5.2, dt);
    _vA.set(0, 0, 0);
    camera.lookAt(_vA);

    textGroup.rotation.x = THREE.MathUtils.damp(textGroup.rotation.x, targetTiltX, 6.0, dt);
    textGroup.rotation.y = THREE.MathUtils.damp(textGroup.rotation.y, targetTiltY, 6.0, dt);

    // Reactive rim lighting follows typing cursor & pointer parallax
    cyanRimLight.position.x = THREE.MathUtils.damp(
      cyanRimLight.position.x,
      cursorTargetX * 0.65 + targetCamX * 1.4,
      6.5,
      dt
    );
    cyanRimLight.position.y = THREE.MathUtils.damp(
      cyanRimLight.position.y,
      cursorTargetY + 7.5 - targetCamY * 0.9,
      6.5,
      dt
    );
    indigoRimLight.position.x = THREE.MathUtils.damp(
      indigoRimLight.position.x,
      -18 - targetCamX * 1.1,
      4.5,
      dt
    );

    // Deliberate backdrop entrance + flowing 3D telemetry wave + subtle parallax
    const entranceT = prefersReducedMotion ? 1 : Math.min(1, elapsedTotal / 1.35);
    const entranceEase = 1 - Math.pow(1 - entranceT, 3);
    backdropGroup.position.z = (1 - entranceEase) * -8 - scrollProgress * 6.0;
    backdropGroup.position.x = -camera.position.x * 0.18;
    backdropGroup.position.y = -camera.position.y * 0.12 - scrollProgress * 2.4;
    backdropGroup.rotation.y = camera.position.x * 0.008;

    waveLineMat.opacity = 0.42 * entranceEase;
    wavePointMat.opacity = 0.9 * entranceEase;
    stageRimMat.opacity = 0.34 * entranceEase;
    stageOuterMat.opacity = 0.18 * entranceEase;

    if (!prefersReducedMotion) {
      updateTelemetryWave(elapsedTotal);
    }
    textGroup.position.z = THREE.MathUtils.damp(textGroup.position.z, targetGroupZ, 6.2, dt);

    // Find hovered index once so adjacent glyphs get a sympathetic spring ripple
    let hoveredIndex = -1;
    if (hoveredActorId !== null) {
      for (let i = 0; i < activeActors.length; i++) {
        if (activeActors[i].id === hoveredActorId) {
          hoveredIndex = i;
          break;
        }
      }
    }

    // Update active glyphs with entrance spring + tactile hover spring kinematics
    for (let i = 0; i < activeActors.length; i++) {
      const actor = activeActors[i];
      if (!actor.group) continue;
      actor.group.position.x = THREE.MathUtils.damp(actor.group.position.x, actor.targetX, 15, dt);
      actor.group.position.y = THREE.MathUtils.damp(actor.group.position.y, actor.targetY, 15, dt);

      const isDirectHover = i === hoveredIndex;
      const distFromHovered = hoveredIndex === -1 ? 99 : Math.abs(i - hoveredIndex);
      const hoverFactor = isDirectHover ? 1.0 : distFromHovered === 1 ? 0.42 : 0.0;

      // Second-order spring-damped hover kinematics (stiffness=260, damping=18)
      const targetHoverZ = prefersReducedMotion ? 0 : hoverFactor * 1.95;
      const hoverAccelZ = 260 * (targetHoverZ - actor.hoverOffsetZ) - 18 * actor.hoverVelZ;
      actor.hoverVelZ += hoverAccelZ * dt;
      actor.hoverOffsetZ += actor.hoverVelZ * dt;

      const targetHoverScale = prefersReducedMotion ? 1 : 1 + hoverFactor * 0.085;
      const scaleAccel = 280 * (targetHoverScale - actor.hoverScale) - 19 * actor.hoverScaleVel;
      actor.hoverScaleVel += scaleAccel * dt;
      actor.hoverScale += actor.hoverScaleVel * dt;

      actor.hoverTiltX = THREE.MathUtils.damp(
        actor.hoverTiltX,
        isDirectHover ? pointerNormY * 0.12 : 0,
        12,
        dt
      );
      actor.hoverTiltY = THREE.MathUtils.damp(
        actor.hoverTiltY,
        isDirectHover ? pointerNormX * 0.16 : 0,
        12,
        dt
      );
      actor.hoverGlow = THREE.MathUtils.damp(actor.hoverGlow, hoverFactor, 12, dt);

      const frontExtrudeMat = actor.extrudeMats[actor.extrudeMats.length - 1];
      if (frontExtrudeMat) {
        frontExtrudeMat.emissiveIntensity = 0.24 + actor.hoverGlow * 0.44;
      }

      if (actor.progress < 1) {
        actor.progress = Math.min(1, actor.progress + dt * 2.9);
        const eased = smoothSettle(actor.progress);

        // Secondary spring impulse oscillation in Z
        const stiffness = 120;
        const damping = 14;
        const accelZ = -stiffness * actor.springOffsetZ - damping * actor.springVelZ;
        actor.springVelZ += accelZ * dt;
        actor.springOffsetZ += actor.springVelZ * dt;

        actor.group.position.z =
          (1 - eased) * 24 + actor.springOffsetZ * 0.45 + actor.hoverOffsetZ;
        actor.group.rotation.x = (1 - eased) * actor.tiltX + actor.hoverTiltX;
        actor.group.rotation.y = (1 - eased) * actor.tiltY + actor.hoverTiltY;
        actor.group.scale.setScalar(
          actor.baseScale * (0.86 + eased * 0.14) * actor.hoverScale
        );
        if (actor.frontMat) {
          actor.frontMat.opacity = Math.min(1, actor.progress * 2.1);
        }
      } else {
        actor.group.position.z = actor.hoverOffsetZ;
        actor.group.rotation.x = THREE.MathUtils.damp(
          actor.group.rotation.x,
          actor.hoverTiltX,
          14,
          dt
        );
        actor.group.rotation.y = THREE.MathUtils.damp(
          actor.group.rotation.y,
          actor.hoverTiltY,
          14,
          dt
        );
        actor.group.scale.setScalar(actor.baseScale * actor.hoverScale);
        if (actor.frontMat) actor.frontMat.opacity = 1;
      }
    }

    // Update deleting glyphs sweeping cleanly into depth
    for (let i = exitingActors.length - 1; i >= 0; i--) {
      const actor = exitingActors[i];
      if (!actor.group) {
        exitingActors.splice(i, 1);
        continue;
      }
      actor.progress = Math.min(1, actor.progress + dt * 5.8);
      const easeIn = actor.progress * actor.progress;
      actor.group.position.z = -easeIn * 36;
      actor.group.rotation.x = easeIn * actor.tiltX * 1.5;
      actor.group.rotation.y = easeIn * actor.tiltY * 1.5;
      actor.group.scale.setScalar(actor.baseScale * Math.max(0.05, 1 - easeIn * 0.65));
      if (actor.frontMat) {
        actor.frontMat.opacity = Math.max(0, 1 - actor.progress * 1.3);
      }

      if (actor.progress >= 1) {
        textGroup.remove(actor.group);
        actor.frontMat?.dispose();
        for (const m of actor.extrudeMats) m.dispose();
        exitingActors.splice(i, 1);
      }
    }

    // Smooth baseline cursor tracking & crisp blink (no vertical bars overlapping text)
    cursorMesh.position.x = THREE.MathUtils.damp(cursorMesh.position.x, cursorTargetX, 18, dt);
    cursorMesh.position.y = THREE.MathUtils.damp(cursorMesh.position.y, cursorTargetY, 18, dt);
    cursorMesh.scale.x = THREE.MathUtils.damp(
      cursorMesh.scale.x,
      cursorTargetScale < 1 ? 0.58 : 1,
      18,
      dt
    );
    cursorMesh.visible = Math.floor(elapsedTotal * 2.2) % 2 === 0;

    if (isVisible && !isDocHidden && !disposed && !contextLost) {
      if (composer) {
        composer.render();
      } else {
        renderer.render(scene, camera);
      }
      if (isSoftwareGl) {
        afterDraw(() => {
          if (!disposed && isVisible && !isDocHidden && !contextLost) {
            frameId = requestAnimationFrame(tick);
          }
        });
      } else {
        frameId = requestAnimationFrame(tick);
      }
    }
  }

  const resizeObserver = new ResizeObserver((entries) => {
    invalidateRect();
    for (const entry of entries) {
      viewportW = Math.max(320, Math.floor(entry.contentRect.width));
      viewportH = Math.max(320, Math.floor(entry.contentRect.height));
      camera.aspect = viewportW / viewportH;
      camera.updateProjectionMatrix();
      const dpr = getCappedDpr();
      renderer.setPixelRatio(dpr);
      renderer.setSize(viewportW, viewportH);
      if (composer) {
        composer.setPixelRatio(dpr);
        composer.setSize(viewportW, viewportH);
        bloomPass?.resolution.set(
          Math.max(160, Math.floor(viewportW * 0.5)),
          Math.max(160, Math.floor(viewportH * 0.5))
        );
      }
      layoutActors();
    }
  });
  resizeObserver.observe(mountEl);

  const intersectionObserver = new IntersectionObserver(
    (entries) => {
      const nextVisible = entries[0]?.isIntersecting ?? true;
      if (nextVisible === isVisible) return;
      isVisible = nextVisible;
      if (!isVisible) {
        cancelScheduledLoop();
      } else {
        startLoop();
      }
    },
    { threshold: 0.02 }
  );
  intersectionObserver.observe(mountEl);

  let isDocHidden = typeof document !== 'undefined' ? document.hidden : false;
  function onVisibilityChange() {
    isDocHidden = document.hidden;
    if (isDocHidden) {
      cancelScheduledLoop();
    } else {
      startLoop();
    }
  }
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisibilityChange);
  }

  // Pre-warm glyph textures for headline characters
  for (const ch of 'PROTEUSDECPIONHASAT. ') {
    createGlyphAsset(ch, maxAnisotropy, 'bold');
  }
  for (const ch of 'by entropy.') {
    createGlyphAsset(ch, maxAnisotropy, 'sub');
  }

  if (!isSoftwareGl) renderer.compile(scene, camera);
  disposal.registerSceneTarget({
    scene,
    renderer,
    composer,
    passes: [renderPass, bloomPass, outputPass],
    textures: [glowTex, envTex],
    geometries: [sharedPlaneGeo, cursorGeo, waveGeo, waveLineGeo, stageDeckGeo, stageRimGeo, stageOuterGeo],
    materials: [cursorMat, waveLineMat, wavePointMat, stageDeckMat, stageRimMat, stageOuterMat],
    mountEl,
  });
  startLoop();

  return {
    setText,
    refreshFont,
    setScrollProgress,
    dispose() {
      disposed = true;
      cancelScheduledLoop();
      timer.disconnect();
      timer.dispose();
      resizeObserver.disconnect();
      intersectionObserver.disconnect();
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
      if (typeof window !== 'undefined') {
        window.removeEventListener('scroll', invalidateRect);
      }
      mountEl.removeEventListener('pointermove', onPointerMove);
      mountEl.removeEventListener('pointerleave', onPointerLeave);
      renderer.domElement.removeEventListener('webglcontextlost', handleContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', handleContextRestored);

      for (const a of activeActors) {
        a.frontMat?.dispose();
        for (const m of a.extrudeMats) m.dispose();
      }
      for (const a of exitingActors) {
        a.frontMat?.dispose();
        for (const m of a.extrudeMats) m.dispose();
      }
      activeActors = [];
      exitingActors.length = 0;

      for (const asset of glyphAssetCache.values()) {
        asset.texture?.dispose();
      }
      glyphAssetCache.clear();

      disposal.disposeAll();
    },
  };
}
