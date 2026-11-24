import * as THREE from 'three';

// Pre-allocated scratch helpers (zero-GC in animation loop)
const _vA = new THREE.Vector3();

const PALETTE = {
  bg: 0x07080a,
  face: 0xf8fafc,
  subFace: 0x94a3b8,
  extrudeTop: 0x38bdf8,
  extrudeBottom: 0x0f172a,
  cursor: 0x38bdf8,
};

const FONT_SPEC_BOLD = '800 172px "Syne", "Manrope", system-ui, sans-serif';
const FONT_SPEC_SUB = '500 172px "Manrope", system-ui, sans-serif';
const SUBLINE_SCALE = 0.36;
const WORLD_PER_PX = 1 / 26;
const EXTRUDE_LAYERS = 6;
const EXTRUDE_STEP_Z = 0.15;

function detectSoftwareWebGL(): boolean {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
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

/**
 * Restrained architectural ease-out with tiny 2.5% micro-settle.
 */
function smoothSettle(t: number): number {
  if (t <= 0) return 0;
  if (t >= 1) return 1;
  const inv = 1 - t;
  const base = 1 - inv * inv * inv;
  const settle = Math.sin(t * Math.PI) * 0.028 * inv;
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
  extrudeMats: THREE.MeshBasicMaterial[];
  advance: number;
  targetX: number;
  targetY: number;
  progress: number;
  exiting: boolean;
  isNewline: boolean;
  tiltX: number;
  tiltY: number;
}

export interface KineticTypingHandle {
  setText: (text: string) => void;
  refreshFont: () => void;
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
  const isSoftwareGl = detectSoftwareWebGL();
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

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(PALETTE.bg);
  scene.fog = new THREE.FogExp2(PALETTE.bg, 0.0065);

  let viewportW = Math.max(320, mountEl.clientWidth || 1280);
  let viewportH = Math.max(320, mountEl.clientHeight || 720);

  const camera = new THREE.PerspectiveCamera(38, viewportW / viewportH, 0.1, 350);
  camera.position.set(0, 0, 56);

  renderer.setSize(viewportW, viewportH);
  renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 1.5));
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.0;
  renderer.domElement.style.display = 'block';
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  mountEl.appendChild(renderer.domElement);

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
  // 3D TELEMETRY-WAVE & HORIZON TOPOLOGY BACKDROP (ZERO-GC)
  // ============================================================
  const backdropGroup = new THREE.Group();
  scene.add(backdropGroup);

  const WAVE_COLS = isSoftwareGl ? 32 : 52;
  const WAVE_ROWS = isSoftwareGl ? 10 : 16;
  const waveVertexCount = WAVE_COLS * WAVE_ROWS;
  const wavePositions = new Float32Array(waveVertexCount * 3);
  const waveColors = new Float32Array(waveVertexCount * 3);
  const waveBaseXZ = new Float32Array(waveVertexCount * 2);

  for (let r = 0; r < WAVE_ROWS; r++) {
    const rz = r / (WAVE_ROWS - 1);
    const zPos = -18 - rz * 46;
    for (let c = 0; c < WAVE_COLS; c++) {
      const idx = r * WAVE_COLS + c;
      const rx = c / (WAVE_COLS - 1) - 0.5;
      const xPos = rx * 108;
      waveBaseXZ[idx * 2] = xPos;
      waveBaseXZ[idx * 2 + 1] = zPos;
      wavePositions[idx * 3] = xPos;
      wavePositions[idx * 3 + 1] = -12;
      wavePositions[idx * 3 + 2] = zPos;
      waveColors[idx * 3] = 0.08;
      waveColors[idx * 3 + 1] = 0.25;
      waveColors[idx * 3 + 2] = 0.42;
    }
  }

  const waveGeo = new THREE.BufferGeometry();
  const wavePosAttr = new THREE.BufferAttribute(wavePositions, 3);
  wavePosAttr.setUsage(THREE.DynamicDrawUsage);
  const waveColAttr = new THREE.BufferAttribute(waveColors, 3);
  waveColAttr.setUsage(THREE.DynamicDrawUsage);
  waveGeo.setAttribute('position', wavePosAttr);
  waveGeo.setAttribute('color', waveColAttr);

  // Horizontal telemetry stream indices sharing the exact wave vertex buffer
  const lineIndices = new Uint16Array(WAVE_ROWS * (WAVE_COLS - 1) * 2);
  let lPtr = 0;
  for (let r = 0; r < WAVE_ROWS; r++) {
    const rowStart = r * WAVE_COLS;
    for (let c = 0; c < WAVE_COLS - 1; c++) {
      lineIndices[lPtr++] = rowStart + c;
      lineIndices[lPtr++] = rowStart + c + 1;
    }
  }
  const waveLineGeo = new THREE.BufferGeometry();
  waveLineGeo.setAttribute('position', wavePosAttr);
  waveLineGeo.setAttribute('color', waveColAttr);
  waveLineGeo.setIndex(new THREE.BufferAttribute(lineIndices, 1));

  const waveLineMat = new THREE.LineBasicMaterial({
    vertexColors: true,
    transparent: true,
    opacity: prefersReducedMotion ? 0.26 : 0,
    depthWrite: false,
  });
  const waveLines = new THREE.LineSegments(waveLineGeo, waveLineMat);
  backdropGroup.add(waveLines);

  const wavePointMat = new THREE.PointsMaterial({
    size: 0.42,
    map: glowTex ?? undefined,
    vertexColors: true,
    transparent: true,
    opacity: prefersReducedMotion ? 0.72 : 0,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
    sizeAttenuation: true,
  });
  const wavePoints = new THREE.Points(waveGeo, wavePointMat);
  backdropGroup.add(wavePoints);

  // Architectural meridian horizon arcs framing the central 3D wordmark
  const arcGeos: THREE.BufferGeometry[] = [];
  const arcMats: THREE.LineBasicMaterial[] = [];
  const arcMeshes: THREE.Line[] = [];
  const arcSpecs = [
    { radius: 34, y: -2.2, z: -34, tiltX: 1.24, tiltZ: -0.09, color: 0x38bdf8, targetOp: 0.19 },
    { radius: 44, y: -3.5, z: -40, tiltX: 1.32, tiltZ: 0.08, color: 0x818cf8, targetOp: 0.13 },
  ];
  const arcSteps = isSoftwareGl ? 64 : 112;
  for (let i = 0; i < arcSpecs.length; i++) {
    const spec = arcSpecs[i];
    const verts = new Float32Array((arcSteps + 1) * 3);
    for (let s = 0; s <= arcSteps; s++) {
      const a = -Math.PI * 0.46 + (s / arcSteps) * Math.PI * 0.92;
      verts[s * 3] = Math.sin(a) * spec.radius;
      verts[s * 3 + 1] = Math.cos(a) * spec.radius * 0.34;
      verts[s * 3 + 2] = Math.cos(a) * spec.radius * 0.55;
    }
    const aGeo = new THREE.BufferGeometry();
    aGeo.setAttribute('position', new THREE.BufferAttribute(verts, 3));
    const aMat = new THREE.LineBasicMaterial({
      color: spec.color,
      transparent: true,
      opacity: prefersReducedMotion ? spec.targetOp : 0,
      depthWrite: false,
    });
    const aLine = new THREE.Line(aGeo, aMat);
    aLine.position.set(0, spec.y, spec.z);
    aLine.rotation.x = spec.tiltX;
    aLine.rotation.z = spec.tiltZ;
    backdropGroup.add(aLine);
    arcGeos.push(aGeo);
    arcMats.push(aMat);
    arcMeshes.push(aLine);
  }

  const updateTelemetryWave = (t: number) => {
    for (let r = 0; r < WAVE_ROWS; r++) {
      const depthNorm = r / (WAVE_ROWS - 1);
      const depthFade = 1 - depthNorm * 0.62;
      for (let c = 0; c < WAVE_COLS; c++) {
        const idx = r * WAVE_COLS + c;
        const x = waveBaseXZ[idx * 2];
        const z = waveBaseXZ[idx * 2 + 1];
        const edgeFade = 1 - Math.pow(Math.abs(c / (WAVE_COLS - 1) - 0.5) * 2, 2.2) * 0.68;

        const w1 = Math.sin(x * 0.082 + t * 0.85) * 1.45;
        const w2 = Math.cos(z * 0.11 - t * 0.62 + x * 0.03) * 0.95;
        const crest = (w1 + w2) * 0.5 + 1.2; // ~0..2.4
        const normCrest = Math.max(0, Math.min(1, crest / 2.4));

        wavePositions[idx * 3 + 1] = -12.6 + depthNorm * 4.4 + (w1 + w2) * 0.88;

        const intensity = (0.28 + normCrest * 0.72) * depthFade * edgeFade;
        waveColors[idx * 3] = (0.06 + normCrest * 0.18) * intensity;
        waveColors[idx * 3 + 1] = (0.26 + normCrest * 0.52) * intensity;
        waveColors[idx * 3 + 2] = (0.52 + normCrest * 0.48) * intensity;
      }
    }
    wavePosAttr.needsUpdate = true;
    waveColAttr.needsUpdate = true;
  };
  updateTelemetryWave(0);

  const textGroup = new THREE.Group();
  textGroup.position.z = -14;
  scene.add(textGroup);

  // Sleek sky-cyan (#38BDF8) 3D Vertical Cursor Bar
  const cursorGeo = new THREE.BoxGeometry(0.32, 5.4, 0.85);
  const cursorMat = new THREE.MeshBasicMaterial({
    color: PALETTE.cursor,
    transparent: true,
    opacity: 0.92,
  });
  const cursorMesh = new THREE.Mesh(cursorGeo, cursorMat);
  cursorMesh.position.set(0, 0, 0.25);
  textGroup.add(cursorMesh);

  let nextActorId = 1;
  let activeText = '';
  let activeActors: LetterActor[] = [];
  const exitingActors: LetterActor[] = [];

  let targetCamX = 0;
  let targetCamY = 0;
  let targetGroupZ = -14;
  let cursorTargetX = 0;
  let cursorTargetY = 0;
  let cursorTargetScale = 1;

  const extrudeColorTop = new THREE.Color(PALETTE.extrudeTop);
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
        exiting: false,
        isNewline: false,
        tiltX: 0,
        tiltY: 0,
      };
    }

    const group = new THREE.Group();
    const extrudeMats: THREE.MeshBasicMaterial[] = [];
    const layerCount = isSubLine ? 3 : EXTRUDE_LAYERS;

    // Sky-cyan #38bdf8 -> deep slate #0f172a 3D Z-extrusion stack
    for (let i = layerCount; i >= 1; i--) {
      const ratio = i / layerCount;
      const col = extrudeColorTop.clone().lerp(extrudeColorBottom, ratio);
      const eMat = new THREE.MeshBasicMaterial({
        map: asset.texture,
        color: col,
        alphaTest: 0.36,
        transparent: false,
        side: THREE.DoubleSide,
      });
      const eMesh = new THREE.Mesh(sharedPlaneGeo, eMat);
      eMesh.scale.set(asset.planeW, asset.planeH, 1);
      eMesh.position.z = -i * EXTRUDE_STEP_Z;
      group.add(eMesh);
      extrudeMats.push(eMat);
    }

    // Razor-sharp front glyph face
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
    frontMesh.position.z = 0.02;
    frontMesh.renderOrder = 2;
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
      exiting: false,
      isNewline: false,
      tiltX: -0.14,
      tiltY: 0.28,
    };
  }

  function layoutActors() {
    // Split into lines so each line is horizontally centered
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
        cursorTargetX = cursorX + 0.55 * lineScale;
        cursorTargetY = lineY - (1 - lineScale) * 0.35;
        cursorTargetScale = lineScale;
      }
    }

    if (activeActors.length === 0) {
      cursorTargetX = 0;
      cursorTargetY = 0;
      cursorTargetScale = 1;
    }

    // Fit camera distance so display typography sits comfortably inside ~44%-48% width with generous side margins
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
  }

  let cachedRect: DOMRect | null = null;
  function invalidateRect() {
    cachedRect = null;
  }

  function onPointerMove(e: PointerEvent) {
    if (!cachedRect) {
      cachedRect = renderer.domElement.getBoundingClientRect();
    }
    if (!cachedRect.width || !cachedRect.height) return;
    const nx = (e.clientX - cachedRect.left) / cachedRect.width - 0.5;
    const ny = (e.clientY - cachedRect.top) / cachedRect.height - 0.5;
    targetCamX = nx * 6.5;
    targetCamY = -ny * 3.8;
  }

  function onPointerLeave() {
    targetCamX = 0;
    targetCamY = 0;
  }

  mountEl.addEventListener('pointermove', onPointerMove);
  mountEl.addEventListener('pointerleave', onPointerLeave);
  if (typeof window !== 'undefined') {
    window.addEventListener('scroll', invalidateRect, { passive: true });
  }

  let disposed = false;
  let contextLost = false;
  let frameId = 0;
  let isVisible = true;
  let elapsedTotal = 0;
  const clock = new THREE.Clock();

  function handleContextLost(e: Event) {
    e.preventDefault();
    contextLost = true;
    cancelAnimationFrame(frameId);
    clearTimeout(frameId);
    options.onContextLost?.();
  }

  function handleContextRestored() {
    contextLost = false;
    options.onContextRestored?.();
    if (!disposed && isVisible) {
      clock.getDelta();
      tick();
    }
  }

  renderer.domElement.addEventListener('webglcontextlost', handleContextLost);
  renderer.domElement.addEventListener('webglcontextrestored', handleContextRestored);

  function afterDraw(cb: () => void) {
    if (disposed || contextLost) return;
    const gl = renderer.getContext() as WebGL2RenderingContext;
    const sync = gl && gl.fenceSync ? gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0) : null;
    if (sync && gl.flush) {
      gl.flush();
      const poll = () => {
        if (disposed || contextLost) return;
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

  function tick() {
    if (disposed || contextLost) return;
    const dt = Math.min(0.033, clock.getDelta());
    elapsedTotal += dt;

    // Subtle pointer camera parallax revealing sculpted 3D letter extrusion
    camera.position.x = THREE.MathUtils.damp(camera.position.x, targetCamX, 5.5, dt);
    camera.position.y = THREE.MathUtils.damp(camera.position.y, targetCamY, 5.5, dt);
    _vA.set(0, 0, 0);
    camera.lookAt(_vA);

    // Deliberate backdrop entrance + flowing 3D telemetry wave
    const entranceT = prefersReducedMotion ? 1 : Math.min(1, elapsedTotal / 1.35);
    const entranceEase = 1 - Math.pow(1 - entranceT, 3);
    backdropGroup.position.z = (1 - entranceEase) * -8;
    backdropGroup.position.x = -camera.position.x * 0.18;
    backdropGroup.rotation.y = camera.position.x * 0.008;

    waveLineMat.opacity = 0.26 * entranceEase;
    wavePointMat.opacity = 0.72 * entranceEase;
    for (let i = 0; i < arcMats.length; i++) {
      arcMats[i].opacity = arcSpecs[i].targetOp * entranceEase;
      arcMeshes[i].rotation.z =
        arcSpecs[i].tiltZ +
        (prefersReducedMotion ? 0 : Math.sin(elapsedTotal * 0.18 + i) * 0.035);
    }

    if (!prefersReducedMotion) {
      updateTelemetryWave(elapsedTotal);
    }
    textGroup.position.z = THREE.MathUtils.damp(textGroup.position.z, targetGroupZ, 6.2, dt);

    // Update active glyphs
    for (const actor of activeActors) {
      if (!actor.group) continue;
      actor.group.position.x = THREE.MathUtils.damp(actor.group.position.x, actor.targetX, 15, dt);
      actor.group.position.y = THREE.MathUtils.damp(actor.group.position.y, actor.targetY, 15, dt);

      if (actor.progress < 1) {
        actor.progress = Math.min(1, actor.progress + dt * 2.9);
        const eased = smoothSettle(actor.progress);
        actor.group.position.z = (1 - eased) * 24;
        actor.group.rotation.x = (1 - eased) * actor.tiltX;
        actor.group.rotation.y = (1 - eased) * actor.tiltY;
        actor.group.scale.setScalar(actor.baseScale * (0.86 + eased * 0.14));
        if (actor.frontMat) {
          actor.frontMat.opacity = Math.min(1, actor.progress * 2.1);
        }
      } else {
        actor.group.position.z = 0;
        actor.group.rotation.set(0, 0, 0);
        actor.group.scale.setScalar(actor.baseScale);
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

    // Smooth cursor tracking & crisp blink
    cursorMesh.position.x = THREE.MathUtils.damp(cursorMesh.position.x, cursorTargetX, 18, dt);
    cursorMesh.position.y = THREE.MathUtils.damp(cursorMesh.position.y, cursorTargetY, 18, dt);
    cursorMesh.scale.y = THREE.MathUtils.damp(cursorMesh.scale.y, cursorTargetScale, 18, dt);
    cursorMesh.scale.x = THREE.MathUtils.damp(
      cursorMesh.scale.x,
      cursorTargetScale < 1 ? 0.65 : 1,
      18,
      dt
    );
    cursorMesh.visible = Math.floor(elapsedTotal * 2.2) % 2 === 0;

    if (isVisible && !isDocHidden) {
      renderer.render(scene, camera);
      if (isSoftwareGl) {
        afterDraw(() => {
          if (!disposed) tick();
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
      renderer.setSize(viewportW, viewportH);
      layoutActors();
    }
  });
  resizeObserver.observe(mountEl);

  const intersectionObserver = new IntersectionObserver((entries) => {
    const nextVisible = entries[0]?.isIntersecting ?? true;
    const wasPaused = (!isVisible || isDocHidden) && nextVisible && !document.hidden;
    isVisible = nextVisible;
    if (wasPaused && !disposed) {
      clock.getDelta();
      tick();
    }
  });
  intersectionObserver.observe(mountEl);

  let isDocHidden = typeof document !== 'undefined' ? document.hidden : false;
  function onVisibilityChange() {
    isDocHidden = document.hidden;
    if (isDocHidden) {
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
    } else if (!disposed && !contextLost && isVisible) {
      clock.getDelta();
      tick();
    }
  }
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisibilityChange);
  }

  // Pre-warm glyph textures for marketing headline characters to eliminate mid-animation hitches
  for (const ch of 'PROTEUSDECPIONHAS. ') {
    createGlyphAsset(ch, maxAnisotropy, 'bold');
  }
  for (const ch of 'by entropy.') {
    createGlyphAsset(ch, maxAnisotropy, 'sub');
  }

  if (!isSoftwareGl) renderer.compile(scene, camera);
  if (!isDocHidden) {
    tick();
  }

  return {
    setText,
    refreshFont,
    dispose() {
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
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
      for (const asset of glyphAssetCache.values()) {
        asset.texture?.dispose();
      }
      glyphAssetCache.clear();

      sharedPlaneGeo.dispose();
      cursorGeo.dispose();
      cursorMat.dispose();
      waveGeo.dispose();
      waveLineGeo.dispose();
      waveLineMat.dispose();
      wavePointMat.dispose();
      for (const g of arcGeos) g.dispose();
      for (const m of arcMats) m.dispose();
      glowTex?.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === mountEl) {
        mountEl.removeChild(renderer.domElement);
      }
    },
  };
}
