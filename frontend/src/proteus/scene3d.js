/**
 * PROTEUS — Studio-Grade Architectural 3D Pipeline Walkthrough
 * Critically damped camera choreography (THREE.MathUtils.damp), pointer parallax,
 * FogExp2 depth falloff, MeshPhysicalMaterial dark-obsidian chassis,
 * restrained selective UnrealBloomPass post-processing, CatmullRomCurve3/TubeGeometry
 * conduits, high-speed instanced signal streams with gate dispersion, and
 * Raycaster node + connected-pathway interaction.
 */

import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { EffectComposer } from 'three/examples/jsm/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/examples/jsm/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/examples/jsm/postprocessing/OutputPass.js';
import { createThreeDisposalService } from '../hooks/useThreeDisposal.ts';
import {
  BRAND_PROFILES,
  CONDUIT_PATHS,
  NODE_ANCHORS,
  PIPELINE_EDGES,
  STAGE_ZONES,
  STEP_FOCAL_NODE,
  TECHNIQUES_17_WEIGHTS,
  WALKTHROUGH_STEPS,
} from './scenario-data.js';

import {
  buildCurveSampleTable,
  clampStepIndex,
  computeArcPacketProgress,
  createPipelineLookup,
  dampScalar,
  evalCurveSampleTable,
} from './sceneMath.js';

export { NODE_ANCHORS } from './scenario-data.js';

// Pre-allocated scratch helpers (Zero-GC inside render/projection loops)
const _vA = new THREE.Vector3();
const _vB = new THREE.Vector3();
const _vPerpA = new THREE.Vector3();
const _vPerpB = new THREE.Vector3();
const _vScale = new THREE.Vector3();
const _vPrevParallax = new THREE.Vector3();
const _vNextParallax = new THREE.Vector3();
const _qA = new THREE.Quaternion();
const _m4 = new THREE.Matrix4();
const _colorA = new THREE.Color();
const _colorB = new THREE.Color();
const _colorHdr = new THREE.Color();
const _colorWhite = new THREE.Color(0xf6f7fb);
const _up = new THREE.Vector3(0, 1, 0);
const _altUp = new THREE.Vector3(1, 0, 0);
const _rayHits = [];

const PALETTE = {
  voidBg: 0x07080a,
  slabBevel: 0x090c11,
  slateBody: 0x0c1017,
  slateActive: 0x102230,
  slateDim: 0x080b10,
  slateRecess: 0x07080a,
  titaniumTrim: 0x4b637d,
  conduitMetal: 0x0c1924,
  monolithDark: 0x080b10,
  amber: 0xf59e0b,
  rust: 0xe05858,
  dropCoral: 0xf87171,
  dropDim: 0x33242b,
  watch: 0xf59e0b,
  slateBlue: 0x38bdf8,
  mutedViolet: 0x7dd3fc,
  sage: 0x38bdf8,
  arcDim: 0x0c1924,
  tubeDim: 0x102230,
};

const _dimBodyColor = new THREE.Color(PALETTE.slateDim);
const _activeBodyColor = new THREE.Color(PALETTE.slateActive);
const _hoverHaloColor = new THREE.Color(PALETTE.slateBlue);
const _activeHaloColor = new THREE.Color(PALETTE.amber);
const _driftColorIdle = new THREE.Color(PALETTE.mutedViolet);
const _driftColorActive = new THREE.Color(PALETTE.dropCoral);
const _dropDimColor = new THREE.Color(PALETTE.dropDim);

function createRoundedRectShape(w, d, radius) {
  const hw = w * 0.5;
  const hd = d * 0.5;
  const r = Math.min(radius, hw * 0.45, hd * 0.45);
  const shape = new THREE.Shape();
  shape.moveTo(-hw + r, -hd);
  shape.lineTo(hw - r, -hd);
  shape.quadraticCurveTo(hw, -hd, hw, -hd + r);
  shape.lineTo(hw, hd - r);
  shape.quadraticCurveTo(hw, hd, hw - r, hd);
  shape.lineTo(-hw + r, hd);
  shape.quadraticCurveTo(-hw, hd, -hw, hd - r);
  shape.lineTo(-hw, -hd + r);
  shape.quadraticCurveTo(-hw, -hd, -hw + r, -hd);
  shape.closePath();
  return shape;
}

// =========================================================================
// PROCEDURAL CANVAS TEXTURES (COMPACT RESOLUTION & ZERO 404 ASSETS)
// =========================================================================
function createContactShadowTexture() {
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  const grad = ctx.createRadialGradient(
    size / 2,
    size / 2,
    size * 0.08,
    size / 2,
    size / 2,
    size * 0.5
  );
  grad.addColorStop(0, 'rgba(1, 2, 5, 0.92)');
  grad.addColorStop(0.52, 'rgba(1, 2, 5, 0.48)');
  grad.addColorStop(1, 'rgba(1, 2, 5, 0.0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createArchitecturalDeckTexture(maxAnisotropy) {
  const size = 512;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  const deckGrad = ctx.createRadialGradient(
    size * 0.5,
    size * 0.5,
    size * 0.08,
    size * 0.5,
    size * 0.5,
    size * 0.68
  );
  deckGrad.addColorStop(0, '#0c1924');
  deckGrad.addColorStop(0.55, '#090e14');
  deckGrad.addColorStop(1, '#07080a');
  ctx.fillStyle = deckGrad;
  ctx.fillRect(0, 0, size, size);

  const major = size / 8;
  const minor = size / 32;
  ctx.strokeStyle = 'rgba(148, 163, 184, 0.032)';
  ctx.lineWidth = 1;
  for (let i = 0; i <= 32; i++) {
    const p = i * minor + 0.5;
    ctx.beginPath();
    ctx.moveTo(p, 0);
    ctx.lineTo(p, size);
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(0, p);
    ctx.lineTo(size, p);
    ctx.stroke();
  }

  ctx.strokeStyle = 'rgba(56, 189, 248, 0.08)';
  for (let i = 0; i <= 8; i++) {
    const p = i * major + 0.5;
    ctx.beginPath();
    ctx.moveTo(p, 0);
    ctx.lineTo(p, size);
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(0, p);
    ctx.lineTo(size, p);
    ctx.stroke();
  }

  ctx.fillStyle = 'rgba(125, 211, 252, 0.24)';
  for (let gx = 0; gx <= 8; gx++) {
    for (let gy = 0; gy <= 8; gy++) {
      const cx = gx * major;
      const cy = gy * major;
      ctx.fillRect(cx - 2, cy - 0.5, 4, 1);
      ctx.fillRect(cx - 0.5, cy - 2, 1, 4);
    }
  }

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(6, 2.5);
  tex.anisotropy = Math.min(4, maxAnisotropy || 1);
  tex.needsUpdate = true;
  return tex;
}

function createBrushedRoughnessMap(maxAnisotropy) {
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  ctx.fillStyle = 'rgb(112, 112, 112)';
  ctx.fillRect(0, 0, size, size);

  for (let y = 0; y < size; y++) {
    const v = 96 + ((y * 37) % 32);
    ctx.fillStyle = `rgb(${v}, ${v}, ${v})`;
    ctx.fillRect(0, y, size, 1);
  }

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.NoColorSpace;
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(3, 3);
  tex.anisotropy = Math.min(4, maxAnisotropy || 1);
  tex.needsUpdate = true;
  return tex;
}

function createWorldFloorTexture(maxAnisotropy) {
  const size = 256;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  ctx.fillStyle = '#07080a';
  ctx.fillRect(0, 0, size, size);

  ctx.strokeStyle = 'rgba(108, 125, 155, 0.065)';
  ctx.lineWidth = 1;
  const step = size / 8;
  for (let i = 0; i <= 8; i++) {
    const p = i * step + 0.5;
    ctx.beginPath();
    ctx.moveTo(p, 0);
    ctx.lineTo(p, size);
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(0, p);
    ctx.lineTo(size, p);
    ctx.stroke();
  }

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(36, 36);
  tex.anisotropy = Math.min(4, maxAnisotropy || 1);
  tex.needsUpdate = true;
  return tex;
}

function createTelemetryScreenTexture(maxAnisotropy) {
  const w = 128;
  const h = 64;
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  ctx.fillStyle = '#07080a';
  ctx.fillRect(0, 0, w, h);

  const heights = [0.42, 0.78, 0.55, 0.92, 0.64, 0.85, 0.48, 0.72, 0.96, 0.52, 0.68, 0.38];
  const barW = 6;
  const gap = 3.5;
  for (let i = 0; i < heights.length; i++) {
    const ratio = heights[i];
    const bx = 10 + i * (barW + gap);
    const bh = Math.round(ratio * 32);
    ctx.fillStyle = ratio > 0.82 ? '#f59e0b' : '#38bdf8';
    ctx.fillRect(bx, h - 11 - bh, barW, bh);
  }

  ctx.fillStyle = 'rgba(56, 189, 248, 0.72)';
  ctx.fillRect(10, 9, 46, 2);
  ctx.fillStyle = 'rgba(245, 158, 11, 0.8)';
  ctx.fillRect(62, 9, 24, 2);

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.anisotropy = Math.min(4, maxAnisotropy || 1);
  tex.needsUpdate = true;
  return tex;
}

function createSoftParticleTexture() {
  const size = 64;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  const grad = ctx.createRadialGradient(size / 2, size / 2, 1, size / 2, size / 2, size / 2);
  grad.addColorStop(0, 'rgba(186, 206, 245, 0.72)');
  grad.addColorStop(0.45, 'rgba(140, 165, 215, 0.25)');
  grad.addColorStop(1, 'rgba(140, 165, 215, 0.0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function detectSoftwareWebGL() {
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

function createNoopHandle() {
  return {
    setStep() {},
    setBrandProfile() {},
    playScrollEntrance() {},
    dispose() {},
  };
}

export function createProteusScene3D(mountEl, options = {}) {
  if (!mountEl) throw new Error('createProteusScene3D requires a mount element.');

  const glCaps = detectSoftwareWebGL();
  const isSoftwareGl = glCaps.software;
  const prefersReducedMotion =
    typeof window !== 'undefined' &&
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const callbacks = {
    onSelectNode: typeof options.onSelectNode === 'function' ? options.onSelectNode : () => {},
    onHoverNode: typeof options.onHoverNode === 'function' ? options.onHoverNode : () => {},
    onError: typeof options.onError === 'function' ? options.onError : null,
    onFrameProject:
      typeof options.onFrameProject === 'function' ? options.onFrameProject : () => {},
  };

  // Precomputed O(1) spatial & pipeline routing lookup
  const pipelineLookup = createPipelineLookup(
    WALKTHROUGH_STEPS,
    NODE_ANCHORS,
    PIPELINE_EDGES,
    STEP_FOCAL_NODE,
    BRAND_PROFILES['example.com']
  );

  let currentStepIndex = clampStepIndex(
    Number.isInteger(options.initialStep) ? options.initialStep : 0,
    WALKTHROUGH_STEPS.length
  );
  let activeBrandKey =
    options.initialBrand && BRAND_PROFILES[options.initialBrand]
      ? options.initialBrand
      : 'example.com';
  let stepElapsed = 0;

  if (!glCaps.available) {
    const err = new Error('WebGL context is unavailable in this environment.');
    if (callbacks.onError) {
      callbacks.onError(err);
      return createNoopHandle();
    }
    throw err;
  }

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      powerPreference: 'high-performance',
    });
  } catch (caught) {
    const err =
      caught instanceof Error
        ? caught
        : new Error('Unable to initialize WebGL renderer.');
    if (callbacks.onError) {
      callbacks.onError(err);
      return createNoopHandle();
    }
    throw err;
  }

  const getCappedDpr = () =>
    isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 1.5);

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(PALETTE.voidBg);
  scene.fog = new THREE.FogExp2(PALETTE.voidBg, 0.0092);

  let viewportWidth = Math.max(320, mountEl.clientWidth || 1280);
  let viewportHeight = Math.max(320, mountEl.clientHeight || 720);

  const camera = new THREE.PerspectiveCamera(34, viewportWidth / viewportHeight, 0.1, 220);
  const initCam = WALKTHROUGH_STEPS[currentStepIndex].camera;
  camera.position.set(...initCam.position);

  renderer.setSize(viewportWidth, viewportHeight);
  renderer.setPixelRatio(getCappedDpr());
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.08;
  // Shadow-map pass omitted cleanly; per-node & stage contact AO textures ground geometry
  renderer.shadowMap.enabled = false;
  renderer.domElement.style.display = 'block';
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  renderer.domElement.style.outline = 'none';
  renderer.domElement.style.cursor = 'grab';
  mountEl.appendChild(renderer.domElement);

  const pmrem = new THREE.PMREMGenerator(renderer);
  const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environment = envTex;
  scene.environmentIntensity = 0.78;
  pmrem.dispose();

  // Calibrated Studio Rim & Key Lighting + Dynamic Phase & Hover Focus Lights
  const hemiLight = new THREE.HemisphereLight(0x93c5fd, 0x07080a, 0.38);
  scene.add(hemiLight);

  const keyLight = new THREE.DirectionalLight(0xf8fafc, 1.38);
  keyLight.position.set(16, 28, 18);
  scene.add(keyLight);

  const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.62);
  rimLight.position.set(-24, 15, -20);
  scene.add(rimLight);

  const archEdgeRim = new THREE.DirectionalLight(0x0284c7, 1.05);
  archEdgeRim.position.set(22, 11, -22);
  scene.add(archEdgeRim);

  const initFocusAnchor =
    pipelineLookup.nodeById.get(pipelineLookup.stepPlans[currentStepIndex].focusNodeId) ||
    NODE_ANCHORS.brandHQ;
  const phaseLight = new THREE.PointLight(0x38bdf8, 6.2, 22.0, 1.45);
  phaseLight.position.set(initFocusAnchor.position[0], 5.6, initFocusAnchor.position[2]);
  scene.add(phaseLight);
  const targetPhaseLightPos = new THREE.Vector3(
    initFocusAnchor.position[0],
    5.6,
    initFocusAnchor.position[2]
  );

  // Restrained selective bloom composer (hardware GL only, strictly above threshold)
  let composer = null;
  let renderPass = null;
  let bloomPass = null;
  let outputPass = null;
  if (!isSoftwareGl && !prefersReducedMotion) {
    try {
      composer = new EffectComposer(renderer);
      composer.setPixelRatio(getCappedDpr());
      composer.setSize(viewportWidth, viewportHeight);
      renderPass = new RenderPass(scene, camera);
      bloomPass = new UnrealBloomPass(
        new THREE.Vector2(
          Math.max(160, Math.floor(viewportWidth * 0.5)),
          Math.max(160, Math.floor(viewportHeight * 0.5))
        ),
        0.28,
        0.3,
        0.9
      );
      outputPass = new OutputPass();
      composer.addPass(renderPass);
      composer.addPass(bloomPass);
      composer.addPass(outputPass);
    } catch {
      composer = null;
      renderPass = null;
      bloomPass = null;
      outputPass = null;
    }
  }

  function renderFrame() {
    if (composer) {
      composer.render();
    } else {
      renderer.render(scene, camera);
    }
  }

  const controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = !isSoftwareGl;
  controls.dampingFactor = 0.08;
  controls.enableZoom = false;
  controls.minDistance = 16;
  controls.maxDistance = 85;
  controls.minPolarAngle = 0.25;
  controls.maxPolarAngle = Math.PI / 2 - 0.14;
  controls.target.set(...initCam.target);
  controls.update();

  let camTransition = false;
  let userDragging = false;
  const targetCamPos = new THREE.Vector3(...initCam.position);
  const targetLookAt = new THREE.Vector3(...initCam.target);
  controls.addEventListener('start', () => {
    camTransition = false;
    userDragging = true;
    renderer.domElement.style.cursor = 'grabbing';
  });
  controls.addEventListener('end', () => {
    userDragging = false;
    renderer.domElement.style.cursor = hoveredNodeId ? 'pointer' : 'grab';
  });

  // Resource tracking & shared geometry caches for clean deduplicated disposal
  const geoSet = new Set();
  const matSet = new Set();
  const texSet = new Set();
  const instancedMeshes = [];
  const slabCache = new Map();
  const frameCache = new Map();

  const trackG = (g) => (geoSet.add(g), g);
  const trackM = (m) => (matSet.add(m), m);
  const trackT = (t) => (t && texSet.add(t), t);
  const trackI = (im) => (instancedMeshes.push(im), im);

  function getSharedSlab(w, d, h, cornerRadius = 0.22, bevel = 0.045) {
    const key = `${w}_${d}_${h}_${cornerRadius}_${bevel}`;
    const existing = slabCache.get(key);
    if (existing) return existing;

    const innerW = Math.max(0.08, w - bevel * 2);
    const innerD = Math.max(0.08, d - bevel * 2);
    const shape = createRoundedRectShape(innerW, innerD, Math.max(0.04, cornerRadius - bevel));
    const geo = new THREE.ExtrudeGeometry(shape, {
      depth: Math.max(0.02, h - bevel * 2),
      bevelEnabled: true,
      bevelThickness: bevel,
      bevelSize: bevel,
      bevelSegments: 1,
      curveSegments: 6,
      steps: 1,
    });
    geo.rotateX(-Math.PI / 2);
    geo.computeBoundingBox();
    if (geo.boundingBox) geo.translate(0, -geo.boundingBox.min.y, 0);
    geo.computeVertexNormals();
    trackG(geo);
    slabCache.set(key, geo);
    return geo;
  }

  function getSharedRecessedFrame(
    outerW,
    outerD,
    innerW,
    innerD,
    h,
    cornerRadius = 0.2,
    bevel = 0.025
  ) {
    const key = `${outerW}_${outerD}_${innerW}_${innerD}_${h}_${cornerRadius}_${bevel}`;
    const existing = frameCache.get(key);
    if (existing) return existing;

    const shape = createRoundedRectShape(
      Math.max(0.12, outerW - bevel * 2),
      Math.max(0.12, outerD - bevel * 2),
      Math.max(0.04, cornerRadius - bevel)
    );

    const ihw = innerW * 0.5;
    const ihd = innerD * 0.5;
    const ir = Math.min(cornerRadius * 0.65, ihw * 0.4, ihd * 0.4);
    const hole = new THREE.Path();
    hole.moveTo(-ihw + ir, -ihd);
    hole.lineTo(-ihw, -ihd + ir);
    hole.lineTo(-ihw, ihd - ir);
    hole.quadraticCurveTo(-ihw, ihd, -ihw + ir, ihd);
    hole.lineTo(ihw - ir, ihd);
    hole.quadraticCurveTo(ihw, ihd, ihw, ihd - ir);
    hole.lineTo(ihw, -ihd + ir);
    hole.quadraticCurveTo(ihw, -ihd, ihw - ir, -ihd);
    hole.closePath();
    shape.holes.push(hole);

    const geo = new THREE.ExtrudeGeometry(shape, {
      depth: Math.max(0.02, h - bevel * 2),
      bevelEnabled: true,
      bevelThickness: bevel,
      bevelSize: bevel,
      bevelSegments: 1,
      curveSegments: 6,
      steps: 1,
    });
    geo.rotateX(-Math.PI / 2);
    geo.computeBoundingBox();
    if (geo.boundingBox) geo.translate(0, -geo.boundingBox.min.y, 0);
    geo.computeVertexNormals();
    trackG(geo);
    frameCache.set(key, geo);
    return geo;
  }

  const maxAniso = renderer.capabilities.getMaxAnisotropy();
  const deckTex = trackT(createArchitecturalDeckTexture(maxAniso));
  const brushedRoughTex = trackT(createBrushedRoughnessMap(maxAniso));
  const worldFloorTex = trackT(createWorldFloorTexture(maxAniso));
  const screenTex = trackT(createTelemetryScreenTexture(maxAniso));
  const shadowTex = trackT(createContactShadowTexture());
  const moteTex = trackT(createSoftParticleTexture());

  // Tactile Dark-Obsidian MeshPhysicalMaterial library (#07080A - #151921)
  const matSlabBevel = trackM(
    new THREE.MeshPhysicalMaterial({
      color: PALETTE.slabBevel,
      roughness: 0.34,
      roughnessMap: brushedRoughTex,
      metalness: 0.58,
      clearcoat: 0.72,
      clearcoatRoughness: 0.18,
      reflectivity: 0.85,
    })
  );
  const matSlateBase = trackM(
    new THREE.MeshPhysicalMaterial({
      color: PALETTE.slateBody,
      roughness: 0.28,
      roughnessMap: brushedRoughTex,
      metalness: 0.54,
      clearcoat: 0.78,
      clearcoatRoughness: 0.16,
      reflectivity: 0.88,
    })
  );
  const matRecess = trackM(
    new THREE.MeshPhysicalMaterial({
      color: PALETTE.slateRecess,
      roughness: 0.72,
      metalness: 0.24,
      clearcoat: 0.24,
      clearcoatRoughness: 0.36,
    })
  );
  const matTrimMetal = trackM(
    new THREE.MeshPhysicalMaterial({
      color: PALETTE.titaniumTrim,
      roughness: 0.21,
      roughnessMap: brushedRoughTex,
      metalness: 0.88,
      clearcoat: 0.84,
      clearcoatRoughness: 0.12,
      reflectivity: 0.92,
    })
  );
  const matConduit = trackM(
    new THREE.MeshPhysicalMaterial({
      color: PALETTE.conduitMetal,
      roughness: 0.3,
      metalness: 0.74,
      clearcoat: 0.65,
      clearcoatRoughness: 0.18,
    })
  );
  const matSmokedGlass = trackM(
    new THREE.MeshPhysicalMaterial({
      color: 0x162235,
      roughness: 0.08,
      metalness: 0.14,
      clearcoat: 1.0,
      clearcoatRoughness: 0.06,
      transparent: true,
      opacity: 0.46,
      depthWrite: false,
    })
  );
  const matScreen = trackM(
    new THREE.MeshPhysicalMaterial({
      map: screenTex,
      roughness: 0.18,
      metalness: 0.14,
      clearcoat: 0.9,
      clearcoatRoughness: 0.08,
      emissive: new THREE.Color(0xffffff),
      emissiveMap: screenTex,
      emissiveIntensity: 0.72,
    })
  );
  const sharedContactShadowMat = shadowTex
    ? trackM(
        new THREE.MeshBasicMaterial({
          map: shadowTex,
          transparent: true,
          opacity: 0.76,
          depthWrite: false,
        })
      )
    : null;
  const sharedProxyMat = trackM(new THREE.MeshBasicMaterial({ visible: false }));
  const sharedContactShadowPlaneGeo = trackG(new THREE.PlaneGeometry(1, 1));

  const makeAccentMat = (hex) =>
    trackM(
      new THREE.MeshPhysicalMaterial({
        color: hex,
        roughness: 0.22,
        metalness: 0.4,
        clearcoat: 0.85,
        clearcoatRoughness: 0.12,
        emissive: new THREE.Color(hex),
        emissiveIntensity: 0.42,
      })
    );

  // =========================================================================
  // ARCHITECTURAL STAGE + DEPTH MONOLITHS + FLOOR GRID + CONDUIT BUSES
  // =========================================================================
  const worldFloorMat = trackM(
    new THREE.MeshPhysicalMaterial({
      map: worldFloorTex,
      roughness: 0.88,
      metalness: 0.08,
      clearcoat: 0.12,
      clearcoatRoughness: 0.45,
    })
  );
  const worldFloor = new THREE.Mesh(trackG(new THREE.PlaneGeometry(180, 180)), worldFloorMat);
  worldFloor.rotation.x = -Math.PI / 2;
  worldFloor.position.set(0.3, -0.62, 0.2);
  scene.add(worldFloor);

  // Low-profile grounded obsidian horizon markers for subtle spatial depth (no vertical slab bars)
  {
    const horizonSpecs = [
      [-28, -17.5, 2.4, 0.14],
      [-15, -20.5, 3.0, 0.14],
      [0, -21.5, 3.4, 0.16],
      [15, -20.0, 2.8, 0.14],
      [28, -17.0, 2.4, 0.14],
    ];
    const horizonDiscMat = trackM(
      new THREE.MeshPhysicalMaterial({
        color: PALETTE.monolithDark,
        roughness: 0.42,
        metalness: 0.68,
        clearcoat: 0.54,
        clearcoatRoughness: 0.24,
      })
    );
    for (let i = 0; i < horizonSpecs.length; i++) {
      const [hx, hz, hRad, hHeight] = horizonSpecs[i];
      const padGeo = trackG(new THREE.CylinderGeometry(hRad * 0.92, hRad, hHeight, 18));
      const pad = new THREE.Mesh(padGeo, horizonDiscMat);
      pad.position.set(hx, -0.58, hz);
      scene.add(pad);
    }

    const horizonRimGeo = trackG(new THREE.TorusGeometry(27, 0.032, 6, 64));
    const horizonRimMat = trackM(
      new THREE.MeshBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.2,
        depthWrite: false,
      })
    );
    const horizonRim = new THREE.Mesh(horizonRimGeo, horizonRimMat);
    horizonRim.rotation.x = Math.PI * 0.5;
    horizonRim.position.set(0.3, -0.56, 0.2);
    scene.add(horizonRim);
  }

  if (sharedContactShadowMat) {
    const stageShadow = new THREE.Mesh(sharedContactShadowPlaneGeo, sharedContactShadowMat);
    stageShadow.rotation.x = -Math.PI / 2;
    stageShadow.scale.set(56, 28, 1);
    stageShadow.position.set(0.3, -0.58, 0.2);
    scene.add(stageShadow);
  }

  const lowerPlinth = new THREE.Mesh(
    getSharedSlab(45.6, 20.0, 0.22, 1.15, 0.065),
    matRecess
  );
  lowerPlinth.position.set(0.3, -0.52, 0.2);
  scene.add(lowerPlinth);

  const chassisTrimRing = new THREE.Mesh(
    getSharedRecessedFrame(44.8, 19.3, 44.1, 18.6, 0.08, 0.98, 0.02),
    matTrimMetal
  );
  chassisTrimRing.position.set(0.3, -0.32, 0.2);
  scene.add(chassisTrimRing);

  const slabChassis = new THREE.Mesh(
    getSharedSlab(44.2, 18.8, 0.28, 0.92, 0.075),
    matSlabBevel
  );
  slabChassis.position.set(0.3, -0.28, 0.2);
  scene.add(slabChassis);

  const slabTopShape = createRoundedRectShape(43.4, 18.0, 0.82);
  const slabTopGeo = trackG(new THREE.ShapeGeometry(slabTopShape, 6));
  slabTopGeo.rotateX(-Math.PI / 2);
  const posAttr = slabTopGeo.attributes.position;
  const uvArr = new Float32Array(posAttr.count * 2);
  for (let i = 0; i < posAttr.count; i++) {
    uvArr[i * 2] = (posAttr.getX(i) + 21.7) / 43.4;
    uvArr[i * 2 + 1] = (posAttr.getZ(i) + 9.0) / 18.0;
  }
  slabTopGeo.setAttribute('uv', new THREE.BufferAttribute(uvArr, 2));

  const slabTopMat = trackM(
    new THREE.MeshPhysicalMaterial({
      map: deckTex,
      roughness: 0.56,
      roughnessMap: brushedRoughTex,
      metalness: 0.26,
      clearcoat: 0.42,
      clearcoatRoughness: 0.28,
      polygonOffset: true,
      polygonOffsetFactor: -1,
      polygonOffsetUnits: -1,
    })
  );
  const slabTop = new THREE.Mesh(slabTopGeo, slabTopMat);
  slabTop.position.set(0.3, 0.004, 0.2);
  scene.add(slabTop);

  for (let i = 0; i < STAGE_ZONES.length; i++) {
    const zone = STAGE_ZONES[i];
    const zoneFrame = new THREE.Mesh(
      getSharedRecessedFrame(zone.w, zone.d, zone.w - 0.18, zone.d - 0.18, 0.025, 0.55, 0.008),
      matConduit
    );
    zoneFrame.position.set(zone.x, 0.008, zone.z);
    scene.add(zoneFrame);
  }

  for (let i = 0; i < CONDUIT_PATHS.length; i++) {
    const pts = CONDUIT_PATHS[i];
    const curve = new THREE.CatmullRomCurve3(pts.map((p) => new THREE.Vector3(...p)));
    const tubeGeo = trackG(new THREE.TubeGeometry(curve, 24, 0.042, 6, false));
    const conduitMesh = new THREE.Mesh(tubeGeo, matConduit);
    scene.add(conduitMesh);
  }

  // =========================================================================
  // QUARANTINE / NXDOMAIN CONTAINMENT BAY (Directly South of Filter Gate at [0.4, 0, 5.4])
  // =========================================================================
  {
    const bayX = 0.4;
    const bayZ = 5.4;
    if (sharedContactShadowMat) {
      const bayShadow = new THREE.Mesh(sharedContactShadowPlaneGeo, sharedContactShadowMat);
      bayShadow.rotation.x = -Math.PI / 2;
      bayShadow.scale.set(3.8, 3.8, 1);
      bayShadow.position.set(bayX, 0.008, bayZ);
      scene.add(bayShadow);
    }

    const bayBase = new THREE.Mesh(getSharedSlab(2.35, 2.35, 0.14, 0.42, 0.03), matSlabBevel);
    bayBase.position.set(bayX, 0, bayZ);
    scene.add(bayBase);

    const bayRim = new THREE.Mesh(
      getSharedRecessedFrame(2.05, 2.05, 1.5, 1.5, 0.1, 0.34, 0.02),
      matTrimMetal
    );
    bayRim.position.set(bayX, 0.13, bayZ);
    scene.add(bayRim);

    const bayWell = new THREE.Mesh(getSharedSlab(1.52, 1.52, 0.06, 0.24, 0.015), matRecess);
    bayWell.position.set(bayX, 0.11, bayZ);
    scene.add(bayWell);

    // Instanced containment slats (1 draw call for all 5 louvers)
    const louverGeo = getSharedSlab(1.24, 0.09, 0.045, 0.02, 0.008);
    const louverInst = trackI(new THREE.InstancedMesh(louverGeo, matConduit, 5));
    for (let s = -2; s <= 2; s++) {
      _m4.makeTranslation(bayX, 0.17, bayZ + s * 0.25);
      louverInst.setMatrixAt(s + 2, _m4);
    }
    louverInst.instanceMatrix.needsUpdate = true;
    louverInst.computeBoundingSphere();
    scene.add(louverInst);

    const coralChannel = new THREE.Mesh(
      getSharedRecessedFrame(1.66, 1.66, 1.54, 1.54, 0.03, 0.28, 0.008),
      makeAccentMat(PALETTE.dropCoral)
    );
    coralChannel.position.set(bayX, 0.18, bayZ);
    scene.add(coralChannel);
  }

  // Calm ambient depth motes (Single Points draw call)
  if (moteTex) {
    const moteCount = 96;
    const motePositions = new Float32Array(moteCount * 3);
    for (let i = 0; i < moteCount; i++) {
      const t = i / moteCount;
      const angle = i * 2.39996;
      const rad = 6 + Math.sqrt(t) * 26;
      motePositions[i * 3] = Math.cos(angle) * rad * 1.15;
      motePositions[i * 3 + 1] = 0.6 + ((i * 19) % 100) * 0.055;
      motePositions[i * 3 + 2] = Math.sin(angle) * rad * 0.62;
    }
    const moteGeo = trackG(new THREE.BufferGeometry());
    moteGeo.setAttribute('position', new THREE.BufferAttribute(motePositions, 3));
    const moteMat = trackM(
      new THREE.PointsMaterial({
        size: 0.15,
        map: moteTex,
        transparent: true,
        opacity: 0.28,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      })
    );
    scene.add(new THREE.Points(moteGeo, moteMat));
  }

  // =========================================================================
  // NODE REGISTRY & SHARED COMPOSITE HARDWARE PART BUILDER
  // =========================================================================
  const nodes = new Map();
  const nodeList = new Array(pipelineLookup.nodeCount);
  const hitProxies = [];

  const animHandles = {
    brandBeacon: null,
    permFinInstancedBody: null,
    permFinInstancedCap: null,
    permFinData: [],
    permPrevAnimating: false,
    relaySweepRing: null,
    driftStackGroup: null,
    driftFlagMat: null,
    prevDriftStep: null,
    osintBayMats: [],
    prevExportAnimating: false,
  };

  const haloRingGeo = trackG(new THREE.RingGeometry(1.72, 1.84, 32));

  function registerNode(anchor, proxyDims, shadowSize = 4.4) {
    const root = new THREE.Group();
    root.position.set(anchor.position[0], 0, anchor.position[2]);
    scene.add(root);

    if (sharedContactShadowMat) {
      const contactShadow = new THREE.Mesh(sharedContactShadowPlaneGeo, sharedContactShadowMat);
      contactShadow.rotation.x = -Math.PI / 2;
      contactShadow.scale.set(shadowSize, shadowSize, 1);
      contactShadow.position.y = 0.008;
      root.add(contactShadow);
    }

    const haloMat = trackM(
      new THREE.MeshBasicMaterial({
        color: PALETTE.amber,
        transparent: true,
        opacity: 0.0,
        side: THREE.DoubleSide,
        depthWrite: false,
        polygonOffset: true,
        polygonOffsetFactor: -1,
        polygonOffsetUnits: -1,
      })
    );
    const haloRing = new THREE.Mesh(haloRingGeo, haloMat);
    haloRing.rotation.x = -Math.PI / 2;
    haloRing.position.y = 0.016;
    root.add(haloRing);

    const proxy = new THREE.Mesh(
      trackG(new THREE.BoxGeometry(proxyDims[0], proxyDims[1], proxyDims[2])),
      sharedProxyMat
    );
    proxy.position.y = proxyDims[1] / 2;
    proxy.layers.set(1);
    proxy.userData.nodeId = anchor.id;
    root.add(proxy);
    hitProxies.push(proxy);

    const rec = {
      anchor,
      nodeIndex: anchor.index,
      root,
      haloRing,
      haloMat,
      bodyMats: [],
      accentMats: [],
      baseEmissives: new Map(),
      activeWeight: 1,
      hoverWeight: 0,
      prevActiveWeight: -1,
      prevHoverWeight: -1,
      prevHaloOpacity: -1,
      prevHaloScale: -1,
      prevIsHovered: false,
    };
    nodes.set(anchor.id, rec);
    nodeList[anchor.index] = rec;
    return rec;
  }

  function addPart(rec, geo, mat, pos = [0, 0, 0], rot = [0, 0, 0], opts = {}, parent = null) {
    trackG(geo);
    const mesh = new THREE.Mesh(geo, mat);
    mesh.position.set(pos[0], pos[1], pos[2]);
    mesh.rotation.set(rot[0], rot[1], rot[2]);
    (parent || rec.root).add(mesh);

    if (opts.isAccent) {
      if (!rec.accentMats.includes(mat)) {
        rec.accentMats.push(mat);
        rec.baseEmissives.set(mat, mat.emissiveIntensity);
      }
    } else if (opts.isBody && !rec.bodyMats.includes(mat)) {
      rec.bodyMats.push(mat);
    }
    return mesh;
  }

  // =========================================================================
  // 1. TARGET BRAND CORE (Armored Sapphire Vault Monolith + Buttress Ribs)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.brandHQ, [3.0, 3.4, 2.8], 4.8);
    const bodyMat = trackM(matSlateBase.clone());
    const blueMat = makeAccentMat(PALETTE.slateBlue);

    addPart(rec, getSharedSlab(2.74, 2.54, 0.2, 0.38, 0.04), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(rec, getSharedSlab(2.26, 2.06, 0.12, 0.3, 0.025), matTrimMetal, [0, 0.18, 0]);
    addPart(rec, getSharedSlab(1.86, 1.66, 0.88, 0.24, 0.04), bodyMat, [0, 0.28, 0], [0, 0, 0], {
      isBody: true,
    });

    // Instanced lower cooling louver ribs (1 draw call)
    const louverGeo = getSharedSlab(0.08, 1.76, 0.68, 0.02, 0.01);
    const louverInst = trackI(new THREE.InstancedMesh(louverGeo, matRecess, 5));
    for (let i = -2; i <= 2; i++) {
      _m4.makeTranslation(i * 0.3, 0.38, 0);
      louverInst.setMatrixAt(i + 2, _m4);
    }
    louverInst.instanceMatrix.needsUpdate = true;
    louverInst.computeBoundingSphere();
    rec.root.add(louverInst);

    const bracketShape = new THREE.Shape();
    bracketShape.moveTo(0.0, 0.0);
    bracketShape.lineTo(0.28, 0.0);
    bracketShape.lineTo(0.22, 0.92);
    bracketShape.lineTo(0.0, 0.92);
    bracketShape.closePath();
    const bracketGeo = trackG(
      new THREE.ExtrudeGeometry(bracketShape, {
        depth: 0.12,
        bevelEnabled: true,
        bevelThickness: 0.018,
        bevelSize: 0.018,
        bevelSegments: 2,
      })
    );
    bracketGeo.translate(0, 0, -0.06);
    bracketGeo.computeVertexNormals();
    const brackets = [
      [0.74, 0.66, -Math.PI * 0.25],
      [-0.74, 0.66, -Math.PI * 0.75],
      [-0.74, -0.66, Math.PI * 0.75],
      [0.74, -0.66, Math.PI * 0.25],
    ];
    for (let i = 0; i < brackets.length; i++) {
      const [bx, bz, ry] = brackets[i];
      addPart(rec, bracketGeo, matTrimMetal, [bx, 1.14, bz], [0, ry, 0]);
    }

    const crystalPts = [
      new THREE.Vector2(0.0, 0.0),
      new THREE.Vector2(0.32, 0.0),
      new THREE.Vector2(0.38, 0.32),
      new THREE.Vector2(0.26, 0.74),
      new THREE.Vector2(0.0, 0.84),
    ];
    const crystalGeo = new THREE.LatheGeometry(crystalPts, 24);
    crystalGeo.computeVertexNormals();
    animHandles.brandBeacon = addPart(
      rec,
      crystalGeo,
      blueMat,
      [0, 1.18, 0],
      [0, 0, 0],
      { isAccent: true }
    );
    addPart(rec, new THREE.CylinderGeometry(0.56, 0.6, 0.82, 32), matSmokedGlass, [0, 1.56, 0]);
    addPart(rec, getSharedSlab(1.42, 1.3, 0.24, 0.22, 0.035), bodyMat, [0, 1.98, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(
      rec,
      new THREE.TorusGeometry(0.46, 0.03, 12, 36),
      matTrimMetal,
      [0, 2.26, 0],
      [Math.PI / 2, 0, 0]
    );
    addPart(rec, new THREE.SphereGeometry(0.18, 20, 16), blueMat, [0, 2.34, 0], [0, 0, 0], {
      isAccent: true,
    });
  }

  // =========================================================================
  // 2. 17-TECHNIQUE PERMUTATION ENGINE (Synthesizer Array + Instanced Fins)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.permRack, [3.4, 2.4, 2.9], 5.0);
    const bodyMat = trackM(matSlateBase.clone());
    rec.bodyMats.push(bodyMat);

    addPart(rec, getSharedSlab(3.12, 2.58, 0.2, 0.34, 0.038), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(
      rec,
      getSharedRecessedFrame(2.86, 2.32, 2.48, 1.94, 0.1, 0.24, 0.018),
      matTrimMetal,
      [0, 0.18, 0]
    );
    addPart(rec, getSharedSlab(2.5, 1.96, 0.06, 0.16, 0.015), matRecess, [0, 0.17, 0]);

    const sideCheekGeo = getSharedSlab(0.16, 2.02, 0.56, 0.06, 0.022);
    addPart(rec, sideCheekGeo, matTrimMetal, [-1.24, 0.26, 0]);
    addPart(rec, sideCheekGeo, matTrimMetal, [1.24, 0.26, 0]);
    addPart(
      rec,
      getSharedSlab(2.44, 0.18, 0.42, 0.06, 0.02),
      bodyMat,
      [0, 0.26, -0.88],
      [0, 0, 0],
      { isBody: true }
    );

    const finCount = TECHNIQUES_17_WEIGHTS.length;
    const finBodyGeo = trackG(new THREE.CylinderGeometry(0.095, 0.115, 1.0, 16));
    finBodyGeo.translate(0, 0.5, 0);
    const finBodyInst = trackI(new THREE.InstancedMesh(finBodyGeo, bodyMat, finCount));
    rec.root.add(finBodyInst);

    const finCapGeo = trackG(new THREE.SphereGeometry(0.1, 14, 12));
    const finCapMat = trackM(
      new THREE.MeshBasicMaterial({
        color: 0xffffff,
        toneMapped: false,
      })
    );
    const finCapInst = trackI(new THREE.InstancedMesh(finCapGeo, finCapMat, finCount));
    rec.root.add(finCapInst);

    animHandles.permFinInstancedBody = finBodyInst;
    animHandles.permFinInstancedCap = finCapInst;

    for (let idx = 0; idx < finCount; idx++) {
      const weight = TECHNIQUES_17_WEIGHTS[idx];
      const col = idx % 6;
      const row = Math.floor(idx / 6);
      const fx = -0.9 + col * 0.36;
      const fz = -0.5 + row * 0.48;
      const finH = 0.38 + (weight / 100) * 1.18;
      const capHex = weight >= 90 ? PALETTE.rust : weight >= 65 ? PALETTE.amber : PALETTE.watch;

      animHandles.permFinData.push({
        idx,
        fx,
        fz,
        finH,
        scaleY: 1.0,
        capColor: new THREE.Color(capHex),
      });
    }
    finBodyInst.computeBoundingSphere();
    finCapInst.computeBoundingSphere();
  }

  // =========================================================================
  // 3. PRIORITIZED CANDIDATE QUEUE CONSOLE (Twin OLED Telemetry Blades)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.actorTerminal, [2.8, 2.4, 2.6], 4.6);
    const bodyMat = trackM(matSlateBase.clone());
    const amberMat = makeAccentMat(PALETTE.amber);

    addPart(rec, getSharedSlab(2.56, 2.28, 0.18, 0.32, 0.036), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(
      rec,
      getSharedRecessedFrame(2.28, 2.0, 1.88, 1.6, 0.08, 0.24, 0.016),
      amberMat,
      [0, 0.16, 0],
      [0, 0, 0],
      { isAccent: true }
    );
    addPart(rec, getSharedSlab(1.66, 1.32, 0.44, 0.2, 0.035), bodyMat, [0, 0.18, 0], [0, 0, 0], {
      isBody: true,
    });

    // Instanced side radiator ribs (1 draw call for all 6 ribs)
    const ribGeo = getSharedSlab(0.14, 0.92, 0.06, 0.025, 0.01);
    const ribInst = trackI(new THREE.InstancedMesh(ribGeo, matTrimMetal, 6));
    let rIdx = 0;
    for (const rx of [-0.76, 0.76]) {
      for (let j = 0; j < 3; j++) {
        _m4.makeTranslation(rx, 0.26 + j * 0.12, 0);
        ribInst.setMatrixAt(rIdx++, _m4);
      }
    }
    ribInst.instanceMatrix.needsUpdate = true;
    ribInst.computeBoundingSphere();
    rec.root.add(ribInst);

    addPart(rec, getSharedSlab(1.48, 0.22, 1.0, 0.1, 0.03), matTrimMetal, [0, 0.64, -0.22], [-0.2, 0, 0]);
    addPart(
      rec,
      getSharedSlab(1.3, 0.08, 0.82, 0.04, 0.015),
      bodyMat,
      [0, 0.72, -0.14],
      [-0.2, 0, 0],
      { isBody: true }
    );
    addPart(rec, new THREE.PlaneGeometry(1.12, 0.62), matScreen, [0, 0.98, -0.14], [-0.2, 0, 0]);
    addPart(
      rec,
      getSharedSlab(0.92, 0.045, 0.05, 0.02, 0.008),
      amberMat,
      [0, 1.34, -0.2],
      [-0.2, 0, 0],
      { isAccent: true }
    );
  }

  // =========================================================================
  // 4. TELEMETRY FILTER GATE (Oriented Along X Signal Flow + South Reject Vane)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.inspectionGate, [2.4, 3.2, 3.0], 4.8);
    const bodyMat = trackM(matSlateBase.clone());
    const amberMat = makeAccentMat(PALETTE.amber);

    addPart(rec, getSharedSlab(2.04, 2.78, 0.2, 0.34, 0.038), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(rec, getSharedSlab(1.66, 2.34, 0.08, 0.22, 0.016), matTrimMetal, [0, 0.18, 0]);

    const archGroup = new THREE.Group();
    archGroup.rotation.y = Math.PI / 2;
    rec.root.add(archGroup);

    const pierShape = new THREE.Shape();
    pierShape.moveTo(0.0, 0.0);
    pierShape.lineTo(0.48, 0.0);
    pierShape.quadraticCurveTo(0.44, 1.08, 0.32, 2.02);
    pierShape.lineTo(0.0, 2.02);
    pierShape.closePath();
    const pierGeo = trackG(
      new THREE.ExtrudeGeometry(pierShape, {
        depth: 0.78,
        bevelEnabled: true,
        bevelThickness: 0.035,
        bevelSize: 0.035,
        bevelSegments: 2,
        curveSegments: 12,
        steps: 1,
      })
    );
    pierGeo.translate(0, 0, -0.39);
    pierGeo.computeVertexNormals();

    addPart(rec, pierGeo, bodyMat, [-1.1, 0.22, 0], [0, 0, 0], { isBody: true }, archGroup);
    addPart(rec, pierGeo, bodyMat, [1.1, 0.22, 0], [0, Math.PI, 0], { isBody: true }, archGroup);

    const scannerRibGeo = getSharedSlab(0.84, 0.08, 1.56, 0.025, 0.012);
    addPart(rec, scannerRibGeo, amberMat, [0, 0.36, -0.78], [0, 0, 0], { isAccent: true });
    addPart(rec, scannerRibGeo, amberMat, [0, 0.36, 0.78], [0, 0, 0], { isAccent: true });

    addPart(rec, getSharedSlab(1.02, 2.48, 0.34, 0.18, 0.04), bodyMat, [0, 2.18, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(
      rec,
      new THREE.TorusGeometry(0.36, 0.046, 12, 36),
      matTrimMetal,
      [0, 2.74, 0],
      [0, Math.PI / 2, 0]
    );
    addPart(
      rec,
      new THREE.CylinderGeometry(0.22, 0.22, 0.09, 24),
      amberMat,
      [0, 2.74, 0],
      [0, 0, Math.PI / 2],
      { isAccent: true }
    );

    // South-facing diverter chute channeling NXDOMAIN traffic to Quarantine Bay [0.4, 5.4]
    addPart(
      rec,
      getSharedSlab(0.68, 0.72, 0.18, 0.1, 0.02),
      matTrimMetal,
      [0, 0.32, 1.38],
      [0.34, 0, 0]
    );
  }

  // =========================================================================
  // 5. DNS / RDAP / TLS / PAGE VERIFICATION MONOLITH (Multi-Blade Cluster)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.infraStack, [2.9, 3.1, 2.9], 4.8);
    const bodyMat = trackM(matSlateBase.clone());
    const sageMat = makeAccentMat(PALETTE.sage);

    addPart(rec, getSharedSlab(2.58, 2.58, 0.2, 0.36, 0.038), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(
      rec,
      getSharedRecessedFrame(2.3, 2.3, 1.94, 1.94, 0.08, 0.26, 0.016),
      matTrimMetal,
      [0, 0.18, 0]
    );

    // Instanced corner tension rods & finials (2 draw calls for 8 parts)
    const rodGeo = trackG(new THREE.CylinderGeometry(0.045, 0.045, 2.18, 14));
    const finialGeo = trackG(new THREE.SphereGeometry(0.06, 12, 10));
    const rodInst = trackI(new THREE.InstancedMesh(rodGeo, matTrimMetal, 4));
    const finialInst = trackI(new THREE.InstancedMesh(finialGeo, matTrimMetal, 4));
    const corners = [
      [-0.82, -0.82],
      [0.82, -0.82],
      [-0.82, 0.82],
      [0.82, 0.82],
    ];
    for (let i = 0; i < corners.length; i++) {
      _m4.makeTranslation(corners[i][0], 1.25, corners[i][1]);
      rodInst.setMatrixAt(i, _m4);
      _m4.makeTranslation(corners[i][0], 2.36, corners[i][1]);
      finialInst.setMatrixAt(i, _m4);
    }
    rodInst.instanceMatrix.needsUpdate = true;
    finialInst.instanceMatrix.needsUpdate = true;
    rodInst.computeBoundingSphere();
    finialInst.computeBoundingSphere();
    rec.root.add(rodInst);
    rec.root.add(finialInst);

    for (let i = 0; i < 5; i++) {
      const y = 0.3 + i * 0.38;
      const w = 1.9 - i * 0.075;
      addPart(rec, getSharedSlab(w, w, 0.21, 0.26 - i * 0.015, 0.03), bodyMat, [0, y, 0], [0, 0, 0], {
        isBody: true,
      });
      addPart(
        rec,
        getSharedSlab(w * 0.62, 0.055, 0.038, 0.016, 0.007),
        sageMat,
        [0, y + 0.088, w / 2 + 0.015],
        [0, 0, 0],
        { isAccent: true }
      );
      addPart(
        rec,
        getSharedSlab(0.055, w * 0.62, 0.038, 0.016, 0.007),
        sageMat,
        [-w / 2 - 0.015, y + 0.088, 0],
        [0, 0, 0],
        { isAccent: true }
      );
    }

    addPart(
      rec,
      new THREE.TorusGeometry(0.48, 0.026, 12, 36),
      matTrimMetal,
      [0, 2.32, 0],
      [Math.PI / 2, 0, 0]
    );
    addPart(
      rec,
      new THREE.CylinderGeometry(0.28, 0.32, 0.14, 24),
      sageMat,
      [0, 2.32, 0],
      [0, 0, 0],
      { isAccent: true }
    );
  }

  // =========================================================================
  // 6. IP / ASN / GEO CLUSTER SPIRE (Parabolic Spire + 3 Satellite Cluster Pods)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.relayTower, [2.8, 2.8, 2.8], 5.0);
    const bodyMat = trackM(matSlateBase.clone());
    const opticalAmberMat = makeAccentMat(PALETTE.watch);

    const plinthPts = [
      new THREE.Vector2(0.0, 0.0),
      new THREE.Vector2(1.04, 0.0),
      new THREE.Vector2(1.06, 0.055),
      new THREE.Vector2(0.9, 0.125),
      new THREE.Vector2(0.66, 0.175),
      new THREE.Vector2(0.46, 0.185),
      new THREE.Vector2(0.0, 0.185),
    ];
    const plinthGeo = new THREE.LatheGeometry(plinthPts, 32);
    plinthGeo.computeVertexNormals();
    addPart(rec, plinthGeo, bodyMat, [0, 0, 0], [0, 0, 0], { isBody: true });

    addPart(
      rec,
      new THREE.TorusGeometry(0.66, 0.016, 10, 36),
      matTrimMetal,
      [0, 0.175, 0],
      [Math.PI / 2, 0, 0]
    );

    const spirePts = [
      [0.42, 0.18],
      [0.34, 0.38],
      [0.25, 0.66],
      [0.19, 0.94],
      [0.175, 1.2],
      [0.195, 1.36],
      [0.215, 1.5],
      [0.205, 1.66],
      [0.18, 1.86],
      [0.145, 2.06],
      [0.1, 2.22],
      [0.055, 2.33],
      [0.0, 2.38],
    ].map(([r, y]) => new THREE.Vector2(r, y));
    const spireSpline = new THREE.SplineCurve(spirePts);
    const spireGeo = new THREE.LatheGeometry(spireSpline.getPoints(22), 32);
    spireGeo.computeVertexNormals();
    addPart(rec, spireGeo, bodyMat, [0, 0, 0], [0, 0, 0], { isBody: true });

    addPart(
      rec,
      new THREE.CylinderGeometry(0.205, 0.205, 0.22, 28),
      opticalAmberMat,
      [0, 1.48, 0],
      [0, 0, 0],
      { isAccent: true }
    );
    const bandGeo = trackG(new THREE.TorusGeometry(0.214, 0.013, 10, 32));
    addPart(rec, bandGeo, matTrimMetal, [0, 1.36, 0], [Math.PI / 2, 0, 0]);
    addPart(rec, bandGeo, matTrimMetal, [0, 1.6, 0], [Math.PI / 2, 0, 0]);

    const finShape = new THREE.Shape();
    finShape.moveTo(0.26, 0.16);
    finShape.lineTo(0.74, 0.16);
    finShape.bezierCurveTo(0.58, 0.58, 0.3, 1.06, 0.22, 1.74);
    finShape.lineTo(0.15, 1.74);
    finShape.quadraticCurveTo(0.2, 0.98, 0.26, 0.16);
    finShape.closePath();

    const finGeo = trackG(
      new THREE.ExtrudeGeometry(finShape, {
        depth: 0.034,
        bevelEnabled: true,
        bevelThickness: 0.013,
        bevelSize: 0.013,
        bevelSegments: 2,
        curveSegments: 12,
        steps: 1,
      })
    );
    finGeo.translate(0, 0, -0.017);
    finGeo.computeVertexNormals();

    for (let i = 0; i < 3; i++) {
      addPart(rec, finGeo, matTrimMetal, [0, 0, 0], [0, (i / 3) * Math.PI * 2, 0]);
    }

    const podBaseGeo = trackG(new THREE.CylinderGeometry(0.22, 0.26, 0.14, 18));
    const podMastGeo = trackG(new THREE.CylinderGeometry(0.14, 0.16, 0.36, 16));
    const podCapGeo = trackG(new THREE.SphereGeometry(0.11, 14, 12));
    const podBaseInst = trackI(new THREE.InstancedMesh(podBaseGeo, bodyMat, 3));
    const podMastInst = trackI(new THREE.InstancedMesh(podMastGeo, matTrimMetal, 3));
    const podCapInst = trackI(new THREE.InstancedMesh(podCapGeo, opticalAmberMat, 3));

    for (let i = 0; i < 3; i++) {
      const a = (i / 3) * Math.PI * 2 + Math.PI / 3;
      const sx = Math.cos(a) * 1.18;
      const sz = Math.sin(a) * 1.18;
      _m4.makeTranslation(sx, 0.07, sz);
      podBaseInst.setMatrixAt(i, _m4);
      _m4.makeTranslation(sx, 0.32, sz);
      podMastInst.setMatrixAt(i, _m4);
      _m4.makeTranslation(sx, 0.54, sz);
      podCapInst.setMatrixAt(i, _m4);

      const linkCurve = new THREE.CatmullRomCurve3([
        new THREE.Vector3(Math.cos(a) * 0.65, 0.14, Math.sin(a) * 0.65),
        new THREE.Vector3(Math.cos(a) * 0.9, 0.26, Math.sin(a) * 0.9),
        new THREE.Vector3(sx, 0.16, sz),
      ]);
      addPart(rec, new THREE.TubeGeometry(linkCurve, 12, 0.025, 8, false), matTrimMetal);
    }
    podBaseInst.instanceMatrix.needsUpdate = true;
    podMastInst.instanceMatrix.needsUpdate = true;
    podCapInst.instanceMatrix.needsUpdate = true;
    podBaseInst.computeBoundingSphere();
    podMastInst.computeBoundingSphere();
    podCapInst.computeBoundingSphere();
    rec.root.add(podBaseInst);
    rec.root.add(podMastInst);
    rec.root.add(podCapInst);

    const haloAssembly = new THREE.Group();
    haloAssembly.position.set(0, 1.48, 0);
    rec.root.add(haloAssembly);
    animHandles.relaySweepRing = haloAssembly;

    addPart(
      rec,
      new THREE.TorusGeometry(0.56, 0.014, 12, 42),
      opticalAmberMat,
      [0, 0, 0],
      [Math.PI / 2, 0, 0],
      { isAccent: true },
      haloAssembly
    );
    addPart(
      rec,
      new THREE.TorusGeometry(0.64, 0.008, 10, 42),
      matTrimMetal,
      [0, 0, 0],
      [Math.PI / 2 + 0.16, 0.1, 0],
      {},
      haloAssembly
    );
  }

  // =========================================================================
  // 7. TWIN STATE VAULTS — Baseline vs. Drift Comparison Rig
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.twinVaults, [3.0, 3.1, 2.9], 5.0);
    const bodyMat = trackM(matSlateBase.clone());
    const baselineMat = makeAccentMat(PALETTE.slateBlue);
    const driftMat = makeAccentMat(PALETTE.mutedViolet);
    animHandles.driftFlagMat = driftMat;

    addPart(rec, getSharedSlab(2.74, 2.74, 0.2, 0.36, 0.038), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(
      rec,
      getSharedRecessedFrame(2.48, 2.48, 2.12, 2.12, 0.08, 0.26, 0.016),
      matTrimMetal,
      [0, 0.18, 0]
    );

    const rodGeo = trackG(new THREE.CylinderGeometry(0.038, 0.038, 2.08, 12));
    const finialGeo = trackG(new THREE.SphereGeometry(0.052, 12, 10));
    const rodInst = trackI(new THREE.InstancedMesh(rodGeo, matTrimMetal, 4));
    const finialInst = trackI(new THREE.InstancedMesh(finialGeo, matTrimMetal, 4));
    const corners = [
      [-1.02, -0.58],
      [1.02, -0.58],
      [-1.02, 0.58],
      [1.02, 0.58],
    ];
    for (let i = 0; i < corners.length; i++) {
      _m4.makeTranslation(corners[i][0], 1.22, corners[i][1]);
      rodInst.setMatrixAt(i, _m4);
      _m4.makeTranslation(corners[i][0], 2.28, corners[i][1]);
      finialInst.setMatrixAt(i, _m4);
    }
    rodInst.instanceMatrix.needsUpdate = true;
    finialInst.instanceMatrix.needsUpdate = true;
    rodInst.computeBoundingSphere();
    finialInst.computeBoundingSphere();
    rec.root.add(rodInst);
    rec.root.add(finialInst);

    addPart(
      rec,
      getSharedSlab(2.26, 0.24, 0.14, 0.08, 0.022),
      matTrimMetal,
      [0, 2.2, 0],
      [0, Math.PI / 2, 0]
    );
    addPart(
      rec,
      new THREE.CylinderGeometry(0.14, 0.14, 0.2, 20),
      driftMat,
      [0, 2.28, 0],
      [0, 0, 0],
      { isAccent: true }
    );

    const tierGeo = getSharedSlab(1.86, 0.84, 0.25, 0.16, 0.028);
    const barGeo = getSharedSlab(1.36, 0.055, 0.04, 0.015, 0.008);

    for (let b = 0; b < 4; b++) {
      const y = 0.28 + b * 0.4;
      addPart(rec, tierGeo, bodyMat, [0, y, -0.58], [0, 0, 0], { isBody: true });
      addPart(rec, barGeo, baselineMat, [0, y + 0.11, -0.14], [0, 0, 0], { isAccent: true });
    }

    const driftGroup = new THREE.Group();
    driftGroup.position.set(0, 0.28, 0.58);
    rec.root.add(driftGroup);
    animHandles.driftStackGroup = driftGroup;

    for (let b = 0; b < 4; b++) {
      const y = b * 0.4;
      addPart(rec, tierGeo, bodyMat, [0, y, 0], [0, 0, 0], { isBody: true }, driftGroup);
      addPart(rec, barGeo, driftMat, [0, y + 0.11, 0.43], [0, 0, 0], { isAccent: true }, driftGroup);
    }
  }

  // =========================================================================
  // 8. EXPORTS & TAKEDOWN RESPONSE HUB (4 Beveled Output Cartridges)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.responseConsole, [2.9, 2.3, 2.5], 4.8);
    const bodyMat = trackM(matSlateBase.clone());

    addPart(rec, getSharedSlab(2.74, 2.26, 0.2, 0.34, 0.036), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(rec, getSharedSlab(2.38, 1.9, 0.08, 0.24, 0.018), matTrimMetal, [0, 0.18, 0]);
    addPart(rec, getSharedSlab(2.14, 1.66, 1.06, 0.22, 0.038), bodyMat, [0, 0.24, 0], [0, 0, 0], {
      isBody: true,
    });

    const bayFrameGeo = getSharedRecessedFrame(0.8, 0.62, 0.56, 0.4, 0.14, 0.1, 0.018);
    const cartridgeGeo = getSharedSlab(0.48, 0.32, 0.16, 0.06, 0.018);
    const bayLedGeo = getSharedSlab(0.42, 0.055, 0.045, 0.015, 0.008);
    const bays = [
      [-0.5, -0.38],
      [0.5, -0.38],
      [-0.5, 0.38],
      [0.5, 0.38],
    ];
    for (let idx = 0; idx < bays.length; idx++) {
      const [bx, bz] = bays[idx];
      addPart(rec, bayFrameGeo, matTrimMetal, [bx, 1.3, bz]);
      addPart(rec, cartridgeGeo, bodyMat, [bx, 1.34, bz], [0, 0, 0], { isBody: true });
      const bayMat = makeAccentMat(idx < 2 ? PALETTE.sage : PALETTE.amber);
      addPart(rec, bayLedGeo, bayMat, [bx, 1.5, bz + 0.14], [0, 0, 0], { isAccent: true });
      animHandles.osintBayMats.push(bayMat);
    }

    const portGeo = getSharedSlab(0.64, 0.08, 0.12, 0.03, 0.012);
    const amberPort = makeAccentMat(PALETTE.amber);
    const sagePort = makeAccentMat(PALETTE.sage);
    addPart(rec, portGeo, sagePort, [-0.5, 0.72, 0.82], [0, 0, 0], { isAccent: true });
    addPart(rec, portGeo, amberPort, [0.5, 0.72, 0.82], [0, 0, 0], { isAccent: true });
  }

  // =========================================================================
  // 3D CATMULL-ROM TUBE PATHWAYS & HIGH-SPEED INSTANCED SIGNAL PACKETS
  // =========================================================================
  const DOTS_PER_ARC = 28;
  const STREAM_PACKETS_PER_ARC = 3;
  const totalArcs = PIPELINE_EDGES.length;
  const totalDots = totalArcs * DOTS_PER_ARC;
  const totalStreamPackets = totalArcs * STREAM_PACKETS_PER_ARC;

  const dotSphereGeo = trackG(new THREE.SphereGeometry(0.036, 10, 8));
  const dotBatchMat = trackM(
    new THREE.MeshBasicMaterial({
      color: 0xffffff,
      transparent: true,
      opacity: 0.88,
      toneMapped: false,
    })
  );
  const allDotsInstanced = trackI(new THREE.InstancedMesh(dotSphereGeo, dotBatchMat, totalDots));
  allDotsInstanced.frustumCulled = false;
  scene.add(allDotsInstanced);

  const arrowHeadGeo = trackG(new THREE.ConeGeometry(0.118, 0.32, 14));
  const arrowBatchMat = trackM(
    new THREE.MeshBasicMaterial({
      color: 0xffffff,
      transparent: true,
      opacity: 0.94,
      toneMapped: false,
    })
  );
  const allArrowsInstanced = trackI(new THREE.InstancedMesh(arrowHeadGeo, arrowBatchMat, totalArcs));
  allArrowsInstanced.frustumCulled = false;
  scene.add(allArrowsInstanced);

  const pulseGeo = trackG(new THREE.ConeGeometry(0.105, 0.28, 14));
  const pulseBatchMat = trackM(
    new THREE.MeshBasicMaterial({
      color: 0xffffff,
      toneMapped: false,
    })
  );
  const allPulsesInstanced = trackI(new THREE.InstancedMesh(pulseGeo, pulseBatchMat, totalArcs));
  allPulsesInstanced.frustumCulled = false;
  scene.add(allPulsesInstanced);

  // High-speed streamlined telemetry packets flowing continuously along curves
  const streamPacketGeo = trackG(new THREE.CylinderGeometry(0.032, 0.056, 0.24, 10));
  const streamPacketMat = trackM(
    new THREE.MeshBasicMaterial({
      color: 0xffffff,
      toneMapped: false,
    })
  );
  const allStreamPacketsInstanced = trackI(
    new THREE.InstancedMesh(streamPacketGeo, streamPacketMat, totalStreamPackets)
  );
  allStreamPacketsInstanced.frustumCulled = false;
  scene.add(allStreamPacketsInstanced);

  const arcList = new Array(totalArcs);
  const dotSampleTmp = new THREE.Vector3();

  for (let arcIdx = 0; arcIdx < totalArcs; arcIdx++) {
    const spec = PIPELINE_EDGES[arcIdx];
    const curve = new THREE.CatmullRomCurve3(spec.pts.map((p) => new THREE.Vector3(...p)));
    const curveTable = buildCurveSampleTable(
      (u, out) => {
        curve.getPointAt(u, dotSampleTmp);
        out.x = dotSampleTmp.x;
        out.y = dotSampleTmp.y;
        out.z = dotSampleTmp.z;
      },
      (u, out) => {
        curve.getTangentAt(u, dotSampleTmp);
        out.x = dotSampleTmp.x;
        out.y = dotSampleTmp.y;
        out.z = dotSampleTmp.z;
      },
      64
    );

    // Physical dark-obsidian spline conduit + translucent emissive signal sheath
    const outerTubeGeo = trackG(new THREE.TubeGeometry(curve, 36, 0.028, 6, false));
    const outerTubeMesh = new THREE.Mesh(outerTubeGeo, matConduit);
    scene.add(outerTubeMesh);

    const glowTubeGeo = trackG(new THREE.TubeGeometry(curve, 36, 0.052, 8, false));
    const glowTubeMat = trackM(
      new THREE.MeshBasicMaterial({
        color: PALETTE.tubeDim,
        transparent: true,
        opacity: 0.09,
        depthWrite: false,
        toneMapped: false,
      })
    );
    const glowTubeMesh = new THREE.Mesh(glowTubeGeo, glowTubeMat);
    scene.add(glowTubeMesh);

    const dotPoints = new Array(DOTS_PER_ARC);
    const dotU = new Float32Array(DOTS_PER_ARC);

    for (let i = 0; i < DOTS_PER_ARC; i++) {
      const u = (i / (DOTS_PER_ARC - 1)) * 0.9;
      const pt = new THREE.Vector3();
      evalCurveSampleTable(curveTable, u, pt);
      dotPoints[i] = pt;
      dotU[i] = u;

      const instIdx = arcIdx * DOTS_PER_ARC + i;
      _m4.makeTranslation(pt.x, pt.y, pt.z);
      allDotsInstanced.setMatrixAt(instIdx, _m4);
      _colorA.setHex(spec.color);
      allDotsInstanced.setColorAt(instIdx, _colorA);
    }

    evalCurveSampleTable(curveTable, 0.93, _vA, _vB);
    _qA.setFromUnitVectors(_up, _vB);
    _vScale.set(1, 1, 1);
    _m4.compose(_vA, _qA, _vScale);
    allArrowsInstanced.setMatrixAt(arcIdx, _m4);
    _colorA.setHex(spec.color);
    allArrowsInstanced.setColorAt(arcIdx, _colorA);

    _vScale.set(0, 0, 0);
    _m4.compose(_vA, _qA, _vScale);
    allPulsesInstanced.setMatrixAt(arcIdx, _m4);
    allPulsesInstanced.setColorAt(arcIdx, _colorWhite);

    for (let s = 0; s < STREAM_PACKETS_PER_ARC; s++) {
      const sIdx = arcIdx * STREAM_PACKETS_PER_ARC + s;
      allStreamPacketsInstanced.setMatrixAt(sIdx, _m4);
      allStreamPacketsInstanced.setColorAt(sIdx, _colorWhite);
    }

    arcList[arcIdx] = {
      id: spec.id,
      from: spec.from,
      to: spec.to,
      arcIdx,
      curveTable,
      glowTubeMat,
      dotPoints,
      dotU,
      baseColor: new THREE.Color(spec.color),
      dimColor: new THREE.Color(PALETTE.arcDim),
      tubeDimColor: new THREE.Color(PALETTE.tubeDim),
      activeWeight: 1,
      prevWeight: -1,
      prevWaveQuant: -999,
      packetT: 0.5,
      packetVisible: false,
      prevPulseT: -1,
      prevPulseScale: -1,
      prevPulseVis: false,
      prevPulseColorSet: false,
      streamActive: false,
    };
  }

  allDotsInstanced.instanceMatrix.needsUpdate = true;
  if (allDotsInstanced.instanceColor) allDotsInstanced.instanceColor.needsUpdate = true;
  allArrowsInstanced.instanceMatrix.needsUpdate = true;
  if (allArrowsInstanced.instanceColor) allArrowsInstanced.instanceColor.needsUpdate = true;
  allPulsesInstanced.instanceMatrix.needsUpdate = true;
  if (allPulsesInstanced.instanceColor) allPulsesInstanced.instanceColor.needsUpdate = true;
  allStreamPacketsInstanced.instanceMatrix.needsUpdate = true;
  if (allStreamPacketsInstanced.instanceColor) {
    allStreamPacketsInstanced.instanceColor.needsUpdate = true;
  }

  // =========================================================================
  // PRE-ALLOCATED PROJECTION BUFFERS (ZERO-ALLOC IN TICK)
  // =========================================================================
  const projectedNodeCoords = {};
  const lastEmittedNodeCoords = {};
  for (let i = 0; i < nodeList.length; i++) {
    const id = nodeList[i].anchor.id;
    projectedNodeCoords[id] = { x: 0, y: 0, visible: false };
    lastEmittedNodeCoords[id] = { x: -1, y: -1, visible: false };
  }

  const projectedPacketCoords = {};
  const lastEmittedPacketCoords = {};
  for (let i = 0; i < arcList.length; i++) {
    const id = arcList[i].id;
    projectedPacketCoords[id] = { x: 0, y: 0, visible: false };
    lastEmittedPacketCoords[id] = { x: -1, y: -1, visible: false };
  }

  let projectionDirty = true;

  function applyStepTarget() {
    const plan = pipelineLookup.stepPlans[currentStepIndex];
    const focalAnchor =
      pipelineLookup.nodeList[plan.focusNodeIndex] || NODE_ANCHORS.brandHQ;
    targetPhaseLightPos.set(focalAnchor.position[0], 5.6, focalAnchor.position[2]);
    projectionDirty = true;
  }

  applyStepTarget();

  // =========================================================================
  // STEP CONTROL, SCENARIO SWITCHING, THROTTLED RAYCAST & PROJECTION
  // =========================================================================
  let hoveredNodeId = null;

  function setStep(index, focusCamera = true) {
    currentStepIndex = clampStepIndex(index, WALKTHROUGH_STEPS.length);
    stepElapsed = 0;
    applyStepTarget();
    if (focusCamera) {
      const s = WALKTHROUGH_STEPS[currentStepIndex];
      targetCamPos.set(...s.camera.position);
      targetLookAt.set(...s.camera.target);
      camTransition = true;
    }
    requestRender();
  }

  function setBrandProfile(brandKey) {
    if (BRAND_PROFILES[brandKey]) {
      activeBrandKey = brandKey;
      projectionDirty = true;
      requestRender();
    }
  }

  function playScrollEntrance(stepIdx = currentStepIndex) {
    currentStepIndex = clampStepIndex(stepIdx, WALKTHROUGH_STEPS.length);
    stepElapsed = 0;
    applyStepTarget();
    const s = WALKTHROUGH_STEPS[currentStepIndex];
    camera.position.set(
      s.camera.position[0] - 6.0,
      s.camera.position[1] + 6.5,
      s.camera.position[2] + 9.0
    );
    controls.target.set(0, 0.5, 0);
    controls.update();
    targetCamPos.set(...s.camera.position);
    targetLookAt.set(...s.camera.target);
    camTransition = true;
    timer.reset();
    requestRender();
  }

  const raycaster = new THREE.Raycaster();
  raycaster.layers.set(1);
  const pointer = new THREE.Vector2();
  const pointerNdcTarget = { x: 0, y: 0 };
  const pointerParallaxCurrent = { x: 0, y: 0 };
  const downXY = { x: 0, y: 0 };
  let lastHoverCastMs = 0;
  let cachedCanvasRect = renderer.domElement.getBoundingClientRect();
  let rectDirty = false;

  function readCanvasRect() {
    if (rectDirty || cachedCanvasRect.width <= 0 || cachedCanvasRect.height <= 0) {
      cachedCanvasRect = renderer.domElement.getBoundingClientRect();
      rectDirty = false;
    }
    return cachedCanvasRect;
  }

  function invalidateCanvasRect() {
    rectDirty = true;
  }

  function setHoveredNode(nextId) {
    if (hoveredNodeId === nextId) return;
    hoveredNodeId = nextId;
    if (!userDragging) {
      renderer.domElement.style.cursor = nextId ? 'pointer' : 'grab';
    }
    callbacks.onHoverNode(nextId);
    requestRender();
  }

  function onPointerDown(e) {
    downXY.x = e.clientX;
    downXY.y = e.clientY;
  }

  function onPointerMove(e) {
    const now = performance.now();
    if (now - lastHoverCastMs < 33) return;
    lastHoverCastMs = now;

    const rect = readCanvasRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const ndcX = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    const ndcY = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    pointerNdcTarget.x = ndcX;
    pointerNdcTarget.y = ndcY;

    if (userDragging) return;
    pointer.set(ndcX, ndcY);
    raycaster.setFromCamera(pointer, camera);
    _rayHits.length = 0;
    raycaster.intersectObjects(hitProxies, false, _rayHits);
    const nextNodeId = _rayHits.length > 0 ? _rayHits[0].object.userData.nodeId || null : null;
    setHoveredNode(nextNodeId);
    if (!prefersReducedMotion) requestRender();
  }

  function onPointerLeave() {
    pointerNdcTarget.x = 0;
    pointerNdcTarget.y = 0;
    setHoveredNode(null);
  }

  function onPointerUp(e) {
    if (Math.hypot(e.clientX - downXY.x, e.clientY - downXY.y) > 6) return;
    const rect = readCanvasRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    _rayHits.length = 0;
    raycaster.intersectObjects(hitProxies, false, _rayHits);
    if (_rayHits.length > 0) {
      const nodeId = _rayHits[0].object.userData.nodeId;
      if (nodeId) callbacks.onSelectNode(nodeId);
    }
  }

  renderer.domElement.addEventListener('pointerdown', onPointerDown);
  renderer.domElement.addEventListener('pointermove', onPointerMove, { passive: true });
  renderer.domElement.addEventListener('pointerleave', onPointerLeave);
  renderer.domElement.addEventListener('pointerup', onPointerUp);
  if (typeof window !== 'undefined') {
    window.addEventListener('scroll', invalidateCanvasRect, { passive: true });
  }

  // =========================================================================
  // RENDER LOOP & THROTTLED PROJECTION (ZERO-ALLOC IN TICK)
  // =========================================================================
  let disposed = false;
  let frameId = 0;
  let loopQueued = false;
  let isVisible = true;
  let isPageHidden = typeof document !== 'undefined' ? document.hidden : false;
  const timer = new THREE.Timer();
  if (typeof document !== 'undefined') {
    timer.connect(document);
  }
  let lastProjectMs = 0;

  function afterDraw(cb) {
    if (disposed) return;
    const gl = renderer.getContext();
    const sync = gl && gl.fenceSync ? gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0) : null;
    if (sync && gl.flush) {
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const status = gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (status === gl.UNSIGNALED) frameId = window.setTimeout(poll, 4);
        else {
          gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 16);
        }
      };
      frameId = window.setTimeout(poll, 4);
    } else {
      frameId = window.setTimeout(cb, 20);
    }
  }

  function projectOverlayCoords(nowMs) {
    if (!projectionDirty && nowMs - lastProjectMs < 33) return;
    lastProjectMs = nowMs;

    const plan = pipelineLookup.stepPlans[currentStepIndex];
    let anyChanged = projectionDirty;

    for (let i = 0; i < nodeList.length; i++) {
      const rec = nodeList[i];
      const id = rec.anchor.id;
      const slot = projectedNodeCoords[id];
      const prev = lastEmittedNodeCoords[id];

      if (plan.activeNodeMask[i] === 0) {
        slot.visible = false;
        if (prev.visible) {
          prev.visible = false;
          anyChanged = true;
        }
        continue;
      }

      _vA.set(
        rec.anchor.position[0],
        rec.root.position.y + rec.anchor.labelHeight,
        rec.anchor.position[2]
      );
      _vA.project(camera);
      const x = Math.round(((_vA.x + 1) * 0.5) * viewportWidth);
      const y = Math.round(((-_vA.y + 1) * 0.5) * viewportHeight);
      const inTopLeftCopyZone = x < 480 && y < 250;
      const visible =
        _vA.z > -1 &&
        _vA.z < 1 &&
        !inTopLeftCopyZone &&
        x > 96 &&
        x < viewportWidth - 96 &&
        y > 148 &&
        y < viewportHeight - 138;

      slot.x = x;
      slot.y = y;
      slot.visible = visible;

      if (
        prev.visible !== visible ||
        (visible && (Math.abs(prev.x - x) >= 1 || Math.abs(prev.y - y) >= 1))
      ) {
        prev.x = x;
        prev.y = y;
        prev.visible = visible;
        anyChanged = true;
      }
    }

    for (let i = 0; i < arcList.length; i++) {
      const arc = arcList[i];
      const id = arc.id;
      const slot = projectedPacketCoords[id];
      const prev = lastEmittedPacketCoords[id];

      if (plan.activeEdgeMask[i] === 0 || !arc.packetVisible) {
        slot.visible = false;
        if (prev.visible) {
          prev.visible = false;
          anyChanged = true;
        }
        continue;
      }

      evalCurveSampleTable(arc.curveTable, arc.packetT, _vA);
      _vA.y += 0.28;
      _vA.project(camera);
      const x = Math.round(((_vA.x + 1) * 0.5) * viewportWidth);
      const y = Math.round(((-_vA.y + 1) * 0.5) * viewportHeight);
      const visible =
        _vA.z > -1 &&
        _vA.z < 1 &&
        x > 64 &&
        x < viewportWidth - 64 &&
        y > 128 &&
        y < viewportHeight - 124;

      slot.x = x;
      slot.y = y;
      slot.visible = visible;

      if (
        prev.visible !== visible ||
        (visible && (Math.abs(prev.x - x) >= 1 || Math.abs(prev.y - y) >= 1))
      ) {
        prev.x = x;
        prev.y = y;
        prev.visible = visible;
        anyChanged = true;
      }
    }

    projectionDirty = false;
    if (anyChanged) {
      callbacks.onFrameProject(projectedNodeCoords, projectedPacketCoords);
    }
  }

  function stepScene(delta) {
    stepElapsed += delta;
    const plan = pipelineLookup.stepPlans[currentStepIndex];

    _vPrevParallax.set(pointerParallaxCurrent.x, pointerParallaxCurrent.y, 0);
    if (!userDragging) {
      camera.position.sub(_vPrevParallax);
    }

    // Critically damped camera transitions via THREE.MathUtils.damp
    if (camTransition) {
      const k = 4.8;
      camera.position.x = THREE.MathUtils.damp(camera.position.x, targetCamPos.x, k, delta);
      camera.position.y = THREE.MathUtils.damp(camera.position.y, targetCamPos.y, k, delta);
      camera.position.z = THREE.MathUtils.damp(camera.position.z, targetCamPos.z, k, delta);
      controls.target.x = THREE.MathUtils.damp(controls.target.x, targetLookAt.x, k, delta);
      controls.target.y = THREE.MathUtils.damp(controls.target.y, targetLookAt.y, k, delta);
      controls.target.z = THREE.MathUtils.damp(controls.target.z, targetLookAt.z, k, delta);
      if (
        camera.position.distanceToSquared(targetCamPos) < 0.002 &&
        controls.target.distanceToSquared(targetLookAt) < 0.002
      ) {
        camTransition = false;
      }
    }
    controls.update();

    const hoveredAnchor = hoveredNodeId ? nodes.get(hoveredNodeId)?.anchor : null;
    const lightTargetX = hoveredAnchor ? hoveredAnchor.position[0] : targetPhaseLightPos.x;
    const lightTargetZ = hoveredAnchor ? hoveredAnchor.position[2] : targetPhaseLightPos.z;
    if (Math.abs(phaseLight.position.x - lightTargetX) > 0.002) {
      phaseLight.position.x = THREE.MathUtils.damp(phaseLight.position.x, lightTargetX, 5.6, delta);
    }
    if (Math.abs(phaseLight.position.z - lightTargetZ) > 0.002) {
      phaseLight.position.z = THREE.MathUtils.damp(phaseLight.position.z, lightTargetZ, 5.6, delta);
    }

    const parallaxBlocked = prefersReducedMotion || userDragging;
    const clampedNdcX = pointerNdcTarget.x < -1 ? -1 : pointerNdcTarget.x > 1 ? 1 : pointerNdcTarget.x;
    const clampedNdcY = pointerNdcTarget.y < -1 ? -1 : pointerNdcTarget.y > 1 ? 1 : pointerNdcTarget.y;
    const desiredParallaxX = parallaxBlocked ? 0 : clampedNdcX * 0.42;
    const desiredParallaxY = parallaxBlocked ? 0 : clampedNdcY * 0.22;
    pointerParallaxCurrent.x = THREE.MathUtils.damp(
      pointerParallaxCurrent.x,
      desiredParallaxX,
      5.8,
      delta
    );
    pointerParallaxCurrent.y = THREE.MathUtils.damp(
      pointerParallaxCurrent.y,
      desiredParallaxY,
      5.8,
      delta
    );
    if (!userDragging) {
      _vNextParallax.set(pointerParallaxCurrent.x, pointerParallaxCurrent.y, 0);
      camera.position.add(_vNextParallax);
    }

    const focusNodeIdx = plan.focusNodeIndex;

    // O(1) array-indexed node active/hover transitions + selective HDR emissive boost
    for (let i = 0; i < nodeList.length; i++) {
      const rec = nodeList[i];
      const isActive = plan.activeNodeMask[i] === 1;
      const isPrimaryFocus = i === focusNodeIdx;
      const isHovered = hoveredNodeId === rec.anchor.id;
      const targetW = isHovered ? 1.0 : isPrimaryFocus ? 1.0 : isActive ? 0.85 : 0.12;

      rec.activeWeight = dampScalar(rec.activeWeight, targetW, 6.5, delta);
      rec.hoverWeight = dampScalar(rec.hoverWeight, isHovered ? 1.0 : 0.0, 10.0, delta);

      const weightChanged =
        Math.abs(rec.activeWeight - rec.prevActiveWeight) > 0.0008 ||
        Math.abs(rec.hoverWeight - rec.prevHoverWeight) > 0.0008 ||
        rec.prevIsHovered !== isHovered;

      if (!weightChanged) continue;

      rec.prevActiveWeight = rec.activeWeight;
      rec.prevHoverWeight = rec.hoverWeight;
      rec.prevIsHovered = isHovered;

      const scaleFactor = 1.0 + rec.hoverWeight * 0.036;
      rec.root.scale.set(scaleFactor, scaleFactor, scaleFactor);

      if (rec.haloRing && rec.haloMat) {
        const activeOpacity = isPrimaryFocus ? 0.68 : isActive ? 0.34 : 0.0;
        const ringHighlight = Math.max(activeOpacity, rec.hoverWeight * 0.92);
        rec.haloMat.opacity = dampScalar(rec.haloMat.opacity, ringHighlight, 7.5, delta);
        _colorA.copy(isHovered ? _hoverHaloColor : _activeHaloColor);
        rec.haloMat.color.lerp(_colorA, Math.min(1, delta * 8));
        const haloScale = isHovered ? 1.1 : isPrimaryFocus ? 1.04 : isActive ? 0.96 : 0.84;
        if (Math.abs(haloScale - rec.prevHaloScale) > 0.001) {
          rec.haloRing.scale.set(haloScale, haloScale, 1);
          rec.prevHaloScale = haloScale;
        }
      }

      for (let b = 0; b < rec.bodyMats.length; b++) {
        rec.bodyMats[b].color.copy(_dimBodyColor).lerp(_activeBodyColor, rec.activeWeight);
      }
      for (let a = 0; a < rec.accentMats.length; a++) {
        const am = rec.accentMats[a];
        const base = rec.baseEmissives.get(am) ?? 0.42;
        const boost = isHovered ? 3.2 : isPrimaryFocus ? 2.65 : 1.75;
        am.emissiveIntensity = base * THREE.MathUtils.lerp(0.08, boost, rec.activeWeight);
      }
    }

    if (animHandles.brandBeacon && !prefersReducedMotion && plan.activeNodeMask[0] === 1) {
      animHandles.brandBeacon.rotation.y += delta * 0.35;
    }

    // Batched 17 permutation fins update (dirty-checked)
    if (animHandles.permFinInstancedBody && animHandles.permFinInstancedCap) {
      const permNode = nodeList[1];
      const permWeight = permNode ? permNode.activeWeight : 1;
      let finMatrixDirty = false;
      let finColorDirty = Math.abs(permWeight - 1) > 0.002 || animHandles.permPrevAnimating;

      const fins = animHandles.permFinData;
      for (let i = 0; i < fins.length; i++) {
        const fin = fins[i];
        let targetScaleY = 1.0;
        if (currentStepIndex === 1 && !prefersReducedMotion) {
          targetScaleY = Math.max(0.2, Math.min(1.0, (stepElapsed - fin.idx * 0.05) * 2.2));
        }
        const nextScaleY = dampScalar(fin.scaleY, targetScaleY, 8.0, delta);
        if (Math.abs(nextScaleY - fin.scaleY) > 0.0008 || animHandles.permPrevAnimating) {
          fin.scaleY = nextScaleY;
          finMatrixDirty = true;
        }
        if (finMatrixDirty || stepElapsed < 0.05) {
          const h = fin.finH * fin.scaleY;
          _vA.set(fin.fx, 0.16, fin.fz);
          _qA.identity();
          _vScale.set(1, h, 1);
          _m4.compose(_vA, _qA, _vScale);
          animHandles.permFinInstancedBody.setMatrixAt(fin.idx, _m4);

          _vA.set(fin.fx, 0.16 + h + 0.02, fin.fz);
          _vScale.set(1, 1, 1);
          _m4.compose(_vA, _qA, _vScale);
          animHandles.permFinInstancedCap.setMatrixAt(fin.idx, _m4);
          finMatrixDirty = true;
        }
        if (finColorDirty || stepElapsed < 0.05) {
          _colorA.copy(_dimBodyColor).lerp(fin.capColor, permWeight);
          if (permWeight > 0.5) {
            _colorA.multiplyScalar(1.0 + (permWeight - 0.5) * 0.7);
          }
          animHandles.permFinInstancedCap.setColorAt(fin.idx, _colorA);
          finColorDirty = true;
        }
      }
      if (finMatrixDirty) {
        animHandles.permFinInstancedBody.instanceMatrix.needsUpdate = true;
        animHandles.permFinInstancedCap.instanceMatrix.needsUpdate = true;
      }
      if (finColorDirty && animHandles.permFinInstancedCap.instanceColor) {
        animHandles.permFinInstancedCap.instanceColor.needsUpdate = true;
      }
      animHandles.permPrevAnimating = finMatrixDirty;
    }

    if (animHandles.relaySweepRing && plan.activeNodeMask[5] === 1 && !prefersReducedMotion) {
      animHandles.relaySweepRing.rotation.y += delta * 0.18;
    }

    if (animHandles.driftStackGroup && animHandles.driftFlagMat) {
      const isDriftStep = currentStepIndex === 5;
      const targetY = isDriftStep ? 0.58 : 0.28;
      if (
        Math.abs(animHandles.driftStackGroup.position.y - targetY) > 0.001 ||
        animHandles.prevDriftStep !== isDriftStep
      ) {
        animHandles.driftStackGroup.position.y = dampScalar(
          animHandles.driftStackGroup.position.y,
          targetY,
          4.8,
          delta
        );
        const targetColor = isDriftStep ? _driftColorActive : _driftColorIdle;
        animHandles.driftFlagMat.color.lerp(targetColor, Math.min(1, delta * 5));
        animHandles.driftFlagMat.emissive.lerp(targetColor, Math.min(1, delta * 5));
        if (Math.abs(animHandles.driftStackGroup.position.y - targetY) <= 0.001) {
          animHandles.prevDriftStep = isDriftStep;
        }
      }
    }

    const isExportActive = currentStepIndex === 6 && !prefersReducedMotion;
    if (isExportActive || animHandles.prevExportAnimating) {
      for (let i = 0; i < animHandles.osintBayMats.length; i++) {
        if (isExportActive) {
          const phase = (stepElapsed * 1.4) % 4;
          animHandles.osintBayMats[i].emissiveIntensity = Math.abs(phase - i) < 0.85 ? 1.25 : 0.28;
        } else {
          animHandles.osintBayMats[i].emissiveIntensity = 0.42;
        }
      }
      animHandles.prevExportAnimating = isExportActive;
    }

    // 3D CatmullRom TubeGeometry pathways, directional dots, arrows & high-speed packet streams
    const legDuration = 1.65;
    const dwellDuration = 1.55;
    const totalCycle = Math.max(legDuration, plan.pipelineEdgeCount * legDuration + dwellDuration);
    const cycleTime = prefersReducedMotion
      ? plan.pipelineEdgeCount * legDuration
      : stepElapsed % totalCycle;

    let dotsMatrixDirty = false;
    let dotsColorDirty = false;
    let arrowsColorDirty = false;
    let pulsesMatrixDirty = false;
    let pulsesColorDirty = false;
    let streamMatrixDirty = false;
    let streamColorDirty = false;

    for (let i = 0; i < arcList.length; i++) {
      const arc = arcList[i];
      const isStepActive = plan.activeEdgeMask[i] === 1;
      const isHoverConnected =
        hoveredNodeId !== null && (arc.from === hoveredNodeId || arc.to === hoveredNodeId);
      const isHighlighted = isStepActive || isHoverConnected;

      const targetW = isHoverConnected ? 1.0 : isStepActive ? 0.92 : 0.06;
      arc.activeWeight = dampScalar(arc.activeWeight, targetW, 7.2, delta);

      // Update TubeGeometry glowing pathway sheath smoothly
      const targetTubeOpacity = isHoverConnected ? 0.56 : isStepActive ? 0.34 : 0.07;
      arc.glowTubeMat.opacity = dampScalar(arc.glowTubeMat.opacity, targetTubeOpacity, 7.5, delta);
      _colorA.copy(arc.tubeDimColor).lerp(arc.baseColor, arc.activeWeight);
      if (isHoverConnected) _colorA.lerp(_colorWhite, 0.28);
      arc.glowTubeMat.color.copy(_colorA);

      const weightChanged = Math.abs(arc.activeWeight - arc.prevWeight) > 0.002;
      if (weightChanged) {
        arc.prevWeight = arc.activeWeight;
        _colorA.copy(arc.dimColor).lerp(arc.baseColor, arc.activeWeight);
        allArrowsInstanced.setColorAt(arc.arcIdx, _colorA);
        arrowsColorDirty = true;
      }

      const kindCode = plan.edgeKind[i]; // 0 = flow, 1 = handoff, 2 = drop
      const isDropArc = kindCode === 2 || arc.id === 'arc-actor-gate-drop';
      const wavePos =
        !isHighlighted || prefersReducedMotion
          ? -1
          : isDropArc
            ? Math.min(1, (stepElapsed * 0.85) % 1.0) * 0.9
            : ((stepElapsed * 0.88) % 1.0) * 0.9;
      const waveQuant = Math.round(wavePos * 120);
      const waveMoved = waveQuant !== arc.prevWaveQuant;

      if (weightChanged || (isHighlighted && waveMoved)) {
        arc.prevWaveQuant = waveQuant;
        for (let dIdx = 0; dIdx < DOTS_PER_ARC; dIdx++) {
          const instIdx = arc.arcIdx * DOTS_PER_ARC + dIdx;
          const pt = arc.dotPoints[dIdx];
          const u = arc.dotU[dIdx];

          let s = isHighlighted ? 1.0 : 0.7;
          _colorA.copy(arc.dimColor).lerp(arc.baseColor, arc.activeWeight);

          if (isHighlighted && !prefersReducedMotion && wavePos >= 0) {
            const dist = Math.abs(u - wavePos);
            if (dist < 0.15) {
              const boost = 1 - dist / 0.15;
              s = 1.0 + boost * 0.5;
              _colorA.lerp(_colorWhite, boost * 0.55);
              if (isHoverConnected || isStepActive) {
                _colorA.multiplyScalar(1.0 + boost * 0.65);
              }
            }
          }

          allDotsInstanced.setColorAt(instIdx, _colorA);
          dotsColorDirty = true;

          _qA.identity();
          _vScale.set(s, s, s);
          _m4.compose(pt, _qA, _vScale);
          allDotsInstanced.setMatrixAt(instIdx, _m4);
          dotsMatrixDirty = true;
        }
      }

      // Continuous high-speed stream packets along CatmullRom pathways
      if (isHighlighted && !prefersReducedMotion) {
        arc.streamActive = true;
        const speed = isDropArc ? 0.58 : isHoverConnected ? 0.95 : 0.78;
        for (let sIdx = 0; sIdx < STREAM_PACKETS_PER_ARC; sIdx++) {
          const globalIdx = arc.arcIdx * STREAM_PACKETS_PER_ARC + sIdx;
          const u = 0.06 + (((stepElapsed * speed + sIdx / STREAM_PACKETS_PER_ARC) % 1.0) * 0.88);
          evalCurveSampleTable(arc.curveTable, u, _vA, _vB);
          _qA.setFromUnitVectors(_up, _vB);

          let pktScale = isHoverConnected ? 1.18 : 1.0;
          if (isDropArc) {
            // Disperse & dim benign/NXDOMAIN noise past the telemetry gate
            const disperse = Math.max(0, (u - 0.34) / 0.66);
            if (disperse > 0) {
              const refVec = Math.abs(_vB.y) < 0.9 ? _up : _altUp;
              _vPerpA.crossVectors(_vB, refVec).normalize();
              _vPerpB.crossVectors(_vB, _vPerpA).normalize();
              const angle = sIdx * 2.094 + u * 8.0;
              const rad = disperse * 0.38;
              _vA.addScaledVector(_vPerpA, Math.cos(angle) * rad);
              _vA.addScaledVector(_vPerpB, Math.sin(angle) * rad * 0.65);
            }
            pktScale *= 1.0 - disperse * 0.72;
            _colorHdr.copy(arc.baseColor).lerp(_dropDimColor, disperse * 0.85);
            _colorHdr.multiplyScalar(Math.max(0.22, 1.35 - disperse * 1.1));
          } else {
            const envelope = Math.sin(clamp01((u - 0.06) / 0.88) * Math.PI);
            pktScale *= 0.72 + envelope * 0.52;
            _colorHdr.copy(arc.baseColor).lerp(_colorWhite, 0.58);
            _colorHdr.multiplyScalar(isHoverConnected ? 1.9 : 1.55);
          }

          _vScale.set(pktScale, pktScale, pktScale);
          _m4.compose(_vA, _qA, _vScale);
          allStreamPacketsInstanced.setMatrixAt(globalIdx, _m4);
          allStreamPacketsInstanced.setColorAt(globalIdx, _colorHdr);
        }
        streamMatrixDirty = true;
        streamColorDirty = true;
      } else if (arc.streamActive) {
        arc.streamActive = false;
        _vScale.set(0, 0, 0);
        _vA.set(0, -10, 0);
        _qA.identity();
        _m4.compose(_vA, _qA, _vScale);
        for (let sIdx = 0; sIdx < STREAM_PACKETS_PER_ARC; sIdx++) {
          allStreamPacketsInstanced.setMatrixAt(arc.arcIdx * STREAM_PACKETS_PER_ARC + sIdx, _m4);
        }
        streamMatrixDirty = true;
      }

      if (!isStepActive) {
        arc.packetVisible = false;
        if (arc.prevPulseVis) {
          arc.prevPulseVis = false;
          arc.prevPulseT = -1;
          arc.prevPulseScale = 0;
          _vScale.set(0, 0, 0);
          _vA.set(0, -10, 0);
          _qA.identity();
          _m4.compose(_vA, _qA, _vScale);
          allPulsesInstanced.setMatrixAt(arc.arcIdx, _m4);
          pulsesMatrixDirty = true;
        }
        continue;
      }

      const legIdx = plan.edgeLegIndex[i];
      const nextIsHandoff = plan.edgeNextIsHandoff[i] === 1;

      const progress = computeArcPacketProgress({
        kind: isDropArc ? 'drop' : 'flow',
        legIdx: Math.max(0, legIdx),
        legDuration,
        cycleTime,
        stepElapsed,
        nextIsHandoff,
        reducedMotion: prefersReducedMotion,
      });

      arc.packetT = progress.t;
      arc.packetVisible = progress.packetVisible;

      if (progress.pulseVisible && progress.scale > 0.01) {
        if (
          !arc.prevPulseVis ||
          Math.abs(progress.t - arc.prevPulseT) > 0.0005 ||
          Math.abs(progress.scale - arc.prevPulseScale) > 0.001
        ) {
          arc.prevPulseVis = true;
          arc.prevPulseT = progress.t;
          arc.prevPulseScale = progress.scale;

          evalCurveSampleTable(arc.curveTable, arc.packetT, _vA, _vB);
          _qA.setFromUnitVectors(_up, _vB);
          _vScale.set(progress.scale, progress.scale, progress.scale);
          _m4.compose(_vA, _qA, _vScale);
          allPulsesInstanced.setMatrixAt(arc.arcIdx, _m4);
          pulsesMatrixDirty = true;

          if (!arc.prevPulseColorSet) {
            _colorB.copy(arc.baseColor).lerp(_colorWhite, isDropArc ? 0.2 : 0.65);
            if (!isDropArc) _colorB.multiplyScalar(1.45);
            allPulsesInstanced.setColorAt(arc.arcIdx, _colorB);
            arc.prevPulseColorSet = true;
            pulsesColorDirty = true;
          }
        }
      } else if (arc.prevPulseVis) {
        arc.prevPulseVis = false;
        arc.prevPulseT = -1;
        arc.prevPulseScale = 0;
        _vScale.set(0, 0, 0);
        _vA.set(0, -10, 0);
        _qA.identity();
        _m4.compose(_vA, _qA, _vScale);
        allPulsesInstanced.setMatrixAt(arc.arcIdx, _m4);
        pulsesMatrixDirty = true;
      }
    }

    if (dotsMatrixDirty) allDotsInstanced.instanceMatrix.needsUpdate = true;
    if (dotsColorDirty && allDotsInstanced.instanceColor) allDotsInstanced.instanceColor.needsUpdate = true;
    if (arrowsColorDirty && allArrowsInstanced.instanceColor) allArrowsInstanced.instanceColor.needsUpdate = true;
    if (pulsesMatrixDirty) allPulsesInstanced.instanceMatrix.needsUpdate = true;
    if (pulsesColorDirty && allPulsesInstanced.instanceColor) allPulsesInstanced.instanceColor.needsUpdate = true;
    if (streamMatrixDirty) allStreamPacketsInstanced.instanceMatrix.needsUpdate = true;
    if (streamColorDirty && allStreamPacketsInstanced.instanceColor) {
      allStreamPacketsInstanced.instanceColor.needsUpdate = true;
    }
  }

  function clamp01(v) {
    return v < 0 ? 0 : v > 1 ? 1 : v;
  }

  function pauseLoop() {
    cancelAnimationFrame(frameId);
    clearTimeout(frameId);
    loopQueued = false;
  }

  function requestRender() {
    if (disposed || loopQueued || isPageHidden || !isVisible) return;
    loopQueued = true;
    frameId = requestAnimationFrame(tick);
  }

  function tick(timestamp) {
    loopQueued = false;
    if (disposed || isPageHidden || !isVisible) return;
    timer.update(timestamp);
    const delta = Math.min(0.033, Math.max(0.001, timer.getDelta()));
    const elapsedMs = timer.getElapsed() * 1000;

    stepScene(delta);
    renderFrame();
    projectOverlayCoords(elapsedMs);

    if (isVisible && !isPageHidden && (!prefersReducedMotion || camTransition)) {
      if (isSoftwareGl) {
        afterDraw(() => {
          if (!disposed && isVisible && !isPageHidden) requestRender();
        });
      } else {
        requestRender();
      }
    }
  }

  if (!isSoftwareGl) renderer.compile(scene, camera);
  timer.reset();
  stepScene(0.016);
  renderFrame();
  projectOverlayCoords(0);
  if (!prefersReducedMotion && !isPageHidden && isVisible) requestRender();

  function onVisibilityChange() {
    isPageHidden = typeof document !== 'undefined' ? document.hidden : false;
    if (isPageHidden) {
      pauseLoop();
    } else if (isVisible) {
      timer.reset();
      requestRender();
    }
  }
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisibilityChange);
  }

  const resizeObserver = new ResizeObserver((entries) => {
    for (const entry of entries) {
      viewportWidth = Math.max(320, Math.floor(entry.contentRect.width));
      viewportHeight = Math.max(320, Math.floor(entry.contentRect.height));
      camera.aspect = viewportWidth / viewportHeight;
      camera.updateProjectionMatrix();
      const dpr = getCappedDpr();
      renderer.setPixelRatio(dpr);
      renderer.setSize(viewportWidth, viewportHeight);
      if (composer) {
        composer.setPixelRatio(dpr);
        composer.setSize(viewportWidth, viewportHeight);
      }
      if (bloomPass) {
        bloomPass.resolution.set(
          Math.max(160, Math.floor(viewportWidth * 0.5)),
          Math.max(160, Math.floor(viewportHeight * 0.5))
        );
      }
      invalidateCanvasRect();
      projectionDirty = true;
      requestRender();
    }
  });
  resizeObserver.observe(mountEl);

  const intersectionObserver = new IntersectionObserver(
    (entries) => {
      const nextVisible = entries[0]?.isIntersecting ?? true;
      if (nextVisible === isVisible) return;
      isVisible = nextVisible;
      if (!isVisible) {
        pauseLoop();
      } else if (!isPageHidden) {
        timer.reset();
        projectionDirty = true;
        requestRender();
      }
    },
    { threshold: 0.02 }
  );
  intersectionObserver.observe(mountEl);

  function onContextLost(e) {
    e.preventDefault();
    pauseLoop();
  }
  function onContextRestored() {
    timer.reset();
    projectionDirty = true;
    requestRender();
  }
  renderer.domElement.addEventListener('webglcontextlost', onContextLost);
  renderer.domElement.addEventListener('webglcontextrestored', onContextRestored);

  return {
    setStep,
    setBrandProfile,
    playScrollEntrance,
    dispose() {
      disposed = true;
      pauseLoop();
      timer.disconnect();
      timer.dispose();
      resizeObserver.disconnect();
      intersectionObserver.disconnect();
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
      if (typeof window !== 'undefined') {
        window.removeEventListener('scroll', invalidateCanvasRect);
      }
      controls.dispose();
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', onContextRestored);
      const disposal = createThreeDisposalService();
      for (let i = 0; i < instancedMeshes.length; i++) {
        instancedMeshes[i].dispose?.();
      }
      disposal.registerSceneTarget({
        scene,
        renderer,
        composer,
        passes: [renderPass, bloomPass, outputPass],
        geometries: Array.from(geoSet),
        materials: Array.from(matSet),
        textures: [...Array.from(texSet), envTex],
        mountEl,
      });
      slabCache.clear();
      frameCache.clear();
      disposal.disposeAll();
    },
  };
}
