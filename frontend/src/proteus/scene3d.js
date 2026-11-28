/**
 * PROTEUS — Obsidian Sculpture & Telemetry Pipeline 3D Walkthrough
 * Centered on Poly Haven CC0 `marble_bust_01` with dark carved obsidian shading,
 * #38BDF8 sky-cyan & #F59E0B amber rim lighting, horizontal laser scan plane,
 * twin lookalike silhouettes, procedural bust offline fallback, THREE.Timer,
 * zero floating cubes/wireframes/stray orbital rings, and deterministic disposal.
 */

import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { GLTFLoader } from 'three/examples/jsm/loaders/GLTFLoader.js';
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

const MARBLE_BUST_CDN_URL =
  'https://dl.polyhaven.org/file/ph-assets/Models/gltf/1k/marble_bust_01/marble_bust_01_1k.gltf';

// Pre-allocated scratch helpers (Zero-GC inside render/projection loops)
const _vA = new THREE.Vector3();
const _vPrevParallax = new THREE.Vector3();
const _vNextParallax = new THREE.Vector3();
const _colorA = new THREE.Color();
const _colorWhite = new THREE.Color(0xf6f7fb);
const _rayHits = [];

const PALETTE = {
  voidBg: 0x07080a,
  slabBevel: 0x090c11,
  slateBody: 0x0b0f16,
  slateActive: 0x102230,
  slateDim: 0x080b10,
  slateRecess: 0x07080a,
  titaniumTrim: 0x3b5268,
  conduitMetal: 0x0c1924,
  monolithDark: 0x080b10,
  amber: 0xf59e0b,
  rust: 0xf43f5e,
  dropCoral: 0xf87171,
  watch: 0xf59e0b,
  slateBlue: 0x38bdf8,
  mutedViolet: 0x38bdf8,
  sage: 0x38bdf8,
  tubeDim: 0x102230,
};

const _dimBodyColor = new THREE.Color(PALETTE.slateDim);
const _activeBodyColor = new THREE.Color(PALETTE.slateActive);
const _driftColorIdle = new THREE.Color(PALETTE.slateBlue);
const _driftColorActive = new THREE.Color(PALETTE.rust);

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
  grad.addColorStop(0, 'rgba(1, 2, 5, 0.94)');
  grad.addColorStop(0.54, 'rgba(1, 2, 5, 0.48)');
  grad.addColorStop(1, 'rgba(1, 2, 5, 0.0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createLaserSheetTexture() {
  const size = 256;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  const grad = ctx.createRadialGradient(
    size * 0.5,
    size * 0.5,
    size * 0.05,
    size * 0.5,
    size * 0.5,
    size * 0.5
  );
  grad.addColorStop(0, 'rgba(56, 189, 248, 0.26)');
  grad.addColorStop(0.55, 'rgba(56, 189, 248, 0.12)');
  grad.addColorStop(0.9, 'rgba(56, 189, 248, 0.03)');
  grad.addColorStop(1, 'rgba(56, 189, 248, 0.0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);

  ctx.strokeStyle = 'rgba(186, 230, 253, 0.44)';
  ctx.lineWidth = 2;
  ctx.strokeRect(2, 2, size - 4, size - 4);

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
  deckGrad.addColorStop(0, '#0a1520');
  deckGrad.addColorStop(0.58, '#080c11');
  deckGrad.addColorStop(1, '#07080a');
  ctx.fillStyle = deckGrad;
  ctx.fillRect(0, 0, size, size);

  const major = size / 8;
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.065)';
  ctx.lineWidth = 1;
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

  ctx.strokeStyle = 'rgba(108, 125, 155, 0.045)';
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

function disposeObjectTextures(mat, keepA = null, keepB = null) {
  const keys = [
    'map',
    'normalMap',
    'roughnessMap',
    'metalnessMap',
    'aoMap',
    'emissiveMap',
    'bumpMap',
    'displacementMap',
    'alphaMap',
  ];
  for (let i = 0; i < keys.length; i++) {
    const tex = mat[keys[i]];
    if (tex && tex.isTexture && tex !== keepA && tex !== keepB) {
      tex.dispose();
    }
  }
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
  scene.fog = new THREE.FogExp2(PALETTE.voidBg, 0.0105);

  let viewportWidth = Math.max(320, mountEl.clientWidth || 1280);
  let viewportHeight = Math.max(320, mountEl.clientHeight || 720);

  const camera = new THREE.PerspectiveCamera(34, viewportWidth / viewportHeight, 0.1, 220);
  const initCam = WALKTHROUGH_STEPS[currentStepIndex].camera;
  camera.position.set(...initCam.position);

  renderer.setSize(viewportWidth, viewportHeight);
  renderer.setPixelRatio(getCappedDpr());
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.12;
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
  scene.environmentIntensity = 0.64;
  pmrem.dispose();

  // Calibrated Studio Rim & Key Lighting (#38BDF8 sky-cyan left rim + #F59E0B amber right rim)
  const hemiLight = new THREE.HemisphereLight(0x93c5fd, 0x050608, 0.28);
  scene.add(hemiLight);

  const keyLight = new THREE.DirectionalLight(0xe0f2fe, 1.28);
  keyLight.position.set(12, 26, 16);
  scene.add(keyLight);

  const rimLight = new THREE.DirectionalLight(0x38bdf8, 2.45);
  rimLight.position.set(-24, 14, -18);
  scene.add(rimLight);

  const archEdgeRim = new THREE.DirectionalLight(0xf59e0b, 1.65);
  archEdgeRim.position.set(22, 12, -20);
  scene.add(archEdgeRim);

  const initFocusAnchor =
    pipelineLookup.nodeById.get(pipelineLookup.stepPlans[currentStepIndex].focusNodeId) ||
    NODE_ANCHORS.brandHQ;
  const _cyanPhaseColor = new THREE.Color(0x38bdf8);
  const _scoringAmberColor = new THREE.Color(0xf59e0b);
  const phaseLight = new THREE.PointLight(0x38bdf8, 5.8, 22.0, 1.45);
  phaseLight.position.set(initFocusAnchor.position[0], 4.8, initFocusAnchor.position[2] + 1.4);
  scene.add(phaseLight);
  const targetPhaseLightPos = new THREE.Vector3(
    initFocusAnchor.position[0],
    4.8,
    initFocusAnchor.position[2] + 1.4
  );

  // Restrained selective bloom composer (hardware GL only)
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
        0.24,
        0.28,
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
  const slabCache = new Map();
  const frameCache = new Map();

  const trackG = (g) => (geoSet.add(g), g);
  const trackM = (m) => (matSet.add(m), m);
  const trackT = (t) => (t && texSet.add(t), t);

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
  const shadowTex = trackT(createContactShadowTexture());
  const laserSheetTex = trackT(createLaserSheetTexture());

  // Tactile Dark-Obsidian MeshPhysicalMaterial library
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
      metalness: 0.86,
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
        emissiveIntensity: 0.45,
      })
  );

  // =========================================================================
  // SCULPTURAL FALLBACK GEOMETRY (Normalized 1.0 unit tall, bottom y = 0)
  // =========================================================================
  const fallbackTorsoPts = [
    new THREE.Vector2(0.0, 0.0),
    new THREE.Vector2(0.13, 0.0),
    new THREE.Vector2(0.14, 0.05),
    new THREE.Vector2(0.11, 0.11),
    new THREE.Vector2(0.25, 0.19),
    new THREE.Vector2(0.32, 0.3),
    new THREE.Vector2(0.3, 0.43),
    new THREE.Vector2(0.17, 0.51),
    new THREE.Vector2(0.088, 0.55),
    new THREE.Vector2(0.0, 0.56),
  ];
  const fallbackTorsoGeo = trackG(new THREE.LatheGeometry(fallbackTorsoPts, 24));
  fallbackTorsoGeo.scale(1.06, 1.0, 0.64);
  fallbackTorsoGeo.computeVertexNormals();

  const fallbackHeadPts = [
    new THREE.Vector2(0.0, 0.53),
    new THREE.Vector2(0.08, 0.54),
    new THREE.Vector2(0.072, 0.61),
    new THREE.Vector2(0.086, 0.66),
    new THREE.Vector2(0.11, 0.73),
    new THREE.Vector2(0.122, 0.81),
    new THREE.Vector2(0.112, 0.9),
    new THREE.Vector2(0.072, 0.97),
    new THREE.Vector2(0.0, 1.0),
  ];
  const fallbackHeadGeo = trackG(new THREE.LatheGeometry(fallbackHeadPts, 24));
  fallbackHeadGeo.scale(0.92, 1.0, 1.08);
  fallbackHeadGeo.computeVertexNormals();

  const fallbackRidgeShape = new THREE.Shape();
  fallbackRidgeShape.moveTo(-0.025, 0.0);
  fallbackRidgeShape.lineTo(0.025, 0.0);
  fallbackRidgeShape.lineTo(0.018, 0.13);
  fallbackRidgeShape.lineTo(0.045, 0.17);
  fallbackRidgeShape.lineTo(-0.045, 0.17);
  fallbackRidgeShape.lineTo(-0.018, 0.13);
  fallbackRidgeShape.closePath();
  const fallbackRidgeGeo = trackG(
    new THREE.ExtrudeGeometry(fallbackRidgeShape, {
      depth: 0.036,
      bevelEnabled: true,
      bevelThickness: 0.01,
      bevelSize: 0.008,
      bevelSegments: 2,
    })
  );
  fallbackRidgeGeo.computeVertexNormals();

  const bustSlots = [];
  function attachSculptureSlot(parent, scaleHeight, mat, yaw = 0) {
    const slotGroup = new THREE.Group();
    slotGroup.scale.setScalar(scaleHeight);
    slotGroup.rotation.y = yaw;
    parent.add(slotGroup);

    const fbGroup = new THREE.Group();
    const torso = new THREE.Mesh(fallbackTorsoGeo, mat);
    const head = new THREE.Mesh(fallbackHeadGeo, mat);
    const ridge = new THREE.Mesh(fallbackRidgeGeo, mat);
    ridge.position.set(0, 0.69, 0.088);
    ridge.rotation.x = -0.06;
    fbGroup.add(torso, head, ridge);
    slotGroup.add(fbGroup);

    const slot = { slotGroup, fbGroup, mat };
    bustSlots.push(slot);
    return slotGroup;
  }

  // =========================================================================
  // ARCHITECTURAL STAGE + GROUNDED OBSIDIAN DECK + CONDUIT BUSES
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

  // Quarantine / NXDOMAIN Recessed Channel South of Inspection Centerpiece [0.4, 0, 5.4]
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

    const bayWell = new THREE.Mesh(getSharedSlab(1.52, 1.52, 0.06, 0.24, 0.015), matRecess);
    bayWell.position.set(bayX, 0.11, bayZ);
    scene.add(bayWell);

    const coralChannel = new THREE.Mesh(
      getSharedRecessedFrame(1.66, 1.66, 1.54, 1.54, 0.03, 0.28, 0.008),
      makeAccentMat(PALETTE.dropCoral)
    );
    coralChannel.position.set(bayX, 0.18, bayZ);
    scene.add(coralChannel);
  }

  // Grounded Horizon Reactive Lattice Motif (reusing Hero wave language around slab perimeter)
  const WALK_WAVE_COLS = isSoftwareGl ? 32 : 52;
  const WALK_WAVE_ROWS = isSoftwareGl ? 12 : 18;
  const walkWaveVertCount = WALK_WAVE_COLS * WALK_WAVE_ROWS;
  const walkWavePos = new Float32Array(walkWaveVertCount * 3);
  const walkWaveCol = new Float32Array(walkWaveVertCount * 3);
  const walkWaveXZ = new Float32Array(walkWaveVertCount * 2);

  for (let r = 0; r < WALK_WAVE_ROWS; r++) {
    const rz = r / (WALK_WAVE_ROWS - 1) - 0.5;
    const zPos = 0.2 + rz * 44;
    for (let c = 0; c < WALK_WAVE_COLS; c++) {
      const idx = r * WALK_WAVE_COLS + c;
      const rx = c / (WALK_WAVE_COLS - 1) - 0.5;
      const xPos = 0.3 + rx * 78;
      walkWaveXZ[idx * 2] = xPos;
      walkWaveXZ[idx * 2 + 1] = zPos;
      walkWavePos[idx * 3] = xPos;
      walkWavePos[idx * 3 + 1] = -0.58;
      walkWavePos[idx * 3 + 2] = zPos;
      walkWaveCol[idx * 3] = 0.06;
      walkWaveCol[idx * 3 + 1] = 0.24;
      walkWaveCol[idx * 3 + 2] = 0.36;
    }
  }

  const walkWaveGeo = trackG(new THREE.BufferGeometry());
  const walkWavePosAttr = new THREE.BufferAttribute(walkWavePos, 3);
  walkWavePosAttr.setUsage(THREE.DynamicDrawUsage);
  const walkWaveColAttr = new THREE.BufferAttribute(walkWaveCol, 3);
  walkWaveColAttr.setUsage(THREE.DynamicDrawUsage);
  walkWaveGeo.setAttribute('position', walkWavePosAttr);
  walkWaveGeo.setAttribute('color', walkWaveColAttr);

  const walkWaveRowSegs = WALK_WAVE_ROWS * (WALK_WAVE_COLS - 1);
  const walkWaveColSegs = (WALK_WAVE_ROWS - 1) * WALK_WAVE_COLS;
  const walkWaveIndices = new Uint16Array((walkWaveRowSegs + walkWaveColSegs) * 2);
  let wwPtr = 0;
  for (let r = 0; r < WALK_WAVE_ROWS; r++) {
    const rowStart = r * WALK_WAVE_COLS;
    for (let c = 0; c < WALK_WAVE_COLS - 1; c++) {
      walkWaveIndices[wwPtr++] = rowStart + c;
      walkWaveIndices[wwPtr++] = rowStart + c + 1;
    }
  }
  for (let r = 0; r < WALK_WAVE_ROWS - 1; r++) {
    const rowStart = r * WALK_WAVE_COLS;
    const nextStart = (r + 1) * WALK_WAVE_COLS;
    for (let c = 0; c < WALK_WAVE_COLS; c++) {
      walkWaveIndices[wwPtr++] = rowStart + c;
      walkWaveIndices[wwPtr++] = nextStart + c;
    }
  }
  walkWaveGeo.setIndex(new THREE.BufferAttribute(walkWaveIndices, 1));

  const walkWaveLineMat = trackM(
    new THREE.LineBasicMaterial({
      vertexColors: true,
      transparent: true,
      opacity: 0.24,
      depthWrite: false,
    })
  );
  const walkWaveLines = new THREE.LineSegments(walkWaveGeo, walkWaveLineMat);
  scene.add(walkWaveLines);

  function updateWalkthroughWave(t, amberWeight, focalX, focalZ) {
    for (let r = 0; r < WALK_WAVE_ROWS; r++) {
      const rz = Math.abs(r / (WALK_WAVE_ROWS - 1) - 0.5) * 2;
      for (let c = 0; c < WALK_WAVE_COLS; c++) {
        const idx = r * WALK_WAVE_COLS + c;
        const x = walkWaveXZ[idx * 2];
        const z = walkWaveXZ[idx * 2 + 1];
        const rx = Math.abs(c / (WALK_WAVE_COLS - 1) - 0.5) * 2;

        // Smoothly suppress amplitude directly under the solid architectural plinth slab
        const dxSlab = Math.max(0, Math.abs(x - 0.3) - 22.4);
        const dzSlab = Math.max(0, Math.abs(z - 0.2) - 9.8);
        const outsideDeck = Math.min(1, Math.hypot(dxSlab, dzSlab) / 4.2);
        const edgeFade =
          Math.max(0, 1 - Math.pow(rx, 2.1) * 0.9) *
          Math.max(0, 1 - Math.pow(rz, 2.1) * 0.9);

        const w1 = Math.sin(x * 0.14 + t * 0.85) * 0.34;
        const w2 = Math.cos(z * 0.16 - t * 0.65 + x * 0.05) * 0.24;

        const dFocal = Math.hypot(x - focalX, z - focalZ);
        const focalPulse = Math.exp(-(dFocal * dFocal) / 260) * 0.42;

        walkWavePos[idx * 3 + 1] = -0.58 + outsideDeck * (0.14 + w1 + w2 + focalPulse);

        const crest = Math.max(0, Math.min(1, 0.35 + (w1 + w2) * 0.9 + focalPulse * 1.1));
        const intensity = outsideDeck * edgeFade * (0.28 + crest * 0.62);
        const ambMix = amberWeight * (0.4 + crest * 0.6);

        walkWaveCol[idx * 3] = (0.04 + crest * 0.14 + ambMix * 0.72) * intensity;
        walkWaveCol[idx * 3 + 1] = (0.14 + crest * 0.44 + ambMix * 0.12) * intensity;
        walkWaveCol[idx * 3 + 2] = (0.24 + crest * 0.62 - ambMix * 0.32) * intensity;
      }
    }
    walkWavePosAttr.needsUpdate = true;
    walkWaveColAttr.needsUpdate = true;
  }
  updateWalkthroughWave(0, 0, 0, 0);

  // =========================================================================
  // NODE REGISTRY (Zero stray ring halos — focus/hover via plinth rim & bust glow)
  // =========================================================================
  const nodes = new Map();
  const nodeList = new Array(pipelineLookup.nodeCount);
  const hitProxies = [];

  const animHandles = {
    heroScanPlane: null,
    heroScanMat: null,
    heroEdgeMat: null,
    permTwinLeft: null,
    permTwinRight: null,
    driftBustGroup: null,
    driftBustMat: null,
    prevDriftStep: null,
    responseBars: [],
    prevExportAnimating: false,
  };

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
      bodyMats: [],
      accentMats: [],
      baseEmissives: new Map(),
      activeWeight: 1,
      hoverWeight: 0,
      prevActiveWeight: -1,
      prevHoverWeight: -1,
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

  const carvedObsidianSculptMat = trackM(
    new THREE.MeshPhysicalMaterial({
      color: 0x0a0d13,
      metalness: 0.28,
      roughness: 0.3,
      clearcoat: 0.64,
      clearcoatRoughness: 0.2,
      envMapIntensity: 1.05,
    })
  );

  // =========================================================================
  // 1. TARGET BRAND ANCHOR — Carved Obsidian Sculpture on Stepped Plinth
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.brandHQ, [3.0, 3.4, 2.8], 4.8);
    const bodyMat = trackM(matSlateBase.clone());
    const blueMat = makeAccentMat(PALETTE.slateBlue);

    addPart(rec, getSharedSlab(2.7, 2.5, 0.2, 0.38, 0.04), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(rec, new THREE.CylinderGeometry(0.92, 1.04, 0.28, 8), matSlabBevel, [0, 0.34, 0], [0, Math.PI / 8, 0]);
    addPart(rec, getSharedSlab(1.2, 0.03, 0.025, 0.01, 0.005), blueMat, [0, 0.24, 1.06], [0, 0, 0], {
      isAccent: true,
    });

    const bustAnchor = new THREE.Group();
    bustAnchor.position.set(0, 0.48, 0);
    rec.root.add(bustAnchor);
    attachSculptureSlot(bustAnchor, 2.55, carvedObsidianSculptMat, 0.14);
  }

  // =========================================================================
  // 2. LOOKALIKE PERMUTATIONS — Primary Sculpture + Twin Silhouette Clones
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.permRack, [3.6, 3.0, 2.9], 5.2);
    const bodyMat = trackM(matSlateBase.clone());
    const amberMat = makeAccentMat(PALETTE.amber);

    addPart(rec, getSharedSlab(3.3, 2.5, 0.2, 0.34, 0.038), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(rec, new THREE.CylinderGeometry(1.18, 1.32, 0.22, 8), matSlabBevel, [0, 0.3, 0], [0, Math.PI / 8, 0]);
    addPart(rec, getSharedSlab(1.8, 0.03, 0.025, 0.01, 0.005), amberMat, [0, 0.22, 1.15], [0, 0, 0], {
      isAccent: true,
    });

    const mainAnchor = new THREE.Group();
    mainAnchor.position.set(0, 0.41, 0);
    rec.root.add(mainAnchor);
    attachSculptureSlot(mainAnchor, 2.22, carvedObsidianSculptMat, 0.06);

    const shadowMat = trackM(
      new THREE.MeshPhysicalMaterial({
        color: 0x081320,
        emissive: 0x38bdf8,
        emissiveIntensity: 0.38,
        metalness: 0.32,
        roughness: 0.26,
        transparent: true,
        opacity: 0.44,
        depthWrite: false,
      })
    );
    const twinLeft = new THREE.Group();
    twinLeft.position.set(-0.92, 0.41, -0.24);
    rec.root.add(twinLeft);
    attachSculptureSlot(twinLeft, 1.88, shadowMat, -0.22);
    animHandles.permTwinLeft = twinLeft;

    const twinRight = new THREE.Group();
    twinRight.position.set(0.92, 0.41, -0.24);
    rec.root.add(twinRight);
    attachSculptureSlot(twinRight, 1.88, shadowMat, 0.26);
    animHandles.permTwinRight = twinRight;
  }

  // =========================================================================
  // 3. CANDIDATE QUEUE MONOLITH — Tapered Sculpted Obsidian Stela
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.actorTerminal, [2.6, 2.6, 2.4], 4.4);
    const bodyMat = trackM(matSlateBase.clone());
    const amberMat = makeAccentMat(PALETTE.amber);

    addPart(rec, getSharedSlab(2.3, 2.1, 0.2, 0.32, 0.036), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    const stelaShape = new THREE.Shape();
    stelaShape.moveTo(-0.56, 0);
    stelaShape.lineTo(0.56, 0);
    stelaShape.lineTo(0.36, 1.98);
    stelaShape.lineTo(-0.36, 1.98);
    stelaShape.closePath();
    const stelaGeo = trackG(
      new THREE.ExtrudeGeometry(stelaShape, {
        depth: 0.56,
        bevelEnabled: true,
        bevelThickness: 0.04,
        bevelSize: 0.035,
        bevelSegments: 2,
      })
    );
    stelaGeo.translate(0, 0, -0.28);
    stelaGeo.computeVertexNormals();
    addPart(rec, stelaGeo, bodyMat, [0, 0.2, 0], [0, 0, 0], { isBody: true });
    addPart(rec, getSharedSlab(0.06, 0.03, 1.38, 0.01, 0.005), amberMat, [0, 0.48, 0.32], [0, 0, 0], {
      isAccent: true,
    });
  }

  // =========================================================================
  // 4. CENTRAL HERO SCULPTURE + LASER SCAN GATE (`inspectionGate`)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.inspectionGate, [3.2, 3.8, 3.2], 5.6);
    const bodyMat = trackM(matSlateBase.clone());
    const cyanMat = makeAccentMat(PALETTE.slateBlue);

    addPart(rec, new THREE.CylinderGeometry(1.52, 1.72, 0.24, 8), matSlabBevel, [0, 0.12, 0], [0, Math.PI / 8, 0]);
    addPart(rec, new THREE.CylinderGeometry(1.08, 1.22, 0.22, 8), bodyMat, [0, 0.34, 0], [0, Math.PI / 8, 0], {
      isBody: true,
    });
    addPart(rec, getSharedSlab(1.14, 0.03, 0.025, 0.01, 0.005), cyanMat, [0, 0.32, 1.18], [0, 0, 0], {
      isAccent: true,
    });

    const heroBustHost = new THREE.Group();
    heroBustHost.position.set(0, 0.45, 0);
    rec.root.add(heroBustHost);
    attachSculptureSlot(heroBustHost, 3.05, carvedObsidianSculptMat, 0.0);

    // Razor-thin #38BDF8 horizontal laser scan plane (zero circular rings)
    const scanGroup = new THREE.Group();
    scanGroup.position.set(0, 1.8, 0);
    const sheetMat = trackM(
      new THREE.MeshBasicMaterial({
        color: 0x38bdf8,
        map: laserSheetTex || undefined,
        transparent: true,
        opacity: 0.24,
        blending: THREE.AdditiveBlending,
        side: THREE.DoubleSide,
        depthWrite: false,
      })
    );
    const sheetMesh = new THREE.Mesh(trackG(new THREE.PlaneGeometry(2.65, 2.65)), sheetMat);
    sheetMesh.rotation.x = -Math.PI / 2;
    scanGroup.add(sheetMesh);

    const edgeMat = trackM(
      new THREE.MeshBasicMaterial({
        color: 0x7dd3fc,
        transparent: true,
        opacity: 0.85,
      })
    );
    const edgeXGeo = trackG(new THREE.BoxGeometry(2.65, 0.012, 0.014));
    const edgeZGeo = trackG(new THREE.BoxGeometry(0.014, 0.012, 2.65));
    const eF = new THREE.Mesh(edgeXGeo, edgeMat);
    eF.position.z = 1.325;
    const eB = new THREE.Mesh(edgeXGeo, edgeMat);
    eB.position.z = -1.325;
    const eL = new THREE.Mesh(edgeZGeo, edgeMat);
    eL.position.x = -1.325;
    const eR = new THREE.Mesh(edgeZGeo, edgeMat);
    eR.position.x = 1.325;
    scanGroup.add(eF, eB, eL, eR);
    rec.root.add(scanGroup);

    animHandles.heroScanPlane = scanGroup;
    animHandles.heroScanMat = sheetMat;
    animHandles.heroEdgeMat = edgeMat;
  }

  // =========================================================================
  // 5. DNS / RDAP / TLS VERIFICATION MONOLITH (`infraStack`)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.infraStack, [2.8, 3.0, 2.8], 4.6);
    const bodyMat = trackM(matSlateBase.clone());
    const cyanMat = makeAccentMat(PALETTE.slateBlue);

    addPart(rec, getSharedSlab(2.45, 2.45, 0.2, 0.36, 0.038), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    const monolithGeo = trackG(new THREE.CylinderGeometry(0.66, 0.92, 2.35, 8));
    addPart(rec, monolithGeo, bodyMat, [0, 1.36, 0], [0, Math.PI / 8, 0], { isBody: true });

    for (let i = 0; i < 4; i++) {
      const y = 0.65 + i * 0.45;
      const w = 1.46 - i * 0.1;
      addPart(rec, getSharedSlab(w, 0.04, 0.025, 0.008, 0.005), cyanMat, [0, y, 0.78 - i * 0.04], [0, 0, 0], {
        isAccent: true,
      });
    }
  }

  // =========================================================================
  // 6. IP / ASN / GEO CLUSTER SPIRE (`relayTower` — Zero Torus Rings)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.relayTower, [2.6, 2.8, 2.6], 4.8);
    const bodyMat = trackM(matSlateBase.clone());
    const amberMat = makeAccentMat(PALETTE.watch);

    const plinthPts = [
      new THREE.Vector2(0.0, 0.0),
      new THREE.Vector2(1.02, 0.0),
      new THREE.Vector2(0.88, 0.14),
      new THREE.Vector2(0.46, 0.19),
      new THREE.Vector2(0.0, 0.19),
    ];
    const plinthGeo = trackG(new THREE.LatheGeometry(plinthPts, 8));
    plinthGeo.computeVertexNormals();
    addPart(rec, plinthGeo, bodyMat, [0, 0, 0], [0, Math.PI / 8, 0], { isBody: true });

    const spirePts = [
      [0.42, 0.18],
      [0.32, 0.48],
      [0.22, 0.94],
      [0.18, 1.45],
      [0.13, 1.98],
      [0.06, 2.32],
      [0.0, 2.42],
    ].map(([r, y]) => new THREE.Vector2(r, y));
    const spireSpline = new THREE.SplineCurve(spirePts);
    const spireGeo = trackG(new THREE.LatheGeometry(spireSpline.getPoints(20), 24));
    spireGeo.computeVertexNormals();
    addPart(rec, spireGeo, bodyMat, [0, 0, 0], [0, 0, 0], { isBody: true });

    addPart(rec, getSharedSlab(0.88, 0.032, 0.028, 0.01, 0.005), amberMat, [0, 0.19, 0.84], [0, 0, 0], {
      isAccent: true,
    });
  }

  // =========================================================================
  // 7. TWIN STATE VAULTS — Baseline vs. Drift Twin Obsidian Sculptures
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.twinVaults, [3.2, 3.1, 2.9], 5.0);
    const bodyMat = trackM(matSlateBase.clone());
    const baselineMat = makeAccentMat(PALETTE.slateBlue);
    const driftAccentMat = makeAccentMat(PALETTE.slateBlue);

    addPart(rec, getSharedSlab(2.85, 2.45, 0.22, 0.36, 0.038), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(rec, getSharedSlab(1.1, 0.03, 0.025, 0.01, 0.005), baselineMat, [-0.66, 0.22, 1.05], [0, 0, 0], {
      isAccent: true,
    });
    addPart(rec, getSharedSlab(1.1, 0.03, 0.025, 0.01, 0.005), driftAccentMat, [0.66, 0.22, 1.05], [0, 0, 0], {
      isAccent: true,
    });

    const baseHost = new THREE.Group();
    baseHost.position.set(-0.66, 0.22, 0);
    rec.root.add(baseHost);
    attachSculptureSlot(baseHost, 2.15, carvedObsidianSculptMat, 0.12);

    const driftSculptMat = trackM(
      new THREE.MeshPhysicalMaterial({
        color: 0x0b1018,
        emissive: 0x38bdf8,
        emissiveIntensity: 0.34,
        metalness: 0.3,
        roughness: 0.26,
        clearcoat: 0.62,
        transparent: true,
        opacity: 0.88,
      })
    );
    const driftGroup = new THREE.Group();
    driftGroup.position.set(0.66, 0.22, 0);
    rec.root.add(driftGroup);
    attachSculptureSlot(driftGroup, 2.15, driftSculptMat, -0.18);

    animHandles.driftBustGroup = driftGroup;
    animHandles.driftBustMat = driftSculptMat;
  }

  // =========================================================================
  // 8. EXPORTS & TAKEDOWN DOSSIER PLINTH (`responseConsole`)
  // =========================================================================
  {
    const rec = registerNode(NODE_ANCHORS.responseConsole, [2.8, 2.5, 2.5], 4.8);
    const bodyMat = trackM(matSlateBase.clone());

    addPart(rec, getSharedSlab(2.65, 2.2, 0.2, 0.34, 0.036), bodyMat, [0, 0, 0], [0, 0, 0], {
      isBody: true,
    });
    addPart(rec, new THREE.CylinderGeometry(0.78, 0.96, 1.24, 8), bodyMat, [0, 0.82, 0], [0, Math.PI / 8, 0], {
      isBody: true,
    });

    for (let idx = 0; idx < 3; idx++) {
      const barMat = makeAccentMat(idx === 1 ? PALETTE.amber : PALETTE.slateBlue);
      addPart(
        rec,
        getSharedSlab(1.12 - idx * 0.12, 0.04, 0.025, 0.008, 0.005),
        barMat,
        [0, 0.52 + idx * 0.34, 0.84 - idx * 0.04],
        [0, 0, 0],
        { isAccent: true }
      );
      animHandles.responseBars.push(barMat);
    }
  }

  // =========================================================================
  // LOAD `marble_bust_01` FROM POLY HAVEN CC0 CDN (SHARED NORMALIZED GEOMETRY)
  // =========================================================================
  {
    const gltfLoader = new GLTFLoader();
    gltfLoader.setCrossOrigin('anonymous');
    gltfLoader.load(
      MARBLE_BUST_CDN_URL,
      (gltf) => {
        if (disposed) {
          gltf.scene.traverse((obj) => {
            if (!obj.isMesh) return;
            obj.geometry?.dispose();
            const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
            for (let i = 0; i < mats.length; i++) {
              if (!mats[i]) continue;
              disposeObjectTextures(mats[i]);
              mats[i].dispose();
            }
          });
          return;
        }

        const rawRoot = gltf.scene;
        rawRoot.updateMatrixWorld(true);
        const box = new THREE.Box3().setFromObject(rawRoot);
        const size = new THREE.Vector3();
        const center = new THREE.Vector3();
        box.getSize(size);
        box.getCenter(center);

        const safeH = size.y > 0.001 ? size.y : 1;
        const normScale = 1.0 / safeH;
        const offsetX = -center.x * normScale;
        const offsetY = -box.min.y * normScale;
        const offsetZ = -center.z * normScale;

        const meshTemplates = [];
        rawRoot.traverse((obj) => {
          if (!obj.isMesh || !obj.geometry) return;
          trackG(obj.geometry);
          const origRaw = Array.isArray(obj.material) ? obj.material[0] : obj.material;
          const normalTex = origRaw?.normalMap ?? null;
          const roughTex = origRaw?.roughnessMap ?? null;
          if (normalTex) trackT(normalTex);
          if (roughTex && roughTex !== normalTex) trackT(roughTex);
          if (origRaw) {
            disposeObjectTextures(origRaw, normalTex, roughTex);
            origRaw.dispose();
          }

          meshTemplates.push({
            geometry: obj.geometry,
            normalTex,
            roughTex,
            pos: obj.position.clone(),
            rot: obj.rotation.clone(),
            scale: obj.scale.clone(),
          });
        });

        // Apply carved GLTF normal/roughness maps to obsidian sculpture materials
        if (meshTemplates.length > 0) {
          const primaryTmpl = meshTemplates[0];
          if (primaryTmpl.normalTex) {
            carvedObsidianSculptMat.normalMap = primaryTmpl.normalTex;
            carvedObsidianSculptMat.normalScale.set(1.4, 1.4);
            carvedObsidianSculptMat.needsUpdate = true;
            if (animHandles.driftBustMat) {
              animHandles.driftBustMat.normalMap = primaryTmpl.normalTex;
              animHandles.driftBustMat.normalScale.set(1.2, 1.2);
              animHandles.driftBustMat.needsUpdate = true;
            }
          }
          if (primaryTmpl.roughTex) {
            carvedObsidianSculptMat.roughnessMap = primaryTmpl.roughTex;
            carvedObsidianSculptMat.needsUpdate = true;
          }

          for (let s = 0; s < bustSlots.length; s++) {
            const slot = bustSlots[s];
            slot.slotGroup.remove(slot.fbGroup);
            const cloneContainer = new THREE.Group();
            cloneContainer.position.set(offsetX, offsetY, offsetZ);
            cloneContainer.scale.setScalar(normScale);
            for (let m = 0; m < meshTemplates.length; m++) {
              const t = meshTemplates[m];
              const cloneMesh = new THREE.Mesh(t.geometry, slot.mat);
              cloneMesh.position.copy(t.pos);
              cloneMesh.rotation.copy(t.rot);
              cloneMesh.scale.copy(t.scale);
              cloneContainer.add(cloneMesh);
            }
            slot.slotGroup.add(cloneContainer);
          }

          if (!isSoftwareGl) {
            renderer.compile(scene, camera);
          }
          requestRender();
        }
      },
      undefined,
      () => {
        // Keep clean procedural sculpted obsidian busts if offline or CDN unreachable
      }
    );
  }

  // =========================================================================
  // 3D CATMULL-ROM TUBE PATHWAYS (Clean luminous spline conduits — Zero floating dots/cones)
  // =========================================================================
  const totalArcs = PIPELINE_EDGES.length;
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

    const outerTubeGeo = trackG(new THREE.TubeGeometry(curve, 36, 0.026, 6, false));
    const outerTubeMesh = new THREE.Mesh(outerTubeGeo, matConduit);
    scene.add(outerTubeMesh);

    const glowTubeGeo = trackG(new THREE.TubeGeometry(curve, 36, 0.048, 8, false));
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

    arcList[arcIdx] = {
      id: spec.id,
      from: spec.from,
      to: spec.to,
      arcIdx,
      curveTable,
      glowTubeMat,
      baseColor: new THREE.Color(spec.color),
      tubeDimColor: new THREE.Color(PALETTE.tubeDim),
      activeWeight: 1,
      packetT: 0.5,
      packetVisible: false,
    };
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
    targetPhaseLightPos.set(focalAnchor.position[0], 4.8, focalAnchor.position[2] + 1.4);
    projectionDirty = true;
  }

  applyStepTarget();

  // =========================================================================
  // STEP CONTROL, SCENARIO SWITCHING, THROTTLED RAYCAST & PROJECTION
  // =========================================================================
  let hoveredNodeId = null;
  let amberBaseIntensity = 1.65;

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
      const targetW = isHovered ? 1.0 : isPrimaryFocus ? 1.0 : isActive ? 0.85 : 0.14;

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

      for (let b = 0; b < rec.bodyMats.length; b++) {
        rec.bodyMats[b].color.copy(_dimBodyColor).lerp(_activeBodyColor, rec.activeWeight);
      }
      for (let a = 0; a < rec.accentMats.length; a++) {
        const am = rec.accentMats[a];
        const base = rec.baseEmissives.get(am) ?? 0.45;
        const boost = isHovered ? 3.2 : isPrimaryFocus ? 2.65 : 1.75;
        am.emissiveIntensity = base * THREE.MathUtils.lerp(0.12, boost, rec.activeWeight);
      }
    }

    // Twin permutation silhouette separation on Step 2
    if (animHandles.permTwinLeft && animHandles.permTwinRight) {
      const isPermStep = currentStepIndex === 1;
      const targetSpread = isPermStep ? 1.18 : 0.78;
      animHandles.permTwinLeft.position.x = dampScalar(
        animHandles.permTwinLeft.position.x,
        -targetSpread,
        5.5,
        delta
      );
      animHandles.permTwinRight.position.x = dampScalar(
        animHandles.permTwinRight.position.x,
        targetSpread,
        5.5,
        delta
      );
    }

    // Central hero sculpture horizontal laser scan sweep
    if (animHandles.heroScanPlane && animHandles.heroScanMat && animHandles.heroEdgeMat) {
      const isInspectActive = currentStepIndex === 2 || currentStepIndex === 3;
      const scanY = prefersReducedMotion
        ? 1.9
        : 1.88 + Math.sin(stepElapsed * (isInspectActive ? 2.1 : 1.15)) * 1.24;
      animHandles.heroScanPlane.position.y = scanY;
      animHandles.heroScanMat.opacity = dampScalar(
        animHandles.heroScanMat.opacity,
        isInspectActive ? 0.36 : 0.14,
        5.5,
        delta
      );
      animHandles.heroEdgeMat.opacity = dampScalar(
        animHandles.heroEdgeMat.opacity,
        isInspectActive ? 0.94 : 0.42,
        5.5,
        delta
      );
    }

    // Twin State Vaults Drift animation (Step 5 / Step 6)
    if (animHandles.driftBustGroup && animHandles.driftBustMat) {
      const isDriftStep = currentStepIndex === 5 || currentStepIndex === 4;
      const targetY = currentStepIndex === 5 ? 0.48 : 0.22;
      if (
        Math.abs(animHandles.driftBustGroup.position.y - targetY) > 0.001 ||
        animHandles.prevDriftStep !== isDriftStep
      ) {
        animHandles.driftBustGroup.position.y = dampScalar(
          animHandles.driftBustGroup.position.y,
          targetY,
          4.8,
          delta
        );
        const targetColor = currentStepIndex === 5 ? _driftColorActive : _driftColorIdle;
        animHandles.driftBustMat.emissive.lerp(targetColor, Math.min(1, delta * 5));
        if (Math.abs(animHandles.driftBustGroup.position.y - targetY) <= 0.001) {
          animHandles.prevDriftStep = isDriftStep;
        }
      }
    }

    // Dossier response bar illumination on final step
    const isExportActive = currentStepIndex === 6 && !prefersReducedMotion;
    if (isExportActive || animHandles.prevExportAnimating) {
      for (let i = 0; i < animHandles.responseBars.length; i++) {
        if (isExportActive) {
          const phase = (stepElapsed * 1.4) % 3;
          animHandles.responseBars[i].emissiveIntensity =
            Math.abs(phase - i) < 0.8 ? 1.3 : 0.35;
        } else {
          animHandles.responseBars[i].emissiveIntensity = 0.45;
        }
      }
      animHandles.prevExportAnimating = isExportActive;
    }

    // Amber accent lights: subtle frame-perfect RAF pulse that intensifies in Scoring phase (Step 5)
    const isScoringPhase = currentStepIndex === 4;
    const isRiskPhase = isScoringPhase || currentStepIndex === 5;
    const targetAmberBase = isScoringPhase ? 3.85 : isRiskPhase ? 2.65 : 1.65;
    amberBaseIntensity = dampScalar(amberBaseIntensity, targetAmberBase, 5.5, delta);
    const amberPulse = prefersReducedMotion
      ? 0
      : isScoringPhase
        ? Math.sin(stepElapsed * 4.2) * 1.35 + Math.sin(stepElapsed * 8.4) * 0.28
        : Math.sin(stepElapsed * 2.1) * 0.24;
    archEdgeRim.intensity = Math.max(0.6, amberBaseIntensity + amberPulse);
    phaseLight.color.lerp(
      isScoringPhase ? _scoringAmberColor : _cyanPhaseColor,
      Math.min(1, delta * 5.2)
    );
    phaseLight.intensity = isScoringPhase
      ? 5.8 + (prefersReducedMotion ? 0.6 : amberPulse * 0.95)
      : dampScalar(phaseLight.intensity, 5.8, 5.5, delta);

    if (!prefersReducedMotion) {
      const amberWeight = isScoringPhase ? 0.85 : isRiskPhase ? 0.4 : 0;
      updateWalkthroughWave(
        stepElapsed,
        amberWeight,
        phaseLight.position.x + pointerParallaxCurrent.x * 6,
        phaseLight.position.z - pointerParallaxCurrent.y * 5
      );
    }

    // Smooth luminous CatmullRom pathway conduits + packet coordinate tracking
    const legDuration = 1.65;
    const dwellDuration = 1.55;
    const totalCycle = Math.max(legDuration, plan.pipelineEdgeCount * legDuration + dwellDuration);
    const cycleTime = prefersReducedMotion
      ? plan.pipelineEdgeCount * legDuration
      : stepElapsed % totalCycle;

    for (let i = 0; i < arcList.length; i++) {
      const arc = arcList[i];
      const isStepActive = plan.activeEdgeMask[i] === 1;
      const isHoverConnected =
        hoveredNodeId !== null && (arc.from === hoveredNodeId || arc.to === hoveredNodeId);

      const targetW = isHoverConnected ? 1.0 : isStepActive ? 0.92 : 0.06;
      arc.activeWeight = dampScalar(arc.activeWeight, targetW, 7.2, delta);

      const pulseBoost =
        isStepActive && !prefersReducedMotion ? 0.08 * Math.sin(stepElapsed * 3.2 - i * 0.7) : 0;
      const targetTubeOpacity = isHoverConnected
        ? 0.56
        : isStepActive
          ? 0.34 + pulseBoost
          : 0.07;
      arc.glowTubeMat.opacity = dampScalar(arc.glowTubeMat.opacity, targetTubeOpacity, 7.5, delta);
      _colorA.copy(arc.tubeDimColor).lerp(arc.baseColor, arc.activeWeight);
      if (isHoverConnected) _colorA.lerp(_colorWhite, 0.28);
      arc.glowTubeMat.color.copy(_colorA);

      if (!isStepActive) {
        arc.packetVisible = false;
        continue;
      }

      const legIdx = plan.edgeLegIndex[i];
      const nextIsHandoff = plan.edgeNextIsHandoff[i] === 1;
      const kindCode = plan.edgeKind[i];
      const isDropArc = kindCode === 2 || arc.id === 'arc-actor-gate-drop';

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
    }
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
