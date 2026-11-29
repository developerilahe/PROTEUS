import * as THREE from 'three';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { loadLocalGlbWithFallback } from '../app/three/loaders.ts';
import {
  createThreeDisposalService,
  disposeThreeObjectTree,
} from '../hooks/useThreeDisposal.ts';

export interface HowItWorksStageMeta {
  index: string;
  label: string;
  title: string;
  modelUrl: string;
  tags: readonly string[];
  camPos: readonly [number, number, number];
  lookAt: readonly [number, number, number];
}

export const HOW_IT_WORKS_STAGES: readonly HowItWorksStageMeta[] = [
  {
    index: '01',
    label: 'Permutations',
    title: 'Domain & Lookalike Generation',
    modelUrl: '/models/step-1.glb',
    tags: ['HOMOGLYPHS', 'TYPOSQUATS', '17 VECTORS'],
    camPos: [0.4, 2.35, 8.2],
    lookAt: [0, 0.25, 0],
  },
  {
    index: '02',
    label: 'Resolution',
    title: 'Live DNS, RDAP & TLS Gate',
    modelUrl: '/models/step-2.glb',
    tags: ['DNS RECORDS', 'RDAP AGE', 'TLS CERT'],
    camPos: [-0.8, 2.1, 7.9],
    lookAt: [0, 0.3, 0],
  },
  {
    index: '03',
    label: 'Scoring',
    title: 'Drift & Infrastructure Clustering',
    modelUrl: '/models/step-3.glb',
    tags: ['ASN GRAPH', 'MX / SPF', 'STATE DELTA'],
    camPos: [0.9, 2.55, 8.6],
    lookAt: [0, 0.25, 0],
  },
  {
    index: '04',
    label: 'Dossier',
    title: 'Analyst Dossier & Takedown',
    modelUrl: '/models/step-4.glb',
    tags: ['REGISTRAR', 'ABUSE PKG', 'JSON / STIX'],
    camPos: [0, 2.25, 7.8],
    lookAt: [0, 0.3, 0],
  },
];

export interface HowItWorksSceneHandle {
  setStage: (index: number) => void;
  dispose: () => void;
}

export interface HowItWorksSceneOptions {
  initialStage?: number;
  onModelSourceChange?: (stageIdx: number, source: 'glb' | 'procedural') => void;
}

const _camTargetPos = new THREE.Vector3();
const _camTargetLook = new THREE.Vector3();
const _camCurrentLook = new THREE.Vector3(0, 0.25, 0);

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

function createExtrudedHexGeo(radius: number, height: number): THREE.ExtrudeGeometry {
  const shape = new THREE.Shape();
  for (let i = 0; i < 6; i++) {
    const a = (i / 6) * Math.PI * 2 + Math.PI / 6;
    const x = Math.cos(a) * radius;
    const y = Math.sin(a) * radius;
    if (i === 0) shape.moveTo(x, y);
    else shape.lineTo(x, y);
  }
  shape.closePath();
  const geo = new THREE.ExtrudeGeometry(shape, {
    depth: height,
    bevelEnabled: true,
    bevelThickness: 0.06,
    bevelSize: 0.05,
    bevelSegments: 2,
  });
  geo.rotateX(-Math.PI * 0.5);
  geo.center();
  return geo;
}

function createSoftGlowDotTexture(): THREE.CanvasTexture | null {
  const size = 64;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  const half = size * 0.5;
  const grad = ctx.createRadialGradient(half, half, 0, half, half, half);
  grad.addColorStop(0, 'rgba(255, 255, 255, 1)');
  grad.addColorStop(0.28, 'rgba(125, 211, 252, 0.72)');
  grad.addColorStop(0.65, 'rgba(56, 189, 248, 0.16)');
  grad.addColorStop(1, 'rgba(7, 8, 10, 0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

export function createHowItWorksScene(
  mountEl: HTMLElement,
  options: HowItWorksSceneOptions = {}
): HowItWorksSceneHandle | null {
  const swGl = detectSoftwareWebGL();
  const maxDpr = swGl ? 1 : 1.5;

  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({
      antialias: !swGl,
      alpha: true,
      powerPreference: 'high-performance',
    });
  } catch {
    return null;
  }

  const disposal = createThreeDisposalService();
  const getDpr = () => (swGl ? 1 : Math.min(window.devicePixelRatio || 1, maxDpr));

  let width = Math.max(280, mountEl.clientWidth || 720);
  let height = Math.max(240, mountEl.clientHeight || 420);

  renderer.setPixelRatio(getDpr());
  renderer.setSize(width, height, false);
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.12;
  renderer.setClearColor(0x000000, 0);
  renderer.domElement.style.display = 'block';
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  renderer.domElement.setAttribute('aria-hidden', 'true');
  mountEl.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(0x07080a, 0.026);

  const camera = new THREE.PerspectiveCamera(36, width / height, 0.2, 60);
  const initialStageIdx = Math.max(
    0,
    Math.min(HOW_IT_WORKS_STAGES.length - 1, options.initialStage ?? 0)
  );
  const initMeta = HOW_IT_WORKS_STAGES[initialStageIdx];
  camera.position.set(initMeta.camPos[0], initMeta.camPos[1], initMeta.camPos[2]);
  _camCurrentLook.set(initMeta.lookAt[0], initMeta.lookAt[1], initMeta.lookAt[2]);
  camera.lookAt(_camCurrentLook);

  const pmrem = new THREE.PMREMGenerator(renderer);
  const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environment = envTex;
  scene.environmentIntensity = 0.78;
  pmrem.dispose();

  const hemiLight = new THREE.HemisphereLight(0xb8d4f8, 0x05070a, 0.48);
  const keyLight = new THREE.DirectionalLight(0xf1f7ff, 1.45);
  keyLight.position.set(6, 9, 7);
  const cyanRim = new THREE.PointLight(0x38bdf8, 6.2, 24, 1.3);
  cyanRim.position.set(4.5, 2.8, -3.5);
  const indigoRim = new THREE.PointLight(0x818cf8, 4.4, 24, 1.4);
  indigoRim.position.set(-5.0, -1.0, -2.5);
  scene.add(hemiLight, keyLight, cyanRim, indigoRim);

  // Studio dark-obsidian materials (varied roughness/metalness per structural tier)
  const matObsidian = disposal.trackMaterial(
    new THREE.MeshPhysicalMaterial({
      color: 0x0b0f17,
      metalness: 0.86,
      roughness: 0.18,
      clearcoat: 0.92,
      clearcoatRoughness: 0.12,
    })
  );
  const matTitanium = disposal.trackMaterial(
    new THREE.MeshPhysicalMaterial({
      color: 0x1d2738,
      metalness: 0.92,
      roughness: 0.44,
      clearcoat: 0.35,
    })
  );
  const matCyanCore = disposal.trackMaterial(
    new THREE.MeshPhysicalMaterial({
      color: 0x38bdf8,
      emissive: new THREE.Color(0x0ea5e9),
      emissiveIntensity: 0.95,
      metalness: 0.35,
      roughness: 0.16,
      clearcoat: 0.8,
    })
  );
  const matIndigoAccent = disposal.trackMaterial(
    new THREE.MeshPhysicalMaterial({
      color: 0x818cf8,
      emissive: new THREE.Color(0x6366f1),
      emissiveIntensity: 0.65,
      metalness: 0.45,
      roughness: 0.24,
    })
  );
  const matAmberSignal = disposal.trackMaterial(
    new THREE.MeshPhysicalMaterial({
      color: 0xf59e0b,
      emissive: new THREE.Color(0xd97706),
      emissiveIntensity: 0.82,
      metalness: 0.38,
      roughness: 0.22,
      clearcoat: 0.75,
    })
  );
  const matGlassRing = disposal.trackMaterial(
    new THREE.MeshPhysicalMaterial({
      color: 0x1e3a5f,
      metalness: 0.6,
      roughness: 0.12,
      transparent: true,
      opacity: 0.56,
    })
  );
  const matEdgeCyan = disposal.trackMaterial(
    new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.36,
      depthWrite: false,
    })
  );
  const matEdgeAmber = disposal.trackMaterial(
    new THREE.LineBasicMaterial({
      color: 0xf59e0b,
      transparent: true,
      opacity: 0.42,
      depthWrite: false,
    })
  );
  const matEdgeMuted = disposal.trackMaterial(
    new THREE.LineBasicMaterial({
      color: 0x64748b,
      transparent: true,
      opacity: 0.24,
      depthWrite: false,
    })
  );

  // Shared pooled geometries
  const geoPlinthRing = disposal.trackGeometry(new THREE.TorusGeometry(2.55, 0.032, 12, 64));
  const geoBaseDisc = disposal.trackGeometry(new THREE.CylinderGeometry(2.35, 2.55, 0.16, 48));
  const geoHexCore = disposal.trackGeometry(createExtrudedHexGeo(0.76, 1.35));
  const geoHexEdge = disposal.trackGeometry(new THREE.EdgesGeometry(geoHexCore, 18));
  const geoPillar = disposal.trackGeometry(new THREE.BoxGeometry(0.42, 1.45, 0.42));
  const geoPillarEdge = disposal.trackGeometry(new THREE.EdgesGeometry(geoPillar, 18));
  const geoNodeCube = disposal.trackGeometry(new THREE.BoxGeometry(0.36, 0.36, 0.36));
  const geoIrisOuter = disposal.trackGeometry(new THREE.TorusGeometry(1.45, 0.085, 16, 56));
  const geoIrisInner = disposal.trackGeometry(new THREE.TorusGeometry(0.92, 0.055, 14, 48));
  const geoLens = disposal.trackGeometry(new THREE.OctahedronGeometry(0.56, 0));
  const geoLensEdge = disposal.trackGeometry(new THREE.EdgesGeometry(geoLens, 12));
  const geoSlab = disposal.trackGeometry(new THREE.BoxGeometry(1.55, 0.18, 1.15));
  const geoSlabEdge = disposal.trackGeometry(new THREE.EdgesGeometry(geoSlab, 16));
  const geoBeacon = disposal.trackGeometry(new THREE.SphereGeometry(0.11, 12, 12));

  const stageRoot = new THREE.Group();
  scene.add(stageRoot);

  // Threat-Map dark-obsidian spatial backdrop: subtle geodesic meridian lattice + telemetry nodes
  const glowDotTex = createSoftGlowDotTexture();
  const bgAtmosphereGroup = new THREE.Group();
  bgAtmosphereGroup.position.set(0, 0.25, -2.35);
  scene.add(bgAtmosphereGroup);

  const geoBackdropSphere = disposal.trackGeometry(new THREE.IcosahedronGeometry(3.45, 2));
  const geoBackdropWire = disposal.trackGeometry(new THREE.WireframeGeometry(geoBackdropSphere));
  const matBackdropWire = disposal.trackMaterial(
    new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.11,
      depthWrite: false,
    })
  );
  const backdropLattice = new THREE.LineSegments(geoBackdropWire, matBackdropWire);
  bgAtmosphereGroup.add(backdropLattice);

  const geoMeridianA = disposal.trackGeometry(new THREE.TorusGeometry(3.7, 0.012, 8, 84));
  const geoMeridianB = disposal.trackGeometry(new THREE.TorusGeometry(4.15, 0.01, 8, 84));
  const matMeridianCyan = disposal.trackMaterial(
    new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.2,
      depthWrite: false,
    })
  );
  const matMeridianIndigo = disposal.trackMaterial(
    new THREE.MeshBasicMaterial({
      color: 0x818cf8,
      transparent: true,
      opacity: 0.14,
      depthWrite: false,
    })
  );
  const meridianRingA = new THREE.Mesh(geoMeridianA, matMeridianCyan);
  meridianRingA.rotation.set(Math.PI * 0.38, Math.PI * 0.12, 0);
  const meridianRingB = new THREE.Mesh(geoMeridianB, matMeridianIndigo);
  meridianRingB.rotation.set(-Math.PI * 0.3, -Math.PI * 0.22, 0);
  bgAtmosphereGroup.add(meridianRingA, meridianRingB);

  const nodeCount = 54;
  const nodePositions = new Float32Array(nodeCount * 3);
  const nodeColors = new Float32Array(nodeCount * 3);
  for (let i = 0; i < nodeCount; i++) {
    const phi = Math.acos(1 - (2 * (i + 0.5)) / nodeCount);
    const theta = Math.PI * (1 + Math.sqrt(5)) * i;
    const r = 3.48 + (i % 3) * 0.18;
    nodePositions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
    nodePositions[i * 3 + 1] = r * Math.cos(phi);
    nodePositions[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);

    if (i % 9 === 0) {
      nodeColors[i * 3] = 0.96;
      nodeColors[i * 3 + 1] = 0.62;
      nodeColors[i * 3 + 2] = 0.04;
    } else {
      nodeColors[i * 3] = 0.22;
      nodeColors[i * 3 + 1] = 0.74;
      nodeColors[i * 3 + 2] = 0.97;
    }
  }
  const geoFieldNodes = disposal.trackGeometry(new THREE.BufferGeometry());
  geoFieldNodes.setAttribute('position', new THREE.BufferAttribute(nodePositions, 3));
  geoFieldNodes.setAttribute('color', new THREE.BufferAttribute(nodeColors, 3));
  const matFieldNodes = disposal.trackMaterial(
    new THREE.PointsMaterial({
      size: 0.14,
      map: glowDotTex ?? undefined,
      vertexColors: true,
      transparent: true,
      opacity: 0.72,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
      sizeAttenuation: true,
    })
  );
  const fieldPoints = new THREE.Points(geoFieldNodes, matFieldNodes);
  bgAtmosphereGroup.add(fieldPoints);

  // Architectural turntable plinth anchored cleanly at bottom-center
  const plinthGroup = new THREE.Group();
  plinthGroup.position.set(0, -1.05, 0);
  const baseDisc = new THREE.Mesh(geoBaseDisc, matObsidian);
  const baseRing = new THREE.Mesh(geoPlinthRing, matTitanium);
  baseRing.rotation.x = Math.PI * 0.5;
  baseRing.position.y = 0.09;
  const gridRing = new THREE.TorusGeometry(3.15, 0.015, 8, 72);
  disposal.trackGeometry(gridRing);
  const outerRingMesh = new THREE.Mesh(gridRing, matGlassRing);
  outerRingMesh.rotation.x = Math.PI * 0.5;
  outerRingMesh.position.y = -0.05;
  plinthGroup.add(baseDisc, baseRing, outerRingMesh);
  stageRoot.add(plinthGroup);

  const stageGroups: THREE.Group[] = [];
  const stageKineticRefs: Array<{ spinner?: THREE.Object3D; pulse?: THREE.Object3D; baseY?: number }> = [];

  function buildProceduralStage(idx: number): THREE.Group {
    const group = new THREE.Group();
    const kinetic: { spinner?: THREE.Object3D; pulse?: THREE.Object3D; baseY?: number } = {};

    if (idx === 0) {
      // Stage 01 — 17-Vector Permutation Lattice
      const core = new THREE.Mesh(geoHexCore, matObsidian);
      core.position.y = 0.2;
      core.add(new THREE.LineSegments(geoHexEdge, matEdgeCyan));
      const beacon = new THREE.Mesh(geoLens, matCyanCore);
      beacon.scale.setScalar(0.58);
      beacon.position.y = 1.25;
      group.add(core, beacon);

      const orbitRing = new THREE.Group();
      const count = 8;
      for (let i = 0; i < count; i++) {
        const a = (i / count) * Math.PI * 2;
        const r = 1.65;
        const isAmberVector = i === 2 || i === 6;
        const pillar = new THREE.Mesh(geoPillar, i % 2 === 0 ? matTitanium : matObsidian);
        const hScale = 0.55 + (i % 3) * 0.25;
        pillar.scale.set(0.85, hScale, 0.85);
        pillar.position.set(Math.cos(a) * r, -0.32 + hScale * 0.4, Math.sin(a) * r);
        pillar.lookAt(0, pillar.position.y, 0);
        pillar.add(
          new THREE.LineSegments(
            geoPillarEdge,
            isAmberVector ? matEdgeAmber : i % 2 === 0 ? matEdgeCyan : matEdgeMuted
          )
        );
        if (isAmberVector) {
          const capNode = new THREE.Mesh(geoBeacon, matAmberSignal);
          capNode.scale.setScalar(0.72);
          capNode.position.set(0, 0.84, 0);
          pillar.add(capNode);
        }
        orbitRing.add(pillar);
      }
      group.add(orbitRing);
      kinetic.spinner = orbitRing;
      kinetic.pulse = beacon;
    } else if (idx === 1) {
      // Stage 02 — Dual-Iris DNS/RDAP/TLS Telemetry Gate
      const leftPillar = new THREE.Mesh(geoPillar, matObsidian);
      leftPillar.position.set(-1.62, 0.15, 0);
      leftPillar.scale.set(1.15, 1.55, 1.15);
      leftPillar.add(new THREE.LineSegments(geoPillarEdge, matEdgeCyan));

      const rightPillar = new THREE.Mesh(geoPillar, matObsidian);
      rightPillar.position.set(1.62, 0.15, 0);
      rightPillar.scale.set(1.15, 1.55, 1.15);
      rightPillar.add(new THREE.LineSegments(geoPillarEdge, matEdgeAmber));

      const outerIris = new THREE.Mesh(geoIrisOuter, matTitanium);
      outerIris.position.set(0, 0.45, 0);

      const innerIris = new THREE.Mesh(geoIrisInner, matGlassRing);
      innerIris.position.set(0, 0.45, 0.08);

      const lensCore = new THREE.Mesh(geoLens, matCyanCore);
      lensCore.position.set(0, 0.45, 0);
      lensCore.add(new THREE.LineSegments(geoLensEdge, matEdgeCyan));

      const alertBeacon = new THREE.Mesh(geoBeacon, matAmberSignal);
      alertBeacon.position.set(1.62, 1.38, 0);

      group.add(leftPillar, rightPillar, outerIris, innerIris, lensCore, alertBeacon);
      kinetic.spinner = innerIris;
      kinetic.pulse = lensCore;
    } else if (idx === 2) {
      // Stage 03 — Infrastructure Drift & Shared ASN Cluster Bridge
      const leftCluster = new THREE.Mesh(geoHexCore, matObsidian);
      leftCluster.scale.set(0.82, 0.9, 0.82);
      leftCluster.position.set(-1.35, -0.1, 0.25);
      leftCluster.add(new THREE.LineSegments(geoHexEdge, matEdgeCyan));

      const rightCluster = new THREE.Mesh(geoHexCore, matTitanium);
      rightCluster.scale.set(0.75, 1.15, 0.75);
      rightCluster.position.set(1.35, 0.05, -0.2);
      rightCluster.add(new THREE.LineSegments(geoHexEdge, matEdgeAmber));

      const curve = new THREE.CatmullRomCurve3([
        new THREE.Vector3(-1.35, 0.55, 0.25),
        new THREE.Vector3(-0.35, 1.55, 0.5),
        new THREE.Vector3(0.45, 1.45, -0.4),
        new THREE.Vector3(1.35, 0.78, -0.2),
      ]);
      const bridgeGeo = disposal.trackGeometry(new THREE.TubeGeometry(curve, 36, 0.048, 10, false));
      const bridgeMesh = new THREE.Mesh(bridgeGeo, matCyanCore);

      const driftNode = new THREE.Mesh(geoNodeCube, matAmberSignal);
      driftNode.position.set(0.05, 1.5, 0.05);

      const satA = new THREE.Mesh(geoBeacon, matCyanCore);
      satA.position.set(-1.35, 0.72, 0.25);
      const satB = new THREE.Mesh(geoBeacon, matAmberSignal);
      satB.position.set(1.35, 0.92, -0.2);

      group.add(leftCluster, rightCluster, bridgeMesh, driftNode, satA, satB);
      kinetic.pulse = driftNode;
    } else {
      // Stage 04 — Stratified Cryptographic Evidence Dossier
      const plateHeights = [-0.42, -0.08, 0.26, 0.6];
      const stack = new THREE.Group();
      for (let i = 0; i < plateHeights.length; i++) {
        const plate = new THREE.Mesh(geoSlab, i === 3 ? matTitanium : matObsidian);
        const s = 1 - i * 0.1;
        plate.scale.set(s, 1, s);
        plate.position.y = plateHeights[i];
        plate.rotation.y = i * 0.14;
        plate.add(
          new THREE.LineSegments(
            geoSlabEdge,
            i === 3 ? matEdgeCyan : i === 2 ? matEdgeAmber : matEdgeMuted
          )
        );
        stack.add(plate);
      }

      const crest = new THREE.Mesh(geoLens, matCyanCore);
      crest.scale.setScalar(0.68);
      crest.position.set(0, 1.25, 0);

      const halo = new THREE.Mesh(geoIrisInner, matGlassRing);
      halo.rotation.x = Math.PI * 0.5;
      halo.position.set(0, 0.15, 0);

      const sealNode = new THREE.Mesh(geoBeacon, matAmberSignal);
      sealNode.position.set(0.92, 0.15, 0);
      halo.add(sealNode);

      group.add(stack, crest, halo);
      kinetic.spinner = halo;
      kinetic.pulse = crest;
    }

    if (kinetic.pulse) {
      kinetic.baseY = kinetic.pulse.position.y;
    }
    stageKineticRefs[idx] = kinetic;
    return group;
  }

  for (let i = 0; i < HOW_IT_WORKS_STAGES.length; i++) {
    const g = buildProceduralStage(i);
    g.visible = i === initialStageIdx;
    stageRoot.add(g);
    stageGroups.push(g);
  }

  // GLTFLoader integration via app/three/loaders.ts: upgrades stage when /models/step-N.glb is present
  const loadAbort = new AbortController();
  let disposed = false;

  const tryLoadGlbForStage = async (stageIdx: number) => {
    const meta = HOW_IT_WORKS_STAGES[stageIdx];
    const result = await loadLocalGlbWithFallback({
      modelPath: meta.modelUrl,
      targetSize: 2.6,
      groundY: -0.85,
      envMapIntensity: 1.05,
      signal: loadAbort.signal,
      createFallback: () => stageGroups[stageIdx],
    });

    if (disposed) {
      if (result.source === 'glb') {
        disposeThreeObjectTree(result.group);
      }
      return;
    }

    if (result.source === 'glb') {
      const oldGroup = stageGroups[stageIdx];
      result.group.visible = activeStage === stageIdx;
      stageRoot.add(result.group);
      stageGroups[stageIdx] = result.group;
      stageKineticRefs[stageIdx] = { pulse: result.group, baseY: result.group.position.y };
      if (oldGroup) {
        stageRoot.remove(oldGroup);
      }
    }
    options.onModelSourceChange?.(stageIdx, result.source);
  };

  for (let i = 0; i < HOW_IT_WORKS_STAGES.length; i++) {
    void tryLoadGlbForStage(i);
  }

  let activeStage = initialStageIdx;
  let pointerX = 0;
  let pointerY = 0;
  let elapsed = 0;
  let rafId = 0;
  const timer = new THREE.Timer();
  if (typeof document !== 'undefined') {
    timer.connect(document);
  }
  let isVisible = true;
  let isDocHidden = typeof document !== 'undefined' ? document.hidden : false;
  let reducedMotion =
    typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false;

  const setStage = (nextIndex: number) => {
    const bounded = Math.max(0, Math.min(HOW_IT_WORKS_STAGES.length - 1, nextIndex));
    if (bounded === activeStage) return;
    activeStage = bounded;
    for (let i = 0; i < stageGroups.length; i++) {
      stageGroups[i].visible = i === activeStage;
    }
    if (reducedMotion) {
      renderFrame(0);
    }
  };

  const renderFrame = (dt: number) => {
    if (disposed) return;
    if (!reducedMotion) {
      elapsed += dt;
    }

    const meta = HOW_IT_WORKS_STAGES[activeStage];
    _camTargetPos.set(
      meta.camPos[0] + pointerX * 0.55,
      meta.camPos[1] - pointerY * 0.32,
      meta.camPos[2]
    );
    _camTargetLook.set(meta.lookAt[0], meta.lookAt[1], meta.lookAt[2]);

    if (reducedMotion || dt === 0) {
      camera.position.copy(_camTargetPos);
      _camCurrentLook.copy(_camTargetLook);
    } else {
      camera.position.x = THREE.MathUtils.damp(camera.position.x, _camTargetPos.x, 5.4, dt);
      camera.position.y = THREE.MathUtils.damp(camera.position.y, _camTargetPos.y, 5.4, dt);
      camera.position.z = THREE.MathUtils.damp(camera.position.z, _camTargetPos.z, 5.4, dt);
      _camCurrentLook.x = THREE.MathUtils.damp(_camCurrentLook.x, _camTargetLook.x, 5.4, dt);
      _camCurrentLook.y = THREE.MathUtils.damp(_camCurrentLook.y, _camTargetLook.y, 5.4, dt);
      _camCurrentLook.z = THREE.MathUtils.damp(_camCurrentLook.z, _camTargetLook.z, 5.4, dt);
    }
    camera.lookAt(_camCurrentLook);

    if (!reducedMotion) {
      bgAtmosphereGroup.rotation.y = elapsed * 0.05 + pointerX * 0.04;
      bgAtmosphereGroup.rotation.x = pointerY * 0.025;
      meridianRingA.rotation.z = elapsed * 0.07;
      meridianRingB.rotation.z = -elapsed * 0.05;
    }

    const activeGroup = stageGroups[activeStage];
    if (activeGroup) {
      const targetRotY = (reducedMotion ? 0 : elapsed * 0.28) + pointerX * 0.24;
      const targetRotX = pointerY * 0.1;
      activeGroup.rotation.y =
        dt === 0 ? targetRotY : THREE.MathUtils.damp(activeGroup.rotation.y, targetRotY, 7, dt);
      activeGroup.rotation.x =
        dt === 0 ? targetRotX : THREE.MathUtils.damp(activeGroup.rotation.x, targetRotX, 7, dt);
    }

    const kin = stageKineticRefs[activeStage];
    if (kin?.spinner && !reducedMotion) {
      kin.spinner.rotation.y = -elapsed * 0.36;
      if (activeStage === 1) {
        kin.spinner.rotation.z = elapsed * 0.42;
      }
    }
    if (kin?.pulse && !reducedMotion && typeof kin.baseY === 'number') {
      kin.pulse.position.y = kin.baseY + Math.sin(elapsed * 2.1) * 0.055;
    }

    renderer.render(scene, camera);
  };

  renderFrame(0);

  const stopLoop = () => {
    if (rafId) {
      window.cancelAnimationFrame(rafId);
      rafId = 0;
    }
  };

  const shouldRun = () => !disposed && isVisible && !isDocHidden && !reducedMotion;

  const tick = (timestamp?: number) => {
    rafId = 0;
    if (!shouldRun()) return;
    timer.update(timestamp);
    const dt = Math.min(0.05, Math.max(0.001, timer.getDelta()));
    renderFrame(dt);
    if (shouldRun()) {
      rafId = window.requestAnimationFrame(tick);
    }
  };

  const startLoop = () => {
    if (!shouldRun() || rafId) return;
    timer.reset();
    rafId = window.requestAnimationFrame(tick);
  };

  let cachedRect: DOMRect | null = null;
  const onPointerMove = (e: PointerEvent) => {
    if (!cachedRect) cachedRect = mountEl.getBoundingClientRect();
    if (!cachedRect.width || !cachedRect.height) return;
    pointerX = ((e.clientX - cachedRect.left) / cachedRect.width - 0.5) * 2;
    pointerY = ((e.clientY - cachedRect.top) / cachedRect.height - 0.5) * 2;
    if (reducedMotion) renderFrame(0);
  };

  const onPointerLeave = () => {
    pointerX = 0;
    pointerY = 0;
    if (reducedMotion) renderFrame(0);
  };

  const invalidateRect = () => {
    cachedRect = null;
  };

  mountEl.addEventListener('pointermove', onPointerMove, { passive: true });
  mountEl.addEventListener('pointerleave', onPointerLeave, { passive: true });
  window.addEventListener('scroll', invalidateRect, { passive: true });

  const resizeObserver = new ResizeObserver((entries) => {
    invalidateRect();
    for (const entry of entries) {
      width = Math.max(280, Math.floor(entry.contentRect.width));
      height = Math.max(240, Math.floor(entry.contentRect.height));
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
      renderer.setPixelRatio(getDpr());
      renderer.setSize(width, height, false);
      renderFrame(0);
    }
  });
  resizeObserver.observe(mountEl);

  const intersectionObserver = new IntersectionObserver(
    (entries) => {
      const next = entries[0]?.isIntersecting ?? true;
      if (next === isVisible) return;
      isVisible = next;
      if (isVisible) startLoop();
      else stopLoop();
    },
    { threshold: 0.02 }
  );
  intersectionObserver.observe(mountEl);

  const onVisibilityChange = () => {
    isDocHidden = document.hidden;
    if (isDocHidden) stopLoop();
    else startLoop();
  };
  document.addEventListener('visibilitychange', onVisibilityChange);

  const motionMq = window.matchMedia?.('(prefers-reduced-motion: reduce)') ?? null;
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

  disposal.registerSceneTarget({
    scene,
    renderer,
    textures: glowDotTex ? [envTex, glowDotTex] : [envTex],
    geometries: [gridRing],
    mountEl,
    loseContextOnDispose: true,
  });

  startLoop();

  return {
    setStage,
    dispose() {
      disposed = true;
      loadAbort.abort();
      stopLoop();
      timer.disconnect();
      timer.dispose();
      resizeObserver.disconnect();
      intersectionObserver.disconnect();
      motionMq?.removeEventListener('change', onMotionChange);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('scroll', invalidateRect);
      mountEl.removeEventListener('pointermove', onPointerMove);
      mountEl.removeEventListener('pointerleave', onPointerLeave);
      disposal.disposeAll();
    },
  };
}
