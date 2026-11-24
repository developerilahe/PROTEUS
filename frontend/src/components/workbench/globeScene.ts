import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { geoContains, geoEquirectangular, geoGraticule10, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import type { Geometry } from 'geojson';
import type { GeometryCollection, Topology } from 'topojson-specification';
import worldAtlas from 'world-atlas/countries-50m.json';
import type { GeoPointDto } from '../../types/proteus-api.ts';

export interface GlobeSceneCallbacks {
  onSelectCountry: (country: GeoPointDto) => void;
  onHoverCountry: (country: GeoPointDto | null) => void;
  onCameraFocusChange?: (isZoomed: boolean) => void;
  onError?: () => void;
}

export interface GlobeSceneHandle {
  setGeoData: (geo: GeoPointDto[]) => void;
  setSelectedCode: (code: string | null) => void;
  setHoveredCode: (code: string | null) => void;
  focusCountry: (country: GeoPointDto | null, animate?: boolean) => void;
  resetOverview: (animate?: boolean) => void;
  dispose: () => void;
}

interface CountryFeatureProps extends Record<string, unknown> {
  name?: string;
}

const ISO2_TO_NUMERIC: Record<string, string> = {
  AE: '784',
  AR: '032',
  AT: '040',
  AU: '036',
  AZ: '031',
  BE: '056',
  BG: '100',
  BR: '076',
  BY: '112',
  CA: '124',
  CH: '756',
  CL: '152',
  CN: '156',
  CO: '170',
  CZ: '203',
  DE: '276',
  DK: '208',
  EE: '233',
  EG: '818',
  ES: '724',
  FI: '246',
  FR: '250',
  GB: '826',
  GE: '268',
  GR: '300',
  HK: '344',
  HR: '191',
  HU: '348',
  ID: '360',
  IE: '372',
  IL: '376',
  IN: '356',
  IR: '364',
  IS: '352',
  IT: '380',
  JP: '392',
  KR: '410',
  KZ: '398',
  LT: '440',
  LU: '442',
  LV: '428',
  MA: '504',
  MD: '498',
  MX: '484',
  MY: '458',
  NG: '566',
  NL: '528',
  NO: '578',
  NZ: '554',
  PA: '591',
  PH: '608',
  PK: '586',
  PL: '616',
  PT: '620',
  QA: '634',
  RO: '642',
  RS: '688',
  RU: '643',
  SA: '682',
  SC: '690',
  SE: '752',
  SG: '702',
  SK: '703',
  TH: '764',
  TR: '792',
  TW: '158',
  UA: '804',
  US: '840',
  UZ: '860',
  VN: '704',
  ZA: '710',
};

const GLOBE_RADIUS = 1.0;
const OVERVIEW_DISTANCE = 3.28;
const FOCUSED_DISTANCE = 2.38;
const OVERVIEW_LON = -22;
const OVERVIEW_LAT = 26;
const TEX_WIDTH = 2048;
const TEX_HEIGHT = 1024;
const MAP_WIDTH = 1024;
const MAP_HEIGHT = 512;

// Pre-allocated scratch math helpers (zero per-frame allocations inside tick)
const _vA = new THREE.Vector3();
const _vB = new THREE.Vector3();
const _vMid = new THREE.Vector3();
const _vUp = new THREE.Vector3(0, 1, 0);
const _vDir = new THREE.Vector3();
const _vAxis = new THREE.Vector3();
const _vCamDir = new THREE.Vector3();
const _vMarkerPos = new THREE.Vector3();
const _quat = new THREE.Quaternion();
const _flyTargetDir = new THREE.Vector3();
const _flyTargetPos = new THREE.Vector3();
const _pointerNdc = new THREE.Vector2();
const _raycaster = new THREE.Raycaster();
const _markerRaycaster = new THREE.Raycaster();
_markerRaycaster.layers.set(1);

export function coordsToLonLat(coords: [number, number]): [number, number] {
  const lon = coords[0] * 360 - 180;
  const lat = 90 - coords[1] * 180;
  return [lon, lat];
}

function lonLatToVector3(
  lon: number,
  lat: number,
  radius: number,
  out: THREE.Vector3
): THREE.Vector3 {
  const latRad = THREE.MathUtils.degToRad(lat);
  const lonRad = THREE.MathUtils.degToRad(lon);
  const cosLat = Math.cos(latRad);
  out.set(
    radius * cosLat * Math.cos(lonRad),
    radius * Math.sin(latRad),
    -radius * cosLat * Math.sin(lonRad)
  );
  return out;
}

function vector3ToLonLat(vec: THREE.Vector3): [number, number] {
  const len = vec.length();
  if (len < 1e-6) return [0, 0];
  const lat = THREE.MathUtils.radToDeg(
    Math.asin(THREE.MathUtils.clamp(vec.y / len, -1, 1))
  );
  const lon = THREE.MathUtils.radToDeg(Math.atan2(-vec.z, vec.x));
  return [lon, lat];
}

function detectSoftwareWebGL(): boolean {
  try {
    const probe = document.createElement('canvas');
    const gl = probe.getContext('webgl2') || probe.getContext('webgl');
    if (!gl) return true;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param) ?? '');
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
}

function beaconColorHex(geo: GeoPointDto): number {
  if (geo.threats > 1) return 0xf87171;
  return 0x38bdf8;
}

function pseudoNoise(x: number, y: number): number {
  const n = Math.sin(x * 12.9898 + y * 78.233) * 43758.5453;
  return n - Math.floor(n);
}

interface MarkerRecord {
  geo: GeoPointDto;
  group: THREE.Group;
  hitMesh: THREE.Mesh;
  reticleMesh: THREE.Mesh;
  pulseMesh: THREE.Mesh;
  needleMesh: THREE.Mesh;
  coreMesh: THREE.Mesh;
  reticleMat: THREE.MeshBasicMaterial;
  pulseMat: THREE.MeshBasicMaterial;
  needleMat: THREE.MeshBasicMaterial;
  coreMat: THREE.MeshStandardMaterial;
  accentHex: number;
  baseEmissive: number;
  phaseOffset: number;
}

export function createThreatGlobe(
  container: HTMLElement,
  initialGeo: GeoPointDto[],
  callbacks: GlobeSceneCallbacks
): GlobeSceneHandle {
  const isSoftwareGl = detectSoftwareWebGL();
  let reducedMotion =
    typeof window !== 'undefined' &&
    Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);

  let width = Math.max(320, container.clientWidth || 720);
  let height = Math.max(360, container.clientHeight || 520);

  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      alpha: true,
      powerPreference: 'high-performance',
    });
  } catch {
    callbacks.onError?.();
    return {
      setGeoData: () => {},
      setSelectedCode: () => {},
      setHoveredCode: () => {},
      focusCountry: () => {},
      resetOverview: () => {},
      dispose: () => {},
    };
  }

  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.1;
  renderer.setPixelRatio(
    isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 1.5)
  );
  renderer.setSize(width, height);
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  renderer.domElement.style.display = 'block';
  renderer.domElement.style.touchAction = 'none';
  container.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  const pmrem = new THREE.PMREMGenerator(renderer);
  const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environment = envTex;
  pmrem.dispose();

  const camera = new THREE.PerspectiveCamera(39, width / height, 0.1, 40);
  lonLatToVector3(OVERVIEW_LON, OVERVIEW_LAT, OVERVIEW_DISTANCE, camera.position);
  camera.lookAt(0, 0, 0);

  const controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = !isSoftwareGl;
  controls.dampingFactor = 0.065;
  controls.enablePan = false;
  controls.rotateSpeed = 0.62;
  controls.zoomSpeed = 0.72;
  controls.minDistance = 1.68;
  controls.maxDistance = 4.8;
  controls.minPolarAngle = 0.25;
  controls.maxPolarAngle = Math.PI - 0.25;

  // 3-point lighting rig (warm key + cool hemisphere + sky-cyan grazing rim)
  const hemiLight = new THREE.HemisphereLight(0x88d4fc, 0x05080f, 0.95);
  scene.add(hemiLight);

  const keyLight = new THREE.DirectionalLight(0xfff1de, 2.05);
  keyLight.position.set(4.6, 3.4, 4.0);
  scene.add(keyLight);

  const rimLight = new THREE.DirectionalLight(0x38bdf8, 1.55);
  rimLight.position.set(-4.4, -1.5, -3.8);
  scene.add(rimLight);

  // World Atlas 50m topology (crisp coastlines including Singapore, Hong Kong, etc.)
  const topology = worldAtlas as unknown as Topology<{
    countries: GeometryCollection<CountryFeatureProps>;
  }>;
  const landCollection = feature(topology, topology.objects.countries);
  const countryFeatures = landCollection.features.filter(
    (f) => String(f.id ?? '') !== '010'
  );

  // 1) Cohesive dark-obsidian Earth albedo map (zero colored country fills, zero yellow dots)
  const texCanvas = document.createElement('canvas');
  texCanvas.width = TEX_WIDTH;
  texCanvas.height = TEX_HEIGHT;
  const texCtx = texCanvas.getContext('2d');

  if (texCtx) {
    const oceanGrad = texCtx.createLinearGradient(0, 0, 0, TEX_HEIGHT);
    oceanGrad.addColorStop(0, '#04070d');
    oceanGrad.addColorStop(0.5, '#070d18');
    oceanGrad.addColorStop(1, '#04070d');
    texCtx.fillStyle = oceanGrad;
    texCtx.fillRect(0, 0, TEX_WIDTH, TEX_HEIGHT);

    const equirectAlbedo = geoEquirectangular()
      .scale(TEX_WIDTH / (2 * Math.PI))
      .translate([TEX_WIDTH / 2, TEX_HEIGHT / 2]);
    const albedoPath = geoPath(equirectAlbedo, texCtx);

    texCtx.beginPath();
    albedoPath(geoGraticule10());
    texCtx.strokeStyle = 'rgba(148, 163, 184, 0.045)';
    texCtx.lineWidth = 0.7;
    texCtx.stroke();

    for (const feat of countryFeatures) {
      texCtx.beginPath();
      albedoPath(feat as GeoJSON.Feature<Geometry, CountryFeatureProps>);
      texCtx.fillStyle = '#121926';
      texCtx.fill();
      texCtx.strokeStyle = 'rgba(148, 163, 184, 0.2)';
      texCtx.lineWidth = 0.65;
      texCtx.stroke();
    }
    albedoPath.context(null);
  }

  const globeTexture = new THREE.CanvasTexture(texCanvas);
  globeTexture.colorSpace = THREE.SRGBColorSpace;
  globeTexture.anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy());

  // 2) Landmass elevation bumpMap + ocean specular sheen roughnessMap (procedural, zero 404)
  const bumpCanvas = document.createElement('canvas');
  bumpCanvas.width = MAP_WIDTH;
  bumpCanvas.height = MAP_HEIGHT;
  const bumpCtx = bumpCanvas.getContext('2d');

  const roughCanvas = document.createElement('canvas');
  roughCanvas.width = MAP_WIDTH;
  roughCanvas.height = MAP_HEIGHT;
  const roughCtx = roughCanvas.getContext('2d');

  if (bumpCtx && roughCtx) {
    const equirectMap = geoEquirectangular()
      .scale(MAP_WIDTH / (2 * Math.PI))
      .translate([MAP_WIDTH / 2, MAP_HEIGHT / 2]);

    // Ocean base: flat zero elevation, fine specular sheen (low roughness value)
    bumpCtx.fillStyle = '#080808';
    bumpCtx.fillRect(0, 0, MAP_WIDTH, MAP_HEIGHT);

    roughCtx.fillStyle = '#565656';
    roughCtx.fillRect(0, 0, MAP_WIDTH, MAP_HEIGHT);

    // Landmass continental shelf & matte roughness
    const bumpPath = geoPath(equirectMap, bumpCtx);
    const roughPath = geoPath(equirectMap, roughCtx);

    for (const feat of countryFeatures) {
      const geom = feat as GeoJSON.Feature<Geometry, CountryFeatureProps>;
      bumpCtx.beginPath();
      bumpPath(geom);
      bumpCtx.fillStyle = '#888888';
      bumpCtx.fill();
      bumpCtx.strokeStyle = '#505050';
      bumpCtx.lineWidth = 1.2;
      bumpCtx.stroke();

      roughCtx.beginPath();
      roughPath(geom);
      roughCtx.fillStyle = '#dedede';
      roughCtx.fill();
    }

    // Add fine deterministic topographic grain inside landmass pixels only
    const bumpImg = bumpCtx.getImageData(0, 0, MAP_WIDTH, MAP_HEIGHT);
    const data = bumpImg.data;
    for (let py = 0; py < MAP_HEIGHT; py++) {
      for (let px = 0; px < MAP_WIDTH; px++) {
        const idx = (py * MAP_WIDTH + px) * 4;
        const base = data[idx];
        if (base > 40) {
          const coarse = pseudoNoise(Math.floor(px / 5), Math.floor(py / 5));
          const mid = pseudoNoise(Math.floor(px / 2), Math.floor(py / 2));
          const fine = pseudoNoise(px, py);
          const ridge = Math.min(255, Math.max(70, Math.round(base + coarse * 58 + mid * 28 + fine * 14)));
          data[idx] = ridge;
          data[idx + 1] = ridge;
          data[idx + 2] = ridge;
        }
      }
    }
    bumpCtx.putImageData(bumpImg, 0, 0);
    bumpPath.context(null);
    roughPath.context(null);
  }

  const bumpTexture = new THREE.CanvasTexture(bumpCanvas);
  bumpTexture.colorSpace = THREE.NoColorSpace;
  bumpTexture.anisotropy = Math.min(4, renderer.capabilities.getMaxAnisotropy());

  const roughTexture = new THREE.CanvasTexture(roughCanvas);
  roughTexture.colorSpace = THREE.NoColorSpace;
  roughTexture.anisotropy = Math.min(4, renderer.capabilities.getMaxAnisotropy());

  // Core Globe + Delicate Atmosphere + Hairline Orbital Ring
  const globeRoot = new THREE.Group();
  scene.add(globeRoot);

  const sphereGeo = new THREE.SphereGeometry(GLOBE_RADIUS, 72, 54);
  const sphereMat = new THREE.MeshPhysicalMaterial({
    map: globeTexture,
    bumpMap: bumpTexture,
    bumpScale: 0.02,
    roughnessMap: roughTexture,
    roughness: 0.94,
    metalness: 0.12,
    clearcoat: 0.16,
    clearcoatRoughness: 0.42,
    envMapIntensity: 0.72,
  });
  const sphereMesh = new THREE.Mesh(sphereGeo, sphereMat);
  globeRoot.add(sphereMesh);

  // Delicate sky-cyan Fresnel atmospheric limb glow
  const atmoGeo = new THREE.SphereGeometry(GLOBE_RADIUS * 1.048, 48, 36);
  const atmoMat = new THREE.ShaderMaterial({
    vertexShader: `
      varying vec3 vNormal;
      varying vec3 vViewPos;
      void main() {
        vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
        vNormal = normalize(normalMatrix * normal);
        vViewPos = -mvPos.xyz;
        gl_Position = projectionMatrix * mvPos;
      }
    `,
    fragmentShader: `
      varying vec3 vNormal;
      varying vec3 vViewPos;
      void main() {
        vec3 viewDir = normalize(vViewPos);
        float rim = clamp(0.62 - dot(vNormal, -viewDir), 0.0, 1.0);
        float glow = pow(rim, 3.6) * 0.34;
        gl_FragColor = vec4(0.22, 0.74, 0.97, glow);
      }
    `,
    side: THREE.BackSide,
    blending: THREE.AdditiveBlending,
    transparent: true,
    depthWrite: false,
  });
  const atmoMesh = new THREE.Mesh(atmoGeo, atmoMat);
  globeRoot.add(atmoMesh);

  // Single delicate orbital hairline ring
  const ring1Geo = new THREE.RingGeometry(GLOBE_RADIUS * 1.28, GLOBE_RADIUS * 1.282, 128);
  const ring1Mat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.075,
    side: THREE.DoubleSide,
    depthWrite: false,
  });
  const ring1 = new THREE.Mesh(ring1Geo, ring1Mat);
  ring1.rotation.x = Math.PI * 0.44;
  ring1.rotation.y = 0.2;
  globeRoot.add(ring1);

  // Subtle distant starfield (InstancedMesh)
  const starCount = 110;
  const starGeo = new THREE.OctahedronGeometry(0.011, 0);
  const starMat = new THREE.MeshBasicMaterial({
    color: 0x94a3b8,
    transparent: true,
    opacity: 0.32,
  });
  const starField = new THREE.InstancedMesh(starGeo, starMat, starCount);
  const dummyObj = new THREE.Object3D();
  for (let i = 0; i < starCount; i++) {
    const t = (i + 0.5) / starCount;
    const phi = i * 2.399963229728653;
    const y = 1 - 2 * t;
    const radAtY = Math.sqrt(Math.max(0, 1 - y * y));
    const r = 7.8 + (i % 5) * 1.05;
    dummyObj.position.set(Math.cos(phi) * radAtY * r, y * r, Math.sin(phi) * radAtY * r);
    const s = 0.4 + (i % 4) * 0.2;
    dummyObj.scale.setScalar(s);
    dummyObj.updateMatrix();
    starField.setMatrixAt(i, dummyObj.matrix);
  }
  starField.instanceMatrix.needsUpdate = true;
  starField.computeBoundingSphere();
  scene.add(starField);

  // Dynamic micro-beacon + trajectory arc groups
  const markersGroup = new THREE.Group();
  const arcsGroup = new THREE.Group();
  globeRoot.add(markersGroup);
  globeRoot.add(arcsGroup);

  let currentGeo: GeoPointDto[] = [...initialGeo];
  let selectedCode: string | null = null;
  let hoveredCode: string | null = null;
  let geoByNumericId = new Map<string, GeoPointDto>();
  let markerRecords: MarkerRecord[] = [];
  let hitMeshes: THREE.Object3D[] = [];

  // Minimal razor-thin micro-beacon shared geometries (zero yellow diamonds/rings)
  const hitSphereGeo = new THREE.SphereGeometry(0.034, 12, 10);
  const hitSphereMat = new THREE.MeshBasicMaterial({ visible: false });
  const reticleGeo = new THREE.RingGeometry(0.0085, 0.0102, 32);
  const pulseGeo = new THREE.RingGeometry(0.0095, 0.0112, 32);
  const needleGeo = new THREE.CylinderGeometry(0.00075, 0.00095, 1, 8);
  const coreGeo = new THREE.SphereGeometry(0.0046, 14, 10);

  const arcResources: Array<{ geo: THREE.BufferGeometry; mat: THREE.Material }> = [];

  function clearMarkersAndArcs() {
    for (const rec of markerRecords) {
      markersGroup.remove(rec.group);
      rec.reticleMat.dispose();
      rec.pulseMat.dispose();
      rec.needleMat.dispose();
      rec.coreMat.dispose();
    }
    markerRecords = [];
    hitMeshes = [];

    for (const arc of arcResources) {
      arc.geo.dispose();
      arc.mat.dispose();
    }
    arcResources.length = 0;
    while (arcsGroup.children.length > 0) {
      arcsGroup.remove(arcsGroup.children[0]);
    }
  }

  function rebuildMarkersAndArcs() {
    clearMarkersAndArcs();

    geoByNumericId = new Map<string, GeoPointDto>();
    const sorted = [...currentGeo].sort((a, b) => {
      if (b.threats !== a.threats) return b.threats - a.threats;
      return b.count - a.count;
    });

    sorted.forEach((g, idx) => {
      const numeric = ISO2_TO_NUMERIC[g.code.toUpperCase()];
      if (numeric) geoByNumericId.set(numeric, g);

      const [lon, lat] = coordsToLonLat(g.coords);
      const group = new THREE.Group();
      lonLatToVector3(lon, lat, GLOBE_RADIUS + 0.002, _vA);
      group.position.copy(_vA);

      _vDir.copy(_vA).normalize();
      _quat.setFromUnitVectors(_vUp, _vDir);
      group.quaternion.copy(_quat);

      const accentHex = beaconColorHex(g);
      const needleHeight = 0.02 + Math.min(0.014, Math.sqrt(Math.max(1, g.count)) * 0.007);

      const reticleMat = new THREE.MeshBasicMaterial({
        color: accentHex,
        transparent: true,
        opacity: 0.65,
        side: THREE.DoubleSide,
        depthWrite: false,
      });
      const reticleMesh = new THREE.Mesh(reticleGeo, reticleMat);
      reticleMesh.rotation.x = -Math.PI / 2;
      group.add(reticleMesh);

      const pulseMat = new THREE.MeshBasicMaterial({
        color: accentHex,
        transparent: true,
        opacity: 0.0,
        side: THREE.DoubleSide,
        depthWrite: false,
      });
      const pulseMesh = new THREE.Mesh(pulseGeo, pulseMat);
      pulseMesh.rotation.x = -Math.PI / 2;
      group.add(pulseMesh);

      const needleMat = new THREE.MeshBasicMaterial({
        color: accentHex,
        transparent: true,
        opacity: 0.72,
      });
      const needleMesh = new THREE.Mesh(needleGeo, needleMat);
      needleMesh.scale.set(1, needleHeight, 1);
      needleMesh.position.y = needleHeight * 0.5;
      group.add(needleMesh);

      const baseEmissive = g.threats > 0 ? 0.95 : 0.7;
      const coreMat = new THREE.MeshStandardMaterial({
        color: accentHex,
        emissive: accentHex,
        emissiveIntensity: baseEmissive,
        roughness: 0.2,
        metalness: 0.25,
      });
      const coreMesh = new THREE.Mesh(coreGeo, coreMat);
      coreMesh.position.y = needleHeight + 0.003;
      group.add(coreMesh);

      const hitMesh = new THREE.Mesh(hitSphereGeo, hitSphereMat);
      hitMesh.position.y = needleHeight * 0.65;
      hitMesh.layers.set(1);
      hitMesh.userData.geo = g;
      group.add(hitMesh);

      markersGroup.add(group);
      hitMeshes.push(hitMesh);

      markerRecords.push({
        geo: g,
        group,
        hitMesh,
        reticleMesh,
        pulseMesh,
        needleMesh,
        coreMesh,
        reticleMat,
        pulseMat,
        needleMat,
        coreMat,
        accentHex,
        baseEmissive,
        phaseOffset: (idx * 0.27) % 1,
      });
    });

    // Crisp razor-thin geodesic trajectory arcs from primary hub to active targets
    const activeNodes = sorted.filter((g) => g.threats > 0);
    if (activeNodes.length >= 2) {
      const hub = activeNodes[0];
      const [hLon, hLat] = coordsToLonLat(hub.coords);
      lonLatToVector3(hLon, hLat, GLOBE_RADIUS + 0.004, _vA);

      for (let i = 1; i < Math.min(activeNodes.length, 8); i++) {
        const target = activeNodes[i];
        const [tLon, tLat] = coordsToLonLat(target.coords);
        lonLatToVector3(tLon, tLat, GLOBE_RADIUS + 0.004, _vB);

        const chord = _vA.distanceTo(_vB);
        const arcLift = Math.min(0.36, Math.max(0.11, chord * 0.23));
        _vMid
          .copy(_vA)
          .add(_vB)
          .multiplyScalar(0.5)
          .normalize()
          .multiplyScalar(GLOBE_RADIUS + arcLift);

        const curve = new THREE.QuadraticBezierCurve3(
          _vA.clone(),
          _vMid.clone(),
          _vB.clone()
        );
        const tubeGeo = new THREE.TubeGeometry(curve, 44, 0.0014, 6, false);
        const tubeMat = new THREE.MeshBasicMaterial({
          color: 0x38bdf8,
          transparent: true,
          opacity: 0.24,
          depthWrite: false,
        });
        const arcMesh = new THREE.Mesh(tubeGeo, tubeMat);
        arcMesh.userData.endpoints = [hub.code, target.code];
        arcsGroup.add(arcMesh);
        arcResources.push({ geo: tubeGeo, mat: tubeMat });
      }
    }

    syncMarkerStyles();
  }

  function syncMarkerStyles() {
    for (const rec of markerRecords) {
      const isSel = selectedCode === rec.geo.code;
      const isHov = hoveredCode === rec.geo.code;

      const colorHex = isSel ? 0x7dd3fc : isHov ? 0xbae6fd : rec.accentHex;
      rec.baseEmissive = isSel ? 1.25 : isHov ? 1.05 : rec.geo.threats > 0 ? 0.9 : 0.68;

      rec.coreMat.color.setHex(colorHex);
      rec.coreMat.emissive.setHex(colorHex);
      rec.coreMat.emissiveIntensity = rec.baseEmissive;

      rec.reticleMat.color.setHex(colorHex);
      rec.reticleMat.opacity = isSel ? 0.92 : isHov ? 0.8 : 0.56;

      rec.pulseMat.color.setHex(colorHex);

      rec.needleMat.color.setHex(colorHex);
      rec.needleMat.opacity = isSel ? 0.92 : isHov ? 0.82 : 0.62;

      rec.coreMesh.scale.setScalar(isSel ? 1.28 : isHov ? 1.15 : 1.0);
      rec.reticleMesh.scale.setScalar(isSel ? 1.4 : isHov ? 1.2 : 1.0);

      if (reducedMotion) {
        const isActive = rec.geo.threats > 0 || isSel || isHov;
        rec.pulseMesh.scale.setScalar(isSel ? 1.7 : 1.35);
        rec.pulseMat.opacity = isActive ? (isSel ? 0.42 : 0.22) : 0;
      }
    }

    for (const child of arcsGroup.children) {
      const mesh = child as THREE.Mesh;
      const mat = mesh.material as THREE.MeshBasicMaterial;
      const endpoints = mesh.userData.endpoints as [string, string] | undefined;
      const focused =
        Boolean(selectedCode && endpoints && endpoints.includes(selectedCode)) ||
        Boolean(hoveredCode && endpoints && endpoints.includes(hoveredCode));
      mat.color.setHex(focused ? 0x7dd3fc : 0x38bdf8);
      mat.opacity = focused ? 0.56 : 0.22;
    }
  }

  // Camera flight, idle rotation & node pulse state
  let isFlying = false;
  let _flyTargetDist = OVERVIEW_DISTANCE;
  let isZoomedIn = false;
  let isUserInteracting = false;
  let isPaused = typeof document !== 'undefined' && document.hidden;
  let isVisible = true;
  let frameId = 0;
  let renderBusy = false;
  let renderDirty = false;
  let disposed = false;
  let pulseElapsed = 0;

  function setFlyTarget(
    lon: number,
    lat: number,
    dist: number,
    animate: boolean,
    zoomed: boolean
  ) {
    lonLatToVector3(lon, lat, 1, _flyTargetDir).normalize();
    _flyTargetDist = dist;
    _flyTargetPos.copy(_flyTargetDir).multiplyScalar(dist);
    isZoomedIn = zoomed;
    callbacks.onCameraFocusChange?.(zoomed);

    const prevDamp = controls.enableDamping;
    controls.enableDamping = false;
    controls.target.set(0, 0, 0);
    controls.update();
    controls.enableDamping = prevDamp;

    if (!animate || reducedMotion || isSoftwareGl) {
      camera.position.copy(_flyTargetPos);
      camera.lookAt(0, 0, 0);
      controls.target.set(0, 0, 0);
      controls.update();
      isFlying = false;
      requestRender();
    } else {
      isFlying = true;
      ensureLoop();
    }
  }

  function focusCountry(country: GeoPointDto | null, animate = true) {
    selectedCode = country ? country.code : null;
    syncMarkerStyles();

    if (!country) {
      setFlyTarget(OVERVIEW_LON, OVERVIEW_LAT, OVERVIEW_DISTANCE, animate, false);
      return;
    }
    const [lon, lat] = coordsToLonLat(country.coords);
    setFlyTarget(lon, lat, FOCUSED_DISTANCE, animate, true);
  }

  function resetOverview(animate = true) {
    selectedCode = null;
    syncMarkerStyles();
    setFlyTarget(OVERVIEW_LON, OVERVIEW_LAT, OVERVIEW_DISTANCE, animate, false);
  }

  const onControlsStart = () => {
    isFlying = false;
    isUserInteracting = true;
  };
  const onControlsEnd = () => {
    isUserInteracting = false;
    requestRender();
  };
  const onControlsChange = () => {
    requestRender();
  };
  controls.addEventListener('start', onControlsStart);
  controls.addEventListener('end', onControlsEnd);
  controls.addEventListener('change', onControlsChange);

  // Pointer picking & hover (strictly front-hemisphere only, zero back-of-globe pass-through)
  let pointerDownX = 0;
  let pointerDownY = 0;
  let lastHoverCheck = 0;

  function updatePointer(e: PointerEvent) {
    const rect = renderer.domElement.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return false;
    _pointerNdc.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    _pointerNdc.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    return true;
  }

  function pickGeoAtPointer(): GeoPointDto | null {
    _raycaster.setFromCamera(_pointerNdc, camera);
    const sphereHits = _raycaster.intersectObject(sphereMesh, false);
    const sphereDist = sphereHits.length > 0 ? sphereHits[0].distance : Infinity;

    if (hitMeshes.length > 0) {
      _markerRaycaster.setFromCamera(_pointerNdc, camera);
      const hits = _markerRaycaster.intersectObjects(hitMeshes, false);
      _vCamDir.copy(camera.position).normalize();

      for (const hit of hits) {
        const hitGeo = hit.object.userData.geo as GeoPointDto | undefined;
        if (!hitGeo) continue;
        if (hit.distance > sphereDist + 0.045) continue;
        _vMarkerPos.setFromMatrixPosition(hit.object.matrixWorld).normalize();
        if (_vMarkerPos.dot(_vCamDir) <= 0.14) continue;
        return hitGeo;
      }
    }

    if (sphereHits.length > 0) {
      const pt = sphereHits[0].point;
      const lonLat = vector3ToLonLat(pt);
      for (const feat of countryFeatures) {
        const matched = geoByNumericId.get(String(feat.id ?? ''));
        if (!matched) continue;
        if (geoContains(feat as GeoJSON.Feature<Geometry, CountryFeatureProps>, lonLat)) {
          return matched;
        }
      }

      let closest: GeoPointDto | null = null;
      let bestChord = 0.085;
      for (const rec of markerRecords) {
        const [mLon, mLat] = coordsToLonLat(rec.geo.coords);
        lonLatToVector3(mLon, mLat, GLOBE_RADIUS, _vA);
        const d = pt.distanceTo(_vA);
        if (d < bestChord) {
          bestChord = d;
          closest = rec.geo;
        }
      }
      if (closest) return closest;
    }

    return null;
  }

  const onPointerMove = (e: PointerEvent) => {
    const now = performance.now();
    if (now - lastHoverCheck < 45) return;
    lastHoverCheck = now;

    if (!updatePointer(e)) return;
    const hit = pickGeoAtPointer();
    const nextHover = hit ? hit.code : null;
    renderer.domElement.style.cursor = hit ? 'pointer' : 'grab';

    if (nextHover !== hoveredCode) {
      hoveredCode = nextHover;
      syncMarkerStyles();
      callbacks.onHoverCountry(hit);
      requestRender();
    }
  };

  const onPointerLeave = () => {
    renderer.domElement.style.cursor = 'grab';
    if (hoveredCode !== null) {
      hoveredCode = null;
      syncMarkerStyles();
      callbacks.onHoverCountry(null);
      requestRender();
    }
  };

  const onPointerDown = (e: PointerEvent) => {
    pointerDownX = e.clientX;
    pointerDownY = e.clientY;
    renderer.domElement.style.cursor = 'grabbing';
  };

  const onPointerUp = (e: PointerEvent) => {
    renderer.domElement.style.cursor = hoveredCode ? 'pointer' : 'grab';
    const moved = Math.hypot(e.clientX - pointerDownX, e.clientY - pointerDownY);
    if (moved > 6) return;

    if (!updatePointer(e)) return;
    const hit = pickGeoAtPointer();
    if (hit) {
      callbacks.onSelectCountry(hit);
    }
  };

  renderer.domElement.addEventListener('pointermove', onPointerMove);
  renderer.domElement.addEventListener('pointerleave', onPointerLeave);
  renderer.domElement.addEventListener('pointerdown', onPointerDown);
  renderer.domElement.addEventListener('pointerup', onPointerUp);

  const onContextLost = (e: Event) => {
    e.preventDefault();
    isPaused = true;
    cancelScheduledFrame();
  };
  const onContextRestored = () => {
    isPaused = document.hidden;
    requestRender();
  };
  renderer.domElement.addEventListener('webglcontextlost', onContextLost);
  renderer.domElement.addEventListener('webglcontextrestored', onContextRestored);

  // Listen dynamically to prefers-reduced-motion changes
  const motionMq =
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)')
      : null;
  const onMotionChange = (e: MediaQueryListEvent) => {
    reducedMotion = e.matches;
    syncMarkerStyles();
    if (reducedMotion) {
      cancelScheduledFrame();
    }
    requestRender();
  };
  motionMq?.addEventListener('change', onMotionChange);

  let lastFrameTime = performance.now();

  function cancelScheduledFrame() {
    if (frameId) {
      cancelAnimationFrame(frameId);
      window.clearTimeout(frameId);
      frameId = 0;
    }
  }

  function afterDraw(cb: () => void) {
    const gl = renderer.getContext() as WebGL2RenderingContext;
    if (typeof gl.fenceSync === 'function') {
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) {
          if (sync) gl.deleteSync(sync);
          return;
        }
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    } else {
      frameId = window.setTimeout(cb, 80);
    }
  }

  function stepScene(dt: number) {
    if (!reducedMotion) {
      pulseElapsed += dt;
      // Smooth pulse effect on active threat nodes (zero allocations)
      for (let i = 0; i < markerRecords.length; i++) {
        const rec = markerRecords[i];
        const isSel = selectedCode === rec.geo.code;
        const isHov = hoveredCode === rec.geo.code;
        const isActive = rec.geo.threats > 0 || isSel || isHov;

        if (isActive) {
          const phase = (pulseElapsed * 0.52 + rec.phaseOffset) % 1;
          const ease = 1 - Math.pow(1 - phase, 2.2);
          const scale = (isSel ? 1.25 : 1.0) * (1.0 + ease * 2.05);
          rec.pulseMesh.scale.setScalar(scale);
          rec.pulseMat.opacity = (1 - ease) * (isSel ? 0.85 : isHov ? 0.72 : 0.58);
          rec.coreMat.emissiveIntensity =
            rec.baseEmissive + Math.sin(pulseElapsed * 2.6 + rec.phaseOffset * 6.28318) * 0.22;
        } else {
          rec.pulseMat.opacity = 0;
        }
      }
    }

    if (isFlying) {
      // Spherical SLERP orbit around (0,0,0) so camera never cuts through globe interior
      const curDist = camera.position.length() || OVERVIEW_DISTANCE;
      _vDir.copy(camera.position).normalize();
      const theta = _vDir.angleTo(_flyTargetDir);
      const t = 1 - Math.exp(-6.2 * dt);

      if (theta > 1e-4) {
        _vAxis.crossVectors(_vDir, _flyTargetDir);
        if (_vAxis.lengthSq() < 1e-8) {
          _vAxis.set(0, 1, 0).cross(_vDir);
          if (_vAxis.lengthSq() < 1e-8) {
            _vAxis.set(1, 0, 0).cross(_vDir);
          }
        }
        _vAxis.normalize();
        _quat.setFromAxisAngle(_vAxis, theta * t);
        _vDir.applyQuaternion(_quat).normalize();
      }

      const nextDist = THREE.MathUtils.lerp(curDist, _flyTargetDist, t);
      camera.position.copy(_vDir).multiplyScalar(nextDist);
      controls.target.set(0, 0, 0);

      if (theta < 0.005 && Math.abs(nextDist - _flyTargetDist) < 0.008) {
        camera.position.copy(_flyTargetPos);
        isFlying = false;
      }

      const prevDamp = controls.enableDamping;
      controls.enableDamping = false;
      controls.update();
      controls.enableDamping = prevDamp;
    } else if (
      !selectedCode &&
      !hoveredCode &&
      !isZoomedIn &&
      !isUserInteracting &&
      !reducedMotion
    ) {
      // Subtle slow rotation animation around Y axis without allocation
      const angle = dt * 0.055;
      const cosA = Math.cos(angle);
      const sinA = Math.sin(angle);
      const cx = camera.position.x;
      const cz = camera.position.z;
      camera.position.x = cx * cosA + cz * sinA;
      camera.position.z = -cx * sinA + cz * cosA;
      controls.update();
    } else {
      controls.update();
    }
  }

  function hasActivePulseNodes(): boolean {
    if (markerRecords.length === 0) return false;
    for (let i = 0; i < markerRecords.length; i++) {
      const rec = markerRecords[i];
      if (rec.geo.threats > 0 || selectedCode === rec.geo.code || hoveredCode === rec.geo.code) {
        return true;
      }
    }
    return false;
  }

  function needsContinuousLoop(): boolean {
    if (disposed || isPaused || !isVisible) return false;
    if (reducedMotion) return false;
    if (isFlying) return true;
    if (!selectedCode && !hoveredCode && !isZoomedIn && !isUserInteracting) return true;
    if (hasActivePulseNodes()) return true;
    return false;
  }

  function tick() {
    if (disposed || isPaused || !isVisible) {
      frameId = 0;
      return;
    }
    const now = performance.now();
    const dt = Math.min(0.05, Math.max(0.001, (now - lastFrameTime) / 1000));
    lastFrameTime = now;

    stepScene(dt);
    renderer.render(scene, camera);

    if (needsContinuousLoop()) {
      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = requestAnimationFrame(tick);
      }
    } else {
      frameId = 0;
    }
  }

  function ensureLoop() {
    if (disposed || isPaused || !isVisible) return;
    if (!frameId) {
      lastFrameTime = performance.now();
      frameId = requestAnimationFrame(tick);
    }
  }

  function requestRender() {
    if (disposed || isPaused || !isVisible) return;
    if (needsContinuousLoop()) {
      ensureLoop();
      return;
    }
    if (renderBusy) {
      renderDirty = true;
      return;
    }
    renderBusy = true;
    frameId = requestAnimationFrame(() => {
      frameId = 0;
      if (disposed) {
        renderBusy = false;
        return;
      }
      renderDirty = false;
      const now = performance.now();
      const dt = Math.min(0.05, Math.max(0.001, (now - lastFrameTime) / 1000));
      lastFrameTime = now;
      stepScene(dt);
      renderer.render(scene, camera);

      const done = () => {
        renderBusy = false;
        if (renderDirty && !disposed) requestRender();
      };
      if (isSoftwareGl) {
        afterDraw(done);
      } else {
        done();
      }
    });
  }

  const onVisibilityChange = () => {
    isPaused = document.hidden;
    if (isPaused) {
      cancelScheduledFrame();
    } else {
      lastFrameTime = performance.now();
      requestRender();
    }
  };
  document.addEventListener('visibilitychange', onVisibilityChange);

  let intersectionObserver: IntersectionObserver | null = null;
  if (typeof IntersectionObserver !== 'undefined') {
    intersectionObserver = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (!entry) return;
        isVisible = entry.isIntersecting;
        if (!isVisible) {
          cancelScheduledFrame();
        } else {
          lastFrameTime = performance.now();
          requestRender();
        }
      },
      { threshold: 0.05 }
    );
    intersectionObserver.observe(container);
  }

  const handleResize = () => {
    if (disposed) return;
    const nextW = Math.max(320, container.clientWidth || width);
    const nextH = Math.max(340, container.clientHeight || height);
    if (nextW === width && nextH === height) return;
    width = nextW;
    height = nextH;
    camera.aspect = width / height;
    camera.updateProjectionMatrix();
    renderer.setPixelRatio(
      isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 1.5)
    );
    renderer.setSize(width, height);
    requestRender();
  };

  let resizeObserver: ResizeObserver | null = null;
  if (typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(handleResize);
    resizeObserver.observe(container);
  }
  window.addEventListener('resize', handleResize);

  rebuildMarkersAndArcs();
  if (!isSoftwareGl) {
    renderer.compile(scene, camera);
  }
  requestRender();

  return {
    setGeoData(geo: GeoPointDto[]) {
      currentGeo = [...geo];
      rebuildMarkersAndArcs();
      requestRender();
    },
    setSelectedCode(code: string | null) {
      if (selectedCode === code) return;
      selectedCode = code;
      syncMarkerStyles();
      requestRender();
    },
    setHoveredCode(code: string | null) {
      if (hoveredCode === code) return;
      hoveredCode = code;
      syncMarkerStyles();
      requestRender();
    },
    focusCountry,
    resetOverview,
    dispose() {
      disposed = true;
      cancelScheduledFrame();
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('resize', handleResize);
      motionMq?.removeEventListener('change', onMotionChange);
      intersectionObserver?.disconnect();
      resizeObserver?.disconnect();

      controls.removeEventListener('start', onControlsStart);
      controls.removeEventListener('end', onControlsEnd);
      controls.removeEventListener('change', onControlsChange);
      controls.dispose();

      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', onContextRestored);

      clearMarkersAndArcs();
      hitSphereGeo.dispose();
      hitSphereMat.dispose();
      reticleGeo.dispose();
      pulseGeo.dispose();
      needleGeo.dispose();
      coreGeo.dispose();

      sphereGeo.dispose();
      sphereMat.dispose();
      globeTexture.dispose();
      bumpTexture.dispose();
      roughTexture.dispose();
      atmoGeo.dispose();
      atmoMat.dispose();
      ring1Geo.dispose();
      ring1Mat.dispose();
      starGeo.dispose();
      starMat.dispose();
      envTex.dispose();

      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    },
  };
}
