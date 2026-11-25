import * as THREE from 'three';
import { GLTFLoader, type GLTF } from 'three/addons/loaders/GLTFLoader.js';
import { disposeThreeObjectTree } from '../../hooks/useThreeDisposal.ts';

export type ProceduralFallbackVariant =
  | 'monolith'
  | 'gate'
  | 'cluster'
  | 'dossier';

export interface NormalizeModelOptions {
  targetSize?: number;
  groundY?: number;
  envMapIntensity?: number;
  castShadow?: boolean;
  receiveShadow?: boolean;
}

export interface LocalGlbLoadOptions extends NormalizeModelOptions {
  modelPath: string;
  createFallback?: () => THREE.Group;
  fallbackVariant?: ProceduralFallbackVariant;
  signal?: AbortSignal;
}

export interface LoadedModelResult {
  group: THREE.Group;
  source: 'glb' | 'procedural';
  animations: THREE.AnimationClip[];
}

const _fitBox = new THREE.Box3();
const _fitSize = new THREE.Vector3();
const _fitCenter = new THREE.Vector3();

const sharedGltfLoader = new GLTFLoader();

/**
 * Normalizes any model name or path into a clean `/models/<asset>.glb` URL.
 */
export function resolveModelsPath(assetPath: string): string {
  const trimmed = assetPath.trim();
  if (!trimmed) return '/models/model.glb';
  if (trimmed.startsWith('/models/')) return trimmed;
  if (trimmed.startsWith('models/')) return `/${trimmed}`;
  const cleanName = trimmed.replace(/^\/+/, '');
  return `/models/${cleanName}`;
}

/**
 * Verifies binary GLB magic ('glTF') or JSON glTF ('{') so HTML SPA fallback
 * responses from Vite are never passed to GLTFLoader.
 */
export function isValidGltfBuffer(buf: ArrayBuffer): boolean {
  if (buf.byteLength < 12) return false;
  const view = new Uint8Array(buf, 0, Math.min(32, buf.byteLength));
  if (view[0] === 0x67 && view[1] === 0x6c && view[2] === 0x54 && view[3] === 0x46) {
    return true;
  }
  for (let i = 0; i < view.length; i++) {
    const ch = view[i];
    if (ch === 32 || ch === 9 || ch === 10 || ch === 13) continue;
    return ch === 123;
  }
  return false;
}

/**
 * Centers a loaded or procedural 3D assembly in X/Z, scales uniformly to
 * `targetSize`, and rests its bounding bottom flush on `groundY`.
 */
export function normalizeModelOnPedestal(
  model: THREE.Object3D,
  options: NormalizeModelOptions = {}
): THREE.Group {
  const {
    targetSize = 2.6,
    groundY = -0.85,
    envMapIntensity = 1.05,
    castShadow = false,
    receiveShadow = false,
  } = options;

  _fitBox.setFromObject(model);
  _fitBox.getSize(_fitSize);
  _fitBox.getCenter(_fitCenter);

  const maxDim = Math.max(0.001, _fitSize.x, _fitSize.y, _fitSize.z);
  const scale = targetSize / maxDim;

  model.scale.multiplyScalar(scale);
  model.position.set(
    -_fitCenter.x * scale,
    -_fitBox.min.y * scale + groundY,
    -_fitCenter.z * scale
  );

  model.traverse((child) => {
    const mesh = child as THREE.Mesh;
    if (!mesh.isMesh) return;
    mesh.castShadow = castShadow;
    mesh.receiveShadow = receiveShadow;
    if (mesh.material) {
      const mats = Array.isArray(mesh.material) ? mesh.material : [mesh.material];
      for (const mat of mats) {
        const std = mat as THREE.MeshStandardMaterial;
        if (typeof std.envMapIntensity === 'number') {
          std.envMapIntensity = envMapIntensity;
        }
      }
    }
  });

  const wrapper = new THREE.Group();
  wrapper.add(model);
  return wrapper;
}

/**
 * Creates a studio-grade procedural dark-obsidian + sky-cyan fallback assembly
 * when local `.glb` assets in `/models/` have not been provided yet.
 */
export function createProceduralThreatFormFallback(
  variant: ProceduralFallbackVariant = 'monolith'
): THREE.Group {
  const group = new THREE.Group();

  const obsidianMat = new THREE.MeshPhysicalMaterial({
    color: 0x0b0f17,
    metalness: 0.88,
    roughness: 0.18,
    clearcoat: 0.92,
    clearcoatRoughness: 0.12,
  });
  const titaniumMat = new THREE.MeshPhysicalMaterial({
    color: 0x1d2738,
    metalness: 0.92,
    roughness: 0.42,
    clearcoat: 0.38,
  });
  const cyanMat = new THREE.MeshPhysicalMaterial({
    color: 0x38bdf8,
    emissive: new THREE.Color(0x0ea5e9),
    emissiveIntensity: 0.95,
    metalness: 0.35,
    roughness: 0.16,
    clearcoat: 0.82,
  });
  const edgeMat = new THREE.LineBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.38,
    depthWrite: false,
  });

  const hexShape = new THREE.Shape();
  for (let i = 0; i < 6; i++) {
    const angle = (i / 6) * Math.PI * 2 + Math.PI / 6;
    const x = Math.cos(angle) * 0.78;
    const y = Math.sin(angle) * 0.78;
    if (i === 0) hexShape.moveTo(x, y);
    else hexShape.lineTo(x, y);
  }
  hexShape.closePath();

  const coreGeo = new THREE.ExtrudeGeometry(hexShape, {
    depth: 1.25,
    bevelEnabled: true,
    bevelThickness: 0.06,
    bevelSize: 0.05,
    bevelSegments: 2,
  });
  coreGeo.rotateX(-Math.PI * 0.5);
  coreGeo.center();

  const coreMesh = new THREE.Mesh(coreGeo, obsidianMat);
  coreMesh.position.y = 0.68;
  coreMesh.add(new THREE.LineSegments(new THREE.EdgesGeometry(coreGeo, 18), edgeMat));
  group.add(coreMesh);

  const collarGeo = new THREE.TorusGeometry(variant === 'gate' ? 1.28 : 1.05, 0.05, 14, 48);
  const collarMesh = new THREE.Mesh(collarGeo, titaniumMat);
  collarMesh.rotation.x = variant === 'gate' ? 0.12 : Math.PI * 0.5;
  collarMesh.position.y = variant === 'gate' ? 0.72 : 0.18;
  group.add(collarMesh);

  const beaconGeo = new THREE.OctahedronGeometry(0.32, 0);
  const beaconMesh = new THREE.Mesh(beaconGeo, cyanMat);
  beaconMesh.position.y = variant === 'cluster' ? 1.62 : 1.56;
  group.add(beaconMesh);

  return group;
}

/**
 * Loads a local `.glb` asset from `/models/` via Three.js `GLTFLoader` and
 * automatically returns a clean procedural obsidian/cyan fallback group when the
 * file is absent, returns HTML (SPA fallback), or fails parsing.
 */
export async function loadLocalGlbWithFallback(
  options: LocalGlbLoadOptions
): Promise<LoadedModelResult> {
  const url = resolveModelsPath(options.modelPath);
  const fallbackFactory =
    options.createFallback ??
    (() => createProceduralThreatFormFallback(options.fallbackVariant ?? 'monolith'));

  try {
    const response = await fetch(url, { signal: options.signal });
    if (!response.ok || options.signal?.aborted) {
      return {
        group: fallbackFactory(),
        source: 'procedural',
        animations: [],
      };
    }

    const contentType = (response.headers.get('content-type') || '').toLowerCase();
    if (contentType.includes('text/html')) {
      return {
        group: fallbackFactory(),
        source: 'procedural',
        animations: [],
      };
    }

    const buffer = await response.arrayBuffer();
    if (options.signal?.aborted || !isValidGltfBuffer(buffer)) {
      return {
        group: fallbackFactory(),
        source: 'procedural',
        animations: [],
      };
    }

    const gltf: GLTF = await sharedGltfLoader.parseAsync(buffer, '/models/');
    if (options.signal?.aborted) {
      disposeThreeObjectTree(gltf.scene);
      return {
        group: fallbackFactory(),
        source: 'procedural',
        animations: [],
      };
    }

    const normalized = normalizeModelOnPedestal(gltf.scene, options);
    return {
      group: normalized,
      source: 'glb',
      animations: gltf.animations ?? [],
    };
  } catch {
    return {
      group: fallbackFactory(),
      source: 'procedural',
      animations: [],
    };
  }
}
