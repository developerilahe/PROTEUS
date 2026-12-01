import { useEffect, useRef } from 'react';
import * as THREE from 'three';

export interface DisposableHandle {
  dispose: () => void;
}

export interface ThreeSceneDisposalTarget {
  scene?: THREE.Scene | null;
  renderer?: THREE.WebGLRenderer | null;
  composer?: { dispose?: () => void } | null;
  passes?: Array<{ dispose?: () => void } | null | undefined>;
  renderTargets?: Array<THREE.WebGLRenderTarget | null | undefined>;
  textures?: Array<THREE.Texture | null | undefined>;
  environments?: Array<THREE.Texture | null | undefined>;
  geometries?: Array<THREE.BufferGeometry | null | undefined>;
  materials?: Array<THREE.Material | null | undefined>;
  mountEl?: HTMLElement | null;
  loseContextOnDispose?: boolean;
}

const MATERIAL_TEXTURE_SLOTS = [
  'map',
  'alphaMap',
  'aoMap',
  'bumpMap',
  'displacementMap',
  'emissiveMap',
  'envMap',
  'lightMap',
  'metalnessMap',
  'normalMap',
  'roughnessMap',
  'clearcoatMap',
  'clearcoatNormalMap',
  'clearcoatRoughnessMap',
  'iridescenceMap',
  'iridescenceThicknessMap',
  'sheenColorMap',
  'sheenRoughnessMap',
  'specularColorMap',
  'specularIntensityMap',
  'transmissionMap',
  'thicknessMap',
  'gradientMap',
  'anisotropyMap',
] as const;

export function disposeTexture(
  texture: THREE.Texture | null | undefined,
  seen: Set<object> = new Set()
): void {
  if (!texture || seen.has(texture)) return;
  seen.add(texture);
  try {
    texture.dispose();
  } catch {
    // Ignore disposal errors during shutdown
  }
}

export function disposeMaterialAndTextures(
  material: THREE.Material | THREE.Material[] | null | undefined,
  seen: Set<object> = new Set()
): void {
  if (!material) return;
  if (Array.isArray(material)) {
    for (let i = 0; i < material.length; i++) {
      disposeMaterialAndTextures(material[i], seen);
    }
    return;
  }
  if (seen.has(material)) return;
  seen.add(material);

  const matRecord = material as unknown as Record<string, unknown>;
  for (let i = 0; i < MATERIAL_TEXTURE_SLOTS.length; i++) {
    const slot = MATERIAL_TEXTURE_SLOTS[i];
    const maybeTex = matRecord[slot];
    if (maybeTex && typeof (maybeTex as THREE.Texture).dispose === 'function') {
      disposeTexture(maybeTex as THREE.Texture, seen);
    }
  }

  const uniforms = matRecord.uniforms as
    | Record<string, { value?: unknown }>
    | undefined;
  if (uniforms && typeof uniforms === 'object') {
    for (const key of Object.keys(uniforms)) {
      const val = uniforms[key]?.value;
      if (val && typeof (val as THREE.Texture).isTexture === 'boolean') {
        disposeTexture(val as THREE.Texture, seen);
      } else if (Array.isArray(val)) {
        for (let i = 0; i < val.length; i++) {
          const item = val[i];
          if (item && typeof (item as THREE.Texture).isTexture === 'boolean') {
            disposeTexture(item as THREE.Texture, seen);
          }
        }
      }
    }
  }

  try {
    material.dispose();
  } catch {
    // Ignore disposal errors during shutdown
  }
}

export function disposeThreeObjectTree(
  root: THREE.Object3D | null | undefined,
  seen: Set<object> = new Set()
): void {
  if (!root) return;

  root.traverse((obj) => {
    const asInstanced = obj as THREE.InstancedMesh;
    if (asInstanced.isInstancedMesh && !seen.has(asInstanced)) {
      seen.add(asInstanced);
      try {
        asInstanced.dispose();
      } catch {
        // Ignore disposal errors during shutdown
      }
    }

    const withGeo = obj as { geometry?: THREE.BufferGeometry };
    if (withGeo.geometry && !seen.has(withGeo.geometry)) {
      seen.add(withGeo.geometry);
      try {
        withGeo.geometry.dispose();
      } catch {
        // Ignore disposal errors during shutdown
      }
    }

    const withMat = obj as {
      material?: THREE.Material | THREE.Material[];
    };
    if (withMat.material) {
      disposeMaterialAndTextures(withMat.material, seen);
    }
  });

  const maybeScene = root as THREE.Scene;
  if (maybeScene.isScene) {
    if (
      maybeScene.environment &&
      typeof (maybeScene.environment as THREE.Texture).isTexture === 'boolean'
    ) {
      disposeTexture(maybeScene.environment, seen);
      maybeScene.environment = null;
    }
    if (
      maybeScene.background &&
      typeof (maybeScene.background as THREE.Texture).isTexture === 'boolean'
    ) {
      disposeTexture(maybeScene.background as THREE.Texture, seen);
      maybeScene.background = null;
    }
    maybeScene.clear();
  }
}

export interface ThreeDisposalService {
  registerHandle: (handle: DisposableHandle | null | undefined) => () => void;
  registerCleanup: (cleanup: () => void) => () => void;
  registerSceneTarget: (target: ThreeSceneDisposalTarget) => () => void;
  trackGeometry: <T extends THREE.BufferGeometry>(geometry: T) => T;
  trackMaterial: <T extends THREE.Material>(material: T) => T;
  trackTexture: <T extends THREE.Texture>(texture: T) => T;
  disposeAll: () => void;
}

export function createThreeDisposalService(): ThreeDisposalService {
  const handles = new Set<DisposableHandle>();
  const cleanups = new Set<() => void>();
  const targets = new Set<ThreeSceneDisposalTarget>();
  const geometries = new Set<THREE.BufferGeometry>();
  const materials = new Set<THREE.Material>();
  const textures = new Set<THREE.Texture>();
  let disposing = false;

  const disposeTarget = (
    target: ThreeSceneDisposalTarget,
    seen: Set<object>
  ) => {
    if (target.scene) {
      disposeThreeObjectTree(target.scene, seen);
    }
    if (target.geometries) {
      for (const g of target.geometries) {
        if (g && !seen.has(g)) {
          seen.add(g);
          try {
            g.dispose();
          } catch {
            // Ignore disposal error
          }
        }
      }
    }
    if (target.materials) {
      for (const m of target.materials) {
        disposeMaterialAndTextures(m, seen);
      }
    }
    if (target.textures) {
      for (const t of target.textures) {
        disposeTexture(t, seen);
      }
    }
    if (target.renderTargets) {
      for (const rt of target.renderTargets) {
        if (rt && !seen.has(rt)) {
          seen.add(rt);
          try {
            rt.dispose();
          } catch {
            // Ignore disposal error
          }
        }
      }
    }
    if (target.passes) {
      for (const pass of target.passes) {
        if (pass && !seen.has(pass)) {
          seen.add(pass);
          try {
            pass.dispose?.();
          } catch {
            // Ignore disposal error
          }
        }
      }
    }
    if (target.composer && !seen.has(target.composer)) {
      seen.add(target.composer);
      try {
        target.composer.dispose?.();
      } catch {
        // Ignore disposal error
      }
    }
    if (target.environments) {
      for (const env of target.environments) {
        disposeTexture(env, seen);
      }
    }
    if (target.renderer && !seen.has(target.renderer)) {
      seen.add(target.renderer);
      try {
        target.renderer.renderLists?.dispose();
      } catch {
        // Ignore renderLists error
      }
      try {
        target.renderer.dispose();
      } catch {
        // Ignore renderer dispose error
      }
      if (target.loseContextOnDispose) {
        try {
          const gl = target.renderer.getContext();
          gl?.getExtension('WEBGL_lose_context')?.loseContext();
        } catch {
          // Ignore loseContext error
        }
      }
      if (
        target.mountEl &&
        target.renderer.domElement.parentNode === target.mountEl
      ) {
        target.mountEl.removeChild(target.renderer.domElement);
      }
    }
  };

  const disposeAll = () => {
    if (disposing) return;
    disposing = true;
    const seen = new Set<object>();

    try {
      for (const handle of Array.from(handles)) {
        handles.delete(handle);
        try {
          handle.dispose();
        } catch {
          // Continue clearing remaining GPU resources
        }
      }

      for (const fn of Array.from(cleanups)) {
        cleanups.delete(fn);
        try {
          fn();
        } catch {
          // Continue clearing remaining cleanups
        }
      }

      for (const target of Array.from(targets)) {
        targets.delete(target);
        disposeTarget(target, seen);
      }

      for (const g of Array.from(geometries)) {
        geometries.delete(g);
        if (!seen.has(g)) {
          seen.add(g);
          try {
            g.dispose();
          } catch {
            // Ignore disposal error
          }
        }
      }

      for (const m of Array.from(materials)) {
        materials.delete(m);
        disposeMaterialAndTextures(m, seen);
      }

      for (const t of Array.from(textures)) {
        textures.delete(t);
        disposeTexture(t, seen);
      }
    } finally {
      disposing = false;
    }
  };

  return {
    registerHandle(handle) {
      if (!handle) return () => {};
      handles.add(handle);
      return () => {
        if (!handles.has(handle)) return;
        handles.delete(handle);
        try {
          handle.dispose();
        } catch {
          // Ignore disposal error
        }
      };
    },
    registerCleanup(cleanup) {
      cleanups.add(cleanup);
      return () => {
        if (!cleanups.has(cleanup)) return;
        cleanups.delete(cleanup);
        try {
          cleanup();
        } catch {
          // Ignore cleanup error
        }
      };
    },
    registerSceneTarget(target) {
      targets.add(target);
      return () => {
        if (!targets.has(target)) return;
        targets.delete(target);
        disposeTarget(target, new Set());
      };
    },
    trackGeometry(geometry) {
      geometries.add(geometry);
      return geometry;
    },
    trackMaterial(material) {
      materials.add(material);
      return material;
    },
    trackTexture(texture) {
      textures.add(texture);
      return texture;
    },
    disposeAll,
  };
}

/**
 * Standardized React Disposal Service hook for Three.js components.
 * Ensures all geometries, materials, textures, render targets, and WebGL
 * renderer contexts are synchronously cleared from GPU memory on unmount.
 */
export function useThreeDisposal(): ThreeDisposalService {
  const serviceRef = useRef<ThreeDisposalService | null>(null);
  if (!serviceRef.current) {
    serviceRef.current = createThreeDisposalService();
  }

  useEffect(() => {
    const service = serviceRef.current;
    return () => {
      service?.disposeAll();
    };
  }, []);

  return serviceRef.current;
}
