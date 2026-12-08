} from './sceneMath.js';

export { NODE_ANCHORS } from './scenario-data.js';

function createMarbleBustGeometry(): THREE.Mesh {
  const size = 1;
  const geometry = new THREE.IcosahedronGeometry(size, 1);
  const material = new THREE.MeshStandardMaterial({
    color: 0xffffff,
    metalness: 0.8,
    roughness: 0.4,
  });
  return new THREE.Mesh(geometry, material);
}

// Pre-allocated scratch helpers (Zero-GC inside render/projection loops)
const _vA = new THREE.Vector3();
const _vPrevParallax = new THREE.Vector3();
const _vNextParallax = new THREE.Vector3();