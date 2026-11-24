/**
 * PROTEUS — Pure 3D Scene Math & Walkthrough State Helpers
 * Zero DOM or Three.js runtime dependency so helpers remain deterministically
 * testable in Node.js as well as consumed by the WebGL briefing engine.
 */

export function clamp(value, min, max) {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, value));
}

export function lerp(start, end, alpha) {
  if (alpha <= 0) return start;
  if (alpha >= 1) return end;
  return start + (end - start) * alpha;
}

/**
 * Frame-rate independent exponential damping matching THREE.MathUtils.damp.
 */
export function dampScalar(current, target, lambda, delta) {
  if (!Number.isFinite(delta) || delta <= 0) return current;
  const clampedDt = Math.min(delta, 0.1);
  const alpha = 1 - Math.exp(-lambda * clampedDt);
  return lerp(current, target, alpha);
}

/**
 * Damps a 3-element coordinate tuple cleanly toward a target tuple.
 */
export function dampVector3Tuple(current, target, lambda, delta) {
  return [
    dampScalar(current[0], target[0], lambda, delta),
    dampScalar(current[1], target[1], lambda, delta),
    dampScalar(current[2], target[2], lambda, delta),
  ];
}

export function easeInOutCubic(x) {
  const t = clamp(x, 0, 1);
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
}

/**
 * Computes subtle pointer parallax offsets in world units from normalized
 * device coordinates ([-1, 1]). Disabled cleanly under reduced motion.
 */
export function computePointerParallaxOffset(
  ndcX,
  ndcY,
  { maxX = 0.36, maxY = 0.18, reducedMotion = false } = {}
) {
  if (reducedMotion) return { x: 0, y: 0 };
  const cx = clamp(ndcX, -1, 1);
  const cy = clamp(ndcY, -1, 1);
  return {
    x: cx * maxX,
    y: cy * maxY,
  };
}

/**
 * Clamps a walkthrough step index inside [0, totalSteps - 1].
 */
export function clampStepIndex(index, totalSteps) {
  if (!Number.isFinite(totalSteps) || totalSteps <= 0) return 0;
  const maxIdx = Math.floor(totalSteps) - 1;
  if (!Number.isFinite(index)) return 0;
  return Math.max(0, Math.min(maxIdx, Math.trunc(index)));
}

/**
 * Selects the best walkthrough step index for a clicked 3D module ID.
 * Prefers a node's designated primaryStepIndex when available, falling back
 * to the first step whose activeNodes include the node.
 */
export function findStepIndexForNode(steps, nodeId, nodeMeta = {}) {
  if (!Array.isArray(steps) || steps.length === 0 || !nodeId) return -1;
  const meta = nodeMeta[nodeId];
  if (
    meta &&
    Number.isInteger(meta.primaryStepIndex) &&
    meta.primaryStepIndex >= 0 &&
    meta.primaryStepIndex < steps.length
  ) {
    return meta.primaryStepIndex;
  }
  return steps.findIndex((s) => Array.isArray(s.activeNodes) && s.activeNodes.includes(nodeId));
}

/**
 * Compares two projected screen coordinate objects to skip redundant DOM writes.
 */
export function areProjectedCoordsEqual(a, b, threshold = 0) {
  if (!a || !b) return false;
  if (a.visible !== b.visible) return false;
  if (!a.visible) return true;
  if (threshold <= 0) return a.x === b.x && a.y === b.y;
  return Math.abs(a.x - b.x) <= threshold && Math.abs(a.y - b.y) <= threshold;
}

/**
 * Builds static O(1) spatial & pipeline routing tables for all walkthrough steps
 * so per-frame ticks use direct array/index lookups with zero searches or allocations.
 */
export function createPipelineLookup(
  steps,
  nodeAnchors,
  edges,
  stepFocusNodes,
  referenceBrand
) {
  const nodeIds = Object.keys(nodeAnchors);
  const nodeCount = nodeIds.length;
  const nodeById = new Map();
  const nodeIndexById = new Map();
  const nodeList = new Array(nodeCount);

  for (let i = 0; i < nodeCount; i++) {
    const id = nodeIds[i];
    const anchor = nodeAnchors[id];
    const idx = Number.isInteger(anchor.index) ? anchor.index : i;
    nodeById.set(id, anchor);
    nodeIndexById.set(id, idx);
    nodeList[idx] = anchor;
  }

  const edgeCount = edges.length;
  const edgeById = new Map();
  const edgeIndexById = new Map();

  for (let i = 0; i < edgeCount; i++) {
    const edge = edges[i];
    const idx = Number.isInteger(edge.index) ? edge.index : i;
    edgeById.set(edge.id, edge);
    edgeIndexById.set(edge.id, idx);
  }

  const stepPlans = steps.map((step, stepIdx) => {
    const activeNodeMask = new Uint8Array(nodeCount);
    for (let i = 0; i < step.activeNodes.length; i++) {
      const nIdx = nodeIndexById.get(step.activeNodes[i]);
      if (nIdx !== undefined) activeNodeMask[nIdx] = 1;
    }

    const activeEdgeMask = new Uint8Array(edgeCount);
    const edgeLegIndex = new Int16Array(edgeCount);
    edgeLegIndex.fill(-1);
    const edgeKind = new Uint8Array(edgeCount); // 0 = flow, 1 = handoff, 2 = drop
    const edgeNextIsHandoff = new Uint8Array(edgeCount);

    const packets = typeof step.routePackets === 'function' && referenceBrand
      ? step.routePackets(referenceBrand)
      : [];
    const kindByEdgeId = new Map();
    for (let i = 0; i < packets.length; i++) {
      const p = packets[i];
      kindByEdgeId.set(p.arcId, p.kind === 'drop' ? 2 : p.kind === 'handoff' ? 1 : 0);
    }

    const forwardEdgeIndices = [];
    for (let i = 0; i < step.activeArcs.length; i++) {
      const arcId = step.activeArcs[i];
      const eIdx = edgeIndexById.get(arcId);
      if (eIdx === undefined) continue;
      activeEdgeMask[eIdx] = 1;
      const k = kindByEdgeId.get(arcId) ?? 0;
      edgeKind[eIdx] = k;
      if (k !== 2) {
        edgeLegIndex[eIdx] = forwardEdgeIndices.length;
        forwardEdgeIndices.push(eIdx);
      }
    }

    for (let i = 0; i < forwardEdgeIndices.length - 1; i++) {
      const curEdgeIdx = forwardEdgeIndices[i];
      const nextEdgeIdx = forwardEdgeIndices[i + 1];
      if (edgeKind[nextEdgeIdx] === 1) {
        edgeNextIsHandoff[curEdgeIdx] = 1;
      }
    }

    const focusNodeId = stepFocusNodes[stepIdx] || step.activeNodes[0] || nodeIds[0];
    const focusNodeIndex = nodeIndexById.get(focusNodeId) ?? 0;

    return {
      stepIndex: stepIdx,
      focusNodeId,
      focusNodeIndex,
      activeNodeMask,
      activeEdgeMask,
      edgeLegIndex,
      edgeKind,
      edgeNextIsHandoff,
      pipelineEdgeCount: forwardEdgeIndices.length,
    };
  });

  return {
    nodeCount,
    edgeCount,
    nodeList,
    nodeById,
    nodeIndexById,
    edgeById,
    edgeIndexById,
    stepPlans,
  };
}

/**
 * Pre-samples a 3D curve into flat Float32Arrays for zero-allocation O(1) evaluation.
 */
export function buildCurveSampleTable(samplePointFn, sampleTangentFn, sampleCount = 64) {
  const count = Math.max(4, Math.trunc(sampleCount));
  const positions = new Float32Array((count + 1) * 3);
  const tangents = new Float32Array((count + 1) * 3);
  const tmpPos = { x: 0, y: 0, z: 0 };
  const tmpTan = { x: 0, y: 1, z: 0 };

  for (let i = 0; i <= count; i++) {
    const u = i / count;
    samplePointFn(u, tmpPos);
    sampleTangentFn(u, tmpTan);
    const base = i * 3;
    positions[base] = tmpPos.x;
    positions[base + 1] = tmpPos.y;
    positions[base + 2] = tmpPos.z;

    const len = Math.hypot(tmpTan.x, tmpTan.y, tmpTan.z) || 1;
    tangents[base] = tmpTan.x / len;
    tangents[base + 1] = tmpTan.y / len;
    tangents[base + 2] = tmpTan.z / len;
  }

  return { sampleCount: count, positions, tangents };
}

/**
 * Evaluates a pre-sampled curve table at u in [0, 1] via O(1) linear interpolation.
 */
export function evalCurveSampleTable(table, u, outPos, outTan = null) {
  const clamped = clamp(u, 0, 1);
  const scaled = clamped * table.sampleCount;
  const idx0 = Math.min(table.sampleCount - 1, Math.floor(scaled));
  const idx1 = idx0 + 1;
  const alpha = scaled - idx0;
  const b0 = idx0 * 3;
  const b1 = idx1 * 3;
  const pos = table.positions;

  outPos.x = pos[b0] + (pos[b1] - pos[b0]) * alpha;
  outPos.y = pos[b0 + 1] + (pos[b1 + 1] - pos[b0 + 1]) * alpha;
  outPos.z = pos[b0 + 2] + (pos[b1 + 2] - pos[b0 + 2]) * alpha;

  if (outTan) {
    const tan = table.tangents;
    const tx = tan[b0] + (tan[b1] - tan[b0]) * alpha;
    const ty = tan[b0 + 1] + (tan[b1 + 1] - tan[b0 + 1]) * alpha;
    const tz = tan[b0 + 2] + (tan[b1 + 2] - tan[b0 + 2]) * alpha;
    const len = Math.hypot(tx, ty, tz) || 1;
    outTan.x = tx / len;
    outTan.y = ty / len;
    outTan.z = tz / len;
  }
}

/**
 * Computes sequential packet progress along an arc for a given cycle timestamp.
 * Visually differentiates one-way discarded noise ("drop") from forward
 * verification / handoff packets ("flow" / "handoff").
 */
export function computeArcPacketProgress({
  kind = 'flow',
  legIdx = 0,
  legDuration = 1.65,
  cycleTime = 0,
  stepElapsed = 0,
  nextIsHandoff = false,
  reducedMotion = false,
}) {
  if (kind === 'drop') {
    const dropProgress = reducedMotion ? 1 : clamp(Math.max(0, stepElapsed) / 1.35, 0, 1);
    const scale = reducedMotion ? 0.55 : lerp(1.0, 0.45, easeInOutCubic(dropProgress));
    return {
      t: 0.08 + 0.78 * easeInOutCubic(dropProgress),
      packetVisible: true,
      pulseVisible: !reducedMotion && dropProgress < 1,
      scale,
    };
  }

  const legStart = legIdx * legDuration;
  const legEnd = (legIdx + 1) * legDuration;

  if (cycleTime < legStart) {
    return {
      t: 0.08,
      packetVisible: false,
      pulseVisible: false,
      scale: 0,
    };
  }
  if (cycleTime < legEnd) {
    const u = (cycleTime - legStart) / legDuration;
    const smoothU = easeInOutCubic(u);
    const arcPulseScale = reducedMotion ? 1.0 : 0.92 + Math.sin(smoothU * Math.PI) * 0.28;
    return {
      t: 0.08 + 0.78 * smoothU,
      packetVisible: true,
      pulseVisible: !reducedMotion,
      scale: arcPulseScale,
    };
  }

  return {
    t: 0.84,
    packetVisible: !nextIsHandoff,
    pulseVisible: false,
    scale: !nextIsHandoff ? 0.85 : 0,
  };
}
