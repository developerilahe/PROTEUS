import assert from 'node:assert/strict';
import test from 'node:test';

import {
  areProjectedCoordsEqual,
  buildCurveSampleTable,
  clamp,
  clampStepIndex,
  computeArcPacketProgress,
  computePointerParallaxOffset,
  createPipelineLookup,
  dampScalar,
  dampVector3Tuple,
  easeInOutCubic,
  evalCurveSampleTable,
  findStepIndexForNode,
} from '../src/proteus/sceneMath.js';
import {
  BRAND_PROFILES,
  CONDUIT_PATHS,
  NODE_ANCHORS,
  NODE_META,
  PIPELINE_EDGES,
  STAGE_ZONES,
  STEP_FOCAL_NODE,
  TECHNIQUES_17_WEIGHTS,
  WALKTHROUGH_STEPS,
} from '../src/proteus/scenario-data.js';

test('dampScalar and dampVector3Tuple converge monotonically and guard non-positive deltas', () => {
  assert.equal(dampScalar(2, 10, 5, 0), 2);
  assert.equal(dampScalar(2, 10, 5, -0.5), 2);
  assert.equal(dampScalar(2, 10, 5, Number.NaN), 2);

  let value = 0;
  for (let i = 0; i < 40; i++) {
    const next = dampScalar(value, 10, 6, 0.016);
    assert.ok(next > value && next <= 10);
    value = next;
  }
  assert.ok(value > 9.5);

  const vec = dampVector3Tuple([0, 2, 4], [10, 2, -4], 5, 0.05);
  assert.ok(vec[0] > 0 && vec[0] < 10);
  assert.equal(vec[1], 2);
  assert.ok(vec[2] < 4 && vec[2] > -4);
});

test('computePointerParallaxOffset enforces bounds and reduced-motion preference', () => {
  assert.deepEqual(computePointerParallaxOffset(0.8, -0.5, { reducedMotion: true }), { x: 0, y: 0 });
  const bounded = computePointerParallaxOffset(4, -3, { maxX: 0.4, maxY: 0.2 });
  assert.equal(bounded.x, 0.4);
  assert.equal(bounded.y, -0.2);
  assert.equal(clamp(Number.NaN, -1, 1), -1);
  assert.equal(easeInOutCubic(0), 0);
  assert.equal(easeInOutCubic(1), 1);
});

test('areProjectedCoordsEqual prevents redundant DOM writes when coordinates match', () => {
  assert.equal(
    areProjectedCoordsEqual({ x: 120, y: 240, visible: true }, { x: 120, y: 240, visible: true }),
    true
  );
  assert.equal(
    areProjectedCoordsEqual({ x: 120, y: 240, visible: true }, { x: 121, y: 240, visible: true }),
    false
  );
  assert.equal(
    areProjectedCoordsEqual({ x: 120, y: 240, visible: true }, { x: 120, y: 240, visible: false }),
    false
  );
  assert.equal(areProjectedCoordsEqual(undefined, { x: 0, y: 0, visible: false }), false);
});

test('clampStepIndex and findStepIndexForNode navigate steps accurately', () => {
  assert.equal(clampStepIndex(-2, 7), 0);
  assert.equal(clampStepIndex(99, 7), 6);
  assert.equal(clampStepIndex(Number.NaN, 7), 0);
  assert.equal(clampStepIndex(3, 0), 0);

  assert.equal(findStepIndexForNode(WALKTHROUGH_STEPS, 'brandHQ', NODE_META), 0);
  assert.equal(findStepIndexForNode(WALKTHROUGH_STEPS, 'twinVaults', NODE_META), 5);
  assert.equal(findStepIndexForNode(WALKTHROUGH_STEPS, 'responseConsole', NODE_META), 6);
  assert.equal(findStepIndexForNode(WALKTHROUGH_STEPS, 'nonexistent', NODE_META), -1);
});

test('computeArcPacketProgress distinguishes drop shrinkage, handoff, and regular pipeline flow', () => {
  const dropMid = computeArcPacketProgress({ kind: 'drop', stepElapsed: 0.65 });
  assert.equal(dropMid.packetVisible, true);
  assert.equal(dropMid.pulseVisible, true);
  assert.ok(dropMid.t > 0.08 && dropMid.t < 0.86);
  assert.ok(dropMid.scale > 0.45 && dropMid.scale < 1.0);

  const dropDone = computeArcPacketProgress({ kind: 'drop', stepElapsed: 2.0 });
  assert.equal(dropDone.packetVisible, true);
  assert.equal(dropDone.pulseVisible, false);
  assert.equal(dropDone.scale, 0.45);

  const waiting = computeArcPacketProgress({ kind: 'flow', legIdx: 1, legDuration: 1.5, cycleTime: 1.0 });
  assert.equal(waiting.packetVisible, false);
  assert.equal(waiting.scale, 0);

  const flowing = computeArcPacketProgress({ kind: 'flow', legIdx: 0, legDuration: 1.5, cycleTime: 0.75 });
  assert.equal(flowing.packetVisible, true);
  assert.equal(flowing.pulseVisible, true);
  assert.ok(flowing.scale > 1.0);

  const handedOff = computeArcPacketProgress({
    kind: 'flow',
    legIdx: 0,
    legDuration: 1.5,
    cycleTime: 2.0,
    nextIsHandoff: true,
  });
  assert.equal(handedOff.packetVisible, false);
});

test('scenario data presets, constantMetrics, 17 technique weights, 8 node metadata records, and 7 walkthrough steps are consistent', () => {
  assert.equal(TECHNIQUES_17_WEIGHTS.length, 17);
  assert.equal(WALKTHROUGH_STEPS.length, 7);

  const expectedBrands = ['example.com', 'pashabank.az', 'acmecorp.com'];
  assert.deepEqual(Object.keys(BRAND_PROFILES), expectedBrands);

  for (const [nodeId, meta] of Object.entries(NODE_META)) {
    assert.equal(meta.id, nodeId);
    assert.ok(meta.primaryStepIndex >= 0 && meta.primaryStepIndex < WALKTHROUGH_STEPS.length);
    assert.ok(meta.title.length > 0 && meta.summary.length > 0);
  }

  for (const brandKey of expectedBrands) {
    const profile = BRAND_PROFILES[brandKey];
    assert.equal(profile.brand, brandKey);
    for (const step of WALKTHROUGH_STEPS) {
      assert.ok(step.shortLabel && step.transitionCue);
      const metrics = step.constantMetrics(profile);
      assert.ok(Array.isArray(metrics) && metrics.length === 3);
      assert.ok(metrics.every((m) => m.label && m.value));
      assert.equal(step.camera.position.length, 3);
      assert.equal(step.camera.target.length, 3);
      assert.ok(step.activeNodes.every((id) => id in NODE_META));
      const labels = step.labels(profile);
      assert.ok(Array.isArray(labels));
      const packets = step.routePackets(profile);
      assert.ok(Array.isArray(packets));
      const card = step.traceCard(profile);
      assert.ok(card.tag && card.title);
    }
  }
});

test('createPipelineLookup precomputes O(1) masks, leg indices, handoff flags, and focal indices', () => {
  assert.equal(Object.keys(NODE_ANCHORS).length, 8);
  assert.equal(PIPELINE_EDGES.length, 9);
  assert.equal(STAGE_ZONES.length, 5);
  assert.equal(CONDUIT_PATHS.length, 4);
  assert.equal(STEP_FOCAL_NODE.length, WALKTHROUGH_STEPS.length);

  const lookup = createPipelineLookup(
    WALKTHROUGH_STEPS,
    NODE_ANCHORS,
    PIPELINE_EDGES,
    STEP_FOCAL_NODE,
    BRAND_PROFILES['example.com']
  );

  assert.equal(lookup.nodeCount, 8);
  assert.equal(lookup.edgeCount, 9);
  assert.equal(lookup.stepPlans.length, WALKTHROUGH_STEPS.length);

  // Step 3 (index 2) routes actorTerminal -> inspectionGate -> infraStack and drops NXDOMAIN south
  const step3Plan = lookup.stepPlans[2];
  assert.equal(step3Plan.focusNodeId, 'inspectionGate');
  assert.equal(step3Plan.focusNodeIndex, lookup.nodeIndexById.get('inspectionGate'));
  assert.equal(step3Plan.activeNodeMask[lookup.nodeIndexById.get('inspectionGate')], 1);
  assert.equal(step3Plan.activeNodeMask[lookup.nodeIndexById.get('brandHQ')], 0);

  const passIdx = lookup.edgeIndexById.get('arc-actor-gate-pass');
  const infraIdx = lookup.edgeIndexById.get('arc-gate-infra');
  const dropIdx = lookup.edgeIndexById.get('arc-actor-gate-drop');
  assert.equal(step3Plan.activeEdgeMask[passIdx], 1);
  assert.equal(step3Plan.activeEdgeMask[infraIdx], 1);
  assert.equal(step3Plan.activeEdgeMask[dropIdx], 1);
  assert.equal(step3Plan.edgeKind[dropIdx], 2);
  assert.equal(step3Plan.edgeLegIndex[dropIdx], -1);
  assert.equal(step3Plan.edgeLegIndex[passIdx], 0);
  assert.equal(step3Plan.edgeLegIndex[infraIdx], 1);
  assert.equal(step3Plan.edgeNextIsHandoff[passIdx], 1);
  assert.equal(step3Plan.pipelineEdgeCount, 2);

  // Drop arc ends directly south of inspectionGate at [0.4, 0.24, 5.4]
  const dropEdge = lookup.edgeById.get('arc-actor-gate-drop');
  assert.deepEqual(dropEdge.pts[dropEdge.pts.length - 1], [0.4, 0.24, 5.4]);
});

test('buildCurveSampleTable and evalCurveSampleTable interpolate pre-sampled Float32Arrays cleanly', () => {
  const table = buildCurveSampleTable(
    (u, out) => {
      out.x = u * 10;
      out.y = Math.sin(u * Math.PI) * 2;
      out.z = -u * 4;
    },
    (u, out) => {
      out.x = 10;
      out.y = Math.cos(u * Math.PI) * 2 * Math.PI;
      out.z = -4;
    },
    32
  );

  const pos = { x: 0, y: 0, z: 0 };
  const tan = { x: 0, y: 0, z: 0 };
  evalCurveSampleTable(table, 0.5, pos, tan);

  assert.ok(Math.abs(pos.x - 5) < 1e-4);
  assert.ok(Math.abs(pos.y - 2) < 1e-3);
  assert.ok(Math.abs(pos.z + 2) < 1e-4);
  const tanLen = Math.hypot(tan.x, tan.y, tan.z);
  assert.ok(Math.abs(tanLen - 1) < 1e-4);

  // Out-of-range u clamps safely
  evalCurveSampleTable(table, 2.5, pos, null);
  assert.ok(Math.abs(pos.x - 10) < 1e-4);
  assert.ok(Math.abs(pos.z + 4) < 1e-4);
});
