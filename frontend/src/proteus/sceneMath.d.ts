export interface ParallaxOptions {
  maxX?: number;
  maxY?: number;
  reducedMotion?: boolean;
}

export interface ArcProgressInput {
  kind?: 'flow' | 'handoff' | 'drop';
  legIdx?: number;
  legDuration?: number;
  cycleTime?: number;
  stepElapsed?: number;
  nextIsHandoff?: boolean;
  reducedMotion?: boolean;
}

export interface ArcProgressResult {
  t: number;
  packetVisible: boolean;
  pulseVisible: boolean;
  scale: number;
}

export interface ScreenCoord {
  x: number;
  y: number;
  visible: boolean;
}

export function clamp(value: number, min: number, max: number): number;
export function lerp(start: number, end: number, alpha: number): number;
export function dampScalar(
  current: number,
  target: number,
  lambda: number,
  delta: number
): number;
export function dampVector3Tuple(
  current: [number, number, number],
  target: [number, number, number],
  lambda: number,
  delta: number
): [number, number, number];
export function easeInOutCubic(x: number): number;
export function computePointerParallaxOffset(
  ndcX: number,
  ndcY: number,
  options?: ParallaxOptions
): { x: number; y: number };
export function clampStepIndex(index: number, totalSteps: number): number;
export function findStepIndexForNode(
  steps: ReadonlyArray<{ activeNodes: string[] }>,
  nodeId: string,
  nodeMeta?: Record<string, { primaryStepIndex?: number }>
): number;
export interface StepPlan {
  stepIndex: number;
  focusNodeId: string;
  focusNodeIndex: number;
  activeNodeMask: Uint8Array;
  activeEdgeMask: Uint8Array;
  edgeLegIndex: Int16Array;
  edgeKind: Uint8Array;
  edgeNextIsHandoff: Uint8Array;
  pipelineEdgeCount: number;
}

export interface PipelineLookup<TNode = unknown, TEdge = unknown> {
  nodeCount: number;
  edgeCount: number;
  nodeList: TNode[];
  nodeById: Map<string, TNode>;
  nodeIndexById: Map<string, number>;
  edgeById: Map<string, TEdge>;
  edgeIndexById: Map<string, number>;
  stepPlans: StepPlan[];
}

export interface CurveSampleTable {
  sampleCount: number;
  positions: Float32Array;
  tangents: Float32Array;
}

export interface Vec3Like {
  x: number;
  y: number;
  z: number;
}

export function areProjectedCoordsEqual(
  a?: ScreenCoord,
  b?: ScreenCoord,
  threshold?: number
): boolean;
export function createPipelineLookup<
  TNode extends { index?: number },
  TEdge extends { id: string; index?: number },
>(
  steps: ReadonlyArray<{
    activeNodes: string[];
    activeArcs: string[];
    routePackets?: (b: unknown) => ReadonlyArray<{ arcId: string; kind?: string }>;
  }>,
  nodeAnchors: Record<string, TNode>,
  edges: ReadonlyArray<TEdge>,
  stepFocusNodes: ReadonlyArray<string>,
  referenceBrand?: unknown
): PipelineLookup<TNode, TEdge>;
export function buildCurveSampleTable(
  samplePointFn: (u: number, out: Vec3Like) => void,
  sampleTangentFn: (u: number, out: Vec3Like) => void,
  sampleCount?: number
): CurveSampleTable;
export function evalCurveSampleTable(
  table: CurveSampleTable,
  u: number,
  outPos: Vec3Like,
  outTan?: Vec3Like | null
): void;
export function computeArcPacketProgress(input: ArcProgressInput): ArcProgressResult;
