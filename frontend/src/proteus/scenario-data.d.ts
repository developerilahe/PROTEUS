export type BrandProfileKey = 'example.com' | 'pashabank.az' | 'acmecorp.com';

export interface SignalItem {
  label: string;
  weight: string;
  tone: 'amber' | 'rust' | 'blue' | 'violet';
}

export interface StatBoxItem {
  value: string;
  label: string;
  tone?: 'amber' | 'rust' | 'blue' | 'violet';
}

export interface ConstantMetricItem {
  label: string;
  value: string;
  tone?: 'amber' | 'rust' | 'blue' | 'sage';
}

export interface BrandProfile {
  brand: BrandProfileKey;
  baselineIp: string;
  baselinePosture: string;
  lookalikeDomain: string;
  homoglyphSample: string;
  parkedSample: string;
  activeIp: string;
  asnGeo: string;
  spfStatus: string;
  dmarcStatus: string;
  tlsAge: string;
  earlyWarningScore: number;
  earlyWarningThreshold: string;
  exposureLow: string;
  exposureHigh: string;
  signals: SignalItem[];
  driftBefore: string;
  driftAfter: string;
  osintRows: { k: string; v: string }[];
  takedownTarget: string;
}

export interface TraceCardSpec {
  tag: string;
  provenance: string;
  title: string;
  rows: { k: string; v: string; tone?: 'amber' | 'rust' | 'blue' | 'violet' }[];
  signals?: SignalItem[];
  bar?: { label: string; valueText: string; percent: number; tone?: 'amber' | 'rust' | 'blue' };
  stats: StatBoxItem[];
  note?: string;
}

export interface StepLabelSpec {
  nodeId: string;
  stage?: string;
  title: string;
  detail: string;
  tone?: 'amber' | 'rust' | 'blue' | 'violet' | 'sage';
}

export interface RoutePacketSpec {
  arcId: string;
  label: string;
  kind?: 'flow' | 'handoff' | 'drop';
}

export interface WalkthroughStep {
  id: string;
  index: string;
  shortLabel: string;
  tag: string;
  headline: string;
  subtitle: string;
  transitionCue: string;
  constantMetrics: (b: BrandProfile) => ConstantMetricItem[];
  activeNodes: string[];
  activeArcs: string[];
  routePackets: (b: BrandProfile) => RoutePacketSpec[];
  camera: {
    position: [number, number, number];
    target: [number, number, number];
  };
  labels: (b: BrandProfile) => StepLabelSpec[];
  traceCard: (b: BrandProfile) => TraceCardSpec;
}

export interface NodeMeta {
  id: string;
  stageCode: string;
  title: string;
  summary: string;
  primaryStepIndex: number;
  tone: 'amber' | 'rust' | 'blue' | 'violet' | 'sage';
}

export interface NodeAnchor {
  id: string;
  index: number;
  position: [number, number, number];
  labelHeight: number;
}

export interface StageZoneSpec {
  x: number;
  z: number;
  w: number;
  d: number;
}

export interface PipelineEdgeSpec {
  id: string;
  index: number;
  from: string;
  to: string;
  color: number;
  pts: [number, number, number][];
}

export const TECHNIQUES_17_WEIGHTS: number[];
export const BRAND_PROFILES: Record<BrandProfileKey, BrandProfile>;
export const NODE_META: Record<string, NodeMeta>;
export const NODE_ANCHORS: Record<string, NodeAnchor>;
export const STAGE_ZONES: StageZoneSpec[];
export const CONDUIT_PATHS: [number, number, number][][];
export const PIPELINE_EDGES: PipelineEdgeSpec[];
export const STEP_FOCAL_NODE: string[];
export const WALKTHROUGH_STEPS: WalkthroughStep[];
