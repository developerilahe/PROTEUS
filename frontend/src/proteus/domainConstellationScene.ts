import type { Tier } from '../types/proteus-api.ts';

export interface DomainConstellationNodeInput {
  domain: string;
  tier: Tier;
  score: number;
  badgeText?: string | null;
  asn?: string | null;
  asnOrg?: string | null;
  ip?: string | null;
  mutationType?: string;
  registrar?: string | null;
  createdDaysAgo?: number | null;
  mxCount?: number;
  country?: string | null;
  tlsIssuer?: string | null;
  similarityPct?: number;
}

export interface DomainClusterEdgeInput {
  from: string;
  to: string;
  label?: string;
}

export type PivotKind = 'ip' | 'asn' | 'mx' | 'tls';

export interface DomainPivotSelectionInfo {
  id: string;
  kind: PivotKind;
  label: string;
  sublabel: string;
  connectedDomains: string[];
}

export interface DomainInspectConnectedPivot {
  id: string;
  kind: PivotKind;
  label: string;
  sublabel: string;
}

export interface DomainInspectSelectionInfo {
  kind: 'root' | 'lookalike' | PivotKind;
  id: string;
  domain: string | null;
  pivot: DomainPivotSelectionInfo | null;
  connectedPivots: DomainInspectConnectedPivot[];
}

export interface DomainConstellationOptions {
  brand: string;
  mode: 'scanning' | 'topology';
  scanProgressPct?: number;
  nodes?: DomainConstellationNodeInput[];
  clusterEdges?: DomainClusterEdgeInput[];
  selectedDomain?: string | null;
  filterTier?: 'ALL' | Tier;
  searchQuery?: string;
  onSelectDomain?: (domain: string | null) => void;
  onHoverDomain?: (domain: string | null) => void;
  onSelectPivot?: (pivot: DomainPivotSelectionInfo | null) => void;
  onInspectNode?: (info: DomainInspectSelectionInfo | null) => void;
  onError?: () => void;
}

export interface DomainConstellationHandle {
  setScanState: (brand: string, progressPct: number) => void;
  setTopology: (
    brand: string,
    nodes: DomainConstellationNodeInput[],
    clusterEdges: DomainClusterEdgeInput[],
    selectedDomain: string | null
  ) => void;
  setSelectedDomain: (domain: string | null) => void;
  selectNodeById: (id: string) => void;
  setFilterTier: (tier: 'ALL' | Tier) => void;
  setSearchQuery: (query: string) => void;
  resetLayout: () => void;
  zoomIn: () => void;
  zoomOut: () => void;
  dispose: () => void;
}

type NodeKind = 'root' | 'lookalike' | PivotKind;

interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
  displayLabel: string;
  sublabel: string;
  scoreToken: string;
  domain: string | null;
  tier: Tier | null;
  score: number;
  radius: number;
  labelW: number;
  scoreW: number;
  labelDy: number;
  angle: number;
  x: number;
  y: number;
  homeX: number;
  homeY: number;
  pinned: boolean;
  color: string;
  connectedDomains: string[];
}

interface GraphEdge {
  fromId: string;
  toId: string;
  kind: 'origin' | 'infra' | 'cluster';
  color: string;
  dashed: boolean;
  curveOffset: number;
}

const TIER_COLOR: Record<Tier, string> = {
  CRITICAL: '#f43f5e',
  HIGH: '#f59e0b',
  WATCH: '#38bdf8',
  LOW: '#64748b',
};

const PIVOT_COLORS: Record<PivotKind, string> = {
  ip: '#7dd3fc',
  asn: '#38bdf8',
  mx: '#f59e0b',
  tls: '#38bdf8',
};

const PIVOT_TAG: Record<PivotKind, string> = {
  ip: 'IP',
  asn: 'ASN',
  mx: 'MX',
  tls: 'TLS',
};

// Hierarchical Radial OSINT Transform Rings centered on (0, 0)
const INNER_RING_R = 108;
const OUTER_RING_R = 192;
const FIELD_SPAN_W = 520;
const FIELD_SPAN_H = 446;

const FONT_NODE_LABEL = '500 11px "JetBrains Mono", monospace';
const FONT_NODE_ROOT = '600 12px "JetBrains Mono", monospace';
const FONT_NODE_SCORE = '700 10.5px "JetBrains Mono", monospace';

// Pre-allocated scratch structs (zero per-frame allocations)
const _pulsePt = { x: 0, y: 0 };
const _ctrlPt = { x: 0, y: 0 };
const _safeBounds = {
  left: 32,
  right: 828,
  top: 96,
  bottom: 510,
  width: 796,
  height: 414,
  centerX: 430,
  centerY: 303,
};

function clamp(v: number, min: number, max: number): number {
  return v < min ? min : v > max ? max : v;
}

function truncateEntityLabel(raw: string, maxChars = 19): string {
  if (raw.length <= maxChars) return raw;
  return `${raw.slice(0, maxChars - 1)}…`;
}

function isPivotKind(kind: NodeKind): kind is PivotKind {
  return kind !== 'root' && kind !== 'lookalike';
}

function drawDiamond(
  context: CanvasRenderingContext2D,
  cx: number,
  cy: number,
  r: number
): void {
  context.beginPath();
  context.moveTo(cx, cy - r);
  context.lineTo(cx + r, cy);
  context.lineTo(cx, cy + r);
  context.lineTo(cx - r, cy);
  context.closePath();
}

function evalQuadraticAt(
  p0x: number,
  p0y: number,
  cx: number,
  cy: number,
  p1x: number,
  p1y: number,
  t: number,
  out: { x: number; y: number }
): void {
  const mt = 1 - t;
  out.x = mt * mt * p0x + 2 * mt * t * cx + t * t * p1x;
  out.y = mt * mt * p0y + 2 * mt * t * cy + t * t * p1y;
}

function computeQuadraticControl(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  offset: number,
  out: { x: number; y: number }
): void {
  const mx = (x1 + x2) * 0.5;
  const my = (y1 + y2) * 0.5;
  const dx = x2 - x1;
  const dy = y2 - y1;
  const len = Math.hypot(dx, dy) || 1;
  out.x = mx + (-dy / len) * offset;
  out.y = my + (dx / len) * offset;
}

export function createDomainConstellationScene(
  container: HTMLElement,
  options: DomainConstellationOptions
): DomainConstellationHandle | null {
  const canvas = document.createElement('canvas');
  canvas.style.display = 'block';
  canvas.style.width = '100%';
  canvas.style.height = '100%';
  canvas.style.touchAction = 'none';
  canvas.style.cursor = 'grab';
  canvas.setAttribute('aria-hidden', 'true');

  const ctx = canvas.getContext('2d', { alpha: false });
  if (!ctx) {
    options.onError?.();
    return null;
  }

  container.replaceChildren(canvas);

  const reducedMotionQuery =
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)')
      : null;
  let prefersReducedMotion = Boolean(reducedMotionQuery?.matches);

  let width = Math.max(container.clientWidth || 860, 320);
  let height = Math.max(container.clientHeight || 540, 360);
  let dpr = Math.min(window.devicePixelRatio || 1, 1.5);

  const updateSafeBounds = () => {
    if (width >= 1040) {
      const hudColW = clamp(width * 0.19, 228, 276);
      const hudEdge = clamp(width * 0.03, 22, 44);
      const gutter = 48;
      _safeBounds.left = hudEdge + hudColW + gutter;
      _safeBounds.right = width - hudEdge - hudColW - gutter;
      _safeBounds.top = 96;
      _safeBounds.bottom = height - 36;
    } else {
      _safeBounds.left = 26;
      _safeBounds.right = width - 26;
      _safeBounds.top = 88;
      _safeBounds.bottom = height - 26;
    }
    _safeBounds.width = Math.max(240, _safeBounds.right - _safeBounds.left);
    _safeBounds.height = Math.max(240, _safeBounds.bottom - _safeBounds.top);
    _safeBounds.centerX = (_safeBounds.left + _safeBounds.right) * 0.5;
    _safeBounds.centerY = (_safeBounds.top + _safeBounds.bottom) * 0.5;
  };

  const resizeCanvas = () => {
    width = Math.max(container.clientWidth || 860, 320);
    height = Math.max(container.clientHeight || 540, 360);
    dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    updateSafeBounds();
  };
  resizeCanvas();

  let mode: 'scanning' | 'topology' = options.mode;
  let brand = options.brand;
  let scanProgressPct = options.scanProgressPct ?? 18;
  let displayScanPct = options.scanProgressPct ?? 18;
  let topologyReveal = options.mode === 'topology' ? 1 : 0;
  let filterTier: 'ALL' | Tier = options.filterTier ?? 'ALL';
  let selectedNodeId: string | null = options.selectedDomain ?? null;
  let hoveredNodeId: string | null = null;

  let panX = 0;
  let panY = 0;
  let targetPanX = 0;
  let targetPanY = 0;
  let zoom = 1;
  let targetZoom = 1;
  let resettingLayout = false;

  let nodes: GraphNode[] = [];
  let edges: GraphEdge[] = [];
  const nodeById = new Map<string, GraphNode>();
  const adjacency = new Map<string, Set<string>>();
  const activeBranchNodes = new Set<string>();
  const activeBranchEdges = new Set<number>();

  // Cached ambient gradients (zero per-frame allocations)
  let cachedBgCyan: CanvasGradient | null = null;
  let cachedBgAmber: CanvasGradient | null = null;
  let cachedBgW = 0;
  let cachedBgH = 0;
  let cachedBgCx = Number.NaN;
  let cachedBgCy = Number.NaN;
  let cachedBgScale = Number.NaN;

  let dragMode: 'none' | 'node' | 'pan' = 'none';
  let draggedNodeId: string | null = null;
  let dragStartScreenX = 0;
  let dragStartScreenY = 0;
  let dragStartNodeX = 0;
  let dragStartNodeY = 0;
  let dragStartPanX = 0;
  let dragStartPanY = 0;
  let dragMoved = false;

  let disposed = false;
  let isVisible = true;
  let rafId: number | null = null;
  let elapsedSec = 0;
  let lastFrameMs = 0;

  const computeScaleForZoom = (zVal: number) => {
    const scaleX = Math.max(0.45, (_safeBounds.width - 28) / FIELD_SPAN_W);
    const scaleY = Math.max(0.45, (_safeBounds.height - 24) / FIELD_SPAN_H);
    return clamp(Math.min(scaleX, scaleY), 0.5, 1.18) * zVal;
  };

  const getScaleFactor = () => computeScaleForZoom(zoom);
  const worldToScreenX = (wx: number) => _safeBounds.centerX + panX + wx * getScaleFactor();
  const worldToScreenY = (wy: number) => _safeBounds.centerY + panY + wy * getScaleFactor();
  const screenToWorldX = (sx: number) => (sx - _safeBounds.centerX - panX) / getScaleFactor();
  const screenToWorldY = (sy: number) => (sy - _safeBounds.centerY - panY) / getScaleFactor();

  const recomputeHighlights = () => {
    activeBranchNodes.clear();
    activeBranchEdges.clear();

    const focusId = hoveredNodeId || selectedNodeId;
    if (!focusId || !nodeById.has(focusId)) return;

    const focusNode = nodeById.get(focusId)!;
    activeBranchNodes.add(focusId);

    if (focusNode.kind === 'root') {
      for (const n of nodes) activeBranchNodes.add(n.id);
      for (let i = 0; i < edges.length; i++) activeBranchEdges.add(i);
      return;
    }

    if (focusNode.kind === 'lookalike') {
      activeBranchNodes.add('__root__');
      const firstHop = adjacency.get(focusId);
      if (firstHop) {
        for (const nbrId of firstHop) {
          activeBranchNodes.add(nbrId);
          const nbr = nodeById.get(nbrId);
          if (nbr && isPivotKind(nbr.kind)) {
            const secondHop = adjacency.get(nbrId);
            if (secondHop) {
              for (const linkedId of secondHop) {
                const linkedNode = nodeById.get(linkedId);
                if (linkedNode && (linkedNode.kind === 'asn' || linkedNode.kind === 'lookalike')) {
                  activeBranchNodes.add(linkedId);
                }
              }
            }
          }
        }
      }
    } else {
      const connected = adjacency.get(focusId);
      if (connected) {
        for (const nbrId of connected) {
          activeBranchNodes.add(nbrId);
          const nbr = nodeById.get(nbrId);
          if (nbr?.kind === 'ip') {
            const ipNeighbors = adjacency.get(nbrId);
            if (ipNeighbors) {
              for (const domId of ipNeighbors) {
                if (nodeById.get(domId)?.kind === 'lookalike') {
                  activeBranchNodes.add(domId);
                  activeBranchNodes.add('__root__');
                }
              }
            }
          } else if (nbr?.kind === 'lookalike') {
            activeBranchNodes.add('__root__');
          }
        }
      }
    }

    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      if (activeBranchNodes.has(e.fromId) && activeBranchNodes.has(e.toId)) {
        if (
          e.fromId === focusId ||
          e.toId === focusId ||
          e.kind !== 'origin' ||
          focusNode.kind === 'lookalike' ||
          isPivotKind(focusNode.kind)
        ) {
          activeBranchEdges.add(i);
        }
      }
    }
  };

  const buildTopology = (
    nextBrand: string,
    inputNodes: DomainConstellationNodeInput[],
    clusterEdges: DomainClusterEdgeInput[],
    preferredSelected: string | null
  ) => {
    brand = nextBrand;
    nodes = [];
    edges = [];
    nodeById.clear();
    adjacency.clear();

    const addEdge = (edge: GraphEdge) => {
      const duplicate = edges.some(
        (existing) =>
          (existing.fromId === edge.fromId &&
            existing.toId === edge.toId &&
            existing.kind === edge.kind) ||
          (edge.kind === 'cluster' &&
            existing.fromId === edge.toId &&
            existing.toId === edge.fromId &&
            existing.kind === 'cluster')
      );
      if (duplicate) return;
      edges.push(edge);
      if (!adjacency.has(edge.fromId)) adjacency.set(edge.fromId, new Set());
      if (!adjacency.has(edge.toId)) adjacency.set(edge.toId, new Set());
      adjacency.get(edge.fromId)!.add(edge.toId);
      adjacency.get(edge.toId)!.add(edge.fromId);
    };

    const measureLabel = (
      kind: NodeKind,
      displayLabel: string,
      scoreToken: string
    ): { labelW: number; scoreW: number } => {
      ctx.font = kind === 'root' ? FONT_NODE_ROOT : FONT_NODE_LABEL;
      const labelW = ctx.measureText(displayLabel).width;
      ctx.font = FONT_NODE_SCORE;
      const scoreW = scoreToken ? ctx.measureText(scoreToken).width : 0;
      return { labelW, scoreW };
    };

    // 1. Center Hub: Root Target Brand Anchor at (0, 0)
    const rootDisplayLabel = truncateEntityLabel(nextBrand, 20);
    const rootMetrics = measureLabel('root', rootDisplayLabel, '');
    const rootNode: GraphNode = {
      id: '__root__',
      kind: 'root',
      label: nextBrand,
      displayLabel: rootDisplayLabel,
      sublabel: '',
      scoreToken: '',
      domain: null,
      tier: null,
      score: 100,
      radius: 10.5,
      labelW: rootMetrics.labelW,
      scoreW: 0,
      labelDy: 24,
      angle: 0,
      x: 0,
      y: 0,
      homeX: 0,
      homeY: 0,
      pinned: false,
      color: '#38bdf8',
      connectedDomains: inputNodes.map((n) => n.domain),
    };
    nodes.push(rootNode);
    nodeById.set(rootNode.id, rootNode);

    // 2. Inner Ring: Lookalike & Candidate Domains grouped by shared cluster for non-crossing branches
    const limitedDomains = inputNodes.slice(0, 8);

    const clusterKeyFor = (item: DomainConstellationNodeInput): string => {
      if (item.ip) return `ip:${item.ip}`;
      if (item.asn) return `asn:${item.asn}`;
      return `solo:${item.domain}`;
    };

    const groups = new Map<string, DomainConstellationNodeInput[]>();
    for (const item of limitedDomains) {
      const k = clusterKeyFor(item);
      let list = groups.get(k);
      if (!list) {
        list = [];
        groups.set(k, list);
      }
      list.push(item);
    }

    const sortedClusters = Array.from(groups.entries()).sort((a, b) => {
      const maxA = Math.max(...a[1].map((n) => n.score));
      const maxB = Math.max(...b[1].map((n) => n.score));
      return maxB - maxA;
    });

    const orderedItems: DomainConstellationNodeInput[] = [];
    for (const [, members] of sortedClusters) {
      members.sort((a, b) => b.score - a.score);
      for (const m of members) orderedItems.push(m);
    }

    // Balanced radial angles avoiding exact vertical ±90deg axis so labels never collide with hub label
    const count = orderedItems.length;
    const startAngle = -Math.PI * 0.72;
    orderedItems.forEach((item, idx) => {
      const angle =
        count <= 1
          ? -Math.PI * 0.5
          : startAngle + (idx / count) * Math.PI * 2;
      const rRing = INNER_RING_R + (idx % 2 === 0 ? -4 : 10);
      const hx = Math.cos(angle) * rRing;
      const hy = Math.sin(angle) * rRing;

      const tierColor = TIER_COLOR[item.tier];
      const displayLabel = truncateEntityLabel(item.domain, 18);
      const scoreToken =
        item.badgeText !== undefined
          ? item.badgeText
            ? ` ${item.badgeText}`
            : ''
          : ` ${Math.round(item.score)}`;
      const metrics = measureLabel('lookalike', displayLabel, scoreToken);
      const radius = item.tier === 'CRITICAL' ? 8.2 : item.tier === 'HIGH' ? 7.2 : 6.2;

      const node: GraphNode = {
        id: item.domain,
        kind: 'lookalike',
        label: item.domain,
        displayLabel,
        sublabel: '',
        scoreToken,
        domain: item.domain,
        tier: item.tier,
        score: item.score,
        radius,
        labelW: metrics.labelW,
        scoreW: metrics.scoreW,
        labelDy: Math.sin(angle) < -0.5 ? -(radius + 14) : radius + 15,
        angle,
        x: hx,
        y: hy,
        homeX: hx,
        homeY: hy,
        pinned: false,
        color: tierColor,
        connectedDomains: [item.domain],
      };
      nodes.push(node);
      nodeById.set(node.id, node);

      addEdge({
        fromId: '__root__',
        toId: node.id,
        kind: 'origin',
        color: tierColor,
        dashed: false,
        curveOffset: (idx % 2 === 0 ? 1 : -1) * 14,
      });
    });

    // 3. Outer Tier: Linked Infrastructure & Record Entities (IP, ASN, MX, TLS)
    interface PivotAccumulator {
      id: string;
      kind: PivotKind;
      label: string;
      sublabel: string;
      linkedIds: string[];
      connectedDomains: string[];
      angles: number[];
      priority: number;
    }

    const pivotAccum = new Map<string, PivotAccumulator>();
    const registerPivot = (
      id: string,
      kind: PivotKind,
      label: string,
      sublabel: string,
      sourceId: string,
      domainName: string,
      srcAngle: number,
      priority: number
    ) => {
      let acc = pivotAccum.get(id);
      if (!acc) {
        acc = {
          id,
          kind,
          label,
          sublabel,
          linkedIds: [],
          connectedDomains: [],
          angles: [],
          priority,
        };
        pivotAccum.set(id, acc);
      }
      if (!acc.linkedIds.includes(sourceId)) acc.linkedIds.push(sourceId);
      if (!acc.connectedDomains.includes(domainName)) acc.connectedDomains.push(domainName);
      acc.angles.push(srcAngle);
      acc.priority = Math.max(acc.priority, priority);
    };

    orderedItems.forEach((item) => {
      const domNode = nodeById.get(item.domain);
      const domAngle = domNode ? domNode.angle : 0;
      const ipId = item.ip ? `ip:${item.ip}` : null;

      if (ipId && item.ip && (item.tier === 'CRITICAL' || item.tier === 'HIGH' || item.tier === 'WATCH')) {
        registerPivot(
          ipId,
          'ip',
          item.ip,
          item.country ? `HOST IP · ${item.country}` : 'HOST IP',
          item.domain,
          item.domain,
          domAngle,
          item.score + 24
        );
      }

      if (item.asn) {
        const asnId = `asn:${item.asn}`;
        const sourceId = ipId ?? item.domain;
        registerPivot(
          asnId,
          'asn',
          item.asn,
          item.asnOrg ? item.asnOrg : 'BGP ASN',
          sourceId,
          item.domain,
          domAngle,
          item.score + 20
        );
      }

      if (item.mxCount && item.mxCount > 0 && (item.tier === 'CRITICAL' || item.tier === 'HIGH')) {
        registerPivot(
          `mx:${item.domain}`,
          'mx',
          `mail.${item.domain}`,
          'MX RECORD',
          item.domain,
          item.domain,
          domAngle,
          item.score + 16
        );
      }

      if (item.tlsIssuer && item.tier === 'CRITICAL') {
        registerPivot(
          `tls:${item.tlsIssuer}`,
          'tls',
          item.tlsIssuer,
          'TLS ISSUER',
          item.domain,
          item.domain,
          domAngle,
          item.score + 12
        );
      }
    });

    const selectedPivots = Array.from(pivotAccum.values())
      .filter((p) => p.connectedDomains.length >= 2 || p.priority >= 96)
      .sort((a, b) => {
        const sharedDiff = b.connectedDomains.length - a.connectedDomains.length;
        if (sharedDiff !== 0) return sharedDiff;
        return b.priority - a.priority;
      })
      .slice(0, 6);

    // Track per-sector fan offsets so multiple pivots on one lookalike branch cleanly outward
    const kindFanOffset: Record<PivotKind, number> = {
      ip: 0,
      asn: 0.24,
      mx: -0.26,
      tls: 0.34,
    };

    selectedPivots.forEach((p, idx) => {
      // Mean circular angle of connected sources
      let sumCos = 0;
      let sumSin = 0;
      for (const a of p.angles) {
        sumCos += Math.cos(a);
        sumSin += Math.sin(a);
      }
      const baseAngle = Math.atan2(sumSin, sumCos);
      const fanDelta =
        p.connectedDomains.length >= 2 && p.kind === 'ip'
          ? 0
          : kindFanOffset[p.kind] + ((idx % 2 === 0 ? 1 : -1) * 0.06);
      const angle = baseAngle + fanDelta;

      const rOuter = p.kind === 'asn' ? OUTER_RING_R + 14 : OUTER_RING_R - 4;
      const hx = Math.cos(angle) * rOuter;
      const hy = Math.sin(angle) * rOuter;

      const pivotColor = PIVOT_COLORS[p.kind];
      const displayLabel = truncateEntityLabel(p.label, 18);
      const scoreToken = ` ${PIVOT_TAG[p.kind]}`;
      const metrics = measureLabel(p.kind, displayLabel, scoreToken);
      const radius = 6.2;

      const pivotNode: GraphNode = {
        id: p.id,
        kind: p.kind,
        label: p.label,
        displayLabel,
        sublabel: p.sublabel,
        scoreToken,
        domain: null,
        tier: null,
        score: p.connectedDomains.length,
        radius,
        labelW: metrics.labelW,
        scoreW: metrics.scoreW,
        labelDy: Math.sin(angle) < -0.5 ? -(radius + 14) : radius + 15,
        angle,
        x: hx,
        y: hy,
        homeX: hx,
        homeY: hy,
        pinned: false,
        color: pivotColor,
        connectedDomains: p.connectedDomains,
      };
      nodes.push(pivotNode);
      nodeById.set(pivotNode.id, pivotNode);

      for (const srcId of p.linkedIds) {
        if (nodeById.has(srcId)) {
          addEdge({
            fromId: srcId,
            toId: p.id,
            kind: 'infra',
            color: pivotColor,
            dashed: p.kind === 'asn' || p.kind === 'tls',
            curveOffset: (idx % 2 === 0 ? 1 : -1) * 10,
          });
        }
      }
    });

    for (const p of selectedPivots) {
      if (p.kind === 'asn') {
        for (const dom of p.connectedDomains) {
          const alreadyViaIp = p.linkedIds.some(
            (id) => id.startsWith('ip:') && nodeById.has(id) && adjacency.get(id)?.has(dom)
          );
          if (!alreadyViaIp && nodeById.has(dom)) {
            addEdge({
              fromId: dom,
              toId: p.id,
              kind: 'infra',
              color: PIVOT_COLORS.asn,
              dashed: true,
              curveOffset: 12,
            });
          }
        }
      }
    }

    // 4. Cluster Peer Edges between domains sharing edge infrastructure
    for (const cEdge of clusterEdges) {
      if (nodeById.has(cEdge.from) && nodeById.has(cEdge.to)) {
        addEdge({
          fromId: cEdge.from,
          toId: cEdge.to,
          kind: 'cluster',
          color: '#f43f5e',
          dashed: false,
          curveOffset: 16,
        });
      }
    }

    // 5. Deterministic 2D Label + Hub Clearance Pass (zero overlapping labels)
    const getBoxW = (n: GraphNode) => Math.max(76, n.labelW + n.scoreW + 20);
    for (let iter = 0; iter < 72; iter++) {
      for (let i = 1; i < nodes.length; i++) {
        const a = nodes[i];
        const aW = getBoxW(a);

        // Keep every node and label clear of the center hub
        const hubDx = a.homeX;
        const hubDy = a.homeY - 6;
        const minHubDist = a.kind === 'lookalike' ? 88 : 148;
        const distToHub = Math.hypot(hubDx, hubDy) || 1;
        if (distToHub < minHubDist) {
          const push = (minHubDist - distToHub) * 0.45;
          a.homeX += (hubDx / distToHub) * push;
          a.homeY += (hubDy / distToHub) * push;
        }

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const bW = getBoxW(b);
          const dx = b.homeX - a.homeX;
          const dy = b.homeY - a.homeY;
          const needX = Math.min(168, (aW + bW) * 0.54);
          const needY = 40;
          const overlapX = needX - Math.abs(dx);
          const overlapY = needY - Math.abs(dy);

          if (overlapX > 0 && overlapY > 0) {
            const signX = dx === 0 ? (i % 2 === 0 ? 1 : -1) : Math.sign(dx);
            const signY = dy === 0 ? (j % 2 === 0 ? 1 : -1) : Math.sign(dy);
            a.homeX -= overlapX * 0.28 * signX;
            b.homeX += overlapX * 0.28 * signX;
            a.homeY -= Math.min(4, overlapY * 0.25) * signY;
            b.homeY += Math.min(4, overlapY * 0.25) * signY;
          }
        }

        // Constrain gently within the elliptical safe field
        a.homeX = clamp(a.homeX, -214, 214);
        a.homeY = clamp(a.homeY, -196, 196);
        a.labelDy = a.homeY < -118 ? -(a.radius + 14) : a.radius + 15;
      }
    }

    for (const n of nodes) {
      n.x = n.homeX;
      n.y = n.homeY;
    }

    if (preferredSelected && nodeById.has(preferredSelected)) {
      selectedNodeId = preferredSelected;
    } else if (orderedItems[0]) {
      selectedNodeId = orderedItems[0].domain;
    } else {
      selectedNodeId = '__root__';
    }

    recomputeHighlights();
  };

  if (options.mode === 'topology' && options.nodes) {
    buildTopology(
      options.brand,
      options.nodes,
      options.clusterEdges ?? [],
      options.selectedDomain ?? null
    );
  }

  const getDisplayWorldX = (n: GraphNode) =>
    n.pinned || topologyReveal >= 0.999 ? n.x : n.x * topologyReveal;
  const getDisplayWorldY = (n: GraphNode) =>
    n.pinned || topologyReveal >= 0.999 ? n.y : n.y * topologyReveal;

  const getClampedLabelStartX = (n: GraphNode, sx: number) => {
    const totalW = n.labelW + n.scoreW;
    return clamp(sx - totalW * 0.5, _safeBounds.left + 8, _safeBounds.right - 8 - totalW);
  };

  const hitTestNode = (sx: number, sy: number): GraphNode | null => {
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      if (filterTier !== 'ALL' && n.kind === 'lookalike' && n.tier !== filterTier) continue;
      const nx = worldToScreenX(getDisplayWorldX(n));
      const ny = worldToScreenY(getDisplayWorldY(n));
      const distSq = (sx - nx) * (sx - nx) + (sy - ny) * (sy - ny);
      if (distSq <= 289) return n;

      const totalW = n.labelW + n.scoreW;
      const startX = getClampedLabelStartX(n, nx);
      const ly = ny + n.labelDy;
      if (
        sx >= startX - 8 &&
        sx <= startX + totalW + 8 &&
        sy >= ly - 11 &&
        sy <= ly + 11
      ) {
        return n;
      }
    }
    return null;
  };

  const renderFrame = (dtSec: number) => {
    elapsedSec += dtSec;

    const damp = prefersReducedMotion ? 1 : Math.min(1, dtSec * 10);
    panX += (targetPanX - panX) * damp;
    panY += (targetPanY - panY) * damp;
    zoom += (targetZoom - zoom) * damp;

    if (mode === 'scanning') {
      const pctDamp = prefersReducedMotion ? 1 : Math.min(1, dtSec * 8.5);
      displayScanPct += (scanProgressPct - displayScanPct) * pctDamp;
    } else if (topologyReveal < 1) {
      const revealDamp = prefersReducedMotion ? 1 : 1 - Math.exp(-5.4 * dtSec);
      topologyReveal += (1 - topologyReveal) * revealDamp;
      if (topologyReveal > 0.996) topologyReveal = 1;
    }

    if (resettingLayout) {
      let maxDelta = 0;
      for (const n of nodes) {
        n.x += (n.homeX - n.x) * damp;
        n.y += (n.homeY - n.y) * damp;
        const delta = Math.abs(n.homeX - n.x) + Math.abs(n.homeY - n.y);
        if (delta > maxDelta) maxDelta = delta;
      }
      if (
        maxDelta < 0.25 &&
        Math.abs(targetPanX - panX) < 0.25 &&
        Math.abs(targetZoom - zoom) < 0.002
      ) {
        for (const n of nodes) {
          n.x = n.homeX;
          n.y = n.homeY;
          n.pinned = false;
        }
        resettingLayout = false;
      }
    }

    const cx = worldToScreenX(0);
    const cy = worldToScreenY(0);
    const scale = getScaleFactor();

    // 1. Dark Obsidian Stage (#07080A) + Soft Radial Sky-Cyan & Amber Volumetric Glow
    ctx.fillStyle = '#07080A';
    ctx.fillRect(0, 0, width, height);

    if (
      !cachedBgCyan ||
      !cachedBgAmber ||
      cachedBgW !== width ||
      cachedBgH !== height ||
      Math.abs(cachedBgCx - cx) > 0.5 ||
      Math.abs(cachedBgCy - cy) > 0.5 ||
      Math.abs(cachedBgScale - scale) > 0.004
    ) {
      const cyanR = Math.max(width, height) * 0.45;
      const gCyan = ctx.createRadialGradient(cx, cy, 10 * scale, cx, cy, cyanR);
      gCyan.addColorStop(0, 'rgba(56, 189, 248, 0.095)');
      gCyan.addColorStop(0.42, 'rgba(12, 24, 36, 0.24)');
      gCyan.addColorStop(1, 'rgba(7, 8, 10, 0)');
      cachedBgCyan = gCyan;

      const ax = _safeBounds.centerX + _safeBounds.width * 0.24;
      const ay = _safeBounds.centerY + _safeBounds.height * 0.26;
      const amberR = Math.max(width, height) * 0.34;
      const gAmber = ctx.createRadialGradient(ax, ay, 8, ax, ay, amberR);
      gAmber.addColorStop(0, 'rgba(245, 158, 11, 0.04)');
      gAmber.addColorStop(0.55, 'rgba(245, 158, 11, 0.012)');
      gAmber.addColorStop(1, 'rgba(7, 8, 10, 0)');
      cachedBgAmber = gAmber;

      cachedBgW = width;
      cachedBgH = height;
      cachedBgCx = cx;
      cachedBgCy = cy;
      cachedBgScale = scale;
    }

    ctx.fillStyle = cachedBgCyan;
    ctx.fillRect(0, 0, width, height);
    ctx.fillStyle = cachedBgAmber;
    ctx.fillRect(0, 0, width, height);

    // Subtle concentric Maltego transform ring guides around Center Hub
    ctx.save();
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.055)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(cx, cy, INNER_RING_R * scale, 0, Math.PI * 2);
    ctx.stroke();

    ctx.strokeStyle = 'rgba(148, 163, 184, 0.045)';
    ctx.setLineDash([3, 7]);
    ctx.beginPath();
    ctx.arc(cx, cy, OUTER_RING_R * scale, 0, Math.PI * 2);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.restore();

    // 2. Scanning Mode: Progressive Radial Transform Discovery Sweep
    if (mode === 'scanning') {
      const pct = clamp(displayScanPct, 5, 100) / 100;
      const sweepR = OUTER_RING_R * scale;

      if (!prefersReducedMotion) {
        const angle = (elapsedSec * 1.15) % (Math.PI * 2);
        ctx.save();
        ctx.strokeStyle = 'rgba(56, 189, 248, 0.45)';
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(angle) * sweepR, cy + Math.sin(angle) * sweepR);
        ctx.stroke();

        ctx.fillStyle = 'rgba(56, 189, 248, 0.045)';
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, sweepR, angle - 0.45, angle);
        ctx.closePath();
        ctx.fill();
        ctx.restore();
      }

      const probeAngles = [-2.28, -1.24, -0.18, 0.86, 1.9, 2.94];
      const activeCount = Math.max(1, Math.round(pct * probeAngles.length));
      for (let i = 0; i < probeAngles.length; i++) {
        const locked = i < activeCount;
        const rNode = INNER_RING_R * scale;
        const px = cx + Math.cos(probeAngles[i]) * rNode;
        const py = cy + Math.sin(probeAngles[i]) * rNode;

        if (locked) {
          ctx.strokeStyle = i === 0 ? 'rgba(244, 63, 94, 0.42)' : 'rgba(56, 189, 248, 0.28)';
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.moveTo(cx, cy);
          ctx.lineTo(px, py);
          ctx.stroke();
        }

        ctx.beginPath();
        ctx.arc(px, py, locked ? 5.5 : 3.5, 0, Math.PI * 2);
        ctx.fillStyle = '#07080A';
        ctx.fill();
        ctx.strokeStyle = locked ? (i === 0 ? '#f43f5e' : '#38bdf8') : 'rgba(148, 163, 184, 0.26)';
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }

      // Center Hub
      ctx.beginPath();
      ctx.arc(cx, cy, 10.5, 0, Math.PI * 2);
      ctx.fillStyle = '#07080A';
      ctx.fill();
      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 1.8;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(cx, cy, 3, 0, Math.PI * 2);
      ctx.fillStyle = '#e0f2fe';
      ctx.fill();

      ctx.font = FONT_NODE_ROOT;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.strokeStyle = 'rgba(7, 8, 10, 0.96)';
      ctx.lineWidth = 4;
      ctx.strokeText(brand, cx, cy + 24);
      ctx.fillStyle = '#f8fafc';
      ctx.fillText(brand, cx, cy + 24);
      return;
    }

    const focusId = hoveredNodeId || selectedNodeId;
    const hasFocus = activeBranchNodes.size > 0;

    // 3. Radial Transform Vector Connectors (Severity-Coded Branches + Outer Pivots)
    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      const fromNode = nodeById.get(e.fromId);
      const toNode = nodeById.get(e.toId);
      if (!fromNode || !toNode) continue;

      if (filterTier !== 'ALL') {
        const fromHidden = fromNode.kind === 'lookalike' && fromNode.tier !== filterTier;
        const toHidden = toNode.kind === 'lookalike' && toNode.tier !== filterTier;
        if (fromHidden || toHidden) continue;
      }

      const x1 = worldToScreenX(getDisplayWorldX(fromNode));
      const y1 = worldToScreenY(getDisplayWorldY(fromNode));
      const x2 = worldToScreenX(getDisplayWorldX(toNode));
      const y2 = worldToScreenY(getDisplayWorldY(toNode));

      computeQuadraticControl(x1, y1, x2, y2, e.curveOffset * scale, _ctrlPt);

      const isLit = activeBranchEdges.has(i);
      const isDimmed = hasFocus && !isLit;
      const edgeColor = e.color;

      ctx.save();
      if (e.dashed) ctx.setLineDash([3.5, 4.5]);

      if (isLit) {
        ctx.strokeStyle = edgeColor;
        ctx.globalAlpha = 0.2 * topologyReveal;
        ctx.lineWidth = 4.2;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.quadraticCurveTo(_ctrlPt.x, _ctrlPt.y, x2, y2);
        ctx.stroke();

        ctx.globalAlpha = 0.92 * topologyReveal;
        ctx.lineWidth = 1.6;
      } else {
        ctx.strokeStyle = edgeColor;
        ctx.globalAlpha = (isDimmed ? 0.12 : 0.34) * topologyReveal;
        ctx.lineWidth = e.kind === 'origin' ? 1.15 : 1.0;
      }

      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.quadraticCurveTo(_ctrlPt.x, _ctrlPt.y, x2, y2);
      ctx.stroke();
      ctx.setLineDash([]);

      // Directional signal packet along illuminated active branch
      if (isLit && !prefersReducedMotion && topologyReveal > 0.85) {
        const tPulse = (elapsedSec * 0.42 + i * 0.19) % 1;
        evalQuadraticAt(x1, y1, _ctrlPt.x, _ctrlPt.y, x2, y2, tPulse, _pulsePt);

        ctx.globalAlpha = 0.3;
        ctx.fillStyle = edgeColor;
        ctx.beginPath();
        ctx.arc(_pulsePt.x, _pulsePt.y, 4.2, 0, Math.PI * 2);
        ctx.fill();

        ctx.globalAlpha = 0.98;
        ctx.fillStyle = '#f8fafc';
        ctx.beginPath();
        ctx.arc(_pulsePt.x, _pulsePt.y, 1.9, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.restore();
    }

    // 4. Center Hub, Inner Lookalikes, Outer Transform Entities & Non-Overlapping Labels
    const selectPulse = prefersReducedMotion ? 0 : 0.5 + 0.5 * Math.sin(elapsedSec * 2.8);
    const labelRevealAlpha = clamp((topologyReveal - 0.18) / 0.82, 0, 1);

    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (filterTier !== 'ALL' && n.kind === 'lookalike' && n.tier !== filterTier) continue;

      const sx = worldToScreenX(getDisplayWorldX(n));
      const sy = worldToScreenY(getDisplayWorldY(n));
      const vr = n.radius;

      const isSelected = selectedNodeId === n.id;
      const isHovered = hoveredNodeId === n.id;
      const inBranch = activeBranchNodes.has(n.id);
      const isDimmed = hasFocus && !inBranch;
      const isThreatCritical = n.kind === 'lookalike' && n.tier === 'CRITICAL';

      const nodeAlpha =
        (isSelected || isHovered || inBranch || !hasFocus ? 1.0 : 0.28) *
        (n.kind === 'root' ? 1 : 0.25 + 0.75 * topologyReveal);

      ctx.save();
      ctx.globalAlpha = nodeAlpha;

      // Soft ambient disc halo around root, critical, and active nodes
      if (n.kind === 'root' || isSelected || isHovered || isThreatCritical) {
        ctx.fillStyle = n.color;
        ctx.globalAlpha = nodeAlpha * (isSelected || isHovered ? 0.15 : 0.08);
        ctx.beginPath();
        ctx.arc(sx, sy, vr + 9, 0, Math.PI * 2);
        ctx.fill();
        ctx.globalAlpha = nodeAlpha;
      }

      // Calibration outer ring / 4-quadrant reticle on focus
      if (n.kind === 'root' || isSelected || isHovered) {
        const ringR =
          n.kind === 'root'
            ? vr + 6.5
            : vr + 5.5 + (isSelected ? selectPulse * 1.1 : 0);
        ctx.strokeStyle = isSelected ? '#f8fafc' : n.color;
        ctx.lineWidth = isSelected ? 1.3 : 1.0;
        ctx.globalAlpha = nodeAlpha * (isSelected || isHovered ? 0.8 : 0.42);
        if (n.kind === 'root') {
          ctx.beginPath();
          ctx.arc(sx, sy, ringR, 0, Math.PI * 2);
          ctx.stroke();
        } else {
          for (let q = 0; q < 4; q++) {
            const a0 = q * (Math.PI * 0.5) + 0.24;
            ctx.beginPath();
            ctx.arc(sx, sy, ringR, a0, a0 + Math.PI * 0.5 - 0.48);
            ctx.stroke();
          }
        }
        ctx.globalAlpha = nodeAlpha;
      }

      // Entity Node Body
      if (n.kind === 'root' || n.kind === 'lookalike') {
        ctx.beginPath();
        ctx.arc(sx, sy, vr, 0, Math.PI * 2);
        ctx.fillStyle = '#07080A';
        ctx.fill();
        ctx.strokeStyle = isDimmed ? '#475569' : n.color;
        ctx.lineWidth = isSelected ? 2.0 : 1.65;
        ctx.stroke();

        ctx.fillStyle = n.kind === 'root' ? '#e0f2fe' : isDimmed ? '#475569' : n.color;
        ctx.beginPath();
        ctx.arc(
          sx,
          sy,
          n.kind === 'root' ? 3.1 : isSelected || isThreatCritical ? 2.6 : 1.9,
          0,
          Math.PI * 2
        );
        ctx.fill();
      } else {
        drawDiamond(ctx, sx, sy, vr);
        ctx.fillStyle = '#07080A';
        ctx.fill();
        ctx.strokeStyle = isDimmed ? '#475569' : n.color;
        ctx.lineWidth = isSelected ? 1.9 : 1.5;
        ctx.stroke();

        ctx.fillStyle = isDimmed ? '#475569' : n.color;
        ctx.beginPath();
        ctx.arc(sx, sy, 1.8, 0, Math.PI * 2);
        ctx.fill();
      }

      // Unboxed JetBrains Mono Label clamped strictly inside [_safeBounds]
      if (n.kind === 'root' || labelRevealAlpha > 0.05) {
        ctx.globalAlpha = n.kind === 'root' ? nodeAlpha : nodeAlpha * labelRevealAlpha;
        const startX = getClampedLabelStartX(n, sx);
        const ly = clamp(sy + n.labelDy, _safeBounds.top + 10, _safeBounds.bottom - 10);

        ctx.font = n.kind === 'root' ? FONT_NODE_ROOT : FONT_NODE_LABEL;
        ctx.textAlign = 'left';
        ctx.textBaseline = 'middle';
        ctx.strokeStyle = 'rgba(7, 8, 10, 0.96)';
        ctx.lineWidth = 4;
        ctx.lineJoin = 'round';

        const primaryFill =
          isSelected || isHovered
            ? '#ffffff'
            : n.kind === 'root'
              ? '#e0f2fe'
              : n.kind === 'lookalike'
                ? '#cbd5e1'
                : '#94a3b8';

        ctx.strokeText(n.displayLabel, startX, ly);
        ctx.fillStyle = primaryFill;
        ctx.fillText(n.displayLabel, startX, ly);

        if (n.scoreToken) {
          ctx.font = FONT_NODE_SCORE;
          ctx.strokeText(n.scoreToken, startX + n.labelW, ly);
          ctx.fillStyle = isDimmed ? '#64748b' : n.color;
          ctx.fillText(n.scoreToken, startX + n.labelW, ly);
        }
      }

      ctx.restore();
    }
  };

  const renderStatic = () => {
    renderFrame(0);
  };

  const startLoop = () => {
    if (disposed || !isVisible || rafId !== null) return;
    if (prefersReducedMotion) {
      renderStatic();
      return;
    }
    lastFrameMs = performance.now();
    const loop = (now: number) => {
      if (disposed || !isVisible || prefersReducedMotion) {
        rafId = null;
        return;
      }
      const dt = Math.min((now - lastFrameMs) / 1000, 0.05);
      lastFrameMs = now;
      renderFrame(dt);
      rafId = window.requestAnimationFrame(loop);
    };
    rafId = window.requestAnimationFrame(loop);
  };

  const stopLoop = () => {
    if (rafId !== null) {
      window.cancelAnimationFrame(rafId);
      rafId = null;
    }
  };

  let cachedCanvasRect: DOMRect | null = null;
  const invalidateCanvasRect = () => {
    cachedCanvasRect = null;
  };

  const getLocalCoords = (clientX: number, clientY: number) => {
    if (!cachedCanvasRect) {
      cachedCanvasRect = canvas.getBoundingClientRect();
    }
    return {
      sx: clientX - cachedCanvasRect.left,
      sy: clientY - cachedCanvasRect.top,
    };
  };

  const onPointerDown = (e: PointerEvent) => {
    if (e.button !== 0 && e.pointerType === 'mouse') return;
    const { sx, sy } = getLocalCoords(e.clientX, e.clientY);
    dragStartScreenX = sx;
    dragStartScreenY = sy;
    dragMoved = false;

    const hit = mode === 'topology' ? hitTestNode(sx, sy) : null;
    if (hit) {
      topologyReveal = 1;
      dragMode = 'node';
      draggedNodeId = hit.id;
      dragStartNodeX = hit.x;
      dragStartNodeY = hit.y;
      resettingLayout = false;
      canvas.style.cursor = 'grabbing';
    } else {
      dragMode = 'pan';
      draggedNodeId = null;
      dragStartPanX = targetPanX;
      dragStartPanY = targetPanY;
      canvas.style.cursor = 'grabbing';
    }
    try {
      canvas.setPointerCapture(e.pointerId);
    } catch {
      // Ignore synthetic events
    }
  };

  const onPointerMove = (e: PointerEvent) => {
    const { sx, sy } = getLocalCoords(e.clientX, e.clientY);

    if (dragMode === 'node' && draggedNodeId) {
      const node = nodeById.get(draggedNodeId);
      if (node) {
        const dx = sx - dragStartScreenX;
        const dy = sy - dragStartScreenY;
        if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragMoved = true;
        const s = getScaleFactor();
        node.x = dragStartNodeX + dx / s;
        node.y = dragStartNodeY + dy / s;
        node.pinned = true;
        if (prefersReducedMotion) renderStatic();
      }
      return;
    }

    if (dragMode === 'pan') {
      const dx = sx - dragStartScreenX;
      const dy = sy - dragStartScreenY;
      if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragMoved = true;
      targetPanX = dragStartPanX + dx;
      targetPanY = dragStartPanY + dy;
      if (prefersReducedMotion) {
        panX = targetPanX;
        panY = targetPanY;
        renderStatic();
      }
      return;
    }

    if (mode !== 'topology') {
      canvas.style.cursor = 'default';
      return;
    }

    const hit = hitTestNode(sx, sy);
    const nextHoverId = hit ? hit.id : null;
    if (nextHoverId !== hoveredNodeId) {
      hoveredNodeId = nextHoverId;
      recomputeHighlights();
      canvas.style.cursor = hit ? 'pointer' : 'grab';
      options.onHoverDomain?.(hit?.domain ?? null);
      if (prefersReducedMotion) renderStatic();
    }
  };

  const buildInspectInfo = (hit: GraphNode): DomainInspectSelectionInfo => {
    const connectedPivots: DomainInspectConnectedPivot[] = [];
    const seenPivotIds = new Set<string>();
    const pushPivot = (node: GraphNode | undefined) => {
      if (!node || !isPivotKind(node.kind) || seenPivotIds.has(node.id)) return;
      seenPivotIds.add(node.id);
      connectedPivots.push({
        id: node.id,
        kind: node.kind,
        label: node.label,
        sublabel: node.sublabel,
      });
    };

    if (hit.kind === 'root') {
      for (const n of nodes) pushPivot(n);
    } else {
      const firstHop = adjacency.get(hit.id);
      if (firstHop) {
        for (const nbrId of firstHop) {
          const nbr = nodeById.get(nbrId);
          if (nbr && isPivotKind(nbr.kind)) {
            pushPivot(nbr);
            if (nbr.kind === 'ip') {
              const secondHop = adjacency.get(nbr.id);
              if (secondHop) {
                for (const asnId of secondHop) {
                  const asnNode = nodeById.get(asnId);
                  if (asnNode?.kind === 'asn') pushPivot(asnNode);
                }
              }
            }
          }
        }
      }
    }

    const pivot: DomainPivotSelectionInfo | null = isPivotKind(hit.kind)
      ? {
          id: hit.id,
          kind: hit.kind,
          label: hit.label,
          sublabel: hit.sublabel,
          connectedDomains: [...hit.connectedDomains],
        }
      : null;

    return {
      kind: hit.kind,
      id: hit.id,
      domain: hit.domain ?? hit.connectedDomains[0] ?? null,
      pivot,
      connectedPivots,
    };
  };

  const applyNodeSelection = (hit: GraphNode) => {
    selectedNodeId = hit.id;
    recomputeHighlights();
    if (hit.kind === 'lookalike' && hit.domain) {
      options.onSelectPivot?.(null);
      options.onSelectDomain?.(hit.domain);
    } else if (isPivotKind(hit.kind)) {
      options.onSelectDomain?.(null);
      options.onSelectPivot?.({
        id: hit.id,
        kind: hit.kind,
        label: hit.label,
        sublabel: hit.sublabel,
        connectedDomains: [...hit.connectedDomains],
      });
    } else if (hit.kind === 'root') {
      options.onSelectPivot?.(null);
      options.onSelectDomain?.(null);
    }
    options.onInspectNode?.(buildInspectInfo(hit));
  };

  const onPointerUp = (e: PointerEvent) => {
    try {
      if (canvas.hasPointerCapture(e.pointerId)) {
        canvas.releasePointerCapture(e.pointerId);
      }
    } catch {
      // Ignore
    }

    if (!dragMoved && mode === 'topology') {
      const { sx, sy } = getLocalCoords(e.clientX, e.clientY);
      const hit = hitTestNode(sx, sy);
      if (hit) {
        applyNodeSelection(hit);
      } else {
        selectedNodeId = null;
        recomputeHighlights();
        options.onSelectPivot?.(null);
        options.onSelectDomain?.(null);
        options.onInspectNode?.(null);
      }
      if (prefersReducedMotion) renderStatic();
    }

    dragMode = 'none';
    draggedNodeId = null;
    canvas.style.cursor = hoveredNodeId ? 'pointer' : 'grab';
  };

  const onPointerLeave = () => {
    if (hoveredNodeId) {
      hoveredNodeId = null;
      recomputeHighlights();
      options.onHoverDomain?.(null);
      if (prefersReducedMotion) renderStatic();
    }
  };

  const onWheel = (e: WheelEvent) => {
    if (mode !== 'topology') return;
    e.preventDefault();
    const { sx, sy } = getLocalCoords(e.clientX, e.clientY);
    const beforeWx = screenToWorldX(sx);
    const beforeWy = screenToWorldY(sy);

    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    const nextZoom = clamp(targetZoom * factor, 0.55, 2.2);
    const nextScale = computeScaleForZoom(nextZoom);

    targetZoom = nextZoom;
    targetPanX = sx - _safeBounds.centerX - beforeWx * nextScale;
    targetPanY = sy - _safeBounds.centerY - beforeWy * nextScale;

    if (prefersReducedMotion) {
      zoom = targetZoom;
      panX = targetPanX;
      panY = targetPanY;
      renderStatic();
    }
  };

  const onDoubleClick = (e: MouseEvent) => {
    if (mode !== 'topology') return;
    const { sx, sy } = getLocalCoords(e.clientX, e.clientY);
    const hit = hitTestNode(sx, sy);
    if (hit && hit.pinned) {
      hit.x = hit.homeX;
      hit.y = hit.homeY;
      hit.pinned = false;
      if (prefersReducedMotion) renderStatic();
    }
  };

  canvas.addEventListener('pointerdown', onPointerDown);
  canvas.addEventListener('pointermove', onPointerMove);
  canvas.addEventListener('pointerup', onPointerUp);
  canvas.addEventListener('pointercancel', onPointerUp);
  canvas.addEventListener('pointerleave', onPointerLeave);
  canvas.addEventListener('wheel', onWheel, { passive: false });
  canvas.addEventListener('dblclick', onDoubleClick);

  const resizeObserver =
    typeof ResizeObserver !== 'undefined'
      ? new ResizeObserver(() => {
          invalidateCanvasRect();
          resizeCanvas();
          if (prefersReducedMotion) renderStatic();
        })
      : null;
  resizeObserver?.observe(container);
  window.addEventListener('scroll', invalidateCanvasRect, { passive: true });

  let observedIntersecting = true;
  const syncVisibility = () => {
    const hidden = typeof document !== 'undefined' && document.hidden;
    const nextVisible = !hidden && observedIntersecting;
    if (nextVisible === isVisible) return;
    isVisible = nextVisible;
    if (isVisible) startLoop();
    else stopLoop();
  };

  const intersectionObserver =
    typeof IntersectionObserver !== 'undefined'
      ? new IntersectionObserver(
          (entries) => {
            observedIntersecting = entries[0]?.isIntersecting ?? true;
            syncVisibility();
          },
          { threshold: 0.05 }
        )
      : null;
  intersectionObserver?.observe(container);

  const onVisibilityChange = () => syncVisibility();
  document.addEventListener('visibilitychange', onVisibilityChange);

  const onReducedMotionChange = (ev: MediaQueryListEvent) => {
    prefersReducedMotion = ev.matches;
    if (prefersReducedMotion) {
      stopLoop();
      renderStatic();
    } else if (isVisible) {
      startLoop();
    }
  };
  reducedMotionQuery?.addEventListener('change', onReducedMotionChange);

  startLoop();

  return {
    setScanState(nextBrand, nextProgressPct) {
      mode = 'scanning';
      brand = nextBrand;
      scanProgressPct = nextProgressPct;
      topologyReveal = 0;
      if (prefersReducedMotion) {
        displayScanPct = nextProgressPct;
        renderStatic();
      }
    },
    setTopology(nextBrand, nextNodes, nextClusterEdges, nextSelectedDomain) {
      const wasScanning = mode === 'scanning';
      mode = 'topology';
      targetPanX = 0;
      targetPanY = 0;
      targetZoom = 1;
      topologyReveal = prefersReducedMotion || !wasScanning ? 1 : 0;
      buildTopology(nextBrand, nextNodes, nextClusterEdges, nextSelectedDomain);
      if (prefersReducedMotion) renderStatic();
    },
    setSelectedDomain(domain) {
      if (domain === null) {
        selectedNodeId = null;
        recomputeHighlights();
        if (prefersReducedMotion) renderStatic();
        return;
      }
      if (domain && nodeById.has(domain)) {
        selectedNodeId = domain;
        recomputeHighlights();
        if (prefersReducedMotion) renderStatic();
      }
    },
    selectNodeById(id) {
      const hit = nodeById.get(id);
      if (hit) {
        applyNodeSelection(hit);
        if (prefersReducedMotion) renderStatic();
      }
    },
    setFilterTier(tier) {
      filterTier = tier;
      if (prefersReducedMotion) renderStatic();
    },
    setSearchQuery() {
      // Uncluttered transform stage
    },
    resetLayout() {
      targetPanX = 0;
      targetPanY = 0;
      targetZoom = 1;
      resettingLayout = true;
      if (prefersReducedMotion) {
        panX = 0;
        panY = 0;
        zoom = 1;
        for (const n of nodes) {
          n.x = n.homeX;
          n.y = n.homeY;
          n.pinned = false;
        }
        resettingLayout = false;
        renderStatic();
      }
    },
    zoomIn() {
      targetZoom = clamp(targetZoom * 1.22, 0.55, 2.2);
      if (prefersReducedMotion) {
        zoom = targetZoom;
        renderStatic();
      }
    },
    zoomOut() {
      targetZoom = clamp(targetZoom * 0.82, 0.55, 2.2);
      if (prefersReducedMotion) {
        zoom = targetZoom;
        renderStatic();
      }
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      stopLoop();
      canvas.removeEventListener('pointerdown', onPointerDown);
      canvas.removeEventListener('pointermove', onPointerMove);
      canvas.removeEventListener('pointerup', onPointerUp);
      canvas.removeEventListener('pointercancel', onPointerUp);
      canvas.removeEventListener('pointerleave', onPointerLeave);
      canvas.removeEventListener('wheel', onWheel);
      canvas.removeEventListener('dblclick', onDoubleClick);
      window.removeEventListener('scroll', invalidateCanvasRect);
      resizeObserver?.disconnect();
      intersectionObserver?.disconnect();
      document.removeEventListener('visibilitychange', onVisibilityChange);
      reducedMotionQuery?.removeEventListener('change', onReducedMotionChange);
      canvas.remove();
    },
  };
}
