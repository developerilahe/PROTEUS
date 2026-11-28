import type { Tier } from '../types/proteus-api.ts';

export interface DomainConstellationNodeInput {
  domain: string;
  tier: Tier;
  score: number;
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

export interface DomainPivotSelectionInfo {
  id: string;
  kind: 'ip' | 'asn' | 'mx';
  label: string;
  sublabel: string;
  connectedDomains: string[];
}

export interface DomainInspectConnectedPivot {
  id: string;
  kind: 'ip' | 'asn' | 'mx';
  label: string;
  sublabel: string;
}

export interface DomainInspectSelectionInfo {
  kind: 'root' | 'lookalike' | 'ip' | 'asn' | 'mx';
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

type NodeKind = 'root' | 'lookalike' | 'ip' | 'asn' | 'mx';

interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
  sublabel: string;
  domain: string | null;
  tier: Tier | null;
  score: number;
  radius: number;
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
  kind: 'vector' | 'infra' | 'cluster';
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

const TIER_ORBIT: Record<Tier, number> = {
  CRITICAL: 152,
  HIGH: 188,
  WATCH: 220,
  LOW: 248,
};

const PIVOT_COLORS: Record<Exclude<NodeKind, 'root' | 'lookalike'>, string> = {
  ip: '#7dd3fc',
  asn: '#38bdf8',
  mx: '#f59e0b',
};

const NODE_GLOW_OUTER: Record<string, string> = {
  '#f43f5e': 'rgba(244, 63, 94, 0.11)',
  '#f59e0b': 'rgba(245, 158, 11, 0.1)',
  '#38bdf8': 'rgba(56, 189, 248, 0.1)',
  '#7dd3fc': 'rgba(125, 211, 252, 0.1)',
  '#64748b': 'rgba(100, 116, 139, 0.08)',
};

const NODE_GLOW_INNER: Record<string, string> = {
  '#f43f5e': 'rgba(244, 63, 94, 0.24)',
  '#f59e0b': 'rgba(245, 158, 11, 0.22)',
  '#38bdf8': 'rgba(56, 189, 248, 0.22)',
  '#7dd3fc': 'rgba(125, 211, 252, 0.2)',
  '#64748b': 'rgba(100, 116, 139, 0.16)',
};

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function clamp(v: number, min: number, max: number): number {
  return v < min ? min : v > max ? max : v;
}

function createIconPaths(): Record<NodeKind, Path2D | null> {
  if (typeof Path2D === 'undefined') {
    return {
      root: null,
      lookalike: null,
      ip: null,
      asn: null,
      mx: null,
    };
  }
  return {
    root: new Path2D('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M12 8v4 M12 15h.01'),
    lookalike: new Path2D('M12 3l9 9-9 9-9-9 9-9z M12 8v8 M8 12h8'),
    ip: new Path2D('M3 4h18v6H3z M3 14h18v6H3z M7 7h.01 M7 17h.01'),
    asn: new Path2D(
      'M12 6a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4z M5.5 21a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4z M18.5 21a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4z M12 6v5 M12 11l-5.2 6 M12 11l5.2 6'
    ),
    mx: new Path2D('M3 5h18v14H3z M3 7l9 6 9-6'),
  };
}

const ICON_PATHS = createIconPaths();
const CRITICAL_ALERT_PATH =
  typeof Path2D !== 'undefined'
    ? new Path2D('M12 2l9 5v10l-9 5-9-5V7l9-5z M12 8v5 M12 16h.01')
    : null;

function isPivotKind(kind: NodeKind): kind is Exclude<NodeKind, 'root' | 'lookalike'> {
  return kind !== 'root' && kind !== 'lookalike';
}

// Keep nodes away from the narrow downward sector under the root icon where the root label sits
function steerClearOfRootLabelSector(angle: number): number {
  const twoPi = Math.PI * 2;
  const norm = ((angle % twoPi) + twoPi) % twoPi;
  const down = Math.PI * 0.5;
  const clearance = 0.34;
  if (Math.abs(norm - down) < clearance) {
    return norm >= down ? down + clearance : down - clearance;
  }
  return angle;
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

  const resizeCanvas = () => {
    width = Math.max(container.clientWidth || 860, 320);
    height = Math.max(container.clientHeight || 540, 360);
    dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  resizeCanvas();

  // Scene & interaction state
  let mode: 'scanning' | 'topology' = options.mode;
  let brand = options.brand;
  let scanProgressPct = options.scanProgressPct ?? 18;
  let displayScanPct = options.scanProgressPct ?? 18;
  let topologyReveal = options.mode === 'topology' ? 1 : 0;
  let filterTier: 'ALL' | Tier = options.filterTier ?? 'ALL';
  let selectedNodeId: string | null = options.selectedDomain ?? null;
  let hoveredNodeId: string | null = null;

  // Pan & zoom camera state (smoothly damped)
  let panX = 0;
  let panY = 0;
  let targetPanX = 0;
  let targetPanY = 0;
  let zoom = 1;
  let targetZoom = 1;
  let resettingLayout = false;

  // Graph structures
  let nodes: GraphNode[] = [];
  let edges: GraphEdge[] = [];
  const nodeById = new Map<string, GraphNode>();
  const adjacency = new Map<string, Set<string>>();
  const activeBranchNodes = new Set<string>();
  const activeBranchEdges = new Set<number>();

  // Cached hero-matched backdrop gradients (zero per-frame allocations in steady state)
  let cachedBgCyan: CanvasGradient | null = null;
  let cachedBgAmber: CanvasGradient | null = null;
  let cachedBgW = 0;
  let cachedBgH = 0;
  let cachedBgCx = Number.NaN;
  let cachedBgCy = Number.NaN;
  let cachedBgScale = Number.NaN;

  // Pointer state
  let dragMode: 'none' | 'node' | 'pan' = 'none';
  let draggedNodeId: string | null = null;
  let dragStartScreenX = 0;
  let dragStartScreenY = 0;
  let dragStartNodeX = 0;
  let dragStartNodeY = 0;
  let dragStartPanX = 0;
  let dragStartPanY = 0;
  let dragMoved = false;

  // Frame loop control
  let disposed = false;
  let isVisible = true;
  let rafId: number | null = null;
  let elapsedSec = 0;
  let lastFrameMs = 0;

  const computeScaleForZoom = (zVal: number) => {
    const safeCenterW = width >= 1040 ? Math.max(460, width - Math.min(680, width * 0.42)) : width;
    const baseSpan = Math.min(safeCenterW / 660, height / 640);
    return clamp(baseSpan, 0.72, 1.2) * zVal;
  };

  const getScaleFactor = () => computeScaleForZoom(zoom);

  const worldToScreenX = (wx: number) => width * 0.5 + panX + wx * getScaleFactor();
  const worldToScreenY = (wy: number) => height * 0.5 + panY + wy * getScaleFactor();
  const screenToWorldX = (sx: number) => (sx - width * 0.5 - panX) / getScaleFactor();
  const screenToWorldY = (sy: number) => (sy - height * 0.5 - panY) / getScaleFactor();

  const recomputeHighlights = () => {
    activeBranchNodes.clear();
    activeBranchEdges.clear();

    const focusId = hoveredNodeId || selectedNodeId;
    if (!focusId || !nodeById.has(focusId)) return;

    const focusNode = nodeById.get(focusId)!;
    activeBranchNodes.add(focusId);
    activeBranchNodes.add('__root__');

    if (focusNode.kind === 'root') {
      for (const n of nodes) activeBranchNodes.add(n.id);
      for (let i = 0; i < edges.length; i++) activeBranchEdges.add(i);
      return;
    }

    if (focusNode.kind === 'lookalike') {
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
                }
              }
            }
          }
        }
      }
    }

    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      if (activeBranchNodes.has(e.fromId) && activeBranchNodes.has(e.toId)) {
        if (
          e.fromId === '__root__' ||
          e.fromId === focusId ||
          e.toId === focusId ||
          e.kind === 'cluster' ||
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
          (existing.fromId === edge.fromId && existing.toId === edge.toId && existing.kind === edge.kind) ||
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

    const rootNode: GraphNode = {
      id: '__root__',
      kind: 'root',
      label: nextBrand,
      sublabel: 'ROOT DOMAIN',
      domain: null,
      tier: null,
      score: 100,
      radius: 28,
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

    const limitedDomains = inputNodes.slice(0, 8);
    const baseAngleOffset = -Math.PI * 0.72;

    // 1. Place Lookalike Domain nodes radially around the Root Core (avoiding root label cone)
    const lookalikeAngles = new Map<string, number>();
    limitedDomains.forEach((item, idx) => {
      const count = Math.max(limitedDomains.length, 1);
      const jitter = ((hashString(item.domain) % 100) / 100 - 0.5) * 0.1;
      const rawAngle = baseAngleOffset + (idx / count) * Math.PI * 2 + jitter;
      const angle = steerClearOfRootLabelSector(rawAngle);
      const orbit = TIER_ORBIT[item.tier] ?? 206;
      const hx = Math.cos(angle) * orbit;
      const hy = Math.sin(angle) * orbit;
      lookalikeAngles.set(item.domain, angle);

      const node: GraphNode = {
        id: item.domain,
        kind: 'lookalike',
        label: item.domain,
        sublabel: item.mutationType || item.tier,
        domain: item.domain,
        tier: item.tier,
        score: item.score,
        radius: item.tier === 'CRITICAL' ? 20 : item.tier === 'HIGH' ? 18 : 16,
        x: hx,
        y: hy,
        homeX: hx,
        homeY: hy,
        pinned: false,
        color: TIER_COLOR[item.tier],
        connectedDomains: [item.domain],
      };
      nodes.push(node);
      nodeById.set(node.id, node);

      addEdge({
        fromId: '__root__',
        toId: node.id,
        kind: 'vector',
        color: TIER_COLOR[item.tier],
        dashed: item.tier === 'LOW',
        curveOffset: (idx % 2 === 0 ? 1 : -1) * 14,
      });
    });

    // 2. Direct & Shared Primary Pivot Nodes ONLY (IP, shared ASN, active MX — zero unlabelled peripheral clutter)
    interface PivotAccumulator {
      id: string;
      kind: Exclude<NodeKind, 'root' | 'lookalike'>;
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
      kind: Exclude<NodeKind, 'root' | 'lookalike'>,
      label: string,
      sublabel: string,
      sourceId: string,
      domainName: string,
      angle: number,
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
      acc.angles.push(angle);
      acc.priority = Math.max(acc.priority, priority);
    };

    limitedDomains.forEach((item, idx) => {
      const domAngle = lookalikeAngles.get(item.domain) ?? (idx / 6) * Math.PI * 2;
      const ipId = item.ip ? `ip:${item.ip}` : null;

      if (ipId && item.ip && (item.tier === 'CRITICAL' || item.tier === 'HIGH' || item.tier === 'WATCH')) {
        registerPivot(
          ipId,
          'ip',
          item.ip,
          item.country ? `HOST IP · ${item.country}` : 'HOST IP',
          item.domain,
          item.domain,
          domAngle - 0.12,
          item.score + 20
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
          domAngle + 0.12,
          item.score + 16
        );
      }

      if (item.mxCount && item.mxCount > 0 && (item.tier === 'CRITICAL' || item.tier === 'HIGH')) {
        registerPivot(
          `mx:${item.domain}`,
          'mx',
          `mail.${item.domain}`,
          'MX ROUTE',
          item.domain,
          item.domain,
          domAngle + 0.22,
          item.score + 12
        );
      }
    });

    // Retain shared pivots (linked to >= 2 domains) plus primary critical/high IP/ASN/MX pivots (max 6 pivots)
    const selectedPivots = Array.from(pivotAccum.values())
      .filter((p) => p.connectedDomains.length >= 2 || p.priority >= 96)
      .sort((a, b) => {
        const sharedDiff = b.connectedDomains.length - a.connectedDomains.length;
        if (sharedDiff !== 0) return sharedDiff;
        return b.priority - a.priority;
      })
      .slice(0, 6);

    selectedPivots.forEach((p, idx) => {
      let sumCos = 0;
      let sumSin = 0;
      for (const a of p.angles) {
        sumCos += Math.cos(a);
        sumSin += Math.sin(a);
      }
      const rawMeanAngle = Math.atan2(sumSin, sumCos) + (p.kind === 'asn' ? 0.14 : -0.1);
      const meanAngle = steerClearOfRootLabelSector(rawMeanAngle);
      const ringRadius = p.kind === 'asn' ? 302 : 272;
      const hx = Math.cos(meanAngle) * ringRadius;
      const hy = Math.sin(meanAngle) * ringRadius;

      const pivotNode: GraphNode = {
        id: p.id,
        kind: p.kind,
        label: p.label,
        sublabel: p.sublabel,
        domain: null,
        tier: null,
        score: p.connectedDomains.length,
        radius: 15,
        x: hx,
        y: hy,
        homeX: hx,
        homeY: hy,
        pinned: false,
        color: PIVOT_COLORS[p.kind],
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
            color: PIVOT_COLORS[p.kind],
            dashed: p.kind !== 'ip',
            curveOffset: idx % 2 === 0 ? 10 : -10,
          });
        }
      }
    });

    // If an ASN pivot's IP parent wasn't selected, link ASN directly to its connected lookalike domains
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
              color: PIVOT_COLORS[p.kind],
              dashed: true,
              curveOffset: 10,
            });
          }
        }
      }
    }

    // 3. Shared cluster edges between lookalike domains
    for (const cEdge of clusterEdges) {
      if (nodeById.has(cEdge.from) && nodeById.has(cEdge.to)) {
        addEdge({
          fromId: cEdge.from,
          toId: cEdge.to,
          kind: 'cluster',
          color: '#f59e0b',
          dashed: true,
          curveOffset: 28,
        });
      }
    }

    // 4. Deterministic collision separation + ensure no lookalike sits under root label zone
    for (let iter = 0; iter < 42; iter++) {
      for (let i = 1; i < nodes.length; i++) {
        const a = nodes[i];
        if (Math.abs(a.homeX) < 62 && a.homeY > 0 && a.homeY < 96) {
          a.homeX += a.homeX >= 0 ? 18 : -18;
        }
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = b.homeX - a.homeX;
          const dy = b.homeY - a.homeY;
          const distSq = dx * dx + dy * dy;
          const minSep = a.kind === 'lookalike' && b.kind === 'lookalike' ? 128 : 106;
          if (distSq < minSep * minSep) {
            const dist = Math.sqrt(distSq) || 0.01;
            const push = ((minSep - dist) * 0.34) / dist;
            const ox = dx * push;
            const oy = dy * push;
            a.homeX -= ox;
            a.homeY -= oy;
            b.homeX += ox;
            b.homeY += oy;
          }
        }
      }
    }
    for (const n of nodes) {
      n.x = n.homeX;
      n.y = n.homeY;
    }

    if (preferredSelected && nodeById.has(preferredSelected)) {
      selectedNodeId = preferredSelected;
    } else if (limitedDomains[0]) {
      selectedNodeId = limitedDomains[0].domain;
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

  const drawIcon = (kind: NodeKind, tier: Tier | null, sx: number, sy: number, r: number, strokeStyle: string) => {
    const path = kind === 'lookalike' && tier === 'CRITICAL' && CRITICAL_ALERT_PATH ? CRITICAL_ALERT_PATH : ICON_PATHS[kind];
    if (!path) return;
    const iconSize = r * 1.12;
    const scale = iconSize / 24;
    ctx.save();
    ctx.translate(sx, sy);
    ctx.scale(scale, scale);
    ctx.translate(-12, -12);
    ctx.strokeStyle = strokeStyle;
    ctx.lineWidth = 2.0;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.stroke(path);
    ctx.restore();
  };

  const getDisplayWorldX = (n: GraphNode) =>
    n.pinned || topologyReveal >= 0.999 ? n.x : n.x * topologyReveal;
  const getDisplayWorldY = (n: GraphNode) =>
    n.pinned || topologyReveal >= 0.999 ? n.y : n.y * topologyReveal;

  const hitTestNode = (sx: number, sy: number): GraphNode | null => {
    const scale = getScaleFactor();
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      if (filterTier !== 'ALL' && n.kind === 'lookalike' && n.tier !== filterTier) continue;
      const nx = worldToScreenX(getDisplayWorldX(n));
      const ny = worldToScreenY(getDisplayWorldY(n));
      const hitR = Math.max(n.radius * scale + 8, 20);
      const dx = sx - nx;
      const dy = sy - ny;
      if (dx * dx + dy * dy <= hitR * hitR) {
        return n;
      }
    }
    return null;
  };

  const tracePolygonPath = (cxPos: number, cyPos: number, r: number, sides: number, rotOffset = 0) => {
    ctx.beginPath();
    for (let s = 0; s < sides; s++) {
      const a = rotOffset + (s / sides) * Math.PI * 2;
      const px = cxPos + Math.cos(a) * r;
      const py = cyPos + Math.sin(a) * r;
      if (s === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
    }
    ctx.closePath();
  };

  const traceChamferSquarePath = (cxPos: number, cyPos: number, r: number, chamfer: number) => {
    const c = Math.min(chamfer, r * 0.45);
    ctx.beginPath();
    ctx.moveTo(cxPos - r + c, cyPos - r);
    ctx.lineTo(cxPos + r - c, cyPos - r);
    ctx.lineTo(cxPos + r, cyPos - r + c);
    ctx.lineTo(cxPos + r, cyPos + r - c);
    ctx.lineTo(cxPos + r - c, cyPos + r);
    ctx.lineTo(cxPos - r + c, cyPos + r);
    ctx.lineTo(cxPos - r, cyPos + r - c);
    ctx.lineTo(cxPos - r, cyPos - r + c);
    ctx.closePath();
  };

  const tracePivotShape = (kind: Exclude<NodeKind, 'root' | 'lookalike'>, sx: number, sy: number, r: number) => {
    if (kind === 'ip') {
      tracePolygonPath(sx, sy, r * 1.12, 4, 0);
    } else if (kind === 'asn') {
      tracePolygonPath(sx, sy, r * 1.06, 6, Math.PI / 6);
    } else {
      traceChamferSquarePath(sx, sy, r * 0.96, r * 0.36);
    }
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
      const revealDamp = prefersReducedMotion ? 1 : 1 - Math.exp(-5.8 * dtSec);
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
      if (maxDelta < 0.25 && Math.abs(targetPanX - panX) < 0.25 && Math.abs(targetZoom - zoom) < 0.002) {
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

    // 1. Hero-Matched Obsidian Background (#050608) + Restrained Radial Sky-Cyan & Amber Depth
    ctx.fillStyle = '#050608';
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
      const cyanR = Math.max(width, height) * 0.52;
      const gCyan = ctx.createRadialGradient(cx, cy, 12 * scale, cx, cy, cyanR);
      gCyan.addColorStop(0, 'rgba(56, 189, 248, 0.085)');
      gCyan.addColorStop(0.38, 'rgba(12, 25, 36, 0.24)');
      gCyan.addColorStop(1, 'rgba(5, 6, 8, 0)');
      cachedBgCyan = gCyan;

      const ax = width * 0.82;
      const ay = height * 0.78;
      const amberR = Math.max(width, height) * 0.44;
      const gAmber = ctx.createRadialGradient(ax, ay, 8, ax, ay, amberR);
      gAmber.addColorStop(0, 'rgba(245, 158, 11, 0.05)');
      gAmber.addColorStop(0.55, 'rgba(245, 158, 11, 0.014)');
      gAmber.addColorStop(1, 'rgba(5, 6, 8, 0)');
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

    // Subtle architectural concentric orbit rings, degree ticks & crosshair axes
    const ringRadii = [152, 220, 294];
    for (let rIdx = 0; rIdx < ringRadii.length; rIdx++) {
      ctx.strokeStyle =
        rIdx === 1 ? 'rgba(56, 189, 248, 0.095)' : 'rgba(148, 163, 184, 0.055)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.arc(cx, cy, ringRadii[rIdx] * scale, 0, Math.PI * 2);
      ctx.stroke();
    }

    // Precision degree tick marks on middle reticle ring
    const tickRIn = 216 * scale;
    const tickROut = 224 * scale;
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.14)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let tIdx = 0; tIdx < 24; tIdx++) {
      const a = (tIdx / 24) * Math.PI * 2;
      const ca = Math.cos(a);
      const sa = Math.sin(a);
      ctx.moveTo(cx + ca * tickRIn, cy + sa * tickRIn);
      ctx.lineTo(cx + ca * tickROut, cy + sa * tickROut);
    }
    ctx.stroke();

    ctx.strokeStyle = 'rgba(148, 163, 184, 0.04)';
    ctx.beginPath();
    ctx.moveTo(cx - 310 * scale, cy);
    ctx.lineTo(cx + 310 * scale, cy);
    ctx.moveTo(cx, cy - 310 * scale);
    ctx.lineTo(cx, cy + 310 * scale);
    ctx.stroke();

    // 2. Kinetic Scanning Telemetry Mode (when scanning is in progress)
    if (mode === 'scanning') {
      const pct = clamp(displayScanPct, 5, 100) / 100;
      const sweepAngle = elapsedSec * 2.15;
      const scanRadius = 152 * scale;

      if (!prefersReducedMotion) {
        const pulse = (elapsedSec * 0.72) % 1;
        ctx.strokeStyle = `rgba(56, 189, 248, ${(0.34 * (1 - pulse)).toFixed(3)})`;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(cx, cy, (36 + pulse * 172) * scale, 0, Math.PI * 2);
        ctx.stroke();

        ctx.strokeStyle = 'rgba(56, 189, 248, 0.56)';
        ctx.lineWidth = 2.1;
        ctx.beginPath();
        ctx.arc(cx, cy, scanRadius, sweepAngle - 1.05, sweepAngle);
        ctx.stroke();

        ctx.strokeStyle = 'rgba(245, 158, 11, 0.34)';
        ctx.lineWidth = 1.3;
        ctx.beginPath();
        ctx.arc(cx, cy, 220 * scale, -sweepAngle * 0.7 - 0.55, -sweepAngle * 0.7);
        ctx.stroke();
      }

      ctx.strokeStyle = 'rgba(56, 189, 248, 0.22)';
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(cx, cy, 34 * scale, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 2.4;
      ctx.beginPath();
      ctx.arc(cx, cy, 34 * scale, -Math.PI * 0.5, -Math.PI * 0.5 + pct * Math.PI * 2);
      ctx.stroke();

      const probeCount = 6;
      const activeProbes = Math.max(1, Math.round(pct * probeCount));
      for (let i = 0; i < probeCount; i++) {
        const a = -Math.PI / 2 + (i / probeCount) * Math.PI * 2 + (prefersReducedMotion ? 0 : elapsedSec * 0.28);
        const px = cx + Math.cos(a) * scanRadius;
        const py = cy + Math.sin(a) * scanRadius;
        const locked = i < activeProbes;

        ctx.strokeStyle = locked ? 'rgba(56, 189, 248, 0.46)' : 'rgba(100, 116, 139, 0.16)';
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(px, py);
        ctx.stroke();

        ctx.fillStyle = '#070b11';
        ctx.strokeStyle = locked ? (i === 0 ? '#f59e0b' : '#38bdf8') : '#475569';
        ctx.lineWidth = 1.7;
        tracePolygonPath(px, py, (locked ? 10.5 : 8) * scale, locked ? 4 : 8, locked ? 0 : Math.PI / 8);
        ctx.fill();
        ctx.stroke();

        if (locked) {
          ctx.fillStyle = i === 0 ? '#f59e0b' : '#7dd3fc';
          tracePolygonPath(px, py, 3.2 * scale, 4, 0);
          ctx.fill();
        }
      }

      tracePolygonPath(cx, cy, 25 * scale, 8, Math.PI / 8);
      ctx.fillStyle = '#08121d';
      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 2.2;
      ctx.fill();
      ctx.stroke();
      drawIcon('root', null, cx, cy, 22 * scale, '#7dd3fc');

      ctx.font = '700 12px "JetBrains Mono", monospace';
      ctx.fillStyle = '#f8fafc';
      ctx.textAlign = 'center';
      ctx.fillText(brand, cx, cy + 44 * scale);
      return;
    }

    const revealScale = 0.25 + 0.75 * topologyReveal;

    // 3. OSINT Spider Edges (curved spline routing + glowing comet signal pulses)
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

      let x1 = worldToScreenX(getDisplayWorldX(fromNode));
      let y1 = worldToScreenY(getDisplayWorldY(fromNode));
      const x2 = worldToScreenX(getDisplayWorldX(toNode));
      const y2 = worldToScreenY(getDisplayWorldY(toNode));

      const dxRaw = x2 - x1;
      const dyRaw = y2 - y1;
      const len = Math.sqrt(dxRaw * dxRaw + dyRaw * dyRaw) || 1;
      const ux = dxRaw / len;
      const uy = dyRaw / len;

      const startPad = fromNode.radius * scale + 4;
      x1 += ux * startPad;
      y1 += uy * startPad;

      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;
      const nx = -uy;
      const ny = ux;

      let curveOffset = e.curveOffset;
      if (e.kind === 'cluster') {
        const dotOut = nx * (mx - cx) + ny * (my - cy);
        curveOffset = (dotOut >= 0 ? 1 : -1) * Math.abs(e.curveOffset);
      } else if (fromNode.kind === 'root' && y2 > cy && Math.abs(x2 - cx) < 70 * scale) {
        const pushSign = nx * (x2 >= cx ? 1 : -1) >= 0 ? 1 : -1;
        curveOffset = pushSign * 34;
      }

      const cpx = mx + nx * curveOffset * scale;
      const cpy = my + ny * curveOffset * scale;

      const isLit = activeBranchEdges.has(i);
      const isPrimaryThreatEdge =
        e.kind === 'vector' && (toNode.tier === 'CRITICAL' || toNode.tier === 'HIGH');

      ctx.save();
      ctx.strokeStyle = e.color;
      if (e.dashed) ctx.setLineDash([5, 5]);

      // Subtle wide under-glow beam on active or high-threat links
      if (isLit || isPrimaryThreatEdge) {
        ctx.globalAlpha = (isLit ? 0.16 : 0.08) * topologyReveal;
        ctx.lineWidth = isLit ? 5.2 : 3.6;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.quadraticCurveTo(cpx, cpy, x2, y2);
        ctx.stroke();
      }

      // Crisp inner spline trace
      ctx.globalAlpha = (isLit ? 0.94 : isPrimaryThreatEdge ? 0.52 : 0.34) * topologyReveal;
      ctx.lineWidth = isLit ? 2.1 : 1.25;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.quadraticCurveTo(cpx, cpy, x2, y2);
      ctx.stroke();
      ctx.setLineDash([]);

      // Directional chevron pointer near target node
      const targetAngle = Math.atan2(y2 - cpy, x2 - cpx);
      const arrowStop = toNode.radius * scale + 6;
      const ax = x2 - Math.cos(targetAngle) * arrowStop;
      const ay = y2 - Math.sin(targetAngle) * arrowStop;
      ctx.fillStyle = e.color;
      ctx.beginPath();
      ctx.moveTo(ax, ay);
      ctx.lineTo(ax - Math.cos(targetAngle - 0.38) * 7, ay - Math.sin(targetAngle - 0.38) * 7);
      ctx.lineTo(ax - Math.cos(targetAngle) * 4.2, ay - Math.sin(targetAngle) * 4.2);
      ctx.lineTo(ax - Math.cos(targetAngle + 0.38) * 7, ay - Math.sin(targetAngle + 0.38) * 7);
      ctx.closePath();
      ctx.fill();

      // Smooth multi-segment tapered signal pulse along active & priority threat splines
      if ((isLit || isPrimaryThreatEdge) && !prefersReducedMotion && topologyReveal > 0.85) {
        const speed = isLit ? 0.56 : 0.34;
        const tHead = (elapsedSec * speed + i * 0.21) % 1;
        for (let step = 3; step >= 0; step--) {
          const ts = tHead - step * 0.024;
          if (ts < 0) continue;
          const omt = 1 - ts;
          const px = omt * omt * x1 + 2 * omt * ts * cpx + ts * ts * x2;
          const py = omt * omt * y1 + 2 * omt * ts * cpy + ts * ts * y2;
          const pulseScale = isLit ? 1 : 0.72;
          ctx.globalAlpha = (step === 0 ? 0.96 : step === 1 ? 0.55 : step === 2 ? 0.28 : 0.12) * pulseScale;
          ctx.fillStyle = step === 0 ? '#f8fafc' : e.color;
          ctx.beginPath();
          ctx.arc(px, py, (2.7 - step * 0.45) * pulseScale, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      ctx.restore();
    }

    // 4. Bespoke Faceted Obsidian OSINT Nodes (Zero generic plain circles)
    const selectPulse = prefersReducedMotion ? 0 : 0.5 + 0.5 * Math.sin(elapsedSec * 3.2);
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (filterTier !== 'ALL' && n.kind === 'lookalike' && n.tier !== filterTier) continue;

      const sx = worldToScreenX(getDisplayWorldX(n));
      const sy = worldToScreenY(getDisplayWorldY(n));
      const r = n.radius * scale * (n.kind === 'root' ? 1 : revealScale);

      const isSelected = selectedNodeId === n.id;
      const isHovered = hoveredNodeId === n.id;
      const inBranch = activeBranchNodes.has(n.id);

      const outerGlow = NODE_GLOW_OUTER[n.color] ?? 'rgba(56, 189, 248, 0.1)';
      const innerGlow = NODE_GLOW_INNER[n.color] ?? 'rgba(56, 189, 248, 0.2)';

      ctx.save();
      ctx.globalAlpha =
        (isSelected || isHovered || inBranch || n.kind === 'root' ? 1 : 0.92) *
        (n.kind === 'root' ? 1 : 0.2 + 0.8 * topologyReveal);

      // Soft multi-layer faceted aura halo matching node geometry
      if (n.kind === 'root' || n.kind === 'lookalike' || isSelected || isHovered) {
        const auraExtra = isSelected ? 10 + selectPulse * 2.5 : n.kind === 'root' ? 13 : 8;
        ctx.fillStyle = outerGlow;
        if (isPivotKind(n.kind)) {
          tracePivotShape(n.kind, sx, sy, r + auraExtra);
        } else {
          tracePolygonPath(sx, sy, r + auraExtra, 8, Math.PI / 8);
        }
        ctx.fill();

        ctx.fillStyle = innerGlow;
        if (isPivotKind(n.kind)) {
          tracePivotShape(n.kind, sx, sy, r + 4.5);
        } else {
          tracePolygonPath(sx, sy, r + 4.5, 8, Math.PI / 8);
        }
        ctx.fill();
      }

      // Active / hovered chamfered focus bracket frame
      if (isSelected || isHovered) {
        ctx.strokeStyle = n.color;
        ctx.lineWidth = isSelected ? 1.85 : 1.25;
        traceChamferSquarePath(sx, sy, r + 6.5, (r + 6.5) * 0.34);
        ctx.stroke();
      }

      if (n.kind === 'root') {
        // Multi-layered octagonal obsidian anchor + precision cardinal ticks
        tracePolygonPath(sx, sy, r, 8, Math.PI / 8);
        ctx.fillStyle = '#07121e';
        ctx.fill();
        ctx.strokeStyle = '#38bdf8';
        ctx.lineWidth = 2.3;
        ctx.stroke();

        tracePolygonPath(sx, sy, r - 5, 8, Math.PI / 8);
        ctx.strokeStyle = 'rgba(125, 211, 252, 0.42)';
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.strokeStyle = 'rgba(125, 211, 252, 0.72)';
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.moveTo(sx - r - 3, sy);
        ctx.lineTo(sx - r + 2, sy);
        ctx.moveTo(sx + r - 2, sy);
        ctx.lineTo(sx + r + 3, sy);
        ctx.moveTo(sx, sy - r - 3);
        ctx.lineTo(sx, sy - r + 2);
        ctx.moveTo(sx, sy + r - 2);
        ctx.lineTo(sx, sy + r + 3);
        ctx.stroke();
      } else if (isPivotKind(n.kind)) {
        // Multi-layer faceted obsidian infrastructure modules (IP = diamond, ASN = hexagon, MX = chamfered plate)
        tracePivotShape(n.kind, sx, sy, r);
        ctx.fillStyle = '#070b11';
        ctx.fill();
        ctx.strokeStyle = n.color;
        ctx.lineWidth = isSelected ? 2.1 : 1.65;
        ctx.stroke();

        tracePivotShape(n.kind, sx, sy, Math.max(4, r - 3.6));
        ctx.strokeStyle = innerGlow;
        ctx.lineWidth = 0.95;
        ctx.stroke();
      } else {
        // Bespoke faceted chamfered-octagon obsidian threat core + severity bevel
        tracePolygonPath(sx, sy, r * 1.04, 8, Math.PI / 8);
        ctx.fillStyle = '#070b11';
        ctx.fill();
        ctx.strokeStyle = n.color;
        ctx.lineWidth = isSelected ? 2.2 : 1.85;
        ctx.stroke();

        if (n.tier === 'CRITICAL' || n.tier === 'HIGH') {
          tracePolygonPath(sx, sy, Math.max(4, r * 0.78), 8, Math.PI / 8);
          ctx.strokeStyle = innerGlow;
          ctx.lineWidth = 1.1;
          ctx.stroke();

          // Diagonal severity corner ticks
          const tickIn = r * 0.96;
          const tickOut = r * 1.18;
          ctx.strokeStyle = n.color;
          ctx.lineWidth = 1.3;
          ctx.beginPath();
          for (let q = 0; q < 4; q++) {
            const qa = Math.PI * 0.25 + q * Math.PI * 0.5;
            const ca = Math.cos(qa);
            const sa = Math.sin(qa);
            ctx.moveTo(sx + ca * tickIn, sy + sa * tickIn);
            ctx.lineTo(sx + ca * tickOut, sy + sa * tickOut);
          }
          ctx.stroke();
        }
      }

      const iconStroke = isSelected || n.kind === 'root' ? '#f8fafc' : n.color;
      drawIcon(n.kind, n.tier, sx, sy, r, iconStroke);

      ctx.restore();
    }

    // 5. Dedicated Label Pass (drawn AFTER all edges & nodes with clean #07080A backing for root so nothing ever strikes through akm.az)
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (filterTier !== 'ALL' && n.kind === 'lookalike' && n.tier !== filterTier) continue;

      const sx = worldToScreenX(getDisplayWorldX(n));
      const sy = worldToScreenY(getDisplayWorldY(n));
      const r = n.radius * scale * (n.kind === 'root' ? 1 : revealScale);
      const isSelected = selectedNodeId === n.id;
      const isHovered = hoveredNodeId === n.id;
      const inBranch = activeBranchNodes.has(n.id);

      const labelText =
        n.kind === 'lookalike' ? `${n.label} (${n.score})` : n.label;

      ctx.save();
      ctx.globalAlpha =
        (isSelected || isHovered || inBranch || n.kind === 'root' ? 1 : 0.9) *
        (n.kind === 'root' ? 1 : clamp((topologyReveal - 0.35) / 0.65, 0, 1));
      ctx.font =
        n.kind === 'root'
          ? '700 12px "JetBrains Mono", monospace'
          : n.kind === 'lookalike'
            ? '600 11px "JetBrains Mono", monospace'
            : '500 10px "JetBrains Mono", monospace';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';

      const labelY = sy + r + 8;

      if (n.kind === 'root') {
        const textW = ctx.measureText(labelText).width;
        ctx.fillStyle = '#07080A';
        ctx.fillRect(sx - textW * 0.5 - 8, labelY - 3, textW + 16, 18);
      } else {
        ctx.lineJoin = 'round';
        ctx.strokeStyle = 'rgba(7, 8, 10, 0.96)';
        ctx.lineWidth = 4;
        ctx.strokeText(labelText, sx, labelY);
      }

      ctx.fillStyle =
        isSelected || isHovered
          ? '#ffffff'
          : n.kind === 'root'
            ? '#7dd3fc'
            : n.kind === 'lookalike'
              ? '#f1f5f9'
              : '#cbd5e1';
      ctx.fillText(labelText, sx, labelY);

      if (isSelected) {
        const lineW = Math.min(84, ctx.measureText(labelText).width);
        ctx.strokeStyle = n.color;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(sx - lineW * 0.5, labelY + 14);
        ctx.lineTo(sx + lineW * 0.5, labelY + 14);
        ctx.stroke();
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

  const getLocalCoords = (clientX: number, clientY: number) => {
    const rect = canvas.getBoundingClientRect();
    return {
      sx: clientX - rect.left,
      sy: clientY - rect.top,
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
        const scale = getScaleFactor();
        node.x = dragStartNodeX + dx / scale;
        node.y = dragStartNodeY + dy / scale;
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
    targetPanX = sx - width * 0.5 - beforeWx * nextScale;
    targetPanY = sy - height * 0.5 - beforeWy * nextScale;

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
          resizeCanvas();
          if (prefersReducedMotion) renderStatic();
        })
      : null;
  resizeObserver?.observe(container);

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
      // Search HUD removed per specification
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
      resizeObserver?.disconnect();
      intersectionObserver?.disconnect();
      document.removeEventListener('visibilitychange', onVisibilityChange);
      reducedMotionQuery?.removeEventListener('change', onReducedMotionChange);
      canvas.remove();
    },
  };
}
