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

export type DomainCharDiffKind = 'same' | 'changed' | 'homoglyph';

export interface DomainCharDiffSegment {
  text: string;
  kind: DomainCharDiffKind;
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
  setViewportOffset: (offsetX: number) => void;
  resetLayout: () => void;
  zoomIn: () => void;
  zoomOut: () => void;
  dispose: () => void;
}

type NodeKind = 'root' | 'lookalike' | 'ip' | 'asn' | 'mx';

interface PrecomputedDiffRun {
  text: string;
  kind: DomainCharDiffKind;
  xOffset: number;
  width: number;
}

interface GraphNode {
  id: string;
  kind: NodeKind;
  label: string;
  sublabel: string;
  tagLabel: string;
  displayLabel: string;
  diffRuns: PrecomputedDiffRun[];
  domain: string | null;
  tier: Tier | null;
  score: number;
  radius: number;
  boxW: number;
  boxH: number;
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
  CRITICAL: '#e2e8f0',
  HIGH: '#cbd5e1',
  WATCH: '#94a3b8',
  LOW: '#64748b',
};

const TIER_ORBIT: Record<Tier, number> = {
  CRITICAL: 215,
  HIGH: 255,
  WATCH: 288,
  LOW: 318,
};

const PIVOT_COLORS: Record<Exclude<NodeKind, 'root' | 'lookalike'>, string> = {
  ip: '#94a3b8',
  asn: '#94a3b8',
  mx: '#64748b',
};

const NODE_GLOW_OUTER: Record<string, string> = {
  '#f1f5f9': 'rgba(241, 245, 249, 0.1)',
  '#e2e8f0': 'rgba(226, 232, 240, 0.09)',
  '#cbd5e1': 'rgba(203, 213, 225, 0.08)',
  '#94a3b8': 'rgba(148, 163, 184, 0.07)',
  '#64748b': 'rgba(100, 116, 139, 0.06)',
  '#38bdf8': 'rgba(56, 189, 248, 0.14)',
};

const SCAN_PROBE_LABELS = ['PERMUTATIONS', 'DNS', 'RDAP', 'TLS', 'ASN', 'MX'] as const;
const RING_RADII = [185, 265, 360] as const;

const CONFUSABLE_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'li',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '6': 'g',
  '7': 't',
  '8': 'b',
  '\u0430': 'a', // Cyrillic а
  '\u0435': 'e', // Cyrillic е
  '\u043e': 'o', // Cyrillic о
  '\u0440': 'p', // Cyrillic р
  '\u0441': 'c', // Cyrillic с
  '\u0443': 'y', // Cyrillic у
  '\u0445': 'x', // Cyrillic х
  '\u0456': 'i', // Cyrillic і
  '\u0455': 's', // Cyrillic ѕ
  '\u0131': 'i', // Dotless ı
};

export function computeDomainCharDiff(
  referenceBrand: string,
  candidateDomain: string
): DomainCharDiffSegment[] {
  const refChars = Array.from(referenceBrand);
  const candChars = Array.from(candidateDomain);
  const m = refChars.length;
  const n = candChars.length;

  if (n === 0) return [];
  if (m === 0) return [{ text: candidateDomain, kind: 'changed' }];

  const cols = n + 1;
  const dp = new Float32Array((m + 1) * cols);
  for (let i = 1; i <= m; i++) dp[i * cols] = i;
  for (let j = 1; j <= n; j++) dp[j] = j;

  const isConfusablePair = (rc: string, cc: string): boolean => {
    const cCode = cc.codePointAt(0) ?? 0;
    if (cCode > 0x7f) return true;
    const mapped = CONFUSABLE_MAP[cc.toLowerCase()];
    if (mapped && mapped.includes(rc.toLowerCase())) return true;
    if (cc === 'I' && rc === 'l') return true;
    return false;
  };

  for (let i = 1; i <= m; i++) {
    const rc = refChars[i - 1];
    for (let j = 1; j <= n; j++) {
      const cc = candChars[j - 1];
      let subCost = 1.15;
      if (rc === cc) {
        subCost = 0;
      } else if (isConfusablePair(rc, cc)) {
        subCost = 0.28;
      } else if (rc.toLowerCase() === cc.toLowerCase()) {
        subCost = 0.25;
      }
      const del = dp[(i - 1) * cols + j] + 1;
      const ins = dp[i * cols + (j - 1)] + 1;
      const sub = dp[(i - 1) * cols + (j - 1)] + subCost;
      dp[i * cols + j] = Math.min(del, ins, sub);
    }
  }

  const kinds: DomainCharDiffKind[] = new Array(n).fill('changed');
  let i = m;
  let j = n;
  while (j > 0) {
    const cur = dp[i * cols + j];
    if (i > 0) {
      const rc = refChars[i - 1];
      const cc = candChars[j - 1];
      const cCode = cc.codePointAt(0) ?? 0;
      const conf = isConfusablePair(rc, cc);
      let subCost = 1.15;
      if (rc === cc) subCost = 0;
      else if (conf) subCost = 0.28;
      else if (rc.toLowerCase() === cc.toLowerCase()) subCost = 0.25;

      if (Math.abs(cur - (dp[(i - 1) * cols + (j - 1)] + subCost)) < 1e-4) {
        if (rc === cc && cCode <= 0x7f) {
          kinds[j - 1] = 'same';
        } else if (conf || cCode > 0x7f) {
          kinds[j - 1] = 'homoglyph';
        } else {
          kinds[j - 1] = 'changed';
        }
        i -= 1;
        j -= 1;
        continue;
      }
    }
    if (i > 0 && Math.abs(cur - (dp[(i - 1) * cols + j] + 1)) < 1e-4) {
      i -= 1;
      continue;
    }
    const cc = candChars[j - 1];
    kinds[j - 1] = (cc.codePointAt(0) ?? 0) > 0x7f ? 'homoglyph' : 'changed';
    j -= 1;
  }

  // Flag visual 'rn' -> 'm' ligature substitution when aligned adjacent to m-removed brand
  const lowerCand = candidateDomain.toLowerCase();
  const lowerRef = referenceBrand.toLowerCase();
  if (lowerRef.includes('m') && !lowerCand.includes('m') && lowerCand.includes('rn')) {
    const rnIdx = lowerCand.indexOf('rn');
    if (rnIdx >= 0 && rnIdx + 1 < kinds.length) {
      kinds[rnIdx] = 'homoglyph';
      kinds[rnIdx + 1] = 'homoglyph';
    }
  }

  const merged: DomainCharDiffSegment[] = [];
  for (let k = 0; k < n; k++) {
    const ch = candChars[k];
    const kind = kinds[k];
    const last = merged[merged.length - 1];
    if (last && last.kind === kind) {
      last.text += ch;
    } else {
      merged.push({ text: ch, kind });
    }
  }
  return merged;
}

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

function truncateLabel(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 1)}…`;
}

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

  // Pan, Stage-2 split viewport shift & zoom camera state (smoothly damped)
  let panX = 0;
  let panY = 0;
  let targetPanX = 0;
  let targetPanY = 0;
  let viewportShiftX = 0;
  let targetViewportShiftX = 0;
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

  // Cached hero-matched backdrop gradient (zero per-frame allocations in steady state)
  let cachedBgCyan: CanvasGradient | null = null;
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
    const safeSplitW = width - Math.abs(viewportShiftX * 2);
    const safeCenterW = safeSplitW >= 360 ? safeSplitW : width;
    const baseSpan = Math.min(safeCenterW / 960, height / 840);
    return clamp(baseSpan, 0.54, 1.12) * zVal;
  };

  const getScaleFactor = () => computeScaleForZoom(zoom);

  const worldToScreenX = (wx: number) => width * 0.5 + viewportShiftX + panX + wx * getScaleFactor();
  const worldToScreenY = (wy: number) => height * 0.5 + panY + wy * getScaleFactor();
  const screenToWorldX = (sx: number) => (sx - width * 0.5 - viewportShiftX - panX) / getScaleFactor();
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

    ctx.font = '700 15.5px "JetBrains Mono", monospace';
    const rootDisplay = truncateLabel(nextBrand, 24);
    const rootW = clamp(ctx.measureText(rootDisplay).width + 58, 188, 310);

    const rootNode: GraphNode = {
      id: '__root__',
      kind: 'root',
      label: nextBrand,
      sublabel: '',
      tagLabel: '',
      displayLabel: rootDisplay,
      diffRuns: [{ text: rootDisplay, kind: 'same', xOffset: 0, width: ctx.measureText(rootDisplay).width }],
      domain: null,
      tier: null,
      score: 100,
      radius: 30,
      boxW: rootW,
      boxH: 52,
      x: 0,
      y: 0,
      homeX: 0,
      homeY: 0,
      pinned: false,
      color: '#f1f5f9',
      connectedDomains: inputNodes.map((n) => n.domain),
    };
    nodes.push(rootNode);
    nodeById.set(rootNode.id, rootNode);

    const limitedDomains = inputNodes.slice(0, 8);
    const baseAngleOffset = -Math.PI * 0.72;

    // 1. Place Larger, Cleaner Lookalike Entity Nodes radially around the Root Target
    const lookalikeAngles = new Map<string, number>();
    limitedDomains.forEach((item, idx) => {
      const count = Math.max(limitedDomains.length, 1);
      const jitter = ((hashString(item.domain) % 100) / 100 - 0.5) * 0.08;
      const rawAngle = baseAngleOffset + (idx / count) * Math.PI * 2 + jitter;
      const angle = steerClearOfRootLabelSector(rawAngle);
      const orbit = TIER_ORBIT[item.tier] ?? 265;
      const hx = Math.cos(angle) * orbit;
      const hy = Math.sin(angle) * orbit;
      lookalikeAngles.set(item.domain, angle);

      const displayDomain = truncateLabel(item.domain, 24);
      ctx.font = '700 14px "JetBrains Mono", monospace';
      const rawRuns = computeDomainCharDiff(nextBrand, displayDomain);
      const diffRuns: PrecomputedDiffRun[] = [];
      let cursorX = 0;
      for (const seg of rawRuns) {
        const w = ctx.measureText(seg.text).width;
        diffRuns.push({ text: seg.text, kind: seg.kind, xOffset: cursorX, width: w });
        cursorX += w;
      }
      const boxW = clamp(cursorX + 84, 200, 320);

      const node: GraphNode = {
        id: item.domain,
        kind: 'lookalike',
        label: item.domain,
        sublabel: '',
        tagLabel: String(item.score),
        displayLabel: displayDomain,
        diffRuns,
        domain: item.domain,
        tier: item.tier,
        score: item.score,
        radius: 26,
        boxW,
        boxH: 48,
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
        curveOffset: (idx % 2 === 0 ? 1 : -1) * 16,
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
      const ringRadius = p.kind === 'asn' ? 410 : 370;
      const hx = Math.cos(meanAngle) * ringRadius;
      const hy = Math.sin(meanAngle) * ringRadius;

      const displayPivot = truncateLabel(p.label, 22);
      ctx.font = '600 12.5px "JetBrains Mono", monospace';
      const pivW = ctx.measureText(displayPivot).width;
      const boxW = clamp(pivW + 84, 168, 280);

      const pivotNode: GraphNode = {
        id: p.id,
        kind: p.kind,
        label: p.label,
        sublabel: p.sublabel,
        tagLabel: p.kind.toUpperCase(),
        displayLabel: displayPivot,
        diffRuns: [],
        domain: null,
        tier: null,
        score: p.connectedDomains.length,
        radius: 18,
        boxW,
        boxH: 38,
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
            curveOffset: idx % 2 === 0 ? 12 : -12,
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
              curveOffset: 12,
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
          color: '#94a3b8',
          dashed: true,
          curveOffset: 30,
        });
      }
    }

    // 4. Deterministic entity bounding-box separation (zero node overlaps or tangled crossings)
    for (let iter = 0; iter < 72; iter++) {
      for (let i = 1; i < nodes.length; i++) {
        const a = nodes[i];
        // Keep root entity box generously clear
        const rDx = a.homeX;
        const rDy = a.homeY;
        const rMinX = (rootNode.boxW + a.boxW) * 0.5 + 54;
        const rMinY = (rootNode.boxH + a.boxH) * 0.5 + 48;
        if (Math.abs(rDx) < rMinX && Math.abs(rDy) < rMinY) {
          const pushSignX = rDx >= 0 ? 1 : -1;
          const pushSignY = rDy >= 0 ? 1 : -1;
          a.homeX += pushSignX * 16;
          a.homeY += pushSignY * 16;
        }
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = b.homeX - a.homeX;
          const dy = b.homeY - a.homeY;
          const minDx = (a.boxW + b.boxW) * 0.5 + 34;
          const minDy = (a.boxH + b.boxH) * 0.5 + 28;
          const ox = minDx - Math.abs(dx);
          const oy = minDy - Math.abs(dy);
          if (ox > 0 && oy > 0) {
            if (ox < oy) {
              const shift = (dx >= 0 ? 1 : -1) * ox * 0.36;
              a.homeX -= shift;
              b.homeX += shift;
            } else {
              const shift = (dy >= 0 ? 1 : -1) * oy * 0.36;
              a.homeY -= shift;
              b.homeY += shift;
            }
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
      const halfW = n.boxW * scale * 0.5 + 6;
      const halfH = n.boxH * scale * 0.5 + 6;
      if (Math.abs(sx - nx) <= halfW && Math.abs(sy - ny) <= halfH) {
        return n;
      }
    }
    return null;
  };

  // Chamfered architectural obsidian card path (Maltego / Linear entity aesthetic)
  const traceChamferBoxPath = (cxPos: number, cyPos: number, halfW: number, halfH: number, cut: number) => {
    const c = Math.min(cut, halfW * 0.35, halfH * 0.45);
    ctx.beginPath();
    ctx.moveTo(cxPos - halfW + c, cyPos - halfH);
    ctx.lineTo(cxPos + halfW, cyPos - halfH);
    ctx.lineTo(cxPos + halfW, cyPos + halfH - c);
    ctx.lineTo(cxPos + halfW - c, cyPos + halfH);
    ctx.lineTo(cxPos - halfW, cyPos + halfH);
    ctx.lineTo(cxPos - halfW, cyPos - halfH + c);
    ctx.closePath();
  };

  // Pre-allocated scratch port coordinates (zero allocations inside renderFrame)
  let _portAx = 0;
  let _portAy = 0;
  let _portBx = 0;
  let _portBy = 0;
  const computeEdgePorts = (
    ax: number,
    ay: number,
    aHalfW: number,
    aHalfH: number,
    bx: number,
    by: number,
    bHalfW: number,
    bHalfH: number
  ) => {
    const dx = bx - ax;
    const dy = by - ay;
    const adx = Math.abs(dx) || 0.001;
    const ady = Math.abs(dy) || 0.001;
    const tA = Math.min((aHalfW + 3) / adx, (aHalfH + 3) / ady);
    const tB = Math.min((bHalfW + 6) / adx, (bHalfH + 6) / ady);
    _portAx = ax + dx * Math.min(0.45, tA);
    _portAy = ay + dy * Math.min(0.45, tA);
    _portBx = bx - dx * Math.min(0.45, tB);
    _portBy = by - dy * Math.min(0.45, tB);
  };

  const renderFrame = (dtSec: number) => {
    elapsedSec += dtSec;

    const damp = prefersReducedMotion ? 1 : Math.min(1, dtSec * 10);
    panX += (targetPanX - panX) * damp;
    panY += (targetPanY - panY) * damp;
    viewportShiftX += (targetViewportShiftX - viewportShiftX) * damp;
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

    // 1. Monochrome Obsidian Background (#090B0E) + Restrained Radial Sky-Cyan Depth
    ctx.fillStyle = '#090B0E';
    ctx.fillRect(0, 0, width, height);

    if (
      !cachedBgCyan ||
      cachedBgW !== width ||
      cachedBgH !== height ||
      Math.abs(cachedBgCx - cx) > 1.2 ||
      Math.abs(cachedBgCy - cy) > 1.2 ||
      Math.abs(cachedBgScale - scale) > 0.01
    ) {
      const cyanR = Math.max(width, height) * 0.52;
      const gCyan = ctx.createRadialGradient(cx, cy, 12 * scale, cx, cy, cyanR);
      gCyan.addColorStop(0, 'rgba(56, 189, 248, 0.065)');
      gCyan.addColorStop(0.42, 'rgba(16, 19, 24, 0.25)');
      gCyan.addColorStop(1, 'rgba(9, 11, 14, 0)');
      cachedBgCyan = gCyan;

      cachedBgW = width;
      cachedBgH = height;
      cachedBgCx = cx;
      cachedBgCy = cy;
      cachedBgScale = scale;
    }

    ctx.fillStyle = cachedBgCyan;
    ctx.fillRect(0, 0, width, height);

    // Subtle architectural concentric orbit rings & crosshair axes
    for (let rIdx = 0; rIdx < RING_RADII.length; rIdx++) {
      ctx.strokeStyle =
        rIdx === 1 ? 'rgba(56, 189, 248, 0.08)' : 'rgba(255, 255, 255, 0.05)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.arc(cx, cy, RING_RADII[rIdx] * scale, 0, Math.PI * 2);
      ctx.stroke();
    }

    ctx.strokeStyle = 'rgba(255, 255, 255, 0.04)';
    ctx.beginPath();
    ctx.moveTo(cx - 380 * scale, cy);
    ctx.lineTo(cx + 380 * scale, cy);
    ctx.moveTo(cx, cy - 380 * scale);
    ctx.lineTo(cx, cy + 380 * scale);
    ctx.stroke();

    // 2. Kinetic Scanning Telemetry Mode (when scanning is in progress)
    if (mode === 'scanning') {
      const pct = clamp(displayScanPct, 5, 100) / 100;
      const sweepAngle = elapsedSec * 2.15;
      const scanRadius = 185 * scale;

      if (!prefersReducedMotion) {
        const pulse = (elapsedSec * 0.72) % 1;
        ctx.strokeStyle = `rgba(56, 189, 248, ${(0.34 * (1 - pulse)).toFixed(3)})`;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(cx, cy, (40 + pulse * 195) * scale, 0, Math.PI * 2);
        ctx.stroke();

        ctx.strokeStyle = 'rgba(56, 189, 248, 0.62)';
        ctx.lineWidth = 2.4;
        ctx.beginPath();
        ctx.arc(cx, cy, scanRadius, sweepAngle - 1.05, sweepAngle);
        ctx.stroke();

        ctx.strokeStyle = 'rgba(148, 163, 184, 0.28)';
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(cx, cy, 265 * scale, -sweepAngle * 0.7 - 0.55, -sweepAngle * 0.7);
        ctx.stroke();
      }

      ctx.strokeStyle = 'rgba(56, 189, 248, 0.22)';
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(cx, cy, 42 * scale, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 2.6;
      ctx.beginPath();
      ctx.arc(cx, cy, 42 * scale, -Math.PI * 0.5, -Math.PI * 0.5 + pct * Math.PI * 2);
      ctx.stroke();

      const probeCount = SCAN_PROBE_LABELS.length;
      const activeProbes = Math.max(1, Math.round(pct * probeCount));
      for (let i = 0; i < probeCount; i++) {
        const a = -Math.PI / 2 + (i / probeCount) * Math.PI * 2 + (prefersReducedMotion ? 0 : elapsedSec * 0.24);
        const px = cx + Math.cos(a) * scanRadius;
        const py = cy + Math.sin(a) * scanRadius;
        const locked = i < activeProbes;
        const probeColor = locked ? '#38bdf8' : '#64748b';

        ctx.strokeStyle = locked ? 'rgba(56, 189, 248, 0.45)' : 'rgba(148, 163, 184, 0.16)';
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(px, py);
        ctx.stroke();

        const pw = 56 * scale;
        const ph = 14 * scale;
        traceChamferBoxPath(px, py, pw, ph, 5);
        ctx.fillStyle = '#101318';
        ctx.fill();
        ctx.strokeStyle = probeColor;
        ctx.lineWidth = locked ? 1.4 : 1;
        ctx.stroke();

        ctx.font = `600 ${Math.max(10, Math.round(11 * scale))}px "JetBrains Mono", monospace`;
        ctx.fillStyle = locked ? '#f1f5f9' : '#94a3b8';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(SCAN_PROBE_LABELS[i], px, py + 0.5);
      }

      // Root target entity module during active scan
      traceChamferBoxPath(cx, cy, 94 * scale, 24 * scale, 6);
      ctx.fillStyle = '#101318';
      ctx.fill();
      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 1.6;
      ctx.stroke();

      ctx.font = `700 ${Math.max(13, Math.round(14.5 * scale))}px "JetBrains Mono", monospace`;
      ctx.fillStyle = '#f1f5f9';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(truncateLabel(brand, 22), cx, cy + 0.5);
      return;
    }

    const revealScale = 0.35 + 0.65 * topologyReveal;
    const hasFocus = activeBranchNodes.size > 0;

    // 3. Architectural OSINT Bezier Splines + Directional Packet Ticks & Focus Isolation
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

      const fromCx = worldToScreenX(getDisplayWorldX(fromNode));
      const fromCy = worldToScreenY(getDisplayWorldY(fromNode));
      const toCx = worldToScreenX(getDisplayWorldX(toNode));
      const toCy = worldToScreenY(getDisplayWorldY(toNode));

      const fScale = fromNode.kind === 'root' ? scale : scale * revealScale;
      const tScale = toNode.kind === 'root' ? scale : scale * revealScale;
      computeEdgePorts(
        fromCx,
        fromCy,
        fromNode.boxW * fScale * 0.5,
        fromNode.boxH * fScale * 0.5,
        toCx,
        toCy,
        toNode.boxW * tScale * 0.5,
        toNode.boxH * tScale * 0.5
      );

      const x1 = _portAx;
      const y1 = _portAy;
      const x2 = _portBx;
      const y2 = _portBy;

      const dxRaw = x2 - x1;
      const dyRaw = y2 - y1;
      const len = Math.sqrt(dxRaw * dxRaw + dyRaw * dyRaw) || 1;
      const nx = -dyRaw / len;
      const ny = dxRaw / len;
      const mx = (x1 + x2) * 0.5;
      const my = (y1 + y2) * 0.5;

      let curveOffset = e.curveOffset;
      if (e.kind === 'cluster') {
        const dotOut = nx * (mx - cx) + ny * (my - cy);
        curveOffset = (dotOut >= 0 ? 1 : -1) * Math.abs(e.curveOffset);
      }

      const cpx = mx + nx * curveOffset * scale;
      const cpy = my + ny * curveOffset * scale;

      const isLit = activeBranchEdges.has(i);
      const isPrimaryThreatEdge =
        e.kind === 'vector' && (toNode.tier === 'CRITICAL' || toNode.tier === 'HIGH');
      const edgeStroke = isLit ? '#38bdf8' : e.color;

      ctx.save();
      ctx.strokeStyle = edgeStroke;
      if (e.dashed) ctx.setLineDash([6, 5]);

      const baseAlpha = hasFocus
        ? isLit
          ? 0.94
          : 0.12
        : isPrimaryThreatEdge
          ? 0.5
          : 0.3;

      if (isLit || (!hasFocus && isPrimaryThreatEdge)) {
        ctx.globalAlpha = (isLit ? 0.18 : 0.08) * topologyReveal;
        ctx.lineWidth = isLit ? 6.2 : 4.2;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.quadraticCurveTo(cpx, cpy, x2, y2);
        ctx.stroke();
      }

      ctx.globalAlpha = baseAlpha * topologyReveal;
      ctx.lineWidth = isLit ? 2.6 : isPrimaryThreatEdge ? 1.85 : 1.4;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.quadraticCurveTo(cpx, cpy, x2, y2);
      ctx.stroke();
      ctx.setLineDash([]);

      // Precision directional tick near target node port
      if (!hasFocus || isLit) {
        const targetAngle = Math.atan2(y2 - cpy, x2 - cpx);
        ctx.fillStyle = edgeStroke;
        ctx.beginPath();
        ctx.moveTo(x2, y2);
        ctx.lineTo(x2 - Math.cos(targetAngle - 0.36) * 7.5, y2 - Math.sin(targetAngle - 0.36) * 7.5);
        ctx.lineTo(x2 - Math.cos(targetAngle) * 4.4, y2 - Math.sin(targetAngle) * 4.4);
        ctx.lineTo(x2 - Math.cos(targetAngle + 0.36) * 7.5, y2 - Math.sin(targetAngle + 0.36) * 7.5);
        ctx.closePath();
        ctx.fill();
      }

      // Animated directional comet pulses along quadratic Bezier arcs (zero allocations)
      if (!prefersReducedMotion && topologyReveal > 0.85 && (!hasFocus || isLit)) {
        const isMajorFlow = isLit || isPrimaryThreatEdge;
        const speed = isLit ? 0.56 : isPrimaryThreatEdge ? 0.35 : 0.22;
        const tHead = (elapsedSec * speed + i * 0.19) % 1;
        const pulseScale = isLit ? 1.15 : isPrimaryThreatEdge ? 0.88 : 0.62;
        const trailCount = isMajorFlow ? 4 : 2;
        for (let step = trailCount; step >= 0; step--) {
          const ts = tHead - step * 0.022;
          if (ts < 0) continue;
          const omt = 1 - ts;
          const px = omt * omt * x1 + 2 * omt * ts * cpx + ts * ts * x2;
          const py = omt * omt * y1 + 2 * omt * ts * cpy + ts * ts * y2;
          const alphaStep =
            step === 0
              ? isMajorFlow
                ? 0.96
                : 0.56
              : isMajorFlow
                ? Math.max(0.12, 0.58 - step * 0.14)
                : 0.22;
          ctx.globalAlpha = alphaStep * topologyReveal;
          ctx.fillStyle = step === 0 ? '#f8fafc' : edgeStroke;
          ctx.beginPath();
          ctx.arc(
            px,
            py,
            (step === 0 ? 2.4 : Math.max(1.0, 2.0 - step * 0.34)) * pulseScale,
            0,
            Math.PI * 2
          );
          ctx.fill();
        }
      }

      ctx.restore();
    }

    // 4. Clean Architectural Obsidian Nodes (Large Bold Typography, Zero Node Subtitles)
    const selectPulse = prefersReducedMotion ? 0 : 0.5 + 0.5 * Math.sin(elapsedSec * 3.2);
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (filterTier !== 'ALL' && n.kind === 'lookalike' && n.tier !== filterTier) continue;

      const sx = worldToScreenX(getDisplayWorldX(n));
      const sy = worldToScreenY(getDisplayWorldY(n));
      const nodeScale = scale * (n.kind === 'root' ? 1 : revealScale);
      const halfW = n.boxW * nodeScale * 0.5;
      const halfH = n.boxH * nodeScale * 0.5;

      const isSelected = selectedNodeId === n.id;
      const isHovered = hoveredNodeId === n.id;
      const inBranch = activeBranchNodes.has(n.id);
      const isActiveAccent = isSelected || isHovered || (n.kind === 'root' && !hasFocus);

      const accentColor = isActiveAccent ? '#38bdf8' : n.color;
      const outerGlow = isActiveAccent
        ? 'rgba(56, 189, 248, 0.14)'
        : NODE_GLOW_OUTER[n.color] ?? 'rgba(148, 163, 184, 0.08)';

      ctx.save();
      const nodeOpacity = !hasFocus || isSelected || isHovered || inBranch || n.kind === 'root' ? 1 : 0.34;
      ctx.globalAlpha = nodeOpacity * (n.kind === 'root' ? 1 : 0.2 + 0.8 * topologyReveal);

      // Subtle selection / hover atmospheric halo
      if (isSelected || isHovered || n.kind === 'root') {
        const haloPad = isSelected ? 6 + selectPulse * 2 : n.kind === 'root' ? 6 : 4;
        traceChamferBoxPath(sx, sy, halfW + haloPad, halfH + haloPad, 8);
        ctx.fillStyle = outerGlow;
        ctx.fill();
      }

      // Precision 1px selection bracket outline
      if (isSelected || isHovered) {
        traceChamferBoxPath(sx, sy, halfW + 3.5, halfH + 3.5, 7);
        ctx.strokeStyle = '#38bdf8';
        ctx.lineWidth = isSelected ? 1.5 : 1.1;
        ctx.stroke();
      }

      // Clean dark obsidian entity container + hairline border
      traceChamferBoxPath(sx, sy, halfW, halfH, 6);
      ctx.fillStyle = n.kind === 'root' ? '#151A20' : '#101318';
      ctx.fill();
      ctx.strokeStyle = isSelected || isHovered ? '#38bdf8' : 'rgba(255, 255, 255, 0.18)';
      ctx.lineWidth = isSelected ? 1.6 : 1.15;
      ctx.stroke();

      if (n.kind === 'root') {
        ctx.font = `700 ${Math.max(13, Math.round(15.5 * nodeScale))}px "JetBrains Mono", monospace`;
        ctx.fillStyle = '#f1f5f9';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(n.displayLabel, sx, sy + 0.5);
      } else if (n.kind === 'lookalike') {
        // Clean unboxed numeric risk score on the right (tabular numerals)
        ctx.font = `700 ${Math.max(11, Math.round(13 * nodeScale))}px "JetBrains Mono", monospace`;
        ctx.fillStyle = isSelected || isHovered ? '#38bdf8' : '#cbd5e1';
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';
        ctx.fillText(n.tagLabel, sx + halfW - 14 * nodeScale, sy + 0.5);

        // Centered bold domain label with soft organic cyan glyph aura on changed/homoglyph characters
        const textLeft = sx - halfW + 16 * nodeScale;
        const labelY = sy + 0.5;
        const fontPx = Math.max(12, Math.round(14 * nodeScale));
        ctx.textAlign = 'left';
        ctx.textBaseline = 'middle';
        if (n.diffRuns.length > 0) {
          for (let rIdx = 0; rIdx < n.diffRuns.length; rIdx++) {
            const run = n.diffRuns[rIdx];
            const rx = textLeft + run.xOffset * nodeScale;
            const rw = run.width * nodeScale;
            if (run.kind === 'homoglyph' || run.kind === 'changed') {
              const glyphCx = rx + rw * 0.5;
              const isHomo = run.kind === 'homoglyph';
              ctx.save();
              ctx.fillStyle = isHomo ? 'rgba(56, 189, 248, 0.2)' : 'rgba(56, 189, 248, 0.14)';
              ctx.beginPath();
              ctx.arc(glyphCx, labelY, fontPx * 0.92, 0, Math.PI * 2);
              ctx.fill();
              ctx.fillStyle = isHomo ? 'rgba(56, 189, 248, 0.34)' : 'rgba(56, 189, 248, 0.24)';
              ctx.beginPath();
              ctx.arc(glyphCx, labelY, fontPx * 0.52, 0, Math.PI * 2);
              ctx.fill();
              ctx.font = `700 ${fontPx}px "JetBrains Mono", monospace`;
              ctx.shadowColor = 'rgba(56, 189, 248, 0.92)';
              ctx.shadowBlur = 11;
              ctx.fillStyle = '#bae6fd';
              ctx.fillText(run.text, rx, labelY);
              ctx.restore();
            } else {
              ctx.font = `700 ${fontPx}px "JetBrains Mono", monospace`;
              ctx.fillStyle = isSelected || isHovered ? '#ffffff' : '#f1f5f9';
              ctx.fillText(run.text, rx, labelY);
            }
          }
        } else {
          ctx.font = `700 ${fontPx}px "JetBrains Mono", monospace`;
          ctx.fillStyle = isSelected || isHovered ? '#ffffff' : '#f1f5f9';
          ctx.fillText(n.displayLabel, textLeft, labelY);
        }
      } else {
        // Clean monochrome infrastructure pivot entity (IP / ASN / MX) without pill enclosure
        const prefixX = sx - halfW + 14 * nodeScale;
        ctx.font = `700 ${Math.max(10, Math.round(11 * nodeScale))}px "JetBrains Mono", monospace`;
        ctx.fillStyle = accentColor === '#38bdf8' ? '#38bdf8' : '#94a3b8';
        ctx.textAlign = 'left';
        ctx.textBaseline = 'middle';
        ctx.fillText(n.tagLabel, prefixX, sy + 0.5);

        ctx.font = `600 ${Math.max(11, Math.round(12.5 * nodeScale))}px "JetBrains Mono", monospace`;
        ctx.fillStyle = isSelected || isHovered ? '#ffffff' : '#e2e8f0';
        ctx.fillText(n.displayLabel, prefixX + 34 * nodeScale, sy + 0.5);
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
      // Search HUD handled externally
    },
    setViewportOffset(offsetX) {
      targetViewportShiftX = offsetX;
      if (prefersReducedMotion) {
        viewportShiftX = offsetX;
        renderStatic();
      }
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
