import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ReferenceDot,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { apiFetch } from '../../api/client.ts';
import { normalizeScanResults } from '../../api/normalize.ts';
import { useAuth } from '../../app/auth/AuthProvider.tsx';
import { useOrganizations } from '../../app/organizations/OrganizationProvider.tsx';
import type {
  FindingDto,
  ScanResultsApiDto,
  ScanResultsDto,
  ScanStatus,
} from '../../types/proteus-api.ts';

interface ScanHistoryItemDto {
  scan_id: string;
  brand: string;
  status: ScanStatus;
  progress_pct: number;
  current_step: string;
  findings_count: number;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
}

interface ScanHistoryResponseDto {
  items: ScanHistoryItemDto[];
  next_offset: number | null;
}

export type DriftEventLevel = 'Critical' | 'High';

export interface RiskTrendPoint {
  key: string;
  shortLabel: string;
  fullLabel: string;
  domainScore: number | null;
  scanAvgScore: number;
  status: string;
  tier: string;
  scanPass: string;
  driftEvent: DriftEventLevel | null;
  driftDelta: number | null;
}

interface RiskTrendChartProps {
  activeFinding: FindingDto;
  currentData: ScanResultsDto | null;
  currentScanId: string | null;
}

interface CustomTooltipPayloadItem {
  payload?: RiskTrendPoint;
}

interface RiskTrendTooltipProps {
  active?: boolean;
  payload?: CustomTooltipPayloadItem[];
}

function RiskTrendTooltip({ active, payload }: RiskTrendTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="risk-trend-tooltip" role="status">
      <div className="risk-trend-tooltip-time">{pt.fullLabel}</div>
      {pt.driftEvent && (
        <div
          className={`risk-trend-tooltip-spike is-${pt.driftEvent.toLowerCase()}`}
        >
          <span>{pt.driftEvent} drift event</span>
          {pt.driftDelta !== null && pt.driftDelta !== 0 && (
            <span>{pt.driftDelta > 0 ? `+${pt.driftDelta}` : pt.driftDelta} pts</span>
          )}
        </div>
      )}
      <div className="risk-trend-tooltip-rows">
        <div className="risk-trend-tooltip-row">
          <span className="risk-trend-tooltip-k">
            <span className="risk-trend-dot is-cyan" aria-hidden="true" />
            Domain Risk
          </span>
          <span className="risk-trend-tooltip-v is-cyan">
            {pt.domainScore != null ? `${pt.domainScore} / 100` : 'Not in pass'}
          </span>
        </div>
        <div className="risk-trend-tooltip-row">
          <span className="risk-trend-tooltip-k">
            <span className="risk-trend-dot is-amber" aria-hidden="true" />
            Scan Avg
          </span>
          <span className="risk-trend-tooltip-v is-amber">
            {pt.scanAvgScore} / 100
          </span>
        </div>
        <div className="risk-trend-tooltip-meta">
          <span>{pt.scanPass}</span>
          <span>{pt.tier}</span>
          <span>{pt.status}</span>
        </div>
      </div>
    </div>
  );
}

interface DriftMarkerLabelProps {
  viewBox?: { x?: number; y?: number; width?: number; height?: number };
  level: DriftEventLevel;
  positionIndex: number;
  totalPoints: number;
}

function DriftMarkerLabel({
  viewBox,
  level,
  positionIndex,
  totalPoints,
}: DriftMarkerLabelProps) {
  const x = viewBox?.x ?? 0;
  const y = viewBox?.y ?? 0;
  const color = level === 'Critical' ? '#F87171' : '#F59E0B';
  const isFirst = positionIndex === 0;
  const isLast = positionIndex >= totalPoints - 1;
  const anchor = isLast ? 'end' : isFirst ? 'start' : 'middle';
  const textX = isLast ? x - 5 : isFirst ? x + 5 : x;

  return (
    <g className="risk-trend-marker-label">
      <circle cx={x} cy={y + 2} r={2.4} fill={color} />
      <text
        x={textX}
        y={y - 7}
        textAnchor={anchor}
        fill={color}
        fontSize={9.5}
        fontWeight={600}
        fontFamily="var(--font-data)"
        letterSpacing="0.06em"
      >
        {level} drift
      </text>
    </g>
  );
}

function formatAxisTimestamp(iso: string | null | undefined, index: number): string {
  if (!iso) return `Scan ${index + 1}`;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return `Scan ${index + 1}`;
  const month = d.toLocaleString('en-US', { month: 'short' });
  const day = d.getDate();
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${month} ${day} · ${hh}:${mm}`;
}

function formatFullTimestamp(iso: string | null | undefined, index: number): string {
  if (!iso) return `Scan #${index + 1}`;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return `Scan #${index + 1}`;
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function computeScanAverageScore(scan: ScanResultsDto): number {
  if (!scan.findings.length) return 0;
  let sum = 0;
  for (let i = 0; i < scan.findings.length; i++) {
    sum += scan.findings[i].score;
  }
  return Math.round(sum / scan.findings.length);
}

function annotateDriftSpikes(
  rawPoints: Omit<RiskTrendPoint, 'driftEvent' | 'driftDelta'>[],
  findingHasDrift: boolean
): RiskTrendPoint[] {
  const seenLabels = new Map<string, number>();
  const pts: RiskTrendPoint[] = rawPoints.map((p) => {
    const count = seenLabels.get(p.shortLabel) ?? 0;
    seenLabels.set(p.shortLabel, count + 1);
    const shortLabel = count > 0 ? `${p.shortLabel} (${count + 1})` : p.shortLabel;
    return {
      ...p,
      shortLabel,
      driftEvent: null,
      driftDelta: null,
    };
  });

  let prevScore: number | null = null;
  let prevTier: string | null = null;

  for (let i = 0; i < pts.length; i++) {
    const pt = pts[i];
    if (pt.domainScore === null) continue;

    if (prevScore !== null) {
      const delta = pt.domainScore - prevScore;
      pt.driftDelta = delta;

      const crossedCritical =
        (pt.domainScore >= 80 && delta >= 8) ||
        delta >= 18 ||
        (pt.tier === 'CRITICAL' && prevTier !== 'CRITICAL' && delta >= 5);
      const crossedHigh =
        (pt.domainScore >= 60 && delta >= 8) ||
        delta >= 12 ||
        (pt.tier === 'HIGH' && prevTier !== 'HIGH' && delta >= 5);

      if (crossedCritical) {
        pt.driftEvent = 'Critical';
      } else if (crossedHigh) {
        pt.driftEvent = 'High';
      }
    } else if (i > 0) {
      if (pt.domainScore >= 80 || pt.tier === 'CRITICAL') {
        pt.driftEvent = 'Critical';
      } else if (pt.domainScore >= 60 || pt.tier === 'HIGH') {
        pt.driftEvent = 'High';
      }
    }

    prevScore = pt.domainScore;
    prevTier = pt.tier;
  }

  const hasTaggedSpike = pts.some((p) => p.driftEvent !== null);
  if (!hasTaggedSpike && findingHasDrift && pts.length > 0) {
    for (let i = pts.length - 1; i >= 0; i--) {
      const pt = pts[i];
      if (pt.domainScore !== null) {
        pt.driftEvent =
          pt.domainScore >= 80 || pt.tier === 'CRITICAL' ? 'Critical' : 'High';
        break;
      }
    }
  }

  return pts;
}

const MAX_HISTORY_SCANS = 10;

export function RiskTrendChart({
  activeFinding,
  currentData,
  currentScanId,
}: RiskTrendChartProps) {
  const { user } = useAuth();
  const { activeOrganization } = useOrganizations();
  const cacheRef = useRef<Map<string, ScanResultsDto>>(new Map());

  const [historicalScans, setHistoricalScans] = useState<ScanResultsDto[]>([]);
  const [loading, setLoading] = useState(false);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );

  useEffect(() => {
    const mq =
      typeof window !== 'undefined' && typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-reduced-motion: reduce)')
        : null;
    if (!mq) return;
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const targetBrand = (currentData?.brand ?? activeFinding.brand ?? '').trim();
  const orgId = activeOrganization?.id ?? null;

  useEffect(() => {
    if (!user || !orgId || !targetBrand) {
      setHistoricalScans([]);
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    let active = true;

    async function loadHistory() {
      if (!orgId) return;
      setLoading(true);
      try {
        const listRes = await apiFetch('/api/scans?limit=24&offset=0', {
          headers: {
            Accept: 'application/json',
            'X-Organization-Id': orgId,
          },
          credentials: 'include',
          signal: controller.signal,
        });
        if (!listRes.ok) {
          if (active) setHistoricalScans([]);
          return;
        }
        const listPayload = (await listRes.json()) as ScanHistoryResponseDto;
        const normalizedBrand = targetBrand.toLowerCase();
        const matching = (listPayload.items ?? [])
          .filter(
            (item) =>
              item.status === 'complete' &&
              item.brand.trim().toLowerCase() === normalizedBrand
          )
          .sort((a, b) => {
            const ta = Date.parse(a.completed_at ?? a.started_at ?? a.created_at);
            const tb = Date.parse(b.completed_at ?? b.started_at ?? b.created_at);
            return (Number.isNaN(ta) ? 0 : ta) - (Number.isNaN(tb) ? 0 : tb);
          })
          .slice(-MAX_HISTORY_SCANS);

        const resolved: ScanResultsDto[] = [];
        const pendingFetches: Array<Promise<void>> = [];

        for (let i = 0; i < matching.length; i++) {
          const item = matching[i];
          if (currentData && currentScanId && item.scan_id === currentScanId) {
            cacheRef.current.set(`${orgId}:${item.scan_id}`, currentData);
            resolved.push(currentData);
            continue;
          }
          const cacheKey = `${orgId}:${item.scan_id}`;
          const cached = cacheRef.current.get(cacheKey);
          if (cached) {
            resolved.push(cached);
            continue;
          }

          pendingFetches.push(
            (async () => {
              const res = await apiFetch(
                `/api/scan/${encodeURIComponent(item.scan_id)}/results`,
                {
                  headers: {
                    Accept: 'application/json',
                    'X-Organization-Id': orgId,
                  },
                  credentials: 'include',
                  signal: controller.signal,
                }
              );
              if (!res.ok) return;
              const raw = (await res.json()) as ScanResultsApiDto;
              const normalized = normalizeScanResults(raw);
              cacheRef.current.set(cacheKey, normalized);
              resolved.push(normalized);
            })()
          );
        }

        if (pendingFetches.length > 0) {
          await Promise.all(pendingFetches);
        }

        if (!active || controller.signal.aborted) return;

        resolved.sort((a, b) => {
          const ta = Date.parse(a.completed_at ?? '');
          const tb = Date.parse(b.completed_at ?? '');
          return (Number.isNaN(ta) ? 0 : ta) - (Number.isNaN(tb) ? 0 : tb);
        });
        setHistoricalScans(resolved);
      } catch {
        if (active && !controller.signal.aborted) {
          setHistoricalScans([]);
        }
      } finally {
        if (active && !controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    void loadHistory();

    return () => {
      active = false;
      controller.abort();
    };
  }, [user, orgId, targetBrand, currentScanId, currentData]);

  const points = useMemo<RiskTrendPoint[]>(() => {
    const mergedScans: ScanResultsDto[] = [...historicalScans];
    if (
      currentData &&
      !mergedScans.some(
        (s) => s.scan_id === (currentScanId ?? currentData.scan_id)
      )
    ) {
      mergedScans.push(currentData);
    }

    mergedScans.sort((a, b) => {
      const ta = Date.parse(a.completed_at ?? '');
      const tb = Date.parse(b.completed_at ?? '');
      return (Number.isNaN(ta) ? 0 : ta) - (Number.isNaN(tb) ? 0 : tb);
    });

    if (mergedScans.length === 0) {
      const basePts: Array<Omit<RiskTrendPoint, 'driftEvent' | 'driftDelta'>> = [];
      if (activeFinding.initial_score != null) {
        basePts.push({
          key: 'baseline',
          shortLabel: 'Baseline',
          fullLabel: 'Initial Pass Assessment',
          domainScore: activeFinding.initial_score,
          scanAvgScore: activeFinding.initial_score,
          status: activeFinding.status,
          tier: activeFinding.initial_tier ?? activeFinding.tier,
          scanPass: 'Pass 1 Baseline',
        });
      }
      basePts.push({
        key: 'current',
        shortLabel: 'Current',
        fullLabel: 'Current Scan Snapshot',
        domainScore: activeFinding.score,
        scanAvgScore: activeFinding.score,
        status: activeFinding.status,
        tier: activeFinding.tier,
        scanPass: 'Active Scan',
      });
      return annotateDriftSpikes(basePts, activeFinding.drift);
    }

    if (mergedScans.length === 1 && activeFinding.initial_score != null) {
      const single = mergedScans[0];
      const avg = computeScanAverageScore(single);
      return annotateDriftSpikes(
        [
          {
            key: `${single.scan_id}-initial`,
            shortLabel: 'Initial',
            fullLabel: `Initial Pass · ${formatFullTimestamp(single.completed_at, 0)}`,
            domainScore: activeFinding.initial_score,
            scanAvgScore: avg,
            status: activeFinding.status,
            tier: activeFinding.initial_tier ?? activeFinding.tier,
            scanPass: 'Baseline',
          },
          {
            key: single.scan_id,
            shortLabel: formatAxisTimestamp(single.completed_at, 0),
            fullLabel: formatFullTimestamp(single.completed_at, 0),
            domainScore: activeFinding.score,
            scanAvgScore: avg,
            status: activeFinding.status,
            tier: activeFinding.tier,
            scanPass: `Pass ${single.scan_pass}`,
          },
        ],
        activeFinding.drift
      );
    }

    return annotateDriftSpikes(
      mergedScans.map((scan, idx) => {
        const match = scan.findings.find((f) => f.domain === activeFinding.domain);
        const avg = computeScanAverageScore(scan);
        const isCurrent =
          scan.scan_id === (currentScanId ?? currentData?.scan_id);

        return {
          key: scan.scan_id || `scan-${idx}`,
          shortLabel: formatAxisTimestamp(scan.completed_at, idx),
          fullLabel: formatFullTimestamp(scan.completed_at, idx),
          domainScore: match ? match.score : isCurrent ? activeFinding.score : null,
          scanAvgScore: avg,
          status: match ? match.status : 'NOT IN PASS',
          tier: match ? match.tier : '—',
          scanPass: `Pass ${scan.scan_pass}`,
        };
      }),
      activeFinding.drift
    );
  }, [historicalScans, currentData, currentScanId, activeFinding]);

  const spikeMarkers = useMemo(
    () =>
      points
        .map((pt, index) => ({ pt, index }))
        .filter(
          (entry): entry is { pt: RiskTrendPoint & { driftEvent: DriftEventLevel }; index: number } =>
            entry.pt.driftEvent !== null
        ),
    [points]
  );

  const hasCriticalDrift = spikeMarkers.some((m) => m.pt.driftEvent === 'Critical');
  const hasHighDrift = spikeMarkers.some((m) => m.pt.driftEvent === 'High');

  const observedDomainScores = points
    .map((p) => p.domainScore)
    .filter((v): v is number => v !== null);
  const firstScore = observedDomainScores[0] ?? activeFinding.score;
  const latestScore =
    observedDomainScores[observedDomainScores.length - 1] ?? activeFinding.score;
  const scoreDelta = latestScore - firstScore;
  const deltaLabel =
    observedDomainScores.length <= 1
      ? 'BASELINE'
      : scoreDelta > 0
        ? `+${scoreDelta} PTS`
        : scoreDelta < 0
          ? `${scoreDelta} PTS`
          : '0 PTS';
  const deltaTone =
    observedDomainScores.length <= 1
      ? 'neutral'
      : scoreDelta > 0
        ? 'up'
        : scoreDelta < 0
          ? 'down'
          : 'neutral';

  return (
    <section className="risk-trend-section" aria-label="Risk score history chart">
      <div className="risk-trend-head">
        <div className="risk-trend-title-col">
          <div className="section-title risk-trend-title">Risk Score History</div>
          <span className="risk-trend-sub">
            {loading
              ? 'Loading scan history…'
              : `${points.length} ${points.length === 1 ? 'snapshot' : 'snapshots'} · ${targetBrand || activeFinding.domain}`}
          </span>
        </div>

        <div className="risk-trend-legend-col">
          <span className="risk-trend-legend-item">
            <span className="risk-trend-dot is-cyan" aria-hidden="true" />
            <span>Domain</span>
          </span>
          <span className="risk-trend-legend-item">
            <span className="risk-trend-dot is-amber" aria-hidden="true" />
            <span>Scan Avg</span>
          </span>
          {hasCriticalDrift && (
            <span className="risk-trend-legend-item">
              <span className="risk-trend-marker-swatch is-critical" aria-hidden="true" />
              <span>Critical Drift</span>
            </span>
          )}
          {hasHighDrift && (
            <span className="risk-trend-legend-item">
              <span className="risk-trend-marker-swatch is-high" aria-hidden="true" />
              <span>High Drift</span>
            </span>
          )}
          <span className={`risk-trend-delta is-${deltaTone}`}>{deltaLabel}</span>
        </div>
      </div>

      <div className="risk-trend-canvas">
        <ResponsiveContainer width="100%" height={198}>
          <AreaChart
            data={points}
            margin={{ top: 24, right: 16, left: -6, bottom: 2 }}
          >
            <defs>
              <linearGradient id="proteusRiskCyan" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#38BDF8" stopOpacity={0.26} />
                <stop offset="100%" stopColor="#38BDF8" stopOpacity={0.01} />
              </linearGradient>
              <linearGradient id="proteusRiskAmber" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#F59E0B" stopOpacity={0.14} />
                <stop offset="100%" stopColor="#F59E0B" stopOpacity={0.0} />
              </linearGradient>
            </defs>

            <CartesianGrid
              stroke="rgba(255, 255, 255, 0.08)"
              strokeDasharray="3 3"
              vertical={false}
            />

            <XAxis
              dataKey="shortLabel"
              tick={{ fill: '#7e8b9f', fontSize: 10.5, fontFamily: 'var(--font-data)' }}
              axisLine={{ stroke: 'rgba(255, 255, 255, 0.08)' }}
              tickLine={false}
              minTickGap={18}
            />

            <YAxis
              domain={[0, 100]}
              ticks={[0, 25, 50, 75, 100]}
              width={34}
              tick={{ fill: '#7e8b9f', fontSize: 10.5, fontFamily: 'var(--font-data)' }}
              axisLine={false}
              tickLine={false}
            />

            <Tooltip
              content={<RiskTrendTooltip />}
              cursor={{
                stroke: 'rgba(56, 189, 248, 0.34)',
                strokeWidth: 1,
                strokeDasharray: '3 3',
              }}
            />

            {spikeMarkers.map(({ pt, index }) => (
              <ReferenceLine
                key={`drift-line-${pt.key}`}
                x={pt.shortLabel}
                stroke={pt.driftEvent === 'Critical' ? '#F87171' : '#F59E0B'}
                strokeDasharray="3 3"
                strokeWidth={1.25}
                strokeOpacity={0.82}
                label={
                  <DriftMarkerLabel
                    level={pt.driftEvent}
                    positionIndex={index}
                    totalPoints={points.length}
                  />
                }
              />
            ))}

            <Area
              type="monotone"
              dataKey="scanAvgScore"
              name="Scan Avg"
              stroke="#F59E0B"
              strokeWidth={1.5}
              strokeOpacity={0.85}
              fill="url(#proteusRiskAmber)"
              dot={{ r: 2.5, fill: '#F59E0B', strokeWidth: 0 }}
              activeDot={{ r: 4, fill: '#F59E0B', stroke: '#07080A', strokeWidth: 2 }}
              isAnimationActive={!reducedMotion}
              animationDuration={380}
            />

            <Area
              type="monotone"
              dataKey="domainScore"
              name="Domain Risk"
              stroke="#38BDF8"
              strokeWidth={2}
              connectNulls
              fill="url(#proteusRiskCyan)"
              dot={{ r: 3.25, fill: '#38BDF8', stroke: '#07080A', strokeWidth: 1.5 }}
              activeDot={{ r: 5, fill: '#7DD3FC', stroke: '#07080A', strokeWidth: 2 }}
              isAnimationActive={!reducedMotion}
              animationDuration={440}
            />

            {spikeMarkers.map(({ pt }) =>
              pt.domainScore !== null ? (
                <ReferenceDot
                  key={`drift-dot-${pt.key}`}
                  x={pt.shortLabel}
                  y={pt.domainScore}
                  r={4.5}
                  fill={pt.driftEvent === 'Critical' ? '#F87171' : '#F59E0B'}
                  stroke="#07080A"
                  strokeWidth={1.75}
                />
              ) : null
            )}
          </AreaChart>
        </ResponsiveContainer>
      </div>

      {points.length <= 1 && (
        <p className="quiet-note risk-trend-footnote">
          Baseline snapshot recorded — run subsequent scans on this brand to track multi-scan drift.
        </p>
      )}
    </section>
  );
}
