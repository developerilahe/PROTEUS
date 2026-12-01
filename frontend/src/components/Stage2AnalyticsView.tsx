import { useEffect, useMemo, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Info } from 'lucide-react';
import type {
  ClusterDto,
  FindingDto,
  GeoPointDto,
  ScanResultsDto,
  Tier,
} from '../types/proteus-api.ts';

export interface Stage2AnalyticsViewProps {
  brand: string;
  results: ScanResultsDto;
  selectedDomain: string;
  onSelectDomain: (domain: string) => void;
  onReturnToMap: () => void;
}

const TIER_ORDER: Tier[] = ['CRITICAL', 'HIGH', 'WATCH', 'LOW'];

const TIER_COLORS: Record<string, string> = {
  CRITICAL: '#f87171',
  HIGH: '#fb923c',
  WATCH: '#38bdf8',
  LOW: '#34d399',
};

const COUNTRY_COORDS: Record<string, { lat: number; lon: number; city: string }> = {
  US: { lat: 37.77, lon: -122.42, city: 'San Francisco' },
  USA: { lat: 37.77, lon: -122.42, city: 'San Francisco' },
  DE: { lat: 50.11, lon: 8.68, city: 'Frankfurt' },
  NL: { lat: 52.37, lon: 4.9, city: 'Amsterdam' },
  GB: { lat: 51.51, lon: -0.13, city: 'London' },
  UK: { lat: 51.51, lon: -0.13, city: 'London' },
  FR: { lat: 48.86, lon: 2.35, city: 'Paris' },
  SG: { lat: 1.35, lon: 103.82, city: 'Singapore' },
  JP: { lat: 35.68, lon: 139.69, city: 'Tokyo' },
  CA: { lat: 43.65, lon: -79.38, city: 'Toronto' },
  AZ: { lat: 40.41, lon: 49.87, city: 'Baku' },
  TR: { lat: 41.01, lon: 28.98, city: 'Istanbul' },
  IN: { lat: 19.08, lon: 72.88, city: 'Mumbai' },
  AU: { lat: -33.87, lon: 151.21, city: 'Sydney' },
};

function renderHighlightedDomain(domain: string, diffChars?: number[]) {
  if (!diffChars || diffChars.length === 0) return <span>{domain}</span>;
  const diffSet = new Set(diffChars);
  return (
    <span>
      {domain.split('').map((ch, idx) =>
        diffSet.has(idx) ? (
          <mark key={idx} className="stage2-diff-char">
            {ch}
          </mark>
        ) : (
          <span key={idx}>{ch}</span>
        ),
      )}
    </span>
  );
}

function InfoBadge({ text }: { text: string }) {
  return (
    <span className="stage2-info-wrap">
      <button type="button" className="stage2-info-btn" aria-label={text}>
        <Info size={13} aria-hidden="true" />
      </button>
      <span className="stage2-info-tooltip" role="tooltip">
        {text}
      </span>
    </span>
  );
}

function CustomChartTooltip({ active, payload, label }: any) {
  if (!active || !payload || payload.length === 0) return null;
  const row = payload[0]?.payload ?? {};
  return (
    <div className="stage2-chart-tooltip">
      <div className="stage2-tooltip-title">{row.domain || label || row.name}</div>
      <div className="stage2-tooltip-grid">
        {payload.map((entry: any, i: number) => (
          <span key={i}>
            <strong>{entry.name}:</strong> {entry.value}
          </span>
        ))}
        {row.tier && (
          <span>
            <strong>Tier:</strong> {row.tier}
          </span>
        )}
        {row.ip && (
          <span>
            <strong>IP:</strong> {row.ip}
          </span>
        )}
        {row.asn && (
          <span>
            <strong>ASN:</strong> {row.asn}
          </span>
        )}
      </div>
    </div>
  );
}

export function Stage2AnalyticsView({
  brand,
  results,
  selectedDomain,
  onSelectDomain,
  onReturnToMap,
}: Stage2AnalyticsViewProps) {
  const [selectedGeoIdx, setSelectedGeoIdx] = useState<number>(0);

  const findings: FindingDto[] = useMemo(() => results.findings ?? [], [results.findings]);
  const clusters: ClusterDto[] = useMemo(() => results.clusters ?? [], [results.clusters]);

  const geoPoints: GeoPointDto[] = useMemo(() => {
    const rawGeo = Array.isArray(results.geo) ? results.geo : [];
    const normalized: GeoPointDto[] = [];

    for (const pt of rawGeo) {
      const code = (pt.country || '').toUpperCase();
      const fallbackCoords = COUNTRY_COORDS[code];
      const lat =
        typeof pt.lat === 'number' && Number.isFinite(pt.lat)
          ? pt.lat
          : fallbackCoords?.lat;
      const lon =
        typeof pt.lon === 'number' && Number.isFinite(pt.lon)
          ? pt.lon
          : fallbackCoords?.lon;
      if (typeof lat === 'number' && typeof lon === 'number') {
        normalized.push({
          ...pt,
          country: pt.country || 'Global Node',
          city: pt.city || fallbackCoords?.city,
          lat,
          lon,
          count: pt.count ?? 1,
        });
      }
    }

    if (normalized.length > 0) return normalized;

    // Derive geo pins from findings when results.geo is empty
    const grouped = new Map<string, GeoPointDto>();
    findings.forEach((f, idx) => {
      const code = (f.country || 'US').toUpperCase();
      const preset = COUNTRY_COORDS[code] ?? {
        lat: 20 + ((idx * 17) % 50) - 20,
        lon: -110 + ((idx * 43) % 240),
        city: f.asn || 'Edge Node',
      };
      const key = `${code}-${preset.city}`;
      const prev = grouped.get(key);
      if (prev) {
        prev.count = (prev.count ?? 1) + 1;
      } else {
        grouped.set(key, {
          country: code,
          city: preset.city,
          lat: preset.lat,
          lon: preset.lon,
          count: 1,
          domain: f.domain,
        });
      }
    });

    return Array.from(grouped.values());
  }, [results.geo, findings]);

  useEffect(() => {
    if (selectedGeoIdx >= geoPoints.length) {
      setSelectedGeoIdx(0);
    }
  }, [geoPoints.length, selectedGeoIdx]);

  const activeFinding = useMemo(() => {
    if (findings.length === 0) return null;
    return findings.find((f) => f.domain === selectedDomain) ?? findings[0];
  }, [findings, selectedDomain]);

  const riskCurveData = useMemo(
    () =>
      findings.map((f, idx) => ({
        idx: idx + 1,
        domain: f.domain,
        shortLabel: f.domain.length > 16 ? `${f.domain.slice(0, 15)}…` : f.domain,
        risk: Math.round(f.risk_score ?? 0),
        confidence: Math.round((f.confidence ?? 0) * 100),
        tier: f.tier,
        ip: f.ip ?? 'Pending DNS',
        asn: f.asn ?? 'Pending ASN',
      })),
    [findings],
  );

  const tierBreakdownData = useMemo(() => {
    const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, WATCH: 0, LOW: 0 };
    for (const f of findings) {
      const t = (f.tier || 'LOW').toUpperCase();
      counts[t] = (counts[t] ?? 0) + 1;
    }
    return TIER_ORDER.map((tier) => ({
      name: tier,
      value: results.tiers?.[tier] ?? counts[tier] ?? 0,
      color: TIER_COLORS[tier] ?? '#38bdf8',
    }));
  }, [findings, results.tiers]);

  const signalBreakdownData = useMemo(() => {
    let liveIp = 0;
    let hasTls = 0;
    let hasMx = 0;
    let recent30d = 0;
    for (const f of findings) {
      if (f.ip) liveIp += 1;
      if (f.tls_issuer) hasTls += 1;
      if (f.mx_records && f.mx_records.length > 0) hasMx += 1;
      if (typeof f.domain_age_days === 'number' && f.domain_age_days <= 30) recent30d += 1;
    }
    return [
      { name: 'Live IP', value: liveIp, color: '#38bdf8' },
      { name: 'TLS Cert', value: hasTls, color: '#818cf8' },
      { name: 'MX Mail', value: hasMx, color: '#f59e0b' },
      { name: '≤ 30d Age', value: recent30d, color: '#f87171' },
      { name: 'Clusters', value: clusters.length, color: '#34d399' },
    ];
  }, [findings, clusters.length]);

  const infraRows = useMemo(() => {
    const map = new Map<
      string,
      {
        id: string;
        ip: string;
        asn: string;
        country: string;
        tls: string;
        domains: string[];
        maxRisk: number;
      }
    >();
    findings.forEach((f, idx) => {
      const ipVal = f.ip || `host-${idx + 1}`;
      const asnVal = f.asn || `AS-EDGE-${idx + 1}`;
      const key = `${ipVal}::${asnVal}::${f.domain}`;
      const risk = Math.round(f.risk_score ?? 0);
      map.set(key, {
        id: `${ipVal}-${asnVal}-${f.domain}-${idx}`,
        ip: f.ip || 'Edge Host',
        asn: f.asn || 'Mapped ASN',
        country: f.country || 'US',
        tls: f.tls_issuer || 'Standard TLS',
        domains: [f.domain],
        maxRisk: risk,
      });
    });
    return Array.from(map.values()).sort((a, b) => b.maxRisk - a.maxRisk);
  }, [findings]);

  const kpis = useMemo(() => {
    const total = findings.length;
    const avgRisk =
      total > 0
        ? Math.round(findings.reduce((acc, f) => acc + (f.risk_score ?? 0), 0) / total)
        : 0;
    const peakRisk =
      total > 0 ? Math.max(...findings.map((f) => Math.round(f.risk_score ?? 0))) : 0;
    const criticalCount = tierBreakdownData.find((d) => d.name === 'CRITICAL')?.value ?? 0;
    const highCount = tierBreakdownData.find((d) => d.name === 'HIGH')?.value ?? 0;
    return { total, avgRisk, peakRisk, criticalCount, highCount };
  }, [findings, tierBreakdownData]);

  const selectedGeo = geoPoints[selectedGeoIdx] ?? geoPoints[0] ?? null;

  const projectToMapCoords = (lat?: number, lon?: number) => {
    const safeLat = typeof lat === 'number' && Number.isFinite(lat) ? lat : 0;
    const safeLon = typeof lon === 'number' && Number.isFinite(lon) ? lon : 0;
    const x = ((safeLon + 180) / 360) * 100;
    const y = ((90 - safeLat) / 180) * 100;
    return {
      left: `${Math.max(5, Math.min(95, x))}%`,
      top: `${Math.max(10, Math.min(90, y))}%`,
    };
  };

  return (
    <div className="stage2-workspace">
      {/* Top Stage 2 Header Bar */}
      <div className="stage2-topbar">
        <div className="stage2-brand-meta">
          <span className="stage2-badge">STAGE 2 TELEMETRY</span>
          <h1 className="stage2-main-title">{brand || results.brand || 'Target Domain'}</h1>
          <span className="stage2-meta-chip">Pass #{results.scan_pass ?? 1}</span>
          <span className="stage2-meta-chip">
            {results.online_enrich ? 'Online Enriched' : 'Local / Preview'}
          </span>
        </div>

        <div className="stage2-graph-controls">
          <button
            type="button"
            className="stage2-mode-btn stage2-map-return-btn"
            onClick={onReturnToMap}
          >
            ← Map
          </button>
          <button
            type="button"
            className="stage2-mode-btn stage2-close-btn"
            onClick={onReturnToMap}
            aria-label="Close analytics"
          >
            × Close
          </button>
        </div>
      </div>

      {/* KPI Summary Strip */}
      <div className="stage2-kpi-grid">
        <div className="stage2-kpi-card">
          <span className="stage2-kpi-label">Candidates Assessed</span>
          <strong className="stage2-kpi-value">{kpis.total}</strong>
          <span className="stage2-kpi-sub">Clusters: {clusters.length}</span>
        </div>
        <div className="stage2-kpi-card">
          <span className="stage2-kpi-label">Peak Risk Score</span>
          <strong className="stage2-kpi-value is-accent-red">{kpis.peakRisk}</strong>
          <span className="stage2-kpi-sub">Avg Score: {kpis.avgRisk} / 100</span>
        </div>
        <div className="stage2-kpi-card">
          <span className="stage2-kpi-label">Critical + High</span>
          <strong className="stage2-kpi-value is-accent-amber">
            {kpis.criticalCount + kpis.highCount}
          </strong>
          <span className="stage2-kpi-sub">
            {kpis.criticalCount} Crit · {kpis.highCount} High
          </span>
        </div>
        <div className="stage2-kpi-card">
          <span className="stage2-kpi-label">Triage Window</span>
          <strong className="stage2-kpi-value is-accent-cyan">
            {results.impact?.triage_hours ? `${results.impact.triage_hours}h` : '24h'}
          </strong>
          <span className="stage2-kpi-sub">
            {results.impact?.harm_category || 'Brand Impersonation'}
          </span>
        </div>
      </div>

      {/* Main Split Workspace: All Graphs Visible at Once + Right Inspector */}
      <div className="stage2-split-grid">
        <div className="stage2-left-stack">
          {/* Graph 1: Candidate Risk Trajectory */}
          <div className="stage2-graph-zone">
            <div className="stage2-graph-head">
              <div className="stage2-graph-title-row">
                <h2 className="stage2-zone-title">Candidate Risk Trajectory</h2>
                <span className="stage2-graph-selected">
                  {activeFinding
                    ? `${activeFinding.domain} · ${Math.round(activeFinding.risk_score ?? 0)}/100`
                    : 'No candidate selected'}
                </span>
              </div>
            </div>

            <div className="stage2-chart-canvas">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={riskCurveData}
                  margin={{ top: 12, right: 18, left: 0, bottom: 8 }}
                  onClick={(state: any) => {
                    const clickedDomain = state?.activePayload?.[0]?.payload?.domain;
                    if (clickedDomain) onSelectDomain(clickedDomain);
                  }}
                >
                  <defs>
                    <linearGradient id="stage2RiskFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#172235" strokeDasharray="3 3" />
                  <XAxis
                    dataKey="shortLabel"
                    stroke="#94a3b8"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    interval={0}
                    angle={-22}
                    textAnchor="end"
                    height={54}
                  />
                  <YAxis
                    domain={[0, 100]}
                    stroke="#94a3b8"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                  />
                  <Tooltip content={<CustomChartTooltip />} />
                  <Area
                    type="monotone"
                    dataKey="risk"
                    name="Risk Score"
                    stroke="#38bdf8"
                    strokeWidth={2.5}
                    fill="url(#stage2RiskFill)"
                    activeDot={{ r: 6, fill: '#38bdf8', stroke: '#ffffff', strokeWidth: 1.5 }}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Graph 2 & Graph 3 Side-by-Side: Signal Counts & Severity Tiers */}
          <div className="stage2-subgrid">
            <div className="stage2-graph-zone">
              <div className="stage2-graph-head">
                <h3 className="stage2-zone-title">Infrastructure & Signal Coverage</h3>
                <span className="stage2-graph-selected">Signals</span>
              </div>
              <div className="stage2-chart-canvas stage2-chart-compact">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={signalBreakdownData}
                    margin={{ top: 10, right: 12, left: -12, bottom: 4 }}
                  >
                    <CartesianGrid stroke="#172235" strokeDasharray="3 3" />
                    <XAxis
                      dataKey="name"
                      stroke="#94a3b8"
                      tick={{ fill: '#94a3b8', fontSize: 11 }}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#94a3b8"
                      tick={{ fill: '#94a3b8', fontSize: 11 }}
                    />
                    <Tooltip content={<CustomChartTooltip />} />
                    <Bar dataKey="value" name="Count" radius={[6, 6, 0, 0]}>
                      {signalBreakdownData.map((entry, i) => (
                        <Cell key={i} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="stage2-graph-zone">
              <div className="stage2-graph-head">
                <h3 className="stage2-zone-title">Risk Severity Tier Distribution</h3>
                <span className="stage2-graph-selected">Tiers</span>
              </div>
              <div className="stage2-chart-canvas stage2-chart-compact">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={tierBreakdownData}
                    margin={{ top: 10, right: 12, left: -12, bottom: 4 }}
                  >
                    <CartesianGrid stroke="#172235" strokeDasharray="3 3" />
                    <XAxis
                      dataKey="name"
                      stroke="#94a3b8"
                      tick={{ fill: '#94a3b8', fontSize: 11 }}
                    />
                    <YAxis
                      allowDecimals={false}
                      stroke="#94a3b8"
                      tick={{ fill: '#94a3b8', fontSize: 11 }}
                    />
                    <Tooltip content={<CustomChartTooltip />} />
                    <Bar dataKey="value" name="Domains" radius={[6, 6, 0, 0]}>
                      {tierBreakdownData.map((entry, i) => (
                        <Cell key={i} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Graph 4 & Graph 5 Side-by-Side: Severity Share Donut + Global Geo Map */}
          <div className="stage2-subgrid">
            <div className="stage2-graph-zone">
              <div className="stage2-graph-head">
                <h3 className="stage2-zone-title">Severity Share</h3>
                <span className="stage2-graph-selected">{findings.length} total</span>
              </div>
              <div className="stage2-donut-wrap">
                <div className="stage2-donut-chart">
                  <ResponsiveContainer width="100%" height={190}>
                    <PieChart>
                      <Pie
                        data={tierBreakdownData}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={46}
                        outerRadius={72}
                        paddingAngle={3}
                      >
                        {tierBreakdownData.map((entry, idx) => (
                          <Cell key={idx} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip content={<CustomChartTooltip />} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="stage2-legend-list">
                  {tierBreakdownData.map((item) => (
                    <div key={item.name} className="stage2-legend-row">
                      <span className="stage2-legend-left">
                        <span
                          className="stage2-legend-dot"
                          style={{ backgroundColor: item.color }}
                        />
                        <span>{item.name}</span>
                      </span>
                      <span className="stage2-item-metric">{item.value}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="stage2-graph-zone">
              <div className="stage2-graph-head">
                <h3 className="stage2-zone-title">Global Infrastructure Map</h3>
                <span className="stage2-graph-selected">
                  {selectedGeo
                    ? `${selectedGeo.city ? `${selectedGeo.city}, ` : ''}${selectedGeo.country}`
                    : `${geoPoints.length} nodes`}
                </span>
              </div>

              <div className="stage2-geo-map">
                <div className="stage2-geo-grid-lines" />
                {geoPoints.map((pt, i) => {
                  const pos = projectToMapCoords(pt.lat, pt.lon);
                  const active = i === selectedGeoIdx;
                  return (
                    <button
                      key={`${pt.country}-${pt.city ?? 'node'}-${i}`}
                      type="button"
                      className={`stage2-geo-pin ${active ? 'is-active' : ''}`}
                      style={{ left: pos.left, top: pos.top }}
                      onClick={() => {
                        setSelectedGeoIdx(i);
                        if (pt.domain) onSelectDomain(pt.domain);
                      }}
                      title={`${pt.city ? `${pt.city}, ` : ''}${pt.country} (${pt.count ?? 1})`}
                    />
                  );
                })}
              </div>

              {selectedGeo && (
                <div className="stage2-geo-caption">
                  <span>
                    <strong>Location:</strong>{' '}
                    {selectedGeo.city ? `${selectedGeo.city}, ` : ''}
                    {selectedGeo.country} · {selectedGeo.count ?? 1} host(s)
                  </span>
                  <span className="stage2-item-metric">
                    {typeof selectedGeo.lat === 'number' ? selectedGeo.lat.toFixed(1) : '0.0'}°,{' '}
                    {typeof selectedGeo.lon === 'number' ? selectedGeo.lon.toFixed(1) : '0.0'}°
                  </span>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Right Column: Candidate Domains, Active Signals, Infrastructure & Provenance */}
        <aside className="stage2-list-zone">
          <div className="stage2-list-scroll">
            <div>
              <div className="stage2-section-title-row">
                <h3 className="stage2-section-title">Candidate Domains</h3>
                <InfoBadge text="Click any candidate domain to inspect its risk score, infrastructure, and signals." />
              </div>
              <ul className="stage2-items-list">
                {findings.map((f, idx) => {
                  const isSel = activeFinding?.domain === f.domain;
                  return (
                    <li
                      key={`${f.domain}-${idx}`}
                      className={`stage2-list-item ${isSel ? 'is-selected' : ''}`}
                    >
                      <button
                        type="button"
                        className="stage2-item-select"
                        onClick={() => onSelectDomain(f.domain)}
                      >
                        <span>{renderHighlightedDomain(f.domain, f.diff_chars)}</span>
                        <span className="stage2-item-metric">
                          {Math.round(f.risk_score ?? 0)} · {f.tier}
                        </span>
                      </button>
                    </li>
                  );
                })}
                {findings.length === 0 && (
                  <li className="stage2-list-item">No candidate domains recorded.</li>
                )}
              </ul>
            </div>

            {activeFinding && (
              <div>
                <div className="stage2-section-title-row">
                  <h3 className="stage2-section-title">
                    Active Signals ({activeFinding.domain})
                  </h3>
                  <InfoBadge text="Weighted risk factors and confidence drivers for the selected domain." />
                </div>
                <ul className="stage2-items-list">
                  {(activeFinding.risk_factors ?? []).map((rf, idx) => (
                    <li key={`${rf.code}-${idx}`} className="stage2-list-item">
                      <span>{rf.label || rf.code}</span>
                      <span className="stage2-item-metric">
                        {rf.points >= 0 ? `+${rf.points}` : rf.points}
                      </span>
                    </li>
                  ))}
                  {(!activeFinding.risk_factors || activeFinding.risk_factors.length === 0) && (
                    <li className="stage2-list-item">
                      <span>
                        Confidence: {Math.round((activeFinding.confidence ?? 0) * 100)}%
                      </span>
                      <span className="stage2-item-metric">
                        {activeFinding.ip || 'Mapped Host'}
                      </span>
                    </li>
                  )}
                </ul>
              </div>
            )}

            <div>
              <div className="stage2-section-title-row">
                <h3 className="stage2-section-title">Infrastructure</h3>
                <InfoBadge text="Resolved IP addresses, ASN ownership, and TLS certificate issuers." />
              </div>
              <ul className="stage2-items-list">
                {infraRows.map((row) => (
                  <li key={row.id} className="stage2-list-item">
                    <div>
                      <div>
                        <strong>{row.ip}</strong> · <span>{row.asn}</span>
                      </div>
                      <div className="stage2-sub-meta">
                        {row.country} · {row.tls} · {row.domains[0]}
                      </div>
                    </div>
                    <span className="stage2-item-metric">{row.maxRisk}</span>
                  </li>
                ))}
                {infraRows.length === 0 && (
                  <li className="stage2-list-item">No infrastructure telemetry available.</li>
                )}
              </ul>
            </div>

            <div>
              <div className="stage2-section-title-row">
                <h3 className="stage2-section-title">Scan Provenance</h3>
              </div>
              <ul className="stage2-items-list">
                <li className="stage2-list-item">
                  <span>Scan ID</span>
                  <span className="stage2-item-metric">{results.scan_id}</span>
                </li>
                <li className="stage2-list-item">
                  <span>Completed</span>
                  <span className="stage2-item-metric">
                    {results.completed_at
                      ? new Date(results.completed_at).toLocaleTimeString()
                      : '—'}
                  </span>
                </li>
                {results.impact?.note && (
                  <li className="stage2-list-item">
                    <span>{results.impact.note}</span>
                  </li>
                )}
              </ul>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
