import { useEffect, useMemo, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faCircleInfo } from '@fortawesome/free-solid-svg-icons';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ReferenceDot,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { computeDomainCharDiff } from '../proteus/domainConstellationScene.ts';
import type { FindingDto, ScanResultsDto, Tier } from '../types/proteus-api.ts';

interface Stage2AnalyticsViewProps {
  brand: string;
  results: ScanResultsDto;
  selectedDomain: string;
  onSelectDomain: (domain: string) => void;
  onReturnToMap: () => void;
}

interface RiskSeriesPoint {
  domain: string;
  shortDomain: string;
  score: number;
  similarity: number;
  tier: Tier;
  mutationType: string;
  ip: string;
  asn: string;
  ageLabel: string;
}

interface SignalCountBar {
  label: string;
  count: number;
  detail: string;
}

interface InfoTipProps {
  label: string;
  detail: string;
}

function InfoTip({ label, detail }: InfoTipProps) {
  return (
    <span className="stage2-info-wrap">
      <button
        type="button"
        className="stage2-info-btn"
        aria-label={label}
      >
        <FontAwesomeIcon icon={faCircleInfo} aria-hidden="true" />
      </button>
      <span role="tooltip" className="stage2-info-tooltip">
        {detail}
      </span>
    </span>
  );
}

function Stage2DiffDomain({ brand, domain }: { brand: string; domain: string }) {
  const segments = useMemo(() => computeDomainCharDiff(brand, domain), [brand, domain]);
  return (
    <span className="domain-diff-inline">
      {segments.map((seg: (typeof segments)[number], idx: number) => {
        if (seg.kind === 'homoglyph') {
          return (
            <span key={idx} className="diff-char-homoglyph">
              {seg.text}
            </span>
          );
        }
        if (seg.kind === 'changed') {
          return (
            <span key={idx} className="diff-char-changed">
              {seg.text}
            </span>
          );
        }
        return <span key={idx}>{seg.text}</span>;
      })}
    </span>
  );
}

function RiskCurveTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: RiskSeriesPoint }>;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="stage2-chart-tooltip" role="status">
      <div className="stage2-tooltip-title">{pt.domain}</div>
      <div className="stage2-tooltip-grid">
        <span>Risk Score</span>
        <strong>{pt.score} / 100</strong>
        <span>Similarity</span>
        <strong>{pt.similarity}%</strong>
        <span>Vector</span>
        <strong>{pt.mutationType}</strong>
        <span>Resolved IP</span>
        <strong>{pt.ip || 'NXDOMAIN'}</strong>
        <span>ASN</span>
        <strong>{pt.asn || 'Unresolved'}</strong>
        <span>RDAP Age</span>
        <strong>{pt.ageLabel}</strong>
      </div>
    </div>
  );
}

function SignalBarTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: SignalCountBar }>;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const bar = payload[0]?.payload;
  if (!bar) return null;

  return (
    <div className="stage2-chart-tooltip" role="status">
      <div className="stage2-tooltip-title">{bar.label}</div>
      <div className="stage2-tooltip-grid">
        <span>Count</span>
        <strong>{bar.count}</strong>
        <span>Scope</span>
        <strong>{bar.detail}</strong>
      </div>
    </div>
  );
}

function formatShortHost(domain: string): string {
  const dot = domain.indexOf('.');
  const label = dot > 0 ? domain.slice(0, dot) : domain;
  return label.length > 14 ? `${label.slice(0, 13)}…` : domain;
}

function formatTierText(tier: Tier): string {
  if (tier === 'CRITICAL') return 'Critical';
  if (tier === 'HIGH') return 'High';
  if (tier === 'WATCH') return 'Medium';
  return 'Low';
}

export function Stage2AnalyticsView({
  brand,
  results,
  selectedDomain,
  onSelectDomain,
  onReturnToMap,
}: Stage2AnalyticsViewProps) {
  const [chartView, setChartView] = useState<'curve' | 'counts'>('curve');
  const [reducedMotion, setReducedMotion] = useState<boolean>(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (ev: MediaQueryListEvent) => setReducedMotion(ev.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const model = useMemo(() => {
    const findings: FindingDto[] = results.findings;
    const activeFinding =
      findings.find((f) => f.domain === selectedDomain) ?? findings[0] ?? null;

    const isFixtureSample =
      results.scan_id === 'preview-example-com' ||
      results.scan_id.startsWith('demo-') ||
      findings.some((f) => f.facts?.source === 'OFFLINE FIXTURE');

    const isLocalPreview =
      !isFixtureSample &&
      (results.scan_id.startsWith('preview-') ||
        findings.some((f) => f.facts?.source === 'LOCAL PREVIEW'));

    const provenanceLabel = isFixtureSample
      ? 'Saved fixture'
      : isLocalPreview
        ? 'Generated locally (preview)'
        : 'Live scan';

    const provenanceDetail = isFixtureSample
      ? 'Static reference dataset stored locally for offline inspection; not live network telemetry.'
      : isLocalPreview
        ? 'Deterministic preview dataset synthesized locally while the live backend scan API is offline.'
        : 'Authenticated live DNS, RDAP, and TLS telemetry returned by the PROTEUS backend.';

    const curveData: RiskSeriesPoint[] = findings.map((f) => ({
      domain: f.domain,
      shortDomain: formatShortHost(f.domain),
      score: f.score,
      similarity: f.similarity_pct,
      tier: f.tier,
      mutationType: f.mutation_type,
      ip: f.facts?.a_records?.[0] ?? '',
      asn: f.facts?.asn ?? '',
      ageLabel:
        typeof f.facts?.created_days_ago === 'number'
          ? `${f.facts.created_days_ago}d`
          : 'Unresolved',
    }));

    const tiers: Record<Tier, number> = {
      CRITICAL: results.tiers?.CRITICAL ?? findings.filter((f) => f.tier === 'CRITICAL').length,
      HIGH: results.tiers?.HIGH ?? findings.filter((f) => f.tier === 'HIGH').length,
      WATCH: results.tiers?.WATCH ?? findings.filter((f) => f.tier === 'WATCH').length,
      LOW: results.tiers?.LOW ?? findings.filter((f) => f.tier === 'LOW').length,
    };

    const ipMap = new Map<
      string,
      { ip: string; netblock: string; country: string; org: string; domains: string[] }
    >();
    const asnMap = new Map<string, { asn: string; org: string; role: string; domains: string[] }>();
    const tlsMap = new Map<string, { issuer: string; domains: string[]; fingerprint: string }>();
    const regMap = new Map<string, { registrar: string; domains: string[] }>();

    let liveIpCount = 0;
    let tlsCount = 0;
    let mxCount = 0;
    let freshRegCount = 0;

    interface ConciseSecurityItem {
      id: string;
      domain: string;
      label: string;
      metric: string;
      tooltip: string;
    }
    const securityItems: ConciseSecurityItem[] = [];

    for (const f of findings) {
      const facts = f.facts;
      const ip = facts?.a_records?.[0] ?? '';
      if (ip) {
        liveIpCount += 1;
        const cur = ipMap.get(ip) ?? {
          ip,
          netblock: facts?.netblock || `${ip.split('.').slice(0, 3).join('.')}.0/24`,
          country: facts?.country || 'Unknown',
          org: facts?.asn_org || 'Host network',
          domains: [],
        };
        if (!cur.domains.includes(f.domain)) cur.domains.push(f.domain);
        ipMap.set(ip, cur);
      }

      if (facts?.asn) {
        const curAsn = asnMap.get(facts.asn) ?? {
          asn: facts.asn,
          org: facts.asn_org || 'Network operator',
          role: facts.infra_role || 'Edge host',
          domains: [],
        };
        if (!curAsn.domains.includes(f.domain)) curAsn.domains.push(f.domain);
        asnMap.set(facts.asn, curAsn);
      }

      if (facts?.tls_issuer) {
        tlsCount += 1;
        const curTls = tlsMap.get(facts.tls_issuer) ?? {
          issuer: facts.tls_issuer,
          domains: [],
          fingerprint: facts.tls_fingerprint || 'Not recorded',
        };
        if (!curTls.domains.includes(f.domain)) curTls.domains.push(f.domain);
        tlsMap.set(facts.tls_issuer, curTls);
      }

      if (facts?.registrar) {
        const curReg = regMap.get(facts.registrar) ?? {
          registrar: facts.registrar,
          domains: [],
        };
        if (!curReg.domains.includes(f.domain)) curReg.domains.push(f.domain);
        regMap.set(facts.registrar, curReg);
      }

      if (facts?.mx_records && facts.mx_records.length > 0) {
        mxCount += 1;
        if (!facts.dmarc || facts.dmarc.toLowerCase().includes('absent')) {
          securityItems.push({
            id: `mx-${f.domain}`,
            domain: f.domain,
            label: `${f.domain} · Active MX without DMARC`,
            metric: formatTierText(f.tier),
            tooltip: `Mail exchange (${facts.mx_records.join(', ')}) lacks DMARC p=reject enforcement, enabling outbound spoofing.`,
          });
        }
      }

      if (typeof facts?.created_days_ago === 'number' && facts.created_days_ago <= 30) {
        freshRegCount += 1;
      }

      for (const sig of f.signals.slice(0, 2)) {
        securityItems.push({
          id: `sig-${f.domain}-${sig.key}`,
          domain: f.domain,
          label: `${f.domain} · ${sig.label}`,
          metric: `+${sig.points}`,
          tooltip: `${sig.evidence || sig.label}${
            f.business_impact?.recommended_remediation?.[0]
              ? ` · Remediation: ${f.business_impact.recommended_remediation[0]}`
              : ''
          }`,
        });
      }
    }

    const countBars: SignalCountBar[] = [
      { label: 'Critical', count: tiers.CRITICAL, detail: 'Risk score 80+' },
      { label: 'High', count: tiers.HIGH, detail: 'Risk score 60–79' },
      { label: 'Medium', count: tiers.WATCH, detail: 'Watch tier candidates' },
      { label: 'Low', count: tiers.LOW, detail: 'Unresolved or low-signal' },
      { label: 'Live IP', count: liveIpCount, detail: 'Candidates resolving an A record' },
      { label: 'TLS', count: tlsCount, detail: 'Issued leaf certificates observed' },
      { label: 'MX', count: mxCount, detail: 'Mail exchange records configured' },
      { label: '≤30d', count: freshRegCount, detail: 'Recently registered domains' },
    ];

    const completedLabel = results.completed_at
      ? new Date(results.completed_at).toLocaleString(undefined, {
          year: 'numeric',
          month: 'short',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
        })
      : 'Completed';

    return {
      findings,
      activeFinding,
      provenanceLabel,
      provenanceDetail,
      curveData,
      countBars,
      uniqueIps: Array.from(ipMap.values()),
      uniqueAsns: Array.from(asnMap.values()),
      uniqueTls: Array.from(tlsMap.values()),
      uniqueRegistrars: Array.from(regMap.values()),
      securityItems: securityItems.slice(0, 12),
      completedLabel,
    };
  }, [results, selectedDomain]);

  const activePoint =
    model.curveData.find((p) => p.domain === model.activeFinding?.domain) ?? null;

  return (
    <section
      className="stage2-workspace"
      aria-label={`Security analytics for ${brand}`}
    >
      <div className="stage2-split-grid">
        {/* LEFT GRAPH ZONE (Full-Height Consistent Bright Cyan-Blue Recharts Region) */}
        <div className="stage2-graph-zone">
          <div className="stage2-graph-head">
            <div className="stage2-graph-title-row">
              <h2 className="stage2-zone-title">
                {chartView === 'curve' ? 'Candidate Risk Score' : 'Severity & Signal Counts'}
              </h2>
              {activePoint && chartView === 'curve' && (
                <span className="stage2-graph-selected">
                  {activePoint.domain} · {activePoint.score} / 100
                </span>
              )}
            </div>

            <div className="stage2-graph-controls">
              <button
                type="button"
                className={`stage2-mode-btn${chartView === 'curve' ? ' is-active' : ''}`}
                aria-pressed={chartView === 'curve'}
                onClick={() => setChartView('curve')}
              >
                Risk Curve
              </button>
              <button
                type="button"
                className={`stage2-mode-btn${chartView === 'counts' ? ' is-active' : ''}`}
                aria-pressed={chartView === 'counts'}
                onClick={() => setChartView('counts')}
              >
                Signal Counts
              </button>
              <button
                type="button"
                className="stage2-mode-btn stage2-map-return-btn"
                onClick={onReturnToMap}
              >
                ← Map
              </button>
            <button type="button" className="stage2-mode-btn stage2-close-btn" onClick={onReturnToMap} aria-label="Close analytics">× Close</button>
            </div>
          </div>

          <div className="stage2-chart-canvas">
            <ResponsiveContainer width="100%" height="100%" minHeight={420}>
              {chartView === 'curve' ? (
                <AreaChart
                  data={model.curveData}
                  margin={{ top: 24, right: 24, left: 0, bottom: 20 }}
                  onClick={(state) => {
                    const idx =
                      typeof state?.activeTooltipIndex === 'number'
                        ? state.activeTooltipIndex
                        : -1;
                    const clicked = idx >= 0 ? model.curveData[idx] : undefined;
                    if (clicked?.domain) onSelectDomain(clicked.domain);
                  }}
                >
                  <defs>
                    <linearGradient id="stage2CyanArea" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#38BDF8" stopOpacity={0.34} />
                      <stop offset="85%" stopColor="#38BDF8" stopOpacity={0.03} />
                      <stop offset="100%" stopColor="#38BDF8" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid
                    stroke="rgba(255, 255, 255, 0.08)"
                    strokeDasharray="3 3"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="shortDomain"
                    tick={{ fill: '#94A3B8', fontSize: 11.5, fontFamily: 'JetBrains Mono, monospace' }}
                    axisLine={{ stroke: 'rgba(255, 255, 255, 0.14)' }}
                    tickLine={false}
                    interval={0}
                    angle={-18}
                    textAnchor="end"
                    height={54}
                  />
                  <YAxis
                    domain={[0, 100]}
                    ticks={[0, 25, 50, 75, 100]}
                    width={42}
                    tick={{ fill: '#94A3B8', fontSize: 11.5, fontFamily: 'JetBrains Mono, monospace' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    content={<RiskCurveTooltip />}
                    cursor={{
                      stroke: 'rgba(56, 189, 248, 0.45)',
                      strokeWidth: 1,
                      strokeDasharray: '3 3',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="score"
                    stroke="#38BDF8"
                    strokeWidth={2.5}
                    fill="url(#stage2CyanArea)"
                    dot={{ r: 4, fill: '#38BDF8', stroke: '#090B0E', strokeWidth: 1.5 }}
                    activeDot={{ r: 6.5, fill: '#BAE6FD', stroke: '#38BDF8', strokeWidth: 2 }}
                    isAnimationActive={!reducedMotion}
                    animationDuration={360}
                  />
                  {activePoint && (
                    <ReferenceDot
                      x={activePoint.shortDomain}
                      y={activePoint.score}
                      r={6.5}
                      fill="#BAE6FD"
                      stroke="#38BDF8"
                      strokeWidth={2}
                    />
                  )}
                </AreaChart>
              ) : (
                <BarChart
                  data={model.countBars}
                  margin={{ top: 24, right: 24, left: 0, bottom: 20 }}
                >
                  <CartesianGrid
                    stroke="rgba(255, 255, 255, 0.08)"
                    strokeDasharray="3 3"
                    vertical={false}
                  />
                  <XAxis
                    dataKey="label"
                    tick={{ fill: '#94A3B8', fontSize: 12, fontFamily: 'Manrope, sans-serif' }}
                    axisLine={{ stroke: 'rgba(255, 255, 255, 0.14)' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    width={42}
                    tick={{ fill: '#94A3B8', fontSize: 11.5, fontFamily: 'JetBrains Mono, monospace' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    content={<SignalBarTooltip />}
                    cursor={{ fill: 'rgba(56, 189, 248, 0.08)' }}
                  />
                  <Bar
                    dataKey="count"
                    fill="#38BDF8"
                    radius={[3, 3, 0, 0]}
                    maxBarSize={44}
                    isAnimationActive={!reducedMotion}
                    animationDuration={320}
                  />
                </BarChart>
              )}
            </ResponsiveContainer>
          </div>
        </div>

        {/* RIGHT STRUCTURED LIST ZONE (Strict Title -> List + FontAwesome Info Tooltips) */}
        <aside className="stage2-list-zone" aria-label="Structured scan lists">
          <div className="stage2-list-scroll">
            {/* 1. Subdomains / Lookalike Candidates */}
            <section className="stage2-list-section" aria-label="Subdomains">
              <div className="stage2-section-title-row">
                <h3 className="stage2-section-title">Subdomains</h3>
                <InfoTip
                  label="About Subdomains list"
                  detail="Deterministic homoglyph, typosquat, and combosquat permutations ranked against the target root domain."
                />
              </div>
              <ul className="stage2-items-list">
                {model.findings.length === 0 ? (
                  <li className="stage2-empty-item">No subdomains found</li>
                ) : (
                  model.findings.map((f) => {
                    const isSelected = model.activeFinding?.domain === f.domain;
                    const ip = f.facts?.a_records?.[0] ?? 'NXDOMAIN';
                    const age =
                      typeof f.facts?.created_days_ago === 'number'
                        ? `${f.facts.created_days_ago}d`
                        : 'Unresolved';
                    return (
                      <li
                        key={f.domain}
                        className={`stage2-list-item${isSelected ? ' is-selected' : ''}`}
                      >
                        <button
                          type="button"
                          className="stage2-item-select"
                          onClick={() => onSelectDomain(f.domain)}
                        >
                          <span className="stage2-item-primary">
                            <Stage2DiffDomain brand={brand} domain={f.domain} />
                          </span>
                          <span className="stage2-item-metric">{f.score}</span>
                        </button>
                        <InfoTip
                          label={`Details for ${f.domain}`}
                          detail={`${f.mutation_type} · ${f.similarity_pct}% visual match · IP: ${ip} · RDAP age: ${age}`}
                        />
                      </li>
                    );
                  })
                )}
              </ul>
            </section>

            {/* 2. Infrastructure */}
            <section className="stage2-list-section" aria-label="Infrastructure">
              <div className="stage2-section-title-row">
                <h3 className="stage2-section-title">Infrastructure</h3>
                <InfoTip
                  label="About Infrastructure list"
                  detail="Resolved IPv4 edge addresses, BGP ASNs, TLS certificate authorities, and RDAP domain registrars."
                />
              </div>
              <ul className="stage2-items-list">
                {model.uniqueIps.map((ip) => (
                  <li key={`ip-${ip.ip}`} className="stage2-list-item">
                    <span className="stage2-item-primary">{ip.ip}</span>
                    <span className="stage2-item-metric">
                      {ip.domains.length} {ip.domains.length === 1 ? 'host' : 'hosts'}
                    </span>
                    <InfoTip
                      label={`IP details for ${ip.ip}`}
                      detail={`Netblock ${ip.netblock} · ${ip.country} · ${ip.org} (${ip.domains.join(', ')})`}
                    />
                  </li>
                ))}
                {model.uniqueAsns.map((asn) => (
                  <li key={`asn-${asn.asn}`} className="stage2-list-item">
                    <span className="stage2-item-primary">
                      {asn.asn} · {asn.org}
                    </span>
                    <span className="stage2-item-metric">{asn.domains.length}</span>
                    <InfoTip
                      label={`ASN details for ${asn.asn}`}
                      detail={`Autonomous System (${asn.role}) hosting ${asn.domains.join(', ')}`}
                    />
                  </li>
                ))}
                {model.uniqueTls.map((tls) => (
                  <li key={`tls-${tls.issuer}`} className="stage2-list-item">
                    <span className="stage2-item-primary">{tls.issuer}</span>
                    <span className="stage2-item-metric">TLS</span>
                    <InfoTip
                      label={`Certificate issuer ${tls.issuer}`}
                      detail={`SHA-256: ${tls.fingerprint} · Observed on ${tls.domains.join(', ')}`}
                    />
                  </li>
                ))}
                {model.uniqueRegistrars.map((reg) => (
                  <li key={`reg-${reg.registrar}`} className="stage2-list-item">
                    <span className="stage2-item-primary">{reg.registrar}</span>
                    <span className="stage2-item-metric">RDAP</span>
                    <InfoTip
                      label={`Registrar ${reg.registrar}`}
                      detail={`Registrar of record for ${reg.domains.join(', ')}`}
                    />
                  </li>
                ))}
              </ul>
            </section>

            {/* 3. Security Findings */}
            <section className="stage2-list-section" aria-label="Security Findings">
              <div className="stage2-section-title-row">
                <h3 className="stage2-section-title">Security Findings</h3>
                <InfoTip
                  label="About Security Findings"
                  detail="Weighted lexical, DNS, RDAP, MX, and TLS risk indicators. Hover any item info icon for evidence and remediation."
                />
              </div>
              <ul className="stage2-items-list">
                {model.securityItems.length === 0 ? (
                  <li className="stage2-empty-item">No risk signals detected</li>
                ) : (
                  model.securityItems.map((item) => (
                    <li
                      key={item.id}
                      className={`stage2-list-item${
                        model.activeFinding?.domain === item.domain ? ' is-selected' : ''
                      }`}
                    >
                      <button
                        type="button"
                        className="stage2-item-select"
                        onClick={() => onSelectDomain(item.domain)}
                      >
                        <span className="stage2-item-primary">{item.label}</span>
                        <span className="stage2-item-metric">{item.metric}</span>
                      </button>
                      <InfoTip label={`Evidence for ${item.label}`} detail={item.tooltip} />
                    </li>
                  ))
                )}
              </ul>
            </section>

            {/* 4. Provenance */}
            <section className="stage2-list-section" aria-label="Scan Provenance">
              <div className="stage2-section-title-row">
                <h3 className="stage2-section-title">Provenance</h3>
                <InfoTip
                  label="About Scan Provenance"
                  detail={model.provenanceDetail}
                />
              </div>
              <ul className="stage2-items-list">
                <li className="stage2-list-item">
                  <span className="stage2-item-primary">Source</span>
                  <span className="stage2-item-metric">{model.provenanceLabel}</span>
                  <InfoTip label="Source details" detail={model.provenanceDetail} />
                </li>
                <li className="stage2-list-item">
                  <span className="stage2-item-primary">Depth</span>
                  <span className="stage2-item-metric">Pass {results.scan_pass}</span>
                  <InfoTip
                    label="Scan depth details"
                    detail="Pass 1 runs lexical vector generation and baseline checks; Pass 2 enables extended DNS, RDAP, and TLS probing."
                  />
                </li>
                <li className="stage2-list-item">
                  <span className="stage2-item-primary">Timestamp</span>
                  <span className="stage2-item-metric">{model.completedLabel}</span>
                  <InfoTip
                    label="Timestamp details"
                    detail="UTC-normalized completion timestamp of the displayed dataset."
                  />
                </li>
              </ul>
            </section>
          </div>
        </aside>
      </div>
    </section>
  );
}
