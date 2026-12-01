import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { faCircleInfo } from '@fortawesome/free-solid-svg-icons';
import {
  Activity,
  BarChart3,
  Bell,
  Globe,
  LayoutDashboard,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Server,
  Share2,
  Shield,
  ShieldCheck,
  Table2,
  X,
} from 'lucide-react';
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

type AnalyticsSection = 'overview' | 'subdomains' | 'infrastructure' | 'findings';
type PrimaryPanelMode = 'table' | 'curve' | 'counts';
type SortKey = 'domain' | 'score' | 'age';
type SortDir = 'asc' | 'desc';
type TierFilter = 'ALL' | Tier;

const PAGE_SIZE = 12;

interface Stage2AnalyticsViewProps {
  brand: string;
  results: ScanResultsDto;
  selectedDomain: string;
  onSelectDomain: (domain: string) => void;
  onReturnToMap: () => void;
  onExitScan?: () => void;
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

interface RankedRow {
  key: string;
  label: string;
  sublabel?: string;
  value: number;
  onClick?: () => void;
}

function InfoTip({ label, detail }: InfoTipProps) {
  return (
    <span className="s2-info-wrap">
      <button type="button" className="s2-info-btn" aria-label={label}>
        <FontAwesomeIcon icon={faCircleInfo} aria-hidden="true" />
      </button>
      <span role="tooltip" className="s2-info-tooltip">
        {detail}
      </span>
    </span>
  );
}

function Stage2DiffDomain({ brand, domain }: { brand: string; domain: string }) {
  const segments = useMemo(() => computeDomainCharDiff(brand, domain), [brand, domain]);
  return (
    <span className="s2-domain-diff" title={domain}>
      {segments.map((seg: (typeof segments)[number], idx: number) => {
        if (seg.kind === 'homoglyph' || seg.kind === 'changed') {
          return (
            <span key={idx} className="s2-glyph-changed">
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
    <div className="s2-chart-tooltip" role="status">
      <div className="s2-tooltip-title">{pt.domain}</div>
      <div className="s2-tooltip-grid">
        <span>Score</span>
        <strong>{pt.score} / 100</strong>
        <span>Similarity</span>
        <strong>{pt.similarity}%</strong>
        <span>Vector</span>
        <strong>{pt.mutationType}</strong>
        <span>IP</span>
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
    <div className="s2-chart-tooltip" role="status">
      <div className="s2-tooltip-title">{bar.label}</div>
      <div className="s2-tooltip-grid">
        <span>Count</span>
        <strong>{bar.count}</strong>
        <span>Scope</span>
        <strong>{bar.detail}</strong>
      </div>
    </div>
  );
}

function RankedList({ rows, emptyText }: { rows: RankedRow[]; emptyText: string }) {
  if (rows.length === 0) {
    return <div className="s2-ranked-empty">{emptyText}</div>;
  }
  return (
    <ol className="s2-ranked-list">
      {rows.map((row, idx) => {
        if (row.onClick) {
          return (
            <li key={row.key}>
              <button type="button" className="s2-ranked-item" onClick={row.onClick}>
                <span className="s2-ranked-rank">{String(idx + 1).padStart(2, '0')}</span>
                <span className="s2-ranked-label" title={row.label}>
                  {row.label}
                  {row.sublabel ? (
                    <span className="s2-ranked-sublabel"> · {row.sublabel}</span>
                  ) : null}
                </span>
                <span className="s2-ranked-value">{row.value}</span>
              </button>
            </li>
          );
        }
        return (
          <li key={row.key}>
            <div className="s2-ranked-item is-static">
              <span className="s2-ranked-rank">{String(idx + 1).padStart(2, '0')}</span>
              <span className="s2-ranked-label" title={row.label}>
                {row.label}
                {row.sublabel ? (
                  <span className="s2-ranked-sublabel"> · {row.sublabel}</span>
                ) : null}
              </span>
              <span className="s2-ranked-value">{row.value}</span>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function formatShortHost(domain: string): string {
  const dot = domain.indexOf('.');
  const label = dot > 0 ? domain.slice(0, dot) : domain;
  return label.length > 14 ? `${label.slice(0, 13)}…` : domain;
}

function formatTierText(tier: Tier): string {
  if (tier === 'CRITICAL') return 'CRITICAL';
  if (tier === 'HIGH') return 'HIGH';
  if (tier === 'WATCH') return 'WATCH';
  return 'LOW';
}

export function Stage2AnalyticsView({
  brand,
  results,
  selectedDomain,
  onSelectDomain,
  onReturnToMap,
  onExitScan,
}: Stage2AnalyticsViewProps) {
  const [activeSection, setActiveSection] = useState<AnalyticsSection>('overview');
  const [panelMode, setPanelMode] = useState<PrimaryPanelMode>('table');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [tierFilter, setTierFilter] = useState<TierFilter>('ALL');
  const [sortKey, setSortKey] = useState<SortKey>('score');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [pageIndex, setPageIndex] = useState<number>(0);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.innerWidth <= 576 : false
  );
  const [notifOpen, setNotifOpen] = useState<boolean>(false);
  const [mobileSearchOpen, setMobileSearchOpen] = useState<boolean>(false);
  const [isTransitioning, setIsTransitioning] = useState<boolean>(false);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );
  const [isInView, setIsInView] = useState<boolean>(true);
  const [isPageVisible, setIsPageVisible] = useState<boolean>(() =>
    typeof document !== 'undefined' ? !document.hidden : true
  );

  const shellRef = useRef<HTMLElement | null>(null);
  const notifWrapRef = useRef<HTMLDivElement | null>(null);
  const transitionTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (ev: MediaQueryListEvent) => setReducedMotion(ev.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onResize = () => {
      if (window.innerWidth <= 576) {
        setSidebarCollapsed(true);
      }
    };
    window.addEventListener('resize', onResize, { passive: true });
    return () => window.removeEventListener('resize', onResize);
  }, []);

  useEffect(() => {
    if (!notifOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (notifWrapRef.current && !notifWrapRef.current.contains(e.target as Node)) {
        setNotifOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setNotifOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [notifOpen]);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const onVis = () => setIsPageVisible(!document.hidden);
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return;
    const el = shellRef.current;
    if (!el) return;
    const io = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (entry) setIsInView(entry.isIntersecting);
      },
      { threshold: 0.05 }
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  useEffect(() => {
    return () => {
      if (transitionTimerRef.current !== null) {
        window.clearTimeout(transitionTimerRef.current);
        transitionTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    setPageIndex(0);
  }, [searchQuery, activeSection, tierFilter, sortKey, sortDir]);

  const isLive = isInView && isPageVisible;
  const chartAnimation = !reducedMotion && isLive;

  const model = useMemo(() => {
    const allFindings: FindingDto[] = results.findings;
    const needle = searchQuery.trim().toLowerCase();
    let filteredFindings = needle
      ? allFindings.filter((f) => {
          const ip = f.facts?.a_records?.[0] ?? '';
          const asn = f.facts?.asn ?? '';
          const org = f.facts?.asn_org ?? '';
          const reg = f.facts?.registrar ?? '';
          return (
            f.domain.toLowerCase().includes(needle) ||
            f.mutation_type.toLowerCase().includes(needle) ||
            ip.toLowerCase().includes(needle) ||
            asn.toLowerCase().includes(needle) ||
            org.toLowerCase().includes(needle) ||
            reg.toLowerCase().includes(needle)
          );
        })
      : allFindings;

    if (tierFilter !== 'ALL') {
      filteredFindings = filteredFindings.filter((f) => f.tier === tierFilter);
    }

    const activeFinding =
      filteredFindings.find((f) => f.domain === selectedDomain) ??
      allFindings.find((f) => f.domain === selectedDomain) ??
      filteredFindings[0] ??
      allFindings[0] ??
      null;

    const isFixtureSample =
      results.scan_id === 'preview-example-com' ||
      results.scan_id.startsWith('demo-') ||
      allFindings.some((f) => f.facts?.source === 'OFFLINE FIXTURE');

    const isLocalPreview =
      !isFixtureSample &&
      (results.scan_id.startsWith('preview-') ||
        allFindings.some((f) => f.facts?.source === 'LOCAL PREVIEW'));

    const provenanceLabel = isFixtureSample
      ? 'Saved fixture'
      : isLocalPreview
        ? 'Local preview'
        : 'Live scan';

    const curveData: RiskSeriesPoint[] = filteredFindings.map((f) => ({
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
      CRITICAL: results.tiers?.CRITICAL ?? allFindings.filter((f) => f.tier === 'CRITICAL').length,
      HIGH: results.tiers?.HIGH ?? allFindings.filter((f) => f.tier === 'HIGH').length,
      WATCH: results.tiers?.WATCH ?? allFindings.filter((f) => f.tier === 'WATCH').length,
      LOW: results.tiers?.LOW ?? allFindings.filter((f) => f.tier === 'LOW').length,
    };
    const tiersTotal = tiers.CRITICAL + tiers.HIGH + tiers.WATCH + tiers.LOW;

    const infraRows: Array<{
      key: string;
      ip: string;
      asn: string;
      org: string;
      country: string;
      tls: string;
      registrar: string;
      domains: string[];
    }> = [];
    const infraByKey = new Map<string, (typeof infraRows)[number]>();

    const signalRows: Array<{
      id: string;
      domain: string;
      label: string;
      provenance: string;
      points: number;
      evidence: string;
    }> = [];

    let liveIpCount = 0;
    let totalSignalsCount = 0;
    let peakScore = 0;
    let tlsCount = 0;
    let mxCount = 0;
    let freshRegCount = 0;

    for (const f of allFindings) {
      const facts = f.facts;
      const ip = facts?.a_records?.[0] ?? '';
      if (ip) liveIpCount += 1;
      if (facts?.tls_issuer) tlsCount += 1;
      if (facts?.mx_records && facts.mx_records.length > 0) mxCount += 1;
      if (typeof facts?.created_days_ago === 'number' && facts.created_days_ago <= 30) {
        freshRegCount += 1;
      }
      if (f.score > peakScore) peakScore = f.score;
      totalSignalsCount += f.signals.length;
    }

    for (const f of filteredFindings) {
      const facts = f.facts;
      const ip = facts?.a_records?.[0] ?? '';
      if (ip || facts?.asn || facts?.tls_issuer || facts?.registrar) {
        const key = `${ip || 'nx'}|${facts?.asn || ''}|${facts?.registrar || ''}`;
        const existing = infraByKey.get(key);
        if (existing) {
          if (!existing.domains.includes(f.domain)) existing.domains.push(f.domain);
        } else {
          const row = {
            key,
            ip: ip || 'NXDOMAIN',
            asn: facts?.asn || '—',
            org: facts?.asn_org || '—',
            country: facts?.country || '—',
            tls: facts?.tls_issuer || '—',
            registrar: facts?.registrar || '—',
            domains: [f.domain],
          };
          infraByKey.set(key, row);
          infraRows.push(row);
        }
      }

      for (const sig of f.signals) {
        signalRows.push({
          id: `${f.domain}-${sig.key}`,
          domain: f.domain,
          label: sig.label,
          provenance: (sig.provenance || 'signal').toUpperCase(),
          points: sig.points,
          evidence: sig.evidence || sig.label,
        });
      }
    }

    const countBars: SignalCountBar[] = [
      { label: 'Critical', count: tiers.CRITICAL, detail: 'Risk score 80+' },
      { label: 'High', count: tiers.HIGH, detail: 'Risk score 60–79' },
      { label: 'Watch', count: tiers.WATCH, detail: 'Watch tier candidates' },
      { label: 'Low', count: tiers.LOW, detail: 'Unresolved or low-signal' },
      { label: 'Live IP', count: liveIpCount, detail: 'Candidates resolving an A record' },
      { label: 'TLS', count: tlsCount, detail: 'Issued leaf certificates observed' },
      { label: 'MX', count: mxCount, detail: 'Mail exchange records configured' },
      { label: '≤30d', count: freshRegCount, detail: 'Recently registered domains' },
    ];

    const elevatedFindings = allFindings.filter((f) => f.score >= 60);

    // Aggregated ranked lists (all real data, no fabricated rows)
    const topCandidates = [...filteredFindings]
      .sort((a, b) => b.score - a.score)
      .slice(0, 6);

    const topProviders = [...infraRows]
      .sort((a, b) => b.domains.length - a.domains.length)
      .slice(0, 6);

    const signalAggMap = new Map<string, { label: string; total: number; count: number }>();
    for (const f of filteredFindings) {
      for (const sig of f.signals) {
        const ex = signalAggMap.get(sig.label);
        if (ex) {
          ex.total += sig.points;
          ex.count += 1;
        } else {
          signalAggMap.set(sig.label, { label: sig.label, total: sig.points, count: 1 });
        }
      }
    }
    const topSignals = Array.from(signalAggMap.values())
      .sort((a, b) => b.total - a.total)
      .slice(0, 8);

    const completedLabel = results.completed_at
      ? new Date(results.completed_at).toLocaleString(undefined, {
          month: 'short',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
        })
      : 'Completed';

    return {
      allFindings,
      filteredFindings,
      activeFinding,
      provenanceLabel,
      curveData,
      countBars,
      infraRows,
      signalRows,
      elevatedFindings,
      liveIpCount,
      totalSignalsCount,
      peakScore,
      completedLabel,
      tiers,
      tiersTotal,
      topCandidates,
      topProviders,
      topSignals,
    };
  }, [results, selectedDomain, searchQuery, tierFilter]);

  const activePoint =
    model.curveData.find((p) => p.domain === model.activeFinding?.domain) ?? null;

  const sortedFindings = useMemo(() => {
    const arr = [...model.filteredFindings];
    arr.sort((a, b) => {
      let cmp = 0;
      if (sortKey === 'domain') {
        cmp = a.domain.localeCompare(b.domain);
      } else if (sortKey === 'score') {
        cmp = a.score - b.score;
      } else {
        const av = a.facts?.created_days_ago ?? Number.POSITIVE_INFINITY;
        const bv = b.facts?.created_days_ago ?? Number.POSITIVE_INFINITY;
        cmp = av - bv;
      }
      return sortDir === 'desc' ? -cmp : cmp;
    });
    return arr;
  }, [model.filteredFindings, sortKey, sortDir]);

  const totalPages = Math.max(1, Math.ceil(sortedFindings.length / PAGE_SIZE));
  const safePageIndex = Math.min(pageIndex, totalPages - 1);
  const startIdx = safePageIndex * PAGE_SIZE;
  const paginatedFindings = sortedFindings.slice(startIdx, startIdx + PAGE_SIZE);

  const panelTitle =
    panelMode === 'curve'
      ? 'Risk Score Curve'
      : panelMode === 'counts'
        ? 'Signal Counts'
        : activeSection === 'infrastructure'
          ? 'Infrastructure'
          : activeSection === 'findings'
            ? 'Observed Signals'
            : activeSection === 'subdomains'
              ? 'Subdomains'
              : 'Scanned Candidates';

  const handleSort = useCallback(
    (key: SortKey) => {
      setSortKey((prev) => {
        if (prev === key) {
          setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'));
          return prev;
        }
        setSortDir(key === 'domain' ? 'asc' : 'desc');
        return key;
      });
    },
    []
  );

  const handleExit = () => {
    if (onExitScan) {
      onExitScan();
    } else {
      onReturnToMap();
    }
  };

  const handleMapTransition = () => {
    if (reducedMotion) {
      onReturnToMap();
      return;
    }
    setIsTransitioning(true);
    if (transitionTimerRef.current !== null) {
      window.clearTimeout(transitionTimerRef.current);
    }
    transitionTimerRef.current = window.setTimeout(() => {
      transitionTimerRef.current = null;
      onReturnToMap();
    }, 200);
  };

  const gotoSubdomains = (domain: string) => {
    onSelectDomain(domain);
    setActiveSection('subdomains');
    setPanelMode('table');
  };

  const liveHostsPct =
    model.allFindings.length > 0
      ? Math.round((model.liveIpCount / model.allFindings.length) * 100)
      : 0;
  const avgSignals =
    model.allFindings.length > 0
      ? (model.totalSignalsCount / model.allFindings.length).toFixed(1)
      : '0';

  const peakTierLabel = useMemo(() => {
    if (model.allFindings.length === 0) return '—';
    const rank: Record<Tier, number> = { CRITICAL: 0, HIGH: 1, WATCH: 2, LOW: 3 };
    let best: Tier = 'LOW';
    for (const f of model.allFindings) {
      if (rank[f.tier] < rank[best]) best = f.tier;
    }
    return formatTierText(best);
  }, [model.allFindings]);

  return (
    <section
      ref={shellRef}
      className={`s2-shell${sidebarCollapsed ? ' is-sidebar-collapsed' : ''}${
        isTransitioning ? ' is-transitioning-out' : ''
      }`}
      aria-label={`Scan analytics for ${brand}`}
    >
      {/* SIDEBAR */}
      <aside className="s2-sidebar" aria-label="Analytics navigation">
        <button
          type="button"
          className="s2-brand"
          onClick={() => {
            setActiveSection('overview');
            setPanelMode('table');
          }}
        >
          <span className="s2-brand-icon">
            <Shield size={20} aria-hidden="true" />
          </span>
          <span className="s2-brand-text">PROTEUS</span>
        </button>

        <ul className="s2-side-menu s2-side-menu-top">
          <li className={activeSection === 'overview' ? 'is-active' : ''}>
            <button
              type="button"
              onClick={() => {
                setActiveSection('overview');
                setPanelMode('table');
              }}
            >
              <span className="s2-side-icon">
                <LayoutDashboard size={17} aria-hidden="true" />
              </span>
              <span className="s2-side-text">Overview</span>
            </button>
          </li>
          <li className={activeSection === 'subdomains' ? 'is-active' : ''}>
            <button type="button" onClick={() => setActiveSection('subdomains')}>
              <span className="s2-side-icon">
                <Globe size={17} aria-hidden="true" />
              </span>
              <span className="s2-side-text">Subdomains</span>
            </button>
          </li>
          <li className={activeSection === 'infrastructure' ? 'is-active' : ''}>
            <button type="button" onClick={() => setActiveSection('infrastructure')}>
              <span className="s2-side-icon">
                <Server size={17} aria-hidden="true" />
              </span>
              <span className="s2-side-text">Infrastructure</span>
            </button>
          </li>
          <li className={activeSection === 'findings' ? 'is-active' : ''}>
            <button type="button" onClick={() => setActiveSection('findings')}>
              <span className="s2-side-icon">
                <Activity size={17} aria-hidden="true" />
              </span>
              <span className="s2-side-text">Findings</span>
            </button>
          </li>
          <li>
            <button
              type="button"
              className="s2-side-map-btn"
              onClick={handleMapTransition}
              disabled={isTransitioning}
            >
              <span className="s2-side-icon">
                <Share2 size={17} aria-hidden="true" />
              </span>
              <span className="s2-side-text">Map</span>
            </button>
          </li>
        </ul>

        <ul className="s2-side-menu s2-side-menu-bottom">
          <li>
            <button
              type="button"
              onClick={() => setSidebarCollapsed((c) => !c)}
              aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              <span className="s2-side-icon">
                {sidebarCollapsed ? (
                  <PanelLeftOpen size={17} aria-hidden="true" />
                ) : (
                  <PanelLeftClose size={17} aria-hidden="true" />
                )}
              </span>
              <span className="s2-side-text">Collapse</span>
            </button>
          </li>
          <li>
            <button type="button" className="s2-exit-link" onClick={handleExit}>
              <span className="s2-side-icon">
                <LogOut size={17} aria-hidden="true" />
              </span>
              <span className="s2-side-text">Exit</span>
            </button>
          </li>
        </ul>
      </aside>

      {/* CONTENT */}
      <div className="s2-content">
        {/* NAVBAR */}
        <nav className="s2-navbar" aria-label="Analytics toolbar">
          <button
            type="button"
            className="s2-menu-btn"
            aria-label="Toggle sidebar"
            aria-expanded={!sidebarCollapsed}
            onClick={() => setSidebarCollapsed((c) => !c)}
          >
            <Menu size={19} aria-hidden="true" />
          </button>

          <button
            type="button"
            className="s2-nav-target"
            onClick={() => {
              setActiveSection('overview');
              setSearchQuery('');
            }}
            title="Target domain"
          >
            <span className="s2-nav-target-label">Domain:</span>
            <span className="s2-nav-target-value">{brand}</span>
          </button>

          <form
            className={`s2-search-form${mobileSearchOpen ? ' is-open' : ''}`}
            onSubmit={(e) => {
              e.preventDefault();
              if (typeof window !== 'undefined' && window.innerWidth < 768) {
                setMobileSearchOpen((v) => !v);
              }
            }}
          >
            <div className="s2-form-input">
              <input
                type="search"
                aria-label="Filter domains, IPs, or ASNs"
                placeholder="Search domains, IP, ASN…"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              <button
                type="submit"
                className="s2-search-btn"
                aria-label={searchQuery ? 'Clear search' : 'Search'}
                onClick={() => {
                  if (searchQuery) setSearchQuery('');
                }}
              >
                {searchQuery || mobileSearchOpen ? (
                  <X size={15} aria-hidden="true" />
                ) : (
                  <Search size={15} aria-hidden="true" />
                )}
              </button>
            </div>
          </form>

          <div className="s2-nav-actions">
            <div className="s2-notif-wrap" ref={notifWrapRef}>
              <button
                type="button"
                className="s2-notif-btn"
                aria-label="Elevated findings"
                aria-expanded={notifOpen}
                onClick={() => setNotifOpen((o) => !o)}
              >
                <Bell size={18} aria-hidden="true" />
                <span className="s2-notif-num">{model.elevatedFindings.length}</span>
              </button>

              {notifOpen && (
                <div className="s2-notif-menu" role="menu">
                  <ul>
                    {model.elevatedFindings.length === 0 ? (
                      <li className="s2-notif-empty">No elevated candidates</li>
                    ) : (
                      model.elevatedFindings.map((f) => (
                        <li key={f.domain}>
                          <button
                            type="button"
                            className="s2-notif-item-btn"
                            onClick={() => {
                              gotoSubdomains(f.domain);
                              setNotifOpen(false);
                            }}
                          >
                            <span className="s2-notif-domain">{f.domain}</span>
                            <span className="s2-notif-score">{f.score}</span>
                          </button>
                        </li>
                      ))
                    )}
                  </ul>
                </div>
              )}
            </div>

            <button
              type="button"
              className="s2-nav-action-btn"
              onClick={handleMapTransition}
              disabled={isTransitioning}
            >
              <Share2 size={14} aria-hidden="true" />
              <span>Map</span>
            </button>

            <button type="button" className="s2-nav-action-btn" onClick={handleExit}>
              <LogOut size={14} aria-hidden="true" />
              <span>Exit</span>
            </button>
          </div>
        </nav>

        {/* MAIN */}
        <main className="s2-main">
          {/* KPI SUMMARY ROW */}
          <ul className="s2-box-info" aria-label="Scan summary counts">
            <li>
              <span className="s2-box-icon" aria-hidden="true">
                <Globe size={24} />
              </span>
              <span className="s2-box-text">
                <h3>{model.allFindings.length}</h3>
                <p>Candidates</p>
                <span className="s2-box-sub">
                  {model.elevatedFindings.length} elevated
                </span>
              </span>
            </li>
            <li>
              <span className="s2-box-icon" aria-hidden="true">
                <Server size={24} />
              </span>
              <span className="s2-box-text">
                <h3>{model.liveIpCount}</h3>
                <p>Live Hosts</p>
                <span className="s2-box-sub">{liveHostsPct}% resolving</span>
              </span>
            </li>
            <li>
              <span className="s2-box-icon" aria-hidden="true">
                <Activity size={24} />
              </span>
              <span className="s2-box-text">
                <h3>{model.totalSignalsCount}</h3>
                <p>Signals</p>
                <span className="s2-box-sub">{avgSignals} avg / candidate</span>
              </span>
            </li>
            <li>
              <span className="s2-box-icon" aria-hidden="true">
                <ShieldCheck size={24} />
              </span>
              <span className="s2-box-text">
                <h3>{model.allFindings.length > 0 ? model.peakScore : '—'}</h3>
                <p>Peak Score</p>
                <span className="s2-box-sub">{peakTierLabel}</span>
              </span>
            </li>
          </ul>

          {/* TIER DISTRIBUTION STRIP */}
          {model.tiersTotal > 0 && (
            <div
              className="s2-tier-strip"
              role="img"
              aria-label="Tier distribution across scanned candidates"
            >
              {(['CRITICAL', 'HIGH', 'WATCH', 'LOW'] as Tier[]).map((t) => {
                const count = model.tiers[t];
                if (count === 0) return null;
                return (
                  <span
                    key={t}
                    className={`s2-tier-seg is-${t.toLowerCase()}`}
                    style={{ flex: count }}
                    title={`${formatTierText(t)}: ${count}`}
                  />
                );
              })}
            </div>
          )}

          {/* OVERVIEW: charts + ranked breakdowns */}
          {activeSection === 'overview' && (
            <>
              <div className="s2-charts-row" key="charts">
                <div className="s2-panel-primary s2-chart-panel">
                  <div className="s2-panel-head">
                    <h3>Risk Score Curve</h3>
                    <span className="s2-panel-sub">
                      {model.curveData.length} candidates · click a point to inspect
                    </span>
                  </div>
                  {model.curveData.length === 0 ? (
                    <div className="s2-empty-state">No candidates match the current filter</div>
                  ) : (
                    <div className="s2-chart-wrap">
                      <ResponsiveContainer width="100%" height={340}>
                        <AreaChart
                          data={model.curveData}
                          margin={{ top: 18, right: 20, left: 0, bottom: 16 }}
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
                            <linearGradient id="s2CyanArea" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="0%" stopColor="#38BDF8" stopOpacity={0.32} />
                              <stop offset="85%" stopColor="#38BDF8" stopOpacity={0.03} />
                              <stop offset="100%" stopColor="#38BDF8" stopOpacity={0} />
                            </linearGradient>
                          </defs>
                          <CartesianGrid
                            stroke="rgba(148, 163, 184, 0.1)"
                            strokeDasharray="3 3"
                            vertical={false}
                          />
                          <XAxis
                            dataKey="shortDomain"
                            tick={{
                              fill: '#94A3B8',
                              fontSize: 11,
                              fontFamily: 'JetBrains Mono, monospace',
                            }}
                            axisLine={{ stroke: 'rgba(148, 163, 184, 0.16)' }}
                            tickLine={false}
                            interval={0}
                            angle={-18}
                            textAnchor="end"
                            height={52}
                          />
                          <YAxis
                            domain={[0, 100]}
                            ticks={[0, 25, 50, 75, 100]}
                            width={38}
                            tick={{
                              fill: '#94A3B8',
                              fontSize: 11,
                              fontFamily: 'JetBrains Mono, monospace',
                            }}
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
                            strokeWidth={2.25}
                            fill="url(#s2CyanArea)"
                            dot={{
                              r: 4,
                              fill: '#38BDF8',
                              stroke: '#090B0E',
                              strokeWidth: 1.5,
                            }}
                            activeDot={{
                              r: 6,
                              fill: '#BAE6FD',
                              stroke: '#38BDF8',
                              strokeWidth: 2,
                            }}
                            isAnimationActive={chartAnimation}
                            animationDuration={320}
                          />
                          {activePoint && (
                            <ReferenceDot
                              x={activePoint.shortDomain}
                              y={activePoint.score}
                              r={6}
                              fill="#BAE6FD"
                              stroke="#38BDF8"
                              strokeWidth={2}
                            />
                          )}
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>

                <div className="s2-panel-primary s2-chart-panel">
                  <div className="s2-panel-head">
                    <h3>Signal Counts</h3>
                    <span className="s2-panel-sub">Real DTO counts · no synthetic values</span>
                  </div>
                  <div className="s2-chart-wrap">
                    <ResponsiveContainer width="100%" height={340}>
                      <BarChart
                        data={model.countBars}
                        margin={{ top: 18, right: 20, left: 0, bottom: 16 }}
                      >
                        <CartesianGrid
                          stroke="rgba(148, 163, 184, 0.1)"
                          strokeDasharray="3 3"
                          vertical={false}
                        />
                        <XAxis
                          dataKey="label"
                          tick={{
                            fill: '#94A3B8',
                            fontSize: 11.5,
                            fontFamily: 'Manrope, sans-serif',
                          }}
                          axisLine={{ stroke: 'rgba(148, 163, 184, 0.16)' }}
                          tickLine={false}
                        />
                        <YAxis
                          allowDecimals={false}
                          width={38}
                          tick={{
                            fill: '#94A3B8',
                            fontSize: 11,
                            fontFamily: 'JetBrains Mono, monospace',
                          }}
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
                          radius={[4, 4, 0, 0]}
                          maxBarSize={40}
                          isAnimationActive={chartAnimation}
                          animationDuration={280}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              <div className="s2-ranked-row" key="ranked">
                <div className="s2-panel-primary">
                  <div className="s2-panel-head">
                    <h3>Top Candidates by Score</h3>
                    <span className="s2-panel-sub">
                      {model.topCandidates.length} / {model.filteredFindings.length}
                    </span>
                  </div>
                  <RankedList
                    rows={model.topCandidates.map((f) => ({
                      key: f.domain,
                      label: f.domain,
                      sublabel: formatTierText(f.tier),
                      value: f.score,
                      onClick: () => gotoSubdomains(f.domain),
                    }))}
                    emptyText="No candidates match the current filter"
                  />
                </div>

                <div className="s2-panel-primary">
                  <div className="s2-panel-head">
                    <h3>Top Signals by Weight</h3>
                    <span className="s2-panel-sub">Aggregated signal points</span>
                  </div>
                  <RankedList
                    rows={model.topSignals.map((s) => ({
                      key: s.label,
                      label: s.label,
                      sublabel: `${s.count} hit${s.count === 1 ? '' : 's'}`,
                      value: s.total,
                    }))}
                    emptyText="No risk signals recorded"
                  />
                </div>
              </div>
            </>
          )}

          {/* INFRASTRUCTURE: table + top providers */}
          {activeSection === 'infrastructure' && (
            <div className="s2-table-data" key="infrastructure">
              <div className="s2-panel-primary">
                <div className="s2-panel-head">
                  <h3>{panelTitle}</h3>
                  <span className="s2-panel-sub">
                    {model.infraRows.length} grouped network{model.infraRows.length === 1 ? '' : 's'}
                  </span>
                </div>
                <div className="s2-table-scroll">
                  {model.infraRows.length === 0 ? (
                    <div className="s2-empty-state">No resolved infrastructure recorded</div>
                  ) : (
                    <table className="s2-table">
                      <thead>
                        <tr>
                          <th>IP</th>
                          <th>ASN / Operator</th>
                          <th>TLS / Registrar</th>
                          <th>Hosts</th>
                        </tr>
                      </thead>
                      <tbody>
                        {model.infraRows.map((row) => {
                          const isSelected = row.domains.includes(
                            model.activeFinding?.domain ?? ''
                          );
                          return (
                            <tr
                              key={row.key}
                              className={isSelected ? 'is-selected' : ''}
                              onClick={() => {
                                if (row.domains[0]) onSelectDomain(row.domains[0]);
                              }}
                            >
                              <td className="s2-mono-cell">{row.ip}</td>
                              <td>
                                <div className="s2-cell-stack">
                                  <span className="s2-mono-cell">
                                    {row.asn}
                                    {row.country !== '—' ? ` · ${row.country}` : ''}
                                  </span>
                                  <span className="s2-sub-cell">{row.org}</span>
                                </div>
                              </td>
                              <td>
                                <div className="s2-cell-stack">
                                  <span>{row.tls}</span>
                                  <span className="s2-sub-cell">{row.registrar}</span>
                                </div>
                              </td>
                              <td className="s2-mono-cell">{row.domains.length}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
              <aside className="s2-panel-secondary" aria-label="Top infrastructure providers">
                <div className="s2-panel-head">
                  <h3>Top Providers</h3>
                  <span className="s2-panel-sub">By host count</span>
                </div>
                <RankedList
                  rows={model.topProviders.map((p) => ({
                    key: p.key,
                    label: p.org,
                    sublabel: p.country !== '—' ? p.country : p.asn,
                    value: p.domains.length,
                    onClick: p.domains[0] ? () => gotoSubdomains(p.domains[0]) : undefined,
                  }))}
                  emptyText="No resolved infrastructure recorded"
                />
              </aside>
            </div>
          )}

          {/* FINDINGS: table + top signal categories */}
          {activeSection === 'findings' && (
            <div className="s2-table-data" key="findings">
              <div className="s2-panel-primary">
                <div className="s2-panel-head">
                  <h3>{panelTitle}</h3>
                  <span className="s2-panel-sub">
                    {model.signalRows.length} observation{model.signalRows.length === 1 ? '' : 's'}
                  </span>
                </div>
                <div className="s2-table-scroll">
                  {model.signalRows.length === 0 ? (
                    <div className="s2-empty-state">No risk signals recorded</div>
                  ) : (
                    <table className="s2-table">
                      <thead>
                        <tr>
                          <th>Domain</th>
                          <th>Signal</th>
                          <th>Source</th>
                          <th>Weight</th>
                        </tr>
                      </thead>
                      <tbody>
                        {model.signalRows.map((row) => {
                          const isSelected = model.activeFinding?.domain === row.domain;
                          return (
                            <tr
                              key={row.id}
                              className={isSelected ? 'is-selected' : ''}
                              onClick={() => onSelectDomain(row.domain)}
                            >
                              <td className="s2-mono-cell">
                                <Stage2DiffDomain brand={brand} domain={row.domain} />
                              </td>
                              <td>{row.label}</td>
                              <td className="s2-mono-cell s2-sub-cell">{row.provenance}</td>
                              <td className="s2-mono-cell">+{row.points}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
              <aside className="s2-panel-secondary" aria-label="Top signal categories">
                <div className="s2-panel-head">
                  <h3>Top Signal Categories</h3>
                  <span className="s2-panel-sub">By accumulated weight</span>
                </div>
                <RankedList
                  rows={model.topSignals.map((s) => ({
                    key: s.label,
                    label: s.label,
                    sublabel: `${s.count} hit${s.count === 1 ? '' : 's'}`,
                    value: s.total,
                  }))}
                  emptyText="No risk signals recorded"
                />
              </aside>
            </div>
          )}

          {/* SUBDOMAINS: paginated + sortable table + inspector */}
          {activeSection === 'subdomains' && (
            <div className="s2-table-data" key="subdomains">
              <div className="s2-panel-primary">
                <div className="s2-panel-head">
                  <h3>{panelTitle}</h3>
                  <div className="s2-panel-controls" role="group" aria-label="Primary view mode">
                    <button
                      type="button"
                      className={`s2-mode-btn${panelMode === 'table' ? ' is-active' : ''}`}
                      aria-pressed={panelMode === 'table'}
                      onClick={() => setPanelMode('table')}
                    >
                      <Table2 size={13} aria-hidden="true" />
                      <span>Table</span>
                    </button>
                    <button
                      type="button"
                      className={`s2-mode-btn${panelMode === 'curve' ? ' is-active' : ''}`}
                      aria-pressed={panelMode === 'curve'}
                      onClick={() => setPanelMode('curve')}
                    >
                      <Activity size={13} aria-hidden="true" />
                      <span>Risk Curve</span>
                    </button>
                    <button
                      type="button"
                      className={`s2-mode-btn${panelMode === 'counts' ? ' is-active' : ''}`}
                      aria-pressed={panelMode === 'counts'}
                      onClick={() => setPanelMode('counts')}
                    >
                      <BarChart3 size={13} aria-hidden="true" />
                      <span>Signal Counts</span>
                    </button>
                  </div>
                </div>

                <div className="s2-tier-filter" role="group" aria-label="Filter by tier">
                  {(['ALL', 'CRITICAL', 'HIGH', 'WATCH', 'LOW'] as const).map((t) => (
                    <button
                      key={t}
                      type="button"
                      className={`s2-tier-chip${tierFilter === t ? ' is-active' : ''}`}
                      aria-pressed={tierFilter === t}
                      onClick={() => setTierFilter(t)}
                    >
                      {t}
                    </button>
                  ))}
                </div>

                {panelMode === 'curve' ? (
                  model.curveData.length === 0 ? (
                    <div className="s2-empty-state">No candidates match the current filter</div>
                  ) : (
                    <div className="s2-chart-wrap">
                      <ResponsiveContainer width="100%" height={340}>
                        <AreaChart
                          data={model.curveData}
                          margin={{ top: 18, right: 20, left: 0, bottom: 16 }}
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
                            <linearGradient id="s2CyanAreaSub" x1="0" y1="0" x2="0" y2="1">
                              <stop offset="0%" stopColor="#38BDF8" stopOpacity={0.32} />
                              <stop offset="85%" stopColor="#38BDF8" stopOpacity={0.03} />
                              <stop offset="100%" stopColor="#38BDF8" stopOpacity={0} />
                            </linearGradient>
                          </defs>
                          <CartesianGrid
                            stroke="rgba(148, 163, 184, 0.1)"
                            strokeDasharray="3 3"
                            vertical={false}
                          />
                          <XAxis
                            dataKey="shortDomain"
                            tick={{
                              fill: '#94A3B8',
                              fontSize: 11,
                              fontFamily: 'JetBrains Mono, monospace',
                            }}
                            axisLine={{ stroke: 'rgba(148, 163, 184, 0.16)' }}
                            tickLine={false}
                            interval={0}
                            angle={-18}
                            textAnchor="end"
                            height={52}
                          />
                          <YAxis
                            domain={[0, 100]}
                            ticks={[0, 25, 50, 75, 100]}
                            width={38}
                            tick={{
                              fill: '#94A3B8',
                              fontSize: 11,
                              fontFamily: 'JetBrains Mono, monospace',
                            }}
                            axisLine={false}
                            tickLine={false}
                          />
                          <Tooltip content={<RiskCurveTooltip />} />
                          <Area
                            type="monotone"
                            dataKey="score"
                            stroke="#38BDF8"
                            strokeWidth={2.25}
                            fill="url(#s2CyanAreaSub)"
                            dot={{
                              r: 4,
                              fill: '#38BDF8',
                              stroke: '#090B0E',
                              strokeWidth: 1.5,
                            }}
                            activeDot={{
                              r: 6,
                              fill: '#BAE6FD',
                              stroke: '#38BDF8',
                              strokeWidth: 2,
                            }}
                            isAnimationActive={chartAnimation}
                            animationDuration={320}
                          />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  )
                ) : panelMode === 'counts' ? (
                  <div className="s2-chart-wrap">
                    <ResponsiveContainer width="100%" height={340}>
                      <BarChart
                        data={model.countBars}
                        margin={{ top: 18, right: 20, left: 0, bottom: 16 }}
                      >
                        <CartesianGrid
                          stroke="rgba(148, 163, 184, 0.1)"
                          strokeDasharray="3 3"
                          vertical={false}
                        />
                        <XAxis
                          dataKey="label"
                          tick={{
                            fill: '#94A3B8',
                            fontSize: 11.5,
                            fontFamily: 'Manrope, sans-serif',
                          }}
                          axisLine={{ stroke: 'rgba(148, 163, 184, 0.16)' }}
                          tickLine={false}
                        />
                        <YAxis
                          allowDecimals={false}
                          width={38}
                          tick={{
                            fill: '#94A3B8',
                            fontSize: 11,
                            fontFamily: 'JetBrains Mono, monospace',
                          }}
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
                          radius={[4, 4, 0, 0]}
                          maxBarSize={40}
                          isAnimationActive={chartAnimation}
                          animationDuration={280}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                ) : (
                  <>
                    <div className="s2-table-scroll">
                      {sortedFindings.length === 0 ? (
                        <div className="s2-empty-state">No subdomains found</div>
                      ) : (
                        <table className="s2-table">
                          <thead>
                            <tr>
                              <th
                                className={sortKey === 'domain' ? 'is-sorted' : ''}
                                onClick={() => handleSort('domain')}
                                role="columnheader"
                                aria-sort={
                                  sortKey === 'domain'
                                    ? sortDir === 'desc'
                                      ? 'descending'
                                      : 'ascending'
                                    : 'none'
                                }
                                style={{ cursor: 'pointer' }}
                              >
                                Domain
                                {sortKey === 'domain' && (
                                  <span className="s2-sort-indicator">
                                    {sortDir === 'desc' ? '↓' : '↑'}
                                  </span>
                                )}
                              </th>
                              <th>IP / ASN</th>
                              <th
                                className={sortKey === 'age' ? 'is-sorted' : ''}
                                onClick={() => handleSort('age')}
                                role="columnheader"
                                aria-sort={
                                  sortKey === 'age'
                                    ? sortDir === 'desc'
                                      ? 'descending'
                                      : 'ascending'
                                    : 'none'
                                }
                                style={{ cursor: 'pointer' }}
                              >
                                RDAP Age
                                {sortKey === 'age' && (
                                  <span className="s2-sort-indicator">
                                    {sortDir === 'desc' ? '↓' : '↑'}
                                  </span>
                                )}
                              </th>
                              <th
                                className={sortKey === 'score' ? 'is-sorted' : ''}
                                onClick={() => handleSort('score')}
                                role="columnheader"
                                aria-sort={
                                  sortKey === 'score'
                                    ? sortDir === 'desc'
                                      ? 'descending'
                                      : 'ascending'
                                    : 'none'
                                }
                                style={{ cursor: 'pointer' }}
                              >
                                Score
                                {sortKey === 'score' && (
                                  <span className="s2-sort-indicator">
                                    {sortDir === 'desc' ? '↓' : '↑'}
                                  </span>
                                )}
                              </th>
                              <th>Tier</th>
                            </tr>
                          </thead>
                          <tbody>
                            {paginatedFindings.map((f) => {
                              const isSelected = model.activeFinding?.domain === f.domain;
                              const ip = f.facts?.a_records?.[0] ?? 'NXDOMAIN';
                              const asn = f.facts?.asn ?? '';
                              const age =
                                typeof f.facts?.created_days_ago === 'number'
                                  ? `${f.facts.created_days_ago}d`
                                  : '—';
                              return (
                                <tr
                                  key={f.domain}
                                  className={isSelected ? 'is-selected' : ''}
                                  onClick={() => onSelectDomain(f.domain)}
                                >
                                  <td className="s2-mono-cell">
                                    <Stage2DiffDomain brand={brand} domain={f.domain} />
                                  </td>
                                  <td>
                                    <div className="s2-cell-stack">
                                      <span className="s2-mono-cell">{ip}</span>
                                      {asn && <span className="s2-sub-cell">{asn}</span>}
                                    </div>
                                  </td>
                                  <td className="s2-mono-cell">{age}</td>
                                  <td className="s2-mono-cell">{f.score}</td>
                                  <td>
                                    <span
                                      className={`s2-tier-pill${
                                        f.tier === 'CRITICAL' || f.tier === 'HIGH'
                                          ? ' is-elevated'
                                          : ''
                                      }`}
                                    >
                                      {formatTierText(f.tier)}
                                    </span>
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      )}
                    </div>

                    {sortedFindings.length > 0 && (
                      <div className="s2-pagination" aria-label="Pagination">
                        <span className="s2-pagination-info">
                          Showing {startIdx + 1}–
                          {Math.min(startIdx + PAGE_SIZE, sortedFindings.length)} of{' '}
                          {sortedFindings.length}
                        </span>
                        <div className="s2-pagination-controls">
                          <button
                            type="button"
                            onClick={() => setPageIndex((p) => Math.max(0, p - 1))}
                            disabled={safePageIndex === 0}
                          >
                            Prev
                          </button>
                          <span className="s2-pagination-page">
                            Page {safePageIndex + 1} / {totalPages}
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              setPageIndex((p) => Math.min(totalPages - 1, p + 1))
                            }
                            disabled={safePageIndex >= totalPages - 1}
                          >
                            Next
                          </button>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>

              <aside className="s2-panel-secondary" aria-label="Selected candidate details">
                <div className="s2-panel-head">
                  <h3 className="s2-selected-title">
                    {model.activeFinding ? model.activeFinding.domain : 'Signals'}
                  </h3>
                  <InfoTip
                    label="Candidate inspection"
                    detail={`${model.provenanceLabel} · Pass ${results.scan_pass} · ${model.completedLabel}`}
                  />
                </div>

                {!model.activeFinding ? (
                  <div className="s2-empty-state">Select a candidate to inspect signals</div>
                ) : (
                  <ul className="s2-todo-list">
                    <li className="is-observed">
                      <div className="s2-todo-copy">
                        <span className="s2-todo-k">Vector</span>
                        <span className="s2-todo-v">
                          {model.activeFinding.mutation_type} ·{' '}
                          {model.activeFinding.similarity_pct}%
                        </span>
                      </div>
                      <span className="s2-todo-metric">{model.activeFinding.score}</span>
                    </li>

                    <li
                      className={
                        model.activeFinding.facts?.a_records?.[0]
                          ? 'is-observed'
                          : 'is-passive'
                      }
                    >
                      <div className="s2-todo-copy">
                        <span className="s2-todo-k">Network</span>
                        <span className="s2-todo-v">
                          {model.activeFinding.facts?.a_records?.[0] || 'NXDOMAIN'}
                          {model.activeFinding.facts?.asn
                            ? ` · ${model.activeFinding.facts.asn}`
                            : ''}
                        </span>
                      </div>
                      <InfoTip
                        label="Network details"
                        detail={
                          model.activeFinding.facts?.asn_org
                            ? `${model.activeFinding.facts.asn_org} (${model.activeFinding.facts.country || 'Unknown'})`
                            : 'No active A record resolved'
                        }
                      />
                    </li>

                    <li
                      className={
                        model.activeFinding.facts?.tls_issuer ? 'is-observed' : 'is-passive'
                      }
                    >
                      <div className="s2-todo-copy">
                        <span className="s2-todo-k">TLS &amp; Mail</span>
                        <span className="s2-todo-v">
                          {model.activeFinding.facts?.tls_issuer || 'No TLS'} ·{' '}
                          {model.activeFinding.facts?.mx_records?.length
                            ? `${model.activeFinding.facts.mx_records.length} MX`
                            : 'No MX'}
                        </span>
                      </div>
                      <InfoTip
                        label="Certificate and mail details"
                        detail={
                          model.activeFinding.facts?.tls_fingerprint
                            ? `SHA-256: ${model.activeFinding.facts.tls_fingerprint}`
                            : 'No certificate fingerprint recorded'
                        }
                      />
                    </li>

                    {model.activeFinding.signals.map((sig) => (
                      <li key={sig.key} className="is-observed">
                        <div className="s2-todo-copy">
                          <span className="s2-todo-k">
                            {(sig.provenance || 'signal').toUpperCase()}
                          </span>
                          <span className="s2-todo-v">{sig.label}</span>
                        </div>
                        <div className="s2-todo-right">
                          <span className="s2-todo-metric">+{sig.points}</span>
                          <InfoTip
                            label={`Signal ${sig.label}`}
                            detail={sig.evidence || sig.label}
                          />
                        </div>
                      </li>
                    ))}

                    <li className="is-passive">
                      <div className="s2-todo-copy">
                        <span className="s2-todo-k">Provenance</span>
                        <span className="s2-todo-v">
                          {model.provenanceLabel} · Pass {results.scan_pass}
                        </span>
                      </div>
                      <span className="s2-todo-metric">{model.completedLabel}</span>
                    </li>
                  </ul>
                )}
              </aside>
            </div>
          )}
        </main>
      </div>
    </section>
  );
}