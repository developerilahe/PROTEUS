import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react';
import {
  ArrowLeft,
  BarChart3,
  Check,
  Database,
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  Layers,
  Mail,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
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
import {
  auditMailDomain,
  type MailAudit,
  type MailFinding,
} from '../api/mailShield.ts';
import { computeDomainCharDiff } from '../proteus/domainConstellationScene.ts';
import type {
  FindingDto,
  GeoPointDto,
  ScanResultsDto,
  SignalDto,
  Tier,
} from '../types/proteus-api.ts';
import {
  formatPrimaryTier,
  formatStatusLabel,
  getPrimaryIp,
  primaryTier,
  triggerUrlDownload,
} from './workbench/shared.tsx';

function normalizeTierValue(raw: string): Tier {
  const v = raw.toUpperCase();
  if (v === 'CRITICAL' || v === 'HIGH' || v === 'WATCH' || v === 'LOW') {
    return v;
  }
  return 'LOW';
}

export type AnalyticsTabId =
  | 'overview'
  | 'scoring'
  | 'infrastructure'
  | 'mail'
  | 'proof'
  | 'export';

interface Stage2AnalyticsViewProps {
  brand: string;
  results: ScanResultsDto;
  selectedDomain: string;
  onSelectDomain: (domain: string) => void;
  onReturnToTopology?: () => void;
  onReturnToMap?: () => void;
  onExport?: (format: 'csv' | 'json' | 'txt') => void;
  onExportAll?: () => void;
  onMailAuditsChange?: (audits: Record<string, MailAudit>) => void;
  fallbackNote?: string;
}

interface RiskSeriesPoint {
  domain: string;
  shortDomain: string;
  score: number;
  similarity: number;
  tier: Tier;
  tierLabel: string;
  mutationType: string;
  ip: string;
  asn: string;
  ageLabel: string;
}

interface CountMetricPoint {
  label: string;
  count: number;
  detail: string;
}

interface MutationMetricPoint {
  vector: string;
  shortVector: string;
  count: number;
  avgScore: number;
}

interface SignalWeightPoint {
  key: string;
  label: string;
  shortLabel: string;
  provenance: string;
  totalPoints: number;
  hits: number;
}

interface GeoMetricPoint {
  code: string;
  name: string;
  hosts: number;
  elevated: number;
}

interface AsnMetricPoint {
  asn: string;
  org: string;
  shortLabel: string;
  hosts: number;
}

interface MailPostureRow {
  domain: string;
  tier: Tier;
  tierLabel: string;
  score: number;
  hasFacts: boolean;
  mxRecords: string[];
  spf: string | null;
  dmarc: string | null;
  mailSignals: SignalDto[];
  hasMx: boolean;
  hasSpfSignal: boolean;
  hasActiveMailHost: boolean;
  mxWithoutDmarc: boolean;
  postureLabel: string;
}

const MAIL_CHECK_NAMES: Record<MailFinding['check_type'], string> = {
  mx: 'MX Routing',
  spf: 'SPF Policy',
  dmarc: 'DMARC',
  dkim: 'DKIM',
  mta_sts: 'MTA-STS',
  tls_rpt: 'TLS-RPT',
};

const MAIL_STATUS_LABELS: Record<MailFinding['status'], string> = {
  pass: 'Pass',
  warning: 'Warning',
  fail: 'Fail',
  unknown: 'Unknown',
  not_checked: 'Not checked',
};

const MAIL_SIGNAL_KEY_SET = new Set([
  'mx_without_dmarc',
  'mail_spf_active',
  'active_mail_host',
  'mail_host_mx',
  'active_tls_mx',
]);

function isMailSignal(sig: SignalDto): boolean {
  if (MAIL_SIGNAL_KEY_SET.has(sig.key)) return true;
  return /\b(mx|spf|dmarc|dkim|mta-sts|tls-rpt|mail|spoof)\b/i.test(
    `${sig.key} ${sig.label}`
  );
}

function csvCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

function downloadTextBlob(content: string, filename: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  triggerUrlDownload(url, filename);
  window.setTimeout(() => URL.revokeObjectURL(url), 1400);
}

function formatShortHost(domain: string, maxLen = 20): string {
  if (domain.length <= maxLen) return domain;
  return `${domain.slice(0, maxLen - 1)}…`;
}

function truncateLabel(text: string, maxLen = 26): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 1)}…`;
}

function normalizeMailTarget(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .split(/[/?#]/)[0]
    .split(':')[0]
    .replace(/\.+$/, '');
}

function matchesSearchQuery(f: FindingDto, queryLower: string): boolean {
  if (!queryLower) return true;
  const facts = f.facts;
  const haystacks = [
    f.domain,
    f.mutation_type,
    f.tier,
    formatPrimaryTier(f),
    f.status,
    f.candidate?.technique,
    f.candidate?.family,
    facts?.asn,
    facts?.asn_org,
    facts?.country,
    facts?.region,
    facts?.registrar,
    facts?.tls_issuer,
    facts?.spf,
    facts?.dmarc,
    ...(facts?.a_records ?? []),
    ...(facts?.mx_records ?? []),
    ...(facts?.ns_records ?? []),
    ...f.signals.flatMap((s) => [s.key, s.label, s.evidence, s.provenance]),
  ];
  return haystacks.some(
    (val) => typeof val === 'string' && val.toLowerCase().includes(queryLower)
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
        <span>Tier</span>
        <strong>{pt.tierLabel}</strong>
        <span>Vector</span>
        <strong>{pt.mutationType}</strong>
        <span>Primary IP</span>
        <strong>{pt.ip || 'NXDOMAIN'}</strong>
        <span>ASN</span>
        <strong>{pt.asn || 'Unresolved'}</strong>
        <span>RDAP Age</span>
        <strong>{pt.ageLabel}</strong>
      </div>
    </div>
  );
}

function CountBarTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: CountMetricPoint }>;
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

function MutationTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: MutationMetricPoint }>;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="stage2-chart-tooltip" role="status">
      <div className="stage2-tooltip-title">{pt.vector}</div>
      <div className="stage2-tooltip-grid">
        <span>Domains</span>
        <strong>{pt.count}</strong>
        <span>Avg Risk Score</span>
        <strong>{pt.avgScore} / 100</strong>
      </div>
    </div>
  );
}

function GeoTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: GeoMetricPoint }>;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="stage2-chart-tooltip" role="status">
      <div className="stage2-tooltip-title">
        {pt.code} · {pt.name}
      </div>
      <div className="stage2-tooltip-grid">
        <span>Mapped Hosts</span>
        <strong>{pt.hosts}</strong>
        <span>Elevated (Crit/High)</span>
        <strong>{pt.elevated}</strong>
      </div>
    </div>
  );
}

function AsnTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: AsnMetricPoint }>;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="stage2-chart-tooltip" role="status">
      <div className="stage2-tooltip-title">{pt.asn}</div>
      <div className="stage2-tooltip-grid">
        <span>Operator</span>
        <strong>{pt.org}</strong>
        <span>Hosts</span>
        <strong>{pt.hosts}</strong>
      </div>
    </div>
  );
}

function SignalTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ payload?: SignalWeightPoint }>;
}) {
  if (!active || !payload || payload.length === 0) return null;
  const pt = payload[0]?.payload;
  if (!pt) return null;

  return (
    <div className="stage2-chart-tooltip" role="status">
      <div className="stage2-tooltip-title">{pt.label}</div>
      <div className="stage2-tooltip-grid">
        <span>Cumulative Weight</span>
        <strong>+{pt.totalPoints} pts</strong>
        <span>Observed Hits</span>
        <strong>{pt.hits}</strong>
        <span>Provenance</span>
        <strong>{pt.provenance.toUpperCase()}</strong>
      </div>
    </div>
  );
}

function buildDossierTxt(
  brand: string,
  results: ScanResultsDto,
  findings: FindingDto[],
  geo: GeoPointDto[],
  mailAudits: Record<string, MailAudit>
): string {
  const div = '='.repeat(72);
  const sub = '-'.repeat(72);
  const lines: string[] = [
    div,
    'PROTEUS EVIDENCE & PROOF DOSSIER',
    div,
    `Target Brand:       ${brand}`,
    `Scan ID:            ${results.scan_id}`,
    `Completed At:       ${results.completed_at || 'N/A'}`,
    `Findings Included:  ${findings.length} of ${results.findings.length}`,
    `Permutations Total: ${results.generated}`,
    '',
    sub,
    `JURISDICTION COVERAGE (${geo.length} REGIONS)`,
    sub,
  ];

  if (geo.length === 0) {
    lines.push('No mapped geographic jurisdictions in current scope.');
  } else {
    for (const g of geo) {
      lines.push(
        `- ${g.code} (${g.name}): ${g.count} host(s), ${g.threats} elevated | ASNs: ${
          g.asns.length > 0 ? g.asns.join(', ') : 'None'
        }`
      );
    }
  }

  const auditEntries = Object.values(mailAudits);
  const mxFindings = findings.filter((f) => (f.facts?.mx_records?.length ?? 0) > 0);
  const spfFindings = findings.filter((f) => Boolean(f.facts?.spf));
  const dmarcFindings = findings.filter((f) => Boolean(f.facts?.dmarc));
  lines.push('', sub, 'MAIL SHIELD & EMAIL IMPERSONATION POSTURE', sub);
  lines.push(
    `Lookalike Mail Summary: MX Active=${mxFindings.length}/${findings.length} | SPF Observed=${spfFindings.length} | DMARC Observed=${dmarcFindings.length}`
  );
  if (auditEntries.length === 0) {
    lines.push('Live Mail Shield Audit: Not executed in current view.');
  } else {
    for (const audit of auditEntries) {
      lines.push('');
      lines.push(
        `Live Mail Shield Audit: ${audit.domain} (${audit.findings.length} checks, ${audit.dns_queries_used} DNS queries, ${audit.runtime_seconds}s)`
      );
      for (const mf of audit.findings) {
        lines.push(
          `  - ${MAIL_CHECK_NAMES[mf.check_type]}${mf.selector ? ` (${mf.selector})` : ''}: ${MAIL_STATUS_LABELS[mf.status]} [${mf.severity}] — ${mf.explanation}`
        );
        lines.push(`    Recommendation: ${mf.recommendation}`);
        for (const ev of mf.evidence) {
          lines.push(
            `    Evidence: ${ev.query_name} ${ev.record_type} (${ev.lookup_status})${
              ev.records.length > 0 ? ` => ${ev.records.join(' | ')}` : ''
            }`
          );
        }
      }
      if (audit.limitations.length > 0) {
        lines.push(`  Limitations: ${audit.limitations.join('; ')}`);
      }
    }
  }

  lines.push('', sub, `LOOKALIKE RISK & PROOF LEDGER (${findings.length})`, sub);
  for (const [idx, f] of findings.entries()) {
    const facts = f.facts;
    const ip = getPrimaryIp(f);
    lines.push('');
    lines.push(
      `[${String(idx + 1).padStart(2, '0')}] ${f.domain} — Score ${f.score}/100 (${formatPrimaryTier(f)})`
    );
    lines.push(
      `     Vector: ${f.mutation_type} | Similarity: ${f.similarity_pct}% | Status: ${formatStatusLabel(f.status)}`
    );
    if (facts) {
      lines.push(
        `     Network: IP=${ip} | ASN=${facts.asn || 'None'} ${facts.asn_org || ''} | Country=${facts.country || 'N/A'}`
      );
      lines.push(
        `     RDAP: Registrar=${facts.registrar || 'N/A'} | Age=${
          facts.created_days_ago != null ? `${facts.created_days_ago}d` : 'Unverified'
        } | Abuse=${facts.abuse_contact || 'N/A'}`
      );
      lines.push(
        `     TLS/Mail: TLS=${facts.tls_issuer || 'None'} | MX=${
          facts.mx_records.length > 0 ? facts.mx_records.join(', ') : 'None'
        } | SPF=${facts.spf || 'None'} | DMARC=${facts.dmarc || 'None'} | Source=${facts.source}`
      );
    } else {
      lines.push('     Infrastructure: NXDOMAIN / Unresolved.');
    }
    if (f.signals.length > 0) {
      lines.push('     Weighted Signals:');
      for (const s of f.signals) {
        lines.push(
          `       * +${s.points} [${(s.provenance || 'observed').toUpperCase()}] ${s.label || s.key}${
            s.evidence ? ` -> ${s.evidence}` : ''
          }`
        );
      }
    }
    const summary = f.threat_assessment?.explanation?.summary || f.business_impact?.summary;
    if (summary) {
      lines.push(`     Assessment: ${summary}`);
    }
  }

  lines.push('', div);
  return lines.join('\n');
}

function buildScopedCsv(
  tab: AnalyticsTabId,
  findings: FindingDto[],
  geo: GeoPointDto[],
  mailAudits: Record<string, MailAudit>
): string {
  const auditList = Object.values(mailAudits);

  if (tab === 'mail') {
    const headers = [
      'record_scope',
      'domain',
      'tier_or_check',
      'score_or_status',
      'mx_records',
      'spf',
      'dmarc',
      'mail_signals',
      'severity',
      'explanation',
      'recommendation',
      'evidence',
    ];
    const scanRows = findings.map((f) => {
      const mailSigs = f.signals
        .filter(isMailSignal)
        .map((s) => `${s.label || s.key} (+${s.points})`)
        .join('; ');
      return [
        'SCAN_MAIL_POSTURE',
        f.domain,
        formatPrimaryTier(f),
        f.score,
        f.facts?.mx_records?.join('; ') ?? '',
        f.facts?.spf ?? '',
        f.facts?.dmarc ?? '',
        mailSigs,
        '',
        f.facts ? '' : 'NXDOMAIN / Unresolved',
        '',
        '',
      ]
        .map(csvCell)
        .join(',');
    });
    const auditRows: string[] = [];
    for (const audit of auditList) {
      for (const mf of audit.findings) {
        auditRows.push(
          [
            'MAIL_SHIELD_AUDIT',
            audit.domain,
            `${MAIL_CHECK_NAMES[mf.check_type]}${mf.selector ? ` (${mf.selector})` : ''}`,
            MAIL_STATUS_LABELS[mf.status],
            '',
            '',
            '',
            mf.code,
            mf.severity,
            mf.explanation,
            mf.recommendation,
            mf.evidence
              .map((ev) => `${ev.query_name} ${ev.record_type}: ${ev.records.join(' | ')}`)
              .join('; '),
          ]
            .map(csvCell)
            .join(',')
        );
      }
    }
    return [headers.join(','), ...scanRows, ...auditRows].join('\r\n');
  }

  if (tab === 'infrastructure') {
    const headers = [
      'domain',
      'primary_ip',
      'asn',
      'asn_org',
      'country',
      'registrar',
      'created_days_ago',
      'tls_issuer',
      'tls_not_after',
      'mx_records',
      'spf',
      'dmarc',
      'ns_records',
      'source',
    ];
    const rows = findings.map((f) =>
      [
        f.domain,
        getPrimaryIp(f) === '—' ? '' : getPrimaryIp(f),
        f.facts?.asn ?? '',
        f.facts?.asn_org ?? '',
        f.facts?.country ?? '',
        f.facts?.registrar ?? '',
        f.facts?.created_days_ago ?? '',
        f.facts?.tls_issuer ?? '',
        f.facts?.tls_not_after ?? '',
        f.facts?.mx_records?.join('; ') ?? '',
        f.facts?.spf ?? '',
        f.facts?.dmarc ?? '',
        f.facts?.ns_records?.join('; ') ?? '',
        f.facts?.source ?? '',
      ]
        .map(csvCell)
        .join(',')
    );
    const geoSummary = geo.map((g) =>
      [
        `REGION:${g.code}`,
        '',
        g.asns.join('; '),
        g.name,
        g.code,
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        `hosts=${g.count};elevated=${g.threats}`,
      ]
        .map(csvCell)
        .join(',')
    );
    return [headers.join(','), ...rows, ...geoSummary].join('\r\n');
  }

  if (tab === 'proof') {
    const headers = [
      'domain',
      'tier',
      'score',
      'signal_key',
      'signal_label',
      'points',
      'provenance',
      'evidence',
      'primary_ip',
      'tls_issuer',
      'registrar',
      'mx_records',
      'spf',
      'dmarc',
    ];
    const rows: string[] = [];
    for (const f of findings) {
      if (f.signals.length === 0) {
        rows.push(
          [
            f.domain,
            formatPrimaryTier(f),
            f.score,
            '',
            'No signals',
            0,
            '',
            '',
            getPrimaryIp(f) === '—' ? '' : getPrimaryIp(f),
            f.facts?.tls_issuer ?? '',
            f.facts?.registrar ?? '',
            f.facts?.mx_records?.join('; ') ?? '',
            f.facts?.spf ?? '',
            f.facts?.dmarc ?? '',
          ]
            .map(csvCell)
            .join(',')
        );
      } else {
        for (const sig of f.signals) {
          rows.push(
            [
              f.domain,
              formatPrimaryTier(f),
              f.score,
              sig.key,
              sig.label,
              sig.points,
              sig.provenance ?? 'observed',
              sig.evidence ?? '',
              getPrimaryIp(f) === '—' ? '' : getPrimaryIp(f),
              f.facts?.tls_issuer ?? '',
              f.facts?.registrar ?? '',
              f.facts?.mx_records?.join('; ') ?? '',
              f.facts?.spf ?? '',
              f.facts?.dmarc ?? '',
            ]
              .map(csvCell)
              .join(',')
          );
        }
      }
    }
    return [headers.join(','), ...rows].join('\r\n');
  }

  const headers = [
    'domain',
    'primary_tier',
    'score',
    'similarity_pct',
    'mutation_type',
    'status',
    'primary_ip',
    'asn',
    'country',
    'registrar',
    'created_days_ago',
    'tls_issuer',
    'mx_records',
    'spf',
    'dmarc',
    'signals',
  ];
  const rows = findings.map((f) =>
    [
      f.domain,
      formatPrimaryTier(f),
      f.score,
      f.similarity_pct,
      f.mutation_type,
      f.status,
      getPrimaryIp(f) === '—' ? '' : getPrimaryIp(f),
      f.facts?.asn ?? '',
      f.facts?.country ?? '',
      f.facts?.registrar ?? '',
      f.facts?.created_days_ago ?? '',
      f.facts?.tls_issuer ?? '',
      f.facts?.mx_records?.join('; ') ?? '',
      f.facts?.spf ?? '',
      f.facts?.dmarc ?? '',
      f.signals.map((s) => `${s.label} (+${s.points})`).join('; '),
    ]
      .map(csvCell)
      .join(',')
  );

  const auditRows: string[] = [];
  for (const audit of auditList) {
    for (const mf of audit.findings) {
      auditRows.push(
        [
          `MAIL_AUDIT:${audit.domain}`,
          MAIL_STATUS_LABELS[mf.status],
          mf.severity,
          '',
          `Mail Shield (${MAIL_CHECK_NAMES[mf.check_type]})`,
          mf.configuration_status,
          '',
          '',
          '',
          '',
          '',
          '',
          mf.evidence.map((ev) => ev.records.join(' | ')).filter(Boolean).join('; '),
          mf.check_type === 'spf' ? mf.explanation : '',
          mf.check_type === 'dmarc' ? mf.explanation : '',
          mf.explanation,
        ]
          .map(csvCell)
          .join(',')
      );
    }
  }

  return [headers.join(','), ...rows, ...auditRows].join('\r\n');
}

const TAB_DEFS: ReadonlyArray<{
  id: AnalyticsTabId;
  label: string;
  subtitle: string;
}> = [
  {
    id: 'overview',
    label: 'Overview & Graphs',
    subtitle: 'Executive risk curve, tier posture, and evaluated lookalike ledger.',
  },
  {
    id: 'scoring',
    label: 'Risk & Scoring',
    subtitle: 'Risk vs. lexical similarity distribution and mutation vector breakdown.',
  },
  {
    id: 'infrastructure',
    label: 'Infrastructure & Geo',
    subtitle: 'Mapped jurisdictions, ASN footprint, TLS certificates, and protocol coverage.',
  },
  {
    id: 'mail',
    label: 'Mail Shield',
    subtitle: 'Live SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and MX email security audits paired with lookalike mail exposure.',
  },
  {
    id: 'proof',
    label: 'Proof & Signals',
    subtitle: 'Weighted signal provenance, Mail Shield summary, and verified protocol facts.',
  },
  {
    id: 'export',
    label: 'Export & Dossier',
    subtitle: 'Portable CSV, JSON, and TXT intelligence artifacts with live dossier preview.',
  },
];

export function Stage2AnalyticsView({
  brand,
  results,
  selectedDomain,
  onSelectDomain,
  onReturnToTopology,
  onReturnToMap,
  onExport,
  onExportAll,
  onMailAuditsChange,
  fallbackNote,
}: Stage2AnalyticsViewProps) {
  const [activeTab, setActiveTab] = useState<AnalyticsTabId>('overview');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [previewFormat, setPreviewFormat] = useState<'txt' | 'json'>('txt');
  const [exportNote, setExportNote] = useState<string | null>(null);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );

  // Mail Shield live audit state
  const [auditDomainInput, setAuditDomainInput] = useState<string>(() =>
    normalizeMailTarget(brand)
  );
  const [dkimSelectorsInput, setDkimSelectorsInput] = useState<string>('');
  const [auditsByDomain, setAuditsByDomain] = useState<Record<string, MailAudit>>({});
  const [auditStatus, setAuditStatus] = useState<'idle' | 'loading' | 'success' | 'error'>(
    'idle'
  );
  const [auditError, setAuditError] = useState<string | null>(null);

  const tabButtonRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const exportNoticeTimerRef = useRef<number | null>(null);
  const auditAbortRef = useRef<AbortController | null>(null);
  const autoAttemptedRef = useRef<Set<string>>(new Set());

  const returnHandler = onReturnToTopology ?? onReturnToMap;
  const returnLabel = onReturnToTopology ? 'Topology' : 'Back';

  useEffect(() => {
    setAuditDomainInput(normalizeMailTarget(brand));
    setAuditsByDomain({});
    setAuditStatus('idle');
    setAuditError(null);
    autoAttemptedRef.current.clear();
    auditAbortRef.current?.abort();
    auditAbortRef.current = null;
  }, [brand, results.scan_id]);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (ev: MediaQueryListEvent) => setReducedMotion(ev.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    return () => {
      if (exportNoticeTimerRef.current !== null) {
        window.clearTimeout(exportNoticeTimerRef.current);
      }
      auditAbortRef.current?.abort();
      auditAbortRef.current = null;
    };
  }, []);

  const showExportStatus = (msg: string) => {
    if (exportNoticeTimerRef.current !== null) {
      window.clearTimeout(exportNoticeTimerRef.current);
    }
    setExportNote(msg);
    exportNoticeTimerRef.current = window.setTimeout(() => {
      setExportNote(null);
      exportNoticeTimerRef.current = null;
    }, 2400);
  };

  const runMailAudit = useCallback(
    async (targetRaw: string, selectorsRaw: string) => {
      const cleanDomain = normalizeMailTarget(targetRaw);
      if (!cleanDomain) {
        setAuditStatus('error');
        setAuditError('Enter a valid domain name to audit.');
        return;
      }

      auditAbortRef.current?.abort();
      const controller = new AbortController();
      auditAbortRef.current = controller;
      autoAttemptedRef.current.add(cleanDomain);
      setAuditDomainInput(cleanDomain);
      setAuditStatus('loading');
      setAuditError(null);

      const selectors = selectorsRaw
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 8);

      try {
        const result = await auditMailDomain(cleanDomain, selectors, controller.signal);
        if (controller.signal.aborted) return;
        setAuditsByDomain((prev) => {
          const next = { ...prev, [cleanDomain]: result };
          onMailAuditsChange?.(next);
          return next;
        });
        setAuditStatus('success');
        setAuditError(null);
      } catch (failure) {
        if (controller.signal.aborted) return;
        setAuditStatus('error');
        setAuditError(
          failure instanceof Error
            ? failure.message
            : 'The Mail Shield audit could not be completed. Try again shortly.'
        );
      } finally {
        if (auditAbortRef.current === controller) {
          auditAbortRef.current = null;
        }
      }
    },
    [onMailAuditsChange]
  );

  // Auto-run Mail Shield audit once when entering the Mail Shield tab for a new target
  useEffect(() => {
    if (activeTab !== 'mail') return;
    const cleanTarget = normalizeMailTarget(auditDomainInput || brand);
    if (!cleanTarget) return;
    if (auditsByDomain[cleanTarget]) {
      if (auditStatus !== 'loading') setAuditStatus('success');
      return;
    }
    if (autoAttemptedRef.current.has(cleanTarget) || auditStatus === 'loading') return;
    void runMailAudit(cleanTarget, dkimSelectorsInput);
  }, [activeTab, auditDomainInput, brand, auditsByDomain, auditStatus, dkimSelectorsInput, runMailAudit]);

  const model = useMemo(() => {
    const allFindings = [...results.findings].sort((a, b) => b.score - a.score);
    const q = searchQuery.trim().toLowerCase();
    const filteredFindings = allFindings.filter((f) => matchesSearchQuery(f, q));
    const filteredDomainSet = new Set(filteredFindings.map((f) => f.domain));

    const filteredGeo = q
      ? results.geo.filter(
          (g) =>
            g.code.toLowerCase().includes(q) ||
            g.name.toLowerCase().includes(q) ||
            g.asns.some((a) => a.toLowerCase().includes(q)) ||
            g.domains.some((d) => filteredDomainSet.has(d))
        )
      : results.geo;

    const activeFinding =
      filteredFindings.find((f) => f.domain === selectedDomain) ??
      filteredFindings[0] ??
      allFindings.find((f) => f.domain === selectedDomain) ??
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

    const sourceBadge = isFixtureSample
      ? 'Reference Specimen'
      : isLocalPreview
        ? 'Local Preview Telemetry'
        : 'Live Scan Telemetry';

    const tiers: Record<Tier, number> = {
      CRITICAL: 0,
      HIGH: 0,
      WATCH: 0,
      LOW: 0,
    };
    let resolvedCount = 0;
    let tlsCount = 0;
    let mxCount = 0;
    let spfObservedCount = 0;
    let dmarcObservedCount = 0;
    let spfOrDmarcCount = 0;
    let mxWithoutDmarcCount = 0;
    let mailSignalHitCount = 0;
    let freshRegCount = 0;

    const ipMap = new Map<
      string,
      { ip: string; netblock: string; country: string; org: string; asn: string; domains: string[] }
    >();
    const asnMap = new Map<string, { asn: string; org: string; role: string; domains: string[] }>();
    const tlsMap = new Map<
      string,
      { issuer: string; domains: string[]; fingerprint: string; expires: string | null }
    >();
    const regMap = new Map<string, { registrar: string; domains: string[] }>();
    const mutationMap = new Map<string, { vector: string; count: number; totalScore: number }>();
    const signalMap = new Map<string, SignalWeightPoint>();
    const provenanceTotals = new Map<string, { provenance: string; points: number; hits: number }>();
    const mailPostureRows: MailPostureRow[] = [];

    for (const f of filteredFindings) {
      tiers[f.tier] += 1;
      const facts = f.facts;
      const ip = facts?.a_records?.[0] ?? '';

      if (ip || (facts?.aaaa_records?.length ?? 0) > 0) {
        resolvedCount += 1;
      }
      if (ip) {
        const curIp = ipMap.get(ip) ?? {
          ip,
          netblock: facts?.netblock || `${ip.split('.').slice(0, 3).join('.')}.0/24`,
          country: facts?.country || 'Unknown',
          org: facts?.asn_org || 'Host network',
          asn: facts?.asn || '—',
          domains: [],
        };
        if (!curIp.domains.includes(f.domain)) curIp.domains.push(f.domain);
        ipMap.set(ip, curIp);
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
          expires: facts.tls_not_after ? facts.tls_not_after.slice(0, 10) : null,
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

      const mxRecords = facts?.mx_records ?? [];
      const hasMx = mxRecords.length > 0;
      const spfVal = facts?.spf ?? null;
      const dmarcVal = facts?.dmarc ?? null;
      const mailSignals = f.signals.filter(isMailSignal);
      const hasSpfSignal =
        Boolean(spfVal) || f.signals.some((s) => s.key === 'mail_spf_active');
      const hasActiveMailHost =
        hasMx ||
        f.signals.some(
          (s) =>
            s.key === 'active_mail_host' ||
            s.key === 'mail_host_mx' ||
            s.key === 'active_tls_mx'
        );
      const isMxWithoutDmarc =
        (hasMx && !dmarcVal) ||
        f.signals.some((s) => s.key === 'mx_without_dmarc');

      if (hasMx) mxCount += 1;
      if (hasSpfSignal) spfObservedCount += 1;
      if (dmarcVal) dmarcObservedCount += 1;
      if (spfVal || dmarcVal) spfOrDmarcCount += 1;
      if (isMxWithoutDmarc) mxWithoutDmarcCount += 1;
      if (mailSignals.length > 0 || hasActiveMailHost) mailSignalHitCount += 1;

      const postureLabel = !facts
        ? 'NXDOMAIN'
        : isMxWithoutDmarc
          ? 'MX w/o DMARC'
          : hasMx && dmarcVal
            ? 'MX + DMARC'
            : spfVal || dmarcVal
              ? 'Policy Only'
              : 'No MX';

      mailPostureRows.push({
        domain: f.domain,
        tier: normalizeTierValue(String(primaryTier(f))),
        tierLabel: formatPrimaryTier(f),
        score: f.score,
        hasFacts: Boolean(facts),
        mxRecords,
        spf: spfVal,
        dmarc: dmarcVal,
        mailSignals,
        hasMx,
        hasSpfSignal,
        hasActiveMailHost,
        mxWithoutDmarc: isMxWithoutDmarc,
        postureLabel,
      });

      if (typeof facts?.created_days_ago === 'number' && facts.created_days_ago <= 30) {
        freshRegCount += 1;
      }

      const mutKey = f.mutation_type || 'Unknown Vector';
      const curMut = mutationMap.get(mutKey) ?? { vector: mutKey, count: 0, totalScore: 0 };
      curMut.count += 1;
      curMut.totalScore += f.score;
      mutationMap.set(mutKey, curMut);

      for (const sig of f.signals) {
        const prov = (sig.provenance || 'observed').toLowerCase();
        const sigKey = `${sig.key}::${prov}`;
        const curSig = signalMap.get(sigKey);
        const label = sig.label || sig.key.replace(/_/g, ' ');
        if (curSig) {
          curSig.totalPoints += sig.points;
          curSig.hits += 1;
        } else {
          signalMap.set(sigKey, {
            key: sig.key,
            label,
            shortLabel: truncateLabel(label, 28),
            provenance: prov,
            totalPoints: sig.points,
            hits: 1,
          });
        }

        const curProv = provenanceTotals.get(prov) ?? { provenance: prov, points: 0, hits: 0 };
        curProv.points += sig.points;
        curProv.hits += 1;
        provenanceTotals.set(prov, curProv);
      }
    }

    const riskSeries: RiskSeriesPoint[] = filteredFindings.map((f) => ({
      domain: f.domain,
      shortDomain: formatShortHost(f.domain, 20),
      score: f.score,
      similarity: f.similarity_pct,
      tier: f.tier,
      tierLabel: formatPrimaryTier(f),
      mutationType: f.mutation_type,
      ip: f.facts?.a_records?.[0] ?? '',
      asn: f.facts?.asn ?? '',
      ageLabel:
        typeof f.facts?.created_days_ago === 'number'
          ? `${f.facts.created_days_ago}d`
          : 'Unresolved',
    }));

    const postureBars: CountMetricPoint[] = [
      { label: 'Critical', count: tiers.CRITICAL, detail: 'Critical severity tier' },
      { label: 'High', count: tiers.HIGH, detail: 'High severity tier' },
      { label: 'Watch', count: tiers.WATCH, detail: 'Watchlist tier' },
      { label: 'Low', count: tiers.LOW, detail: 'Baseline / unresolved' },
      { label: 'DNS IP', count: resolvedCount, detail: 'Active A/AAAA records' },
      { label: 'TLS', count: tlsCount, detail: 'Observed TLS certificates' },
      { label: 'MX', count: mxCount, detail: 'Mail routing configured' },
      { label: '<=30d', count: freshRegCount, detail: 'Fresh domain registrations' },
    ];

    const mailExposureBars: CountMetricPoint[] = [
      { label: 'MX Active', count: mxCount, detail: 'Lookalikes with active MX records' },
      { label: 'SPF Observed', count: spfObservedCount, detail: 'Observed SPF records or signals' },
      { label: 'DMARC', count: dmarcObservedCount, detail: 'Observed DMARC policy records' },
      { label: 'MX No DMARC', count: mxWithoutDmarcCount, detail: 'Active MX lacking DMARC' },
      { label: 'Mail Signals', count: mailSignalHitCount, detail: 'Weighted mail-risk findings' },
    ];

    const mutationBars: MutationMetricPoint[] = Array.from(mutationMap.values())
      .map((m) => ({
        vector: m.vector,
        shortVector: truncateLabel(m.vector, 22),
        count: m.count,
        avgScore: Math.round(m.totalScore / Math.max(1, m.count)),
      }))
      .sort((a, b) => b.avgScore - a.avgScore);

    const geoBars: GeoMetricPoint[] = filteredGeo.map((g) => ({
      code: g.code,
      name: g.name,
      hosts: g.count,
      elevated: g.threats,
    }));

    const asnBars: AsnMetricPoint[] = Array.from(asnMap.values())
      .map((a) => ({
        asn: a.asn,
        org: a.org,
        shortLabel: `${a.asn} · ${truncateLabel(a.org, 18)}`,
        hosts: a.domains.length,
      }))
      .sort((a, b) => b.hosts - a.hosts);

    const signalBars: SignalWeightPoint[] = Array.from(signalMap.values())
      .sort((a, b) => b.totalPoints - a.totalPoints)
      .slice(0, 8);

    const provenanceSummary = Array.from(provenanceTotals.values()).sort(
      (a, b) => b.points - a.points
    );

    const completenessBars: CountMetricPoint[] = [
      { label: 'Findings', count: filteredFindings.length, detail: 'Evaluated lookalikes' },
      { label: 'Resolved IPs', count: resolvedCount, detail: 'Findings with active DNS IP' },
      { label: 'TLS Certs', count: tlsCount, detail: 'Findings with observed TLS cert' },
      {
        label: 'RDAP Records',
        count: Array.from(regMap.values()).reduce((s, r) => s + r.domains.length, 0),
        detail: 'Registrar records retrieved',
      },
      {
        label: 'Signals',
        count: filteredFindings.reduce((s, f) => s + f.signals.length, 0),
        detail: 'Weighted evidence signals',
      },
      { label: 'Mail Checks', count: mxCount + spfObservedCount, detail: 'MX & SPF mail observations' },
    ];

    const peakScore = filteredFindings[0]?.score ?? 0;
    const peakTier = filteredFindings[0] ? primaryTier(filteredFindings[0]) : 'LOW';
    const mailRelevantCount = mailPostureRows.filter(
      (r) => r.hasMx || r.spf || r.dmarc || r.mailSignals.length > 0
    ).length;

    return {
      allFindings,
      filteredFindings,
      filteredGeo,
      activeFinding,
      sourceBadge,
      tiers,
      peakScore,
      peakTier,
      resolvedCount,
      tlsCount,
      mxCount,
      spfObservedCount,
      dmarcObservedCount,
      spfOrDmarcCount,
      mxWithoutDmarcCount,
      mailSignalHitCount,
      mailRelevantCount,
      freshRegCount,
      mailPostureRows,
      mailExposureBars,
      uniqueIps: Array.from(ipMap.values()),
      uniqueAsns: Array.from(asnMap.values()),
      uniqueTls: Array.from(tlsMap.values()),
      uniqueRegistrars: Array.from(regMap.values()),
      riskSeries,
      postureBars,
      mutationBars,
      geoBars,
      asnBars,
      signalBars,
      provenanceSummary,
      completenessBars,
    };
  }, [results, selectedDomain, searchQuery]);

  const cleanAuditTarget = normalizeMailTarget(auditDomainInput || brand);
  const activeMailAudit = cleanAuditTarget ? auditsByDomain[cleanAuditTarget] ?? null : null;

  const activePoint =
    model.riskSeries.find((p) => p.domain === model.activeFinding?.domain) ?? null;

  const activeProofProvenance = useMemo(() => {
    if (!model.activeFinding) return [];
    const map = new Map<string, { provenance: string; points: number; count: number }>();
    for (const sig of model.activeFinding.signals) {
      const key = (sig.provenance || 'observed').toLowerCase();
      const cur = map.get(key);
      if (cur) {
        cur.points += sig.points;
        cur.count += 1;
      } else {
        map.set(key, { provenance: key, points: sig.points, count: 1 });
      }
    }
    return Array.from(map.values()).sort((a, b) => b.points - a.points);
  }, [model.activeFinding]);

  const activeProofMailAudit = useMemo(() => {
    if (model.activeFinding) {
      const domAudit = auditsByDomain[normalizeMailTarget(model.activeFinding.domain)];
      if (domAudit) return domAudit;
    }
    return auditsByDomain[normalizeMailTarget(brand)] ?? null;
  }, [auditsByDomain, brand, model.activeFinding]);

  const dossierTxtPreview = useMemo(
    () =>
      buildDossierTxt(
        brand,
        results,
        model.filteredFindings,
        model.filteredGeo,
        auditsByDomain
      ),
    [auditsByDomain, brand, model.filteredFindings, model.filteredGeo, results]
  );

  const dossierJsonPreview = useMemo(
    () =>
      JSON.stringify(
        {
          exported_at: new Date().toISOString(),
          scan_id: results.scan_id,
          brand,
          filter_query: searchQuery.trim() || null,
          evaluated_count: model.filteredFindings.length,
          tiers: model.tiers,
          geo: model.filteredGeo,
          mail_shield_audits: auditsByDomain,
          findings: model.filteredFindings,
        },
        null,
        2
      ),
    [
      auditsByDomain,
      brand,
      model.filteredFindings,
      model.filteredGeo,
      model.tiers,
      results.scan_id,
      searchQuery,
    ]
  );

  const brandSlug =
    brand.replace(/[^a-z0-9.-]/gi, '_').replace(/^_+|_+$/g, '') || 'proteus';

  const handleScopedExport = (format: 'csv' | 'json' | 'txt', scope: 'tab' | 'full' = 'tab') => {
    if (scope === 'full' && onExport) {
      onExport(format);
      showExportStatus(`Exported full ${format.toUpperCase()} report`);
      return;
    }

    const findingsToExport = scope === 'full' ? model.allFindings : model.filteredFindings;
    const geoToExport = scope === 'full' ? results.geo : model.filteredGeo;
    const suffix = scope === 'full' ? 'full_report' : `${activeTab}_view`;

    if (format === 'csv') {
      const csv =
        scope === 'full'
          ? buildScopedCsv('overview', findingsToExport, geoToExport, auditsByDomain)
          : buildScopedCsv(activeTab, findingsToExport, geoToExport, auditsByDomain);
      downloadTextBlob(csv, `proteus_${brandSlug}_${suffix}.csv`, 'text/csv;charset=utf-8');
    } else if (format === 'json') {
      const jsonPayload =
        scope === 'full'
          ? JSON.stringify({ ...results, mail_shield_audits: auditsByDomain }, null, 2)
          : JSON.stringify(
              {
                exported_at: new Date().toISOString(),
                tab: activeTab,
                brand,
                scan_id: results.scan_id,
                filter: searchQuery.trim() || null,
                mail_shield_audits: auditsByDomain,
                findings: findingsToExport,
                geo: geoToExport,
              },
              null,
              2
            );
      downloadTextBlob(
        jsonPayload,
        `proteus_${brandSlug}_${suffix}.json`,
        'application/json;charset=utf-8'
      );
    } else {
      const txt = buildDossierTxt(
        brand,
        results,
        findingsToExport,
        geoToExport,
        auditsByDomain
      );
      downloadTextBlob(txt, `proteus_${brandSlug}_${suffix}.txt`, 'text/plain;charset=utf-8');
    }

    showExportStatus(
      scope === 'full'
        ? `Exported full ${format.toUpperCase()}`
        : `Exported ${activeTab} ${format.toUpperCase()}`
    );
  };

  const handleExportAllFormats = () => {
    if (onExportAll) {
      onExportAll();
      showExportStatus('Exported CSV, JSON & TXT suite');
      return;
    }
    (['csv', 'json', 'txt'] as const).forEach((fmt, idx) => {
      window.setTimeout(() => {
        if (onExport) {
          onExport(fmt);
        } else {
          handleScopedExport(fmt, 'full');
        }
      }, idx * 180);
    });
    showExportStatus('Exported CSV, JSON & TXT suite');
  };

  const handleTabKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowDown' || e.key === 'ArrowRight') {
      nextIdx = (idx + 1) % TAB_DEFS.length;
    } else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft') {
      nextIdx = (idx - 1 + TAB_DEFS.length) % TAB_DEFS.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = TAB_DEFS.length - 1;
    }
    if (nextIdx === null) return;
    e.preventDefault();
    setActiveTab(TAB_DEFS[nextIdx].id);
    tabButtonRefs.current[nextIdx]?.focus();
  };

  const handleMailAuditSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    void runMailAudit(auditDomainInput, dkimSelectorsInput);
  };

  const openMailShieldForDomain = (domainName: string) => {
    const target = normalizeMailTarget(domainName);
    setAuditDomainInput(target);
    setActiveTab('mail');
    if (!auditsByDomain[target]) {
      void runMailAudit(target, dkimSelectorsInput);
    } else {
      setAuditStatus('success');
      setAuditError(null);
    }
  };

  const currentTabMeta = TAB_DEFS.find((t) => t.id === activeTab) ?? TAB_DEFS[0];

  const tabCounts: Record<AnalyticsTabId, number> = {
    overview: model.filteredFindings.length,
    scoring: model.mutationBars.length,
    infrastructure: model.uniqueIps.length + model.uniqueAsns.length,
    mail: activeMailAudit ? activeMailAudit.findings.length : model.mailRelevantCount,
    proof: model.filteredFindings.reduce((acc, f) => acc + f.signals.length, 0),
    export: 3,
  };

  const renderTabIcon = (id: AnalyticsTabId) => {
    if (id === 'overview') return <BarChart3 size={14} aria-hidden="true" />;
    if (id === 'scoring') return <Layers size={14} aria-hidden="true" />;
    if (id === 'infrastructure') return <Server size={14} aria-hidden="true" />;
    if (id === 'mail') return <Mail size={14} aria-hidden="true" />;
    if (id === 'proof') return <ShieldCheck size={14} aria-hidden="true" />;
    return <Database size={14} aria-hidden="true" />;
  };

  const cleanBrand = normalizeMailTarget(brand);
  const cleanActiveDomain = model.activeFinding
    ? normalizeMailTarget(model.activeFinding.domain)
    : '';

  return (
    <section
      className="stage2-console"
      aria-label={`Proof and analytics workspace for ${brand}`}
    >
      {/* Left Navigation Sidebar */}
      <aside className="stage2-sidebar" aria-label="Analytics navigation and search">
        <div className="stage2-sidebar-brand">
          <div className="stage2-sidebar-kicker">{model.sourceBadge}</div>
          <h2 className="stage2-sidebar-target proteus-inset-title">{brand}</h2>
          <div className="stage2-sidebar-meta">
            <span>{model.allFindings.length} evaluated</span>
            <span aria-hidden="true">·</span>
            <span>Pass {results.scan_pass}</span>
          </div>
          {fallbackNote && <div className="stage2-sidebar-note">{fallbackNote}</div>}
        </div>

        {/* Live Search / Filter */}
        <div className="stage2-search-box">
          <label htmlFor="stage2-filter-input" className="sr-only">
            Filter domains, IPs, ASNs, registrars, or signals
          </label>
          <div className="stage2-search-field">
            <Search size={14} className="stage2-search-icon" aria-hidden="true" />
            <input
              id="stage2-filter-input"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter domain, IP, ASN, MX…"
              className="stage2-search-input"
              autoComplete="off"
              spellCheck={false}
            />
            {searchQuery && (
              <button
                type="button"
                className="stage2-search-clear"
                onClick={() => setSearchQuery('')}
                aria-label="Clear analytics filter"
              >
                <X size={13} aria-hidden="true" />
              </button>
            )}
          </div>
          {searchQuery.trim() && (
            <div className="stage2-search-status">
              Matching {model.filteredFindings.length} of {model.allFindings.length} lookalikes
            </div>
          )}
        </div>

        {/* 6 Workspace Tabs */}
        <nav className="stage2-nav" role="tablist" aria-label="Proof and analytics sections">
          {TAB_DEFS.map((tab, idx) => {
            const isSelected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabButtonRefs.current[idx] = el;
                }}
                type="button"
                role="tab"
                id={`stage2-tab-${tab.id}`}
                aria-selected={isSelected}
                aria-controls={`stage2-panel-${tab.id}`}
                tabIndex={isSelected ? 0 : -1}
                className={`stage2-nav-item${isSelected ? ' is-active' : ''}`}
                onClick={() => setActiveTab(tab.id)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
              >
                <span className="stage2-nav-left">
                  {renderTabIcon(tab.id)}
                  <span className="stage2-nav-label">{tab.label}</span>
                </span>
                <span className="stage2-nav-count">{tabCounts[tab.id]}</span>
              </button>
            );
          })}
        </nav>

        {/* Sidebar Footer Quick Actions */}
        <div className="stage2-sidebar-footer">
          <button
            type="button"
            className="stage2-export-all-btn"
            onClick={handleExportAllFormats}
          >
            <Download size={13} aria-hidden="true" />
            <span>Export All (CSV + JSON + TXT)</span>
          </button>
          {returnHandler && (
            <button
              type="button"
              className="stage2-return-btn"
              onClick={returnHandler}
            >
              <ArrowLeft size={13} aria-hidden="true" />
              <span>Return to {returnLabel}</span>
            </button>
          )}
        </div>
      </aside>

      {/* Main Content Workspace */}
      <div className="stage2-main">
        {/* Top Action Bar with Active-Tab Exports & Export All */}
        <header className="stage2-topbar">
          <div className="stage2-topbar-copy">
            <h3 className="stage2-topbar-title proteus-inset-title">{currentTabMeta.label}</h3>
            <p className="stage2-topbar-sub">{currentTabMeta.subtitle}</p>
          </div>

          <div className="stage2-topbar-actions">
            {exportNote && (
              <span className="stage2-export-status" role="status" aria-live="polite">
                <Check size={12} aria-hidden="true" />
                <span>{exportNote}</span>
              </span>
            )}
            <div className="stage2-tab-export-group" role="group" aria-label="Export active tab data">
              <button
                type="button"
                className="stage2-ctrl-btn"
                onClick={() => handleScopedExport('csv', 'tab')}
                title="Export active tab as CSV"
              >
                <FileSpreadsheet size={13} aria-hidden="true" />
                <span>CSV</span>
              </button>
              <button
                type="button"
                className="stage2-ctrl-btn"
                onClick={() => handleScopedExport('json', 'tab')}
                title="Export active tab as JSON"
              >
                <FileJson size={13} aria-hidden="true" />
                <span>JSON</span>
              </button>
              <button
                type="button"
                className="stage2-ctrl-btn"
                onClick={() => handleScopedExport('txt', 'tab')}
                title="Export active tab as TXT"
              >
                <FileText size={13} aria-hidden="true" />
                <span>TXT</span>
              </button>
              <button
                type="button"
                className="stage2-ctrl-btn is-primary"
                onClick={handleExportAllFormats}
                title="Export complete CSV, JSON, and TXT scan package"
              >
                <Download size={13} aria-hidden="true" />
                <span>Export All</span>
              </button>
            </div>
          </div>
        </header>

        {/* Active Tab Viewport */}
        <div
          id={`stage2-panel-${activeTab}`}
          role="tabpanel"
          aria-labelledby={`stage2-tab-${activeTab}`}
          className="stage2-viewport"
        >
          {model.filteredFindings.length === 0 && activeTab !== 'mail' ? (
            <div className="stage2-empty-state">
              <h4 className="stage2-empty-title">No matching records in current filter</h4>
              <p className="stage2-empty-copy">
                Clear the search filter or test another domain, ASN, registrar, or signal keyword.
              </p>
              {searchQuery && (
                <button
                  type="button"
                  className="stage2-ctrl-btn"
                  onClick={() => setSearchQuery('')}
                >
                  <span>Reset Filter</span>
                </button>
              )}
            </div>
          ) : (
            <>
              {/* TAB 1: OVERVIEW & GRAPHS */}
              {activeTab === 'overview' && (
                <div className="stage2-tab-stack">
                  <div className="stage2-kpi-grid" aria-label="Scan telemetry summary">
                    <div className="stage2-kpi-card">
                      <span className="stage2-kpi-label">Evaluated Lookalikes</span>
                      <div className="stage2-kpi-value">{model.filteredFindings.length}</div>
                      <span className="stage2-kpi-sub">
                        {results.generated} permutations generated
                      </span>
                    </div>
                    <div className="stage2-kpi-card">
                      <span className="stage2-kpi-label">Peak Risk Score</span>
                      <div className="stage2-kpi-value" data-tier={model.peakTier}>
                        {model.peakScore}
                        <span className="stage2-kpi-denom"> / 100</span>
                      </div>
                      <span className="stage2-kpi-sub">
                        {model.tiers.CRITICAL} critical · {model.tiers.HIGH} high ·{' '}
                        {model.tiers.WATCH} watch
                      </span>
                    </div>
                    <div className="stage2-kpi-card">
                      <span className="stage2-kpi-label">Live Protocols</span>
                      <div className="stage2-kpi-value">{model.resolvedCount}</div>
                      <span className="stage2-kpi-sub">
                        {model.tlsCount} TLS certs · {model.mxCount} MX active
                      </span>
                    </div>
                    <div className="stage2-kpi-card">
                      <span className="stage2-kpi-label">Infrastructure Footprint</span>
                      <div className="stage2-kpi-value">{model.filteredGeo.length}</div>
                      <span className="stage2-kpi-sub">
                        {model.uniqueAsns.length} ASNs · {model.uniqueIps.length} unique IPs
                      </span>
                    </div>
                  </div>

                  <div className="stage2-charts-two">
                    <section className="stage2-panel" aria-label="Candidate Risk Ranking">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Candidate Risk Ranking</h4>
                          <p className="stage2-panel-sub">
                            Evaluated domains sorted by score. Select any node to inspect evidence.
                          </p>
                        </div>
                        {activePoint && (
                          <span className="stage2-panel-meta">
                            {activePoint.domain} · {activePoint.score}/100
                          </span>
                        )}
                      </div>
                      <div className="stage2-chart-box">
                        <ResponsiveContainer width="100%" height={284}>
                          <AreaChart
                            data={model.riskSeries}
                            margin={{ top: 18, right: 24, left: 6, bottom: 52 }}
                            onClick={(state) => {
                              const idx =
                                typeof state?.activeTooltipIndex === 'number'
                                  ? state.activeTooltipIndex
                                  : -1;
                              const clicked = idx >= 0 ? model.riskSeries[idx] : undefined;
                              if (clicked?.domain) onSelectDomain(clicked.domain);
                            }}
                          >
                            <defs>
                              <linearGradient id="stage2RiskGrad" x1="0" y1="0" x2="0" y2="1">
                                <stop offset="0%" stopColor="#38BDF8" stopOpacity={0.28} />
                                <stop offset="85%" stopColor="#38BDF8" stopOpacity={0.04} />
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
                                fontSize: 10.5,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={{ stroke: '#1e2430' }}
                              tickLine={false}
                              interval={0}
                              angle={-24}
                              textAnchor="end"
                              height={68}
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
                              strokeWidth={2}
                              fill="url(#stage2RiskGrad)"
                              dot={{ r: 3.5, fill: '#38BDF8', stroke: '#07080A', strokeWidth: 1.5 }}
                              activeDot={{
                                r: 5.5,
                                fill: '#E0F2FE',
                                stroke: '#38BDF8',
                                strokeWidth: 2,
                              }}
                              isAnimationActive={!reducedMotion}
                              animationDuration={300}
                            />
                            {activePoint && (
                              <ReferenceDot
                                x={activePoint.shortDomain}
                                y={activePoint.score}
                                r={5.5}
                                fill="#E0F2FE"
                                stroke="#38BDF8"
                                strokeWidth={2}
                              />
                            )}
                          </AreaChart>
                        </ResponsiveContainer>
                      </div>
                    </section>

                    <section className="stage2-panel" aria-label="Severity and Protocol Counts">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Severity &amp; Protocol Counts</h4>
                          <p className="stage2-panel-sub">
                            Tier distribution paired with DNS, TLS, MX, and recent RDAP totals.
                          </p>
                        </div>
                      </div>
                      <div className="stage2-chart-box">
                        <ResponsiveContainer width="100%" height={284}>
                          <BarChart
                            data={model.postureBars}
                            margin={{ top: 18, right: 16, left: 6, bottom: 28 }}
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
                                fontSize: 10.5,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={{ stroke: '#1e2430' }}
                              tickLine={false}
                              interval={0}
                              tickMargin={8}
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
                              content={<CountBarTooltip />}
                              cursor={{ fill: 'rgba(56, 189, 248, 0.08)' }}
                            />
                            <Bar
                              dataKey="count"
                              fill="#38BDF8"
                              radius={[3, 3, 0, 0]}
                              maxBarSize={32}
                              isAnimationActive={!reducedMotion}
                              animationDuration={300}
                            />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    </section>
                  </div>

                  {/* Interactive Candidate Overview Ledger */}
                  <section className="stage2-panel" aria-label="Evaluated lookalikes ledger">
                    <div className="stage2-panel-head">
                      <div>
                        <h4 className="stage2-panel-title">Evaluated Lookalike Ledger</h4>
                        <p className="stage2-panel-sub">
                          Select any candidate domain to inspect itemized risks, Mail Shield exposure,
                          and protocol proof.
                        </p>
                      </div>
                    </div>
                    <div className="stage2-table-wrap">
                      <table className="stage2-table">
                        <thead>
                          <tr>
                            <th>Domain</th>
                            <th>Vector</th>
                            <th>Primary IP / ASN</th>
                            <th>Similarity</th>
                            <th>Tier</th>
                            <th>Score</th>
                            <th>Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {model.filteredFindings.map((f) => {
                            const isSelected = model.activeFinding?.domain === f.domain;
                            const ip = getPrimaryIp(f);
                            const pTier = primaryTier(f);
                            return (
                              <tr
                                key={f.domain}
                                className={isSelected ? 'is-selected' : ''}
                                onClick={() => onSelectDomain(f.domain)}
                              >
                                <td className="stage2-td-mono">
                                  <Stage2DiffDomain brand={brand} domain={f.domain} />
                                </td>
                                <td>{f.mutation_type}</td>
                                <td className="stage2-td-mono">
                                  {ip === '—'
                                    ? 'NXDOMAIN'
                                    : `${ip}${f.facts?.asn ? ` · ${f.facts.asn}` : ''}`}
                                </td>
                                <td className="stage2-td-num">{f.similarity_pct}%</td>
                                <td>
                                  <span className="stage2-tier-label" data-tier={pTier}>
                                    {formatPrimaryTier(f)}
                                  </span>
                                </td>
                                <td className="stage2-td-num stage2-td-score" data-tier={pTier}>
                                  {f.score}
                                </td>
                                <td>
                                  <button
                                    type="button"
                                    className="stage2-inline-link"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onSelectDomain(f.domain);
                                      setActiveTab('proof');
                                    }}
                                  >
                                    Inspect Proof
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                </div>
              )}

              {/* TAB 2: RISK & SCORING */}
              {activeTab === 'scoring' && (
                <div className="stage2-tab-stack">
                  <div className="stage2-charts-two">
                    <section className="stage2-panel" aria-label="Risk score vs lexical similarity">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Risk Score vs. Lexical Similarity</h4>
                          <p className="stage2-panel-sub">
                            Cyan bars reflect live evidence risk; slate bars reflect string similarity.
                          </p>
                        </div>
                        <div className="stage2-chart-legend" aria-hidden="true">
                          <span>
                            <i className="stage2-dot is-cyan" /> Risk Score
                          </span>
                          <span>
                            <i className="stage2-dot is-slate" /> Similarity %
                          </span>
                        </div>
                      </div>
                      <div className="stage2-chart-box">
                        <ResponsiveContainer
                          width="100%"
                          height={Math.max(256, model.riskSeries.length * 44)}
                        >
                          <BarChart
                            data={model.riskSeries}
                            layout="vertical"
                            margin={{ top: 10, right: 20, left: 10, bottom: 10 }}
                          >
                            <CartesianGrid
                              stroke="rgba(148, 163, 184, 0.1)"
                              strokeDasharray="3 3"
                              horizontal={false}
                            />
                            <XAxis
                              type="number"
                              domain={[0, 100]}
                              tick={{
                                fill: '#94A3B8',
                                fontSize: 11,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={{ stroke: '#1e2430' }}
                              tickLine={false}
                            />
                            <YAxis
                              type="category"
                              dataKey="shortDomain"
                              width={168}
                              tick={{
                                fill: '#CBD5E1',
                                fontSize: 11,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={false}
                              tickLine={false}
                            />
                            <Tooltip
                              content={<RiskCurveTooltip />}
                              cursor={{ fill: 'rgba(56, 189, 248, 0.06)' }}
                            />
                            <Bar
                              dataKey="score"
                              fill="#38BDF8"
                              radius={[0, 3, 3, 0]}
                              barSize={10}
                              isAnimationActive={!reducedMotion}
                            />
                            <Bar
                              dataKey="similarity"
                              fill="#475569"
                              radius={[0, 3, 3, 0]}
                              barSize={10}
                              isAnimationActive={!reducedMotion}
                            />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    </section>

                    <section className="stage2-panel" aria-label="Mutation vector average score">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Mutation Vector Risk Profile</h4>
                          <p className="stage2-panel-sub">
                            Average risk score grouped by permutation &amp; impersonation vector.
                          </p>
                        </div>
                      </div>
                      <div className="stage2-chart-box">
                        <ResponsiveContainer
                          width="100%"
                          height={Math.max(256, model.mutationBars.length * 48)}
                        >
                          <BarChart
                            data={model.mutationBars}
                            layout="vertical"
                            margin={{ top: 10, right: 20, left: 10, bottom: 10 }}
                          >
                            <CartesianGrid
                              stroke="rgba(148, 163, 184, 0.1)"
                              strokeDasharray="3 3"
                              horizontal={false}
                            />
                            <XAxis
                              type="number"
                              domain={[0, 100]}
                              tick={{
                                fill: '#94A3B8',
                                fontSize: 11,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={{ stroke: '#1e2430' }}
                              tickLine={false}
                            />
                            <YAxis
                              type="category"
                              dataKey="shortVector"
                              width={168}
                              tick={{
                                fill: '#CBD5E1',
                                fontSize: 11,
                                fontFamily: 'Manrope, sans-serif',
                              }}
                              axisLine={false}
                              tickLine={false}
                            />
                            <Tooltip
                              content={<MutationTooltip />}
                              cursor={{ fill: 'rgba(56, 189, 248, 0.06)' }}
                            />
                            <Bar
                              dataKey="avgScore"
                              fill="#7DD3FC"
                              radius={[0, 3, 3, 0]}
                              barSize={16}
                              isAnimationActive={!reducedMotion}
                            />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    </section>
                  </div>

                  {/* Scoring Breakdown Table */}
                  <section className="stage2-panel" aria-label="Score breakdown matrix">
                    <div className="stage2-panel-head">
                      <div>
                        <h4 className="stage2-panel-title">Deterministic Score Decomposition</h4>
                        <p className="stage2-panel-sub">
                          Watch (35), High (55), and Critical (75) thresholds applied across findings.
                        </p>
                      </div>
                    </div>
                    <div className="stage2-score-bars">
                      {model.filteredFindings.map((f) => {
                        const pTier = primaryTier(f);
                        const isSelected = model.activeFinding?.domain === f.domain;
                        return (
                          <button
                            key={f.domain}
                            type="button"
                            className={`stage2-score-bar-row${isSelected ? ' is-selected' : ''}`}
                            onClick={() => {
                              onSelectDomain(f.domain);
                              setActiveTab('proof');
                            }}
                          >
                            <div className="stage2-score-bar-meta">
                              <span className="stage2-score-bar-domain">
                                <Stage2DiffDomain brand={brand} domain={f.domain} />
                              </span>
                              <span className="stage2-score-bar-sub">
                                {f.mutation_type} · {f.signals.length} signals ·{' '}
                                {formatStatusLabel(f.status)}
                              </span>
                            </div>
                            <span className="stage2-score-bar-track" aria-hidden="true">
                              <span
                                className="stage2-score-bar-fill"
                                data-tier={pTier}
                                style={{ width: `${Math.max(2, Math.min(100, f.score))}%` }}
                              />
                            </span>
                            <span className="stage2-score-bar-val" data-tier={pTier}>
                              {f.score}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </section>
                </div>
              )}

              {/* TAB 3: INFRASTRUCTURE & GEO */}
              {activeTab === 'infrastructure' && (
                <div className="stage2-tab-stack">
                  <div className="stage2-charts-two">
                    <section className="stage2-panel" aria-label="Jurisdiction host distribution">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Mapped Jurisdictions</h4>
                          <p className="stage2-panel-sub">
                            Total resolved hosts and elevated findings grouped by country code.
                          </p>
                        </div>
                        <div className="stage2-chart-legend" aria-hidden="true">
                          <span>
                            <i className="stage2-dot is-cyan" /> Hosts
                          </span>
                          <span>
                            <i className="stage2-dot is-ice" /> Elevated
                          </span>
                        </div>
                      </div>
                      {model.geoBars.length === 0 ? (
                        <p className="stage2-empty-inline">
                          No geolocation records resolved in the current filter.
                        </p>
                      ) : (
                        <div className="stage2-chart-box">
                          <ResponsiveContainer width="100%" height={256}>
                            <BarChart
                              data={model.geoBars}
                              margin={{ top: 16, right: 16, left: 6, bottom: 16 }}
                            >
                              <CartesianGrid
                                stroke="rgba(148, 163, 184, 0.1)"
                                strokeDasharray="3 3"
                                vertical={false}
                              />
                              <XAxis
                                dataKey="code"
                                tick={{
                                  fill: '#CBD5E1',
                                  fontSize: 11.5,
                                  fontFamily: 'JetBrains Mono, monospace',
                                }}
                                axisLine={{ stroke: '#1e2430' }}
                                tickLine={false}
                              />
                              <YAxis
                                allowDecimals={false}
                                width={36}
                                tick={{
                                  fill: '#94A3B8',
                                  fontSize: 11,
                                  fontFamily: 'JetBrains Mono, monospace',
                                }}
                                axisLine={false}
                                tickLine={false}
                              />
                              <Tooltip
                                content={<GeoTooltip />}
                                cursor={{ fill: 'rgba(56, 189, 248, 0.08)' }}
                              />
                              <Bar
                                dataKey="hosts"
                                fill="#38BDF8"
                                radius={[3, 3, 0, 0]}
                                maxBarSize={30}
                                isAnimationActive={!reducedMotion}
                              />
                              <Bar
                                dataKey="elevated"
                                fill="#BAE6FD"
                                radius={[3, 3, 0, 0]}
                                maxBarSize={30}
                                isAnimationActive={!reducedMotion}
                              />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}
                    </section>

                    <section className="stage2-panel" aria-label="ASN footprint distribution">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">ASN &amp; Hosting Footprint</h4>
                          <p className="stage2-panel-sub">
                            Distinct BGP Autonomous Systems hosting evaluated lookalikes.
                          </p>
                        </div>
                      </div>
                      {model.asnBars.length === 0 ? (
                        <p className="stage2-empty-inline">No BGP ASNs resolved in current scope.</p>
                      ) : (
                        <div className="stage2-chart-box">
                          <ResponsiveContainer
                            width="100%"
                            height={Math.max(240, model.asnBars.length * 46)}
                          >
                            <BarChart
                              data={model.asnBars}
                              layout="vertical"
                              margin={{ top: 10, right: 20, left: 10, bottom: 10 }}
                            >
                              <CartesianGrid
                                stroke="rgba(148, 163, 184, 0.1)"
                                strokeDasharray="3 3"
                                horizontal={false}
                              />
                              <XAxis
                                type="number"
                                allowDecimals={false}
                                tick={{
                                  fill: '#94A3B8',
                                  fontSize: 11,
                                  fontFamily: 'JetBrains Mono, monospace',
                                }}
                                axisLine={{ stroke: '#1e2430' }}
                                tickLine={false}
                              />
                              <YAxis
                                type="category"
                                dataKey="shortLabel"
                                width={196}
                                tick={{
                                  fill: '#CBD5E1',
                                  fontSize: 11,
                                  fontFamily: 'JetBrains Mono, monospace',
                                }}
                                axisLine={false}
                                tickLine={false}
                              />
                              <Tooltip
                                content={<AsnTooltip />}
                                cursor={{ fill: 'rgba(56, 189, 248, 0.06)' }}
                              />
                              <Bar
                                dataKey="hosts"
                                fill="#0EA5E9"
                                radius={[0, 3, 3, 0]}
                                barSize={16}
                                isAnimationActive={!reducedMotion}
                              />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}
                    </section>
                  </div>

                  {/* Protocol Coverage + Verified Inventory */}
                  <div className="stage2-charts-two">
                    <section className="stage2-panel" aria-label="Protocol and registration posture">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Protocol &amp; Age Coverage</h4>
                          <p className="stage2-panel-sub">
                            Fraction of filtered candidates exhibiting active infrastructure signals.
                          </p>
                        </div>
                      </div>
                      <div className="stage2-posture-list">
                        {[
                          { label: 'DNS A / AAAA Resolved', count: model.resolvedCount },
                          { label: 'Active TLS Leaf Certificate', count: model.tlsCount },
                          { label: 'MX Mail Routing Active', count: model.mxCount },
                          { label: 'SPF / DMARC Policy Present', count: model.spfOrDmarcCount },
                          { label: 'Fresh RDAP Registration (<= 30d)', count: model.freshRegCount },
                        ].map((row) => {
                          const total = Math.max(1, model.filteredFindings.length);
                          const pct = Math.round((row.count / total) * 100);
                          return (
                            <div key={row.label} className="stage2-posture-row">
                              <div className="stage2-posture-head">
                                <span>{row.label}</span>
                                <span className="stage2-posture-num">
                                  {row.count}/{model.filteredFindings.length} ({pct}%)
                                </span>
                              </div>
                              <div className="stage2-posture-track" aria-hidden="true">
                                <span
                                  className="stage2-posture-fill"
                                  style={{ width: `${pct}%` }}
                                />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </section>

                    <section className="stage2-panel" aria-label="Resolved IPs, TLS issuers and registrars">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Resolved Network &amp; CA Inventory</h4>
                          <p className="stage2-panel-sub">
                            Distinct IPv4 netblocks, certificate authorities, and RDAP registrars.
                          </p>
                        </div>
                      </div>
                      <div className="stage2-inventory-groups">
                        <div className="stage2-inv-group">
                          <div className="stage2-inv-title">Resolved IPs ({model.uniqueIps.length})</div>
                          {model.uniqueIps.map((item) => (
                            <div key={item.ip} className="stage2-inv-row">
                              <span className="stage2-inv-key">{item.ip}</span>
                              <span className="stage2-inv-val">
                                {item.country} · {item.asn} · {item.domains.length}{' '}
                                {item.domains.length === 1 ? 'domain' : 'domains'}
                              </span>
                            </div>
                          ))}
                        </div>
                        <div className="stage2-inv-group">
                          <div className="stage2-inv-title">TLS Issuers ({model.uniqueTls.length})</div>
                          {model.uniqueTls.map((tls) => (
                            <div key={tls.issuer} className="stage2-inv-row">
                              <span className="stage2-inv-key">{tls.issuer}</span>
                              <span className="stage2-inv-val">
                                {tls.domains.length} {tls.domains.length === 1 ? 'host' : 'hosts'}
                                {tls.expires ? ` · exp ${tls.expires}` : ''}
                              </span>
                            </div>
                          ))}
                        </div>
                        <div className="stage2-inv-group">
                          <div className="stage2-inv-title">
                            Registrars ({model.uniqueRegistrars.length})
                          </div>
                          {model.uniqueRegistrars.map((reg) => (
                            <div key={reg.registrar} className="stage2-inv-row">
                              <span className="stage2-inv-key">{reg.registrar}</span>
                              <span className="stage2-inv-val">
                                {reg.domains.length} {reg.domains.length === 1 ? 'domain' : 'domains'}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    </section>
                  </div>
                </div>
              )}

              {/* TAB 4: MAIL SHIELD (LIVE /api/mail-shield/audit + SCAN MAIL POSTURE) */}
              {activeTab === 'mail' && (
                <div className="stage2-tab-stack">
                  <div className="stage2-kpi-grid" aria-label="Mail Shield posture summary">
                    <div className="stage2-kpi-card">
                      <span className="stage2-kpi-label">MX Routing Active</span>
                      <div className="stage2-kpi-value">{model.mxCount}</div>
                      <span className="stage2-kpi-sub">
                        {model.mxWithoutDmarcCount} active MX without DMARC
                      </span>
                    </div>
                    <div className="stage2-kpi-card">
                      <span className="stage2-kpi-label">SPF / DMARC Policy</span>
                      <div className="stage2-kpi-value">{model.spfObservedCount}</div>
                      <span className="stage2-kpi-sub">
                        {model.spfObservedCount} SPF · {model.dmarcObservedCount} DMARC observed
                      </span>
                    </div>
                    <div className="stage2-kpi-card">
                      <span className="stage2-kpi-label">Mail Exposure Signals</span>
                      <div className="stage2-kpi-value">{model.mailSignalHitCount}</div>
                      <span className="stage2-kpi-sub">
                        Lookalikes with mail-host or spoofing indicators
                      </span>
                    </div>
                    <div className="stage2-kpi-card">
                      <span className="stage2-kpi-label">Mail Shield Audit Status</span>
                      <div className="stage2-kpi-value">
                        {activeMailAudit
                          ? activeMailAudit.findings.length
                          : auditStatus === 'loading'
                            ? '…'
                            : '0'}
                      </div>
                      <span className="stage2-kpi-sub">
                        {activeMailAudit
                          ? `${activeMailAudit.domain} · ${activeMailAudit.dns_queries_used} DNS (${activeMailAudit.runtime_seconds}s)`
                          : auditStatus === 'loading'
                            ? `Checking ${cleanAuditTarget}…`
                            : 'Run audit via /api/mail-shield/audit'}
                      </span>
                    </div>
                  </div>

                  {/* Live Backend Mail Shield Audit Workspace */}
                  <section
                    className="stage2-panel"
                    aria-label="Mail Shield domain audit"
                  >
                    <div className="stage2-panel-head">
                      <div>
                        <h4 className="stage2-panel-title">
                          Live Mail Shield Domain Audit
                        </h4>
                        <p className="stage2-panel-sub">
                          Queries SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and MX records via{' '}
                          <code>/api/mail-shield/audit</code>.
                        </p>
                      </div>

                      <div
                        className="stage2-mail-target-switch"
                        role="group"
                        aria-label="Quick Mail Shield targets"
                      >
                        <button
                          type="button"
                          className={`stage2-ctrl-btn${
                            cleanAuditTarget === cleanBrand ? ' is-primary' : ''
                          }`}
                          onClick={() => openMailShieldForDomain(brand)}
                        >
                          Root: {brand}
                        </button>
                        {cleanActiveDomain && cleanActiveDomain !== cleanBrand && (
                          <button
                            type="button"
                            className={`stage2-ctrl-btn${
                              cleanAuditTarget === cleanActiveDomain ? ' is-primary' : ''
                            }`}
                            onClick={() =>
                              openMailShieldForDomain(model.activeFinding!.domain)
                            }
                          >
                            Selected: {model.activeFinding!.domain}
                          </button>
                        )}
                      </div>
                    </div>

                    <form className="stage2-mail-audit-form" onSubmit={handleMailAuditSubmit}>
                      <div className="stage2-mail-field">
                        <label htmlFor="stage2-mail-domain-input">Audit Domain</label>
                        <input
                          id="stage2-mail-domain-input"
                          type="text"
                          value={auditDomainInput}
                          onChange={(e) => setAuditDomainInput(e.target.value)}
                          placeholder={brand}
                          maxLength={253}
                          spellCheck={false}
                          autoCapitalize="none"
                          required
                        />
                      </div>

                      <div className="stage2-mail-field">
                        <label htmlFor="stage2-mail-selectors-input">
                          DKIM Selectors (optional, max 8)
                        </label>
                        <input
                          id="stage2-mail-selectors-input"
                          type="text"
                          value={dkimSelectorsInput}
                          onChange={(e) => setDkimSelectorsInput(e.target.value)}
                          placeholder="default, google, selector1"
                          maxLength={2031}
                          spellCheck={false}
                          autoCapitalize="none"
                        />
                      </div>

                      <button
                        type="submit"
                        className="stage2-ctrl-btn is-primary stage2-mail-submit-btn"
                        disabled={auditStatus === 'loading' || !auditDomainInput.trim()}
                      >
                        <RefreshCw
                          size={13}
                          className={auditStatus === 'loading' ? 'stage2-spin' : ''}
                          aria-hidden="true"
                        />
                        <span>
                          {auditStatus === 'loading' ? 'Auditing DNS…' : 'Run Mail Shield Audit'}
                        </span>
                      </button>
                    </form>

                    {/* Loading Skeleton State */}
                    {auditStatus === 'loading' && (
                      <div className="stage2-mail-skeleton" role="status" aria-live="polite">
                        <div className="stage2-mail-status-line">
                          Querying live MX, SPF, DKIM, DMARC, MTA-STS, and TLS-RPT records for{' '}
                          <strong>{cleanAuditTarget}</strong>…
                        </div>
                        <div className="stage2-mail-checks-grid" aria-hidden="true">
                          {['MX', 'SPF', 'DMARC', 'DKIM', 'MTA-STS', 'TLS-RPT'].map((label) => (
                            <div key={label} className="stage2-mail-check-card is-skeleton">
                              <div className="stage2-skel-bar is-short" />
                              <div className="stage2-skel-bar is-long" />
                              <div className="stage2-skel-bar is-med" />
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Explicit Error / Unauthenticated / Rate-Limited State (zero fabricated checks) */}
                    {auditStatus === 'error' && auditError && (
                      <div className="stage2-mail-alert" role="alert">
                        <div className="stage2-mail-alert-copy">
                          <strong>Mail Shield audit unavailable:</strong> {auditError}
                          <span className="stage2-mail-alert-sub">
                            Scan-level MX, SPF, DMARC, and mail-risk observations extracted from
                            domain findings remain displayed below without synthetic data.
                          </span>
                        </div>
                        <button
                          type="button"
                          className="stage2-ctrl-btn"
                          onClick={() => void runMailAudit(auditDomainInput, dkimSelectorsInput)}
                        >
                          <RefreshCw size={13} aria-hidden="true" />
                          <span>Retry Audit</span>
                        </button>
                      </div>
                    )}

                    {/* Empty / Idle State */}
                    {!activeMailAudit && auditStatus === 'idle' && (
                      <div className="stage2-mail-empty" role="status">
                        <span>
                          Select the root brand or any lookalike candidate and click{' '}
                          <strong>Run Mail Shield Audit</strong> to retrieve real-time SPF, DKIM, DMARC,
                          MTA-STS, TLS-RPT, and MX verification records.
                        </span>
                      </div>
                    )}

                    {/* Populated Backend MailAudit Findings */}
                    {activeMailAudit && auditStatus !== 'loading' && (
                      <div className="stage2-mail-audit-results">
                        <div className="stage2-mail-audit-meta">
                          <span>
                            Target: <strong>{activeMailAudit.domain}</strong>
                          </span>
                          <span aria-hidden="true">·</span>
                          <span>{activeMailAudit.findings.length} protocol checks</span>
                          <span aria-hidden="true">·</span>
                          <span>{activeMailAudit.dns_queries_used} DNS queries</span>
                          <span aria-hidden="true">·</span>
                          <span>{activeMailAudit.runtime_seconds}s</span>
                        </div>

                        <div className="stage2-mail-checks-grid">
                          {activeMailAudit.findings.map((finding, idx) => (
                            <article
                              key={`${finding.check_type}-${finding.selector ?? idx}`}
                              className="stage2-mail-check-card"
                            >
                              <div className="stage2-mail-check-head">
                                <div className="stage2-mail-check-title-wrap">
                                  <h5 className="stage2-mail-check-title">
                                    {MAIL_CHECK_NAMES[finding.check_type]}
                                    {finding.selector ? ` · ${finding.selector}` : ''}
                                  </h5>
                                  <span className="stage2-mail-check-meta">
                                    {finding.configuration_status} · {finding.severity} severity ·{' '}
                                    {finding.confidence} confidence
                                  </span>
                                </div>
                                <span
                                  className="stage2-mail-status"
                                  data-status={finding.status}
                                >
                                  {MAIL_STATUS_LABELS[finding.status]}
                                </span>
                              </div>

                              <p className="stage2-mail-check-exp">{finding.explanation}</p>
                              <p className="stage2-mail-check-rec">
                                <strong>Action:</strong> {finding.recommendation}
                              </p>

                              {finding.evidence.length > 0 && (
                                <details className="stage2-mail-evidence">
                                  <summary>
                                    DNS Query Evidence ({finding.evidence.length})
                                  </summary>
                                  <ul className="stage2-mail-evidence-list">
                                    {finding.evidence.map((ev, evIdx) => (
                                      <li key={`${ev.query_name}-${evIdx}`}>
                                        <div className="stage2-mail-ev-head">
                                          <code>{ev.query_name}</code>
                                          <span>
                                            {ev.record_type} ·{' '}
                                            {ev.lookup_status.replaceAll('_', ' ')}
                                          </span>
                                        </div>
                                        {ev.detail && (
                                          <p className="stage2-mail-ev-detail">{ev.detail}</p>
                                        )}
                                        {ev.records.map((rec, rIdx) => (
                                          <pre key={rIdx} className="stage2-mail-ev-pre">
                                            {rec}
                                          </pre>
                                        ))}
                                      </li>
                                    ))}
                                  </ul>
                                </details>
                              )}
                            </article>
                          ))}
                        </div>

                        {activeMailAudit.limitations.length > 0 && (
                          <div className="stage2-mail-limitations">
                            <div className="stage2-proof-col-title">Audit Limitations</div>
                            <ul>
                              {activeMailAudit.limitations.map((item) => (
                                <li key={item}>{item}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    )}
                  </section>

                  {/* Lookalike Mail Exposure Chart + Scan-Level Mail Ledger */}
                  <div className="stage2-charts-two">
                    <section
                      className="stage2-panel"
                      aria-label="Lookalike mail exposure distribution"
                    >
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">
                            Lookalike Mail &amp; Spoofing Exposure
                          </h4>
                          <p className="stage2-panel-sub">
                            Grounded strictly in observed MX, SPF, DMARC, and mail-risk signals.
                          </p>
                        </div>
                      </div>
                      <div className="stage2-chart-box">
                        <ResponsiveContainer width="100%" height={268}>
                          <BarChart
                            data={model.mailExposureBars}
                            margin={{ top: 18, right: 18, left: 6, bottom: 26 }}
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
                                fontSize: 10.5,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={{ stroke: '#1e2430' }}
                              tickLine={false}
                              interval={0}
                              tickMargin={8}
                            />
                            <YAxis
                              allowDecimals={false}
                              width={36}
                              tick={{
                                fill: '#94A3B8',
                                fontSize: 11,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={false}
                              tickLine={false}
                            />
                            <Tooltip
                              content={<CountBarTooltip />}
                              cursor={{ fill: 'rgba(56, 189, 248, 0.08)' }}
                            />
                            <Bar
                              dataKey="count"
                              fill="#38BDF8"
                              radius={[3, 3, 0, 0]}
                              maxBarSize={36}
                              isAnimationActive={!reducedMotion}
                            />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    </section>

                    <section
                      className="stage2-panel"
                      aria-label="Evaluated lookalikes mail posture ledger"
                    >
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Lookalike Mail Posture Ledger</h4>
                          <p className="stage2-panel-sub">
                            Click <strong>Audit</strong> on any lookalike domain to run live Mail
                            Shield checks.
                          </p>
                        </div>
                      </div>

                      {model.mailPostureRows.length === 0 ? (
                        <p className="stage2-empty-inline">
                          No lookalike findings match the current filter.
                        </p>
                      ) : (
                        <div className="stage2-table-wrap">
                          <table className="stage2-table">
                            <thead>
                              <tr>
                                <th>Lookalike Domain</th>
                                <th>MX Routing</th>
                                <th>SPF</th>
                                <th>DMARC</th>
                                <th>Status</th>
                                <th>Action</th>
                              </tr>
                            </thead>
                            <tbody>
                              {model.mailPostureRows.map((row) => {
                                const isAudited = Boolean(
                                  auditsByDomain[normalizeMailTarget(row.domain)]
                                );
                                return (
                                  <tr
                                    key={row.domain}
                                    className={
                                      model.activeFinding?.domain === row.domain
                                        ? 'is-selected'
                                        : ''
                                    }
                                    onClick={() => onSelectDomain(row.domain)}
                                  >
                                    <td className="stage2-td-mono">
                                      <Stage2DiffDomain brand={brand} domain={row.domain} />
                                    </td>
                                    <td className="stage2-td-mono">
                                      {!row.hasFacts
                                        ? 'NXDOMAIN'
                                        : row.mxRecords.length > 0
                                          ? row.mxRecords.join(', ')
                                          : 'No MX'}
                                    </td>
                                    <td className="stage2-td-mono">
                                      {row.spf
                                        ? truncateLabel(row.spf, 22)
                                        : row.hasSpfSignal
                                          ? 'Signal active'
                                          : 'Not observed'}
                                    </td>
                                    <td className="stage2-td-mono">
                                      {row.dmarc
                                        ? truncateLabel(row.dmarc, 20)
                                        : 'Not observed'}
                                    </td>
                                    <td className="stage2-td-mono">{row.postureLabel}</td>
                                    <td>
                                      <button
                                        type="button"
                                        className="stage2-inline-link"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          onSelectDomain(row.domain);
                                          openMailShieldForDomain(row.domain);
                                        }}
                                      >
                                        {isAudited ? 'View Audit' : 'Audit'}
                                      </button>
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </section>
                  </div>
                </div>
              )}

              {/* TAB 5: PROOF & SIGNALS */}
              {activeTab === 'proof' && (
                <div className="stage2-tab-stack">
                  <div className="stage2-charts-two">
                    <section className="stage2-panel" aria-label="Signal weight contributions">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Cumulative Signal Weights</h4>
                          <p className="stage2-panel-sub">
                            Top contributing indicators summed by point weight across filtered domains.
                          </p>
                        </div>
                      </div>
                      {model.signalBars.length === 0 ? (
                        <p className="stage2-empty-inline">No weighted signals in current scope.</p>
                      ) : (
                        <div className="stage2-chart-box">
                          <ResponsiveContainer
                            width="100%"
                            height={Math.max(244, model.signalBars.length * 36)}
                          >
                            <BarChart
                              data={model.signalBars}
                              layout="vertical"
                              margin={{ top: 8, right: 20, left: 10, bottom: 8 }}
                            >
                              <CartesianGrid
                                stroke="rgba(148, 163, 184, 0.1)"
                                strokeDasharray="3 3"
                                horizontal={false}
                              />
                              <XAxis
                                type="number"
                                tick={{
                                  fill: '#94A3B8',
                                  fontSize: 11,
                                  fontFamily: 'JetBrains Mono, monospace',
                                }}
                                axisLine={{ stroke: '#1e2430' }}
                                tickLine={false}
                              />
                              <YAxis
                                type="category"
                                dataKey="shortLabel"
                                width={196}
                                tick={{
                                  fill: '#CBD5E1',
                                  fontSize: 11,
                                  fontFamily: 'JetBrains Mono, monospace',
                                }}
                                axisLine={false}
                                tickLine={false}
                              />
                              <Tooltip
                                content={<SignalTooltip />}
                                cursor={{ fill: 'rgba(56, 189, 248, 0.06)' }}
                              />
                              <Bar
                                dataKey="totalPoints"
                                fill="#38BDF8"
                                radius={[0, 3, 3, 0]}
                                barSize={15}
                                isAnimationActive={!reducedMotion}
                              />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}
                    </section>

                    <section className="stage2-panel" aria-label="Signal provenance summary">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Evidence Provenance Mix</h4>
                          <p className="stage2-panel-sub">
                            Total weighted score contribution grouped by telemetry source layer.
                          </p>
                        </div>
                      </div>
                      <div className="stage2-prov-grid">
                        {model.provenanceSummary.map((item) => {
                          const maxPts = Math.max(1, model.provenanceSummary[0]?.points ?? 1);
                          const pct = Math.round((item.points / maxPts) * 100);
                          return (
                            <div key={item.provenance} className="stage2-prov-card">
                              <div className="stage2-prov-card-top">
                                <span className="stage2-prov-name">
                                  {item.provenance.toUpperCase()}
                                </span>
                                <span className="stage2-prov-score">+{item.points} pts</span>
                              </div>
                              <div className="stage2-posture-track" aria-hidden="true">
                                <span
                                  className="stage2-posture-fill"
                                  style={{ width: `${pct}%` }}
                                />
                              </div>
                              <div className="stage2-prov-hits">
                                {item.hits}{' '}
                                {item.hits === 1 ? 'attributed signal' : 'attributed signals'}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </section>
                  </div>

                  {/* Dedicated Risks, Proof & Mail Shield Split Inspector */}
                  {model.activeFinding && (
                    <section
                      className="stage2-proof-inspector"
                      aria-label="Dedicated domain risks, mail shield, and proof inspector"
                    >
                      <div
                        className="stage2-proof-rail"
                        role="listbox"
                        aria-label="Select candidate for proof review"
                      >
                        <div className="stage2-proof-rail-head">
                          <span>Lookalike Targets</span>
                          <span>{model.filteredFindings.length}</span>
                        </div>
                        {model.filteredFindings.map((f) => {
                          const isCurrent = f.domain === model.activeFinding?.domain;
                          const pTier = primaryTier(f);
                          return (
                            <button
                              key={f.domain}
                              type="button"
                              role="option"
                              aria-selected={isCurrent}
                              className={`stage2-proof-item${isCurrent ? ' is-active' : ''}`}
                              onClick={() => onSelectDomain(f.domain)}
                            >
                              <span className="stage2-proof-item-domain">
                                <Stage2DiffDomain brand={brand} domain={f.domain} />
                              </span>
                              <span className="stage2-proof-item-score" data-tier={pTier}>
                                {f.score}
                              </span>
                            </button>
                          );
                        })}
                      </div>

                      <div className="stage2-proof-body">
                        <div className="stage2-proof-head">
                          <div>
                            <div className="stage2-proof-kicker">
                              <ShieldAlert size={13} aria-hidden="true" />
                              <span>
                                {formatPrimaryTier(model.activeFinding)} ·{' '}
                                {formatStatusLabel(model.activeFinding.status)}
                              </span>
                            </div>
                            <h4 className="stage2-proof-domain">
                              <Stage2DiffDomain
                                brand={brand}
                                domain={model.activeFinding.domain}
                              />
                            </h4>
                            <p className="stage2-proof-meta">
                              Vector: {model.activeFinding.mutation_type} · Lexical Similarity:{' '}
                              {model.activeFinding.similarity_pct}% · Technique:{' '}
                              {model.activeFinding.candidate.technique}
                            </p>
                          </div>
                          <div className="stage2-proof-score-box">
                            <span
                              className="stage2-proof-score-num"
                              data-tier={primaryTier(model.activeFinding)}
                            >
                              {model.activeFinding.score}
                            </span>
                            <span className="stage2-proof-score-denom">/ 100 RISK</span>
                          </div>
                        </div>

                        {activeProofProvenance.length > 0 && (
                          <div className="stage2-prov-strip">
                            {activeProofProvenance.map((p) => (
                              <div key={p.provenance} className="stage2-prov-tag">
                                <span className="stage2-prov-tag-k">
                                  {p.provenance.toUpperCase()}
                                </span>
                                <span className="stage2-prov-tag-v">+{p.points} pts</span>
                              </div>
                            ))}
                          </div>
                        )}

                        <div className="stage2-proof-split">
                          {/* RISKS COLUMN */}
                          <div className="stage2-proof-col">
                            <div className="stage2-proof-col-title">
                              Risks &amp; Weighted Signals ({model.activeFinding.signals.length})
                            </div>
                            {model.activeFinding.signals.length === 0 ? (
                              <p className="stage2-empty-inline">
                                No weighted risk signals attributed to this candidate.
                              </p>
                            ) : (
                              <ul className="stage2-signal-list">
                                {model.activeFinding.signals.map((sig) => (
                                  <li
                                    key={`${sig.key}-${sig.label}`}
                                    className="stage2-signal-card"
                                  >
                                    <div className="stage2-signal-top">
                                      <span className="stage2-signal-label">
                                        {sig.label || sig.key}
                                      </span>
                                      <span
                                        className="stage2-signal-pts"
                                        data-tier={primaryTier(model.activeFinding!)}
                                      >
                                        +{sig.points}
                                      </span>
                                    </div>
                                    <div className="stage2-signal-ev">
                                      <span>{(sig.provenance || 'observed').toUpperCase()}</span>
                                      {sig.evidence ? <span> · Proof: {sig.evidence}</span> : null}
                                    </div>
                                  </li>
                                ))}
                              </ul>
                            )}

                            {model.activeFinding.business_impact?.summary && (
                              <div className="stage2-assessment-note">
                                <strong>Risk Assessment:</strong>{' '}
                                {model.activeFinding.business_impact.summary}
                              </div>
                            )}
                          </div>

                          {/* PROOF COLUMN */}
                          <div className="stage2-proof-col">
                            <div className="stage2-proof-col-title">Verified Protocol Proof</div>
                            {model.activeFinding.facts ? (
                              <dl className="stage2-facts-dl">
                                <div className="stage2-fact-row">
                                  <dt>Primary IP</dt>
                                  <dd>{getPrimaryIp(model.activeFinding)}</dd>
                                </div>
                                <div className="stage2-fact-row">
                                  <dt>ASN / Network</dt>
                                  <dd>
                                    {[
                                      model.activeFinding.facts.asn,
                                      model.activeFinding.facts.asn_org,
                                    ]
                                      .filter(Boolean)
                                      .join(' · ') || 'No ASN attributed'}
                                  </dd>
                                </div>
                                <div className="stage2-fact-row">
                                  <dt>Jurisdiction</dt>
                                  <dd>
                                    {[
                                      model.activeFinding.facts.country,
                                      model.activeFinding.facts.region,
                                    ]
                                      .filter(Boolean)
                                      .join(' · ') || 'Unmapped'}
                                  </dd>
                                </div>
                                <div className="stage2-fact-row">
                                  <dt>RDAP Age / Reg</dt>
                                  <dd>
                                    {model.activeFinding.facts.created_days_ago != null
                                      ? `${model.activeFinding.facts.created_days_ago}d`
                                      : 'Age unverified'}{' '}
                                    · {model.activeFinding.facts.registrar || 'No registrar record'}
                                  </dd>
                                </div>
                                <div className="stage2-fact-row">
                                  <dt>TLS Certificate</dt>
                                  <dd>
                                    {model.activeFinding.facts.tls_issuer || 'No TLS observed'}
                                    {model.activeFinding.facts.tls_not_after
                                      ? ` (exp ${model.activeFinding.facts.tls_not_after.slice(0, 10)})`
                                      : ''}
                                  </dd>
                                </div>
                                <div className="stage2-fact-row">
                                  <dt>TLS Fingerprint</dt>
                                  <dd>
                                    {model.activeFinding.facts.tls_fingerprint || 'Not recorded'}
                                  </dd>
                                </div>
                                <div className="stage2-fact-row">
                                  <dt>Mail / MX &amp; SPF</dt>
                                  <dd>
                                    {model.activeFinding.facts.mx_records.length > 0
                                      ? model.activeFinding.facts.mx_records.join(', ')
                                      : 'No MX records'}
                                    {model.activeFinding.facts.spf
                                      ? ` · SPF: ${model.activeFinding.facts.spf}`
                                      : ''}
                                  </dd>
                                </div>
                                <div className="stage2-fact-row">
                                  <dt>Nameservers</dt>
                                  <dd>
                                    {model.activeFinding.facts.ns_records.length > 0
                                      ? model.activeFinding.facts.ns_records.join(', ')
                                      : 'None observed'}
                                  </dd>
                                </div>
                                <div className="stage2-fact-row">
                                  <dt>Abuse / Source</dt>
                                  <dd>
                                    {model.activeFinding.facts.abuse_contact || 'N/A'} ·{' '}
                                    {model.activeFinding.facts.source} (
                                    {model.activeFinding.facts.dns_status})
                                  </dd>
                                </div>
                              </dl>
                            ) : (
                              <p className="stage2-empty-inline">
                                NXDOMAIN / unresolved — no DNS, ASN, RDAP, or TLS records active.
                              </p>
                            )}

                            {(model.activeFinding.confidence_score != null ||
                              model.activeFinding.confidence_factors.length > 0 ||
                              model.activeFinding.confidence_missing.length > 0) && (
                              <div className="stage2-assessment-note">
                                {model.activeFinding.confidence_score != null && (
                                  <div>
                                    <strong>Confidence:</strong>{' '}
                                    {model.activeFinding.confidence_score}/100 (
                                    {model.activeFinding.confidence_level || 'N/A'})
                                  </div>
                                )}
                                {model.activeFinding.confidence_factors.length > 0 && (
                                  <div>
                                    <strong>Factors:</strong>{' '}
                                    {model.activeFinding.confidence_factors.join('; ')}
                                  </div>
                                )}
                                {model.activeFinding.confidence_missing.length > 0 && (
                                  <div>
                                    <strong>Gaps:</strong>{' '}
                                    {model.activeFinding.confidence_missing.join('; ')}
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        </div>

                        {/* Mail Shield Summary Band Inside Proof Inspector */}
                        <div className="stage2-proof-mail-card">
                          <div className="stage2-proof-mail-head">
                            <div>
                              <div className="stage2-proof-col-title">
                                Mail Shield &amp; Email Impersonation Exposure
                              </div>
                              <div className="stage2-proof-mail-sub">
                                {activeProofMailAudit
                                  ? `Live Mail Shield audit recorded for ${activeProofMailAudit.domain} (${activeProofMailAudit.findings.length} checks)`
                                  : `Scan-level MX, SPF, DMARC & mail-signal posture for ${model.activeFinding.domain}`}
                              </div>
                            </div>
                            <button
                              type="button"
                              className="stage2-inline-link"
                              onClick={() =>
                                openMailShieldForDomain(model.activeFinding!.domain)
                              }
                            >
                              Open Mail Shield Audit
                            </button>
                          </div>

                          <div className="stage2-proof-mail-grid">
                            <div className="stage2-proof-mail-cell">
                              <span>MX Routing</span>
                              <strong>
                                {!model.activeFinding.facts
                                  ? 'NXDOMAIN'
                                  : model.activeFinding.facts.mx_records.length > 0
                                    ? model.activeFinding.facts.mx_records.join(', ')
                                    : 'No MX observed'}
                              </strong>
                            </div>
                            <div className="stage2-proof-mail-cell">
                              <span>SPF Policy</span>
                              <strong>
                                {model.activeFinding.facts?.spf
                                  ? model.activeFinding.facts.spf
                                  : model.activeFinding.signals.some(
                                        (s) => s.key === 'mail_spf_active'
                                      )
                                    ? 'SPF active (signal)'
                                    : 'Not observed'}
                              </strong>
                            </div>
                            <div className="stage2-proof-mail-cell">
                              <span>DMARC Policy</span>
                              <strong>
                                {model.activeFinding.facts?.dmarc
                                  ? model.activeFinding.facts.dmarc
                                  : model.activeFinding.signals.some(
                                        (s) => s.key === 'mx_without_dmarc'
                                      )
                                    ? 'Absent (MX unprotected)'
                                    : 'Not observed'}
                              </strong>
                            </div>
                            <div className="stage2-proof-mail-cell">
                              <span>MTA-STS / DKIM / TLS-RPT</span>
                              <strong>
                                {activeProofMailAudit
                                  ? activeProofMailAudit.findings
                                      .filter(
                                        (mf) =>
                                          mf.check_type === 'mta_sts' ||
                                          mf.check_type === 'dkim' ||
                                          mf.check_type === 'tls_rpt'
                                      )
                                      .map(
                                        (mf) =>
                                          `${MAIL_CHECK_NAMES[mf.check_type]}: ${MAIL_STATUS_LABELS[mf.status]}`
                                      )
                                      .join(' · ') || 'Audited'
                                  : 'Run live Mail Shield audit'}
                              </strong>
                            </div>
                          </div>
                        </div>
                      </div>
                    </section>
                  )}
                </div>
              )}

              {/* TAB 6: EXPORT & DOSSIER */}
              {activeTab === 'export' && (
                <div className="stage2-tab-stack">
                  <div className="stage2-charts-two">
                    <section className="stage2-panel" aria-label="Evidence completeness chart">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Evidence Artifact Coverage</h4>
                          <p className="stage2-panel-sub">
                            Record counts included in the exported dossier for {brand}.
                          </p>
                        </div>
                      </div>
                      <div className="stage2-chart-box">
                        <ResponsiveContainer width="100%" height={248}>
                          <BarChart
                            data={model.completenessBars}
                            margin={{ top: 16, right: 16, left: 6, bottom: 24 }}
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
                                fontSize: 10.5,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={{ stroke: '#1e2430' }}
                              tickLine={false}
                              interval={0}
                              tickMargin={8}
                            />
                            <YAxis
                              allowDecimals={false}
                              width={36}
                              tick={{
                                fill: '#94A3B8',
                                fontSize: 11,
                                fontFamily: 'JetBrains Mono, monospace',
                              }}
                              axisLine={false}
                              tickLine={false}
                            />
                            <Tooltip
                              content={<CountBarTooltip />}
                              cursor={{ fill: 'rgba(56, 189, 248, 0.08)' }}
                            />
                            <Bar
                              dataKey="count"
                              fill="#38BDF8"
                              radius={[3, 3, 0, 0]}
                              maxBarSize={36}
                              isAnimationActive={!reducedMotion}
                            />
                          </BarChart>
                        </ResponsiveContainer>
                      </div>
                    </section>

                    <section className="stage2-panel" aria-label="Export actions matrix">
                      <div className="stage2-panel-head">
                        <div>
                          <h4 className="stage2-panel-title">Portable Export Package</h4>
                          <p className="stage2-panel-sub">
                            Download structured CSV, JSON, or TXT dossiers including Mail Shield
                            audit records when executed.
                          </p>
                        </div>
                      </div>

                      <div className="stage2-export-matrix">
                        <div className="stage2-export-card">
                          <div className="stage2-export-card-title">Complete Scan Report</div>
                          <p className="stage2-export-card-desc">
                            All {model.allFindings.length} evaluated domains, {results.geo.length}{' '}
                            regions, {Object.keys(auditsByDomain).length} live Mail Shield audit(s),
                            and weighted signals.
                          </p>
                          <div className="stage2-export-btn-row">
                            <button
                              type="button"
                              className="stage2-ctrl-btn"
                              onClick={() => handleScopedExport('csv', 'full')}
                            >
                              <FileSpreadsheet size={13} aria-hidden="true" />
                              <span>Full CSV</span>
                            </button>
                            <button
                              type="button"
                              className="stage2-ctrl-btn"
                              onClick={() => handleScopedExport('json', 'full')}
                            >
                              <FileJson size={13} aria-hidden="true" />
                              <span>Full JSON</span>
                            </button>
                            <button
                              type="button"
                              className="stage2-ctrl-btn"
                              onClick={() => handleScopedExport('txt', 'full')}
                            >
                              <FileText size={13} aria-hidden="true" />
                              <span>Full TXT</span>
                            </button>
                            <button
                              type="button"
                              className="stage2-ctrl-btn is-primary"
                              onClick={handleExportAllFormats}
                            >
                              <Download size={13} aria-hidden="true" />
                              <span>Export All Formats</span>
                            </button>
                          </div>
                        </div>

                        {searchQuery.trim() && (
                          <div className="stage2-export-card">
                            <div className="stage2-export-card-title">
                              Filtered Subset ({model.filteredFindings.length} domains)
                            </div>
                            <p className="stage2-export-card-desc">
                              Scoped strictly to search query &ldquo;{searchQuery.trim()}&rdquo;.
                            </p>
                            <div className="stage2-export-btn-row">
                              <button
                                type="button"
                                className="stage2-ctrl-btn"
                                onClick={() => handleScopedExport('csv', 'tab')}
                              >
                                <span>Filtered CSV</span>
                              </button>
                              <button
                                type="button"
                                className="stage2-ctrl-btn"
                                onClick={() => handleScopedExport('json', 'tab')}
                              >
                                <span>Filtered JSON</span>
                              </button>
                              <button
                                type="button"
                                className="stage2-ctrl-btn"
                                onClick={() => handleScopedExport('txt', 'tab')}
                              >
                                <span>Filtered TXT</span>
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                    </section>
                  </div>

                  {/* Live Dossier Preview */}
                  <section className="stage2-panel" aria-label="Dossier payload preview">
                    <div className="stage2-panel-head">
                      <div>
                        <h4 className="stage2-panel-title">Live Dossier Payload Preview</h4>
                        <p className="stage2-panel-sub">
                          Exact plain-text or JSON representation generated from the scan and Mail
                          Shield dataset.
                        </p>
                      </div>
                      <div className="stage2-preview-toggle" role="group" aria-label="Preview format">
                        <button
                          type="button"
                          className={`stage2-ctrl-btn${previewFormat === 'txt' ? ' is-primary' : ''}`}
                          onClick={() => setPreviewFormat('txt')}
                        >
                          TXT Dossier
                        </button>
                        <button
                          type="button"
                          className={`stage2-ctrl-btn${previewFormat === 'json' ? ' is-primary' : ''}`}
                          onClick={() => setPreviewFormat('json')}
                        >
                          JSON Payload
                        </button>
                      </div>
                    </div>
                    <pre className="stage2-dossier-pre">
                      {previewFormat === 'txt' ? dossierTxtPreview : dossierJsonPreview}
                    </pre>
                  </section>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </section>
  );
}


