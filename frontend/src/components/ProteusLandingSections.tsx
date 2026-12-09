import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react';
import { createPortal } from 'react-dom';
import {
  ArrowRight,
  ArrowUpRight,
  BarChart3,
  Compass,
  FileJson,
  FileSpreadsheet,
  FileText,
  Network,
  RotateCcw,
  X,
} from 'lucide-react';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { GLTFLoader } from 'three/examples/jsm/loaders/GLTFLoader.js';
import { apiFetch } from '../api/client.ts';
import { readCsrfToken } from '../api/auth.ts';
import type { MailAudit } from '../api/mailShield.ts';
import { buildScanRequest } from '../api/normalize.ts';
import { navigate } from '../app/router.tsx';
import { useAuth } from '../app/auth/AuthProvider.tsx';
import { useOrganizations } from '../app/organizations/OrganizationProvider.tsx';
import { DEMO_EXAMPLE_SCAN } from '../data/demoExampleScan.ts';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';
import {
  createDomainConstellationScene,
  type DomainClusterEdgeInput,
  type DomainConstellationHandle,
  type DomainInspectSelectionInfo,
} from '../proteus/domainConstellationScene.ts';
import type {
  FindingDto,
  GeoPointDto,
  ScanResultsDto,
  Tier,
} from '../types/proteus-api.ts';
import { Reveal } from './Reveal.tsx';
import { Stage2AnalyticsView } from './Stage2AnalyticsView.tsx';
import {
  formatPrimaryTier,
  formatStatusLabel,
  getPrimaryIp,
  primaryTier,
  triggerUrlDownload,
} from './workbench/shared.tsx';

type PrimaryThreatTier = 'CRITICAL' | 'HIGH' | 'WATCH' | 'LOW' | 'UNDETERMINED';

function toPrimaryThreatTier(finding: FindingDto): PrimaryThreatTier {
  const tier = primaryTier(finding).toUpperCase();
  if (
    tier === 'CRITICAL' ||
    tier === 'HIGH' ||
    tier === 'WATCH' ||
    tier === 'LOW' ||
    tier === 'UNDETERMINED'
  ) {
    return tier;
  }
  return 'LOW';
}

interface ProteusLandingSectionsProps {
  onSelectScanner: () => void;
  onOpenHowItWorks: () => void;
}

type PreviewScanState =
  | { phase: 'idle' }
  | {
      phase: 'scanning';
      brand: string;
      progressPct: number;
      activeStepIdx: 0 | 1 | 2;
      stepLabel: string;
    }
  | {
      phase: 'results';
      brand: string;
      results: ScanResultsDto;
      fallbackNote: string;
    };

function normalizeTargetDomain(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .split(/[/?#]/)[0]
    .split(':')[0]
    .replace(/^www\./i, '')
    .replace(/\.+$/, '');

  if (!cleaned || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(cleaned)) {
    return 'example.com';
  }
  return cleaned;
}

function setNativeInputValue(input: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(
    window.HTMLInputElement.prototype,
    'value'
  )?.set;
  if (setter) {
    setter.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

function buildSimulatedFindings(brand: string): FindingDto[] {
  const dotIdx = brand.indexOf('.');
  const stem = (dotIdx > 0 ? brand.slice(0, dotIdx) : brand).replace(/[^a-z0-9-]/gi, '') || 'brand';
  const tld = dotIdx > 0 ? brand.slice(dotIdx + 1) : 'com';

  const homoglyphDomain = stem.includes('l')
    ? `${stem.replace(/l/, '1')}-login.${tld}`
    : stem.includes('o')
      ? `${stem.replace(/o/, '0')}-auth.${tld}`
      : `${stem}rn-login.${tld}`;

  const typoRepeat =
    stem.length > 2 ? `${stem}${stem[stem.length - 1]}.${tld}` : `${stem}-app.${tld}`;

  const specs: Array<{
    domain: string;
    tier: Tier;
    score: number;
    similarity: number;
    mutationType: string;
    family: string;
    technique: string;
    ip: string;
    asn: string;
    org: string;
    country: string;
    registrar: string;
    ageDays: number | null;
    mx: string[];
    tlsIssuer: string | null;
    status: FindingDto['status'];
    signals: FindingDto['signals'];
    summary: string;
  }> = [
    {
      domain: homoglyphDomain,
      tier: 'CRITICAL',
      score: 88,
      similarity: 95,
      mutationType: 'Homoglyph + Auth Lure',
      family: 'homoglyph',
      technique: 'Character substitution + credential path',
      ip: '104.21.48.112',
      asn: 'AS13335',
      org: 'Cloudflare, Inc.',
      country: 'US',
      registrar: 'Namecheap, Inc.',
      ageDays: 4,
      mx: [`10 mail.${homoglyphDomain}`],
      tlsIssuer: "Let's Encrypt R10",
      status: 'FIXTURE',
      signals: [
        {
          key: 'confusable_homoglyph',
          label: 'CONFUSABLE + LOGIN LURE',
          points: 38,
          evidence: `${homoglyphDomain}`,
          provenance: 'lexical',
        },
        {
          key: 'fresh_registration_7d',
          label: 'AGE 4D',
          points: 26,
          evidence: 'RDAP',
          provenance: 'rdap',
        },
        {
          key: 'active_tls_mx',
          label: 'TLS + MX',
          points: 24,
          evidence: "Let's Encrypt R10",
          provenance: 'tls',
        },
      ],
      summary: `Credential lookalike targeting ${brand}.`,
    },
    {
      domain: `${stem}-verify.net`,
      tier: 'HIGH',
      score: 74,
      similarity: 81,
      mutationType: 'Verification Lure',
      family: 'combosquat',
      technique: 'Verification keyword combosquat',
      ip: '45.142.212.90',
      asn: 'AS24940',
      org: 'Hetzner Online GmbH',
      country: 'DE',
      registrar: 'Hostinger Operations, UAB',
      ageDays: 19,
      mx: [],
      tlsIssuer: "Let's Encrypt E5",
      status: 'DRIFT DETECTED',
      signals: [
        {
          key: 'verify_lure',
          label: 'VERIFY LURE',
          points: 34,
          evidence: `${stem}-verify.net`,
          provenance: 'lexical',
        },
        {
          key: 'infra_drift',
          label: 'DNS + TLS DRIFT',
          points: 40,
          evidence: '45.142.212.90 (DE)',
          provenance: 'dns',
        },
      ],
      summary: `Staging lookalike with active A and TLS.`,
    },
    {
      domain: `portal-${stem}.co`,
      tier: 'HIGH',
      score: 66,
      similarity: 74,
      mutationType: 'Prefix + TLD Swap',
      family: 'tld_combo',
      technique: 'Portal prefix + .co TLD substitution',
      ip: '172.104.140.22',
      asn: 'AS63949',
      org: 'Akamai Connected Cloud',
      country: 'GB',
      registrar: 'GoDaddy.com, LLC',
      ageDays: 43,
      mx: [`10 mail.portal-${stem}.co`],
      tlsIssuer: 'Sectigo RSA Domain Validation CA',
      status: 'FIXTURE',
      signals: [
        {
          key: 'portal_tld_swap',
          label: 'PORTAL + .CO TLD',
          points: 36,
          evidence: `portal-${stem}.co`,
          provenance: 'lexical',
        },
        {
          key: 'mail_host_mx',
          label: 'MX ROUTE',
          points: 30,
          evidence: `mail.portal-${stem}.co`,
          provenance: 'dns',
        },
      ],
      summary: `Portal lookalike with MX.`,
    },
    {
      domain: `${stem}-support.org`,
      tier: 'WATCH',
      score: 56,
      similarity: 70,
      mutationType: 'Support Lure',
      family: 'combosquat',
      technique: 'Support desk lure on .org TLD',
      ip: '13.228.194.15',
      asn: 'AS16509',
      org: 'Amazon.com, Inc.',
      country: 'SG',
      registrar: 'Porkbun LLC',
      ageDays: 64,
      mx: [],
      tlsIssuer: 'Amazon RSA 2048 M02',
      status: 'FIXTURE',
      signals: [
        {
          key: 'support_keyword',
          label: 'SUPPORT LURE',
          points: 32,
          evidence: `${stem}-support.org`,
          provenance: 'lexical',
        },
        {
          key: 'cloud_edge',
          label: 'CLOUD COMPUTE',
          points: 24,
          evidence: 'AS16509 SG',
          provenance: 'rdap',
        },
      ],
      summary: `Support-themed domain.`,
    },
    {
      domain: `${stem}-billing.io`,
      tier: 'WATCH',
      score: 52,
      similarity: 68,
      mutationType: 'Billing Lure',
      family: 'combosquat',
      technique: 'Billing keyword on shared reverse-proxy ASN',
      ip: '104.21.48.112',
      asn: 'AS13335',
      org: 'Cloudflare, Inc.',
      country: 'US',
      registrar: 'Namecheap, Inc.',
      ageDays: 9,
      mx: [],
      tlsIssuer: "Let's Encrypt R10",
      status: 'FIXTURE',
      signals: [
        {
          key: 'shared_edge_asn',
          label: 'SHARED EDGE AS13335',
          points: 30,
          evidence: '104.21.48.112 (AS13335)',
          provenance: 'rdap',
        },
        {
          key: 'billing_lure',
          label: 'BILLING LURE',
          points: 22,
          evidence: `${stem}-billing.io`,
          provenance: 'lexical',
        },
      ],
      summary: `Billing lookalike sharing edge IP.`,
    },
    {
      domain: typoRepeat,
      tier: 'LOW',
      score: 18,
      similarity: 91,
      mutationType: 'Char Repeat',
      family: 'typosquat',
      technique: 'Single-character duplication typo',
      ip: '',
      asn: null as unknown as string,
      org: '',
      country: '',
      registrar: '',
      ageDays: null,
      mx: [],
      tlsIssuer: null,
      status: 'UNRESOLVED',
      signals: [
        {
          key: 'typo_edit_1',
          label: 'TYPO EDIT-1',
          points: 18,
          evidence: `NXDOMAIN`,
          provenance: 'lexical',
        },
      ],
      summary: `Unresolved typo permutation.`,
    },
  ];

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const certNotAfterIso = new Date(nowMs + 60 * 24 * 60 * 60 * 1000).toISOString();
  return specs.map((s) => ({
    brand,
    domain: s.domain,
    candidate: {
      domain: s.domain,
      ascii_form: s.domain,
      registrable: s.domain,
      family: s.family,
      rule: s.family,
      technique: s.technique,
      importance: s.tier === 'CRITICAL' ? 'Critical' : s.tier === 'HIGH' ? 'High' : 'Medium',
      weight: s.score,
      provenance: { generator: 'preview_permutation_fallback' },
    },
    facts: s.ip
      ? {
          a_records: [s.ip],
          aaaa_records: [],
          mx_records: s.mx,
          ns_records: [`ns1.${stem}-edge.net`, `ns2.${stem}-edge.net`],
          spf: s.mx.length > 0 ? `v=spf1 ip4:${s.ip} -all` : null,
          dmarc: null,
          created_days_ago: s.ageDays,
          registrar: s.registrar,
          asn: s.asn,
          asn_org: s.org,
          country: s.country,
          region: s.country,
          netblock: `${s.ip.split('.').slice(0, 3).join('.')}.0/24`,
          infra_role: 'Simulated Edge / VPS Host',
          rdns: null,
          abuse_contact: 'abuse@example.net',
          past_ips: [],
          tls_issuer: s.tlsIssuer,
          tls_subject: `CN=${s.domain}`,
          tls_sans: [s.domain],
          tls_not_before: new Date(
            nowMs - Math.max(1, s.ageDays ?? 30) * 24 * 60 * 60 * 1000
          ).toISOString(),
          tls_not_after: certNotAfterIso,
          tls_fingerprint: '4E:9A:12:08:7C:B1:33:F0',
          tls_observed_at: nowIso,
          source: 'OFFLINE FIXTURE',
          dns_status: 'fixture',
          observed_at: nowIso,
        }
      : null,
    signals: s.signals,
    tier: s.tier,
    score: s.score,
    similarity_pct: s.similarity,
    mutation_type: s.mutationType,
    status: s.status,
    osint: { intel: [], links: {} },
    osint_matrix: { sections: [], conclusions: {} },
    timeline: [],
    dna: null,
    drift: s.status === 'DRIFT DETECTED',
    drift_data: null,
    inspection: null,
    confidence_score: s.ip ? 78 : 54,
    confidence_level: s.ip ? 'MEDIUM' : 'LOW',
    confidence_factors: ['Simulated preview telemetry (offline fallback)'],
    confidence_missing: ['Live backend scan session not active'],
    business_impact: {
      impact_level: s.tier === 'CRITICAL' ? 'HIGH' : s.tier === 'HIGH' ? 'MEDIUM' : 'LOW',
      harm_categories: ['Brand Impersonation'],
      financial_exposure_level: s.tier === 'CRITICAL' ? 'HIGH' : 'MEDIUM',
      reputation_damage_potential: s.tier === 'LOW' ? 'LOW' : 'HIGH',
      affected_stakeholders: ['Security Operations'],
      recommended_remediation: ['Review DNS registration and monitor certificate issuance'],
      summary: s.summary,
    },
    signal_total: s.score,
    score_capped: false,
    initial_score: s.score,
    initial_tier: s.tier,
    initial_signals: null,
  }));
}

function lonLatToNormalized(lon: number, lat: number): [number, number] {
  return [
    Number(((lon + 180) / 360).toFixed(4)),
    Number(((90 - lat) / 180).toFixed(4)),
  ];
}

const COUNTRY_GEO_COORDS: Record<string, { name: string; coords: [number, number] }> = {
  US: { name: 'United States', coords: lonLatToNormalized(-98.58, 39.83) },
  CA: { name: 'Canada', coords: lonLatToNormalized(-106.35, 56.13) },
  BR: { name: 'Brazil', coords: lonLatToNormalized(-51.93, -14.24) },
  GB: { name: 'United Kingdom', coords: lonLatToNormalized(-3.44, 55.38) },
  NL: { name: 'Netherlands', coords: lonLatToNormalized(5.29, 52.13) },
  FR: { name: 'France', coords: lonLatToNormalized(2.21, 46.23) },
  DE: { name: 'Germany', coords: lonLatToNormalized(10.45, 51.17) },
  RO: { name: 'Romania', coords: lonLatToNormalized(24.97, 45.94) },
  RU: { name: 'Russia', coords: lonLatToNormalized(105.32, 61.52) },
  CN: { name: 'China', coords: lonLatToNormalized(104.2, 35.86) },
  SG: { name: 'Singapore', coords: lonLatToNormalized(103.82, 1.35) },
  JP: { name: 'Japan', coords: lonLatToNormalized(138.25, 36.2) },
  AU: { name: 'Australia', coords: lonLatToNormalized(133.77, -25.27) },
  IN: { name: 'India', coords: lonLatToNormalized(78.96, 20.59) },
  TR: { name: 'Turkey', coords: lonLatToNormalized(35.24, 38.96) },
  UA: { name: 'Ukraine', coords: lonLatToNormalized(31.17, 48.38) },
  PA: { name: 'Panama', coords: lonLatToNormalized(-80.78, 8.54) },
  SC: { name: 'Seychelles', coords: lonLatToNormalized(55.49, -4.68) },
  HK: { name: 'Hong Kong', coords: lonLatToNormalized(114.17, 22.32) },
  BG: { name: 'Bulgaria', coords: lonLatToNormalized(25.49, 42.73) },
  LT: { name: 'Lithuania', coords: lonLatToNormalized(23.88, 55.17) },
  SE: { name: 'Sweden', coords: lonLatToNormalized(18.64, 60.13) },
};

const TIER_SEVERITY_RANK: Record<PrimaryThreatTier, number> = {
  CRITICAL: 4,
  HIGH: 3,
  WATCH: 2,
  LOW: 1,
  UNDETERMINED: 0,
};

function deriveGeoFromFindings(findings: FindingDto[]): GeoPointDto[] {
  const buckets = new Map<string, GeoPointDto>();
  for (const f of findings) {
    const code = (f.facts?.country || '').toUpperCase();
    const meta = COUNTRY_GEO_COORDS[code];
    if (!meta) continue;
    let entry = buckets.get(code);
    if (!entry) {
      entry = {
        code,
        name: meta.name,
        coords: meta.coords,
        count: 0,
        threats: 0,
        asns: [],
        domains: [],
        evidence_tier_counts: {},
        evidence_aware_highest_severity: null,
        threat_tier_basis: 'evidence_aware',
      };
      buckets.set(code, entry);
    }
    entry.count += 1;
    const pTier = toPrimaryThreatTier(f);
    if (pTier === 'CRITICAL' || pTier === 'HIGH') {
      entry.threats += 1;
    }
    if (entry.evidence_tier_counts) {
      entry.evidence_tier_counts[pTier] = (entry.evidence_tier_counts[pTier] ?? 0) + 1;
    }
    const prevHighest = entry.evidence_aware_highest_severity;
    const prevRank =
      prevHighest && prevHighest in TIER_SEVERITY_RANK
        ? TIER_SEVERITY_RANK[prevHighest as PrimaryThreatTier]
        : 0;
    if (pTier !== 'UNDETERMINED' && TIER_SEVERITY_RANK[pTier] > prevRank) {
      entry.evidence_aware_highest_severity =
        pTier as GeoPointDto['evidence_aware_highest_severity'];
    }
    const asnLabel = f.facts?.asn
      ? `${f.facts.asn}${f.facts.asn_org ? ` ${f.facts.asn_org}` : ''}`
      : '';
    if (asnLabel && !entry.asns.includes(asnLabel)) entry.asns.push(asnLabel);
    if (!entry.domains.includes(f.domain)) entry.domains.push(f.domain);
  }
  return Array.from(buckets.values());
}

function csvCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

function buildScanCsv(
  results: ScanResultsDto,
  mailAudits: Record<string, MailAudit> = {}
): string {
  const headers = [
    'record_type',
    'domain',
    'brand',
    'primary_tier',
    'tier',
    'score',
    'similarity_pct',
    'mutation_type',
    'status',
    'primary_ip',
    'asn',
    'asn_org',
    'country',
    'registrar',
    'created_days_ago',
    'tls_issuer',
    'tls_not_after',
    'mx_records',
    'ns_records',
    'spf',
    'dmarc',
    'confidence_score',
    'confidence_level',
    'signals',
    'assessment_summary',
  ];

  const rows = results.findings.map((f) => {
    const facts = f.facts;
    const ip = getPrimaryIp(f);
    const sigSummary = f.signals
      .map((s) => `${s.label || s.key} (+${s.points}, ${s.provenance}${s.evidence ? `: ${s.evidence}` : ''})`)
      .join('; ');
    const summary =
      f.threat_assessment?.explanation?.summary ||
      f.business_impact?.summary ||
      '';
    return [
      'lookalike_finding',
      f.domain,
      f.brand,
      formatPrimaryTier(f),
      f.tier,
      f.score,
      f.similarity_pct,
      f.mutation_type,
      f.status,
      ip === '—' ? '' : ip,
      facts?.asn ?? '',
      facts?.asn_org ?? '',
      facts?.country ?? '',
      facts?.registrar ?? '',
      facts?.created_days_ago ?? '',
      facts?.tls_issuer ?? '',
      facts?.tls_not_after ?? '',
      facts?.mx_records?.join('; ') ?? '',
      facts?.ns_records?.join('; ') ?? '',
      facts?.spf ?? '',
      facts?.dmarc ?? '',
      f.confidence_score ?? '',
      f.confidence_level ?? '',
      sigSummary,
      summary,
    ]
      .map(csvCell)
      .join(',');
  });

  const mailRows: string[] = [];
  for (const audit of Object.values(mailAudits)) {
    for (const mf of audit.findings) {
      mailRows.push(
        [
          'mail_shield_check',
          audit.domain,
          results.brand,
          mf.severity.toUpperCase(),
          mf.status.toUpperCase(),
          '',
          '',
          `mail_shield:${mf.check_type}${mf.selector ? `:${mf.selector}` : ''}`,
          mf.configuration_status,
          '',
          '',
          '',
          '',
          '',
          '',
          '',
          '',
          '',
          '',
          mf.check_type === 'spf' ? mf.explanation : '',
          mf.check_type === 'dmarc' ? mf.explanation : '',
          '',
          mf.confidence.toUpperCase(),
          mf.evidence.map((ev) => ev.records.join(' | ')).filter(Boolean).join('; '),
          `${mf.explanation} Recommendation: ${mf.recommendation}`,
        ]
          .map(csvCell)
          .join(',')
      );
    }
  }

  return [headers.join(','), ...rows, ...mailRows].join('\r\n');
}

function buildScanJson(
  results: ScanResultsDto,
  mailAudits: Record<string, MailAudit> = {}
): string {
  return JSON.stringify(
    {
      exported_at: new Date().toISOString(),
      scan_id: results.scan_id,
      brand: results.brand,
      completed_at: results.completed_at,
      generated: results.generated,
      evaluated_findings: results.findings.length,
      tiers: results.tiers,
      evidence_tier_counts: results.evidence_tier_counts ?? null,
      impact: results.impact,
      geo: results.geo,
      clusters: results.clusters,
      mail_shield_audits: mailAudits,
      findings: results.findings,
    },
    null,
    2
  );
}

function buildScanTxt(
  results: ScanResultsDto,
  mailAudits: Record<string, MailAudit> = {}
): string {
  const lines: string[] = [];
  const div = '='.repeat(72);
  const subDiv = '-'.repeat(72);

  lines.push(div);
  lines.push('PROTEUS DOMAIN INTELLIGENCE & EVIDENCE REPORT');
  lines.push(div);
  lines.push(`Target Brand:       ${results.brand}`);
  lines.push(`Scan ID:            ${results.scan_id}`);
  lines.push(`Completed At:       ${results.completed_at || 'N/A'}`);
  lines.push(`Permutations Total: ${results.generated}`);
  lines.push(`Evaluated Findings: ${results.findings.length}`);
  lines.push(
    `Tier Distribution:  CRITICAL=${results.tiers.CRITICAL ?? 0} | HIGH=${results.tiers.HIGH ?? 0} | WATCH=${results.tiers.WATCH ?? 0} | LOW=${results.tiers.LOW ?? 0}`
  );
  if (results.impact?.note) {
    lines.push(`Context Note:       ${results.impact.note}`);
  }
  lines.push('');

  lines.push(subDiv);
  lines.push(`GEOGRAPHIC INFRASTRUCTURE (${results.geo.length} REGIONS)`);
  lines.push(subDiv);
  if (results.geo.length === 0) {
    lines.push('No mapped geographic regions recorded.');
  } else {
    for (const g of results.geo) {
      lines.push(
        `- ${g.code} (${g.name}): ${g.count} domain(s), ${g.threats} elevated | ASNs: ${
          g.asns.length > 0 ? g.asns.join(', ') : 'None'
        } | Targets: ${g.domains.join(', ')}`
      );
    }
  }
  lines.push('');

  lines.push(subDiv);
  lines.push(`FINDINGS & EVIDENCE LEDGER (${results.findings.length})`);
  lines.push(subDiv);
  for (const [idx, f] of results.findings.entries()) {
    const facts = f.facts;
    const ip = getPrimaryIp(f);
    lines.push('');
    lines.push(
      `[${String(idx + 1).padStart(2, '0')}] ${f.domain} — Score ${f.score}/100 (${formatPrimaryTier(f)})`
    );
    lines.push(
      `     Vector: ${f.mutation_type} | Lexical Similarity: ${f.similarity_pct}% | Status: ${formatStatusLabel(f.status)}`
    );
    if (facts) {
      lines.push(
        `     Network: IP=${ip} | ASN=${facts.asn || 'None'} ${facts.asn_org || ''} | Region=${facts.country || 'N/A'}`
      );
      lines.push(
        `     RDAP: Registrar=${facts.registrar || 'N/A'} | Age=${
          facts.created_days_ago != null ? `${facts.created_days_ago}d` : 'Unverified'
        } | Abuse=${facts.abuse_contact || 'N/A'}`
      );
      lines.push(
        `     TLS/DNS: TLS=${facts.tls_issuer || 'None'}${
          facts.tls_not_after ? ` (Expires ${facts.tls_not_after.slice(0, 10)})` : ''
        } | MX=${facts.mx_records.length > 0 ? facts.mx_records.join(', ') : 'None'} | Source=${facts.source}`
      );
    } else {
      lines.push('     Infrastructure: Unresolved / NXDOMAIN — no active DNS or RDAP records.');
    }
    if (f.confidence_score != null || f.confidence_level) {
      lines.push(
        `     Confidence: ${f.confidence_score ?? 'N/A'} (${f.confidence_level || 'UNKNOWN'})`
      );
    }
    if (f.signals.length > 0) {
      lines.push('     Signals & Proof:');
      for (const sig of f.signals) {
        lines.push(
          `       * +${sig.points} [${sig.provenance}] ${sig.label || sig.key}${
            sig.evidence ? ` -> ${sig.evidence}` : ''
          }`
        );
      }
    }
    const summary = f.threat_assessment?.explanation?.summary || f.business_impact?.summary;
    if (summary) {
      lines.push(`     Summary: ${summary}`);
    }
  }

  const auditEntries = Object.values(mailAudits);
  if (auditEntries.length > 0) {
    lines.push('');
    lines.push(subDiv);
    lines.push(`MAIL SHIELD LIVE AUDITS (${auditEntries.length})`);
    lines.push(subDiv);
    for (const audit of auditEntries) {
      lines.push('');
      lines.push(
        `Domain: ${audit.domain} (${audit.dns_queries_used} DNS queries, ${audit.runtime_seconds}s)`
      );
      for (const mf of audit.findings) {
        const selectorTag = mf.selector ? ` [${mf.selector}]` : '';
        lines.push(
          `  - ${mf.check_type.toUpperCase()}${selectorTag}: ${mf.status.toUpperCase()} (${mf.configuration_status}, severity=${mf.severity}, confidence=${mf.confidence})`
        );
        lines.push(`    Explanation: ${mf.explanation}`);
        lines.push(`    Action:      ${mf.recommendation}`);
      }
      if (audit.limitations.length > 0) {
        lines.push(`    Limitations: ${audit.limitations.join('; ')}`);
      }
    }
  }

  lines.push('');
  lines.push(div);
  return lines.join('\n');
}

function downloadScanArtifact(
  results: ScanResultsDto,
  format: 'csv' | 'json' | 'txt',
  mailAudits: Record<string, MailAudit> = {}
): void {
  const brandSlug =
    results.brand.replace(/[^a-z0-9.-]/gi, '_').replace(/^_+|_+$/g, '') || 'scan';
  const payload =
    format === 'csv'
      ? buildScanCsv(results, mailAudits)
      : format === 'json'
        ? buildScanJson(results, mailAudits)
        : buildScanTxt(results, mailAudits);
  const mime =
    format === 'csv'
      ? 'text/csv;charset=utf-8'
      : format === 'json'
        ? 'application/json;charset=utf-8'
        : 'text/plain;charset=utf-8';
  const blob = new Blob([payload], { type: mime });
  const url = URL.createObjectURL(blob);
  triggerUrlDownload(url, `proteus_${brandSlug}_report.${format}`);
  window.setTimeout(() => URL.revokeObjectURL(url), 1200);
}

function generatePreviewScanResults(
  brand: string,
  scanPass: 1 | 2,
  online: boolean,
  inspect: boolean
): ScanResultsDto {
  if (brand === 'example.com') {
    return {
      ...DEMO_EXAMPLE_SCAN,
      scan_id: 'preview-example-com',
      brand,
      scan_pass: scanPass,
      online_enrich: online,
      inspect_websites: inspect,
    };
  }

  const findings = buildSimulatedFindings(brand);
  const tiers: Record<Tier, number> = {
    CRITICAL: 0,
    HIGH: 0,
    WATCH: 0,
    LOW: 0,
  };
  for (const f of findings) {
    tiers[f.tier] += 1;
  }

  const primaryClusterLead = findings[0]?.domain ?? '';
  const sharedBillingNode = findings.find((f) => f.domain.endsWith('-billing.io'))?.domain ?? '';

  return {
    scan_id: `preview-${brand.replace(/[^a-z0-9]/gi, '-')}`,
    brand,
    scan_pass: scanPass,
    online_enrich: online,
    inspect_websites: inspect,
    generated: findings.length,
    tiers,
    impact: {
      harm_category: 'Credential Harvesting & Brand Impersonation (Preview Telemetry)',
      triage_hours: 6,
      exposure_low: '$80K',
      exposure_high: '$420K',
      defensive_cost: '$2.4K',
      note: 'Simulated preview telemetry generated locally while backend scan API is unavailable.',
    },
    geo: deriveGeoFromFindings(findings),
    clusters:
      primaryClusterLead && sharedBillingNode
        ? [
            {
              ip: '104.21.48.112',
              ips: ['104.21.48.112'],
              asn: 'AS13335',
              org: 'Cloudflare, Inc.',
              country: 'US',
              role: 'CDN / Reverse Proxy',
              members: [],
              threats: 2,
              highest_severity: 'CRITICAL',
              confidence: 88,
              core_confidence: 91,
              relationship_level: 'Shared Edge Infrastructure',
              caveat: 'Simulated cluster correlation.',
              evidence: [],
              edges: [
                {
                  from: primaryClusterLead,
                  to: sharedBillingNode,
                  indicator: 'ip',
                  value: '104.21.48.112',
                  weight: 30,
                  strength: 'strong',
                  provenance: 'rdap',
                },
              ],
              cores: [],
              bridges: [],
              cohesion: {
                confidence: 86,
                level: 'HIGH',
                method: 'shared-indicator',
                core_count: 1,
                bridge_count: 0,
                bottleneck_strength: 0,
              },
              data_source: 'fixture',
            },
          ]
        : [],
    findings,
    completed_at: new Date().toISOString(),
  };
}

interface EditionTier {
  id: string;
  index: string;
  name: string;
  cadence: string;
  scopeTag: string;
  summary: string;
  deliverables: readonly string[];
  ctaLabel: string;
  ctaAction: 'scanner' | 'walkthrough';
  featured?: boolean;
}

interface CapabilityItem {
  num: string;
  stageCode: string;
  title: string;
  summary: string;
  scope: string;
  detail: string;
  inputVectors: string;
  liveChecks: string;
  guarantee: string;
  outputArtifact: string;
}

const CAPABILITIES: CapabilityItem[] = [
  {
    num: '01',
    stageCode: '01 · LOOKALIKE DISCOVERY',
    title: 'Early Lookalike Detection',
    summary: 'Typosquats · Homoglyphs · Subdomains',
    scope: '18 vectors',
    detail:
      'Generates typosquat, homoglyph, and subdomain variants around your brand domain. Keeps unverified discovery candidates separate from confirmed live infrastructure.',
    inputVectors: 'Root domain, IDNA punycode, and 18 lexical rules',
    liveChecks: 'Offline fixture baseline or live candidate verification',
    guarantee: 'Discovery hypotheses isolated from evidence-backed findings',
    outputArtifact: 'Prioritized candidate ledger with character-diff view',
  },
  {
    num: '02',
    stageCode: '02 · PROTOCOL & MAIL SHIELD',
    title: 'DNS, RDAP & Mail Checks',
    summary: 'DNS · RDAP age · TLS · Mail Shield',
    scope: 'Live proof',
    detail:
      'Queries public DNS, RDAP registration age, TLS certificates, ASN ownership, and optional VirusTotal or URLhaus reputation. Mail Shield audits SPF, DKIM, DMARC, MTA-STS, and TLS-RPT.',
    inputVectors: 'DNS A/AAAA/MX/NS, RDAP, TLS SANs, Mail Shield records',
    liveChecks: 'Recent registrations, active MX without DMARC, shared ASNs',
    guarantee: 'Every risk point traces directly to an observed record',
    outputArtifact: 'Signal ledger, Mail Shield posture, and confidence score',
  },
  {
    num: '03',
    stageCode: '03 · CHROMIUM & CASE TRIAGE',
    title: 'Live Browser & Case Triage',
    summary: 'Redirect chains · Login forms · SHA-256',
    scope: 'Browser proof',
    detail:
      'Dispatches headless Playwright Chromium to capture redirect paths, credential forms, brand mentions, and SHA-256 hashed PNG screenshots. Analysts triage confirmed hits in tracked cases.',
    inputVectors: 'Headless Chromium DOM capture, HTTP hops, PNG screenshots',
    liveChecks: 'Credential form hits, brand text matches, hosting drift',
    guarantee: 'SHA-256 screenshot digests logged with case audit trails',
    outputArtifact: 'Analyst cases with bounded states, tasks, and comments',
  },
  {
    num: '04',
    stageCode: '04 · ADVISORY AI & EXPORTS',
    title: 'Advisory AI & Takedowns',
    summary: 'CSV · JSON · MISP · STIX · PDF · Abuse',
    scope: '6 export types',
    detail:
      'Optional AI analyst panels summarize observed facts and missing evidence as advisory context, never deterministic proof. Export confirmed records directly to SOC and registrar formats.',
    inputVectors: 'Observed records, RDAP abuse handles, TLS SHA-256 hashes',
    liveChecks: 'Observed protocol proof separated strictly from AI notes',
    guarantee: 'Deterministic exports never treat advisory AI as evidence',
    outputArtifact: 'CSV, JSON, MISP, STIX, PDF, TXT, and registrar notices',
  },
];

const EDITION_TIERS: EditionTier[] = [
  {
    id: 'growth',
    index: '01',
    name: 'Brand Watch',
    cadence: 'Single-Domain Triage',
    scopeTag: '1 root domain · Pass 1 & 2',
    summary:
      'Capture external lookalike exposure for a root domain and flag active infrastructure before phishing begins.',
    deliverables: [
      '18-vector typosquat, homoglyph, and subdomain synthesis',
      'DNS, RDAP age, TLS leaf, and Mail Shield posture checks',
      'CSV, JSON, and TXT evidence downloads',
    ],
    ctaLabel: 'Scan a Domain',
    ctaAction: 'scanner',
  },
  {
    id: 'enterprise',
    index: '02',
    name: 'Security Team',
    cadence: 'Active Investigation',
    scopeTag: 'Multi-domain · Browser & Cases',
    summary:
      'Run headless Playwright Chromium captures, Mail Shield audits, and shared-ASN attribution for SOC triage teams.',
    deliverables: [
      'Headless Chromium captures with SHA-256 screenshots',
      'Case tracking with tasks, comments, and bounded audit logs',
      'Advisory AI triage kept separate from confirmed proof',
    ],
    ctaLabel: 'Open Domain Scanner',
    ctaAction: 'scanner',
    featured: true,
  },
  {
    id: 'consortium',
    index: '03',
    name: 'Organization Workspace',
    cadence: 'Portfolio & SOC Exports',
    scopeTag: 'Multi-brand · RBAC, API & STIX',
    summary:
      'Coordinate multi-brand monitoring with tenant isolation, continuous schedules, and standardized takedown exports.',
    deliverables: [
      'Organization workspaces with role permissions and watchlists',
      'CSV, JSON, MISP, STIX, PDF, and registrar takedown notices',
      'Change detection across DNS, NS, and TLS updates',
    ],
    ctaLabel: 'Inspect Pipeline',
    ctaAction: 'walkthrough',
  },
];

interface EvidenceStageDescriptor {
  index: string;
  stageKey: 'permutations' | 'resolution' | 'scoring' | 'dossier';
  navLabel: string;
  title: string;
  tokens: readonly [string, string, string];
  description: string;
  accentHex: string;
}

const EA_STAGES: readonly EvidenceStageDescriptor[] = [
  {
    index: '01',
    stageKey: 'permutations',
    navLabel: 'Discovery',
    title: 'LOOKALIKE DISCOVERY',
    tokens: ['TYPOSQUATS', 'HOMOGLYPHS', 'SUBDOMAINS'],
    description:
      'Generates typosquat, homoglyph, and subdomain variants around your brand while isolating unverified candidates from live hosts.',
    accentHex: '#38bdf8',
  },
  {
    index: '02',
    stageKey: 'resolution',
    navLabel: 'Enrichment',
    title: 'DNS, RDAP & MAIL SHIELD',
    tokens: ['DNS / RDAP', 'TLS CERTS', 'SPF / DMARC'],
    description:
      'Checks public DNS, RDAP registration age, TLS certificates, ASN routing, and Mail Shield records to confirm active infrastructure.',
    accentHex: '#38bdf8',
  },
  {
    index: '03',
    stageKey: 'scoring',
    navLabel: 'Browser Proof',
    title: 'CHROMIUM & CASE TRIAGE',
    tokens: ['PLAYWRIGHT', 'SHA-256 PNG', 'CASE AUDIT'],
    description:
      'Inspects live sites in headless Chromium to capture redirect chains, credential forms, and SHA-256 screenshots for analyst cases.',
    accentHex: '#7dd3fc',
  },
  {
    index: '04',
    stageKey: 'dossier',
    navLabel: 'Exports',
    title: 'ADVISORY AI & EXPORTS',
    tokens: ['MISP / STIX', 'CSV / PDF', 'ABUSE NOTICE'],
    description:
      'Keeps advisory AI summaries separate from deterministic evidence and exports CSV, JSON, MISP, STIX, PDF, and registrar notices.',
    accentHex: '#38bdf8',
  },
];

const MARBLE_BUST_CDN_URL =
  'https://dl.polyhaven.org/file/ph-assets/Models/gltf/1k/marble_bust_01/marble_bust_01_1k.gltf';

function createEaContactShadowTexture(): THREE.CanvasTexture | null {
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  const grad = ctx.createRadialGradient(
    size * 0.5,
    size * 0.5,
    size * 0.08,
    size * 0.5,
    size * 0.5,
    size * 0.5
  );
  grad.addColorStop(0, 'rgba(0, 0, 0, 0.92)');
  grad.addColorStop(0.55, 'rgba(0, 0, 0, 0.45)');
  grad.addColorStop(1, 'rgba(0, 0, 0, 0.0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function buildProceduralObsidianBust(
  primaryMat: THREE.Material,
  wireMat: THREE.Material
): {
  primaryGroup: THREE.Group;
  geometries: THREE.BufferGeometry[];
} {
  const geometries: THREE.BufferGeometry[] = [];

  // Draped classical chest & shoulders profile
  const torsoPts = [
    new THREE.Vector2(0.0, 0.0),
    new THREE.Vector2(0.38, 0.0),
    new THREE.Vector2(0.42, 0.16),
    new THREE.Vector2(0.32, 0.34),
    new THREE.Vector2(0.78, 0.58),
    new THREE.Vector2(0.98, 0.92),
    new THREE.Vector2(0.92, 1.32),
    new THREE.Vector2(0.54, 1.56),
    new THREE.Vector2(0.27, 1.68),
    new THREE.Vector2(0.0, 1.7),
  ];
  const torsoGeo = new THREE.LatheGeometry(torsoPts, 28);
  torsoGeo.scale(1.06, 1.0, 0.64);
  torsoGeo.computeVertexNormals();
  geometries.push(torsoGeo);

  // Sculpted neck & classical cranium profile
  const headPts = [
    new THREE.Vector2(0.0, 1.62),
    new THREE.Vector2(0.24, 1.66),
    new THREE.Vector2(0.21, 1.88),
    new THREE.Vector2(0.26, 2.04),
    new THREE.Vector2(0.34, 2.24),
    new THREE.Vector2(0.38, 2.52),
    new THREE.Vector2(0.35, 2.82),
    new THREE.Vector2(0.22, 3.04),
    new THREE.Vector2(0.0, 3.12),
  ];
  const headGeo = new THREE.LatheGeometry(headPts, 28);
  headGeo.scale(0.92, 1.0, 1.08);
  headGeo.computeVertexNormals();
  geometries.push(headGeo);

  // Carved brow & nasal bridge relief
  const ridgeShape = new THREE.Shape();
  ridgeShape.moveTo(-0.08, 0.0);
  ridgeShape.lineTo(0.08, 0.0);
  ridgeShape.lineTo(0.055, 0.42);
  ridgeShape.lineTo(0.14, 0.54);
  ridgeShape.lineTo(-0.14, 0.54);
  ridgeShape.lineTo(-0.055, 0.42);
  ridgeShape.closePath();
  const ridgeGeo = new THREE.ExtrudeGeometry(ridgeShape, {
    depth: 0.12,
    bevelEnabled: true,
    bevelThickness: 0.032,
    bevelSize: 0.026,
    bevelSegments: 2,
  });
  ridgeGeo.computeVertexNormals();
  geometries.push(ridgeGeo);

  const primaryGroup = new THREE.Group();
  const torso = new THREE.Mesh(torsoGeo, primaryMat);
  const head = new THREE.Mesh(headGeo, primaryMat);
  const ridge = new THREE.Mesh(ridgeGeo, primaryMat);
  ridge.position.set(0, 2.16, 0.28);
  ridge.rotation.x = -0.06;

  // Tight surface-hugging triangulated wireframe overlay (shares exact surface geometries)
  const torsoWire = new THREE.Mesh(torsoGeo, wireMat);
  torsoWire.renderOrder = 2;
  const headWire = new THREE.Mesh(headGeo, wireMat);
  headWire.renderOrder = 2;
  const ridgeWire = new THREE.Mesh(ridgeGeo, wireMat);
  ridgeWire.position.copy(ridge.position);
  ridgeWire.rotation.copy(ridge.rotation);
  ridgeWire.renderOrder = 2;

  primaryGroup.add(torso, head, ridge, torsoWire, headWire, ridgeWire);

  return {
    primaryGroup,
    geometries,
  };
}

function createEvidenceArchitectureScene(
  mountEl: HTMLElement,
  initialStage = 0,
  initialCalloutVisible = false
): { setStage: (idx: number, calloutVisible?: boolean) => void; dispose: () => void } | null {
  const width = Math.max(mountEl.clientWidth, 320);
  const height = Math.max(mountEl.clientHeight, 320);

  let renderer: THREE.WebGLRenderer;
  let isSoftwareGl = false;
  try {
    const probeCanvas = document.createElement('canvas');
    const probeGl =
      probeCanvas.getContext('webgl2') ||
      probeCanvas.getContext('webgl') ||
      probeCanvas.getContext('experimental-webgl');
    if (probeGl && typeof (probeGl as WebGLRenderingContext).getParameter === 'function') {
      const dbg = (probeGl as WebGLRenderingContext).getExtension('WEBGL_debug_renderer_info');
      const rendererStr = dbg
        ? String((probeGl as WebGLRenderingContext).getParameter(dbg.UNMASKED_RENDERER_WEBGL) || '')
        : String((probeGl as WebGLRenderingContext).getParameter((probeGl as WebGLRenderingContext).RENDERER) || '');
      isSoftwareGl = /swiftshader|llvmpipe|software|basic render|mesa offscreen/i.test(rendererStr);
      (probeGl as WebGLRenderingContext).getExtension('WEBGL_lose_context')?.loseContext();
    }
    renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      alpha: false,
      powerPreference: 'high-performance',
    });
  } catch {
    return null;
  }

  const dpr = isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 1.5);
  renderer.setPixelRatio(dpr);
  renderer.setSize(width, height, false);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.18;
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  renderer.domElement.style.display = 'block';
  mountEl.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x07080a);
  scene.fog = new THREE.FogExp2(0x07080a, 0.044);

  const camera = new THREE.PerspectiveCamera(34, width / height, 0.1, 60);
  camera.position.set(0, 0.48, 6.25);
  const _lookAtTarget = new THREE.Vector3(0, 0.12, 0);
  camera.lookAt(_lookAtTarget);

  const pmrem = new THREE.PMREMGenerator(renderer);
  const roomEnv = new RoomEnvironment();
  const envTarget = pmrem.fromScene(roomEnv, 0.04);
  roomEnv.dispose();
  pmrem.dispose();
  scene.environment = envTarget.texture;
  scene.environmentIntensity = 0.54;

  // Hero-Matched Volumetric Obsidian & Sky-Cyan / Amber Shader Backdrop
  const eaBackdropPointer = new THREE.Vector2(0.5, 0.5);
  const eaBackdropGeo = new THREE.PlaneGeometry(2, 2);
  const eaBackdropMat = new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 },
      uAspect: { value: width / Math.max(1, height) },
      uPointer: { value: eaBackdropPointer },
      uFocalX: { value: 0 },
      uAmberMix: { value: initialStage === 2 ? 1 : 0 },
    },
    vertexShader: `
      varying vec2 vUv;
      void main() {
        vUv = uv;
        gl_Position = vec4(position.xy, 0.999, 1.0);
      }
    `,
    fragmentShader: `
      uniform float uTime;
      uniform float uAspect;
      uniform vec2 uPointer;
      uniform float uFocalX;
      uniform float uAmberMix;
      varying vec2 vUv;

      float hash21(vec2 p) {
        p = fract(p * vec2(123.34, 456.21));
        p += dot(p, p + 45.32);
        return fract(p.x * p.y);
      }

      void main() {
        vec2 st = (vUv - 0.5) * vec2(uAspect, 1.0);
        vec2 ptr = (uPointer - 0.5) * vec2(uAspect, 1.0);

        vec2 lightCenter = vec2(uFocalX * 0.14, 0.04) + ptr * 0.08;
        vec2 delta = (st - lightCenter) * vec2(0.84, 1.15);
        float dist = length(delta);
        float breath = 1.0 + sin(uTime * 0.42) * 0.032;

        float volumetric = exp(-(dist * dist) * (4.1 / breath));
        float coreHalo = exp(-(dist * dist) * 12.5);

        vec3 obsidian = vec3(0.02745, 0.03137, 0.03922);  // #07080A
        vec3 focalDeep = vec3(0.03922, 0.09020, 0.13333); // #0A1722
        vec3 skyCyan = vec3(0.21961, 0.74118, 0.97255);   // #38BDF8
        vec3 amberRim = vec3(0.96078, 0.61961, 0.04314);  // #F59E0B

        vec3 col = mix(obsidian, focalDeep, volumetric * 0.52);
        vec3 primaryGlow = mix(skyCyan, amberRim, uAmberMix * 0.68);
        col += primaryGlow * (coreHalo * 0.062 + volumetric * 0.024);
        col += amberRim * (exp(-length(st - vec2(0.32 * uAspect, -0.22)) * 2.4) * 0.018);

        float edgeMask = smoothstep(0.02, 0.26, vUv.y) * smoothstep(0.98, 0.74, vUv.y);
        col = mix(obsidian, col, edgeMask);

        float dither = (hash21(gl_FragCoord.xy) - 0.5) / 255.0;
        gl_FragColor = vec4(col + dither, 1.0);
      }
    `,
    depthWrite: false,
    depthTest: false,
    transparent: false,
  });
  const eaBackdropMesh = new THREE.Mesh(eaBackdropGeo, eaBackdropMat);
  eaBackdropMesh.frustumCulled = false;
  eaBackdropMesh.renderOrder = -20;
  scene.add(eaBackdropMesh);

  // Dramatic Hero-Matched Rim Rig (#38BDF8 sky-cyan + #F59E0B restrained amber edge rim)
  const hemiFill = new THREE.HemisphereLight(0x93c5fd, 0x07080a, 0.24);
  const keyLight = new THREE.DirectionalLight(0xe0f2fe, 1.35);
  keyLight.position.set(2.4, 5.4, 4.8);
  const cyanRim = new THREE.DirectionalLight(0x38bdf8, 4.6);
  cyanRim.position.set(-5.6, 2.2, -1.6);
  const amberRim = new THREE.DirectionalLight(0xf59e0b, 2.4);
  amberRim.position.set(5.4, 1.6, -1.9);
  const scanBounce = new THREE.PointLight(0x38bdf8, 1.8, 8.6, 1.55);
  scanBounce.position.set(0, 0.25, 1.9);
  scene.add(hemiFill, keyLight, cyanRim, amberRim, scanBounce);

  const stageGroup = new THREE.Group();
  stageGroup.position.set(0, -0.1, 0);
  scene.add(stageGroup);

  // Dark Matte Obsidian Plinth & Grounding Shadow (Zero stray rings, zero ghost bust)
  const plinthMat = new THREE.MeshPhysicalMaterial({
    color: 0x080b10,
    metalness: 0.72,
    roughness: 0.32,
    clearcoat: 0.68,
    clearcoatRoughness: 0.22,
  });
  const plinthBaseGeo = new THREE.CylinderGeometry(1.72, 1.94, 0.26, 8);
  const plinthUpperGeo = new THREE.CylinderGeometry(1.18, 1.32, 0.22, 8);
  const plinthBase = new THREE.Mesh(plinthBaseGeo, plinthMat);
  plinthBase.position.y = -1.78;
  plinthBase.rotation.y = Math.PI / 8;
  const plinthUpper = new THREE.Mesh(plinthUpperGeo, plinthMat);
  plinthUpper.position.y = -1.56;
  plinthUpper.rotation.y = Math.PI / 8;

  const contactShadowTex = createEaContactShadowTexture();
  const contactShadowGeo = new THREE.PlaneGeometry(6.8, 6.8);
  const contactShadowMat = contactShadowTex
    ? new THREE.MeshBasicMaterial({
        map: contactShadowTex,
        transparent: true,
        opacity: 0.85,
        depthWrite: false,
      })
    : null;
  let contactShadowMesh: THREE.Mesh | null = null;
  if (contactShadowMat) {
    contactShadowMesh = new THREE.Mesh(contactShadowGeo, contactShadowMat);
    contactShadowMesh.rotation.x = -Math.PI / 2;
    contactShadowMesh.position.y = -1.91;
    stageGroup.add(contactShadowMesh);
  }
  stageGroup.add(plinthBase, plinthUpper);

  // Primary Carved Obsidian Sculpture + Tight Surface-Hugging Triangulated Wireframe (Zero outer cage)
  const primaryHost = new THREE.Group();
  primaryHost.position.set(0, -1.45, 0);
  stageGroup.add(primaryHost);

  const obsidianBustMat = new THREE.MeshPhysicalMaterial({
    color: 0x0a0d13,
    metalness: 0.28,
    roughness: 0.3,
    clearcoat: 0.68,
    clearcoatRoughness: 0.2,
    envMapIntensity: 1.08,
  });

  const bustWireMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    wireframe: true,
    transparent: true,
    opacity: 0.22,
    depthWrite: false,
    polygonOffset: true,
    polygonOffsetFactor: -1,
    polygonOffsetUnits: -1,
  });

  const fallbackBust = buildProceduralObsidianBust(obsidianBustMat, bustWireMat);
  primaryHost.add(fallbackBust.primaryGroup);
  let fallbackActive = true;

  // Grounded Architectural Reactive Lattice Wave (Reusing Hero Wave Motif Under Plinth)
  const EA_WAVE_COLS = isSoftwareGl ? 24 : 44;
  const EA_WAVE_ROWS = isSoftwareGl ? 10 : 16;
  const eaWaveCount = EA_WAVE_COLS * EA_WAVE_ROWS;
  const eaWavePositions = new Float32Array(eaWaveCount * 3);
  const eaWaveColors = new Float32Array(eaWaveCount * 3);
  const eaWaveBaseXZ = new Float32Array(eaWaveCount * 2);

  for (let r = 0; r < EA_WAVE_ROWS; r++) {
    const rz = r / (EA_WAVE_ROWS - 1);
    const zPos = 2.9 - rz * 8.6;
    for (let c = 0; c < EA_WAVE_COLS; c++) {
      const idx = r * EA_WAVE_COLS + c;
      const rx = c / (EA_WAVE_COLS - 1) - 0.5;
      const xPos = rx * 11.4;
      eaWaveBaseXZ[idx * 2] = xPos;
      eaWaveBaseXZ[idx * 2 + 1] = zPos;
      eaWavePositions[idx * 3] = xPos;
      eaWavePositions[idx * 3 + 1] = -1.94;
      eaWavePositions[idx * 3 + 2] = zPos;
      eaWaveColors[idx * 3] = 0.08;
      eaWaveColors[idx * 3 + 1] = 0.36;
      eaWaveColors[idx * 3 + 2] = 0.56;
    }
  }

  const eaWaveGeo = new THREE.BufferGeometry();
  const eaWavePosAttr = new THREE.BufferAttribute(eaWavePositions, 3);
  eaWavePosAttr.setUsage(THREE.DynamicDrawUsage);
  const eaWaveColAttr = new THREE.BufferAttribute(eaWaveColors, 3);
  eaWaveColAttr.setUsage(THREE.DynamicDrawUsage);
  eaWaveGeo.setAttribute('position', eaWavePosAttr);
  eaWaveGeo.setAttribute('color', eaWaveColAttr);

  const eaRowSegs = EA_WAVE_ROWS * (EA_WAVE_COLS - 1);
  const eaColSegs = (EA_WAVE_ROWS - 1) * EA_WAVE_COLS;
  const eaWaveIndices = new Uint16Array((eaRowSegs + eaColSegs) * 2);
  let eaIdxPtr = 0;
  for (let r = 0; r < EA_WAVE_ROWS; r++) {
    const rowStart = r * EA_WAVE_COLS;
    for (let c = 0; c < EA_WAVE_COLS - 1; c++) {
      eaWaveIndices[eaIdxPtr++] = rowStart + c;
      eaWaveIndices[eaIdxPtr++] = rowStart + c + 1;
    }
  }
  for (let r = 0; r < EA_WAVE_ROWS - 1; r++) {
    const rowStart = r * EA_WAVE_COLS;
    const nextStart = (r + 1) * EA_WAVE_COLS;
    for (let c = 0; c < EA_WAVE_COLS; c++) {
      eaWaveIndices[eaIdxPtr++] = rowStart + c;
      eaWaveIndices[eaIdxPtr++] = nextStart + c;
    }
  }
  const eaWaveLineGeo = new THREE.BufferGeometry();
  eaWaveLineGeo.setAttribute('position', eaWavePosAttr);
  eaWaveLineGeo.setAttribute('color', eaWaveColAttr);
  eaWaveLineGeo.setIndex(new THREE.BufferAttribute(eaWaveIndices, 1));

  const eaWaveLineMat = new THREE.LineBasicMaterial({
    vertexColors: true,
    transparent: true,
    opacity: 0.34,
    depthWrite: false,
  });
  const eaWaveLines = new THREE.LineSegments(eaWaveLineGeo, eaWaveLineMat);
  stageGroup.add(eaWaveLines);

  const eaWavePointMat = new THREE.PointsMaterial({
    size: 0.055,
    vertexColors: true,
    transparent: true,
    opacity: 0.48,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
    sizeAttenuation: true,
  });
  const eaWavePoints = new THREE.Points(eaWaveGeo, eaWavePointMat);
  stageGroup.add(eaWavePoints);

  const updateEaWaveLattice = (
    t: number,
    focalX: number,
    ptrX: number,
    ptrY: number,
    stageIdx: number
  ) => {
    const isPerm = stageIdx === 0;
    const isRes = stageIdx === 1;
    const isScore = stageIdx === 2;
    const freqMul = isRes ? 1.55 : isPerm ? 1.15 : 0.92;
    const amp = isScore ? 0.14 : isPerm ? 0.13 : isRes ? 0.11 : 0.085;
    const ptrWorldX = ptrX * 2.8;
    const ptrWorldZ = -1.2 + ptrY * 2.2;

    for (let r = 0; r < EA_WAVE_ROWS; r++) {
      const depthNorm = r / (EA_WAVE_ROWS - 1);
      const depthFade = 1 - depthNorm * 0.45;
      for (let c = 0; c < EA_WAVE_COLS; c++) {
        const idx = r * EA_WAVE_COLS + c;
        const x = eaWaveBaseXZ[idx * 2];
        const z = eaWaveBaseXZ[idx * 2 + 1];
        const normX = (c / (EA_WAVE_COLS - 1) - 0.5) * 2;
        const edgeFade = Math.max(0, 1 - Math.pow(Math.abs(normX), 1.95) * 0.92);

        const distPlinth = Math.hypot(x - focalX, z);
        const plinthSuppress = Math.min(1, Math.max(0.12, (distPlinth - 1.35) / 1.15));

        const w1 = Math.sin(x * 1.25 * freqMul + t * 1.35) * amp;
        const w2 = Math.cos(z * 1.45 * freqMul - t * 1.05 + x * 0.35) * amp * 0.8;
        const radial = Math.sin(distPlinth * 2.2 - t * 2.4) * Math.exp(-distPlinth * 0.28) * amp * 0.9;

        const ptrDx = x - ptrWorldX;
        const ptrDz = z - ptrWorldZ;
        const ptrProx = Math.exp(-(ptrDx * ptrDx + ptrDz * ptrDz) / 2.2);

        eaWavePositions[idx * 3 + 1] = -1.94 + (w1 + w2 + radial + ptrProx * 0.11) * plinthSuppress;

        const crest = Math.max(0, Math.min(1, 0.42 + (w1 + w2) * 3.2 + ptrProx * 0.65));
        const intensity = (0.28 + crest * 0.68) * depthFade * edgeFade * (0.35 + 0.65 * plinthSuppress);

        if (isScore) {
          eaWaveColors[idx * 3] = (0.72 + crest * 0.26) * intensity;
          eaWaveColors[idx * 3 + 1] = (0.28 + crest * 0.34) * intensity;
          eaWaveColors[idx * 3 + 2] = (0.04 + crest * 0.08) * intensity;
        } else {
          eaWaveColors[idx * 3] = (0.04 + crest * 0.16) * intensity;
          eaWaveColors[idx * 3 + 1] = (0.22 + crest * 0.54) * intensity;
          eaWaveColors[idx * 3 + 2] = (0.38 + crest * 0.62) * intensity;
        }
      }
    }
    eaWavePosAttr.needsUpdate = true;
    eaWaveColAttr.needsUpdate = true;
  };
  updateEaWaveLattice(0, 0, 0, 0, initialStage);

  // Track GLTF resources for clean disposal
  const gltfGeometries: THREE.BufferGeometry[] = [];
  const gltfMaterials: THREE.Material[] = [];
  const gltfTextures: THREE.Texture[] = [];

  const disposeObjectTextures = (mat: THREE.Material, keepA?: THREE.Texture | null, keepB?: THREE.Texture | null) => {
    const m = mat as unknown as Record<string, unknown>;
    const mapKeys = [
      'map',
      'normalMap',
      'roughnessMap',
      'metalnessMap',
      'aoMap',
      'emissiveMap',
      'bumpMap',
      'displacementMap',
      'alphaMap',
    ];
    for (const key of mapKeys) {
      const val = m[key];
      if (val && val instanceof THREE.Texture) {
        if (val !== keepA && val !== keepB) {
          val.dispose();
        }
      }
    }
  };

  if (!isSoftwareGl) {
    renderer.compile(scene, camera);
  }

  let activeStage = Math.max(0, Math.min(EA_STAGES.length - 1, initialStage));
  let showCallout = initialCalloutVisible;
  let curPrimaryX = 0;
  let curPrimaryRotY = 0.18;
  let curScanY = 0.25;
  let curKeyIntensity = 1.35;
  let curCyanIntensity = 4.6;
  let curAmberBase = 2.6;
  let curAmberR = 0.96;
  let curAmberG = 0.62;
  let curAmberB = 0.04;
  let curClearcoat = 0.68;
  let curRoughness = 0.3;
  let curWireOpacity = 0.22;
  let curWireR = 0.22;
  let curWireG = 0.74;
  let curWireB = 0.97;
  let curAmberBackdropMix = initialStage === 2 ? 1 : 0;
  let curCamX = 0;
  let curCamY = 0.48;
  let curCamZ = 6.25;
  let curLookX = 0;
  let curLookY = 0.12;
  let curLookZ = 0;

  let pointerX = 0;
  let pointerY = 0;
  let dragYaw = 0;
  let dragPitch = 0;
  let targetDragYaw = 0;
  let targetDragPitch = 0;
  let isDragging = false;
  let lastClientX = 0;
  let lastClientY = 0;
  let elapsed = 0;
  let rafId = 0;
  let disposed = false;
  let contextLost = false;
  let isVisible = true;
  let isDocHidden = typeof document !== 'undefined' ? document.hidden : false;
  let reducedMotion =
    typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false;

  const timer = new THREE.Timer();
  if (typeof document !== 'undefined') {
    timer.connect(document);
  }

  const renderFrame = (dt: number, snap = false) => {
    if (disposed || contextLost) return;
    if (!reducedMotion && !snap) {
      elapsed += dt;
    }

    const dampK = 5.4;
    const camDampK = 4.8;
    const isPerm = activeStage === 0;
    const isRes = activeStage === 1;
    const isScore = activeStage === 2;
    const isDossier = activeStage === 3;

    // 4 Distinct Hollywood Camera Framings, Angles & Surface Modes
    const targetPrimaryX = !showCallout
      ? 0
      : activeStage % 2 === 0
        ? -1.04
        : 0.96;

    const targetPrimaryRotY = !showCallout
      ? 0.18
      : isPerm
        ? 0.46
        : isRes
          ? -0.78
          : isScore
            ? 1.32
            : -0.32;

    const targetCamX =
      pointerX * 0.22 +
      (!showCallout
        ? 0
        : isPerm
          ? 0.46
          : isRes
            ? -0.52
            : isScore
              ? 0.68
              : -0.18);

    const targetCamY =
      -pointerY * 0.12 +
      (!showCallout
        ? 0.48
        : isPerm
          ? 0.56
          : isRes
            ? 0.96
            : isScore
              ? -0.46
              : 0.42);

    const targetCamZ = !showCallout
      ? 6.25
      : isPerm
        ? 5.45
        : isRes
          ? 3.85
          : isScore
            ? 4.45
            : 4.65;

    const targetLookX = !showCallout
      ? 0
      : isPerm
        ? -0.26
        : isRes
          ? 0.46
          : isScore
            ? -0.36
            : 0.24;

    const targetLookY = !showCallout
      ? 0.12
      : isPerm
        ? 0.22
        : isRes
          ? 0.68
          : isScore
            ? 0.46
            : 0.34;

    const targetLookZ = 0;

    // 02 Resolution facial sweep vs 03 Scoring amber/critical edge rim vs 04 Dossier specular lock
    const scanWave = reducedMotion
      ? 0.62
      : isRes
        ? 0.72 + Math.sin(elapsed * 2.15) * 0.46
        : isDossier
          ? 0.35
          : 0.22 + Math.sin(elapsed * 1.15) * 0.48;
    const targetScanY = isRes ? scanWave : isDossier ? 0.35 : scanWave;

    const targetKeyIntensity = isDossier ? 1.88 : isScore ? 0.95 : isRes ? 1.25 : 1.38;
    const targetCyanIntensity = isScore ? 1.45 : isRes ? 6.2 : isDossier ? 4.8 : 4.4;
    const targetAmberBase = isScore ? 7.8 : isDossier ? 2.1 : isRes ? 1.6 : 2.5;
    const scoreCritMix = isScore && !reducedMotion ? 0.5 + 0.5 * Math.sin(elapsed * 3.1) : 0;
    const tAmbR = isScore ? 0.96 - scoreCritMix * 0.01 : 0.96;
    const tAmbG = isScore ? 0.62 - scoreCritMix * 0.37 : 0.62;
    const tAmbB = isScore ? 0.04 + scoreCritMix * 0.32 : 0.04;
    const targetClearcoat = isDossier ? 0.88 : isScore ? 0.76 : 0.66;
    const targetRoughness = isDossier ? 0.21 : isScore ? 0.27 : 0.31;
    const resPulse = isRes && !reducedMotion ? 0.03 * Math.sin(elapsed * 2.4) : 0;
    const dossierPulse = isDossier && !reducedMotion ? 0.015 * Math.sin(elapsed * 1.4) : 0;
    const targetWireOpacity = isPerm
      ? 0.25
      : isRes
        ? 0.21 + resPulse
        : isScore
          ? 0.23
          : 0.12 + dossierPulse;
    const targetWireR = isScore ? tAmbR : isRes ? 0.49 : 0.22;
    const targetWireG = isScore ? tAmbG : isRes ? 0.83 : 0.74;
    const targetWireB = isScore ? tAmbB : isRes ? 0.99 : 0.97;
    const targetAmberBackdropMix = isScore ? 1 : 0;

    if (snap || dt === 0 || reducedMotion) {
      curPrimaryX = targetPrimaryX;
      curPrimaryRotY = targetPrimaryRotY;
      curScanY = targetScanY;
      curKeyIntensity = targetKeyIntensity;
      curCyanIntensity = targetCyanIntensity;
      curAmberBase = targetAmberBase;
      curAmberR = tAmbR;
      curAmberG = tAmbG;
      curAmberB = tAmbB;
      curClearcoat = targetClearcoat;
      curRoughness = targetRoughness;
      curWireOpacity = targetWireOpacity;
      curWireR = targetWireR;
      curWireG = targetWireG;
      curWireB = targetWireB;
      curAmberBackdropMix = targetAmberBackdropMix;
      dragYaw = targetDragYaw;
      dragPitch = targetDragPitch;
      curCamX = targetCamX;
      curCamY = targetCamY;
      curCamZ = targetCamZ;
      curLookX = targetLookX;
      curLookY = targetLookY;
      curLookZ = targetLookZ;
    } else {
      curPrimaryX = THREE.MathUtils.damp(curPrimaryX, targetPrimaryX, dampK, dt);
      curPrimaryRotY = THREE.MathUtils.damp(curPrimaryRotY, targetPrimaryRotY, 4.8, dt);
      curScanY = THREE.MathUtils.damp(curScanY, targetScanY, isRes ? 9.0 : 5.5, dt);
      curKeyIntensity = THREE.MathUtils.damp(curKeyIntensity, targetKeyIntensity, 5.2, dt);
      curCyanIntensity = THREE.MathUtils.damp(curCyanIntensity, targetCyanIntensity, 5.2, dt);
      curAmberBase = THREE.MathUtils.damp(curAmberBase, targetAmberBase, 5.2, dt);
      curAmberR = THREE.MathUtils.damp(curAmberR, tAmbR, 5.2, dt);
      curAmberG = THREE.MathUtils.damp(curAmberG, tAmbG, 5.2, dt);
      curAmberB = THREE.MathUtils.damp(curAmberB, tAmbB, 5.2, dt);
      curClearcoat = THREE.MathUtils.damp(curClearcoat, targetClearcoat, 5.2, dt);
      curRoughness = THREE.MathUtils.damp(curRoughness, targetRoughness, 5.2, dt);
      curWireOpacity = THREE.MathUtils.damp(curWireOpacity, targetWireOpacity, 5.4, dt);
      curWireR = THREE.MathUtils.damp(curWireR, targetWireR, 5.4, dt);
      curWireG = THREE.MathUtils.damp(curWireG, targetWireG, 5.4, dt);
      curWireB = THREE.MathUtils.damp(curWireB, targetWireB, 5.4, dt);
      curAmberBackdropMix = THREE.MathUtils.damp(curAmberBackdropMix, targetAmberBackdropMix, 4.5, dt);
      dragYaw = THREE.MathUtils.damp(dragYaw, targetDragYaw, 7.0, dt);
      dragPitch = THREE.MathUtils.damp(dragPitch, targetDragPitch, 7.0, dt);
      curCamX = THREE.MathUtils.damp(curCamX, targetCamX, camDampK, dt);
      curCamY = THREE.MathUtils.damp(curCamY, targetCamY, camDampK, dt);
      curCamZ = THREE.MathUtils.damp(curCamZ, targetCamZ, camDampK, dt);
      curLookX = THREE.MathUtils.damp(curLookX, targetLookX, camDampK, dt);
      curLookY = THREE.MathUtils.damp(curLookY, targetLookY, camDampK, dt);
      curLookZ = THREE.MathUtils.damp(curLookZ, targetLookZ, camDampK, dt);
    }

    const idleBreathYaw = reducedMotion ? 0 : Math.sin(elapsed * 0.28) * 0.06;
    primaryHost.position.x = curPrimaryX;
    primaryHost.rotation.y = curPrimaryRotY + idleBreathYaw;

    // Morph tight surface-hugging triangulated wireframe across 01..04
    bustWireMat.opacity = curWireOpacity;
    bustWireMat.color.setRGB(curWireR, curWireG, curWireB);

    // Sync Hero-matched atmospheric radial shader uniforms (zero allocations)
    eaBackdropPointer.set(pointerX * 0.5 + 0.5, 0.5 - pointerY * 0.5);
    eaBackdropMat.uniforms.uTime.value = reducedMotion ? 0 : elapsed;
    eaBackdropMat.uniforms.uFocalX.value = curPrimaryX;
    eaBackdropMat.uniforms.uAmberMix.value = curAmberBackdropMix;

    updateEaWaveLattice(elapsed, curPrimaryX, pointerX, pointerY, activeStage);

    obsidianBustMat.clearcoat = curClearcoat;
    obsidianBustMat.roughness = curRoughness;
    for (let i = 0; i < gltfMaterials.length; i++) {
      const gm = gltfMaterials[i] as THREE.MeshPhysicalMaterial;
      gm.clearcoat = curClearcoat;
      gm.roughness = curRoughness;
    }

    plinthBase.position.x = curPrimaryX;
    plinthUpper.position.x = curPrimaryX;
    if (contactShadowMesh) {
      contactShadowMesh.position.x = curPrimaryX;
    }

    // Dynamic lighting choreography per camera framing
    if (isRes && !reducedMotion) {
      cyanRim.position.set(
        -4.2 + Math.sin(elapsed * 1.35) * 3.4,
        2.55,
        -0.9 + Math.cos(elapsed * 1.35) * 2.1
      );
    } else {
      cyanRim.position.set(-5.6, 2.2, -1.6);
    }

    if (isScore) {
      amberRim.position.set(-4.6, 1.45, -2.5);
    } else {
      amberRim.position.set(5.4, 1.6, -1.9);
    }

    const amberPulse = reducedMotion
      ? 0
      : isScore
        ? Math.sin(elapsed * 4.2) * 2.45 + Math.sin(elapsed * 8.4) * 0.55
        : Math.sin(elapsed * 2.1) * 0.36;

    if (isScore) {
      scanBounce.color.setRGB(curAmberR, curAmberG, curAmberB);
      scanBounce.intensity = reducedMotion ? 2.8 : 2.9 + Math.sin(elapsed * 4.2) * 1.15;
    } else {
      scanBounce.color.setRGB(0.22, 0.74, 0.97);
      scanBounce.intensity = isRes ? 3.8 : isDossier ? 2.1 : 1.75;
    }
    scanBounce.position.x = curPrimaryX + (isRes && !reducedMotion ? Math.sin(elapsed * 1.8) * 0.55 : 0);
    scanBounce.position.y = curScanY;

    keyLight.intensity = curKeyIntensity;
    cyanRim.intensity = curCyanIntensity;
    amberRim.intensity = Math.max(0.85, curAmberBase + amberPulse);
    amberRim.color.setRGB(curAmberR, curAmberG, curAmberB);

    stageGroup.rotation.y = dragYaw + pointerX * 0.09;
    stageGroup.rotation.x = dragPitch + pointerY * 0.04;

    camera.position.set(curCamX, curCamY, curCamZ);
    _lookAtTarget.set(curLookX, curLookY, curLookZ);
    camera.lookAt(_lookAtTarget);

    renderer.render(scene, camera);
  };

  // Load marble_bust_01 directly from Poly Haven's public CC0 CDN
  const gltfLoader = new GLTFLoader();
  gltfLoader.setCrossOrigin('anonymous');
  gltfLoader.load(
    MARBLE_BUST_CDN_URL,
    (gltf) => {
      if (disposed) {
        gltf.scene.traverse((obj) => {
          const mesh = obj as THREE.Mesh;
          if (!mesh.isMesh) return;
          mesh.geometry?.dispose();
          const mats = Array.isArray(mesh.material) ? mesh.material : [mesh.material];
          for (const mat of mats) {
            if (!mat) continue;
            disposeObjectTextures(mat);
            mat.dispose();
          }
        });
        return;
      }

      const rawRoot = gltf.scene;
      rawRoot.updateMatrixWorld(true);
      const box = new THREE.Box3().setFromObject(rawRoot);
      const size = new THREE.Vector3();
      const center = new THREE.Vector3();
      box.getSize(size);
      box.getCenter(center);

      const safeH = size.y > 0.001 ? size.y : 1;
      const normScale = 3.16 / safeH;

      const gltfPrimary = new THREE.Group();

      rawRoot.position.set(-center.x * normScale, -box.min.y * normScale, -center.z * normScale);
      rawRoot.scale.setScalar(normScale);

      const gltfMeshPairs: Array<{ host: THREE.Object3D; wireMesh: THREE.Mesh }> = [];

      rawRoot.traverse((obj) => {
        const mesh = obj as THREE.Mesh;
        if (!mesh.isMesh || !mesh.geometry) return;
        gltfGeometries.push(mesh.geometry);

        const origRaw = Array.isArray(mesh.material) ? mesh.material[0] : mesh.material;
        const origStd = origRaw as THREE.MeshStandardMaterial | undefined;
        const normalTex = origStd?.normalMap ?? null;
        const roughTex = origStd?.roughnessMap ?? null;
        if (normalTex) gltfTextures.push(normalTex);
        if (roughTex && roughTex !== normalTex) gltfTextures.push(roughTex);

        if (origRaw) {
          disposeObjectTextures(origRaw, normalTex, roughTex);
          origRaw.dispose();
        }

        const carvedMat = new THREE.MeshPhysicalMaterial({
          color: 0x0a0d13,
          metalness: 0.26,
          roughness: curRoughness,
          clearcoat: curClearcoat,
          clearcoatRoughness: 0.2,
          normalMap: normalTex,
          normalScale: new THREE.Vector2(1.45, 1.45),
          roughnessMap: roughTex,
          envMapIntensity: 1.08,
        });
        gltfMaterials.push(carvedMat);
        mesh.material = carvedMat;

        const wireOverlay = new THREE.Mesh(mesh.geometry, bustWireMat);
        wireOverlay.name = 'bust-surface-wireframe';
        wireOverlay.position.copy(mesh.position);
        wireOverlay.rotation.copy(mesh.rotation);
        wireOverlay.scale.copy(mesh.scale);
        wireOverlay.renderOrder = 2;
        if (mesh.parent) {
          gltfMeshPairs.push({ host: mesh.parent, wireMesh: wireOverlay });
        }
      });

      for (const pair of gltfMeshPairs) {
        pair.host.add(pair.wireMesh);
      }

      gltfPrimary.add(rawRoot);

      if (fallbackActive) {
        primaryHost.remove(fallbackBust.primaryGroup);
        for (const g of fallbackBust.geometries) g.dispose();
        fallbackActive = false;
      }

      primaryHost.add(gltfPrimary);

      if (!isSoftwareGl && !contextLost) {
        renderer.compile(scene, camera);
      }
      renderFrame(0, true);
    },
    undefined,
    () => {
      // Keep clean procedural obsidian bust fallback silently if offline/CDN blocked
    }
  );

  const loop = () => {
    if (disposed || contextLost || !isVisible || isDocHidden || reducedMotion) {
      rafId = 0;
      return;
    }
    timer.update();
    const dt = Math.min(timer.getDelta(), 0.05);
    renderFrame(dt, false);
    rafId = window.requestAnimationFrame(loop);
  };

  const startLoop = () => {
    if (disposed || contextLost || rafId !== 0 || !isVisible || isDocHidden || reducedMotion) return;
    timer.reset();
    rafId = window.requestAnimationFrame(loop);
  };

  const stopLoop = () => {
    if (rafId !== 0) {
      window.cancelAnimationFrame(rafId);
      rafId = 0;
    }
  };

  const onContextLost = (ev: Event) => {
    ev.preventDefault();
    contextLost = true;
    stopLoop();
  };

  const onContextRestored = () => {
    contextLost = false;
    renderFrame(0, true);
    if (!reducedMotion) startLoop();
  };

  renderer.domElement.addEventListener('webglcontextlost', onContextLost);
  renderer.domElement.addEventListener('webglcontextrestored', onContextRestored);

  let cachedMountRect: DOMRect | null = null;
  const invalidateMountRect = () => {
    cachedMountRect = null;
  };

  const onPointerMove = (ev: PointerEvent) => {
    if (!cachedMountRect) {
      cachedMountRect = mountEl.getBoundingClientRect();
    }
    const rect = cachedMountRect;
    if (rect.width <= 0 || rect.height <= 0) return;
    pointerX = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
    pointerY = ((ev.clientY - rect.top) / rect.height) * 2 - 1;
    if (isDragging) {
      const dx = ev.clientX - lastClientX;
      const dy = ev.clientY - lastClientY;
      lastClientX = ev.clientX;
      lastClientY = ev.clientY;
      targetDragYaw += dx * 0.008;
      targetDragPitch = Math.max(-0.36, Math.min(0.36, targetDragPitch + dy * 0.006));
      if (reducedMotion) renderFrame(0, true);
    }
  };

  const onPointerDown = (ev: PointerEvent) => {
    isDragging = true;
    lastClientX = ev.clientX;
    lastClientY = ev.clientY;
    mountEl.setPointerCapture?.(ev.pointerId);
  };

  const onPointerUp = (ev: PointerEvent) => {
    isDragging = false;
    try {
      mountEl.releasePointerCapture?.(ev.pointerId);
    } catch {
      // Ignore if pointer capture was not active
    }
  };

  const onPointerLeave = () => {
    isDragging = false;
    pointerX = 0;
    pointerY = 0;
  };

  mountEl.addEventListener('pointermove', onPointerMove);
  mountEl.addEventListener('pointerdown', onPointerDown);
  mountEl.addEventListener('pointerup', onPointerUp);
  mountEl.addEventListener('pointercancel', onPointerUp);
  mountEl.addEventListener('pointerleave', onPointerLeave);
  window.addEventListener('scroll', invalidateMountRect, { passive: true });

  const onVisibilityChange = () => {
    isDocHidden = document.hidden;
    if (isDocHidden) {
      stopLoop();
    } else {
      startLoop();
    }
  };
  document.addEventListener('visibilitychange', onVisibilityChange);

  const io =
    typeof IntersectionObserver !== 'undefined'
      ? new IntersectionObserver(
          (entries) => {
            const entry = entries[0];
            if (!entry) return;
            isVisible = entry.isIntersecting;
            if (isVisible) {
              startLoop();
            } else {
              stopLoop();
            }
          },
          { threshold: 0.04 }
        )
      : null;
  io?.observe(mountEl);

  const ro =
    typeof ResizeObserver !== 'undefined'
      ? new ResizeObserver(() => {
          if (disposed) return;
          invalidateMountRect();
          const w = Math.max(mountEl.clientWidth, 280);
          const h = Math.max(mountEl.clientHeight, 260);
          camera.aspect = w / h;
          camera.updateProjectionMatrix();
          eaBackdropMat.uniforms.uAspect.value = w / Math.max(1, h);
          renderer.setSize(w, h, false);
          if (reducedMotion) renderFrame(0, true);
        })
      : null;
  ro?.observe(mountEl);

  const motionQuery =
    typeof window.matchMedia === 'function'
      ? window.matchMedia('(prefers-reduced-motion: reduce)')
      : null;
  const onMotionChange = (ev: MediaQueryListEvent) => {
    reducedMotion = ev.matches;
    if (reducedMotion) {
      stopLoop();
      renderFrame(0, true);
    } else {
      startLoop();
    }
  };
  motionQuery?.addEventListener?.('change', onMotionChange);

  renderFrame(0, true);
  if (!reducedMotion) {
    startLoop();
  }

  return {
    setStage(nextIndex: number, nextCalloutVisible = true) {
      const bounded = Math.max(0, Math.min(EA_STAGES.length - 1, nextIndex));
      if (bounded === activeStage && nextCalloutVisible === showCallout) return;
      activeStage = bounded;
      showCallout = nextCalloutVisible;
      if (reducedMotion) {
        renderFrame(0, true);
      }
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      stopLoop();
      timer.dispose();
      io?.disconnect();
      ro?.disconnect();
      motionQuery?.removeEventListener?.('change', onMotionChange);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', onContextRestored);
      mountEl.removeEventListener('pointermove', onPointerMove);
      mountEl.removeEventListener('pointerdown', onPointerDown);
      mountEl.removeEventListener('pointerup', onPointerUp);
      mountEl.removeEventListener('pointercancel', onPointerUp);
      mountEl.removeEventListener('pointerleave', onPointerLeave);
      window.removeEventListener('scroll', invalidateMountRect);

      eaBackdropGeo.dispose();
      eaBackdropMat.dispose();
      plinthBaseGeo.dispose();
      plinthUpperGeo.dispose();
      plinthMat.dispose();
      contactShadowGeo.dispose();
      contactShadowMat?.dispose();
      contactShadowTex?.dispose();
      obsidianBustMat.dispose();
      bustWireMat.dispose();
      eaWaveGeo.dispose();
      eaWaveLineGeo.dispose();
      eaWaveLineMat.dispose();
      eaWavePointMat.dispose();
      if (fallbackActive) {
        for (const g of fallbackBust.geometries) g.dispose();
      }
      for (const g of gltfGeometries) g.dispose();
      for (const m of gltfMaterials) m.dispose();
      for (const t of gltfTextures) t.dispose();
      scene.environment = null;
      envTarget.dispose();
      scene.clear();
      renderer.renderLists?.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === mountEl) {
        mountEl.removeChild(renderer.domElement);
      }
    },
  };
}

interface EvidenceArchitectureStageProps {
  onOpenWalkthrough: () => void;
}

const EA_BEAT_CENTERS = [0.2, 0.43, 0.66, 0.89] as const;

function EvidenceArchitectureStage({ onOpenWalkthrough }: EvidenceArchitectureStageProps) {
  const [activeIdx, setActiveIdx] = useState<number>(0);
  const [calloutVisible, setCalloutVisible] = useState<boolean>(false);
  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);
  const trackRef = useRef<HTMLDivElement | null>(null);
  const mountRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<{
    setStage: (idx: number, calloutVisible?: boolean) => void;
    dispose: () => void;
  } | null>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const manualOverrideUntilRef = useRef<number>(0);
  const disposal = useThreeDisposal();

  useEffect(() => {
    const mountEl = mountRef.current;
    if (!mountEl) return;

    const handle = createEvidenceArchitectureScene(mountEl, 0, false);
    if (!handle) {
      setWebglUnavailable(true);
      return;
    }

    sceneRef.current = handle;
    const unregister = disposal.registerHandle(handle);
    return () => {
      unregister();
      sceneRef.current = null;
    };
  }, [disposal]);

  useEffect(() => {
    const trackEl = trackRef.current;
    if (!trackEl) return;

    let rafPending = false;
    const reducedQuery =
      typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-reduced-motion: reduce)')
        : null;
    const narrowQuery =
      typeof window.matchMedia === 'function'
        ? window.matchMedia('(max-width: 900px)')
        : null;

    const syncFromScroll = () => {
      rafPending = false;
      if (reducedQuery?.matches || narrowQuery?.matches) {
        setCalloutVisible(true);
        return;
      }
      if (performance.now() < manualOverrideUntilRef.current) return;

      const rect = trackEl.getBoundingClientRect();
      const vh = window.innerHeight || 800;
      const scrollSpan = Math.max(1, rect.height - vh * 0.82);
      const rawProgress = (vh * 0.14 - rect.top) / scrollSpan;
      const p = Math.max(0, Math.min(1, rawProgress));

      if (p <= 0.08) {
        setCalloutVisible(false);
        setActiveIdx(0);
      } else if (p <= 0.31) {
        setCalloutVisible(true);
        setActiveIdx(0);
      } else if (p <= 0.54) {
        setCalloutVisible(true);
        setActiveIdx(1);
      } else if (p <= 0.77) {
        setCalloutVisible(true);
        setActiveIdx(2);
      } else {
        setCalloutVisible(true);
        setActiveIdx(3);
      }
    };

    const onScrollOrResize = () => {
      if (rafPending) return;
      rafPending = true;
      window.requestAnimationFrame(syncFromScroll);
    };

    syncFromScroll();
    window.addEventListener('scroll', onScrollOrResize, { passive: true });
    window.addEventListener('resize', onScrollOrResize, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScrollOrResize);
      window.removeEventListener('resize', onScrollOrResize);
    };
  }, []);

  useEffect(() => {
    sceneRef.current?.setStage(activeIdx, calloutVisible);
  }, [activeIdx, calloutVisible]);

  const selectStageBeat = useCallback((idx: number, scrollTrack = true) => {
    setActiveIdx(idx);
    setCalloutVisible(true);

    if (!scrollTrack) return;
    const trackEl = trackRef.current;
    const isReduced =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const isNarrow =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(max-width: 900px)').matches;

    if (!trackEl || isNarrow) return;

    const rect = trackEl.getBoundingClientRect();
    const vh = window.innerHeight || 800;
    const scrollSpan = Math.max(1, rect.height - vh * 0.82);
    const trackTopDoc = rect.top + window.scrollY;
    const targetScrollY = Math.max(
      0,
      trackTopDoc - vh * 0.14 + EA_BEAT_CENTERS[idx] * scrollSpan
    );

    manualOverrideUntilRef.current = performance.now() + (isReduced ? 80 : 650);
    window.scrollTo({
      top: targetScrollY,
      behavior: isReduced ? 'auto' : 'smooth',
    });
  }, []);

  const handleStageKeyDown = useCallback(
    (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
      let nextIdx: number | null = null;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % EA_STAGES.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + EA_STAGES.length) % EA_STAGES.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = EA_STAGES.length - 1;
      if (nextIdx === null) return;
      e.preventDefault();
      selectStageBeat(nextIdx, true);
      tabRefs.current[nextIdx]?.focus();
    },
    [selectStageBeat]
  );

  const stage = EA_STAGES[activeIdx];
  const gliderStyle = { '--arch-idx': activeIdx } as CSSProperties;
  const popupSideClass = activeIdx % 2 === 0 ? 'is-side-right' : 'is-side-left';

  return (
    <div ref={trackRef} className="ea-scroll-track">
      <div className="ea-sticky-viewport">
        <div className="proteus-section-head">
          <div className="proteus-head-direct">
            <h2 className="proteus-section-title proteus-inset-title">Evidence Architecture</h2>
            <p className="proteus-section-sub">
              From lookalike discovery and headless Chromium capture to registrar takedown exports.
            </p>
          </div>
          <button
            type="button"
            className="studio-btn-obsidian"
            onClick={onOpenWalkthrough}
          >
            <span>Open 3D Walkthrough</span>
            <ArrowUpRight size={15} className="studio-btn-icon" aria-hidden="true" />
          </button>
        </div>

        <div className="ea-architecture-shell">
          <div className="proteus-arch-rail">
            <div
              className="proteus-arch-stops"
              role="tablist"
              aria-label="Evidence architecture stages"
            >
              {EA_STAGES.map((item, idx) => {
                const isSelected = idx === activeIdx;
                return (
                  <button
                    key={item.index}
                    ref={(el) => {
                      tabRefs.current[idx] = el;
                    }}
                    type="button"
                    role="tab"
                    id={`ea-tab-${item.index}`}
                    aria-selected={isSelected}
                    aria-controls={`ea-panel-${item.index}`}
                    tabIndex={isSelected ? 0 : -1}
                    className={`proteus-arch-stop${isSelected ? ' is-active' : ''}`}
                    onClick={() => selectStageBeat(idx, true)}
                    onKeyDown={(e) => handleStageKeyDown(e, idx)}
                  >
                    <span className="proteus-arch-stop-num">{item.index}</span>
                    <span className="proteus-arch-stop-label">{item.navLabel}</span>
                  </button>
                );
              })}
            </div>
            <div className="proteus-arch-track" aria-hidden="true">
              <div className="proteus-arch-glider" style={gliderStyle} />
            </div>
          </div>

          <div
            id={`ea-panel-${stage.index}`}
            role="tabpanel"
            aria-labelledby={`ea-tab-${stage.index}`}
            className="ea-stage-frame"
          >
            <div
              ref={mountRef}
              className={`ea-canvas-mount${webglUnavailable ? ' is-hidden' : ''}`}
              aria-hidden={webglUnavailable}
            />

            {webglUnavailable && (
              <div className="hiw-canvas-fallback" aria-hidden="true">
                <span className="hiw-fallback-index">{stage.index}</span>
                <span className="hiw-fallback-label">{stage.title}</span>
              </div>
            )}

            {calloutVisible ? (
              <aside
                key={stage.index}
                className={`ea-callout-popup ${popupSideClass}`}
                data-stage={stage.stageKey}
                style={{ zIndex: 9999 }}
                aria-label={`Phase ${stage.index} specification`}
              >
                <span className="ea-spec-index" style={{ color: stage.accentHex }}>
                  {stage.index}
                </span>
                <h3 className="ea-spec-title">{stage.title}</h3>
                <span
                  className="ea-spec-rule"
                  style={{ backgroundColor: stage.accentHex }}
                  aria-hidden="true"
                />
                <div className="ea-spec-tokens">
                  <span>{stage.tokens[0]}</span>
                  <span className="ea-spec-sep" aria-hidden="true"> · </span>
                  <span>{stage.tokens[1]}</span>
                  <span className="ea-spec-sep" aria-hidden="true"> · </span>
                  <span>{stage.tokens[2]}</span>
                </div>
                <p className="ea-spec-desc">{stage.description}</p>
              </aside>
            ) : (
              <div className="ea-hud-overlay">
                <div className="ea-hud-bl" key={stage.index}>
                  <span className="ea-spec-index" style={{ color: stage.accentHex }}>
                    {stage.index}
                  </span>
                  <h3 className="ea-spec-title">{stage.title}</h3>
                  <span
                    className="ea-spec-rule"
                    style={{ backgroundColor: stage.accentHex }}
                    aria-hidden="true"
                  />
                  <div className="ea-spec-tokens">
                    <span>{stage.tokens[0]}</span>
                    <span className="ea-spec-sep" aria-hidden="true"> · </span>
                    <span>{stage.tokens[1]}</span>
                    <span className="ea-spec-sep" aria-hidden="true"> · </span>
                    <span>{stage.tokens[2]}</span>
                  </div>
                  <p className="ea-spec-desc">{stage.description}</p>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export function ProteusLandingSections({
  onSelectScanner,
  onOpenHowItWorks,
}: ProteusLandingSectionsProps) {
  const { user } = useAuth();
  const { activeOrganization } = useOrganizations();
  const isAuthenticated = Boolean(user);
  const [activeCapIdx, setActiveCapIdx] = useState<number>(0);
  const [portalEl, setPortalEl] = useState<HTMLDivElement | null>(null);
  const [scanState, setScanState] = useState<PreviewScanState>({ phase: 'idle' });
  const [selectedDomain, setSelectedDomain] = useState<string>('');
  const [inspectedNode, setInspectedNode] = useState<DomainInspectSelectionInfo | null>(null);
  const [graphUnavailable, setGraphUnavailable] = useState<boolean>(false);
  const [resultView, setResultView] = useState<'constellation' | 'analytics'>('constellation');
  const [mailAudits, setMailAudits] = useState<Record<string, MailAudit>>({});
  const [exportFeedback, setExportFeedback] = useState<string | null>(null);

  const scanRunIdRef = useRef<number>(0);
  const phaseRef = useRef<PreviewScanState['phase']>('idle');
  phaseRef.current = scanState.phase;
  const timersRef = useRef<number[]>([]);
  const exportToastTimerRef = useRef<number | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const pendingLaunchRef = useRef<{
    runId: number;
    targetDomain: string;
    passVal: 1 | 2;
    onlineVal: boolean;
    inspectVal: boolean;
    fallbackNote: string;
    liveScanId: string | null;
    authenticated: boolean;
  } | null>(null);
  const graphMountRef = useRef<HTMLDivElement | null>(null);
  const constellationRef = useRef<DomainConstellationHandle | null>(null);
  const selectedDomainRef = useRef<string>('');
  selectedDomainRef.current = selectedDomain;
  const inspectedNodeRef = useRef<DomainInspectSelectionInfo | null>(null);
  inspectedNodeRef.current = inspectedNode;
  const constellationDisposal = useThreeDisposal();

  const clearScanTimers = useCallback(() => {
    for (const id of timersRef.current) {
      window.clearTimeout(id);
    }
    timersRef.current = [];
    abortRef.current?.abort();
    abortRef.current = null;
  }, []);

  useEffect(() => {
    return () => {
      if (exportToastTimerRef.current !== null) {
        window.clearTimeout(exportToastTimerRef.current);
      }
    };
  }, []);

  const syncHostClasses = useCallback((active: boolean) => {
    const slot = document.querySelector<HTMLElement>('.scanner-workbench-slot');
    const centerpiece = document.querySelector<HTMLElement>('.scanner-centerpiece');
    if (slot) slot.classList.toggle('has-preview-scan', active);
    if (centerpiece) centerpiece.classList.toggle('has-preview-scan', active);
  }, []);

  const finalizeScanToResults = useCallback(
    (runId: number, immediatePopup = false) => {
      const pending = pendingLaunchRef.current;
      if (!pending || pending.runId !== runId || scanRunIdRef.current !== runId) return;

      clearScanTimers();
      pendingLaunchRef.current = null;

      if (pending.liveScanId) {
        syncHostClasses(false);
        setScanState({ phase: 'idle' });
        navigate(`/scan/${encodeURIComponent(pending.liveScanId)}`);
        return;
      }

      if (pending.authenticated) {
        syncHostClasses(false);
        setScanState({ phase: 'idle' });
        window.alert('The scan is still starting. Open the Scan workspace to follow its progress.');
        return;
      }

      const results = generatePreviewScanResults(
        pending.targetDomain,
        pending.passVal,
        pending.onlineVal,
        pending.inspectVal
      );
      const primaryDomain = results.findings[0]?.domain ?? '';
      setSelectedDomain(primaryDomain);
      setResultView('constellation');
      setExportFeedback(null);
      setScanState({
        phase: 'results',
        brand: pending.targetDomain,
        results,
        fallbackNote: pending.fallbackNote,
      });

      if (primaryDomain) {
        const reduced =
          typeof window.matchMedia === 'function' &&
          window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        const popupDelay = reduced || immediatePopup ? 0 : 190;
        const inspectTimerId = window.setTimeout(() => {
          if (scanRunIdRef.current !== runId || inspectedNodeRef.current) return;
          constellationRef.current?.selectNodeById(primaryDomain);
        }, popupDelay);
        timersRef.current.push(inspectTimerId);
      }
    },
    [clearScanTimers, syncHostClasses]
  );

  const skipScannerLaunch = useCallback(() => {
    const pending = pendingLaunchRef.current;
    if (phaseRef.current !== 'scanning' || !pending) return;
    finalizeScanToResults(pending.runId, true);
  }, [finalizeScanToResults]);

  const resetPreviewScan = useCallback(() => {
    scanRunIdRef.current += 1;
    pendingLaunchRef.current = null;
    clearScanTimers();
    syncHostClasses(false);
    setScanState({ phase: 'idle' });
    setSelectedDomain('');
    setInspectedNode(null);
    setGraphUnavailable(false);
    setResultView('constellation');
    setMailAudits({});
    setExportFeedback(null);
    window.requestAnimationFrame(() => {
      const btn = document.querySelector<HTMLButtonElement>('#proteus-workbench #scan-btn');
      if (btn) {
        btn.disabled = false;
        btn.removeAttribute('disabled');
      }
      document.querySelector<HTMLInputElement>('#proteus-workbench #brand-input')?.focus();
    });
  }, [clearScanTimers, syncHostClasses]);

  const startScannerLaunch = useCallback(() => {
    if (phaseRef.current === 'scanning') return;
    const wb = document.querySelector<HTMLElement>('#proteus-workbench');
    if (!wb || !wb.classList.contains('is-launch')) return;

    const inputEl = wb.querySelector<HTMLInputElement>('#brand-input');
    const rangeEl = wb.querySelector<HTMLInputElement>('#pass-range');
    const onlineEl =
      wb.querySelector<HTMLInputElement>('#online-toggle') ??
      wb.querySelector<HTMLInputElement>('#opt-online');
    const inspectEl =
      wb.querySelector<HTMLInputElement>('#inspect-toggle') ??
      wb.querySelector<HTMLInputElement>('#opt-inspect');

    const rawInput = inputEl?.value ?? '';
    const targetDomain = normalizeTargetDomain(rawInput);
    if (inputEl && rawInput.trim() !== targetDomain) {
      setNativeInputValue(inputEl, targetDomain);
    }

    const passVal: 1 | 2 = rangeEl?.value === '2' ? 2 : 1;
    const onlineVal = onlineEl ? onlineEl.checked : true;
    const inspectVal = inspectEl ? inspectEl.checked : false;

    clearScanTimers();
    const myRun = ++scanRunIdRef.current;
    pendingLaunchRef.current = {
      runId: myRun,
      targetDomain,
      passVal,
      onlineVal,
      inspectVal,
      fallbackNote: 'LOCAL SIMULATED TELEMETRY',
      liveScanId: null,
      authenticated: isAuthenticated,
    };

    syncHostClasses(true);
    setInspectedNode(null);
    setGraphUnavailable(false);
    setResultView('constellation');
    setMailAudits({});
    setExportFeedback(null);
    setScanState({
      phase: 'scanning',
      brand: targetDomain,
      progressPct: 26,
      activeStepIdx: 0,
      stepLabel: `01 PERMUTATIONS · Synthesizing vectors for ${targetDomain}`,
    });

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    try {
      const orgId =
        activeOrganization?.id ??
        window.localStorage.getItem('proteus.activeOrganizationId');
      if (orgId) headers['X-Organization-Id'] = orgId;
    } catch {
      // Ignore storage access restrictions in sandboxed iframes
    }
    const csrf = readCsrfToken();
    if (csrf) headers['X-CSRF-Token'] = csrf;

    const controller = new AbortController();
    abortRef.current = controller;
    const timeoutId = window.setTimeout(
      () => controller.abort(),
      isAuthenticated ? 20000 : 1150
    );
    timersRef.current.push(timeoutId);

    void apiFetch('/api/scan', {
      method: 'POST',
      headers,
      credentials: 'include',
      signal: controller.signal,
      body: JSON.stringify(buildScanRequest(targetDomain, passVal, onlineVal, inspectVal)),
    })
      .then(async (res) => {
        window.clearTimeout(timeoutId);
        if (scanRunIdRef.current !== myRun || !pendingLaunchRef.current) return;
        if (res.ok) {
          const data = (await res.json()) as { scan_id?: string };
          if (data && typeof data.scan_id === 'string' && data.scan_id.trim()) {
            const liveScanId = data.scan_id.trim();
            pendingLaunchRef.current.liveScanId = liveScanId;
            if (isAuthenticated) {
              clearScanTimers();
              pendingLaunchRef.current = null;
              syncHostClasses(false);
              setScanState({ phase: 'idle' });
              navigate(`/scan/${encodeURIComponent(liveScanId)}`);
            }
            return;
          }
        }
        if (isAuthenticated) {
          clearScanTimers();
          pendingLaunchRef.current = null;
          syncHostClasses(false);
          setScanState({ phase: 'idle' });
          window.alert(
            res.status === 401 || res.status === 403
              ? 'Your session or active organization is not authorized to start a scan. Sign in again and retry.'
              : `The scan could not be started (HTTP ${res.status}). Please retry from the Scan workspace.`
          );
          return;
        }
        pendingLaunchRef.current.fallbackNote =
          res.status === 401 || res.status === 403
            ? 'UNAUTHENTICATED SESSION · SIMULATED TELEMETRY'
            : `API HTTP ${res.status} · SIMULATED TELEMETRY`;
      })
      .catch(() => {
        if (scanRunIdRef.current !== myRun || !pendingLaunchRef.current) return;
        if (isAuthenticated) {
          clearScanTimers();
          pendingLaunchRef.current = null;
          syncHostClasses(false);
          setScanState({ phase: 'idle' });
          window.alert('The scan could not be started. Check your connection and retry from the Scan workspace.');
          return;
        }
        pendingLaunchRef.current.fallbackNote = 'OFFLINE PREVIEW · SIMULATED TELEMETRY';
      });

    const stages: Array<{ delay: number; pct: number; stepIdx: 0 | 1 | 2; label: string }> = [
      {
        delay: 400,
        pct: 64,
        stepIdx: 1,
        label: '02 DNS / RDAP · Resolving live records & registration age',
      },
      {
        delay: 820,
        pct: 94,
        stepIdx: 2,
        label: '03 INFRASTRUCTURE GRAPH · Correlating ASN, MX & TLS clusters',
      },
    ];

    for (const stage of stages) {
      const tId = window.setTimeout(() => {
        if (scanRunIdRef.current !== myRun) return;
        setScanState({
          phase: 'scanning',
          brand: targetDomain,
          progressPct: stage.pct,
          activeStepIdx: stage.stepIdx,
          stepLabel: stage.label,
        });
      }, stage.delay);
      timersRef.current.push(tId);
    }

    if (!isAuthenticated) {
      const doneId = window.setTimeout(() => {
        finalizeScanToResults(myRun, false);
      }, 1220);
      timersRef.current.push(doneId);
    }
  }, [
    activeOrganization?.id,
    clearScanTimers,
    finalizeScanToResults,
    isAuthenticated,
    syncHostClasses,
  ]);

  useEffect(() => {
    const slot = document.querySelector<HTMLElement>('.scanner-workbench-slot');
    if (!slot) return;

    let portalNode = slot.querySelector<HTMLDivElement>('.scanner-preview-portal');
    if (!portalNode) {
      portalNode = document.createElement('div');
      portalNode.className = 'scanner-preview-portal';
      slot.appendChild(portalNode);
    }
    setPortalEl(portalNode);

    const ensureButtonEnabled = () => {
      const wb = slot.querySelector<HTMLElement>('#proteus-workbench');
      const btn = wb?.querySelector<HTMLButtonElement>('#scan-btn');
      if (wb?.classList.contains('is-launch') && btn && btn.disabled) {
        btn.disabled = false;
        btn.removeAttribute('disabled');
      }
    };

    ensureButtonEnabled();

    const observer = new MutationObserver(() => {
      ensureButtonEnabled();
    });
    observer.observe(slot, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['disabled', 'class'],
    });

    const onClickCapture = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      const btn = target?.closest('#scan-btn');
      if (!btn || !slot.querySelector('#proteus-workbench.is-launch')) return;
      e.preventDefault();
      e.stopPropagation();
      startScannerLaunch();
    };

    const onSubmitCapture = (e: SubmitEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target?.closest('form.wb-launch-card')) return;
      e.preventDefault();
      e.stopPropagation();
      startScannerLaunch();
    };

    slot.addEventListener('click', onClickCapture, true);
    slot.addEventListener('submit', onSubmitCapture, true);

    return () => {
      observer.disconnect();
      slot.removeEventListener('click', onClickCapture, true);
      slot.removeEventListener('submit', onSubmitCapture, true);
      clearScanTimers();
      syncHostClasses(false);
    };
  }, [clearScanTimers, startScannerLaunch, syncHostClasses]);

  const activeFinding = useMemo(() => {
    if (scanState.phase !== 'results' || !selectedDomain) {
      return scanState.phase === 'results' ? scanState.results.findings[0] ?? null : null;
    }
    return (
      scanState.results.findings.find((f) => f.domain === selectedDomain) ??
      scanState.results.findings[0] ??
      null
    );
  }, [scanState, selectedDomain]);

  const activeClusterEdges = useMemo<DomainClusterEdgeInput[]>(() => {
    if (scanState.phase !== 'results') return [];
    const out: DomainClusterEdgeInput[] = [];
    for (const c of scanState.results.clusters) {
      for (const edge of c.edges) {
        if (typeof edge.from === 'string' && typeof edge.to === 'string') {
          out.push({
            from: edge.from,
            to: edge.to,
            label: edge.value != null ? String(edge.value) : undefined,
          });
        }
      }
    }
    return out;
  }, [scanState]);

  // Mount the OSINT Spider Map scene whenever scanning/results portal is active
  const isPortalActive = Boolean(portalEl) && scanState.phase !== 'idle';
  useEffect(() => {
    if (!isPortalActive) return;
    const mountEl = graphMountRef.current;
    if (!mountEl) return;

    const handle = createDomainConstellationScene(mountEl, {
      brand: scanState.brand,
      mode: 'scanning',
      scanProgressPct: 18,
      onSelectDomain: (dom) => {
        setSelectedDomain(dom ?? '');
      },
      onInspectNode: (info) => {
        setInspectedNode(info);
        setSelectedDomain(info?.kind === 'lookalike' && info.domain ? info.domain : '');
      },
      onError: () => {
        setGraphUnavailable(true);
      },
    });

    if (!handle) {
      setGraphUnavailable(true);
      return;
    }

    constellationRef.current = handle;
    const unregister = constellationDisposal.registerHandle(handle);

    return () => {
      unregister();
      constellationRef.current = null;
    };
    // Mount once per active scan session lifecycle; updates pushed via handle methods below
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isPortalActive, portalEl, constellationDisposal]);

  // Push live scan stage / OSINT spider graph topology updates into existing canvas engine
  useEffect(() => {
    const handle = constellationRef.current;
    if (!handle || scanState.phase === 'idle') return;

    if (scanState.phase === 'scanning') {
      handle.setScanState(scanState.brand, scanState.progressPct);
      return;
    }

    const nodes = scanState.results.findings.map((f) => ({
      domain: f.domain,
      tier: f.tier,
      score: f.score,
      asn: f.facts?.asn ?? null,
      asnOrg: f.facts?.asn_org ?? null,
      ip: f.facts?.a_records?.[0] ?? null,
      mutationType: f.mutation_type,
      registrar: f.facts?.registrar ?? null,
      createdDaysAgo: f.facts?.created_days_ago ?? null,
      mxCount: f.facts?.mx_records?.length ?? 0,
      country: f.facts?.country ?? null,
      tlsIssuer: f.facts?.tls_issuer ?? null,
      similarityPct: f.similarity_pct,
    }));
    handle.setTopology(
      scanState.brand,
      nodes,
      activeClusterEdges,
      selectedDomainRef.current || nodes[0]?.domain || null
    );
  }, [scanState, activeClusterEdges]);

  const clearInspectedNode = useCallback(() => {
    setInspectedNode(null);
    setSelectedDomain('');
    constellationRef.current?.setSelectedDomain(null);
  }, []);

  useEffect(() => {
    if (!inspectedNode) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        clearInspectedNode();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [inspectedNode, clearInspectedNode]);

  const showExportToast = useCallback((msg: string) => {
    if (exportToastTimerRef.current !== null) {
      window.clearTimeout(exportToastTimerRef.current);
    }
    setExportFeedback(msg);
    exportToastTimerRef.current = window.setTimeout(() => {
      setExportFeedback(null);
      exportToastTimerRef.current = null;
    }, 2400);
  }, []);

  const handleExport = useCallback(
    (format: 'csv' | 'json' | 'txt') => {
      if (scanState.phase !== 'results') return;
      downloadScanArtifact(scanState.results, format, mailAudits);
      showExportToast(`Exported ${format.toUpperCase()}`);
    },
    [mailAudits, scanState, showExportToast]
  );

  const handleExportAll = useCallback(() => {
    if (scanState.phase !== 'results') return;
    const snapshot = scanState.results;
    const auditsSnapshot = mailAudits;
    (['csv', 'json', 'txt'] as const).forEach((fmt, idx) => {
      window.setTimeout(() => {
        downloadScanArtifact(snapshot, fmt, auditsSnapshot);
      }, idx * 180);
    });
    showExportToast('Exported CSV, JSON & TXT');
  }, [mailAudits, scanState, showExportToast]);

  const outerPopupTelemetry = useMemo(() => {
    if (scanState.phase !== 'results' || !inspectedNode) return null;
    const findings = scanState.results.findings;
    if (findings.length === 0) return null;

    const formatTerseSignals = (
      signals: FindingDto['signals'],
      ageDays?: number | null
    ) => {
      const MAP: Record<string, string> = {
        confusable_homoglyph: 'CONFUSABLE + LOGIN LURE',
        fresh_registration_7d: typeof ageDays === 'number' ? `AGE ${ageDays}D` : 'AGE < 7D',
        active_tls_mx: 'TLS + MX',
        verify_lure: 'VERIFY LURE',
        infra_drift: 'DNS + TLS DRIFT',
        portal_tld_swap: 'PORTAL + .CO TLD',
        mail_host_mx: 'MX ROUTE',
        support_keyword: 'SUPPORT LURE',
        cloud_edge: 'CLOUD COMPUTE',
        shared_edge_asn: 'SHARED EDGE AS13335',
        billing_lure: 'BILLING LURE',
        typo_edit_1: 'TYPO EDIT-1',
      };
      return signals.slice(0, 3).map((sig) => ({
        key: sig.key,
        points: sig.points,
        label:
          MAP[sig.key] ??
          (sig.label.length <= 26
            ? sig.label.toUpperCase()
            : sig.key.replace(/_/g, ' ').toUpperCase()),
      }));
    };

    const formatTlsMxFact = (facts: FindingDto['facts']) => {
      const mxCount = facts?.mx_records?.length ?? 0;
      let tlsText = 'No TLS';
      if (facts?.tls_issuer) {
        const expMs = facts.tls_not_after ? Date.parse(facts.tls_not_after) : NaN;
        const refMs = facts.observed_at ? Date.parse(facts.observed_at) : Date.now();
        const expired = Number.isFinite(expMs) && Number.isFinite(refMs) && expMs < refMs;
        tlsText = expired ? `${facts.tls_issuer} (Expired)` : facts.tls_issuer;
      }
      return `${tlsText} · ${mxCount > 0 ? `MX (${mxCount})` : 'No MX'}`;
    };

    if (inspectedNode.kind === 'root') {
      const top = findings[0];
      const facts = top.facts;
      const pivotLinks = inspectedNode.connectedPivots.slice(0, 4).map((p) => ({
        id: p.id,
        label: p.label,
      }));
      return {
        key: inspectedNode.id,
        title: scanState.brand,
        score: top.score,
        tier: top.tier,
        metaLine: `${findings.length} evaluated lookalikes`,
        signals: formatTerseSignals(top.signals, facts?.created_days_ago),
        ip: facts?.a_records?.[0] ?? 'NXDOMAIN',
        region: facts?.country ?? 'Unassigned',
        asn: facts?.asn
          ? `${facts.asn}${facts.asn_org ? ` · ${facts.asn_org}` : ''}`
          : facts
            ? 'No ASN'
            : 'NXDOMAIN',
        tlsMx: formatTlsMxFact(facts),
        registrar: facts?.registrar ?? (facts ? 'No RDAP registrar' : 'Unregistered'),
        related: pivotLinks,
      };
    }

    if (inspectedNode.pivot) {
      const pivot = inspectedNode.pivot;
      const linkedFindings = findings
        .filter((f) => pivot.connectedDomains.includes(f.domain))
        .sort((a, b) => b.score - a.score);
      const primary = linkedFindings[0] ?? null;
      const facts = primary?.facts ?? null;

      return {
        key: inspectedNode.id,
        title: pivot.label,
        score: primary?.score ?? 0,
        tier: primary?.tier ?? ('LOW' as Tier),
        metaLine: pivot.sublabel,
        signals: primary ? formatTerseSignals(primary.signals, facts?.created_days_ago) : [],
        ip: pivot.kind === 'ip' ? pivot.label : facts?.a_records?.[0] ?? 'NXDOMAIN',
        region: facts?.country ?? 'Unknown',
        asn:
          pivot.kind === 'asn'
            ? `${pivot.label} · ${pivot.sublabel}`
            : facts?.asn
              ? `${facts.asn}${facts.asn_org ? ` · ${facts.asn_org}` : ''}`
              : 'No ASN attributed',
        tlsMx: formatTlsMxFact(facts),
        registrar: facts?.registrar ?? (facts ? 'No RDAP registrar' : 'Unregistered'),
        related: pivot.connectedDomains.slice(0, 4).map((d) => ({ id: d, label: d })),
      };
    }

    const finding =
      findings.find((f) => f.domain === inspectedNode.domain) ?? activeFinding ?? findings[0];
    const facts = finding.facts;
    const ageText =
      typeof facts?.created_days_ago === 'number'
        ? `${facts.created_days_ago}D`
        : facts
          ? 'AGE N/A'
          : 'NXDOMAIN';

    return {
      key: finding.domain,
      title: finding.domain,
      score: finding.score,
      tier: finding.tier,
      metaLine: `${finding.mutation_type.toUpperCase()} · ${finding.similarity_pct}% · ${ageText}`,
      signals: formatTerseSignals(finding.signals, facts?.created_days_ago),
      ip: facts?.a_records?.[0] ?? 'NXDOMAIN',
      region: facts?.country ?? 'Unresolved',
      asn: facts?.asn
        ? `${facts.asn}${facts.asn_org ? ` · ${facts.asn_org}` : ''}`
        : facts
          ? 'No ASN'
          : 'NXDOMAIN',
      tlsMx: formatTlsMxFact(facts),
      registrar: facts?.registrar ?? (facts ? 'No RDAP registrar' : 'Unregistered'),
      related: inspectedNode.connectedPivots.slice(0, 4).map((p) => ({
        id: p.id,
        label: p.label,
      })),
    };
  }, [scanState, inspectedNode, activeFinding]);

  const previewNode =
    isPortalActive && portalEl
      ? createPortal(
          <div
            className={`scanner-spider-shell${outerPopupTelemetry && resultView === 'constellation' ? ' has-outer-popups' : ''}${
              scanState.phase === 'results' && resultView !== 'constellation'
                ? ' is-panel-view'
                : ''
            }`}
          >
            {/* Outer Left Flank Borderless Editorial Telemetry: Domain, Risk & Signals */}
            {outerPopupTelemetry && resultView === 'constellation' && (
              <aside
                className="scanner-outer-popup scanner-outer-popup-left"
                data-tier={outerPopupTelemetry.tier}
                aria-label="Selected node risk and signals"
              >
                <div key={outerPopupTelemetry.key} className="scanner-outer-popup-body">
                  <div className="scanner-outer-top-stack">
                    <div className="scanner-outer-header">
                      <div className="scanner-outer-popup-top">
                        <h3 className="scanner-outer-title">{outerPopupTelemetry.title}</h3>
                        <button
                          type="button"
                          className="scanner-outer-close"
                          aria-label="Close telemetry popup"
                          onClick={clearInspectedNode}
                        >
                          <X size={14} aria-hidden="true" />
                        </button>
                      </div>
                      <div className="scanner-outer-risk-line" data-tier={outerPopupTelemetry.tier}>
                        <span className="scanner-outer-score">{outerPopupTelemetry.score}</span>
                        <span aria-hidden="true"> · </span>
                        <span className="scanner-outer-tier">{outerPopupTelemetry.tier}</span>
                      </div>
                      {outerPopupTelemetry.metaLine && (
                        <div className="scanner-outer-meta-line">{outerPopupTelemetry.metaLine}</div>
                      )}
                    </div>

                    {outerPopupTelemetry.signals.length > 0 && (
                      <div className="scanner-outer-block">
                        <ul className="scanner-outer-signals">
                          {outerPopupTelemetry.signals.map((sig) => (
                            <li key={sig.key} className="scanner-outer-signal-row">
                              <span className="scanner-outer-signal-label">{sig.label}</span>{' '}
                              <strong
                                className="scanner-outer-signal-pts"
                                data-tier={outerPopupTelemetry.tier}
                              >
                                +{sig.points}
                              </strong>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                </div>
              </aside>
            )}

            {/* Central OSINT Spider Map Stage + Fact-Based Map / Analytics / Proof */}
            <div
              className={`scanner-constellation-stage${
                scanState.phase === 'scanning' ? ' is-scanning' : ' is-results'
              }${resultView !== 'constellation' && scanState.phase === 'results' ? ' is-panel-mode' : ''}`}
              role="region"
              aria-label="Interactive OSINT spider map and domain telemetry"
            >
              {/* Full-Stage Clean Obsidian OSINT Spider Map Canvas */}
              <div
                ref={graphMountRef}
                className={`scanner-constellation-canvas${
                  graphUnavailable || (scanState.phase === 'results' && resultView !== 'constellation')
                    ? ' is-hidden'
                    : ''
                }`}
                aria-hidden={
                  graphUnavailable || (scanState.phase === 'results' && resultView !== 'constellation')
                }
              />

              {graphUnavailable && resultView === 'constellation' && (
                <div className="scanner-stage-fallback" aria-hidden="true">
                  <span className="hiw-fallback-index">{scanState.brand}</span>
                  <span className="hiw-fallback-label">Select a node to inspect</span>
                </div>
              )}

              {/* Header HUD Bar */}
              <div
                className={`scanner-hud-overlay${
                  scanState.phase === 'results' && resultView !== 'constellation'
                    ? ' is-docked-bar'
                    : ''
                }`}
              >
                {/* Top-Left: Clean Target Brand Anchor */}
                <div className="scanner-hud-tl">
                  {scanState.phase === 'scanning' ? (
                    <div className="scanner-hud-kicker">SCANNING TARGET</div>
                  ) : (
                    <div className="scanner-hud-kicker">
                      {scanState.results.findings.length} EVALUATED ·{' '}
                      {scanState.results.geo.length} REGIONS
                    </div>
                  )}
                  <h2 className="scanner-hud-target">{scanState.brand}</h2>
                </div>

                {/* Top-Right: View Switcher, Exports (CSV/JSON/TXT), Layout Reset & New Scan */}
                <div className="scanner-hud-tr">
                  <div className="scanner-hud-tr-actions">
                    {scanState.phase === 'scanning' && (
                      <button
                        type="button"
                        className="scanner-stage-ctrl-btn"
                        onClick={skipScannerLaunch}
                      >
                        <span>Skip</span>
                        <ArrowRight size={13} aria-hidden="true" />
                      </button>
                    )}

                    {scanState.phase === 'results' && (
                      <>
                        <div
                          className="scanner-view-tabs"
                          role="tablist"
                          aria-label="Scan result views"
                        >
                          <button
                            type="button"
                            role="tab"
                            aria-selected={resultView === 'constellation'}
                            className={`scanner-view-tab${
                              resultView === 'constellation' ? ' is-active' : ''
                            }`}
                            onClick={() => setResultView('constellation')}
                          >
                            <Network size={13} aria-hidden="true" />
                            <span>Topology</span>
                          </button>
                          <button
                            type="button"
                            role="tab"
                            aria-selected={resultView === 'analytics'}
                            className={`scanner-view-tab${
                              resultView === 'analytics' ? ' is-active' : ''
                            }`}
                            onClick={() => setResultView('analytics')}
                          >
                            <BarChart3 size={13} aria-hidden="true" />
                            <span>Proof &amp; Analytics</span>
                          </button>
                        </div>

                        {resultView === 'constellation' && (
                          <button
                            type="button"
                            className="scanner-stage-ctrl-btn"
                            onClick={() => constellationRef.current?.resetLayout()}
                          >
                            <Compass size={13} aria-hidden="true" />
                            <span>Reset Layout</span>
                          </button>
                        )}

                        <div className="scanner-export-group" role="group" aria-label="Export scan report">
                          <button
                            type="button"
                            className="scanner-stage-ctrl-btn"
                            onClick={() => handleExport('csv')}
                            aria-label="Export scan results as CSV"
                            title="Export CSV"
                          >
                            <FileSpreadsheet size={13} aria-hidden="true" />
                            <span>CSV</span>
                          </button>
                          <button
                            type="button"
                            className="scanner-stage-ctrl-btn"
                            onClick={() => handleExport('json')}
                            aria-label="Export scan results as JSON"
                            title="Export JSON"
                          >
                            <FileJson size={13} aria-hidden="true" />
                            <span>JSON</span>
                          </button>
                          <button
                            type="button"
                            className="scanner-stage-ctrl-btn"
                            onClick={() => handleExport('txt')}
                            aria-label="Export scan results as TXT"
                            title="Export TXT"
                          >
                            <FileText size={13} aria-hidden="true" />
                            <span>TXT</span>
                          </button>
                        </div>
                      </>
                    )}

                    <button
                      type="button"
                      className="scanner-stage-ctrl-btn"
                      onClick={resetPreviewScan}
                    >
                      <RotateCcw size={13} aria-hidden="true" />
                      <span>New Scan</span>
                    </button>
                  </div>
                  {exportFeedback && (
                    <div className="scanner-export-toast" role="status" aria-live="polite">
                      {exportFeedback}
                    </div>
                  )}
                </div>

                {/* Bottom-Left: Borderless staged scan telemetry progression ONLY during active scan */}
                {scanState.phase === 'scanning' && (
                  <div className="scanner-hud-bl">
                    <div className="scanner-kinetic-hud" aria-live="polite">
                      <div className="scanner-kinetic-top">
                        <span className="scanner-orbital-pct">{scanState.progressPct}%</span>
                        <span className="scanner-kinetic-step-label">{scanState.stepLabel}</span>
                      </div>
                      <div className="scanner-kinetic-progress-bar" aria-hidden="true">
                        <span
                          className="scanner-kinetic-progress-fill"
                          style={{ transform: `scaleX(${scanState.progressPct / 100})` }}
                        />
                      </div>
                      <div className="scanner-kinetic-phases" aria-hidden="true">
                        {[
                          { idx: 0, label: '01 PERMUTATIONS' },
                          { idx: 1, label: '02 DNS / RDAP' },
                          { idx: 2, label: '03 INFRASTRUCTURE GRAPH' },
                        ].map((ph) => {
                          const stateClass =
                            scanState.activeStepIdx > ph.idx
                              ? ' is-done'
                              : scanState.activeStepIdx === ph.idx
                                ? ' is-active'
                                : '';
                          return (
                            <span key={ph.label} className={`scanner-kinetic-phase${stateClass}`}>
                              {ph.label}
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Rebuilt Obsidian Proof & Analytics Workspace */}
              {scanState.phase === 'results' && resultView === 'analytics' && (
                <div className="scanner-analytics-stage">
                  <Stage2AnalyticsView
                    brand={scanState.brand}
                    results={scanState.results}
                    selectedDomain={selectedDomain}
                    onSelectDomain={(dom) => {
                      setSelectedDomain(dom);
                      constellationRef.current?.selectNodeById(dom);
                    }}
                    onReturnToTopology={() => setResultView('constellation')}
                    onExport={handleExport}
                    onExportAll={handleExportAll}
                    onMailAuditsChange={setMailAudits}
                    fallbackNote={scanState.fallbackNote}
                  />
                </div>
              )}
            </div>

            {/* Outer Right Flank Borderless Editorial Telemetry: IP, ASN, TLS/MX & Pivots */}
            {outerPopupTelemetry && resultView === 'constellation' && (
              <aside
                className="scanner-outer-popup scanner-outer-popup-right"
                data-tier={outerPopupTelemetry.tier}
                aria-label="Selected node infrastructure and pivots"
              >
                <div key={outerPopupTelemetry.key} className="scanner-outer-popup-body">
                  <div className="scanner-outer-top-stack">
                    <dl className="scanner-outer-infra-list">
                      <div className="scanner-outer-infra-row">
                        <dt>IP</dt>
                        <dd>{outerPopupTelemetry.ip}</dd>
                      </div>
                      <div className="scanner-outer-infra-row">
                        <dt>Region</dt>
                        <dd>{outerPopupTelemetry.region}</dd>
                      </div>
                      <div className="scanner-outer-infra-row">
                        <dt>ASN</dt>
                        <dd>{outerPopupTelemetry.asn}</dd>
                      </div>
                      <div className="scanner-outer-infra-row">
                        <dt>TLS / MX</dt>
                        <dd>{outerPopupTelemetry.tlsMx}</dd>
                      </div>
                      <div className="scanner-outer-infra-row">
                        <dt>Registrar</dt>
                        <dd>{outerPopupTelemetry.registrar}</dd>
                      </div>
                    </dl>
                  </div>

                  {outerPopupTelemetry.related.length > 0 && (
                    <div className="scanner-outer-block scanner-outer-pivots-block">
                      <div className="scanner-outer-block-label">Pivots</div>
                      <div className="scanner-outer-pivots">
                        {outerPopupTelemetry.related.map((rel) => (
                          <button
                            key={rel.id}
                            type="button"
                            className="scanner-outer-pivot-link"
                            onClick={() => constellationRef.current?.selectNodeById(rel.id)}
                          >
                            {rel.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </aside>
            )}
          </div>,
          portalEl
        )
      : null;

  return (
    <div className="proteus-landing-flow">
      {previewNode}
      {/* Chapter 04 — Evidence Architecture: Scroll-Driven Alternating Obsidian 3D Stage */}
      <section
        id="overview"
        className="proteus-band proteus-band-charcoal"
        aria-label="Evidence Architecture"
      >
        <div className="proteus-band-inner">
          <EvidenceArchitectureStage onOpenWalkthrough={onOpenHowItWorks} />
        </div>
      </section>

      {/* Chapter 05 — Platform Capabilities: Interactive Two-Column Specification Architecture */}
      <section
        id="capabilities"
        className="proteus-band proteus-band-obsidian"
        aria-label="Platform Capabilities"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <div className="proteus-head-direct">
                <h2 className="proteus-section-title proteus-inset-title">Platform Capabilities</h2>
                <p className="proteus-section-sub">
                  Four stages from lookalike discovery and headless browser capture to takedown exports.
                </p>
              </div>
              <a href="#demo-dashboard" className="studio-btn-ghost">
                <span>Inspect Sample Case</span>
                <ArrowUpRight size={14} className="studio-btn-icon" aria-hidden="true" />
              </a>
            </div>
          </Reveal>

          <div className="proteus-cap-grid">
            <div className="proteus-cap-list" role="tablist" aria-label="Platform capability stages">
              {CAPABILITIES.map((cap, idx) => {
                const isActive = idx === activeCapIdx;
                return (
                  <button
                    key={cap.num}
                    type="button"
                    role="tab"
                    id={`cap-tab-${cap.num}`}
                    aria-selected={isActive}
                    aria-controls={`cap-panel-${cap.num}`}
                    className={`proteus-cap-row ${isActive ? 'is-active' : ''}`}
                    onMouseEnter={() => setActiveCapIdx(idx)}
                    onFocus={() => setActiveCapIdx(idx)}
                    onClick={() => setActiveCapIdx(idx)}
                  >
                    <span className="proteus-cap-num">{cap.num}</span>
                    <div className="proteus-cap-copy">
                      <h3 className="proteus-cap-title">{cap.title}</h3>
                      <p className="proteus-cap-summary">{cap.summary}</p>
                    </div>
                    <div className="proteus-cap-meta">
                      <span className="proteus-cap-scope">{cap.scope}</span>
                      <ArrowUpRight size={15} className="proteus-cap-arrow" aria-hidden="true" />
                    </div>
                  </button>
                );
              })}
            </div>

            {(() => {
              const activeCap = CAPABILITIES[activeCapIdx] ?? CAPABILITIES[0];
              return (
                <article
                  key={activeCap.num}
                  id={`cap-panel-${activeCap.num}`}
                  role="tabpanel"
                  aria-labelledby={`cap-tab-${activeCap.num}`}
                  className="proteus-cap-spec"
                >
                  <div className="proteus-cap-spec-top">
                    <span className="proteus-cap-kicker">{activeCap.stageCode}</span>
                    <span className="proteus-cap-spec-num">{activeCap.num}</span>
                  </div>
                  <h3 className="proteus-cap-spec-title proteus-inset-title">
                    {activeCap.title}
                  </h3>
                  <p className="proteus-cap-spec-desc">{activeCap.detail}</p>

                  <dl className="proteus-cap-spec-matrix">
                    <div className="proteus-cap-spec-row">
                      <dt>Input Vectors</dt>
                      <dd>{activeCap.inputVectors}</dd>
                    </div>
                    <div className="proteus-cap-spec-row">
                      <dt>Live Verification</dt>
                      <dd>{activeCap.liveChecks}</dd>
                    </div>
                    <div className="proteus-cap-spec-row">
                      <dt>Evidence Guarantee</dt>
                      <dd>{activeCap.guarantee}</dd>
                    </div>
                    <div className="proteus-cap-spec-row">
                      <dt>Output Artifact</dt>
                      <dd>{activeCap.outputArtifact}</dd>
                    </div>
                  </dl>

                  <div className="proteus-cap-spec-foot">
                    <button
                      type="button"
                      className="studio-btn-obsidian"
                      onClick={onOpenHowItWorks}
                    >
                      <span>Walk Pipeline in 3D</span>
                      <ArrowUpRight size={14} className="studio-btn-icon" aria-hidden="true" />
                    </button>
                  </div>
                </article>
              );
            })()}
          </div>
        </div>
      </section>

      {/* Chapter 06 — Editions & Access: Structured 3-Tier Architectural Grid */}
      <section
        id="pricing"
        className="proteus-band proteus-band-charcoal"
        aria-label="Editions and Workspace Access"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <div className="proteus-head-direct">
                <h2 className="proteus-section-title proteus-inset-title">Editions &amp; Access</h2>
                <p className="proteus-section-sub">
                  Workspace configurations scoped by domain coverage, browser capture, and export formats.
                </p>
              </div>
            </div>
          </Reveal>

          <div className="proteus-editions-grid">
            {EDITION_TIERS.map((tier, idx) => (
              <Reveal key={tier.id} delayMs={idx * 60}>
                <article
                  className={`proteus-edition-card ${tier.featured ? 'is-featured' : ''}`}
                >
                  <div className="proteus-edition-head">
                    <span className="proteus-license-index">{tier.index}</span>
                    <span className="proteus-edition-cadence">{tier.cadence}</span>
                  </div>

                  <div className="proteus-edition-identity">
                    <h3 className="proteus-edition-name">{tier.name}</h3>
                    <span className="proteus-license-scope">{tier.scopeTag}</span>
                  </div>

                  <p className="proteus-edition-summary">{tier.summary}</p>

                  <ul className="proteus-edition-deliverables">
                    {tier.deliverables.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>

                  <div className="proteus-edition-action">
                    <button
                      type="button"
                      className={tier.featured ? 'studio-btn-primary' : 'studio-btn-obsidian'}
                      onClick={
                        tier.ctaAction === 'walkthrough' ? onOpenHowItWorks : onSelectScanner
                      }
                    >
                      <span>{tier.ctaLabel}</span>
                      <ArrowRight size={14} className="studio-btn-icon" aria-hidden="true" />
                    </button>
                  </div>
                </article>
              </Reveal>
            ))}
          </div>
        </div>
      </section>

      {/* Chapter 07 — Closing Finale on Obsidian */}
      <section className="proteus-band proteus-closing-obsidian" aria-label="Launch PROTEUS">
        <div className="proteus-band-inner">
          <Reveal direction="scale">
            <div className="proteus-closing-grid">
              <h2 className="proteus-closing-title proteus-inset-title">
                Catch lookalike domains before phishing hits.
              </h2>
              <div className="proteus-closing-actions">
                <button
                  type="button"
                  className="studio-btn-primary"
                  onClick={onSelectScanner}
                >
                  <span className="studio-btn-label">Scan a Domain</span>
                  <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="studio-btn-obsidian"
                  onClick={onOpenHowItWorks}
                >
                  <span>Inspect Pipeline</span>
                  <ArrowUpRight size={15} className="studio-btn-icon" aria-hidden="true" />
                </button>
              </div>
            </div>
          </Reveal>
        </div>
      </section>

      {/* Studio Footer */}
      <footer className="proteus-footer">
        <div className="proteus-footer-inner">
          <span className="proteus-footer-wordmark">PROTEUS</span>

          <nav className="proteus-footer-links" aria-label="Footer navigation">
            <a href="#demo-dashboard">Specimen</a>
            <a href="#proteus-workbench">Scanner</a>
            <a href="#overview">Architecture</a>
            <a href="#capabilities">Capabilities</a>
            <a href="#pricing">Editions</a>
            <a
              href="/how-it-works"
              onClick={(e) => {
                e.preventDefault();
                onOpenHowItWorks();
              }}
            >
              How It Works
            </a>
          </nav>

          <div className="proteus-footer-legal">
            &copy; {new Date().getFullYear()} PROTEUS
          </div>
        </div>
      </footer>
    </div>
  );
}
