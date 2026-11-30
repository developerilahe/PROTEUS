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
  Compass,
  X,
} from 'lucide-react';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { GLTFLoader } from 'three/examples/jsm/loaders/GLTFLoader.js';
import { apiFetch } from '../api/client.ts';
import { buildScanRequest } from '../api/normalize.ts';
import { navigate } from '../app/router.tsx';
import { DEMO_EXAMPLE_SCAN } from '../data/demoExampleScan.ts';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';
import {
  computeDomainCharDiff,
  createDomainConstellationScene,
  type DomainClusterEdgeInput,
  type DomainConstellationHandle,
  type DomainInspectSelectionInfo,
} from '../proteus/domainConstellationScene.ts';
import type { FindingDto, GeoPointDto, ScanResultsDto, Tier } from '../types/proteus-api.ts';
import { Reveal } from './Reveal.tsx';
import { Stage2AnalyticsView } from './Stage2AnalyticsView.tsx';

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

function readCookieValue(name: string): string | null {
  if (typeof document === 'undefined') return null;
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim();
    if (trimmed.startsWith(`${name}=`)) {
      return decodeURIComponent(trimmed.slice(name.length + 1));
    }
  }
  return null;
}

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

function DomainDiffText({ brand, domain }: { brand: string; domain: string }) {
  const segments = useMemo(() => computeDomainCharDiff(brand, domain), [brand, domain]);
  return (
    <span className="domain-diff-inline">
      {segments.map((seg, idx) => {
        if (seg.kind === 'homoglyph') {
          return (
            <span
              key={idx}
              className="diff-char-homoglyph"
              title="Visual homoglyph / confusable character"
            >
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

const CYRILLIC_HOMOGLYPH_SUBS: Array<[string, string, string]> = [
  ['a', '\u0430', 'Cyrillic а (U+0430) for Latin a'],
  ['e', '\u0435', 'Cyrillic е (U+0435) for Latin e'],
  ['o', '\u043e', 'Cyrillic о (U+043E) for Latin o'],
  ['c', '\u0441', 'Cyrillic с (U+0441) for Latin c'],
  ['p', '\u0440', 'Cyrillic р (U+0440) for Latin p'],
  ['i', '\u0456', 'Cyrillic і (U+0456) for Latin i'],
];

function buildSimulatedFindings(brand: string): FindingDto[] {
  const dotIdx = brand.indexOf('.');
  const stem = (dotIdx > 0 ? brand.slice(0, dotIdx) : brand).replace(/[^a-z0-9-]/gi, '') || 'brand';
  const tld = dotIdx > 0 ? brand.slice(dotIdx + 1) : 'com';

  // Primary confusable character substitution (e.g. Cyrillic 'а' in akm.az -> аkm.az, or '1' in example)
  let strictHomoglyphDomain = `${stem}1.${tld}`;
  let homoglyphNote = `Digit substitution in ${stem}1.${tld}`;
  for (const [asciiCh, cyrCh, desc] of CYRILLIC_HOMOGLYPH_SUBS) {
    const pos = stem.toLowerCase().indexOf(asciiCh);
    if (pos >= 0) {
      strictHomoglyphDomain = `${stem.slice(0, pos)}${cyrCh}${stem.slice(pos + 1)}.${tld}`;
      homoglyphNote = `${desc} in ${strictHomoglyphDomain}`;
      break;
    }
  }

  const lureHomoglyphDomain = stem.includes('l')
    ? `${stem.replace(/l/, '1')}-login.${tld}`
    : stem.includes('m')
      ? `${stem.replace(/m/, 'rn')}-login.${tld}`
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
    remediation: string[];
  }> = [
    {
      domain: strictHomoglyphDomain,
      tier: 'CRITICAL',
      score: 91,
      similarity: 99,
      mutationType: 'IDN Homoglyph',
      family: 'homoglyph',
      technique: homoglyphNote,
      ip: '104.21.48.112',
      asn: 'AS13335',
      org: 'Cloudflare, Inc.',
      country: 'US',
      registrar: 'Namecheap, Inc.',
      ageDays: 4,
      mx: [`10 mail.${strictHomoglyphDomain}`],
      tlsIssuer: "Let's Encrypt R10",
      status: 'LOCAL PREVIEW',
      signals: [
        {
          key: 'confusable_homoglyph',
          label: 'Single-character IDN homoglyph matches target brand stem',
          points: 42,
          evidence: homoglyphNote,
          provenance: 'lexical',
        },
        {
          key: 'fresh_registration_7d',
          label: 'Sample RDAP age (4 days)',
          points: 25,
          evidence: 'Preview simulation: 4-day registration age',
          provenance: 'rdap',
        },
        {
          key: 'active_tls_mx',
          label: 'Simulated TLS leaf & MX mail routing (DMARC absent)',
          points: 24,
          evidence: "Preview profile: Let's Encrypt R10 + MX host",
          provenance: 'tls',
        },
      ],
      summary: `Simulated single-character homoglyph mimicking ${brand} with TLS and mail routing enabled in preview.`,
      remediation: [
        'Submit registrar abuse escalation referencing Punycode / IDN homoglyph impersonation.',
        'Block Punycode and lookalike destination at secure web gateway and email security appliance.',
        'Enforce strict DMARC (p=reject) on legitimate domains and monitor CT logs for lookalike SANs.',
      ],
    },
    {
      domain: lureHomoglyphDomain,
      tier: 'CRITICAL',
      score: 84,
      similarity: 92,
      mutationType: 'Ligature + Auth Lure',
      family: 'homoglyph',
      technique: 'Character / ligature swap + credential lure',
      ip: '104.21.48.112',
      asn: 'AS13335',
      org: 'Cloudflare, Inc.',
      country: 'US',
      registrar: 'Namecheap, Inc.',
      ageDays: 9,
      mx: [`10 mail.${lureHomoglyphDomain}`],
      tlsIssuer: "Let's Encrypt R10",
      status: 'LOCAL PREVIEW',
      signals: [
        {
          key: 'lure_substitution',
          label: 'Visual substitution combined with authentication lure path',
          points: 36,
          evidence: `${lureHomoglyphDomain} targets ${brand} sign-in flow`,
          provenance: 'lexical',
        },
        {
          key: 'shared_edge_asn',
          label: `Simulated shared AS13335 edge IP 104.21.48.112 with ${strictHomoglyphDomain}`,
          points: 28,
          evidence: 'Preview cluster link + Namecheap profile',
          provenance: 'rdap',
        },
        {
          key: 'active_tls',
          label: 'Simulated DV TLS certificate profile',
          points: 20,
          evidence: "Preview profile: Let's Encrypt R10",
          provenance: 'tls',
        },
      ],
      summary: `Simulated credential-harvesting lookalike sharing edge infrastructure with ${strictHomoglyphDomain}.`,
      remediation: [
        'Correlate takedown package across shared IP 104.21.48.112 cluster members.',
        'Add phishing IOC rules for credential-harvesting paths and webhook exfiltration targets.',
      ],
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
      status: 'LOCAL PREVIEW',
      signals: [
        {
          key: 'verify_lure',
          label: 'Account-verification keyword attached to brand stem',
          points: 34,
          evidence: `${stem}-verify.net verification lure`,
          provenance: 'lexical',
        },
        {
          key: 'infra_drift',
          label: 'Simulated state transition from parked NS to active TLS host',
          points: 40,
          evidence: 'Preview host 45.142.212.90 (DE)',
          provenance: 'dns',
        },
      ],
      summary: `Simulated account-verification combosquat illustrating A-record and certificate activation.`,
      remediation: [
        'Track DNS A-record drift and quarantine outbound verification emails referencing this domain.',
        'Notify hosting abuse desk (AS24940) if brand assets appear on HTTP endpoints.',
      ],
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
      status: 'LOCAL PREVIEW',
      signals: [
        {
          key: 'portal_tld_swap',
          label: 'Portal prefix paired with alternate .co TLD',
          points: 36,
          evidence: `portal-${stem}.co`,
          provenance: 'lexical',
        },
        {
          key: 'mail_host_mx',
          label: 'Simulated MX mail exchange record',
          points: 30,
          evidence: `mail.portal-${stem}.co`,
          provenance: 'dns',
        },
      ],
      summary: `Simulated alternate-TLD portal lookalike with mail routing enabled in preview.`,
      remediation: [
        'Register defensive .co variation or issue registrar UDRP/trademark notice.',
        'Flag inbound messages originating from AS63949 netblock 172.104.140.0/24.',
      ],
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
      status: 'LOCAL PREVIEW',
      signals: [
        {
          key: 'support_keyword',
          label: 'Support impersonation token attached to brand stem',
          points: 32,
          evidence: `${stem}-support.org`,
          provenance: 'lexical',
        },
        {
          key: 'cloud_edge',
          label: 'Simulated public cloud compute host',
          points: 24,
          evidence: 'AS16509 Singapore (preview)',
          provenance: 'rdap',
        },
      ],
      summary: `Simulated support-themed lookalike domain flagged for passive watch and HTTP delta polling.`,
      remediation: [
        'Schedule automated weekly HTML/DOM snapshot diffing for unauthorized helpdesk forms.',
      ],
    },
    {
      domain: `${stem}-billing.io`,
      tier: 'WATCH',
      score: 52,
      similarity: 68,
      mutationType: 'Billing Lure (Shared Edge)',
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
      status: 'LOCAL PREVIEW',
      signals: [
        {
          key: 'shared_edge_asn',
          label: `Simulated shared AS13335 edge IP with ${strictHomoglyphDomain}`,
          points: 30,
          evidence: '104.21.48.112 (AS13335 preview)',
          provenance: 'rdap',
        },
        {
          key: 'billing_lure',
          label: 'Billing impersonation token attached to brand stem',
          points: 22,
          evidence: `${stem}-billing.io`,
          provenance: 'lexical',
        },
      ],
      summary: `Simulated billing-themed lookalike sharing reverse-proxy edge IP and registrar in preview.`,
      remediation: [
        'Alert finance/billing teams against invoice redirect lures using .io domains.',
        'Monitor shared AS13335 edge host for sudden MX activation.',
      ],
    },
    {
      domain: typoRepeat,
      tier: 'LOW',
      score: 18,
      similarity: 91,
      mutationType: 'Character Repetition',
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
      status: 'LOCAL PREVIEW',
      signals: [
        {
          key: 'typo_edit_1',
          label: 'Edit-distance 1 character repetition permutation',
          points: 18,
          evidence: `Unresolved preview candidate near ${brand}`,
          provenance: 'lexical',
        },
      ],
      summary: `Unresolved character-duplication permutation generated locally for defensive watch.`,
      remediation: [
        'Retain in passive watchlist; consider low-cost defensive registration if customer typo volume is high.',
      ],
    },
  ];

  const nowIso = new Date().toISOString();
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
          infra_role: s.asn === 'AS13335' ? 'CDN / Reverse Proxy' : 'Origin VPS Host',
          rdns: null,
          abuse_contact: 'abuse@example.net',
          past_ips: [],
          tls_issuer: s.tlsIssuer,
          tls_subject: `CN=${s.domain}`,
          tls_sans: [s.domain],
          tls_not_before: nowIso,
          tls_not_after: nowIso,
          tls_fingerprint: '4E:9A:12:08:7C:B1:33:F0',
          tls_observed_at: nowIso,
          source: 'LOCAL PREVIEW',
          dns_status: 'simulated',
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
    drift: s.mutationType === 'Verification Lure',
    drift_data: null,
    inspection: null,
    confidence_score: s.ip ? 78 : 54,
    confidence_level: s.ip ? 'MEDIUM' : 'LOW',
    confidence_factors: ['Generated locally for UI preview (live backend probe not active)'],
    confidence_missing: ['Live backend DNS/RDAP probe session not active'],
    business_impact: {
      impact_level: s.tier === 'CRITICAL' ? 'HIGH' : s.tier === 'HIGH' ? 'MEDIUM' : 'LOW',
      harm_categories: ['Brand Impersonation'],
      financial_exposure_level: s.tier === 'CRITICAL' ? 'HIGH' : 'MEDIUM',
      reputation_damage_potential: s.tier === 'LOW' ? 'LOW' : 'HIGH',
      affected_stakeholders: ['Security Operations'],
      recommended_remediation: s.remediation,
      summary: s.summary,
    },
    signal_total: s.score,
    score_capped: false,
    initial_score: s.score,
    initial_tier: s.tier,
    initial_signals: null,
  }));
}

const COUNTRY_GEO_COORDS: Record<string, { name: string; coords: [number, number] }> = {
  US: { name: 'United States', coords: [0.228, 0.289] },
  CA: { name: 'Canada', coords: [0.215, 0.205] },
  BR: { name: 'Brazil', coords: [0.345, 0.565] },
  GB: { name: 'United Kingdom', coords: [0.495, 0.200] },
  NL: { name: 'Netherlands', coords: [0.514, 0.210] },
  FR: { name: 'France', coords: [0.506, 0.242] },
  DE: { name: 'Germany', coords: [0.529, 0.216] },
  RU: { name: 'Russia', coords: [0.655, 0.165] },
  SG: { name: 'Singapore', coords: [0.788, 0.493] },
  JP: { name: 'Japan', coords: [0.885, 0.305] },
  AU: { name: 'Australia', coords: [0.875, 0.695] },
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
      };
      buckets.set(code, entry);
    }
    entry.count += 1;
    if (f.tier === 'CRITICAL' || f.tier === 'HIGH') {
      entry.threats += 1;
    }
    const asnLabel = f.facts?.asn
      ? `${f.facts.asn}${f.facts.asn_org ? ` ${f.facts.asn_org}` : ''}`
      : '';
    if (asnLabel && !entry.asns.includes(asnLabel)) entry.asns.push(asnLabel);
    if (!entry.domains.includes(f.domain)) entry.domains.push(f.domain);
  }
  return Array.from(buckets.values());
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
      note: 'Generated locally as a preview while the backend scan API is unavailable.',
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
              caveat: 'Generated locally for preview topology.',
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
              data_source: 'simulated',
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
  scopeTag: string;
  ctaLabel: string;
  featured?: boolean;
}

interface CapabilityItem {
  num: string;
  title: string;
  summary: string;
  scope: string;
}

const CAPABILITIES: CapabilityItem[] = [
  {
    num: '01',
    title: 'Lookalike Discovery',
    summary: 'Homoglyphs · Typosquats · Bit-flips · TLD swaps',
    scope: '17 vectors',
  },
  {
    num: '02',
    title: 'Evidence-Weighted Scoring',
    summary: 'DNS A/AAAA · RDAP age · MX · TLS leaf',
    scope: 'Signal weights',
  },
  {
    num: '03',
    title: 'State & Drift Diffing',
    summary: 'IP pivots · NS shifts · Cert renewals',
    scope: 'State delta',
  },
  {
    num: '04',
    title: 'Takedown Dossier',
    summary: 'Registrar contacts · ASN clusters · STIX 2.1',
    scope: 'JSON / STIX',
  },
];

const EDITION_TIERS: EditionTier[] = [
  {
    id: 'growth',
    index: '01',
    name: 'Brand Watch',
    scopeTag: '1 root domain · Scheduled checks',
    ctaLabel: 'Run Scan',
  },
  {
    id: 'enterprise',
    index: '02',
    name: 'Security Team',
    scopeTag: '10 domains · Live DNS, RDAP & dossier export',
    ctaLabel: 'Run Scan',
    featured: true,
  },
  {
    id: 'consortium',
    index: '03',
    name: 'Organization Workspace',
    scopeTag: 'Multi-workspace · API & role access',
    ctaLabel: 'Request Access',
  },
];

interface EvidenceStageDescriptor {
  index: string;
  stageKey: 'permutations' | 'resolution' | 'scoring' | 'dossier';
  navLabel: string;
  title: string;
  summary: string;
  metricValue: string;
  metricLabel: string;
  tags: readonly string[];
  accentHex: string;
}

const EA_STAGES: readonly EvidenceStageDescriptor[] = [
  {
    index: '01',
    stageKey: 'permutations',
    navLabel: 'Permutations',
    title: 'Permutation Synthesis',
    summary:
      '17 deterministic typosquat, homoglyph, and combo vectors ranked against the root brand.',
    metricValue: '1,420+',
    metricLabel: 'Candidates Ranked',
    tags: ['Homoglyphs', 'Typosquats', '17 vectors'],
    accentHex: '#38bdf8',
  },
  {
    index: '02',
    stageKey: 'resolution',
    navLabel: 'Resolution',
    title: 'DNS, RDAP & TLS Gate',
    summary:
      'Drops NXDOMAIN noise; extracts live A/AAAA records, domain age, and active certificates.',
    metricValue: '88%',
    metricLabel: 'Noise Filtered',
    tags: ['DNS A/AAAA', 'RDAP age', 'TLS cert'],
    accentHex: '#38bdf8',
  },
  {
    index: '03',
    stageKey: 'scoring',
    navLabel: 'Scoring',
    title: 'Infrastructure Attribution',
    summary:
      'Correlates hosting IPs, BGP ASNs, and mail posture into deterministic risk scores.',
    metricValue: '74 / 100',
    metricLabel: 'Early-Warning Score',
    tags: ['ASN graph', 'MX / SPF', 'Signal weights'],
    accentHex: '#f59e0b',
  },
  {
    index: '04',
    stageKey: 'dossier',
    navLabel: 'Dossier',
    title: 'Takedown Dossier',
    summary:
      'Locks verified DNS, TLS, and registrar proof into ready-to-file CSV and STIX briefs.',
    metricValue: 'CSV · STIX',
    metricLabel: 'Evidence Export',
    tags: ['Registrar', 'Abuse pkg', 'JSON / STIX'],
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

  // Tight surface-hugging triangulated wireframe overlay (shares geometry cleanly)
  const torsoWire = new THREE.Mesh(torsoGeo, wireMat);
  torsoWire.renderOrder = 1;
  torso.add(torsoWire);

  const headWire = new THREE.Mesh(headGeo, wireMat);
  headWire.renderOrder = 1;
  head.add(headWire);

  const ridgeWire = new THREE.Mesh(ridgeGeo, wireMat);
  ridgeWire.renderOrder = 1;
  ridge.add(ridgeWire);

  primaryGroup.add(torso, head, ridge);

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
  scene.background = new THREE.Color(0x050608);
  scene.fog = new THREE.FogExp2(0x050608, 0.034);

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
  scene.environmentIntensity = 0.34;

  // Unified Hero-Matched Atmospheric Obsidian Rig (#38BDF8 volumetric cyan + restrained #F59E0B amber edge)
  const hemiFill = new THREE.HemisphereLight(0x7dd3fc, 0x050608, 0.16);
  const keyLight = new THREE.DirectionalLight(0xf8fafc, 1.24);
  keyLight.position.set(2.4, 5.4, 4.8);
  const cyanRim = new THREE.DirectionalLight(0x38bdf8, 4.2);
  cyanRim.position.set(-5.4, 2.2, -1.6);
  const cyanBackGlow = new THREE.PointLight(0x38bdf8, 2.4, 10.5, 1.6);
  cyanBackGlow.position.set(0, 0.45, -2.4);
  const amberRim = new THREE.DirectionalLight(0xf59e0b, 2.2);
  amberRim.position.set(5.4, 1.6, -1.9);
  const scanBounce = new THREE.PointLight(0x38bdf8, 1.6, 8.2, 1.6);
  scanBounce.position.set(0, 0.25, 1.9);
  scene.add(hemiFill, keyLight, cyanRim, cyanBackGlow, amberRim, scanBounce);

  const stageGroup = new THREE.Group();
  stageGroup.position.set(0, -0.1, 0);
  scene.add(stageGroup);

  // Dark Matte Obsidian Plinth & Grounding Shadow (Zero stray rings)
  const plinthMat = new THREE.MeshPhysicalMaterial({
    color: 0x07090e,
    metalness: 0.72,
    roughness: 0.34,
    clearcoat: 0.62,
    clearcoatRoughness: 0.24,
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
        opacity: 0.88,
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

  // Primary Carved Obsidian Sculpture + Surface-Hugging Triangulated Wireframe (Zero outer cage)
  const primaryHost = new THREE.Group();
  primaryHost.position.set(0, -1.45, 0);
  stageGroup.add(primaryHost);

  const obsidianBustMat = new THREE.MeshPhysicalMaterial({
    color: 0x090c12,
    metalness: 0.28,
    roughness: 0.31,
    clearcoat: 0.66,
    clearcoatRoughness: 0.22,
    envMapIntensity: 0.92,
  });

  const surfaceWireMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    wireframe: true,
    transparent: true,
    opacity: 0.24,
    depthWrite: false,
    polygonOffset: true,
    polygonOffsetFactor: -1,
    polygonOffsetUnits: -1,
  });

  const fallbackBust = buildProceduralObsidianBust(obsidianBustMat, surfaceWireMat);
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
  let curKeyIntensity = 1.24;
  let curCyanIntensity = 4.2;
  let curCyanGlowIntensity = 2.4;
  let curAmberBase = 2.2;
  let curAmberR = 0.96;
  let curAmberG = 0.62;
  let curAmberB = 0.04;
  let curClearcoat = 0.66;
  let curRoughness = 0.31;
  let curSurfaceWireOp = 0.24;
  let curWireR = 0.22;
  let curWireG = 0.74;
  let curWireB = 0.97;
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

    const targetKeyIntensity = isDossier ? 1.62 : isScore ? 0.92 : isRes ? 1.18 : 1.26;
    const targetCyanIntensity = isScore ? 1.35 : isRes ? 5.8 : isDossier ? 4.4 : 4.2;
    const targetCyanGlow = isScore ? 1.05 : isRes ? 3.2 : isDossier ? 2.4 : 2.3;
    const targetAmberBase = isScore ? 6.8 : isDossier ? 1.9 : isRes ? 1.5 : 2.2;
    const scoreCritMix = isScore && !reducedMotion ? 0.5 + 0.5 * Math.sin(elapsed * 3.1) : 0;
    const tAmbR = isScore ? 0.96 - scoreCritMix * 0.01 : 0.96;
    const tAmbG = isScore ? 0.62 - scoreCritMix * 0.37 : 0.62;
    const tAmbB = isScore ? 0.04 + scoreCritMix * 0.32 : 0.04;
    const targetClearcoat = isDossier ? 0.86 : isScore ? 0.74 : 0.64;
    const targetRoughness = isDossier ? 0.22 : isScore ? 0.28 : 0.31;

    // Tight surface-hugging triangulated wireframe morphing smoothly across 01 -> 02 -> 03 -> 04
    const targetSurfaceWireOp = isPerm ? 0.26 : isRes ? 0.17 : isScore ? 0.23 : 0.09;
    const tWireR = isScore ? tAmbR : isRes ? 0.49 : 0.22;
    const tWireG = isScore ? tAmbG : isRes ? 0.83 : 0.74;
    const tWireB = isScore ? tAmbB : isRes ? 0.99 : 0.97;

    if (snap || dt === 0 || reducedMotion) {
      curPrimaryX = targetPrimaryX;
      curPrimaryRotY = targetPrimaryRotY;
      curScanY = targetScanY;
      curKeyIntensity = targetKeyIntensity;
      curCyanIntensity = targetCyanIntensity;
      curCyanGlowIntensity = targetCyanGlow;
      curAmberBase = targetAmberBase;
      curAmberR = tAmbR;
      curAmberG = tAmbG;
      curAmberB = tAmbB;
      curClearcoat = targetClearcoat;
      curRoughness = targetRoughness;
      curSurfaceWireOp = targetSurfaceWireOp;
      curWireR = tWireR;
      curWireG = tWireG;
      curWireB = tWireB;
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
      curCyanGlowIntensity = THREE.MathUtils.damp(curCyanGlowIntensity, targetCyanGlow, 5.2, dt);
      curAmberBase = THREE.MathUtils.damp(curAmberBase, targetAmberBase, 5.2, dt);
      curAmberR = THREE.MathUtils.damp(curAmberR, tAmbR, 5.2, dt);
      curAmberG = THREE.MathUtils.damp(curAmberG, tAmbG, 5.2, dt);
      curAmberB = THREE.MathUtils.damp(curAmberB, tAmbB, 5.2, dt);
      curClearcoat = THREE.MathUtils.damp(curClearcoat, targetClearcoat, 5.2, dt);
      curRoughness = THREE.MathUtils.damp(curRoughness, targetRoughness, 5.2, dt);
      curSurfaceWireOp = THREE.MathUtils.damp(curSurfaceWireOp, targetSurfaceWireOp, 5.2, dt);
      curWireR = THREE.MathUtils.damp(curWireR, tWireR, 5.2, dt);
      curWireG = THREE.MathUtils.damp(curWireG, tWireG, 5.2, dt);
      curWireB = THREE.MathUtils.damp(curWireB, tWireB, 5.2, dt);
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

    surfaceWireMat.opacity = curSurfaceWireOp;
    surfaceWireMat.color.setRGB(curWireR, curWireG, curWireB);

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
      cyanRim.position.set(-5.4, 2.2, -1.6);
    }

    if (isScore) {
      amberRim.position.set(-4.6, 1.45, -2.5);
    } else {
      amberRim.position.set(5.4, 1.6, -1.9);
    }

    const amberPulse = reducedMotion
      ? 0
      : isScore
        ? Math.sin(elapsed * 4.2) * 2.15 + Math.sin(elapsed * 8.4) * 0.45
        : Math.sin(elapsed * 2.1) * 0.32;

    if (isScore) {
      scanBounce.color.setRGB(curAmberR, curAmberG, curAmberB);
      scanBounce.intensity = reducedMotion ? 2.6 : 2.7 + Math.sin(elapsed * 4.2) * 1.05;
      cyanBackGlow.color.setRGB(curAmberR, curAmberG, curAmberB);
    } else {
      scanBounce.color.setRGB(0.22, 0.74, 0.97);
      scanBounce.intensity = isRes ? 3.4 : isDossier ? 1.95 : 1.65;
      cyanBackGlow.color.setRGB(0.22, 0.74, 0.97);
    }
    cyanBackGlow.intensity = curCyanGlowIntensity;
    cyanBackGlow.position.set(curPrimaryX, 0.48, -2.35);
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

      const gltfBustMeshes: THREE.Mesh[] = [];
      rawRoot.traverse((obj) => {
        const mesh = obj as THREE.Mesh;
        if (mesh.isMesh && mesh.geometry) {
          gltfBustMeshes.push(mesh);
        }
      });

      for (const mesh of gltfBustMeshes) {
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
          color: 0x090c12,
          metalness: 0.26,
          roughness: curRoughness,
          clearcoat: curClearcoat,
          clearcoatRoughness: 0.22,
          normalMap: normalTex,
          normalScale: new THREE.Vector2(1.45, 1.45),
          roughnessMap: roughTex,
          envMapIntensity: 0.92,
        });
        gltfMaterials.push(carvedMat);
        mesh.material = carvedMat;

        const wireOverlay = new THREE.Mesh(mesh.geometry, surfaceWireMat);
        wireOverlay.renderOrder = 1;
        mesh.add(wireOverlay);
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

  const onPointerMove = (ev: PointerEvent) => {
    const rect = mountEl.getBoundingClientRect();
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
          const w = Math.max(mountEl.clientWidth, 280);
          const h = Math.max(mountEl.clientHeight, 260);
          camera.aspect = w / h;
          camera.updateProjectionMatrix();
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

      plinthBaseGeo.dispose();
      plinthUpperGeo.dispose();
      plinthMat.dispose();
      contactShadowGeo.dispose();
      contactShadowMat?.dispose();
      contactShadowTex?.dispose();
      obsidianBustMat.dispose();
      surfaceWireMat.dispose();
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
            <h2 className="proteus-section-title">Evidence Architecture</h2>
            <p className="proteus-section-sub">
              Permutation synthesis to registrar takedown.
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
                aria-label={`Phase ${stage.index} details`}
              >
                <span
                  className="ea-callout-rule"
                  style={{ backgroundColor: stage.accentHex }}
                  aria-hidden="true"
                />
                <span className="ea-stage-index" style={{ color: stage.accentHex }}>
                  {stage.index} / 04 · {stage.navLabel}
                </span>
                <h3 className="ea-callout-title">{stage.title}</h3>
                <p className="ea-callout-summary">{stage.summary}</p>
              </aside>
            ) : (
              <div className="ea-hud-overlay">
                <div className="ea-hud-bl" key={stage.index}>
                  <span className="ea-stage-index" style={{ color: stage.accentHex }}>
                    {stage.index} / 04 · {stage.navLabel}
                  </span>
                  <h3 className="ea-stage-title">{stage.title}</h3>
                  <p className="ea-callout-summary">{stage.summary}</p>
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
  const [activeCapIdx, setActiveCapIdx] = useState<number>(0);
  const [scanState, setScanState] = useState<PreviewScanState>({ phase: 'idle' });
  const [resultsViewStage, setResultsViewStage] = useState<'map' | 'intelligence'>('map');
  const [selectedDomain, setSelectedDomain] = useState<string>('');
  const [inspectedNode, setInspectedNode] = useState<DomainInspectSelectionInfo | null>(null);
  const [graphUnavailable, setGraphUnavailable] = useState<boolean>(false);

  const scanRunIdRef = useRef<number>(0);
  const phaseRef = useRef<PreviewScanState['phase']>('idle');
  phaseRef.current = scanState.phase;
  const timersRef = useRef<number[]>([]);
  const abortRef = useRef<AbortController | null>(null);
  const pendingLaunchRef = useRef<{
    runId: number;
    targetDomain: string;
    passVal: 1 | 2;
    onlineVal: boolean;
    inspectVal: boolean;
    fallbackNote: string;
    liveScanId: string | null;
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

  const finalizeScanToResults = useCallback(
    (runId: number, immediatePopup = false) => {
      const pending = pendingLaunchRef.current;
      if (!pending || pending.runId !== runId || scanRunIdRef.current !== runId) return;

      clearScanTimers();
      pendingLaunchRef.current = null;

      if (pending.liveScanId) {
        setScanState({ phase: 'idle' });
        navigate(`/scan/${encodeURIComponent(pending.liveScanId)}`);
        return;
      }

      const results = generatePreviewScanResults(
        pending.targetDomain,
        pending.passVal,
        pending.onlineVal,
        pending.inspectVal
      );
      const primaryDomain = results.findings[0]?.domain ?? '';
      setResultsViewStage('map');
      setSelectedDomain(primaryDomain);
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
    [clearScanTimers]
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
    setScanState({ phase: 'idle' });
    setResultsViewStage('map');
    setSelectedDomain('');
    setInspectedNode(null);
    setGraphUnavailable(false);
    window.requestAnimationFrame(() => {
      const btn = document.querySelector<HTMLButtonElement>('#proteus-workbench #scan-btn');
      if (btn) {
        btn.disabled = false;
        btn.removeAttribute('disabled');
      }
      document.querySelector<HTMLInputElement>('#proteus-workbench #brand-input')?.focus();
    });
  }, [clearScanTimers]);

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
      fallbackNote: '',
      liveScanId: null,
    };

    setInspectedNode(null);
    setGraphUnavailable(false);
    setScanState({
      phase: 'scanning',
      brand: targetDomain,
      progressPct: 26,
      activeStepIdx: 0,
      stepLabel: `01 Permutations · Synthesizing vectors for ${targetDomain}`,
    });

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    try {
      const orgId = window.localStorage.getItem('proteus.activeOrganizationId');
      if (orgId) headers['X-Organization-Id'] = orgId;
    } catch {
      // Ignore storage access restrictions in sandboxed iframes
    }
    const csrf = readCookieValue('proteus_csrf');
    if (csrf) headers['X-CSRF-Token'] = csrf;

    const controller = new AbortController();
    abortRef.current = controller;
    const timeoutId = window.setTimeout(() => controller.abort(), 1150);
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
            pendingLaunchRef.current.liveScanId = data.scan_id.trim();
            return;
          }
        }
      })
      .catch(() => {
        // Silent offline preview fallback
      });

    const stages: Array<{ delay: number; pct: number; stepIdx: 0 | 1 | 2; label: string }> = [
      {
        delay: 400,
        pct: 64,
        stepIdx: 1,
        label: '02 DNS & RDAP · Resolving records & registration age',
      },
      {
        delay: 820,
        pct: 94,
        stepIdx: 2,
        label: '03 Infrastructure graph · Correlating ASN, MX & TLS clusters',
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

    const doneId = window.setTimeout(() => {
      finalizeScanToResults(myRun, false);
    }, 1220);
    timersRef.current.push(doneId);
  }, [clearScanTimers, finalizeScanToResults]);

  useEffect(() => {
    const slot = document.querySelector<HTMLElement>('.scanner-workbench-slot');
    if (!slot) return;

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
    };
  }, [clearScanTimers, startScannerLaunch]);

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

  // Mount the OSINT Spider Map scene whenever full-screen scan workspace is active
  const isPortalActive = typeof document !== 'undefined' && scanState.phase !== 'idle';

  useEffect(() => {
    if (!isPortalActive) return;
    const docEl = document.documentElement;
    const bodyEl = document.body;
    const prevDocOverflow = docEl.style.overflow;
    const prevBodyOverflow = bodyEl.style.overflow;
    docEl.style.overflow = 'hidden';
    bodyEl.style.overflow = 'hidden';
    return () => {
      docEl.style.overflow = prevDocOverflow;
      bodyEl.style.overflow = prevBodyOverflow;
    };
  }, [isPortalActive]);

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
  }, [isPortalActive, constellationDisposal]);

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

  // Keep constellation centered cleanly
  useEffect(() => {
    const handle = constellationRef.current;
    if (!handle || scanState.phase !== 'results') return;
    handle.setViewportOffset(0);
    handle.setFilterTier('ALL');
  }, [scanState.phase, resultsViewStage]);

  // Support Escape to cleanly exit full-screen scan mode when not typing inside an input
  useEffect(() => {
    if (!isPortalActive) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key !== 'Escape') return;
      const active = document.activeElement as HTMLElement | null;
      if (
        active &&
        (active.tagName === 'INPUT' ||
          active.tagName === 'TEXTAREA' ||
          active.tagName === 'SELECT' ||
          active.isContentEditable)
      ) {
        return;
      }
      ev.preventDefault();
      resetPreviewScan();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isPortalActive, resetPreviewScan]);

  const activeStageFinding = useMemo(() => {
    if (scanState.phase !== 'results' || scanState.results.findings.length === 0) return null;
    return (
      scanState.results.findings.find(
        (f) => f.domain === (inspectedNode?.domain || selectedDomain)
      ) ?? scanState.results.findings[0]
    );
  }, [scanState, inspectedNode, selectedDomain]);

  const handleStage2SelectDomain = useCallback((dom: string) => {
    setSelectedDomain(dom);
    constellationRef.current?.selectNodeById(dom);
  }, []);

  const previewNode =
    isPortalActive
      ? createPortal(
          <div
            className={`scanner-spider-shell${
              resultsViewStage === 'intelligence' ? ' is-stage-intelligence' : ' is-stage-map'
            }`}
            role="dialog"
            aria-modal="true"
            aria-label={`Scan workspace for ${scanState.brand}`}
          >
            {/* Exact Top Bar: Top-Left Domain + Top-Right Exit (Stage 2 strictly minimal) */}
            <header className="scanner-ws-topbar">
              <div className="scanner-ws-brand">
                <strong className="scanner-ws-domain">Domain: {scanState.brand}</strong>
              </div>

              <div className="scanner-ws-actions">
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

                {scanState.phase === 'results' && resultsViewStage === 'map' && (
                  <>
                    <button
                      type="button"
                      className="scanner-stage-ctrl-btn"
                      onClick={() => constellationRef.current?.resetLayout()}
                    >
                      <Compass size={13} aria-hidden="true" />
                      <span>Reset Layout</span>
                    </button>
                    <button
                      type="button"
                      className="studio-btn-primary scanner-next-btn"
                      onClick={() => setResultsViewStage('intelligence')}
                    >
                      <span>Analytics</span>
                      <ArrowRight size={14} className="studio-btn-icon" aria-hidden="true" />
                    </button>
                  </>
                )}

                <button
                  type="button"
                  className="scanner-exit-btn"
                  onClick={resetPreviewScan}
                  aria-label="Exit full-screen scan workspace"
                >
                  <X size={15} aria-hidden="true" />
                  <span>Exit</span>
                </button>
              </div>
            </header>

            <div className="scanner-ws-body">
              {/* Stage 1: Full-Screen Interactive Connection Map */}
              <div
                className={`scanner-constellation-stage${
                  scanState.phase === 'scanning' ? ' is-scanning' : ' is-results'
                }${resultsViewStage === 'intelligence' ? ' is-hidden-stage' : ''}`}
                role="region"
                aria-label="Interactive domain connection map"
                aria-hidden={resultsViewStage === 'intelligence'}
              >
                <div
                  ref={graphMountRef}
                  className={`scanner-constellation-canvas${graphUnavailable ? ' is-hidden' : ''}`}
                  aria-hidden={graphUnavailable}
                />

                {graphUnavailable && (
                  <div className="scanner-stage-fallback" aria-hidden="true">
                    <span className="hiw-fallback-index">{scanState.brand}</span>
                    <span className="hiw-fallback-label">Domain topology view</span>
                  </div>
                )}

                <div className="scanner-hud-overlay">
                  <div className="scanner-hud-tl">
                    {scanState.phase === 'results' && activeStageFinding && (
                      <div className="scanner-stage1-diff-readout">
                        <div className="scanner-stage1-diff-line">
                          <span className="scanner-stage1-diff-arrow" aria-hidden="true">
                            →
                          </span>
                          <strong className="scanner-stage1-diff-domain">
                            <DomainDiffText
                              brand={scanState.brand}
                              domain={activeStageFinding.domain}
                            />
                          </strong>
                          <span className="scanner-stage1-diff-score">
                            {activeStageFinding.score} ·{' '}
                            {activeStageFinding.facts?.a_records?.[0] ?? 'NXDOMAIN'}
                          </span>
                        </div>
                      </div>
                    )}
                  </div>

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
                            { idx: 0, label: '01 Permutations' },
                            { idx: 1, label: '02 DNS & RDAP' },
                            { idx: 2, label: '03 Infrastructure graph' },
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
              </div>

              {/* Stage 2: Exact Blue/Red/Green Full-Height Analytics Workspace */}
              {scanState.phase === 'results' && resultsViewStage === 'intelligence' && (
                <div className="scanner-intel-drawer is-open">
                  <Stage2AnalyticsView
                    brand={scanState.brand}
                    results={scanState.results}
                    selectedDomain={selectedDomain || activeStageFinding?.domain || ''}
                    onSelectDomain={handleStage2SelectDomain}
                    onReturnToMap={() => setResultsViewStage('map')}
                  />
                </div>
              )}
            </div>
          </div>,
          document.body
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

      {/* Chapter 05 — Platform Capabilities: Minimal Editorial Index */}
      <section
        id="capabilities"
        className="proteus-band proteus-band-obsidian"
        aria-label="Platform Capabilities"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <div className="proteus-head-direct">
                <h2 className="proteus-section-title">Platform Capabilities</h2>
                <p className="proteus-section-sub">
                  Lookalike generation, live protocol verification, and cluster attribution.
                </p>
              </div>
              <button
                type="button"
                className="studio-btn-primary"
                onClick={onSelectScanner}
              >
                <span>Run Scan</span>
                <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
              </button>
            </div>
          </Reveal>

          <div className="proteus-cap-list" role="list">
            {CAPABILITIES.map((cap, idx) => {
              const isActive = idx === activeCapIdx;
              return (
                <Reveal key={cap.num} delayMs={idx * 45} direction="up">
                  <button
                    type="button"
                    className={`proteus-cap-row ${isActive ? 'is-active' : ''}`}
                    aria-pressed={isActive}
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
                </Reveal>
              );
            })}
          </div>
        </div>
      </section>

      {/* Chapter 06 — Editions & Access: Clean Minimalist Index */}
      <section
        id="pricing"
        className="proteus-band proteus-band-charcoal"
        aria-label="Editions and Workspace Access"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <div className="proteus-head-direct">
                <h2 className="proteus-section-title">Editions &amp; Access</h2>
                <p className="proteus-section-sub">
                  Workspace tiers scaled from single-brand monitoring to SIEM pipelines.
                </p>
              </div>
            </div>
          </Reveal>

          <div className="proteus-license-list">
            {EDITION_TIERS.map((tier, idx) => (
              <Reveal key={tier.id} delayMs={idx * 60}>
                <article
                  className={`proteus-license-row ${tier.featured ? 'is-featured' : ''}`}
                >
                  <span className="proteus-license-index">{tier.index}</span>
                  <div className="proteus-license-identity">
                    <h3 className="proteus-license-name">{tier.name}</h3>
                    <span className="proteus-license-scope">{tier.scopeTag}</span>
                  </div>
                  <div className="proteus-license-action">
                    <button
                      type="button"
                      className={tier.featured ? 'studio-btn-primary' : 'studio-btn-obsidian'}
                      onClick={
                        tier.id === 'consortium' ? onOpenHowItWorks : onSelectScanner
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
              <h2 className="proteus-closing-title">
                Trace every lookalike domain to its evidence.
              </h2>
              <div className="proteus-closing-actions">
                <button
                  type="button"
                  className="studio-btn-primary"
                  onClick={onSelectScanner}
                >
                  <span className="studio-btn-label">Open Domain Scanner</span>
                  <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="studio-btn-obsidian"
                  onClick={onOpenHowItWorks}
                >
                  <span>Launch 3D Walkthrough</span>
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
