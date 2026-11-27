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
  RotateCcw,
  X,
} from 'lucide-react';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { apiFetch } from '../api/client.ts';
import { buildScanRequest } from '../api/normalize.ts';
import { navigate } from '../app/router.tsx';
import { DEMO_EXAMPLE_SCAN } from '../data/demoExampleScan.ts';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';
import {
  createDomainConstellationScene,
  type DomainClusterEdgeInput,
  type DomainConstellationHandle,
  type DomainInspectSelectionInfo,
} from '../proteus/domainConstellationScene.ts';
import type { FindingDto, GeoPointDto, ScanResultsDto, Tier } from '../types/proteus-api.ts';
import { Reveal } from './Reveal.tsx';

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
          label: 'High-similarity confusable stem paired with login lure',
          points: 38,
          evidence: `${homoglyphDomain} closely mimics ${brand}`,
          provenance: 'lexical',
        },
        {
          key: 'fresh_registration_7d',
          label: 'Newly registered domain (4 days ago)',
          points: 26,
          evidence: 'RDAP registration simulated telemetry',
          provenance: 'rdap',
        },
        {
          key: 'active_tls_mx',
          label: 'TLS leaf issued & MX mail routing configured',
          points: 24,
          evidence: "Let's Encrypt R10 + active MX host",
          provenance: 'tls',
        },
      ],
      summary: `Simulated credential-harvesting lookalike targeting ${brand} authentication flows.`,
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
          label: 'Account-verification keyword attached to brand stem',
          points: 34,
          evidence: `${stem}-verify.net verification lure`,
          provenance: 'lexical',
        },
        {
          key: 'infra_drift',
          label: 'Simulated state transition from parked NS to active TLS host',
          points: 40,
          evidence: '45.142.212.90 (DE)',
          provenance: 'dns',
        },
      ],
      summary: `Simulated staging domain exhibiting A-record and certificate activation.`,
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
          label: 'Portal prefix paired with alternate .co TLD',
          points: 36,
          evidence: `portal-${stem}.co`,
          provenance: 'lexical',
        },
        {
          key: 'mail_host_mx',
          label: 'Dedicated MX mail exchange detected',
          points: 30,
          evidence: `mail.portal-${stem}.co`,
          provenance: 'dns',
        },
      ],
      summary: `Simulated portal lookalike with configured mail routing.`,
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
          label: 'Support impersonation token attached to brand stem',
          points: 32,
          evidence: `${stem}-support.org`,
          provenance: 'lexical',
        },
        {
          key: 'cloud_edge',
          label: 'Hosted behind public cloud compute IP',
          points: 24,
          evidence: 'AS16509 Singapore',
          provenance: 'rdap',
        },
      ],
      summary: `Simulated support-themed domain flagged for passive watch.`,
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
      status: 'FIXTURE',
      signals: [
        {
          key: 'shared_edge_asn',
          label: `Shares AS13335 edge IP with ${homoglyphDomain}`,
          points: 30,
          evidence: '104.21.48.112 (AS13335)',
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
      summary: `Simulated billing lookalike sharing edge IP and registrar with primary critical threat.`,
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
      status: 'UNRESOLVED',
      signals: [
        {
          key: 'typo_edit_1',
          label: 'Edit-distance 1 character repetition permutation',
          points: 18,
          evidence: `Unresolved NXDOMAIN candidate near ${brand}`,
          provenance: 'lexical',
        },
      ],
      summary: `Unresolved permutation monitored defensively in preview mode.`,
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
          infra_role: 'Simulated Edge / VPS Host',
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
    scopeTag: '1 domain · Daily pulse',
    ctaLabel: 'Run Scan',
  },
  {
    id: 'enterprise',
    index: '02',
    name: 'Security Team',
    scopeTag: '10 domains · Live DNS & dossier',
    ctaLabel: 'Run Scan',
    featured: true,
  },
  {
    id: 'consortium',
    index: '03',
    name: 'Organization Workspace',
    scopeTag: 'Unlimited · SSO, API & SIEM',
    ctaLabel: 'Request Access',
  },
];

interface EvidenceStageDescriptor {
  index: string;
  navLabel: string;
  title: string;
  tags: readonly string[];
  accentHex: string;
}

const EA_STAGES: readonly EvidenceStageDescriptor[] = [
  {
    index: '01',
    navLabel: 'Permutations',
    title: 'Domain & Lookalike Generation',
    tags: ['HOMOGLYPHS', 'TYPOSQUATS', '17 VECTORS'],
    accentHex: '#38bdf8',
  },
  {
    index: '02',
    navLabel: 'Resolution',
    title: 'Live DNS, RDAP & TLS Gate',
    tags: ['DNS A/AAAA', 'RDAP AGE', 'TLS CERT'],
    accentHex: '#38bdf8',
  },
  {
    index: '03',
    navLabel: 'Scoring',
    title: 'Weighted Risk & Cluster Rings',
    tags: ['ASN GRAPH', 'MX / SPF', 'WEIGHTS'],
    accentHex: '#f59e0b',
  },
  {
    index: '04',
    navLabel: 'Dossier',
    title: 'Evidence Lock & Takedown',
    tags: ['REGISTRAR', 'ABUSE PKG', 'JSON / STIX'],
    accentHex: '#38bdf8',
  },
];

const EA_BLADE_COUNT = 24;
const EA_PIER_COUNT = 4;
const EA_BRACKET_COUNT = 4;
const _eaPos = new THREE.Vector3();
const _eaScale = new THREE.Vector3();
const _eaQuat = new THREE.Quaternion();
const _eaEuler = new THREE.Euler();
const _eaMat = new THREE.Matrix4();
const _eaCol = new THREE.Color();

function createEvidenceArchitectureScene(
  mountEl: HTMLElement,
  initialStage = 0
): { setStage: (idx: number) => void; dispose: () => void } | null {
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
  renderer.toneMappingExposure = 1.14;
  renderer.outputColorSpace = THREE.SRGBColorSpace;
  renderer.domElement.style.width = '100%';
  renderer.domElement.style.height = '100%';
  renderer.domElement.style.display = 'block';
  mountEl.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0x07080a);
  scene.fog = new THREE.FogExp2(0x07080a, 0.042);

  const camera = new THREE.PerspectiveCamera(37, width / height, 0.1, 80);
  camera.position.set(0, 2.15, 9.5);
  camera.lookAt(0, -0.22, 0);

  const pmrem = new THREE.PMREMGenerator(renderer);
  const roomEnv = new RoomEnvironment();
  const envTarget = pmrem.fromScene(roomEnv, 0.04);
  roomEnv.dispose();
  pmrem.dispose();
  scene.environment = envTarget.texture;
  scene.environmentIntensity = 0.62;

  // Obsidian Architectural 3-Point + Sky-Cyan / Restrained Amber Rim Rig
  const hemiFill = new THREE.HemisphereLight(0x93c5fd, 0x07080a, 0.52);
  const keyLight = new THREE.DirectionalLight(0xe0f2fe, 2.45);
  keyLight.position.set(4.8, 8.6, 5.4);
  const cyanRim = new THREE.PointLight(0x38bdf8, 5.4, 22, 1.45);
  cyanRim.position.set(-4.8, 2.3, 3.0);
  const amberRim = new THREE.PointLight(0xf59e0b, 3.8, 18, 1.55);
  amberRim.position.set(4.8, 1.1, -3.2);
  const coreBounce = new THREE.PointLight(0x38bdf8, 2.0, 11, 1.7);
  coreBounce.position.set(0, -1.2, 1.8);
  scene.add(hemiFill, keyLight, cyanRim, amberRim, coreBounce);

  const stageGroup = new THREE.Group();
  stageGroup.position.y = 0.08;
  scene.add(stageGroup);

  // Shared Obsidian & Anodized Titanium Materials (>= 0.25 roughness contrast between adjacent parts)
  const obsidianArchitecturalMat = new THREE.MeshPhysicalMaterial({
    color: 0x080b10,
    metalness: 0.92,
    roughness: 0.16,
    clearcoat: 0.95,
    clearcoatRoughness: 0.1,
  });
  const brushedTitaniumMat = new THREE.MeshPhysicalMaterial({
    color: 0x111a26,
    metalness: 0.68,
    roughness: 0.44,
    clearcoat: 0.28,
    clearcoatRoughness: 0.32,
  });

  // 1. Grounded Architectural Orthographic Datum Grid (Straight Lines Only — Zero Circles)
  const floorSegs: number[] = [];
  const gridHalf = 5.4;
  const gridStep = 1.35;
  for (let g = -gridHalf; g <= gridHalf + 0.001; g += gridStep) {
    floorSegs.push(-gridHalf, -2.06, g, gridHalf, -2.06, g);
    floorSegs.push(g, -2.06, -gridHalf, g, -2.06, gridHalf);
  }
  const floorGridGeo = new THREE.BufferGeometry();
  floorGridGeo.setAttribute('position', new THREE.Float32BufferAttribute(floorSegs, 3));
  const floorGridMat = new THREE.LineBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.075,
  });
  const floorGridLines = new THREE.LineSegments(floorGridGeo, floorGridMat);
  stageGroup.add(floorGridLines);

  // 2. Grounded Multi-Tiered Octagonal Architectural Plinth + Straight Inlay Light Strips (Zero Circular Rings)
  const plinthGroup = new THREE.Group();
  plinthGroup.position.y = -1.94;
  const plinthBaseGeo = new THREE.CylinderGeometry(3.85, 4.12, 0.18, 8);
  const plinthUpperGeo = new THREE.CylinderGeometry(2.58, 2.82, 0.16, 8);
  const plinthHubGeo = new THREE.CylinderGeometry(1.22, 1.38, 0.2, 8);

  const plinthBaseMesh = new THREE.Mesh(plinthBaseGeo, obsidianArchitecturalMat);
  plinthBaseMesh.position.y = -0.14;
  plinthBaseMesh.rotation.y = Math.PI / 8;
  const plinthUpperMesh = new THREE.Mesh(plinthUpperGeo, brushedTitaniumMat);
  plinthUpperMesh.position.y = -0.01;
  plinthUpperMesh.rotation.y = Math.PI / 8;
  const plinthHubMesh = new THREE.Mesh(plinthHubGeo, obsidianArchitecturalMat);
  plinthHubMesh.position.y = 0.12;
  plinthHubMesh.rotation.y = Math.PI / 8;
  plinthGroup.add(plinthBaseMesh, plinthUpperMesh, plinthHubMesh);

  const deckBarGeo = new THREE.BoxGeometry(1.48, 0.022, 0.042);
  const deckBarCyanMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.68,
  });
  const deckBarAmberMat = new THREE.MeshBasicMaterial({
    color: 0xf59e0b,
    transparent: true,
    opacity: 0.52,
  });
  for (let i = 0; i < 4; i++) {
    const a = (i * Math.PI) / 2;
    const bar = new THREE.Mesh(deckBarGeo, i % 2 === 0 ? deckBarCyanMat : deckBarAmberMat);
    bar.position.set(Math.cos(a) * 3.12, -0.04, Math.sin(a) * 3.12);
    bar.rotation.y = -a + Math.PI * 0.5;
    plinthGroup.add(bar);
  }
  stageGroup.add(plinthGroup);

  // 3. Central Faceted Monolith Core (Shroud, Optical Filament & Crown Prism)
  const shroudGeo = new THREE.CylinderGeometry(0.46, 0.58, 2.24, 6);
  const shroudMesh = new THREE.Mesh(shroudGeo, brushedTitaniumMat);
  shroudMesh.position.y = -0.62;

  const spireGeo = new THREE.CylinderGeometry(0.2, 0.34, 2.86, 8);
  const spireMesh = new THREE.Mesh(spireGeo, obsidianArchitecturalMat);
  spireMesh.position.y = -0.24;

  const coreBeamGeo = new THREE.CylinderGeometry(0.052, 0.052, 3.18, 8);
  const coreBeamMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.94,
  });
  const coreBeamMesh = new THREE.Mesh(coreBeamGeo, coreBeamMat);
  coreBeamMesh.position.y = -0.08;

  const coreCollarGeo = new THREE.BoxGeometry(0.84, 0.065, 0.84);
  const coreCollarMesh = new THREE.Mesh(coreCollarGeo, obsidianArchitecturalMat);
  coreCollarMesh.position.y = 0.54;
  coreCollarMesh.rotation.y = Math.PI * 0.25;

  const capPrismGeo = new THREE.OctahedronGeometry(0.26, 0);
  const capPrismMesh = new THREE.Mesh(capPrismGeo, coreBeamMat);
  capPrismMesh.position.y = 1.62;
  capPrismMesh.scale.set(0.86, 1.48, 0.86);
  stageGroup.add(shroudMesh, spireMesh, coreCollarMesh, coreBeamMesh, capPrismMesh);

  // 4. Four Split Beveled ExtrudeGeometry Obsidian Monolith Piers with Brushed Flanges & Edge Lights
  const pierShape = new THREE.Shape();
  pierShape.moveTo(-0.24, -0.34);
  pierShape.lineTo(0.28, -0.22);
  pierShape.lineTo(0.36, 0.22);
  pierShape.lineTo(-0.24, 0.34);
  pierShape.closePath();
  const pierGeo = new THREE.ExtrudeGeometry(pierShape, {
    depth: 2.38,
    bevelEnabled: true,
    bevelThickness: 0.05,
    bevelSize: 0.045,
    bevelSegments: 2,
  });
  pierGeo.rotateX(-Math.PI * 0.5);
  pierGeo.translate(0, -1.19, 0);

  const pierSpineGeo = new THREE.BoxGeometry(0.14, 2.08, 0.26);
  const pierRailGeo = new THREE.BoxGeometry(0.036, 2.34, 0.036);
  const pierRailMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8,
    transparent: true,
    opacity: 0.88,
  });

  interface PierState {
    group: THREE.Group;
    px: number;
    py: number;
    pz: number;
    ry: number;
    rz: number;
  }
  const piers: PierState[] = [];
  for (let i = 0; i < EA_PIER_COUNT; i++) {
    const group = new THREE.Group();
    const slab = new THREE.Mesh(pierGeo, obsidianArchitecturalMat);
    const spine = new THREE.Mesh(pierSpineGeo, brushedTitaniumMat);
    spine.position.set(-0.24, 0, 0);
    const rail = new THREE.Mesh(pierRailGeo, pierRailMat);
    rail.position.set(0.34, 0, 0);
    group.add(slab, spine, rail);
    stageGroup.add(group);
    piers.push({ group, px: 0, py: 0, pz: 0, ry: 0, rz: 0 });
  }

  // 5. Four Articulated Rectilinear Gantry Brackets (Crisp Structural Geometry — Zero Stray Orbital Circles)
  const bracketVertGeo = new THREE.BoxGeometry(0.085, 1.32, 0.14);
  const bracketHorizGeo = new THREE.BoxGeometry(0.92, 0.085, 0.14);
  const bracketAccentGeo = new THREE.BoxGeometry(0.86, 0.024, 0.03);
  const bracketAmberMat = new THREE.MeshBasicMaterial({
    color: 0xf59e0b,
    transparent: true,
    opacity: 0.82,
  });

  interface BracketState {
    group: THREE.Group;
    px: number;
    py: number;
    pz: number;
    ry: number;
    rz: number;
    scale: number;
  }
  const brackets: BracketState[] = [];
  for (let i = 0; i < EA_BRACKET_COUNT; i++) {
    const group = new THREE.Group();
    const vertArm = new THREE.Mesh(bracketVertGeo, brushedTitaniumMat);
    vertArm.position.set(0.42, -0.62, 0);
    const horizArm = new THREE.Mesh(bracketHorizGeo, obsidianArchitecturalMat);
    horizArm.position.set(0, 0, 0);
    const accentRail = new THREE.Mesh(bracketAccentGeo, i % 2 === 0 ? pierRailMat : bracketAmberMat);
    accentRail.position.set(0, 0.056, 0);
    group.add(vertArm, horizArm, accentRail);
    stageGroup.add(group);
    brackets.push({ group, px: 0, py: 0, pz: 0, ry: 0, rz: 0, scale: 1 });
  }

  // 6. 24 Grounded Architectural Telemetry Blades (Obsidian Body + Crisp Cyan/Amber/Critical Crest Tip)
  const bladeBodyGeo = new THREE.BoxGeometry(0.072, 1.0, 0.25);
  const bladeBodyMat = new THREE.MeshPhysicalMaterial({
    color: 0x0b121b,
    metalness: 0.88,
    roughness: 0.22,
    clearcoat: 0.86,
    clearcoatRoughness: 0.14,
  });
  const bladeMeshes = new THREE.InstancedMesh(bladeBodyGeo, bladeBodyMat, EA_BLADE_COUNT);
  bladeMeshes.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
  bladeMeshes.frustumCulled = false;

  const bladeTipGeo = new THREE.BoxGeometry(0.08, 0.082, 0.26);
  const bladeTipMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
  const bladeTips = new THREE.InstancedMesh(bladeTipGeo, bladeTipMat, EA_BLADE_COUNT);
  bladeTips.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
  bladeTips.frustumCulled = false;
  stageGroup.add(bladeMeshes, bladeTips);

  // Pre-computed target arrays for the 24 architectural blades across 4 stages (zero frame alloc)
  const targetBladePos = new Float32Array(4 * EA_BLADE_COUNT * 3);
  const targetBladeRot = new Float32Array(4 * EA_BLADE_COUNT * 3);
  const targetBladeScale = new Float32Array(4 * EA_BLADE_COUNT * 3);
  const targetTipCol = new Float32Array(4 * EA_BLADE_COUNT * 3);

  const curBladePos = new Float32Array(EA_BLADE_COUNT * 3);
  const curBladeRot = new Float32Array(EA_BLADE_COUNT * 3);
  const curBladeScale = new Float32Array(EA_BLADE_COUNT * 3);
  const curTipCol = new Float32Array(EA_BLADE_COUNT * 3);

  const cCyan = new THREE.Color(0x38bdf8);
  const cAmber = new THREE.Color(0xf59e0b);
  const cCritical = new THREE.Color(0xf43f5e);

  const writeBladeTarget = (
    stageIdx: number,
    i: number,
    px: number,
    py: number,
    pz: number,
    rx: number,
    ry: number,
    rz: number,
    sx: number,
    sy: number,
    sz: number,
    col: THREE.Color
  ) => {
    const k = (stageIdx * EA_BLADE_COUNT + i) * 3;
    targetBladePos[k] = px;
    targetBladePos[k + 1] = py;
    targetBladePos[k + 2] = pz;
    targetBladeRot[k] = rx;
    targetBladeRot[k + 1] = ry;
    targetBladeRot[k + 2] = rz;
    targetBladeScale[k] = sx;
    targetBladeScale[k + 1] = sy;
    targetBladeScale[k + 2] = sz;
    targetTipCol[k] = col.r;
    targetTipCol[k + 1] = col.g;
    targetTipCol[k + 2] = col.b;
  };

  for (let i = 0; i < EA_BLADE_COUNT; i++) {
    const angle = (i / EA_BLADE_COUNT) * Math.PI * 2;
    const isOuter = i % 2 === 0;

    // Stage 0: Permutations — Radial Permutation Array anchored cleanly on stepped octagonal tiers
    const r0 = isOuter ? 3.16 : 2.18;
    const h0 = isOuter ? 1.24 : 1.68;
    const col0 = i % 8 === 0 ? cAmber : cCyan;
    writeBladeTarget(
      0,
      i,
      Math.cos(angle) * r0,
      -1.78 + h0 * 0.5,
      Math.sin(angle) * r0,
      0,
      -angle,
      0,
      1,
      h0,
      1.12,
      col0
    );

    // Stage 1: Resolution — Twin Opposing DNS/TLS Gate Banks bridging toward central conduit
    const side = i < 12 ? -1 : 1;
    const slot = i % 12;
    const row = slot % 3;
    const colIdx = Math.floor(slot / 3);
    const z1 = (colIdx - 1.5) * 0.9;
    const y1 = (row - 1) * 0.72 - 0.14;
    const x1 = side * (1.72 + row * 0.42);
    const col1 = slot % 5 === 0 ? cAmber : cCyan;
    writeBladeTarget(1, i, x1, y1, z1, 0, side > 0 ? 0 : Math.PI, Math.PI * 0.5, 1, 1.18, 0.92, col1);

    // Stage 2: Scoring — Weighted Telemetry Matrix (stepped 3D height bar architecture)
    const r2 = 2.68;
    const weightNorm = ((i * 7 + 3) % 11) / 10;
    const h2 = 0.72 + weightNorm * 1.98;
    const col2 = i === 3 || i === 15 ? cCritical : weightNorm > 0.62 ? cAmber : cCyan;
    writeBladeTarget(
      2,
      i,
      Math.cos(angle) * r2,
      -1.68 + h2 * 0.5,
      Math.sin(angle) * r2,
      0.12,
      -angle,
      0,
      1.18,
      h2,
      1.24,
      col2
    );

    // Stage 3: Dossier — Locked Sentinel Columns guarding converged monolith vault
    const r3 = 1.62;
    const y3 = isOuter ? -0.82 : 0.14;
    const col3 = i % 6 === 0 ? cAmber : cCyan;
    writeBladeTarget(
      3,
      i,
      Math.cos(angle) * r3,
      y3,
      Math.sin(angle) * r3,
      0,
      -angle,
      0,
      1.12,
      0.96,
      1.08,
      col3
    );
  }

  // Pier stage formations (4 beveled obsidian monolith wings)
  const pierTargets = [
    { radius: 1.44, y: -0.54, tilt: 0.16 },
    { radius: 1.6, y: -0.44, tilt: 0 },
    { radius: 1.14, y: -0.34, tilt: -0.14 },
    { radius: 0.58, y: -0.44, tilt: 0 },
  ];

  // Rectilinear gantry bracket stage formations (strictly linear structural frames — zero circles)
  const bracketTargets = [
    { radius: 2.38, y: 0.92, tilt: 0, scale: 1.05 },
    { radius: 1.95, y: 1.24, tilt: Math.PI * 0.5, scale: 1.0 },
    { radius: 2.08, y: 0.86, tilt: -0.24, scale: 1.08 },
    { radius: 1.12, y: 1.06, tilt: 0, scale: 0.88 },
  ];

  // 7. Dynamic Architectural Conduit Rays (Straight LineSegments with pre-allocated Float32Arrays)
  const rayPositions = new Float32Array(EA_BLADE_COUNT * 2 * 3);
  const rayColors = new Float32Array(EA_BLADE_COUNT * 2 * 3);
  const rayGeo = new THREE.BufferGeometry();
  const rayPosAttr = new THREE.BufferAttribute(rayPositions, 3);
  rayPosAttr.setUsage(THREE.DynamicDrawUsage);
  const rayColAttr = new THREE.BufferAttribute(rayColors, 3);
  rayColAttr.setUsage(THREE.DynamicDrawUsage);
  rayGeo.setAttribute('position', rayPosAttr);
  rayGeo.setAttribute('color', rayColAttr);
  const rayMat = new THREE.LineBasicMaterial({
    vertexColors: true,
    transparent: true,
    opacity: 0.54,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
  const rayLines = new THREE.LineSegments(rayGeo, rayMat);
  stageGroup.add(rayLines);

  if (!isSoftwareGl) {
    renderer.compile(scene, camera);
  }

  let activeStage = Math.max(0, Math.min(EA_STAGES.length - 1, initialStage));
  const initOff = activeStage * EA_BLADE_COUNT * 3;
  curBladePos.set(targetBladePos.subarray(initOff, initOff + EA_BLADE_COUNT * 3));
  curBladeRot.set(targetBladeRot.subarray(initOff, initOff + EA_BLADE_COUNT * 3));
  curBladeScale.set(targetBladeScale.subarray(initOff, initOff + EA_BLADE_COUNT * 3));
  curTipCol.set(targetTipCol.subarray(initOff, initOff + EA_BLADE_COUNT * 3));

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

  const syncAssemblies = (dt: number, snap: boolean) => {
    const stageOff = activeStage * EA_BLADE_COUNT * 3;
    const dampRate = 6.2;

    // Update 4 beveled monolith piers
    const pCfg = pierTargets[activeStage];
    for (let i = 0; i < EA_PIER_COUNT; i++) {
      const p = piers[i];
      const baseAngle =
        activeStage === 1
          ? i < 2
            ? (i === 0 ? 0 : Math.PI) + (i % 2 === 0 ? 0.25 : -0.25)
            : (i === 2 ? 0.25 : Math.PI - 0.25)
          : (i / EA_PIER_COUNT) * Math.PI * 2 + Math.PI * 0.25;
      const tx = Math.cos(baseAngle) * pCfg.radius;
      const tz = Math.sin(baseAngle) * pCfg.radius;
      const ty = pCfg.y;
      const tryRot = -baseAngle;
      const trzRot = pCfg.tilt;

      if (snap || dt === 0 || reducedMotion) {
        p.px = tx;
        p.py = ty;
        p.pz = tz;
        p.ry = tryRot;
        p.rz = trzRot;
      } else {
        p.px = THREE.MathUtils.damp(p.px, tx, dampRate, dt);
        p.py = THREE.MathUtils.damp(p.py, ty, dampRate, dt);
        p.pz = THREE.MathUtils.damp(p.pz, tz, dampRate, dt);
        p.ry = THREE.MathUtils.damp(p.ry, tryRot, dampRate, dt);
        p.rz = THREE.MathUtils.damp(p.rz, trzRot, dampRate, dt);
      }
      p.group.position.set(p.px, p.py, p.pz);
      p.group.rotation.set(0, p.ry, p.rz);
    }

    // Update 4 articulated rectilinear gantry brackets
    const bCfg = bracketTargets[activeStage];
    for (let i = 0; i < EA_BRACKET_COUNT; i++) {
      const b = brackets[i];
      const bAngle =
        activeStage === 1
          ? i < 2
            ? i * Math.PI
            : Math.PI * 0.5 + (i === 2 ? -0.35 : 0.35)
          : (i / EA_BRACKET_COUNT) * Math.PI * 2 + Math.PI * 0.25;
      const tx = Math.cos(bAngle) * bCfg.radius;
      const tz = Math.sin(bAngle) * bCfg.radius;
      const ty = bCfg.y + (activeStage === 2 ? (i % 2 === 0 ? 0.16 : -0.16) : 0);
      const tryRot = -bAngle;
      const trzRot = bCfg.tilt;

      if (snap || dt === 0 || reducedMotion) {
        b.px = tx;
        b.py = ty;
        b.pz = tz;
        b.ry = tryRot;
        b.rz = trzRot;
        b.scale = bCfg.scale;
      } else {
        b.px = THREE.MathUtils.damp(b.px, tx, dampRate, dt);
        b.py = THREE.MathUtils.damp(b.py, ty, dampRate, dt);
        b.pz = THREE.MathUtils.damp(b.pz, tz, dampRate, dt);
        b.ry = THREE.MathUtils.damp(b.ry, tryRot, dampRate, dt);
        b.rz = THREE.MathUtils.damp(b.rz, trzRot, dampRate, dt);
        b.scale = THREE.MathUtils.damp(b.scale, bCfg.scale, dampRate, dt);
      }
      b.group.position.set(b.px, b.py, b.pz);
      b.group.rotation.set(0, b.ry, b.rz);
      b.group.scale.setScalar(b.scale);
    }

    // Update 24 architectural blades & crest tips + conduit rays
    for (let i = 0; i < EA_BLADE_COUNT; i++) {
      const k = i * 3;
      const tk = stageOff + k;

      if (snap || dt === 0 || reducedMotion) {
        curBladePos[k] = targetBladePos[tk];
        curBladePos[k + 1] = targetBladePos[tk + 1];
        curBladePos[k + 2] = targetBladePos[tk + 2];
        curBladeRot[k] = targetBladeRot[tk];
        curBladeRot[k + 1] = targetBladeRot[tk + 1];
        curBladeRot[k + 2] = targetBladeRot[tk + 2];
        curBladeScale[k] = targetBladeScale[tk];
        curBladeScale[k + 1] = targetBladeScale[tk + 1];
        curBladeScale[k + 2] = targetBladeScale[tk + 2];
        curTipCol[k] = targetTipCol[tk];
        curTipCol[k + 1] = targetTipCol[tk + 1];
        curTipCol[k + 2] = targetTipCol[tk + 2];
      } else {
        curBladePos[k] = THREE.MathUtils.damp(curBladePos[k], targetBladePos[tk], dampRate, dt);
        curBladePos[k + 1] = THREE.MathUtils.damp(curBladePos[k + 1], targetBladePos[tk + 1], dampRate, dt);
        curBladePos[k + 2] = THREE.MathUtils.damp(curBladePos[k + 2], targetBladePos[tk + 2], dampRate, dt);
        curBladeRot[k] = THREE.MathUtils.damp(curBladeRot[k], targetBladeRot[tk], dampRate, dt);
        curBladeRot[k + 1] = THREE.MathUtils.damp(curBladeRot[k + 1], targetBladeRot[tk + 1], dampRate, dt);
        curBladeRot[k + 2] = THREE.MathUtils.damp(curBladeRot[k + 2], targetBladeRot[tk + 2], dampRate, dt);
        curBladeScale[k] = THREE.MathUtils.damp(curBladeScale[k], targetBladeScale[tk], dampRate, dt);
        curBladeScale[k + 1] = THREE.MathUtils.damp(curBladeScale[k + 1], targetBladeScale[tk + 1], dampRate, dt);
        curBladeScale[k + 2] = THREE.MathUtils.damp(curBladeScale[k + 2], targetBladeScale[tk + 2], dampRate, dt);
        curTipCol[k] = THREE.MathUtils.damp(curTipCol[k], targetTipCol[tk], dampRate, dt);
        curTipCol[k + 1] = THREE.MathUtils.damp(curTipCol[k + 1], targetTipCol[tk + 1], dampRate, dt);
        curTipCol[k + 2] = THREE.MathUtils.damp(curTipCol[k + 2], targetTipCol[tk + 2], dampRate, dt);
      }

      const px = curBladePos[k];
      const py = curBladePos[k + 1];
      const pz = curBladePos[k + 2];
      const sx = curBladeScale[k];
      const sy = curBladeScale[k + 1];
      const sz = curBladeScale[k + 2];

      _eaPos.set(px, py, pz);
      _eaEuler.set(curBladeRot[k], curBladeRot[k + 1], curBladeRot[k + 2]);
      _eaQuat.setFromEuler(_eaEuler);
      _eaScale.set(sx, sy, sz);
      _eaMat.compose(_eaPos, _eaQuat, _eaScale);
      bladeMeshes.setMatrixAt(i, _eaMat);

      _eaScale.set(0, sy * 0.5 + 0.045, 0).applyQuaternion(_eaQuat);
      _eaPos.set(px + _eaScale.x, py + _eaScale.y, pz + _eaScale.z);
      _eaScale.set(1, 1, 1);
      _eaMat.compose(_eaPos, _eaQuat, _eaScale);
      bladeTips.setMatrixAt(i, _eaMat);
      _eaCol.setRGB(curTipCol[k], curTipCol[k + 1], curTipCol[k + 2]);
      bladeTips.setColorAt(i, _eaCol);

      const rk = i * 6;
      if (activeStage === 1) {
        rayPositions[rk] = 0;
        rayPositions[rk + 1] = py;
        rayPositions[rk + 2] = 0;
        rayPositions[rk + 3] = px;
        rayPositions[rk + 4] = py;
        rayPositions[rk + 5] = pz;
      } else if (activeStage === 3) {
        rayPositions[rk] = px;
        rayPositions[rk + 1] = py + sy * 0.5;
        rayPositions[rk + 2] = pz;
        rayPositions[rk + 3] = 0;
        rayPositions[rk + 4] = 0.54;
        rayPositions[rk + 5] = 0;
      } else {
        const nextIdx = (i + 1) % EA_BLADE_COUNT;
        const nk = nextIdx * 3;
        rayPositions[rk] = px;
        rayPositions[rk + 1] = py + sy * 0.5;
        rayPositions[rk + 2] = pz;
        rayPositions[rk + 3] = curBladePos[nk];
        rayPositions[rk + 4] = curBladePos[nk + 1] + curBladeScale[nk + 1] * 0.5;
        rayPositions[rk + 5] = curBladePos[nk + 2];
      }

      rayColors[rk] = curTipCol[k] * 0.55;
      rayColors[rk + 1] = curTipCol[k + 1] * 0.55;
      rayColors[rk + 2] = curTipCol[k + 2] * 0.55;
      rayColors[rk + 3] = curTipCol[k];
      rayColors[rk + 4] = curTipCol[k + 1];
      rayColors[rk + 5] = curTipCol[k + 2];
    }

    bladeMeshes.instanceMatrix.needsUpdate = true;
    bladeTips.instanceMatrix.needsUpdate = true;
    if (bladeTips.instanceColor) bladeTips.instanceColor.needsUpdate = true;
    rayPosAttr.needsUpdate = true;
    rayColAttr.needsUpdate = true;
  };

  const renderFrame = (dt: number, snap = false) => {
    if (disposed || contextLost) return;
    if (!reducedMotion && !snap) {
      elapsed += dt;
    }

    syncAssemblies(dt, snap || reducedMotion);

    const isScoring = activeStage === 2;
    const beamTargetR = isScoring ? 0.96 : 0.22;
    const beamTargetG = isScoring ? 0.62 : 0.74;
    const beamTargetB = isScoring ? 0.04 : 0.97;
    if (snap || dt === 0 || reducedMotion) {
      coreBeamMat.color.setRGB(beamTargetR, beamTargetG, beamTargetB);
      pierRailMat.color.setRGB(beamTargetR, beamTargetG, beamTargetB);
    } else {
      coreBeamMat.color.r = THREE.MathUtils.damp(coreBeamMat.color.r, beamTargetR, 5, dt);
      coreBeamMat.color.g = THREE.MathUtils.damp(coreBeamMat.color.g, beamTargetG, 5, dt);
      coreBeamMat.color.b = THREE.MathUtils.damp(coreBeamMat.color.b, beamTargetB, 5, dt);
      pierRailMat.color.copy(coreBeamMat.color);
    }

    if (!reducedMotion) {
      capPrismMesh.rotation.y = elapsed * 0.55;
      capPrismMesh.position.y = 1.62 + Math.sin(elapsed * 2.1) * 0.05;
      coreCollarMesh.rotation.y = Math.PI * 0.25 + elapsed * 0.12;
    }

    if (snap || dt === 0 || reducedMotion) {
      dragYaw = targetDragYaw;
      dragPitch = targetDragPitch;
    } else {
      dragYaw = THREE.MathUtils.damp(dragYaw, targetDragYaw, 7, dt);
      dragPitch = THREE.MathUtils.damp(dragPitch, targetDragPitch, 7, dt);
    }

    stageGroup.rotation.y = (reducedMotion ? 0 : elapsed * 0.075) + dragYaw + pointerX * 0.14;
    stageGroup.rotation.x = dragPitch + pointerY * 0.055;

    const camTargetX = pointerX * 0.38;
    const camTargetY = 2.15 - pointerY * 0.22;
    const camTargetZ = activeStage === 3 ? 8.75 : 9.5;
    if (snap || dt === 0 || reducedMotion) {
      camera.position.set(camTargetX, camTargetY, camTargetZ);
    } else {
      camera.position.x = THREE.MathUtils.damp(camera.position.x, camTargetX, 5.2, dt);
      camera.position.y = THREE.MathUtils.damp(camera.position.y, camTargetY, 5.2, dt);
      camera.position.z = THREE.MathUtils.damp(camera.position.z, camTargetZ, 5.2, dt);
    }
    camera.lookAt(0, -0.22, 0);

    renderer.render(scene, camera);
  };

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
      targetDragPitch = Math.max(-0.42, Math.min(0.42, targetDragPitch + dy * 0.006));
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
    setStage(nextIndex: number) {
      const bounded = Math.max(0, Math.min(EA_STAGES.length - 1, nextIndex));
      if (bounded === activeStage) return;
      activeStage = bounded;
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

      floorGridGeo.dispose();
      floorGridMat.dispose();
      plinthBaseGeo.dispose();
      plinthUpperGeo.dispose();
      plinthHubGeo.dispose();
      obsidianArchitecturalMat.dispose();
      brushedTitaniumMat.dispose();
      deckBarGeo.dispose();
      deckBarCyanMat.dispose();
      deckBarAmberMat.dispose();
      shroudGeo.dispose();
      spireGeo.dispose();
      coreCollarGeo.dispose();
      coreBeamGeo.dispose();
      coreBeamMat.dispose();
      capPrismGeo.dispose();
      pierGeo.dispose();
      pierSpineGeo.dispose();
      pierRailGeo.dispose();
      pierRailMat.dispose();
      bracketVertGeo.dispose();
      bracketHorizGeo.dispose();
      bracketAccentGeo.dispose();
      bracketAmberMat.dispose();
      bladeBodyGeo.dispose();
      bladeBodyMat.dispose();
      bladeMeshes.dispose();
      bladeTipGeo.dispose();
      bladeTipMat.dispose();
      bladeTips.dispose();
      rayGeo.dispose();
      rayMat.dispose();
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
  onStartScan: () => void;
}

function EvidenceArchitectureStage({
  onOpenWalkthrough,
  onStartScan,
}: EvidenceArchitectureStageProps) {
  const [activeIdx, setActiveIdx] = useState<number>(0);
  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);
  const mountRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<{ setStage: (idx: number) => void; dispose: () => void } | null>(null);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const disposal = useThreeDisposal();

  useEffect(() => {
    const mountEl = mountRef.current;
    if (!mountEl) return;

    const handle = createEvidenceArchitectureScene(mountEl, 0);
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
    sceneRef.current?.setStage(activeIdx);
  }, [activeIdx]);

  const handleStageKeyDown = useCallback(
    (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
      let nextIdx: number | null = null;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % EA_STAGES.length;
      else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + EA_STAGES.length) % EA_STAGES.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = EA_STAGES.length - 1;
      if (nextIdx === null) return;
      e.preventDefault();
      setActiveIdx(nextIdx);
      tabRefs.current[nextIdx]?.focus();
    },
    []
  );

  const stage = EA_STAGES[activeIdx];
  const gliderStyle = { '--arch-idx': activeIdx } as CSSProperties;

  return (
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
                onClick={() => setActiveIdx(idx)}
                onMouseEnter={() => setActiveIdx(idx)}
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

        <div className="ea-hud-overlay">
          <div className="ea-hud-bl" key={stage.index}>
            <span className="ea-stage-index" style={{ color: stage.accentHex }}>
              {stage.index} / 04
            </span>
            <h3 className="ea-stage-title">{stage.title}</h3>
            <div className="ea-stage-tags" aria-label="Stage pipeline telemetry">
              {stage.tags.map((tag, i) => (
                <span key={tag} className="ea-stage-tag">
                  {i > 0 && (
                    <span className="ea-tag-sep" aria-hidden="true">
                      /
                    </span>
                  )}
                  {tag}
                </span>
              ))}
            </div>
          </div>

          <div className="ea-hud-br">
            <button
              type="button"
              className="studio-btn-obsidian"
              onClick={onOpenWalkthrough}
            >
              <span>Open Full Walkthrough</span>
              <ArrowUpRight size={14} className="studio-btn-icon" aria-hidden="true" />
            </button>
            <button
              type="button"
              className="studio-btn-primary"
              onClick={onStartScan}
            >
              <span>Scan Domain</span>
              <ArrowRight size={14} className="studio-btn-icon" aria-hidden="true" />
            </button>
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
  const [portalEl, setPortalEl] = useState<HTMLDivElement | null>(null);
  const [scanState, setScanState] = useState<PreviewScanState>({ phase: 'idle' });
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
  const constellationDisposal = useThreeDisposal();

  const clearScanTimers = useCallback(() => {
    for (const id of timersRef.current) {
      window.clearTimeout(id);
    }
    timersRef.current = [];
    abortRef.current?.abort();
    abortRef.current = null;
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

      const results = generatePreviewScanResults(
        pending.targetDomain,
        pending.passVal,
        pending.onlineVal,
        pending.inspectVal
      );
      const primaryDomain = results.findings[0]?.domain ?? '';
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
          if (scanRunIdRef.current !== runId) return;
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
    };

    syncHostClasses(true);
    setInspectedNode(null);
    setGraphUnavailable(false);
    setScanState({
      phase: 'scanning',
      brand: targetDomain,
      progressPct: 26,
      activeStepIdx: 0,
      stepLabel: `01 PERMUTATIONS · Synthesizing vectors for ${targetDomain}`,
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
        pendingLaunchRef.current.fallbackNote =
          res.status === 401 || res.status === 403
            ? 'UNAUTHENTICATED SESSION · SIMULATED TELEMETRY'
            : `API HTTP ${res.status} · SIMULATED TELEMETRY`;
      })
      .catch(() => {
        if (scanRunIdRef.current !== myRun || !pendingLaunchRef.current) return;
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

    const doneId = window.setTimeout(() => {
      finalizeScanToResults(myRun, false);
    }, 1220);
    timersRef.current.push(doneId);
  }, [clearScanTimers, finalizeScanToResults, syncHostClasses]);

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
    if (scanState.phase !== 'results' || !selectedDomain) return null;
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

  useEffect(() => {
    if (scanState.phase !== 'results') return;
    constellationRef.current?.setSelectedDomain(selectedDomain || null);
  }, [scanState.phase, selectedDomain]);

  useEffect(() => {
    if (!inspectedNode) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setInspectedNode(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [inspectedNode]);

  const outerPopupTelemetry = useMemo(() => {
    if (scanState.phase !== 'results' || !inspectedNode) return null;
    const findings = scanState.results.findings;
    if (findings.length === 0) return null;

    if (inspectedNode.kind === 'root') {
      const top = findings[0];
      const facts = top.facts;
      const mxCount = facts?.mx_records?.length ?? 0;
      const pivotLinks = inspectedNode.connectedPivots.slice(0, 3).map((p) => ({
        id: p.id,
        label: p.label,
      }));
      return {
        key: inspectedNode.id,
        title: scanState.brand,
        score: top.score,
        tier: top.tier,
        metaLine: `${findings.length} lookalike candidates · ${scanState.results.clusters.length} shared cluster`,
        signals: top.signals.slice(0, 3),
        ip: facts?.a_records?.[0]
          ? `${facts.a_records[0]}${facts.country ? ` · ${facts.country}` : ''}`
          : 'NXDOMAIN',
        asn: facts?.asn
          ? `${facts.asn}${facts.asn_org ? ` · ${facts.asn_org}` : ''}`
          : 'Unregistered',
        tlsMx: `${facts?.tls_issuer ?? 'None'} · ${mxCount > 0 ? `MX (${mxCount})` : 'No MX'}`,
        related: pivotLinks,
      };
    }

    if (inspectedNode.pivot) {
      const pivot = inspectedNode.pivot;
      const linkedFindings = findings
        .filter((f) => pivot.connectedDomains.includes(f.domain))
        .sort((a, b) => b.score - a.score);
      const primary = linkedFindings[0] ?? findings[0];
      const facts = primary?.facts;
      const mxCount = facts?.mx_records?.length ?? 0;

      return {
        key: inspectedNode.id,
        title: pivot.label,
        score: primary?.score ?? 50,
        tier: primary?.tier ?? ('WATCH' as Tier),
        metaLine: `${pivot.sublabel} · ${pivot.connectedDomains.length} linked domain${pivot.connectedDomains.length === 1 ? '' : 's'}`,
        signals: primary?.signals.slice(0, 3) ?? [],
        ip: pivot.kind === 'ip' ? pivot.label : facts?.a_records?.[0] ?? 'NXDOMAIN',
        asn:
          pivot.kind === 'asn'
            ? `${pivot.label} · ${pivot.sublabel}`
            : facts?.asn
              ? `${facts.asn}${facts.asn_org ? ` · ${facts.asn_org}` : ''}`
              : 'Unregistered',
        tlsMx: `${facts?.tls_issuer ?? 'None'} · ${mxCount > 0 ? `MX (${mxCount})` : 'No MX'}`,
        related: pivot.connectedDomains.slice(0, 3).map((d) => ({ id: d, label: d })),
      };
    }

    const finding =
      findings.find((f) => f.domain === inspectedNode.domain) ?? activeFinding ?? findings[0];
    const facts = finding.facts;
    const mxCount = facts?.mx_records?.length ?? 0;
    const ageLabel =
      typeof facts?.created_days_ago === 'number' ? ` · ${facts.created_days_ago}d old` : '';

    return {
      key: finding.domain,
      title: finding.domain,
      score: finding.score,
      tier: finding.tier,
      metaLine: `${finding.mutation_type} · ${finding.similarity_pct}% match${ageLabel}`,
      signals: finding.signals.slice(0, 3),
      ip: facts?.a_records?.[0]
        ? `${facts.a_records[0]}${facts.country ? ` · ${facts.country}` : ''}`
        : 'NXDOMAIN',
      asn: facts?.asn
        ? `${facts.asn}${facts.asn_org ? ` · ${facts.asn_org}` : ''}`
        : 'Unregistered',
      tlsMx: `${facts?.tls_issuer ?? 'None'} · ${mxCount > 0 ? `MX (${mxCount})` : 'No MX'}`,
      related: inspectedNode.connectedPivots.slice(0, 3).map((p) => ({
        id: p.id,
        label: p.label,
      })),
    };
  }, [scanState, inspectedNode, activeFinding]);

  const previewNode =
    isPortalActive && portalEl
      ? createPortal(
          <div className={`scanner-spider-shell${outerPopupTelemetry ? ' has-outer-popups' : ''}`}>
            {/* Outer Left Flank Telemetry Popup: Domain, Score/Tier & Concise Signals */}
            {outerPopupTelemetry && (
              <aside
                className="scanner-outer-popup scanner-outer-popup-left"
                data-tier={outerPopupTelemetry.tier}
                aria-label="Selected node risk and signals"
              >
                <div key={outerPopupTelemetry.key} className="scanner-outer-popup-body">
                  <div className="scanner-outer-header">
                    <div className="scanner-outer-popup-top">
                      <h3 className="scanner-outer-title">{outerPopupTelemetry.title}</h3>
                      <button
                        type="button"
                        className="scanner-outer-close"
                        aria-label="Close telemetry popup"
                        onClick={() => setInspectedNode(null)}
                      >
                        <X size={14} aria-hidden="true" />
                      </button>
                    </div>
                    <div className="scanner-outer-risk-line" data-tier={outerPopupTelemetry.tier}>
                      <span className="scanner-outer-score">{outerPopupTelemetry.score}</span>
                      <span aria-hidden="true">·</span>
                      <span className="scanner-outer-tier">{outerPopupTelemetry.tier}</span>
                    </div>
                    <div className="scanner-outer-meta-line">{outerPopupTelemetry.metaLine}</div>
                  </div>

                  {outerPopupTelemetry.signals.length > 0 && (
                    <ul className="scanner-outer-signals">
                      {outerPopupTelemetry.signals.map((sig) => (
                        <li key={sig.key} className="scanner-outer-signal-row">
                          <span className="scanner-outer-signal-label">{sig.label}</span>
                          <strong
                            className="scanner-outer-signal-pts"
                            data-tier={outerPopupTelemetry.tier}
                          >
                            +{sig.points}
                          </strong>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </aside>
            )}

            {/* Central OSINT Spider Map Stage */}
            <div
              className={`scanner-constellation-stage${
                scanState.phase === 'scanning' ? ' is-scanning' : ' is-results'
              }`}
              role="region"
              aria-label="Interactive OSINT spider map and domain telemetry"
            >
              {/* Full-Stage Clean Obsidian OSINT Spider Map Canvas */}
              <div
                ref={graphMountRef}
                className={`scanner-constellation-canvas${graphUnavailable ? ' is-hidden' : ''}`}
                aria-hidden={graphUnavailable}
              />

              {graphUnavailable && (
                <div className="scanner-stage-fallback" aria-hidden="true">
                  <span className="hiw-fallback-index">{scanState.brand}</span>
                  <span className="hiw-fallback-label">Select a node to inspect</span>
                </div>
              )}

              {/* Minimal Borderless Corner HUD Overlays Inside Spider Stage */}
              <div className="scanner-hud-overlay">
                {/* Top-Left: Root domain title only */}
                <div className="scanner-hud-tl">
                  <h2 className="scanner-hud-target">{scanState.brand}</h2>
                </div>

                {/* Top-Right: Skip (during scan) or Reset Layout (in results) + New Scan */}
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
                      <button
                        type="button"
                        className="scanner-stage-ctrl-btn"
                        onClick={() => constellationRef.current?.resetLayout()}
                      >
                        <Compass size={13} aria-hidden="true" />
                        <span>Reset Layout</span>
                      </button>
                    )}
                    <button
                      type="button"
                      className="studio-btn-obsidian"
                      onClick={resetPreviewScan}
                    >
                      <RotateCcw size={13} aria-hidden="true" />
                      <span>New Scan</span>
                    </button>
                  </div>
                </div>

                {/* Bottom-Left: Staged scan telemetry progression ONLY during active scan (JetBrains Mono steps) */}
                {scanState.phase === 'scanning' && (
                  <div className="scanner-hud-bl">
                    <div className="scanner-kinetic-hud" aria-live="polite">
                      <div className="scanner-orbital-meter">
                        <svg
                          className="scanner-orbital-svg"
                          viewBox="0 0 64 64"
                          width="52"
                          height="52"
                          aria-hidden="true"
                        >
                          <circle
                            cx="32"
                            cy="32"
                            r="26"
                            fill="none"
                            stroke="rgba(56, 189, 248, 0.16)"
                            strokeWidth="2"
                          />
                          <circle
                            cx="32"
                            cy="32"
                            r="26"
                            fill="none"
                            stroke="#38bdf8"
                            strokeWidth="2.5"
                            strokeLinecap="round"
                            strokeDasharray={163.36}
                            strokeDashoffset={163.36 * (1 - scanState.progressPct / 100)}
                            transform="rotate(-90 32 32)"
                          />
                        </svg>
                        <span className="scanner-orbital-pct">{scanState.progressPct}%</span>
                      </div>
                      <div className="scanner-kinetic-stages">
                        <div className="scanner-kinetic-step-label">{scanState.stepLabel}</div>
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
                  </div>
                )}
              </div>
            </div>

            {/* Outer Right Flank Telemetry Popup: IP, ASN, TLS / MX & Related Pivots */}
            {outerPopupTelemetry && (
              <aside
                className="scanner-outer-popup scanner-outer-popup-right"
                data-tier={outerPopupTelemetry.tier}
                aria-label="Selected node infrastructure and pivots"
              >
                <div key={outerPopupTelemetry.key} className="scanner-outer-popup-body">
                  <dl className="scanner-outer-infra-list">
                    <div className="scanner-outer-infra-row">
                      <dt>IP</dt>
                      <dd>{outerPopupTelemetry.ip}</dd>
                    </div>
                    <div className="scanner-outer-infra-row">
                      <dt>ASN</dt>
                      <dd>{outerPopupTelemetry.asn}</dd>
                    </div>
                    <div className="scanner-outer-infra-row">
                      <dt>TLS / MX</dt>
                      <dd>{outerPopupTelemetry.tlsMx}</dd>
                    </div>
                    {outerPopupTelemetry.related.length > 0 && (
                      <div className="scanner-outer-infra-row">
                        <dt>Pivots</dt>
                        <dd className="scanner-outer-pivots">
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
                        </dd>
                      </div>
                    )}
                  </dl>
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
      {/* Chapter 04 — Evidence Architecture: Direct Obsidian Architectural 3D Stage */}
      <section
        id="overview"
        className="proteus-band proteus-band-charcoal"
        aria-label="Evidence Architecture"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <div className="proteus-head-direct">
                <h2 className="proteus-section-title">Evidence Architecture</h2>
                <p className="proteus-section-sub">
                  Four deterministic phases from permutation synthesis to registrar takedown.
                </p>
              </div>
              <button
                type="button"
                className="studio-btn-obsidian"
                onClick={onOpenHowItWorks}
              >
                <span>Open 3D Walkthrough</span>
                <ArrowUpRight size={15} className="studio-btn-icon" aria-hidden="true" />
              </button>
            </div>
          </Reveal>

          <Reveal delayMs={60}>
            <EvidenceArchitectureStage
              onOpenWalkthrough={onOpenHowItWorks}
              onStartScan={onSelectScanner}
            />
          </Reveal>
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
