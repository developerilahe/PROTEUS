import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { ArrowRight, ArrowUpRight, RotateCcw } from 'lucide-react';
import { apiFetch } from '../api/client.ts';
import { buildScanRequest } from '../api/normalize.ts';
import { navigate } from '../app/router.tsx';
import { DEMO_EXAMPLE_SCAN } from '../data/demoExampleScan.ts';
import type { FindingDto, ScanResultsDto, Tier } from '../types/proteus-api.ts';
import { HowItWorksShowcase3D } from './HowItWorksShowcase3D.tsx';
import { Reveal } from './Reveal.tsx';

interface ProteusLandingSectionsProps {
  onSelectScanner: () => void;
  onOpenHowItWorks: () => void;
}

type PreviewFilterTier = 'ALL' | Tier;

type PreviewScanState =
  | { phase: 'idle' }
  | {
      phase: 'scanning';
      brand: string;
      progressPct: number;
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
    geo: [],
    clusters: [],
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
  detail: string;
}

const CAPABILITIES: CapabilityItem[] = [
  {
    num: '01',
    title: 'Lookalike & Impersonation Discovery',
    summary: 'Homoglyphs · Typosquats · Bit-flips · TLD swaps',
    scope: '17 Vectors',
    detail:
      'Deterministic permutation synthesis across Punycode IDN homoglyphs, keyboard adjacency omissions, brand-token appends, and bit-flip variants.',
  },
  {
    num: '02',
    title: 'Evidence-Backed Scoring',
    summary: 'DNS A/AAAA · RDAP Age · MX · TLS Leaf',
    scope: 'Signal Weights',
    detail:
      'Every candidate is weighted against live DNS resolution, registration freshness, active SMTP mail routing, and SAN leaf certificate overlap.',
  },
  {
    num: '03',
    title: 'Change Detection Between Scans',
    summary: 'IP pivots · Nameserver shifts · Cert renewals',
    scope: 'State Delta',
    detail:
      'Continuous snapshot diffs surface hosting ASN migrations, nameserver delegation changes, and newly issued TLS certificates across re-scans.',
  },
  {
    num: '04',
    title: 'Evidence Dossier & Takedown',
    summary: 'Registrar attribution · ASN clusters · JSON / STIX',
    scope: 'SIEM & Export',
    detail:
      'Verified registrar abuse contacts, shared infrastructure clusters, and signed STIX 2.1 or JSON evidence packages ready for takedown or SIEM.',
  },
];

const EDITION_TIERS: EditionTier[] = [
  {
    id: 'growth',
    index: '01',
    name: 'Brand Watch',
    scopeTag: '1 DOMAIN · DAILY PULSE',
    ctaLabel: 'Try Scanner',
  },
  {
    id: 'enterprise',
    index: '02',
    name: 'Security Team',
    scopeTag: '10 DOMAINS · LIVE DNS + DOSSIER',
    ctaLabel: 'Try Scanner',
    featured: true,
  },
  {
    id: 'consortium',
    index: '03',
    name: 'Organization Workspace',
    scopeTag: 'UNLIMITED · SSO + API + SIEM',
    ctaLabel: 'Open Walkthrough',
  },
];

export function ProteusLandingSections({
  onSelectScanner,
  onOpenHowItWorks,
}: ProteusLandingSectionsProps) {
  const [activeCapIdx, setActiveCapIdx] = useState<number>(0);
  const [portalEl, setPortalEl] = useState<HTMLDivElement | null>(null);
  const [scanState, setScanState] = useState<PreviewScanState>({ phase: 'idle' });
  const [tierFilter, setTierFilter] = useState<PreviewFilterTier>('ALL');
  const [selectedDomain, setSelectedDomain] = useState<string>('');

  const scanRunIdRef = useRef<number>(0);
  const phaseRef = useRef<PreviewScanState['phase']>('idle');
  phaseRef.current = scanState.phase;
  const timersRef = useRef<number[]>([]);
  const abortRef = useRef<AbortController | null>(null);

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

  const resetPreviewScan = useCallback(() => {
    scanRunIdRef.current += 1;
    clearScanTimers();
    syncHostClasses(false);
    setScanState({ phase: 'idle' });
    setTierFilter('ALL');
    setSelectedDomain('');
    window.requestAnimationFrame(() => {
      const btn = document.querySelector<HTMLButtonElement>('#proteus-workbench #scan-btn');
      if (btn) {
        btn.disabled = false;
        btn.removeAttribute('disabled');
      }
      document.querySelector<HTMLInputElement>('#proteus-workbench #brand-input')?.focus();
    });
  }, [clearScanTimers, syncHostClasses]);

  const startScannerLaunch = useCallback(async () => {
    if (phaseRef.current === 'scanning') return;
    const wb = document.querySelector<HTMLElement>('#proteus-workbench');
    if (!wb || !wb.classList.contains('is-launch')) return;

    const inputEl = wb.querySelector<HTMLInputElement>('#brand-input');
    const rangeEl = wb.querySelector<HTMLInputElement>('#pass-range');
    const onlineEl = wb.querySelector<HTMLInputElement>('#opt-online');
    const inspectEl = wb.querySelector<HTMLInputElement>('#opt-inspect');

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
    syncHostClasses(true);
    setScanState({
      phase: 'scanning',
      brand: targetDomain,
      progressPct: 16,
      stepLabel: `Probing telemetry pipeline for ${targetDomain}...`,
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
    const timeoutId = window.setTimeout(() => controller.abort(), 2600);
    timersRef.current.push(timeoutId);

    let fallbackNote = 'Preview telemetry active · Local simulated dossier';
    try {
      const res = await apiFetch('/api/scan', {
        method: 'POST',
        headers,
        credentials: 'include',
        signal: controller.signal,
        body: JSON.stringify(buildScanRequest(targetDomain, passVal, onlineVal, inspectVal)),
      });
      window.clearTimeout(timeoutId);
      if (scanRunIdRef.current !== myRun) return;

      if (res.ok) {
        const data = (await res.json()) as { scan_id?: string };
        if (data && typeof data.scan_id === 'string' && data.scan_id.trim()) {
          syncHostClasses(false);
          setScanState({ phase: 'idle' });
          navigate(`/scan/${encodeURIComponent(data.scan_id.trim())}`);
          return;
        }
      }

      if (res.status === 401 || res.status === 403) {
        fallbackNote = 'Preview mode (unauthenticated session) · Simulated telemetry';
      } else {
        fallbackNote = `Backend API returned HTTP ${res.status} · Simulated telemetry fallback`;
      }
    } catch {
      if (scanRunIdRef.current !== myRun) return;
      fallbackNote = 'Backend unreachable in preview/offline mode · Simulated telemetry fallback';
    }

    const stages: Array<{ delay: number; pct: number; label: string }> = [
      { delay: 120, pct: 44, label: 'Synthesizing 17 lookalike permutation vectors...' },
      { delay: 280, pct: 76, label: 'Correlating simulated DNS, ASN, RDAP & TLS records...' },
      { delay: 440, pct: 96, label: 'Finalizing risk tiers & evidence dossier...' },
    ];

    for (const stage of stages) {
      const tId = window.setTimeout(() => {
        if (scanRunIdRef.current !== myRun) return;
        setScanState({
          phase: 'scanning',
          brand: targetDomain,
          progressPct: stage.pct,
          stepLabel: stage.label,
        });
      }, stage.delay);
      timersRef.current.push(tId);
    }

    const doneId = window.setTimeout(() => {
      if (scanRunIdRef.current !== myRun) return;
      const results = generatePreviewScanResults(targetDomain, passVal, onlineVal, inspectVal);
      setTierFilter('ALL');
      setSelectedDomain(results.findings[0]?.domain ?? '');
      setScanState({
        phase: 'results',
        brand: targetDomain,
        results,
        fallbackNote,
      });
    }, 620);
    timersRef.current.push(doneId);
  }, [clearScanTimers, syncHostClasses]);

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
      void startScannerLaunch();
    };

    const onSubmitCapture = (e: SubmitEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target?.closest('form.wb-launch-card')) return;
      e.preventDefault();
      e.stopPropagation();
      void startScannerLaunch();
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

  const filteredFindings = useMemo(() => {
    if (scanState.phase !== 'results') return [];
    if (tierFilter === 'ALL') return scanState.results.findings;
    return scanState.results.findings.filter((f) => f.tier === tierFilter);
  }, [scanState, tierFilter]);

  const activeFinding = useMemo(() => {
    if (scanState.phase !== 'results') return null;
    return (
      filteredFindings.find((f) => f.domain === selectedDomain) ??
      filteredFindings[0] ??
      scanState.results.findings[0] ??
      null
    );
  }, [filteredFindings, scanState, selectedDomain]);

  const previewNode =
    portalEl && scanState.phase !== 'idle'
      ? createPortal(
          <div className="scanner-preview-shell" role="region" aria-label="Domain scan telemetry">
            {scanState.phase === 'scanning' ? (
              <div className="scanner-preview-progress-wrap" aria-live="polite">
                <span className="scanner-preview-kicker">SCAN ACTIVE</span>
                <h2 className="scanner-preview-target">{scanState.brand}</h2>
                <div
                  className="scanner-preview-track"
                  role="progressbar"
                  aria-valuenow={scanState.progressPct}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div
                    className="scanner-preview-fill"
                    style={{ transform: `scaleX(${scanState.progressPct / 100})` }}
                  />
                </div>
                <div className="scanner-preview-step-row">
                  <span>{scanState.stepLabel}</span>
                  <strong>{scanState.progressPct}%</strong>
                </div>
              </div>
            ) : (
              <div>
                <div className="scanner-preview-head">
                  <div className="scanner-preview-meta">
                    <span className="scanner-preview-badge">
                      PREVIEW / SIMULATED TELEMETRY · OFFLINE FALLBACK
                    </span>
                    <h2 className="scanner-preview-domain-title">{scanState.brand}</h2>
                    <p className="scanner-preview-sub">
                      {scanState.fallbackNote} · {scanState.results.findings.length} lookalike
                      candidates evaluated (Pass {scanState.results.scan_pass})
                    </p>
                  </div>

                  <div className="scanner-preview-actions">
                    <div className="scanner-preview-tiers" aria-label="Risk tier totals">
                      {(['CRITICAL', 'HIGH', 'WATCH', 'LOW'] as Tier[]).map((tier) => (
                        <span key={tier} className="scanner-preview-tier-stat" data-tier={tier}>
                          <strong>{scanState.results.tiers[tier] ?? 0}</strong>
                          {tier}
                        </span>
                      ))}
                    </div>
                    <button
                      type="button"
                      className="studio-btn-primary"
                      onClick={resetPreviewScan}
                    >
                      <RotateCcw size={14} aria-hidden="true" />
                      <span>New Scan</span>
                    </button>
                  </div>
                </div>

                <div className="scanner-preview-tabs">
                  <div
                    className="scanner-preview-filter-row"
                    role="tablist"
                    aria-label="Filter simulated findings by tier"
                  >
                    {(['ALL', 'CRITICAL', 'HIGH', 'WATCH', 'LOW'] as PreviewFilterTier[]).map(
                      (tier) => (
                        <button
                          key={tier}
                          type="button"
                          role="tab"
                          aria-selected={tierFilter === tier}
                          className={`scanner-preview-tab${tierFilter === tier ? ' is-active' : ''}`}
                          onClick={() => {
                            setTierFilter(tier);
                            const nextMatch =
                              tier === 'ALL'
                                ? scanState.results.findings[0]
                                : scanState.results.findings.find((f) => f.tier === tier);
                            if (nextMatch) setSelectedDomain(nextMatch.domain);
                          }}
                        >
                          {tier === 'ALL' ? 'All Findings' : tier}
                        </button>
                      )
                    )}
                  </div>
                </div>

                <div className="scanner-preview-grid">
                  <div className="scanner-preview-list" role="list" aria-label="Discovered domains">
                    {filteredFindings.map((item) => {
                      const isActive = activeFinding?.domain === item.domain;
                      return (
                        <button
                          key={item.domain}
                          type="button"
                          className={`scanner-preview-item${isActive ? ' is-active' : ''}`}
                          onClick={() => setSelectedDomain(item.domain)}
                        >
                          <span>
                            <span className="scanner-preview-item-domain">{item.domain}</span>
                            <span className="scanner-preview-item-tech">
                              {item.mutation_type} · {item.similarity_pct}% match
                            </span>
                          </span>
                          <span className="scanner-preview-item-score" data-tier={item.tier}>
                            {item.score}
                          </span>
                        </button>
                      );
                    })}
                  </div>

                  {activeFinding && (
                    <div className="scanner-preview-dossier">
                      <div className="scanner-preview-dossier-head">
                        <div>
                          <span className="scanner-preview-kicker">
                            {activeFinding.tier} · {activeFinding.mutation_type}
                          </span>
                          <h3 className="scanner-preview-dossier-domain">
                            {activeFinding.domain}
                          </h3>
                        </div>
                        <span
                          className="scanner-preview-item-score"
                          data-tier={activeFinding.tier}
                        >
                          {activeFinding.score} / 100
                        </span>
                      </div>

                      <div className="scanner-preview-dossier-facts">
                        <div>
                          <span className="scanner-preview-fact-k">Hosting / IP</span>
                          <span className="scanner-preview-fact-v">
                            {activeFinding.facts?.a_records?.[0] ?? 'NXDOMAIN / Unresolved'}
                          </span>
                        </div>
                        <div>
                          <span className="scanner-preview-fact-k">ASN / Registrar</span>
                          <span className="scanner-preview-fact-v">
                            {activeFinding.facts?.asn
                              ? `${activeFinding.facts.asn} · ${activeFinding.facts.asn_org ?? ''}`
                              : 'Unregistered / Available'}
                          </span>
                        </div>
                        <div>
                          <span className="scanner-preview-fact-k">TLS Leaf Issuer</span>
                          <span className="scanner-preview-fact-v">
                            {activeFinding.facts?.tls_issuer ?? 'No certificate observed'}
                          </span>
                        </div>
                      </div>

                      <div className="scanner-preview-signals">
                        <span className="scanner-preview-fact-k">Scoring Signals</span>
                        {activeFinding.signals.map((sig) => (
                          <div key={sig.key} className="scanner-preview-signal-row">
                            <span>{sig.label}</span>
                            <strong>+{sig.points}</strong>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>,
          portalEl
        )
      : null;

  return (
    <div className="proteus-landing-flow">
      {previewNode}
      {/* Chapter 04 — Evidence Architecture: 3D GLTFLoader Pipeline Stage */}
      <section
        id="overview"
        className="proteus-band proteus-band-charcoal"
        aria-label="Evidence Architecture"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <h2 className="proteus-section-title">Evidence Architecture</h2>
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
            <HowItWorksShowcase3D
              embedded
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
              <div className="proteus-cap-head-copy">
                <span className="proteus-cap-kicker">CORE ENGINE</span>
                <h2 className="proteus-section-title">Platform Capabilities</h2>
              </div>
              <button
                type="button"
                className="studio-btn-primary"
                onClick={onSelectScanner}
              >
                <span>Test a domain</span>
                <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
              </button>
            </div>
          </Reveal>

          <div className="proteus-cap-list" role="list">
            {CAPABILITIES.map((cap, idx) => {
              const isActive = idx === activeCapIdx;
              return (
                <Reveal key={cap.num} delayMs={idx * 55} direction="up">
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
                      {isActive && <p className="proteus-cap-detail">{cap.detail}</p>}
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

      {/* Chapter 06 — Editions & Access: Clean Minimalist Index with Architectural Scope Tags */}
      <section
        id="pricing"
        className="proteus-band proteus-band-charcoal"
        aria-label="Editions and Workspace Access"
      >
        <div className="proteus-band-inner">
          <Reveal>
            <div className="proteus-section-head">
              <div className="proteus-cap-head-copy">
                <span className="proteus-cap-kicker">DEPLOYMENT TIERS</span>
                <h2 className="proteus-section-title">Editions &amp; Access</h2>
              </div>
            </div>
          </Reveal>

          <div className="proteus-license-list">
            {EDITION_TIERS.map((tier, idx) => (
              <Reveal key={tier.id} delayMs={idx * 70}>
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
