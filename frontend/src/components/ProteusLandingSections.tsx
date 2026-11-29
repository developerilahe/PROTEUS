import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  Compass,
  Copy,
  RotateCcw,
  X,
} from 'lucide-react';
import { Link } from '../app/router.tsx';
import { useThreeDisposal } from '../hooks/useThreeDisposal.ts';
import type {
  ParsedDomain,
  PermutationCandidate,
  PermutationFamily,
  PermutationResult,
} from '../lib/permutations.ts';
import {
  createDomainConstellationScene,
  type DomainConstellationHandle,
  type DomainConstellationNodeInput,
  type DomainInspectSelectionInfo,
} from '../proteus/domainConstellationScene.ts';
import type { ScanProgressDto } from '../types/proteus-api.ts';
import { Reveal } from './Reveal.tsx';

export type ScannerPreviewSession =
  | { mode: 'idle' }
  | {
      mode: 'live-starting';
      domain: ParsedDomain;
      progress: ScanProgressDto;
    }
  | {
      mode: 'preview';
      result: PermutationResult;
      provenanceReason: string;
    };

export interface ScannerPreviewStageProps {
  session: ScannerPreviewSession;
  onResetScan: () => void;
}

interface EvidenceArchitectureSectionProps {
  onOpenHowItWorks: () => void;
}

interface EvidenceProofSectionProps {
  onInvestigateDomain: () => void;
}

interface ProteusClosingSectionProps {
  onSelectScanner: () => void;
  onOpenHowItWorks: () => void;
}

interface PipelineTransformOutput {
  label: string;
  value: string;
  tag: string;
  accent?: 'cyan' | 'amber' | 'neutral';
}

interface PipelineStageSpec {
  index: string;
  key: 'generation' | 'resolution' | 'correlation' | 'assessment';
  navLabel: string;
  title: string;
  summary: string;
  inputLabel: string;
  inputValue: string;
  inputDetail: string;
  outputs: readonly PipelineTransformOutput[];
}

const PIPELINE_STAGES: readonly PipelineStageSpec[] = [
  {
    index: '01',
    key: 'generation',
    navLabel: 'Candidate Generation',
    title: '01 Candidate Generation',
    summary:
      'Decompose the target domain into confusable homoglyphs, keyboard typosquats, bit-flips, and TLD swaps.',
    inputLabel: 'TARGET DOMAIN INPUT',
    inputValue: 'example.com',
    inputDetail: 'Normalized label · ASCII + UTS #46 IDN Unicode mapping',
    outputs: [
      {
        label: 'Homoglyph (l -> 1)',
        value: 'examp1e.com',
        tag: 'CONFUSABLE',
        accent: 'cyan',
      },
      {
        label: 'Visual digraph (m -> rn)',
        value: 'exarnple.com',
        tag: 'DIGRAPH',
        accent: 'cyan',
      },
      {
        label: 'Cyrillic homograph (e -> е)',
        value: 'еxample.com (xn--xample-e1a.com)',
        tag: 'IDN',
        accent: 'cyan',
      },
      {
        label: 'TLD & bit-flip variants',
        value: 'example.co · exampme.com',
        tag: 'LEXICAL',
        accent: 'neutral',
      },
    ],
  },
  {
    index: '02',
    key: 'resolution',
    navLabel: 'Public-Record Resolution',
    title: '02 Public-Record Resolution',
    summary:
      'Query live DNS A/AAAA/MX/NS records, RDAP registration timestamps, and TLS leaf certificates.',
    inputLabel: 'CANDIDATE TO VERIFY',
    inputValue: 'examp1e.com',
    inputDetail: 'Authenticated protocol probes · zero synthetic substitution',
    outputs: [
      {
        label: 'DNS A / MX',
        value: '185.199.108.153 · MX mail.examp1e.com',
        tag: 'DNS LIVE',
        accent: 'cyan',
      },
      {
        label: 'RDAP creation age',
        value: 'Registered 4 days ago · Namecheap',
        tag: 'AGE <30D',
        accent: 'amber',
      },
      {
        label: 'TLS certificate leaf',
        value: "Let's Encrypt E5 · SAN examp1e.com",
        tag: 'TLS ACTIVE',
        accent: 'cyan',
      },
      {
        label: 'DMARC posture',
        value: 'SPF permissive · no DMARC reject policy',
        tag: 'MAIL RISK',
        accent: 'amber',
      },
    ],
  },
  {
    index: '03',
    key: 'correlation',
    navLabel: 'Infrastructure Correlation',
    title: '03 Infrastructure Correlation',
    summary:
      'Pivot across IPv4/IPv6 addresses, ASNs, and authoritative nameservers to uncover shared operator clusters.',
    inputLabel: 'INFRASTRUCTURE PIVOTS',
    inputValue: '185.199.108.153 · AS20940',
    inputDetail: 'Multi-record graph linking co-hosted lookalike domains',
    outputs: [
      {
        label: 'Shared origin IP cluster',
        value: 'examp1e.com + example-verify.net',
        tag: '2 LINKED',
        accent: 'amber',
      },
      {
        label: 'Shared authoritative NS',
        value: 'ns1.offshore-host.net · 3 domains',
        tag: 'NS PIVOT',
        accent: 'cyan',
      },
      {
        label: 'Autonomous system & netblock',
        value: 'AS20940 · 185.199.108.0/24',
        tag: 'ASN',
        accent: 'neutral',
      },
      {
        label: 'Baseline state drift',
        value: 'A record & TLS leaf rotated in last 48h',
        tag: 'DRIFT',
        accent: 'amber',
      },
    ],
  },
  {
    index: '04',
    key: 'assessment',
    navLabel: 'Evidence Assessment',
    title: '04 Evidence Assessment',
    summary:
      'Compute additive deterministic signal scores and package verifiable records for STIX 2.1 or registrar takedowns.',
    inputLabel: 'VERIFIED PROTOCOL SIGNALS',
    inputValue: 'domain age +24 · MX +12 · TLS leaf +8',
    inputDetail: 'Auditable arithmetic · every point traces to a recorded artifact',
    outputs: [
      {
        label: 'Deterministic signal total',
        value: '44 / 100 · WATCH (88 CRITICAL with login lure)',
        tag: 'ADDITIVE',
        accent: 'amber',
      },
      {
        label: 'Provenance classification',
        value: 'LIVE PUBLIC · timestamped observation ledger',
        tag: 'VERIFIED',
        accent: 'cyan',
      },
      {
        label: 'Threat intel exchange',
        value: 'STIX 2.1 Indicator + Infrastructure JSON',
        tag: 'STIX 2.1',
        accent: 'cyan',
      },
      {
        label: 'Registrar abuse package',
        value: 'Structured DNS/RDAP/TLS abuse notice',
        tag: 'TAKEDOWN',
        accent: 'neutral',
      },
    ],
  },
];

interface ScoringRuleItem {
  id: string;
  signal: string;
  evidence: string;
  points: number;
  defaultEnabled: boolean;
}

const SCORING_RULES: readonly ScoringRuleItem[] = [
  {
    id: 'domain-age',
    signal: 'domain age (< 30 days)',
    evidence: 'RDAP created_at within 30-day window',
    points: 24,
    defaultEnabled: true,
  },
  {
    id: 'mx-present',
    signal: 'MX present',
    evidence: 'Active MX priority 10 mail exchange without DMARC',
    points: 12,
    defaultEnabled: true,
  },
  {
    id: 'tls-leaf',
    signal: 'TLS leaf',
    evidence: 'Valid X.509 leaf SAN issued for lookalike host',
    points: 8,
    defaultEnabled: true,
  },
  {
    id: 'credential-lure',
    signal: 'credential login form',
    evidence: 'HTTP inspection observed password input targeting brand',
    points: 44,
    defaultEnabled: false,
  },
];

const STIX_SAMPLE_JSON = `{
  "type": "bundle",
  "id": "bundle--6f8b3c2a-9c41-4e7a-a8e2-202611290400",
  "objects": [
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--8d4e1f9b-2a10-4a8e-9c12-119044120001",
      "name": "Lookalike domain examp1e.com targeting example.com",
      "pattern": "[domain-name:value = 'examp1e.com']",
      "pattern_type": "stix",
      "valid_from": "2026-11-29T04:00:00Z",
      "confidence": 82,
      "labels": ["brand-impersonation", "homoglyph-l-to-1"],
      "extensions": {
        "x-proteus-score": {
          "total": 44,
          "tier": "WATCH",
          "weights": {
            "domain_age_lt_30d": 24,
            "mx_present": 12,
            "tls_leaf_observed": 8
          }
        }
      }
    },
    {
      "type": "infrastructure",
      "spec_version": "2.1",
      "id": "infrastructure--1c7a5e2d-5b89-42f0-8a11-119044120002",
      "name": "185.199.108.153 (AS20940)",
      "infrastructure_types": ["hosting-malware", "phishing"]
    }
  ]
}`;

const TAKEDOWN_SAMPLE_TXT = `TO: abuse@registrar.example
SUBJECT: Urgent Brand Impersonation Takedown Request — examp1e.com (Targeting example.com)

1. IMPERSONATING DOMAIN
   Domain:          examp1e.com (Homoglyph substitution: l -> 1)
   Target Brand:    example.com
   Risk Assessment: 44 / 100 (domain age +24, MX present +12, TLS leaf +8)

2. VERIFIED INFRASTRUCTURE EVIDENCE (OBSERVED 2026-11-29T04:00:00Z)
   DNS A Record:    185.199.108.153 (AS20940)
   MX Record:       10 mail.examp1e.com (no DMARC reject policy)
   Nameservers:     ns1.offshore-host.net, ns2.offshore-host.net
   RDAP Age:        4 days since registration
   TLS Leaf SAN:    examp1e.com (Issuer: Let's Encrypt E5)

3. REQUESTED ACTION
   Suspend DNS resolution and investigate associated accounts sharing 185.199.108.153.`;

export function EvidenceArchitectureSection({
  onOpenHowItWorks,
}: EvidenceArchitectureSectionProps) {
  const [activeIdx, setActiveIdx] = useState<number>(0);
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleStageKeyDown = useCallback(
    (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
      let nextIdx: number | null = null;
      if (e.key === 'ArrowRight') nextIdx = (idx + 1) % PIPELINE_STAGES.length;
      else if (e.key === 'ArrowLeft')
        nextIdx = (idx - 1 + PIPELINE_STAGES.length) % PIPELINE_STAGES.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = PIPELINE_STAGES.length - 1;
      if (nextIdx === null) return;
      e.preventDefault();
      setActiveIdx(nextIdx);
      tabRefs.current[nextIdx]?.focus();
    },
    []
  );

  const stage = PIPELINE_STAGES[activeIdx] ?? PIPELINE_STAGES[0];
  const gliderStyle = { '--arch-idx': activeIdx } as CSSProperties;

  return (
    <section
      id="overview"
      className="proteus-band proteus-band-charcoal"
      aria-label="How Evidence Is Built"
    >
      <div className="proteus-band-inner">
        <Reveal>
          <div className="proteus-section-head">
            <div className="proteus-head-direct">
              <h2 className="proteus-section-title">How Evidence Is Built</h2>
              <p className="proteus-section-sub">
                Four deterministic stages from lexical permutation to verified infrastructure proof.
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

        <div className="pipeline-shell">
          <div className="proteus-arch-rail">
            <div
              className="proteus-arch-stops"
              role="tablist"
              aria-label="Investigative pipeline stages"
            >
              {PIPELINE_STAGES.map((item, idx) => {
                const isSelected = idx === activeIdx;
                return (
                  <button
                    key={item.index}
                    ref={(el) => {
                      tabRefs.current[idx] = el;
                    }}
                    type="button"
                    role="tab"
                    id={`pipeline-tab-${item.index}`}
                    aria-selected={isSelected}
                    aria-controls={`pipeline-panel-${item.index}`}
                    tabIndex={isSelected ? 0 : -1}
                    className={`proteus-arch-stop${isSelected ? ' is-active' : ''}`}
                    onClick={() => setActiveIdx(idx)}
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
            id={`pipeline-panel-${stage.index}`}
            role="tabpanel"
            aria-labelledby={`pipeline-tab-${stage.index}`}
            className="pipeline-transform-grid"
          >
            <div className="pipeline-input-col">
              <span className="pipeline-kicker">{stage.inputLabel}</span>
              <div className="pipeline-input-value">{stage.inputValue}</div>
              <p className="pipeline-input-detail">{stage.inputDetail}</p>
              <div className="pipeline-stage-summary">
                <h3 className="pipeline-stage-heading">{stage.title}</h3>
                <p className="pipeline-stage-copy">{stage.summary}</p>
              </div>
            </div>

            <div className="pipeline-output-col" aria-label="Stage transformation output">
              <div className="pipeline-output-header">
                <span>TRANSFORMATION OUTPUT</span>
                <span>STAGE {stage.index} / 04</span>
              </div>
              <ul className="pipeline-output-list">
                {stage.outputs.map((out) => (
                  <li key={out.label} className="pipeline-output-row">
                    <div className="pipeline-output-main">
                      <span className="pipeline-output-label">{out.label}</span>
                      <span
                        className="pipeline-output-value"
                        data-accent={out.accent ?? 'neutral'}
                      >
                        {out.value}
                      </span>
                    </div>
                    <span
                      className="pipeline-output-tag"
                      data-accent={out.accent ?? 'neutral'}
                    >
                      {out.tag}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

export function EvidenceProofSection({
  onInvestigateDomain,
}: EvidenceProofSectionProps) {
  const [enabledRuleIds, setEnabledRuleIds] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {};
    for (const rule of SCORING_RULES) {
      init[rule.id] = rule.defaultEnabled;
    }
    return init;
  });
  const [exportFormat, setExportFormat] = useState<'stix' | 'takedown'>('stix');
  const [copied, setCopied] = useState<boolean>(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const toggleRule = (id: string) => {
    setEnabledRuleIds((prev) => ({
      ...prev,
      [id]: !prev[id],
    }));
  };

  const activeRules = SCORING_RULES.filter((r) => enabledRuleIds[r.id]);
  const totalScore = activeRules.reduce((acc, r) => acc + r.points, 0);
  const riskTier =
    totalScore >= 75
      ? 'CRITICAL'
      : totalScore >= 55
        ? 'HIGH'
        : totalScore >= 30
          ? 'WATCH'
          : 'LOW';

  const activeSampleText =
    exportFormat === 'stix' ? STIX_SAMPLE_JSON : TAKEDOWN_SAMPLE_TXT;

  const handleCopySample = useCallback(async () => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(activeSampleText);
      } else {
        const ta = document.createElement('textarea');
        ta.value = activeSampleText;
        ta.setAttribute('readonly', 'true');
        ta.style.position = 'absolute';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      setCopied(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopied(false);
      }, 2200);
    } catch {
      setCopied(false);
    }
  }, [activeSampleText]);

  return (
    <section
      id="proof"
      className="proteus-band proteus-band-obsidian"
      aria-label="Evidence and Proof"
    >
      <div className="proteus-band-inner">
        <Reveal>
          <div className="proteus-section-head">
            <div className="proteus-head-direct">
              <h2 className="proteus-section-title">Evidence &amp; Proof</h2>
              <p className="proteus-section-sub">
                Deterministic signal arithmetic paired with copyable STIX 2.1 and registrar abuse exports.
              </p>
            </div>
            <button
              type="button"
              className="studio-btn-primary"
              onClick={onInvestigateDomain}
            >
              <span>Investigate a domain</span>
              <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
            </button>
          </div>
        </Reveal>

        <div className="proof-split-grid">
          <div className="proof-math-panel">
            <div className="proof-panel-head">
              <div>
                <span className="proof-panel-kicker">DETERMINISTIC SCORING MATH</span>
                <h3 className="proof-panel-title">examp1e.com · Additive Risk Formula</h3>
              </div>
              <div className="proof-score-summary" data-tier={riskTier}>
                <span className="proof-score-number">{totalScore}</span>
                <span className="proof-score-denom">/ 100 · {riskTier}</span>
              </div>
            </div>

            <div className="proof-equation-bar" aria-live="polite">
              <span className="proof-equation-expr">
                {activeRules.length > 0
                  ? activeRules.map((r) => `${r.signal.split(' (')[0]} +${r.points}`).join(' · ')
                  : 'No signals selected'}
              </span>
              <span className="proof-equation-result">→ {totalScore}</span>
            </div>

            <ul className="proof-rules-list" aria-label="Toggle deterministic scoring signals">
              {SCORING_RULES.map((rule) => {
                const isChecked = Boolean(enabledRuleIds[rule.id]);
                return (
                  <li key={rule.id} className="proof-rule-item">
                    <label className={`proof-rule-label${isChecked ? ' is-checked' : ''}`}>
                      <input
                        type="checkbox"
                        className="proof-rule-checkbox"
                        checked={isChecked}
                        onChange={() => toggleRule(rule.id)}
                      />
                      <span className="proof-rule-copy">
                        <span className="proof-rule-name">{rule.signal}</span>
                        <span className="proof-rule-evidence">{rule.evidence}</span>
                      </span>
                      <span className="proof-rule-points">+{rule.points}</span>
                    </label>
                  </li>
                );
              })}
            </ul>
          </div>

          <div className="proof-export-panel">
            <div className="proof-export-bar">
              <div className="proof-export-tabs" role="tablist" aria-label="Evidence export formats">
                <button
                  type="button"
                  role="tab"
                  aria-selected={exportFormat === 'stix'}
                  className={`proof-export-tab${exportFormat === 'stix' ? ' is-active' : ''}`}
                  onClick={() => {
                    setExportFormat('stix');
                    setCopied(false);
                  }}
                >
                  STIX 2.1 Bundle
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={exportFormat === 'takedown'}
                  className={`proof-export-tab${exportFormat === 'takedown' ? ' is-active' : ''}`}
                  onClick={() => {
                    setExportFormat('takedown');
                    setCopied(false);
                  }}
                >
                  Takedown Package
                </button>
              </div>

              <button
                type="button"
                className="proof-copy-btn"
                onClick={handleCopySample}
                aria-label={
                  exportFormat === 'stix'
                    ? 'Copy STIX 2.1 bundle sample'
                    : 'Copy takedown notice sample'
                }
              >
                {copied ? (
                  <>
                    <Check size={13} aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy size={13} aria-hidden="true" />
                    <span>Copy sample</span>
                  </>
                )}
              </button>
            </div>

            <pre className="proof-code-pre">
              <code>{activeSampleText}</code>
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}

export function ProteusClosingSection({
  onSelectScanner,
  onOpenHowItWorks,
}: ProteusClosingSectionProps) {
  return (
    <div className="proteus-landing-flow">
      <section className="proteus-band proteus-closing-obsidian" aria-label="Investigate a domain">
        <div className="proteus-band-inner">
          <Reveal direction="scale">
            <div className="proteus-closing-grid">
              <h2 className="proteus-closing-title">
                Trace every lookalike domain to verifiable infrastructure.
              </h2>
              <div className="proteus-closing-actions">
                <button
                  type="button"
                  className="studio-btn-primary"
                  onClick={onSelectScanner}
                >
                  <span className="studio-btn-label">Investigate a domain</span>
                  <ArrowRight size={15} className="studio-btn-icon" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="studio-btn-obsidian"
                  onClick={onOpenHowItWorks}
                >
                  <span>Open 3D Walkthrough</span>
                  <ArrowUpRight size={15} className="studio-btn-icon" aria-hidden="true" />
                </button>
              </div>
            </div>
          </Reveal>
        </div>
      </section>

      <footer className="proteus-footer">
        <div className="proteus-footer-inner">
          <span className="proteus-footer-wordmark">PROTEUS</span>

          <nav className="proteus-footer-links" aria-label="Footer navigation">
            <a href="#overview">Pipeline</a>
            <a href="#proteus-workbench">Investigate</a>
            <a href="#demo-dashboard">Sample Case</a>
            <a href="#proof">Proof &amp; Export</a>
            <a
              href="/how-it-works"
              onClick={(e) => {
                e.preventDefault();
                onOpenHowItWorks();
              }}
            >
              3D Walkthrough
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

type FamilyFilter = 'ALL' | PermutationFamily;

const FAMILY_FILTER_OPTIONS: ReadonlyArray<{ id: FamilyFilter; label: string }> = [
  { id: 'ALL', label: 'ALL' },
  { id: 'homoglyph', label: 'HOMOGLYPH' },
  { id: 'typosquat', label: 'TYPOSQUAT' },
  { id: 'bit_flip', label: 'BIT-FLIP' },
  { id: 'tld_swap', label: 'TLD-SWAP' },
];

function candidateVisualTier(candidate: PermutationCandidate): DomainConstellationNodeInput['tier'] {
  if (candidate.family === 'homoglyph') return 'HIGH';
  if (candidate.family === 'tld_swap') return 'WATCH';
  return 'LOW';
}

export function ScannerPreviewStage({ session, onResetScan }: ScannerPreviewStageProps) {
  const [selectedDomain, setSelectedDomain] = useState<string>('');
  const [familyFilter, setFamilyFilter] = useState<FamilyFilter>('ALL');
  const [popupDismissed, setPopupDismissed] = useState<boolean>(false);
  const [graphUnavailable, setGraphUnavailable] = useState<boolean>(false);

  const graphMountRef = useRef<HTMLDivElement | null>(null);
  const constellationRef = useRef<DomainConstellationHandle | null>(null);
  const constellationDisposal = useThreeDisposal();

  const targetUnicode =
    session.mode === 'preview'
      ? session.result.parsed.unicode
      : session.mode === 'live-starting'
        ? session.domain.unicode
        : '';

  const previewResult = session.mode === 'preview' ? session.result : null;

  useEffect(() => {
    setFamilyFilter('ALL');
    setPopupDismissed(false);
    setGraphUnavailable(false);
    if (session.mode === 'preview') {
      const first = session.result.featuredForGraph[0] ?? session.result.candidates[0] ?? null;
      setSelectedDomain(first?.domain ?? '');
    } else {
      setSelectedDomain('');
    }
  }, [session]);

  const filteredCandidates = useMemo(() => {
    if (!previewResult) return [];
    if (familyFilter === 'ALL') return previewResult.candidates;
    return previewResult.candidates.filter((c) => c.family === familyFilter);
  }, [previewResult, familyFilter]);

  const graphCandidates = useMemo(() => {
    if (!previewResult) return [];
    const basePool =
      familyFilter === 'ALL'
        ? previewResult.featuredForGraph
        : filteredCandidates.slice(0, 8);

    const activeMatch =
      selectedDomain
        ? previewResult.candidates.find((c) => c.domain === selectedDomain) ?? null
        : null;

    if (!activeMatch || basePool.some((c) => c.domain === activeMatch.domain)) {
      return basePool;
    }
    return [activeMatch, ...basePool.slice(0, 7)];
  }, [previewResult, familyFilter, filteredCandidates, selectedDomain]);

  const activeCandidate = useMemo(() => {
    if (!previewResult) return null;
    if (selectedDomain) {
      return (
        previewResult.candidates.find((c) => c.domain === selectedDomain) ??
        previewResult.candidates[0] ??
        null
      );
    }
    return previewResult.featuredForGraph[0] ?? previewResult.candidates[0] ?? null;
  }, [previewResult, selectedDomain]);

  const isStageActive = session.mode !== 'idle';

  useEffect(() => {
    if (!isStageActive) return;
    const mountEl = graphMountRef.current;
    if (!mountEl) return;

    const handle = createDomainConstellationScene(mountEl, {
      brand: targetUnicode,
      mode: 'scanning',
      scanProgressPct: 18,
      onSelectDomain: (dom) => {
        if (dom) {
          setSelectedDomain(dom);
          setPopupDismissed(false);
        }
      },
      onInspectNode: (info: DomainInspectSelectionInfo | null) => {
        if (!info) {
          setPopupDismissed(true);
          return;
        }
        setPopupDismissed(false);
        if (info.domain) {
          setSelectedDomain(info.domain);
        }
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
    // Mount once per active stage session; topology & scan updates are pushed via handle methods below
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isStageActive, constellationDisposal]);

  useEffect(() => {
    const handle = constellationRef.current;
    if (!handle || session.mode === 'idle') return;

    if (session.mode === 'live-starting') {
      handle.setScanState(session.domain.unicode, Math.max(8, session.progress.progress_pct));
      return;
    }

    const nodes: DomainConstellationNodeInput[] = graphCandidates.map((c) => ({
      domain: c.domain,
      tier: candidateVisualTier(c),
      score: c.similarityPct,
      badgeText: c.shortTag,
      ip: null,
      asn: null,
      asnOrg: null,
      mxCount: 0,
      tlsIssuer: null,
      similarityPct: c.similarityPct,
      mutationType: c.familyLabel,
    }));

    handle.setTopology(
      session.result.parsed.unicode,
      nodes,
      [],
      selectedDomain || nodes[0]?.domain || null
    );
  }, [session, graphCandidates, selectedDomain]);

  useEffect(() => {
    if (popupDismissed) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setPopupDismissed(true);
        constellationRef.current?.setSelectedDomain(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [popupDismissed]);

  const handleSelectCandidate = useCallback((candidate: PermutationCandidate) => {
    setSelectedDomain(candidate.domain);
    setPopupDismissed(false);
    constellationRef.current?.setSelectedDomain(candidate.domain);
  }, []);

  if (session.mode === 'idle') return null;

  const showSideTelemetry = session.mode === 'preview' && !popupDismissed && activeCandidate !== null;
  const activeTier = activeCandidate ? candidateVisualTier(activeCandidate) : 'WATCH';

  const familyQuickLinks = previewResult
    ? (['homoglyph', 'typosquat', 'bit_flip', 'tld_swap'] as const)
        .map((fam) => previewResult.candidates.find((c) => c.family === fam))
        .filter((item): item is PermutationCandidate => Boolean(item))
    : [];

  return (
    <div className={`scanner-spider-shell${showSideTelemetry ? ' has-outer-popups' : ''}`}>
      {showSideTelemetry && previewResult && activeCandidate && (
        <aside
          className="scanner-outer-popup scanner-outer-popup-left"
          data-tier={activeTier}
          aria-label="Selected permutation candidate details"
        >
          <div key={activeCandidate.id} className="scanner-outer-popup-body">
            <div className="scanner-outer-top-stack">
              <div className="scanner-outer-header">
                <div className="scanner-outer-popup-top">
                  <h3 className="scanner-outer-title">{activeCandidate.domain}</h3>
                  <button
                    type="button"
                    className="scanner-outer-close"
                    aria-label="Close telemetry panel"
                    onClick={() => {
                      setPopupDismissed(true);
                      constellationRef.current?.setSelectedDomain(null);
                    }}
                  >
                    <X size={14} aria-hidden="true" />
                  </button>
                </div>

                <div className="scanner-outer-risk-line" data-tier={activeTier}>
                  <span className="scanner-outer-score">{activeCandidate.similarityPct}%</span>
                  <span aria-hidden="true">·</span>
                  <span className="scanner-outer-tier">
                    {activeCandidate.familyLabel.toUpperCase()} · UNVERIFIED
                  </span>
                </div>

                <div className="scanner-outer-meta-line">
                  {activeCandidate.technique}
                </div>
              </div>

              <div className="scanner-outer-block">
                <ul className="scanner-outer-signals">
                  <li className="scanner-outer-signal-row">
                    <span className="scanner-outer-signal-label">FAMILY</span>
                    <strong className="scanner-outer-signal-pts" data-tier={activeTier}>
                      {activeCandidate.shortTag}
                    </strong>
                  </li>
                  <li className="scanner-outer-signal-row">
                    <span className="scanner-outer-signal-label">ENCODING</span>
                    <strong className="scanner-outer-signal-pts" data-tier={activeTier}>
                      {activeCandidate.isIdn ? 'IDN / PUNYCODE' : 'ASCII'}
                    </strong>
                  </li>
                  <li className="scanner-outer-signal-row">
                    <span className="scanner-outer-signal-label">OBSERVATION</span>
                    <strong className="scanner-outer-signal-pts" data-tier="LOW">
                      LEXICAL ONLY
                    </strong>
                  </li>
                </ul>
              </div>

              <div className="scanner-outer-block scanner-candidate-browser">
                <div className="scanner-outer-block-label">
                  COMPUTED PERMUTATIONS ({filteredCandidates.length})
                </div>
                <div className="scanner-family-tabs" role="tablist" aria-label="Filter permutation family">
                  {FAMILY_FILTER_OPTIONS.map((opt) => {
                    const count =
                      opt.id === 'ALL'
                        ? previewResult.totalCandidates
                        : previewResult.countsByFamily[opt.id];
                    const isActive = familyFilter === opt.id;
                    return (
                      <button
                        key={opt.id}
                        type="button"
                        role="tab"
                        aria-selected={isActive}
                        className={`scanner-family-tab${isActive ? ' is-active' : ''}`}
                        onClick={() => setFamilyFilter(opt.id)}
                      >
                        {opt.label} ({count})
                      </button>
                    );
                  })}
                </div>
                <ul className="scanner-candidate-list" aria-label="Computed lookalike candidates">
                  {filteredCandidates.slice(0, 24).map((cand) => {
                    const isSelected = cand.domain === activeCandidate.domain;
                    return (
                      <li key={cand.id}>
                        <button
                          type="button"
                          className={`scanner-candidate-item${isSelected ? ' is-selected' : ''}`}
                          onClick={() => handleSelectCandidate(cand)}
                        >
                          <span className="scanner-candidate-domain">{cand.domain}</span>
                          <span className="scanner-candidate-tag">{cand.shortTag}</span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            </div>
          </div>
        </aside>
      )}

      <div
        className={`scanner-constellation-stage${
          session.mode === 'live-starting' ? ' is-scanning' : ' is-results'
        }`}
        role="region"
        aria-label="Interactive domain permutation map"
      >
        <div
          ref={graphMountRef}
          className={`scanner-constellation-canvas${graphUnavailable ? ' is-hidden' : ''}`}
          aria-hidden={graphUnavailable}
        />

        {graphUnavailable && (
          <div className="scanner-stage-fallback" aria-hidden="true">
            <span className="hiw-fallback-index">{targetUnicode}</span>
            <span className="hiw-fallback-label">Select a candidate to inspect</span>
          </div>
        )}

        <div className="scanner-hud-overlay">
          <div className="scanner-hud-tl">
            {session.mode === 'preview' ? (
              <>
                <div className="scanner-provenance-badge" role="status">
                  CLIENT PERMUTATION PREVIEW · SAMPLE ENRICHMENT
                </div>
                <h2 className="scanner-hud-target">{session.result.parsed.unicode}</h2>
                {session.result.parsed.isIdn && (
                  <div className="scanner-hud-punycode">
                    PUNYCODE · {session.result.parsed.ascii}
                  </div>
                )}
                <div className="scanner-hud-counts">
                  <span>{session.result.totalCandidates} CANDIDATES</span>
                  <span aria-hidden="true">·</span>
                  <span>{session.result.countsByFamily.homoglyph} HOMOGLYPH</span>
                  <span aria-hidden="true">·</span>
                  <span>{session.result.countsByFamily.typosquat} TYPOSQUAT</span>
                  <span aria-hidden="true">·</span>
                  <span>{session.result.countsByFamily.bit_flip} BIT-FLIP</span>
                  <span aria-hidden="true">·</span>
                  <span>{session.result.countsByFamily.tld_swap} TLD-SWAP</span>
                </div>
              </>
            ) : (
              <>
                <div className="scanner-hud-kicker">AUTHENTICATED LIVE SCAN</div>
                <h2 className="scanner-hud-target">{targetUnicode}</h2>
              </>
            )}
          </div>

          <div className="scanner-hud-tr">
            <div className="scanner-hud-tr-actions">
              {session.mode === 'preview' && (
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
                className="scanner-stage-ctrl-btn"
                onClick={onResetScan}
              >
                <RotateCcw size={13} aria-hidden="true" />
                <span>New Scan</span>
              </button>
            </div>
          </div>

          {session.mode === 'live-starting' && (
            <div className="scanner-hud-bl">
              <div className="scanner-kinetic-hud" aria-live="polite">
                <div className="scanner-kinetic-top">
                  <span className="scanner-orbital-pct">{session.progress.progress_pct}%</span>
                  <span className="scanner-kinetic-step-label">
                    {session.progress.current_step}
                  </span>
                </div>
                <div className="scanner-kinetic-progress-bar" aria-hidden="true">
                  <span
                    className="scanner-kinetic-progress-fill"
                    style={{
                      transform: `scaleX(${Math.max(0.04, session.progress.progress_pct / 100)})`,
                    }}
                  />
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {showSideTelemetry && previewResult && activeCandidate && (
        <aside
          className="scanner-outer-popup scanner-outer-popup-right"
          data-tier={activeTier}
          aria-label="Provenance and verification boundary"
        >
          <div key={activeCandidate.id} className="scanner-outer-popup-body">
            <div className="scanner-outer-top-stack">
              <dl className="scanner-outer-infra-list">
                <div className="scanner-outer-infra-row">
                  <dt>PROVENANCE</dt>
                  <dd>CLIENT PERMUTATION PREVIEW · SAMPLE ENRICHMENT</dd>
                </div>
                <div className="scanner-outer-infra-row">
                  <dt>ASCII / PUNYCODE</dt>
                  <dd>{activeCandidate.ascii_form}</dd>
                </div>
                <div className="scanner-outer-infra-row">
                  <dt>DNS (A / MX)</dt>
                  <dd>Not queried · {session.provenanceReason}</dd>
                </div>
                <div className="scanner-outer-infra-row">
                  <dt>RDAP / ASN</dt>
                  <dd>Not queried · {session.provenanceReason}</dd>
                </div>
                <div className="scanner-outer-infra-row">
                  <dt>TLS CERT</dt>
                  <dd>Not queried · {session.provenanceReason}</dd>
                </div>
              </dl>
            </div>

            {familyQuickLinks.length > 0 && (
              <div className="scanner-outer-block scanner-outer-pivots-block">
                <div className="scanner-outer-block-label">FAMILY SAMPLES</div>
                <div className="scanner-outer-pivots">
                  {familyQuickLinks.map((sample) => (
                    <button
                      key={sample.id}
                      type="button"
                      className="scanner-outer-pivot-link"
                      onClick={() => handleSelectCandidate(sample)}
                    >
                      {sample.domain} · {sample.shortTag}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="scanner-outer-block scanner-outer-pivots-block">
              <Link to="/login" className="scanner-outer-pivot-link">
                Sign in for live DNS, RDAP &amp; TLS verification →
              </Link>
            </div>
          </div>
        </aside>
      )}
    </div>
  );
}
