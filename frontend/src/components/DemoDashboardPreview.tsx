import { useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import { ArrowDown } from 'lucide-react';
import { Link } from '../app/router.tsx';
import { DEMO_EXAMPLE_SCAN } from '../data/demoExampleScan.ts';
import type { FindingDto, GeoPointDto } from '../types/proteus-api.ts';
import { DomainWithConfusables, getPrimaryIp } from './workbench/shared.tsx';
import { WorldThreatMap } from './workbench/WorldThreatMap.tsx';
import { Reveal } from './Reveal.tsx';

type DemoTab = 'map' | 'domains' | 'servers';

interface DemoDashboardPreviewProps {
  onJumpToScanner: () => void;
}

interface ServerRow {
  ip: string;
  providerAsn: string;
  region: string;
  domains: string[];
}

const CONCISE_SIGNAL_LABELS: Record<string, string> = {
  credential_form: 'Credential login form',
  newly_registered_30d: 'Recent domain registration',
  digit_lure_combo: 'Digit substitution + login lure',
  mx_without_dmarc: 'MX active without DMARC',
  homoglyph_visual: 'Visual homoglyph match',
  mail_spf_active: 'Outbound mail SPF configured',
  tls_issued: 'Active TLS certificate',
  infra_drift: 'DNS & TLS staging drift',
  brand_embedded: 'Brand + verification lure',
  young_domain_30d: 'New domain (< 30 days)',
  brand_portal_lure: 'Portal prefix + TLD swap',
  active_mail_host: 'Origin VPS mail exchange',
  young_domain_60d: 'Recent registration (< 60 days)',
  support_lure: 'Support impersonation lure',
  cloud_ec2_hosting: 'Active cloud HTTPS host',
  billing_lure: 'Billing impersonation lure',
  shared_edge_overlap: 'Shared edge & NS cluster',
  typo_distance_1: 'Single-character typo match',
};

function conciseOrg(org: string): string {
  return org
    .replace(/\bNetherlands B\.V\.?/i, 'NL')
    .replace(/\bOnline GmbH/i, '')
    .replace(/\bConnected Cloud/i, '')
    .replace(/\bAmazon\.com,\s*Inc\.?/i, 'Amazon AWS')
    .replace(/,\s*(Inc|LLC|Ltd)\.?/gi, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function conciseRegistrar(registrar: string | null | undefined): string {
  if (!registrar) return 'No RDAP record';
  return registrar
    .replace(/\s*operations,\s*UAB/i, '')
    .replace(/\s*Domains Inc\.?/i, '')
    .replace(/,\s*(Inc|LLC|Ltd)\.?/gi, '')
    .trim();
}

function conciseTls(issuer: string | null | undefined): string {
  if (!issuer) return 'No TLS';
  if (/Let's Encrypt\s*\(([^)]+)\)/i.test(issuer)) {
    return issuer.replace(/Let's Encrypt\s*\(([^)]+)\)/i, "Let's Encrypt $1");
  }
  if (/Google Trust Services\s*\(([^)]+)\)/i.test(issuer)) {
    return issuer.replace(/Google Trust Services\s*\(([^)]+)\)/i, 'Google Trust $1');
  }
  if (/ZeroSSL/i.test(issuer)) return 'ZeroSSL RSA';
  if (/Sectigo/i.test(issuer)) return 'Sectigo RSA';
  if (/Amazon RSA 2048/i.test(issuer)) return 'Amazon RSA 2048';
  return issuer;
}

function conciseVectorTag(mutationType: string): string {
  if (mutationType === 'Typosquat + Lure') return 'Digit + Lure';
  if (mutationType === 'Prefix + TLD Swap') return 'Prefix + TLD';
  if (mutationType === 'Character Repetition') return 'Char Repeat';
  return mutationType;
}

function conciseSignalTitle(key: string, fallback: string): string {
  if (CONCISE_SIGNAL_LABELS[key]) return CONCISE_SIGNAL_LABELS[key];
  return fallback.length > 44 ? `${fallback.slice(0, 41)}…` : fallback;
}

function formatExposureHeading(tier: FindingDto['tier']): string {
  if (tier === 'CRITICAL') return 'CRITICAL EXPOSURE';
  if (tier === 'HIGH') return 'HIGH EXPOSURE';
  if (tier === 'WATCH') return 'ACTIVE WATCH';
  return 'BASELINE CANDIDATE';
}

export function DemoDashboardPreview({ onJumpToScanner }: DemoDashboardPreviewProps) {
  const [tab, setTab] = useState<DemoTab>('map');
  const [selectedDomain, setSelectedDomain] = useState<string>(
    DEMO_EXAMPLE_SCAN.findings[0].domain
  );
  const [inspectedCountry, setInspectedCountry] = useState<GeoPointDto | null>(null);
  const viewTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const viewTabs: DemoTab[] = ['map', 'domains', 'servers'];

  const handleViewTabKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % viewTabs.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + viewTabs.length) % viewTabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = viewTabs.length - 1;
    if (nextIdx === null) return;
    e.preventDefault();
    setTab(viewTabs[nextIdx]);
    viewTabRefs.current[nextIdx]?.focus();
  };

  const findings = DEMO_EXAMPLE_SCAN.findings;
  const activeFinding =
    findings.find((f) => f.domain === selectedDomain) ?? findings[0];
  const facts = activeFinding.facts;
  const topSignals = activeFinding.signals.slice(0, 4);

  const primaryIp = getPrimaryIp(activeFinding);
  const hasMail = Boolean(facts?.mx_records && facts.mx_records.length > 0);
  const networkSub =
    facts && primaryIp !== '—'
      ? [facts.asn, facts.asn_org ? conciseOrg(facts.asn_org) : null]
          .filter(Boolean)
          .join(' · ') || 'ASN Unattributed'
      : 'NXDOMAIN';

  const syncDomainSelection = (domainName: string) => {
    setSelectedDomain(domainName);
    if (!inspectedCountry) return;
    if (inspectedCountry.domains.includes(domainName)) return;
    const matchFinding = findings.find((f) => f.domain === domainName);
    const countryCode = matchFinding?.facts?.country?.toUpperCase();
    const matchedGeo =
      DEMO_EXAMPLE_SCAN.geo.find((g) => g.domains.includes(domainName)) ??
      (countryCode
        ? DEMO_EXAMPLE_SCAN.geo.find((g) => g.code.toUpperCase() === countryCode)
        : undefined) ??
      null;
    setInspectedCountry(matchedGeo);
  };

  const serverRows = useMemo<ServerRow[]>(() => {
    const byIp = new Map<string, ServerRow>();
    for (const f of findings) {
      const ip = getPrimaryIp(f);
      if (ip === '—' || !f.facts) continue;
      const existing = byIp.get(ip);
      if (existing) {
        if (!existing.domains.includes(f.domain)) {
          existing.domains.push(f.domain);
        }
      } else {
        const org = f.facts.asn_org ? conciseOrg(f.facts.asn_org) : 'Unattributed';
        const asn = f.facts.asn ? ` / ${f.facts.asn}` : '';
        byIp.set(ip, {
          ip,
          providerAsn: `${org}${asn}`,
          region: f.facts.region
            ? `${f.facts.country ?? '—'} · ${f.facts.region}`
            : f.facts.country ?? '—',
          domains: [f.domain],
        });
      }
    }
    return Array.from(byIp.values());
  }, [findings]);

  return (
    <section
      id="demo-dashboard"
      className="demo-preview-section"
      aria-label="Example.com Demo Specimen"
    >
      <div className="demo-preview-inner">
        <Reveal>
          <div className="demo-preview-intro">
            <div className="demo-preview-head-copy">
              <h2 className="demo-preview-heading proteus-inset-title">
                Inspect <span className="demo-preview-mono">example.com</span> lookalikes
              </h2>
              <p className="demo-preview-badge">
                DEMO SPECIMEN · static example data, not a live scan
              </p>
            </div>

            <div className="specimen-head-actions">
              <div className="specimen-view-switch" role="tablist" aria-label="Specimen views">
                <button
                  ref={(el) => {
                    viewTabRefs.current[0] = el;
                  }}
                  type="button"
                  role="tab"
                  aria-selected={tab === 'map'}
                  className={`specimen-view-btn ${tab === 'map' ? 'is-active' : ''}`}
                  onClick={() => setTab('map')}
                  onKeyDown={(e) => handleViewTabKeyDown(e, 0)}
                >
                  Threat Map
                </button>
                <button
                  ref={(el) => {
                    viewTabRefs.current[1] = el;
                  }}
                  type="button"
                  role="tab"
                  aria-selected={tab === 'domains'}
                  className={`specimen-view-btn ${tab === 'domains' ? 'is-active' : ''}`}
                  onClick={() => setTab('domains')}
                  onKeyDown={(e) => handleViewTabKeyDown(e, 1)}
                >
                  Candidates
                </button>
                <button
                  ref={(el) => {
                    viewTabRefs.current[2] = el;
                  }}
                  type="button"
                  role="tab"
                  aria-selected={tab === 'servers'}
                  className={`specimen-view-btn ${tab === 'servers' ? 'is-active' : ''}`}
                  onClick={() => setTab('servers')}
                  onKeyDown={(e) => handleViewTabKeyDown(e, 2)}
                >
                  Servers
                </button>
              </div>

              <button
                type="button"
                className="studio-btn-ghost"
                onClick={onJumpToScanner}
              >
                <span>Scan a Domain</span>
                <ArrowDown size={14} className="studio-btn-icon" aria-hidden="true" />
              </button>
              <Link to="/scan/demo-example-com" className="studio-btn-ghost">
                <span>Open the demo workspace</span>
              </Link>
            </div>
          </div>
        </Reveal>

        <Reveal delayMs={70} direction="scale">
          {tab === 'domains' ? (
            <div className="specimen-editorial-spread">
              {/* Left Unboxed Candidate Selector Rail */}
              <div className="specimen-candidate-rail">
                <div className="specimen-rail-head">
                  <span className="specimen-rail-title">CANDIDATE INDEX</span>
                  <span className="specimen-rail-count">
                    {String(findings.length).padStart(2, '0')}
                  </span>
                </div>

                <div
                  className="specimen-domain-list"
                  role="listbox"
                  aria-label="Sample lookalike domains"
                >
                  {findings.map((f, index) => {
                    const isActive = f.domain === activeFinding.domain;
                    return (
                      <button
                        key={f.domain}
                        type="button"
                        role="option"
                        aria-selected={isActive}
                        className={`specimen-domain-item ${isActive ? 'is-active' : ''}`}
                        onClick={() => syncDomainSelection(f.domain)}
                      >
                        <span className="specimen-domain-index-num">
                          {String(index + 1).padStart(2, '0')}
                        </span>
                        <span className="specimen-domain-name">
                          <DomainWithConfusables domain={f.domain} />
                        </span>
                        <span className="specimen-domain-vector">
                          {conciseVectorTag(f.mutation_type)}
                        </span>
                        <span className="specimen-domain-score" data-tier={f.tier}>
                          {f.score}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Right Borderless Editorial Detail Stage */}
              <div className="specimen-detail-stage">
                <div className="specimen-stage-head">
                  <div className="specimen-stage-identity">
                    <span
                      className="specimen-stage-eyebrow"
                      data-tier={activeFinding.tier}
                    >
                      {formatExposureHeading(activeFinding.tier)}
                    </span>
                    <div className="specimen-stage-domain">
                      <DomainWithConfusables domain={activeFinding.domain} />
                    </div>
                    <div className="specimen-stage-attrs">
                      <span className="specimen-stage-attr">
                        <span className="specimen-stage-attr-k">Vector</span>
                        <span className="specimen-stage-attr-v">{activeFinding.mutation_type}</span>
                      </span>
                      <span className="specimen-stage-attr">
                        <span className="specimen-stage-attr-k">Region</span>
                        <span className="specimen-stage-attr-v">
                          {facts?.country ?? 'Unresolved'}
                        </span>
                      </span>
                    </div>
                  </div>

                  <div className="specimen-stage-score-col">
                    <span className="specimen-stage-score-label">RISK SCORE</span>
                    <div className="specimen-stage-score-line">
                      <span
                        className="specimen-stage-score"
                        data-tier={activeFinding.tier}
                      >
                        {activeFinding.score}
                      </span>
                      <span className="specimen-stage-denom">/ 100</span>
                    </div>
                  </div>
                </div>

                {/* Unboxed Hairline Telemetry Strip */}
                <div className="specimen-telemetry-grid">
                  <div className="specimen-telemetry-col">
                    <span className="specimen-fact-label">Network</span>
                    <span className="specimen-fact-value">
                      {primaryIp === '—' ? 'Unresolved' : primaryIp}
                    </span>
                    <span className="specimen-fact-sub">{networkSub}</span>
                  </div>
                  <div className="specimen-telemetry-col">
                    <span className="specimen-fact-label">Certificate &amp; Mail</span>
                    <span className="specimen-fact-value">
                      {conciseTls(facts?.tls_issuer)}
                    </span>
                    <span className="specimen-fact-sub">
                      {hasMail ? 'MX Active' : 'No MX record'}
                    </span>
                  </div>
                  <div className="specimen-telemetry-col">
                    <span className="specimen-fact-label">Registration</span>
                    <span className="specimen-fact-value">
                      {facts?.created_days_ago != null
                        ? `${facts.created_days_ago} Days`
                        : 'Unregistered'}
                    </span>
                    <span className="specimen-fact-sub">
                      {conciseRegistrar(facts?.registrar)}
                    </span>
                  </div>
                </div>

                {/* Concise Hairline Signal Ledger */}
                <div className="specimen-signal-ledger">
                  <div className="specimen-ledger-title">OBSERVED TELEMETRY SIGNALS</div>
                  <div className="specimen-signals-list">
                    {topSignals.map((sig) => (
                      <div key={sig.key} className="specimen-signal-row">
                        <span className="specimen-signal-label">
                          {conciseSignalTitle(sig.key, sig.label)}
                        </span>
                        <span className="specimen-signal-pts">+{sig.points}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div id="demo-workbench-shell" className="demo-wb-shell">
              {tab === 'map' && (
                <div className="demo-wb-map-wrap">
                  <WorldThreatMap
                    geo={DEMO_EXAMPLE_SCAN.geo}
                    inspectedCountry={inspectedCountry}
                    onSelectCountry={setInspectedCountry}
                    onSelectDomain={(domainName) => setSelectedDomain(domainName)}
                    findings={findings}
                    activeDomain={selectedDomain}
                    onOpenDossier={(domainName) => {
                      setSelectedDomain(domainName);
                      setTab('domains');
                    }}
                  />
                </div>
              )}

              {tab === 'servers' && (
                <div className="demo-wb-table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>IP</th>
                        <th>Provider / ASN</th>
                        <th>Region</th>
                        <th>Linked Lookalikes</th>
                      </tr>
                    </thead>
                    <tbody>
                      {serverRows.map((row) => (
                        <tr key={row.ip}>
                          <td className="demo-ip">{row.ip}</td>
                          <td>{row.providerAsn}</td>
                          <td className="demo-region-cell">{row.region}</td>
                          <td>
                            <div className="matrix-domain-links">
                              {row.domains.map((domainName) => (
                                <button
                                  key={domainName}
                                  type="button"
                                  className="matrix-domain-chip"
                                  onClick={() => {
                                    syncDomainSelection(domainName);
                                    setTab('domains');
                                  }}
                                >
                                  {domainName}
                                </button>
                              ))}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </Reveal>
      </div>
    </section>
  );
}
