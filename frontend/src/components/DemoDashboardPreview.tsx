import { useMemo, useState } from 'react';
import { ArrowDown } from 'lucide-react';
import { DEMO_EXAMPLE_SCAN } from '../data/demoExampleScan.ts';
import type { FindingDto, GeoPointDto } from '../types/proteus-api.ts';
import { DomainWithConfusables, getPrimaryIp } from './workbench/shared.tsx';
import { WorldThreatMap } from './workbench/WorldThreatMap.tsx';
import { Reveal } from './Reveal.tsx';

type DemoTab = 'domains' | 'map' | 'servers';

interface DemoDashboardPreviewProps {
  onJumpToScanner: () => void;
}

interface ServerRow {
  ip: string;
  providerAsn: string;
  region: string;
  domains: string[];
}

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

function formatIpAndAsn(finding: FindingDto): string {
  const facts = finding.facts;
  const ip = getPrimaryIp(finding);
  if (!facts || ip === '—') return 'Unresolved (NXDOMAIN)';
  if (!facts.asn_org) return ip;
  const org = conciseOrg(facts.asn_org);
  return `${ip} · ${org}${facts.asn ? ` ${facts.asn}` : ''}`;
}

function conciseTls(issuer: string): string {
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

function formatTlsAndMail(finding: FindingDto): string {
  const facts = finding.facts;
  if (!facts) return 'No certificate · No MX';
  const tls = facts.tls_issuer ? conciseTls(facts.tls_issuer) : 'No TLS';
  const mx = facts.mx_records && facts.mx_records.length > 0 ? 'MX Active' : 'No MX';
  return `${tls} · ${mx}`;
}

export function DemoDashboardPreview({ onJumpToScanner }: DemoDashboardPreviewProps) {
  const [tab, setTab] = useState<DemoTab>('domains');
  const [selectedDomain, setSelectedDomain] = useState<string>(
    DEMO_EXAMPLE_SCAN.findings[0].domain
  );
  const [inspectedCountry, setInspectedCountry] = useState<GeoPointDto | null>(null);

  const findings = DEMO_EXAMPLE_SCAN.findings;
  const activeFinding =
    findings.find((f) => f.domain === selectedDomain) ?? findings[0];
  const facts = activeFinding.facts;
  const topSignals = activeFinding.signals.slice(0, 4);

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
              <h2 className="demo-preview-heading">
                Inspect <span className="demo-preview-mono">example.com</span> lookalikes
              </h2>
            </div>

            <div className="specimen-head-actions">
              <div className="specimen-view-switch" role="tablist" aria-label="Specimen views">
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === 'domains'}
                  className={`specimen-view-btn ${tab === 'domains' ? 'is-active' : ''}`}
                  onClick={() => setTab('domains')}
                >
                  Candidates
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === 'map'}
                  className={`specimen-view-btn ${tab === 'map' ? 'is-active' : ''}`}
                  onClick={() => setTab('map')}
                >
                  Threat Map
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === 'servers'}
                  className={`specimen-view-btn ${tab === 'servers' ? 'is-active' : ''}`}
                  onClick={() => setTab('servers')}
                >
                  Servers
                </button>
              </div>

              <button
                type="button"
                className="studio-btn-ghost"
                onClick={onJumpToScanner}
              >
                <span>Scan Your Domain</span>
                <ArrowDown size={14} className="studio-btn-icon" aria-hidden="true" />
              </button>
            </div>
          </div>
        </Reveal>

        <Reveal delayMs={70} direction="scale">
          {tab === 'domains' ? (
            <div className="specimen-editorial-spread">
              <div
                className="specimen-domain-index"
                role="listbox"
                aria-label="Sample lookalike domains"
              >
                {findings.map((f) => {
                  const isActive = f.domain === activeFinding.domain;
                  return (
                    <button
                      key={f.domain}
                      type="button"
                      role="option"
                      aria-selected={isActive}
                      data-tier={f.tier}
                      className={`specimen-domain-item ${isActive ? 'is-active' : ''}`}
                      onClick={() => syncDomainSelection(f.domain)}
                    >
                      <span className="specimen-domain-name">
                        <DomainWithConfusables domain={f.domain} />
                      </span>
                      <span className="specimen-domain-score">{f.score}</span>
                    </button>
                  );
                })}
              </div>

              <div className="specimen-proof-column">
                {/* Tier 1: Identity & Risk Header */}
                <div className="specimen-proof-head">
                  <div className="specimen-proof-title-col">
                    <div className="specimen-proof-domain">
                      <DomainWithConfusables domain={activeFinding.domain} />
                    </div>
                    <div className="specimen-proof-meta">
                      <span>
                        {activeFinding.mutation_type}
                        {facts?.country ? ` · ${facts.country}` : ''}
                      </span>
                    </div>
                  </div>

                  <div className="specimen-proof-score-col">
                    <div className="specimen-proof-score-line">
                      <span
                        className="specimen-proof-score"
                        data-tier={activeFinding.tier}
                      >
                        {activeFinding.score}
                      </span>
                      <span className="specimen-proof-denom">/ 100</span>
                    </div>
                    <span
                      className="specimen-proof-tier"
                      data-tier={activeFinding.tier}
                    >
                      {activeFinding.tier}
                    </span>
                  </div>
                </div>

                {/* Tier 2: Infrastructure Fact Strip (3 Clean Columns) */}
                <div className="specimen-proof-facts">
                  <div className="specimen-fact">
                    <span className="specimen-fact-label">IP &amp; ASN</span>
                    <span className="specimen-fact-value">
                      {formatIpAndAsn(activeFinding)}
                    </span>
                  </div>
                  <div className="specimen-fact">
                    <span className="specimen-fact-label">TLS &amp; Mail</span>
                    <span className="specimen-fact-value">
                      {formatTlsAndMail(activeFinding)}
                    </span>
                  </div>
                  <div className="specimen-fact">
                    <span className="specimen-fact-label">Domain Age</span>
                    <span className="specimen-fact-value">
                      {facts?.created_days_ago != null
                        ? `${facts.created_days_ago} Days`
                        : 'Unregistered'}
                    </span>
                  </div>
                </div>

                {/* Tier 3: Top Risk Findings */}
                <div className="specimen-proof-signals">
                  <div className="specimen-signals-list">
                    {topSignals.map((sig) => (
                      <div key={sig.key} className="specimen-signal-row">
                        <span className="specimen-signal-label">{sig.label}</span>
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
