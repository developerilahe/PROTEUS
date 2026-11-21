import { useState } from 'react';
import { ArrowDown, Globe, ShieldAlert } from 'lucide-react';
import { DEMO_EXAMPLE_SCAN } from '../data/demoExampleScan.ts';
import type { GeoPointDto } from '../types/proteus-api.ts';
import { DomainAiPanel } from './DomainAiPanel.tsx';
import {
  DomainWithConfusables,
  formatRiskLevel,
  formatStatusLabel,
  formatTechnique,
  getPrimaryIp,
} from './workbench/shared.tsx';
import { WorldThreatMap } from './workbench/WorldThreatMap.tsx';

type DemoTab = 'domains' | 'map' | 'servers';

interface DemoDashboardPreviewProps {
  onJumpToScanner: () => void;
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
  const impact = activeFinding.business_impact;

  const tierColor =
    activeFinding.tier === 'CRITICAL'
      ? '#FF5A5A'
      : activeFinding.tier === 'HIGH'
        ? '#FF9A3C'
        : activeFinding.tier === 'WATCH'
          ? '#8b90ff'
          : '#6DD98A';

  return (
    <section
      id="demo-dashboard"
      className="demo-preview-section"
      aria-label="Example.com Demo Dashboard"
    >
      <div className="demo-preview-inner">
        <div className="demo-preview-intro">
          <div>
            <p className="demo-preview-kicker">Interactive Workspace Preview</p>
            <h2 className="demo-preview-heading">
              Inspect how PROTEUS maps lookalikes and server locations for{' '}
              <span className="demo-preview-mono">example.com</span>
            </h2>
          </div>

          <button
            type="button"
            className="demo-preview-cta"
            onClick={onJumpToScanner}
          >
            <span>Scan Your Own Domain</span>
            <ArrowDown size={14} aria-hidden="true" />
          </button>
        </div>

        {/* Scoped under #proteus-workbench style rules via className="demo-wb-shell" */}
        <div id="proteus-workbench" className="demo-wb-shell">
          <div className="demo-wb-topbar">
            <div className="demo-wb-target">
              <Globe size={14} aria-hidden="true" />
              <span className="demo-wb-target-label">Target:</span>
              <strong className="demo-wb-target-domain">example.com</strong>
              <span className="demo-wb-target-meta">
                · {findings.length} lookalikes · {DEMO_EXAMPLE_SCAN.geo.length} countries
              </span>
            </div>

            <div className="demo-wb-tabs" role="tablist" aria-label="Demo dashboard views">
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'domains'}
                className={`demo-wb-tab ${tab === 'domains' ? 'active' : ''}`}
                onClick={() => setTab('domains')}
              >
                Domains ({findings.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'map'}
                className={`demo-wb-tab ${tab === 'map' ? 'active' : ''}`}
                onClick={() => setTab('map')}
              >
                Locations &amp; Threat Map ({DEMO_EXAMPLE_SCAN.geo.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'servers'}
                className={`demo-wb-tab ${tab === 'servers' ? 'active' : ''}`}
                onClick={() => setTab('servers')}
              >
                Server Table ({DEMO_EXAMPLE_SCAN.clusters.length})
              </button>
            </div>
          </div>

          {tab === 'domains' && (
            <div className="demo-wb-split">
              <div className="demo-wb-list" role="listbox" aria-label="Demo lookalike domains">
                {findings.map((f) => {
                  const isActive = f.domain === activeFinding.domain;
                  return (
                    <button
                      key={f.domain}
                      type="button"
                      role="option"
                      aria-selected={isActive}
                      className={`finding-row tier-${f.tier} ${isActive ? 'active' : ''} demo-wb-row-btn`}
                      onClick={() => setSelectedDomain(f.domain)}
                    >
                      <div className="f-row-left">
                        <span className="f-domain">
                          <DomainWithConfusables domain={f.domain} />
                        </span>
                        <span className="demo-wb-row-sub">
                          {f.facts?.country ? `${f.facts.country} · ` : ''}
                          {f.facts?.asn_org || formatStatusLabel(f.status)}
                        </span>
                      </div>
                      <span className="f-score">{f.score}</span>
                    </button>
                  );
                })}
              </div>

              <div className="demo-wb-dossier">
                <div className="demo-dossier-head">
                  <div>
                    <div className="demo-dossier-domain">
                      <DomainWithConfusables domain={activeFinding.domain} />
                    </div>
                    <div className="demo-dossier-sub">
                      {formatTechnique(activeFinding.candidate.technique)} ·{' '}
                      {activeFinding.similarity_pct}% similarity ·{' '}
                      {formatStatusLabel(activeFinding.status)}
                      {facts?.country
                        ? ` · ${facts.region ? `${facts.region}, ` : ''}${facts.country}`
                        : ''}
                    </div>
                  </div>
                  <div className="demo-dossier-score-col">
                    <div className="demo-dossier-score" style={{ color: tierColor }}>
                      {activeFinding.score}
                      <span className="dossier-score-denom">/100</span>
                    </div>
                    <div className="demo-dossier-tier" style={{ color: tierColor }}>
                      {formatRiskLevel(activeFinding.score, activeFinding.status)}
                    </div>
                  </div>
                </div>

                <div className="demo-dossier-grid">
                  <div className="data-block">
                    <div className="section-title">Registration &amp; Ownership</div>
                    <div className="data-row">
                      <span className="data-label">Registrar</span>
                      <span>{facts?.registrar || 'Unregistered / NXDOMAIN'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Domain Age</span>
                      <span>
                        {facts?.created_days_ago != null
                          ? `${facts.created_days_ago} days`
                          : 'Unknown'}
                      </span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Abuse Contact</span>
                      <span>{facts?.abuse_contact || 'Unavailable'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Name Servers</span>
                      <span>{facts?.ns_records?.join(', ') || 'None'}</span>
                    </div>
                  </div>

                  <div className="data-block">
                    <div className="section-title">Location &amp; Hosting Server</div>
                    <div className="data-row">
                      <span className="data-label">IP Address</span>
                      <span>{getPrimaryIp(activeFinding)}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Location</span>
                      <span>
                        {facts?.country
                          ? `${facts.region ? `${facts.region}, ` : ''}${facts.country}`
                          : 'Not active'}
                      </span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Hosting / ASN</span>
                      <span>
                        {facts?.asn_org
                          ? `${facts.asn_org}${facts.asn ? ` (${facts.asn})` : ''}`
                          : 'Not active'}
                      </span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Netblock / rDNS</span>
                      <span>
                        {facts?.netblock || facts?.rdns
                          ? `${facts.netblock || 'Unknown'}${facts.rdns ? ` · ${facts.rdns}` : ''}`
                          : 'Unavailable'}
                      </span>
                    </div>
                  </div>

                  <div className="data-block">
                    <div className="section-title">DNS &amp; Mail Configuration</div>
                    <div className="data-row">
                      <span className="data-label">DNS Status</span>
                      <span>{facts?.dns_status || 'Unknown'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Mail Servers (MX)</span>
                      <span>{facts?.mx_records?.join(', ') || 'None'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">SPF / DMARC</span>
                      <span>
                        {facts?.spf || facts?.dmarc
                          ? `${facts.spf ? 'SPF ' : ''}${facts.dmarc ? 'DMARC' : ''}`.trim()
                          : 'Missing / Not configured'}
                      </span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">TLS Issuer</span>
                      <span>{facts?.tls_issuer || 'None'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">TLS Validity</span>
                      <span>
                        {facts?.tls_not_before && facts?.tls_not_after
                          ? `${facts.tls_not_before.slice(0, 10)} → ${facts.tls_not_after.slice(0, 10)}`
                          : 'No certificate'}
                      </span>
                    </div>
                  </div>

                  <div className="data-block">
                    <div className="section-title">Confidence &amp; Business Impact</div>
                    <div className="data-row">
                      <span className="data-label">Evidence Confidence</span>
                      <span>
                        {activeFinding.confidence_score != null
                          ? `${activeFinding.confidence_score}/100 (${activeFinding.confidence_level || 'UNKNOWN'})`
                          : 'Not scored'}
                      </span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Impact Level</span>
                      <span>{impact?.impact_level || 'Low'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Financial Exposure</span>
                      <span>{impact?.financial_exposure_level || 'Minimal'}</span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Harm Categories</span>
                      <span>
                        {impact?.harm_categories?.length
                          ? impact.harm_categories.join(', ')
                          : 'Brand typo'}
                      </span>
                    </div>
                    <div className="data-row">
                      <span className="data-label">Recommended Action</span>
                      <span>
                        {impact?.recommended_remediation?.[0] || 'Continue passive monitoring'}
                      </span>
                    </div>
                  </div>
                </div>

                <div className="data-block" style={{ marginTop: 14 }}>
                  <div className="section-title">Observed Risk Signals</div>
                  {activeFinding.signals.map((sig) => (
                    <div key={sig.key} className="demo-signal-item">
                      <div className="demo-signal-left">
                        <ShieldAlert
                          size={13}
                          style={{ color: tierColor, flexShrink: 0 }}
                          aria-hidden="true"
                        />
                        <div>
                          <div className="demo-signal-label">{sig.label}</div>
                          <div className="demo-signal-evidence">{sig.evidence}</div>
                        </div>
                      </div>
                      <span className="demo-signal-pts">+{sig.points}</span>
                    </div>
                  ))}
                </div>

                <div style={{ marginTop: 14 }}>
                  <DomainAiPanel finding={activeFinding} compact />
                </div>
              </div>
            </div>
          )}

          {tab === 'map' && (
            <div className="demo-wb-map-wrap">
              <WorldThreatMap
                geo={DEMO_EXAMPLE_SCAN.geo}
                inspectedCountry={inspectedCountry}
                onSelectCountry={setInspectedCountry}
                onSelectDomain={(domainName) => {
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
                    <th>IP Address</th>
                    <th>Hosting Provider</th>
                    <th>Country</th>
                    <th>Role</th>
                    <th>Mapped Domains</th>
                  </tr>
                </thead>
                <tbody>
                  {DEMO_EXAMPLE_SCAN.clusters.map((c) => (
                    <tr key={c.ip + c.asn}>
                      <td style={{ color: 'var(--accent-text)' }}>{c.ip}</td>
                      <td>
                        {c.org} ({c.asn})
                      </td>
                      <td>{c.country}</td>
                      <td>{c.role}</td>
                      <td>
                        <div className="matrix-domain-links">
                          {c.members.map((m) => (
                            <button
                              key={m.domain}
                              type="button"
                              className="matrix-domain-chip"
                              onClick={() => {
                                setSelectedDomain(m.domain);
                                setTab('domains');
                              }}
                            >
                              {m.domain}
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
      </div>
    </section>
  );
}
