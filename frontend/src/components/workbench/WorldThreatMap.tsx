import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUpRight, RotateCcw } from 'lucide-react';
import type { FindingDto, GeoPointDto, SignalDto } from '../../types/proteus-api.ts';
import {
  DomainWithConfusables,
  formatPrimaryTier,
  geoThreatLevel,
  getPrimaryIp,
  primaryTier,
} from './shared.tsx';
import { createThreatGlobe, type GlobeSceneHandle } from './globeScene.ts';
import { useThreeDisposal } from '../../hooks/useThreeDisposal.ts';

interface WorldThreatMapProps {
  geo: GeoPointDto[];
  inspectedCountry: GeoPointDto | null;
  onSelectCountry: (country: GeoPointDto | null) => void;
  onSelectDomain: (domain: string) => void;
  findings?: FindingDto[];
  activeDomain?: string | null;
  onOpenDossier?: (domain: string) => void;
}

const SIGNAL_TAG_MAP: Record<string, { label: string; priority: number }> = {
  credential_form: { label: 'Credential Form', priority: 10 },
  digit_lure_combo: { label: 'Brand Lookalike', priority: 9 },
  homoglyph_visual: { label: 'Brand Lookalike', priority: 9 },
  brand_embedded: { label: 'Brand Lookalike', priority: 9 },
  brand_portal_lure: { label: 'Brand Lookalike', priority: 9 },
  support_lure: { label: 'Brand Lookalike', priority: 9 },
  billing_lure: { label: 'Brand Lookalike', priority: 9 },
  mx_without_dmarc: { label: 'Unprotected MX', priority: 8 },
  infra_drift: { label: 'DNS Drift', priority: 8 },
  active_mail_host: { label: 'Active MX', priority: 7 },
  mail_spf_active: { label: 'Active SPF', priority: 7 },
  shared_edge_overlap: { label: 'Shared Edge', priority: 6 },
  cloud_ec2_hosting: { label: 'Cloud Origin', priority: 6 },
  tls_issued: { label: 'Active TLS', priority: 5 },
  newly_registered_30d: { label: 'New Domain', priority: 4 },
  young_domain_30d: { label: 'New Domain', priority: 4 },
  young_domain_60d: { label: 'New Domain', priority: 4 },
  typo_distance_1: { label: 'Typo Candidate', priority: 3 },
};

function conciseSignalTags(signals: SignalDto[]): string[] {
  const mapped: Array<{ label: string; priority: number }> = [];
  const seen = new Set<string>();

  for (const sig of signals) {
    const known = SIGNAL_TAG_MAP[sig.key];
    let label = known?.label;
    const priority = known?.priority ?? 2;

    if (!label) {
      const words = sig.key
        .replace(/[_-]+/g, ' ')
        .trim()
        .split(/\s+/)
        .slice(0, 2)
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase());
      label = words.join(' ') || 'Risk Signal';
    }

    if (!seen.has(label)) {
      seen.add(label);
      mapped.push({ label, priority });
    }
  }

  return mapped
    .sort((a, b) => b.priority - a.priority)
    .slice(0, 3)
    .map((item) => item.label);
}

function conciseOrg(org: string): string {
  return org
    .replace(/\bNetherlands B\.V\.?/i, '')
    .replace(/\bOnline GmbH/i, '')
    .replace(/\bConnected Cloud/i, '')
    .replace(/\bAmazon\.com,\s*Inc\.?/i, 'Amazon AWS')
    .replace(/,\s*(Inc|LLC|Ltd)\.?/gi, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function computeVariantIndex(code: string): number {
  const a = code.charCodeAt(0) || 0;
  const b = code.charCodeAt(1) || 0;
  return (a * 7 + b * 3) % 5;
}

export function WorldThreatMap({
  geo,
  inspectedCountry,
  onSelectCountry,
  onSelectDomain,
  findings,
  activeDomain,
  onOpenDossier,
}: WorldThreatMapProps) {
  const shellRef = useRef<HTMLDivElement | null>(null);
  const globeMountRef = useRef<HTMLDivElement | null>(null);
  const globeRef = useRef<GlobeSceneHandle | null>(null);
  const initialFocusAppliedRef = useRef<boolean>(false);
  const disposal = useThreeDisposal();

  const [hoveredCountry, setHoveredCountry] = useState<GeoPointDto | null>(null);
  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);
  const [isFlownAway, setIsFlownAway] = useState<boolean>(false);

  const callbacksRef = useRef({
    onSelectCountry,
    onSelectDomain,
    hasFindings: Boolean(findings && findings.length > 0),
  });
  callbacksRef.current = {
    onSelectCountry,
    onSelectDomain,
    hasFindings: Boolean(findings && findings.length > 0),
  };

  const totalMapped = useMemo(
    () => geo.reduce((sum, g) => sum + g.count, 0),
    [geo]
  );
  const totalThreats = useMemo(
    () => geo.reduce((sum, g) => sum + g.threats, 0),
    [geo]
  );

  const selectCountryAndSync = (country: GeoPointDto) => {
    callbacksRef.current.onSelectCountry(country);
    if (country.domains.length > 0 && callbacksRef.current.hasFindings) {
      callbacksRef.current.onSelectDomain(country.domains[0]);
    }
    globeRef.current?.focusCountry(country, true);
  };

  useEffect(() => {
    const mountEl = globeMountRef.current;
    if (!mountEl) return;

    const handle = createThreatGlobe(mountEl, geo, {
      onSelectCountry: (country) => {
        selectCountryAndSync(country);
      },
      onHoverCountry: (country) => {
        setHoveredCountry(country);
      },
      onError: () => {
        setWebglUnavailable(true);
      },
    });

    globeRef.current = handle;
    const unregisterGlobe = disposal.registerHandle(handle);
    if (inspectedCountry) {
      handle.focusCountry(inspectedCountry, false);
      initialFocusAppliedRef.current = true;
    }

    return () => {
      unregisterGlobe();
      globeRef.current = null;
      initialFocusAppliedRef.current = false;
    };
    // Mount WebGL globe once; dynamic geo & selection sync via effects below
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [disposal]);

  useEffect(() => {
    globeRef.current?.setGeoData(geo);
  }, [geo]);

  useEffect(() => {
    if (!globeRef.current) return;
    if (initialFocusAppliedRef.current && inspectedCountry) {
      initialFocusAppliedRef.current = false;
      return;
    }
    globeRef.current.focusCountry(inspectedCountry, true);
  }, [inspectedCountry]);

  useEffect(() => {
    const shellEl = shellRef.current;
    if (!shellEl || typeof IntersectionObserver === 'undefined') return;

    const observer = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (!entry) return;
        const scrolledPastTop =
          entry.boundingClientRect.top < 0 && entry.intersectionRatio < 0.36;
        setIsFlownAway(scrolledPastTop);
      },
      {
        threshold: [0, 0.15, 0.28, 0.36, 0.5, 0.75, 1],
      }
    );

    observer.observe(shellEl);
    return () => observer.disconnect();
  }, []);

  const activeReadout = hoveredCountry ?? inspectedCountry;

  const activeFinding = useMemo<FindingDto | null>(() => {
    if (!findings || findings.length === 0 || !inspectedCountry) return null;
    if (activeDomain && inspectedCountry.domains.includes(activeDomain)) {
      const exact = findings.find((f) => f.domain === activeDomain);
      if (exact) return exact;
    }
    const primary = inspectedCountry.domains[0];
    if (primary) {
      const match = findings.find((f) => f.domain === primary);
      if (match) return match;
    }
    return (
      findings.find(
        (f) => f.facts?.country?.toUpperCase() === inspectedCountry.code.toUpperCase()
      ) ?? null
    );
  }, [findings, inspectedCountry, activeDomain]);

  const variantIndex = inspectedCountry ? computeVariantIndex(inspectedCountry.code) : 0;

  const handleResetView = () => {
    onSelectCountry(null);
    globeRef.current?.resetOverview(true);
  };

  const facts = activeFinding?.facts ?? null;
  const primaryIp = activeFinding ? getPrimaryIp(activeFinding) : '—';
  const signalTags = useMemo(
    () => (activeFinding ? conciseSignalTags(activeFinding.signals) : []),
    [activeFinding]
  );

  const asnLine = facts
    ? [facts.asn, facts.asn_org ? conciseOrg(facts.asn_org) : null]
        .filter(Boolean)
        .join(' · ') || 'Unattributed ASN'
    : inspectedCountry?.asns[0] || 'Unattributed ASN';

  const tlsAgeLine = facts
    ? `${facts.tls_issuer ? 'TLS Valid' : 'No TLS'} · ${
        facts.created_days_ago != null ? `${facts.created_days_ago}d` : 'N/A'
      }`
    : `${inspectedCountry?.count ?? 0} ${
        inspectedCountry?.count === 1 ? 'Target' : 'Targets'
      }`;

  const getRegionTier = (region: GeoPointDto): 'Critical' | 'Watch' | 'Low' => {
    // CP9.1F: prefer the evidence-aware severity carried on modern geo data.
    const tier = geoThreatLevel(region);
    if (tier === 'CRITICAL') return 'Critical';
    if (tier === 'HIGH' || tier === 'WATCH' || region.count >= 2) return 'Watch';
    return 'Low';
  };

  return (
    <div id="map-geo" className="map-pane active">
      <div
        ref={shellRef}
        className={`geo-globe-shell ${inspectedCountry ? 'has-selection' : ''} ${
          isFlownAway ? 'is-flown-away' : ''
        }`}
        data-variant={variantIndex}
      >
        {/* Full-bleed 3D Three.js Earth Viewport */}
        <div
          className="geo-globe-canvas-wrap"
          role="region"
          aria-label="Interactive 3D threat infrastructure globe"
        >
          <div ref={globeMountRef} className="geo-globe-mount" />

          {geo.length === 0 && !webglUnavailable && (
            <div className="geo-empty-state" role="status">
              <div className="geo-empty-title">No geographic attribution available</div>
              <p>
                Domains without trustworthy IP geolocation are not plotted.
                Registration and DNS evidence remain available in the Domains view.
              </p>
            </div>
          )}

          {webglUnavailable && (
            <div className="geo-globe-fallback">
              <div className="geo-fallback-title">3D Globe Unavailable</div>
              <p className="geo-fallback-copy">
                WebGL rendering is disabled in this browser context. Select a region to inspect its targets.
              </p>
            </div>
          )}
        </div>

        {/* BORDERLESS EDITORIAL HUD */}
        {!inspectedCountry ? (
          <>
            {geo.length > 0 && (
              <aside className="hud-zone hud-tl" aria-label="Mapped threat regions">
                <div className="hud-rule-head">
                  <span className="hud-kicker">REGIONS</span>
                  <span className="hud-count">{geo.length}</span>
                </div>
                <div className="hud-line-list" role="listbox" aria-label="Select region">
                  {geo.map((region) => {
                    const isHovered = hoveredCountry?.code === region.code;
                    const regionTier = getRegionTier(region);
                    return (
                      <button
                        key={region.code}
                        type="button"
                        role="option"
                        aria-selected={false}
                        aria-label={`${region.name} (${region.code}), ${regionTier} tier, ${region.count} ${
                          region.count === 1 ? 'domain' : 'domains'
                        }${region.threats > 0 ? `, ${region.threats} active` : ''}`}
                        className={`hud-line-btn ${isHovered ? 'is-hovered' : ''}`}
                        onMouseEnter={() => {
                          setHoveredCountry(region);
                          globeRef.current?.setHoveredCode(region.code);
                        }}
                        onMouseLeave={() => {
                          setHoveredCountry(null);
                          globeRef.current?.setHoveredCode(null);
                        }}
                        onFocus={() => {
                          setHoveredCountry(region);
                          globeRef.current?.setHoveredCode(region.code);
                        }}
                        onBlur={() => {
                          setHoveredCountry(null);
                          globeRef.current?.setHoveredCode(null);
                        }}
                        onClick={() => selectCountryAndSync(region)}
                      >
                        <span className="hud-region-label">
                          <span
                            className={`hud-tier-pin is-${regionTier.toLowerCase()}`}
                            aria-hidden="true"
                          />
                          <span className="hud-region-code">{region.code}</span>
                          <span className="hud-region-name">{region.name}</span>
                        </span>
                        <span className="hud-region-num">{region.count}</span>
                      </button>
                    );
                  })}
                </div>
              </aside>
            )}

            <div className="hud-zone hud-tr hud-align-right" aria-live="polite">
              {activeReadout ? (
                <>
                  <div className="hud-display-title">
                    {activeReadout.code} / {activeReadout.name.toUpperCase()}
                  </div>
                  <div className="hud-meta-line">
                    {activeReadout.count}{' '}
                    {activeReadout.count === 1 ? 'domain' : 'domains'}
                    {activeReadout.threats > 0 ? ` · ${activeReadout.threats} active` : ''}
                  </div>
                </>
              ) : (
                <>
                  <div className="hud-display-title">GLOBAL INFRASTRUCTURE</div>
                  <div className="hud-meta-line">
                    {geo.length} regions · {totalMapped} domains · {totalThreats} active
                  </div>
                </>
              )}
            </div>

            <div className="hud-zone hud-bl" aria-label="Risk tier legend">
              <div className="geo-legend">
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-crit" aria-hidden="true" />
                  <span>Critical</span>
                </span>
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-watch" aria-hidden="true" />
                  <span>Watch</span>
                </span>
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-low" aria-hidden="true" />
                  <span>Low</span>
                </span>
              </div>
            </div>
          </>
        ) : (
          <>
            {/* Top-Left: Region Switcher + Clickable Target Domains */}
            <aside
              key={`tl-${inspectedCountry.code}`}
              className="hud-zone hud-tl"
              aria-label="Selected region targets"
            >
              <div className="hud-rule-head">
                <span className="hud-kicker">
                  {inspectedCountry.code} / {inspectedCountry.name.toUpperCase()}
                </span>
                <button
                  type="button"
                  className="hud-reset-link"
                  onClick={handleResetView}
                  title="Return to globe overview"
                  aria-label="Return to global infrastructure overview"
                >
                  <RotateCcw size={11} aria-hidden="true" />
                  <span>Overview</span>
                </button>
              </div>

              {geo.length > 1 && (
                <div
                  className="hud-region-switcher"
                  role="group"
                  aria-label="Switch active region"
                >
                  {geo.map((region) => {
                    const isRegionActive = region.code === inspectedCountry.code;
                    const regionTier = getRegionTier(region);
                    return (
                      <button
                        key={region.code}
                        type="button"
                        aria-pressed={isRegionActive}
                        aria-label={`Switch region to ${region.name} (${region.code}), ${regionTier} tier, ${region.count} targets`}
                        title={`${region.name} (${region.count})`}
                        className={`hud-region-switch-btn ${isRegionActive ? 'is-active' : ''}`}
                        onMouseEnter={() => globeRef.current?.setHoveredCode(region.code)}
                        onMouseLeave={() => globeRef.current?.setHoveredCode(null)}
                        onClick={() => selectCountryAndSync(region)}
                      >
                        {region.code}
                      </button>
                    );
                  })}
                </div>
              )}

              <div className="hud-line-list" role="listbox" aria-label="Mapped domains">
                {inspectedCountry.domains.map((d) => {
                  const matchedFinding = findings?.find((f) => f.domain === d);
                  const tierLabel = matchedFinding ? formatPrimaryTier(matchedFinding) : 'OBSERVED';
                  const isCurrent = activeFinding
                    ? activeFinding.domain === d
                    : inspectedCountry.domains[0] === d;
                  return (
                    <button
                      key={d}
                      type="button"
                      role="option"
                      aria-selected={isCurrent}
                      aria-label={`Inspect ${d}, ${tierLabel} tier${
                        matchedFinding ? `, risk score ${matchedFinding.score}` : ''
                      }`}
                      className={`hud-line-btn ${isCurrent ? 'is-active' : ''}`}
                      onClick={() => onSelectDomain(d)}
                    >
                      <span className="hud-domain-text">
                        <DomainWithConfusables domain={d} />
                      </span>
                      <ArrowUpRight size={12} className="hud-inline-arrow" aria-hidden="true" />
                    </button>
                  );
                })}
              </div>
            </aside>

            {/* Top-Right: Unified Sharp Dark-Obsidian Telemetry Callout (Full IP, ASN, TLS, Risk & Tags) */}
            <aside
              key={`tr-${inspectedCountry.code}-${activeFinding?.domain ?? 'summary'}`}
              className="hud-zone hud-tr hud-telemetry-callout"
              aria-label="Selected target telemetry"
              aria-live="polite"
            >
              {activeFinding ? (
                <>
                  <div className="hud-callout-head">
                    <div className="hud-callout-identity">
                      <span className="hud-callout-kicker">
                        {inspectedCountry.code} · TARGET TELEMETRY
                      </span>
                      <div className="hud-domain-display">
                        <DomainWithConfusables domain={activeFinding.domain} />
                      </div>
                    </div>
                    <div className="hud-risk-line">
                      <span className="hud-risk-score" data-tier={activeFinding.tier}>
                        {activeFinding.score}
                      </span>
                      <span className="hud-risk-tag" data-tier={activeFinding.tier}>
                        {formatPrimaryTier(activeFinding)}
                      </span>
                    </div>
                  </div>

                  <dl className="hud-callout-specs">
                    <div className="hud-callout-spec-row">
                      <dt>IP</dt>
                      <dd className="hud-spec-primary">{primaryIp}</dd>
                    </div>
                    <div className="hud-callout-spec-row">
                      <dt>ASN</dt>
                      <dd className="hud-spec-secondary">{asnLine}</dd>
                    </div>
                    <div className="hud-callout-spec-row">
                      <dt>TLS</dt>
                      <dd className="hud-spec-tertiary">{tlsAgeLine}</dd>
                    </div>
                  </dl>

                  <div className="hud-callout-tags" aria-label="Classification signals">
                    {(signalTags.length > 0 ? signalTags : ['Active Node']).map((tag) => (
                      <span key={tag} className="hud-signal-tag">
                        {tag}
                      </span>
                    ))}
                  </div>

                  {onOpenDossier && (
                    <div className="hud-callout-actions">
                      <button
                        type="button"
                        className="hud-dossier-link"
                        onClick={() => onOpenDossier(activeFinding.domain)}
                      >
                        <span>Open Dossier</span>
                        <ArrowUpRight size={12} aria-hidden="true" />
                      </button>
                    </div>
                  )}
                </>
              ) : (
                <>
                  <div className="hud-callout-head">
                    <div className="hud-callout-identity">
                      <span className="hud-callout-kicker">{inspectedCountry.code} · REGION</span>
                      <div className="hud-domain-display">{inspectedCountry.name}</div>
                    </div>
                    <div className="hud-risk-line">
                      <span className="hud-risk-score" data-tier="HIGH">
                        {inspectedCountry.threats}
                      </span>
                      <span className="hud-risk-tag" data-tier="HIGH">
                        ACTIVE
                      </span>
                    </div>
                  </div>
                  <dl className="hud-callout-specs">
                    <div className="hud-callout-spec-row">
                      <dt>ASN</dt>
                      <dd className="hud-spec-secondary">{asnLine}</dd>
                    </div>
                    <div className="hud-callout-spec-row">
                      <dt>SCOPE</dt>
                      <dd className="hud-spec-tertiary">{tlsAgeLine}</dd>
                    </div>
                  </dl>
                </>
              )}
            </aside>

            {/* Bottom-Left: Borderless Compact Tier Legend */}
            <div className="hud-zone hud-bl" aria-label="Risk tier legend">
              <div className="geo-legend">
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-crit" aria-hidden="true" />
                  <span>Critical</span>
                </span>
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-watch" aria-hidden="true" />
                  <span>Watch</span>
                </span>
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-low" aria-hidden="true" />
                  <span>Low</span>
                </span>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
