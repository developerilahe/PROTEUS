import { useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../api/client.ts';
import { geoGraticule10, geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import type { FeatureCollection, Geometry } from 'geojson';
import type { GeometryCollection, Topology } from 'topojson-specification';
import worldAtlas from 'world-atlas/countries-110m.json';
import type { FindingDto, GeoPointDto } from '../types/proteus-api.ts';
import {
  CountryFlagBadge,
  countryCodeToFlag,
  DomainWithConfusables,
  formatPrimaryTier,
  geoThreatLevel,
} from './workbench/shared.tsx';

interface D3ThreatMapProps {
  geo: GeoPointDto[];
  findings?: FindingDto[];
  statusMessage?: string | null;
}

interface TooltipState {
  country: GeoPointDto;
  left: number;
  top: number;
}

const MAP_WIDTH = 1000;
const MAP_HEIGHT = 500;

const ISO2_TO_NUMERIC: Record<string, string> = {
  AE: '784', AR: '032', AT: '040', AU: '036', AZ: '031', BE: '056', BG: '100',
  BR: '076', BY: '112', CA: '124', CH: '756', CL: '152', CN: '156', CO: '170',
  CZ: '203', DE: '276', DK: '208', EE: '233', EG: '818', ES: '724', FI: '246',
  FR: '250', GB: '826', GE: '268', GR: '300', HK: '344', HR: '191', HU: '348',
  ID: '360', IE: '372', IL: '376', IN: '356', IR: '364', IS: '352', IT: '380',
  JP: '392', KR: '410', KZ: '398', LT: '440', LU: '442', LV: '428', MA: '504',
  MD: '498', MX: '484', MY: '458', NG: '566', NL: '528', NO: '578', NZ: '554',
  PA: '591', PH: '608', PK: '586', PL: '616', PT: '620', QA: '634', RO: '642',
  RS: '688', RU: '643', SA: '682', SC: '690', SE: '752', SG: '702', SK: '703',
  TH: '764', TR: '792', TW: '158', UA: '804', US: '840', UZ: '860', VN: '704',
  ZA: '710',
};


const BRIEFING_COORDS: Record<string, [number, number]> = {
  US: [0.22, 0.38],
  GB: [0.49, 0.25],
  DE: [0.52, 0.27],
  NL: [0.51, 0.26],
  FR: [0.50, 0.29],
  RU: [0.68, 0.22],
  CN: [0.76, 0.38],
  AZ: [0.62, 0.33],
  TR: [0.58, 0.34],
  JP: [0.85, 0.37],
  SG: [0.77, 0.57],
  BR: [0.33, 0.66],
  IN: [0.70, 0.46],
};

function coordsToLonLat(coords: [number, number]): [number, number] {
  const lon = coords[0] * 360 - 180;
  const lat = 90 - coords[1] * 180;
  return [lon, lat];
}

function getTierMeta(geo: GeoPointDto): { label: string; pinClass: string; tipClass: string } {
  const severity = geoThreatLevel(geo);
  if (severity === 'CRITICAL' || severity === 'HIGH') {
    return { label: 'High / Critical', pinClass: 'pin-crit', tipClass: 'is-crit' };
  }
  if (severity === 'WATCH') {
    return { label: 'Medium / Watch', pinClass: 'pin-watch', tipClass: 'is-watch' };
  }
  return { label: 'Low / Baseline', pinClass: 'pin-low', tipClass: 'is-low' };
}

export function D3ThreatMap({ geo, findings = [], statusMessage = null }: D3ThreatMapProps) {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const tooltipRef = useRef<HTMLDivElement | null>(null);

  const [tooltip, setTooltip] = useState<TooltipState | null>(null);
  const [inspectedCountry, setInspectedCountry] = useState<GeoPointDto | null>(null);

  const { projection, spherePath, graticulePath, countryFeatures } = useMemo(() => {
    const topology = worldAtlas as unknown as Topology<{
      countries: GeometryCollection;
    }>;
    const countries = feature(
      topology,
      topology.objects.countries
    ) as unknown as FeatureCollection<Geometry>;

    const proj = geoNaturalEarth1().fitExtent(
      [
        [18, 18],
        [MAP_WIDTH - 18, MAP_HEIGHT - 18],
      ],
      countries
    );
    const pathGen = geoPath(proj);

    return {
      projection: proj,
      spherePath: pathGen({ type: 'Sphere' }) ?? '',
      graticulePath: pathGen(geoGraticule10()) ?? '',
      countryFeatures: countries.features.map((feat, idx) => ({
        id: feat.id != null ? String(feat.id) : `c-${idx}`,
        d: pathGen(feat) ?? '',
      })),
    };
  }, []);

  const activeNumericIds = useMemo(() => {
    const ids = new Set<string>();
    for (const g of effectiveGeo) {
      const numeric = ISO2_TO_NUMERIC[g.code.toUpperCase()];
      if (numeric) ids.add(numeric);
    }
    return ids;
  }, [geo]);

  const projectedPins = useMemo(() => {
    const raw = effectiveGeo
      .map((g) => {
        const pt = projection(coordsToLonLat(g.coords));
        const x = pt ? pt[0] : g.coords[0] * MAP_WIDTH;
        const y = pt ? pt[1] : g.coords[1] * MAP_HEIGHT;
        const r = Math.max(6, Math.min(28, 6 + g.count * 1.5));
        const tier = getTierMeta(g);
        return { geo: g, x, y, r, tier, labelY: y - r - 8 };
      })
      .sort((a, b) => a.geo.count - b.geo.count);

    // Prevent SVG pin labels from overlapping in dense clusters (e.g. EU)
    const placed: Array<{ x: number; y: number }> = [];
    for (const pin of raw) {
      let candidateY = pin.y - pin.r - 8;
      if (candidateY < 18) candidateY = pin.y + pin.r + 16;
      const collides = (lx: number, ly: number) =>
        placed.some((p) => Math.abs(p.x - lx) < 68 && Math.abs(p.y - ly) < 18);

      if (collides(pin.x, candidateY)) {
        const belowY = pin.y + pin.r + 16;
        if (!collides(pin.x, belowY)) {
          candidateY = belowY;
        } else {
          candidateY = candidateY - 18;
        }
      }
      pin.labelY = Math.max(16, Math.min(MAP_HEIGHT - 12, candidateY));
      placed.push({ x: pin.x, y: pin.labelY });
    }
    return raw;
  }, [effectiveGeo, projection]);

  const findingByDomain = useMemo(() => {
    const map = new Map<string, FindingDto>();
    for (const f of findings) {
      map.set(f.domain, f);
    }
    return map;
  }, [findings]);

  const totalDomains = useMemo(
    () => effectiveGeo.reduce((sum, g) => sum + g.count, 0),
    [effectiveGeo]
  );
  const totalThreats = useMemo(
    () => effectiveGeo.reduce((sum, g) => sum + g.threats, 0),
    [effectiveGeo]
  );

  const computeTooltipPosition = (
    clientX: number | null,
    clientY: number | null,
    svgX: number,
    svgY: number
  ) => {
    const stageEl = stageRef.current;
    const svgEl = svgRef.current;
    if (!stageEl || !svgEl) return { left: 16, top: 16 };

    const stageRect = stageEl.getBoundingClientRect();
    const svgRect = svgEl.getBoundingClientRect();
    if (!stageRect.width || !stageRect.height) return { left: 16, top: 16 };

    let anchorX: number;
    let anchorY: number;
    if (clientX !== null && clientY !== null) {
      anchorX = clientX - stageRect.left;
      anchorY = clientY - stageRect.top;
    } else {
      anchorX = svgRect.left - stageRect.left + (svgX / MAP_WIDTH) * svgRect.width;
      anchorY = svgRect.top - stageRect.top + (svgY / MAP_HEIGHT) * svgRect.height;
    }

    const tipW = tooltipRef.current?.offsetWidth || 240;
    const tipH = tooltipRef.current?.offsetHeight || 116;
    const pad = 10;
    const offset = 14;

    let left = anchorX + offset;
    if (left + tipW + pad > stageRect.width) {
      left = anchorX - tipW - offset;
    }
    left = Math.max(pad, Math.min(stageRect.width - tipW - pad, left));

    let top = anchorY - tipH - offset;
    if (top < pad) {
      top = anchorY + offset;
    }
    top = Math.max(pad, Math.min(stageRect.height - tipH - pad, top));

    return { left: Math.round(left), top: Math.round(top) };
  };

  const showTooltip = (
    country: GeoPointDto,
    svgX: number,
    svgY: number,
    clientX: number | null,
    clientY: number | null
  ) => {
    const pos = computeTooltipPosition(clientX, clientY, svgX, svgY);
    setTooltip({ country, left: pos.left, top: pos.top });
  };

  const hideTooltip = () => setTooltip(null);


  const [dailyBriefing, setDailyBriefing] = useState<{
    cache_date?: string;
    cached?: boolean;
    countries?: Array<{
      country_code?: string;
      country?: string;
      details?: string;
      news_links?: Array<{ title?: string; url?: string; source?: string }>;
    }>;
    news_links?: Array<{ title?: string; url?: string; source?: string }>;
  } | null>(null);

  useEffect(() => {
    const todayKey = `proteus_daily_map_${new Date().toISOString().slice(0, 10)}`;
    try {
      const saved = sessionStorage.getItem(todayKey);
      if (saved) {
        setDailyBriefing(JSON.parse(saved));
        return;
      }
    } catch {
      // ignore storage errors
    }

    let cancelled = false;
    const seed = findings[0]?.candidate?.registrable || geo[0]?.domains?.[0] || 'example.com';
    apiFetch(`/api/threat-map/daily?seed_domain=${encodeURIComponent(seed)}&max_hops=1&max_extra_searches=2`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (cancelled || !data || typeof data !== 'object') return;
        setDailyBriefing(data);
        try {
          sessionStorage.setItem(todayKey, JSON.stringify(data));
        } catch {
          // ignore storage errors
        }
      })
      .catch(() => {
        // leave empty when backend is offline
      });

    return () => {
      cancelled = true;
    };
  }, []);


  const effectiveGeo = useMemo<GeoPointDto[]>(() => {
    if (geo && geo.length > 0) return geo;
    const list = dailyBriefing?.countries ?? [];
    return list
      .filter((c) => c.country_code || c.country)
      .slice(0, 12)
      .map((c, idx) => {
        const code = (c.country_code || 'XX').toUpperCase();
        const coords = BRIEFING_COORDS[code] ?? [0.5 + ((idx % 5) - 2) * 0.08, 0.42];
        const count = Math.max(1, Number((c as { domain_count?: number }).domain_count ?? 1));
        const score = Number((c as { risk_score?: number }).risk_score ?? 55);
        return {
          code,
          name: c.country || code,
          coords,
          count,
          threats: score >= 50 ? count : 0,
          risk_score: score,
          asns: [],
          domains: [],
        } as GeoPointDto;
      });
  }, [geo, dailyBriefing]);

  const activeTier = tooltip ? getTierMeta(tooltip.country) : null;

  return (
    <div className="d3-threat-map-wrap">
      <div ref={stageRef} className="d3-world-map-stage">
        <svg
          ref={svgRef}
          className="d3-world-svg"
          viewBox={`0 0 ${MAP_WIDTH} ${MAP_HEIGHT}`}
          preserveAspectRatio="xMidYMid meet"
          role="group"
          aria-label="D3 geographic distribution of detected lookalike domains"
          onMouseLeave={hideTooltip}
        >
          <path d={spherePath} className="d3-map-sphere" />
          <path d={graticulePath} className="d3-map-graticule" />

          <g>
            {countryFeatures.map((c) => (
              <path
                key={c.id}
                d={c.d}
                className={`d3-map-country${activeNumericIds.has(c.id) ? ' is-active' : ''}`}
              />
            ))}
          </g>

          <g id="country-pins">
            {projectedPins.map(({ geo: g, x, y, r, tier, labelY }) => {
              const isSelected = inspectedCountry?.code === g.code;
              const flag = countryCodeToFlag(g.code);
              const threatWord =
                g.threats > 3
                  ? 'High or critical cluster'
                  : g.threats > 0
                    ? 'Medium or watch threat'
                    : 'Low baseline';
              return (
                <g
                  key={g.code}
                  className={`d3-pin${isSelected ? ' is-selected' : ''}`}
                  tabIndex={0}
                  role="button"
                  aria-label={`${g.name} (${g.code}): ${g.count} sites, ${g.threats} threats, ${threatWord}`}
                  onMouseEnter={(e) => showTooltip(g, x, y, e.clientX, e.clientY)}
                  onMouseMove={(e) => showTooltip(g, x, y, e.clientX, e.clientY)}
                  onMouseLeave={hideTooltip}
                  onFocus={() => showTooltip(g, x, y, null, null)}
                  onBlur={hideTooltip}
                  onClick={() => setInspectedCountry(g)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setInspectedCountry(g);
                    }
                  }}
                >
                  <circle
                    cx={x}
                    cy={y}
                    r={r + 5}
                    className={`d3-pin-halo ${tier.pinClass}`}
                  />
                  <circle
                    cx={x}
                    cy={y}
                    r={r}
                    className={`d3-pin-circle ${tier.pinClass}`}
                    opacity={0.9}
                  />
                  <text x={x} y={labelY} textAnchor="middle" className="d3-pin-label">
                    {flag !== '--' ? `${flag} ` : ''}{g.code} · {g.count}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>

        {geo.length === 0 && (
          <div className="d3-geo-empty-overlay">
            {statusMessage ?? 'No geographic IP attributions resolved for this scan yet.'}
          </div>
        )}

        <div
          ref={tooltipRef}
          className={`d3-geo-tooltip${tooltip ? ' visible' : ''}`}
          style={tooltip ? { left: `${tooltip.left}px`, top: `${tooltip.top}px` } : undefined}
          role="tooltip"
          aria-hidden={!tooltip}
        >
          {tooltip && activeTier && (
            <>
              <div className="d3-geo-tooltip-head">
                <span className="d3-geo-tooltip-country">
                  <CountryFlagBadge code={tooltip.country.code} /> {tooltip.country.name} ({tooltip.country.code})
                </span>
                <span className={`d3-geo-tooltip-tier ${activeTier.tipClass}`}>
                  {activeTier.label}
                </span>
              </div>
              <div className="d3-geo-tooltip-stats">
                <span className="d3-geo-tooltip-stat">
                  <strong>{tooltip.country.count}</strong>{' '}
                  {tooltip.country.count === 1 ? 'site' : 'sites'}
                </span>
                <span className="d3-geo-tooltip-stat">
                  <strong>{tooltip.country.threats}</strong>{' '}
                  {tooltip.country.threats === 1 ? 'active threat' : 'active threats'}
                </span>
              </div>
              {tooltip.country.asns.length > 0 && (
                <div className="d3-geo-tooltip-meta">
                  ASN: {tooltip.country.asns.slice(0, 2).join(', ')}
                </div>
              )}
              {tooltip.country.domains.length > 0 && (
                <div className="d3-geo-tooltip-meta">
                  Hosts: {tooltip.country.domains.slice(0, 2).join(', ')}
                  {tooltip.country.domains.length > 2
                    ? ` +${tooltip.country.domains.length - 2} more`
                    : ''}
                </div>
              )}
              <div className="d3-geo-tooltip-hint">Click pin for full dossier</div>
            </>
          )}
        </div>
      </div>

      <div className="d3-geo-legend">
        <div className="d3-legend-item">
          <div className="d3-legend-dot is-crit" />
          <span>High / Critical</span>
        </div>
        <div className="d3-legend-item">
          <div className="d3-legend-dot is-watch" />
          <span>Medium / Watch</span>
        </div>
        <div className="d3-legend-item">
          <div className="d3-legend-dot is-low" />
          <span>Low / Clean</span>
        </div>
        <div className="d3-legend-summary">
          {effectiveGeo.length} {effectiveGeo.length === 1 ? 'country' : 'countries'} · {totalDomains} domains ·{' '}
          {totalThreats} active threats
        </div>
      </div>

      {inspectedCountry && (
        <div className="d3-geo-inspector" role="region" aria-label="Selected country threat details">
          <div className="d3-geo-inspector-head">
            <strong className="d3-geo-inspector-title">
              <CountryFlagBadge code={inspectedCountry.code} /> {inspectedCountry.name} ({inspectedCountry.code})
            </strong>
            <div className="d3-geo-inspector-meta">
              <span className="d3-geo-inspector-badge">
                {inspectedCountry.count} domains · {inspectedCountry.threats} threats
              </span>
              <button
                type="button"
                className="d3-geo-inspector-close"
                onClick={() => setInspectedCountry(null)}
              >
                Close
              </button>
            </div>
          </div>
          <div className="d3-geo-inspector-asns">
            ASNs: {inspectedCountry.asns.length > 0 ? inspectedCountry.asns.join(', ') : 'N/A'}
          </div>
          <div className="d3-geo-inspector-domains">
            {inspectedCountry.domains.map((domainName) => {
              const finding = findingByDomain.get(domainName);
              const domainCode = finding?.facts?.country ?? inspectedCountry.code;
              return (
                <div key={domainName} className="d3-geo-domain-item">
                  <span className="d3-geo-domain-host">
                    <CountryFlagBadge code={domainCode} />
                    <DomainWithConfusables domain={domainName} />
                  </span>
                  {finding && (
                    <span className={`d3-geo-domain-score tier-${finding.primary_threat_tier ?? finding.tier}`}>
                      {formatPrimaryTier(finding)}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {dailyBriefing && ((dailyBriefing.countries && dailyBriefing.countries.length > 0) || (dailyBriefing.news_links && dailyBriefing.news_links.length > 0)) && (
        <div className="d3-geo-inspector" role="region" aria-label="Daily threat map briefing and news">
          <div className="d3-geo-inspector-head">
            <strong className="d3-geo-inspector-title">
              Daily Threat Briefing ({dailyBriefing.cache_date || 'today'})
            </strong>
            <div className="d3-geo-inspector-meta">
              <span className="d3-geo-inspector-badge">
                {dailyBriefing.cached ? 'Cached (1x/day)' : 'Fresh'}
              </span>
            </div>
          </div>

          {dailyBriefing.countries && dailyBriefing.countries.length > 0 && (
            <div className="d3-geo-inspector-domains">
              {dailyBriefing.countries.slice(0, 6).map((c, idx) => (
                <div key={`${c.country_code || c.country || 'c'}-${idx}`} className="d3-geo-domain-item">
                  <span className="d3-geo-domain-host">
                    {c.country_code && <CountryFlagBadge code={c.country_code} />}
                    <strong>{c.country || c.country_code || 'Region'}</strong>
                    {c.details ? ` — ${c.details}` : ''}
                  </span>
                </div>
              ))}
            </div>
          )}

          {dailyBriefing.news_links && dailyBriefing.news_links.length > 0 && (
            <div className="d3-geo-inspector-asns">
              News:{' '}
              {dailyBriefing.news_links.slice(0, 5).map((item, i) => (
                <span key={`${item.url || i}-${i}`}>
                  {i > 0 && ' · '}
                  {item.url ? (
                    <a href={item.url} target="_blank" rel="noreferrer">
                      {item.title || item.source || 'Headline'}
                    </a>
                  ) : (
                    item.title || 'Headline'
                  )}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

    </div>
  );
}

