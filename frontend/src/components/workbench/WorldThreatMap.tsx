import { useMemo, useState } from 'react';
import { geoGraticule10, geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import type { GeoJsonProperties, Geometry } from 'geojson';
import type { Topology, GeometryCollection } from 'topojson-specification';
import worldAtlas from 'world-atlas/countries-110m.json';
import type { GeoPointDto } from '../../types/proteus-api.ts';
import { DomainWithConfusables } from './shared.tsx';

interface WorldThreatMapProps {
  geo: GeoPointDto[];
  inspectedCountry: GeoPointDto | null;
  onSelectCountry: (country: GeoPointDto | null) => void;
  onSelectDomain: (domain: string) => void;
}

interface CountryProps extends Record<string, unknown> {
  name?: string;
}

type MapFocus = 'global' | 'europe';

const ISO2_TO_NUMERIC: Record<string, string> = {
  AE: '784',
  AR: '032',
  AT: '040',
  AU: '036',
  AZ: '031',
  BE: '056',
  BG: '100',
  BR: '076',
  BY: '112',
  CA: '124',
  CH: '756',
  CL: '152',
  CN: '156',
  CO: '170',
  CZ: '203',
  DE: '276',
  DK: '208',
  EE: '233',
  EG: '818',
  ES: '724',
  FI: '246',
  FR: '250',
  GB: '826',
  GE: '268',
  GR: '300',
  HK: '344',
  HR: '191',
  HU: '348',
  ID: '360',
  IE: '372',
  IL: '376',
  IN: '356',
  IR: '364',
  IS: '352',
  IT: '380',
  JP: '392',
  KR: '410',
  KZ: '398',
  LT: '440',
  LU: '442',
  LV: '428',
  MA: '504',
  MD: '498',
  MX: '484',
  MY: '458',
  NG: '566',
  NL: '528',
  NO: '578',
  NZ: '554',
  PA: '591',
  PH: '608',
  PK: '586',
  PL: '616',
  PT: '620',
  QA: '634',
  RO: '642',
  RS: '688',
  RU: '643',
  SA: '682',
  SE: '752',
  SG: '702',
  SK: '703',
  TH: '764',
  TR: '792',
  TW: '158',
  UA: '804',
  US: '840',
  UZ: '860',
  VN: '704',
  ZA: '710',
};

const SVG_WIDTH = 1080;
const SVG_HEIGHT = 440;

const EUROPE_BOUNDS: GeoJSON.MultiPoint = {
  type: 'MultiPoint',
  coordinates: [
    [-14, 35],
    [30, 35],
    [30, 64],
    [-14, 64],
  ],
};

function toLonLat(coords: [number, number]): [number, number] {
  const lon = coords[0] * 360 - 180;
  const lat = 90 - coords[1] * 180;
  return [lon, lat];
}

function isInEurope([lon, lat]: [number, number]): boolean {
  return lon >= -14 && lon <= 32 && lat >= 35 && lat <= 68;
}

function pinSeverity(g: GeoPointDto): 'crit' | 'watch' | 'low' {
  if (g.threats > 3) return 'crit';
  if (g.threats > 0) return 'watch';
  return 'low';
}

interface PlacedLabel {
  lx: number;
  ly: number;
  anchor: 'start' | 'middle' | 'end';
  needsLeader: boolean;
}

interface RectBox {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

function boxesOverlap(a: RectBox, b: RectBox, pad = 14): boolean {
  return !(
    a.x2 + pad < b.x1 ||
    a.x1 - pad > b.x2 ||
    a.y2 + pad < b.y1 ||
    a.y1 - pad > b.y2
  );
}

function segmentIntersectsBox(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  box: RectBox,
  pad = 4
): boolean {
  const minX = box.x1 - pad;
  const maxX = box.x2 + pad;
  const minY = box.y1 - pad;
  const maxY = box.y2 + pad;
  let t0 = 0;
  let t1 = 1;
  const dx = x2 - x1;
  const dy = y2 - y1;
  const checks: [number, number][] = [
    [-dx, x1 - minX],
    [dx, maxX - x1],
    [-dy, y1 - minY],
    [dy, maxY - y1],
  ];
  for (const [p, q] of checks) {
    if (Math.abs(p) < 1e-6) {
      if (q < 0) return false;
    } else {
      const r = q / p;
      if (p < 0) {
        if (r > t1) return false;
        if (r > t0) t0 = r;
      } else {
        if (r < t0) return false;
        if (r < t1) t1 = r;
      }
    }
  }
  return t0 <= t1;
}

function computeLabelBox(
  lx: number,
  ly: number,
  anchor: 'start' | 'middle' | 'end',
  width: number
): RectBox {
  const height = 20;
  const x1 =
    anchor === 'middle'
      ? lx - width / 2
      : anchor === 'start'
        ? lx
        : lx - width;
  return {
    x1,
    y1: ly - height + 4,
    x2: x1 + width,
    y2: ly + 4,
  };
}

interface LabelCandidate {
  dx: number;
  dy: number;
  anchor: 'start' | 'middle' | 'end';
  dist: number;
  ux: number;
  uy: number;
}

const RADIAL_CANDIDATES: LabelCandidate[] = (() => {
  const list: LabelCandidate[] = [];
  const radii = [26, 48, 74, 102, 130];
  const anglesDeg = [
    -90, -145, -35, 180, 0, 145, 35, 90, -115, -65, 115, 65, -165, -15, 165, 15,
  ];
  for (const rad of radii) {
    for (const deg of anglesDeg) {
      const th = (deg * Math.PI) / 180;
      const ux = Math.cos(th);
      const uy = Math.sin(th);
      const dx = Math.round(ux * rad);
      const dy = Math.round(uy * rad);
      const anchor: 'start' | 'middle' | 'end' =
        ux > 0.35 ? 'start' : ux < -0.35 ? 'end' : 'middle';
      list.push({ dx, dy, anchor, dist: rad, ux, uy });
    }
  }
  return list;
})();

export function WorldThreatMap({
  geo,
  inspectedCountry,
  onSelectCountry,
  onSelectDomain,
}: WorldThreatMapProps) {
  const [hoveredCode, setHoveredCode] = useState<string | null>(null);
  const [focusMode, setFocusMode] = useState<MapFocus>('global');

  const europeCount = useMemo(
    () => geo.filter((g) => isInEurope(toLonLat(g.coords))).length,
    [geo]
  );

  const effectiveFocus: MapFocus =
    focusMode === 'europe' && europeCount > 0 ? 'europe' : 'global';

  const mapGeometry = useMemo(() => {
    const topology = worldAtlas as unknown as Topology<{
      countries: GeometryCollection<CountryProps>;
    }>;
    const fc = feature(topology, topology.objects.countries);
    // Exclude Antarctica ('010') so populated landmasses fill the canvas cleanly
    const features = fc.features.filter((f) => String(f.id ?? '') !== '010');
    const worldLandCollection = {
      type: 'FeatureCollection',
      features,
    } as GeoJSON.FeatureCollection<Geometry, CountryProps>;

    const projection =
      effectiveFocus === 'europe'
        ? geoNaturalEarth1().fitExtent(
            [
              [36, 22],
              [SVG_WIDTH - 36, SVG_HEIGHT - 22],
            ],
            EUROPE_BOUNDS
          )
        : geoNaturalEarth1().fitExtent(
            [
              [28, 18],
              [SVG_WIDTH - 28, SVG_HEIGHT - 18],
            ],
            worldLandCollection
          );

    const pathGen = geoPath(projection);
    const spherePath = pathGen({ type: 'Sphere' }) ?? '';
    const graticulePath = pathGen(geoGraticule10()) ?? '';

    const countries = features.map((f, index) => ({
      id: String(f.id ?? index),
      name: String((f.properties as GeoJsonProperties & CountryProps)?.name ?? ''),
      d: pathGen(f as GeoJSON.Feature<Geometry, CountryProps>) ?? '',
    }));

    return { projection, spherePath, graticulePath, countries };
  }, [effectiveFocus]);

  const sortedGeo = useMemo(
    () =>
      [...geo].sort((a, b) => {
        if (b.threats !== a.threats) return b.threats - a.threats;
        return b.count - a.count;
      }),
    [geo]
  );

  const projectedPins = useMemo(() => {
    const rawPins = sortedGeo
      .map((g) => {
        const lonLat = toLonLat(g.coords);
        if (effectiveFocus === 'europe' && !isInEurope(lonLat)) {
          return null;
        }
        const pt = mapGeometry.projection(lonLat);
        if (!pt) return null;
        return {
          geo: g,
          x: pt[0],
          y: pt[1],
          r:
            effectiveFocus === 'europe'
              ? Math.max(6, Math.min(10, 5.2 + Math.sqrt(g.count) * 1.8))
              : Math.max(4.6, Math.min(8.2, 4.0 + Math.sqrt(g.count) * 1.4)),
          severity: pinSeverity(g),
          numericId: ISO2_TO_NUMERIC[g.code.toUpperCase()] ?? '',
        };
      })
      .filter((p): p is NonNullable<typeof p> => p !== null);

    // Reserve every pin footprint first so labels never overlap another marker
    const placedBoxes: RectBox[] = rawPins.map((p) => ({
      x1: p.x - p.r - 6,
      y1: p.y - p.r - 6,
      x2: p.x + p.r + 6,
      y2: p.y + p.r + 6,
    }));

    return rawPins.map((pin, pinIdx) => {
      const labelText = `${pin.geo.code} · ${pin.geo.count}`;
      const labelW = Math.max(58, labelText.length * 7.8 + 8);

      // Detect nearby cluster centroid so crowded pins fan cleanly outward
      const neighbors = rawPins.filter(
        (other) =>
          other.geo.code !== pin.geo.code &&
          Math.hypot(other.x - pin.x, other.y - pin.y) < 110
      );

      let outX = 0;
      let outY = -1;
      if (neighbors.length > 0) {
        let sumDx = 0;
        let sumDy = 0;
        for (const n of neighbors) {
          const dx = pin.x - n.x;
          const dy = pin.y - n.y;
          const d = Math.max(1, Math.hypot(dx, dy));
          sumDx += dx / d;
          sumDy += dy / d;
        }
        const mag = Math.hypot(sumDx, sumDy);
        if (mag > 0.05) {
          outX = sumDx / mag;
          outY = sumDy / mag;
        }
      }

      // Rank candidates: prefer closer labels unless crowded, then align outward from cluster
      const rankedCandidates = [...RADIAL_CANDIDATES].sort((a, b) => {
        const aMinDist = neighbors.length > 0 && a.dist < 42 ? 1 : 0;
        const bMinDist = neighbors.length > 0 && b.dist < 42 ? 1 : 0;
        if (aMinDist !== bMinDist) return aMinDist - bMinDist;

        const aAlign = a.ux * outX + a.uy * outY;
        const bAlign = b.ux * outX + b.uy * outY;
        const aCost = a.dist - aAlign * (neighbors.length > 0 ? 48 : 8);
        const bCost = b.dist - bAlign * (neighbors.length > 0 ? 48 : 8);
        return aCost - bCost;
      });

      const fallbackAnchor: 'start' | 'middle' | 'end' =
        outX > 0.35 ? 'start' : outX < -0.35 ? 'end' : 'middle';
      let chosen: PlacedLabel = {
        lx: Math.max(24, Math.min(SVG_WIDTH - 24 - labelW, pin.x + Math.round(outX * 68))),
        ly: Math.max(24, Math.min(SVG_HEIGHT - 20, pin.y + Math.round(outY * 68))),
        anchor: fallbackAnchor,
        needsLeader: true,
      };
      let chosenBox = computeLabelBox(chosen.lx, chosen.ly, chosen.anchor, labelW);

      for (const cand of rankedCandidates) {
        const lx = pin.x + cand.dx;
        const ly = pin.y + cand.dy;
        const box = computeLabelBox(lx, ly, cand.anchor, labelW);

        if (
          box.x1 < 22 ||
          box.x2 > SVG_WIDTH - 22 ||
          box.y1 < 18 ||
          box.y2 > SVG_HEIGHT - 18
        ) {
          continue;
        }

        const collides = placedBoxes.some((existing) => boxesOverlap(box, existing, 14));
        if (collides) continue;

        const leaderX =
          cand.anchor === 'start' ? lx - 4 : cand.anchor === 'end' ? lx + 4 : lx;
        const crossesOther = placedBoxes.some(
          (existing, idx) =>
            idx !== pinIdx && segmentIntersectsBox(pin.x, pin.y, leaderX, ly - 4, existing, 5)
        );
        if (crossesOther) continue;

        chosen = {
          lx,
          ly,
          anchor: cand.anchor,
          needsLeader: cand.dist > 28 || neighbors.length > 0,
        };
        chosenBox = box;
        break;
      }

      placedBoxes.push(chosenBox);
      return {
        ...pin,
        labelText,
        label: chosen,
      };
    });
  }, [sortedGeo, mapGeometry, effectiveFocus]);

  const pinByNumericId = useMemo(() => {
    const map = new Map<string, GeoPointDto>();
    for (const p of projectedPins) {
      if (p.numericId) map.set(p.numericId, p.geo);
    }
    return map;
  }, [projectedPins]);

  // Subtle infrastructure connection arcs from primary hotspot to visible hubs
  const networkArcs = useMemo(() => {
    const active = projectedPins.filter((p) => p.geo.threats > 0);
    if (active.length < 2) return [];
    const hub = active[0];
    return active.slice(1, 7).map((target) => {
      const mx = (hub.x + target.x) / 2;
      const my = (hub.y + target.y) / 2;
      const dist = Math.hypot(target.x - hub.x, target.y - hub.y);
      const lift = Math.min(72, Math.max(18, dist * 0.18));
      return {
        key: `${hub.geo.code}-${target.geo.code}`,
        d: `M ${hub.x.toFixed(1)} ${hub.y.toFixed(1)} Q ${mx.toFixed(1)} ${(my - lift).toFixed(1)} ${target.x.toFixed(1)} ${target.y.toFixed(1)}`,
        isFocused:
          inspectedCountry?.code === target.geo.code ||
          inspectedCountry?.code === hub.geo.code,
      };
    });
  }, [projectedPins, inspectedCountry]);

  const totalMapped = useMemo(
    () => geo.reduce((sum, g) => sum + g.count, 0),
    [geo]
  );
  const totalThreats = useMemo(
    () => geo.reduce((sum, g) => sum + g.threats, 0),
    [geo]
  );

  const activeReadout = useMemo(() => {
    if (hoveredCode) {
      return sortedGeo.find((g) => g.code === hoveredCode) ?? inspectedCountry;
    }
    return inspectedCountry;
  }, [hoveredCode, sortedGeo, inspectedCountry]);

  return (
    <div id="map-geo" className="map-pane active">
      <div className="threat-map-layout">
        {/* Top Bar: Active Telemetry Readout + Global / Europe Cluster Focus */}
        <div className="geo-top-toolbar">
          <div className="geo-readout-bar" aria-live="polite">
            {activeReadout ? (
              <>
                <div className="geo-readout-main">
                  <span className="geo-readout-code">{activeReadout.code}</span>
                  <span className="geo-readout-name">{activeReadout.name}</span>
                  <span className="geo-readout-sep" aria-hidden="true">
                    ·
                  </span>
                  <span className="geo-readout-provider">
                    {activeReadout.asns[0] || 'Unattributed ASN'}
                  </span>
                </div>
                <div className="geo-readout-metrics">
                  <span>
                    {activeReadout.count}{' '}
                    {activeReadout.count === 1 ? 'domain' : 'domains'}
                  </span>
                  {activeReadout.threats > 0 && (
                    <span className="geo-readout-active">
                      {activeReadout.threats} active
                    </span>
                  )}
                </div>
              </>
            ) : (
              <>
                <div className="geo-readout-main">
                  <span className="geo-readout-name">Global Infrastructure</span>
                  <span className="geo-readout-sep" aria-hidden="true">
                    ·
                  </span>
                  <span className="geo-readout-provider">
                    {geo.length} regions · {totalMapped} domains
                  </span>
                </div>
                {totalThreats > 0 && (
                  <div className="geo-readout-metrics">
                    <span className="geo-readout-active">{totalThreats} active</span>
                  </div>
                )}
              </>
            )}
          </div>

          {europeCount > 1 && (
            <div className="geo-focus-switch" role="group" aria-label="Map region zoom">
              <button
                type="button"
                className={`geo-focus-btn ${effectiveFocus === 'global' ? 'is-active' : ''}`}
                onClick={() => setFocusMode('global')}
              >
                Global
              </button>
              <button
                type="button"
                className={`geo-focus-btn ${effectiveFocus === 'europe' ? 'is-active' : ''}`}
                onClick={() => setFocusMode('europe')}
              >
                Europe Cluster
              </button>
            </div>
          )}
        </div>

        {/* Full-Width Spacious World Cartography */}
        <div className="threat-map-stage">
          <svg
            id="world-svg"
            viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
            preserveAspectRatio="xMidYMid meet"
            role="img"
            aria-label="Global threat infrastructure distribution map"
          >
            <defs>
              <radialGradient id="ocean-globe-grad" cx="50%" cy="46%" r="60%">
                <stop offset="0%" stopColor="#131c2e" />
                <stop offset="100%" stopColor="#080b11" />
              </radialGradient>
              <clipPath id="globe-sphere-clip">
                {effectiveFocus === 'europe' ? (
                  <rect x="12" y="10" width={SVG_WIDTH - 24} height={SVG_HEIGHT - 20} rx="12" />
                ) : (
                  <path d={mapGeometry.spherePath} />
                )}
              </clipPath>
            </defs>

            {/* Ocean Backdrop */}
            {effectiveFocus === 'europe' ? (
              <rect
                x="12"
                y="10"
                width={SVG_WIDTH - 24}
                height={SVG_HEIGHT - 20}
                rx="12"
                fill="url(#ocean-globe-grad)"
                stroke="rgba(56, 189, 248, 0.2)"
                strokeWidth="1"
              />
            ) : (
              <path
                d={mapGeometry.spherePath}
                fill="url(#ocean-globe-grad)"
                stroke="rgba(56, 189, 248, 0.18)"
                strokeWidth="1"
              />
            )}

            {/* Subtle Lat/Lon Graticules */}
            <path
              d={mapGeometry.graticulePath}
              fill="none"
              stroke="rgba(148, 163, 184, 0.06)"
              strokeWidth="0.65"
              clipPath="url(#globe-sphere-clip)"
            />

            {/* World Countries */}
            <g id="world-continents" clipPath="url(#globe-sphere-clip)">
              {mapGeometry.countries.map((c) => {
                const matchedGeo = pinByNumericId.get(c.id);
                const isSelected =
                  matchedGeo && inspectedCountry?.code === matchedGeo.code;
                const isHovered =
                  matchedGeo && hoveredCode === matchedGeo.code;

                let fill = '#151d2b';
                let stroke = '#232e42';
                let strokeWidth = effectiveFocus === 'europe' ? 0.85 : 0.6;

                if (isSelected) {
                  fill = '#21334d';
                  stroke = '#38bdf8';
                  strokeWidth = 1.4;
                } else if (isHovered) {
                  fill = '#1d2b40';
                  stroke = 'rgba(125, 211, 252, 0.78)';
                  strokeWidth = 1.05;
                } else if (matchedGeo) {
                  fill = matchedGeo.threats > 0 ? '#182436' : '#141f2e';
                  stroke =
                    matchedGeo.threats > 3
                      ? 'rgba(248, 113, 113, 0.56)'
                      : matchedGeo.threats > 0
                        ? 'rgba(245, 158, 11, 0.48)'
                        : 'rgba(52, 211, 153, 0.36)';
                }

                return (
                  <path
                    key={c.id}
                    d={c.d}
                    fill={fill}
                    stroke={stroke}
                    strokeWidth={strokeWidth}
                    strokeLinejoin="round"
                    style={{
                      cursor: matchedGeo ? 'pointer' : 'default',
                      transition: 'fill 160ms ease, stroke 160ms ease',
                    }}
                    onMouseEnter={() => {
                      if (matchedGeo) setHoveredCode(matchedGeo.code);
                    }}
                    onMouseLeave={() => {
                      if (matchedGeo) setHoveredCode(null);
                    }}
                    onClick={() => {
                      if (matchedGeo) onSelectCountry(matchedGeo);
                    }}
                  >
                    <title>
                      {matchedGeo
                        ? `${matchedGeo.name} (${matchedGeo.code}) — ${matchedGeo.count} domains, ${matchedGeo.threats} active`
                        : c.name}
                    </title>
                  </path>
                );
              })}
            </g>

            {/* Gentle Connection Arcs */}
            <g id="threat-arcs" clipPath="url(#globe-sphere-clip)" pointerEvents="none">
              {networkArcs.map((arc) => (
                <path
                  key={arc.key}
                  d={arc.d}
                  fill="none"
                  stroke={arc.isFocused ? '#7dd3fc' : 'rgba(56, 189, 248, 0.3)'}
                  strokeOpacity={arc.isFocused ? 0.85 : 0.48}
                  strokeWidth={arc.isFocused ? 1.5 : 0.95}
                  strokeDasharray="3 4"
                />
              ))}
            </g>

            {/* Collision-Free Country Pins & Fan-Out Callouts */}
            <g id="country-pins">
              {projectedPins.map(({ geo: g, x, y, r, severity, labelText, label }) => {
                const isSelected = inspectedCountry?.code === g.code;
                const isHovered = hoveredCode === g.code;
                const pinFill =
                  severity === 'crit'
                    ? '#f87171'
                    : severity === 'watch'
                      ? '#f59e0b'
                      : '#34d399';

                const leaderTargetX =
                  label.anchor === 'start'
                    ? label.lx - 4
                    : label.anchor === 'end'
                      ? label.lx + 4
                      : label.lx;

                return (
                  <g
                    key={g.code}
                    className="pin"
                    role="button"
                    tabIndex={0}
                    aria-label={`${g.name}: ${g.count} domains, ${g.threats} threats`}
                    onMouseEnter={() => setHoveredCode(g.code)}
                    onMouseLeave={() => setHoveredCode(null)}
                    onClick={() => onSelectCountry(g)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectCountry(g);
                      }
                    }}
                  >
                    {label.needsLeader && (
                      <line
                        x1={x}
                        y1={y}
                        x2={leaderTargetX}
                        y2={label.ly - 4}
                        stroke={
                          isSelected || isHovered
                            ? 'rgba(56, 189, 248, 0.9)'
                            : 'rgba(125, 211, 252, 0.36)'
                        }
                        strokeWidth={isSelected || isHovered ? 1.25 : 0.95}
                      />
                    )}

                    <circle
                      cx={x}
                      cy={y}
                      r={r + (isSelected ? 7.5 : 4)}
                      fill="none"
                      stroke={isSelected ? '#38bdf8' : pinFill}
                      strokeOpacity={isSelected || isHovered ? 0.94 : 0.34}
                      strokeWidth={isSelected ? 1.6 : 1}
                    />

                    <circle
                      cx={x}
                      cy={y}
                      r={r}
                      fill={pinFill}
                      stroke="#080b11"
                      strokeWidth="1.5"
                    />

                    <text
                      x={label.lx}
                      y={label.ly}
                      textAnchor={label.anchor}
                      className="pin-label"
                      fill={isSelected ? '#7dd3fc' : isHovered ? '#ffffff' : '#e2e8f0'}
                      style={{
                        paintOrder: 'stroke',
                        stroke: '#080b11',
                        strokeWidth: 4.8,
                        strokeLinejoin: 'round',
                      }}
                    >
                      {labelText}
                    </text>
                    <title>
                      {g.name} ({g.code}) — {g.count} domains, {g.threats} active
                    </title>
                  </g>
                );
              })}
            </g>
          </svg>
        </div>

        {/* Legend Strip */}
        <div id="geo-legend" className="geo-legend">
          <div className="legend-item">
            <span className="legend-dot is-crit" aria-hidden="true" />
            <span>High density (&gt;3 active)</span>
          </div>
          <div className="legend-item">
            <span className="legend-dot is-watch" aria-hidden="true" />
            <span>Active (1–3 active)</span>
          </div>
          <div className="legend-item">
            <span className="legend-dot is-low" aria-hidden="true" />
            <span>Observed / inactive</span>
          </div>
          <div className="legend-summary">
            {geo.length} regions · {totalMapped} domains · {totalThreats} active
          </div>
        </div>

        {/* Calm Horizontal Regional Strip / Country Drill-Down */}
        <section
          className="threat-map-detail-band"
          aria-label="Regional Infrastructure Inspector"
        >
          {inspectedCountry ? (
            <div id="geo-inspector" className="geo-inspector-panel">
              <div className="geo-inspector-summary">
                <div className="geo-inspector-top">
                  <button
                    type="button"
                    className="geo-back-btn"
                    onClick={() => onSelectCountry(null)}
                  >
                    &larr; All Regions
                  </button>
                  <span className="geo-code-chip">{inspectedCountry.code}</span>
                </div>

                <h3 className="geo-country-title">{inspectedCountry.name}</h3>

                <div className="geo-country-metrics">
                  <div>
                    <span className="geo-metric-label">Domains</span>
                    <strong className="geo-metric-val">{inspectedCountry.count}</strong>
                  </div>
                  <div>
                    <span className="geo-metric-label">Active Threats</span>
                    <strong
                      className="geo-metric-val"
                      style={{
                        color:
                          inspectedCountry.threats > 3
                            ? '#f87171'
                            : inspectedCountry.threats > 0
                              ? '#f59e0b'
                              : '#34d399',
                      }}
                    >
                      {inspectedCountry.threats}
                    </strong>
                  </div>
                </div>

                <div className="geo-asn-block">
                  <span className="geo-section-kicker">Autonomous Systems</span>
                  <p className="geo-asn-text">
                    {inspectedCountry.asns.join(', ') || 'No ASN metadata'}
                  </p>
                </div>
              </div>

              <div className="geo-domains-block">
                <span className="geo-section-kicker">
                  Mapped Domains ({inspectedCountry.domains.length})
                </span>
                <div className="geo-domain-list">
                  {inspectedCountry.domains.map((d) => (
                    <button
                      key={d}
                      type="button"
                      className="geo-domain-link"
                      onClick={() => onSelectDomain(d)}
                      title="Inspect domain details"
                    >
                      <span className="geo-domain-name">
                        <DomainWithConfusables domain={d} />
                      </span>
                      <span className="geo-domain-arrow" aria-hidden="true">
                        &#8599;
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="geo-regions-panel">
              <div className="geo-regions-head">
                <span className="geo-section-kicker">Active Regions</span>
                <span className="geo-regions-count">{sortedGeo.length}</span>
              </div>
              {sortedGeo.length === 0 ? (
                <div className="empty-state">No geographic telemetry mapped yet.</div>
              ) : (
                <div className="geo-region-list">
                  {sortedGeo.map((g) => {
                    const sev = pinSeverity(g);
                    const isHovered = hoveredCode === g.code;
                    return (
                      <button
                        key={g.code}
                        type="button"
                        className={`geo-region-row ${isHovered ? 'is-hovered' : ''}`}
                        onClick={() => onSelectCountry(g)}
                        onMouseEnter={() => setHoveredCode(g.code)}
                        onMouseLeave={() => setHoveredCode(null)}
                      >
                        <div className="geo-region-main">
                          <span
                            className={`geo-status-dot sev-${sev}`}
                            aria-hidden="true"
                          />
                          <div className="geo-region-names">
                            <span className="geo-region-name">{g.name}</span>
                            <span className="geo-region-sub">
                              {g.code} · {g.asns[0] || 'No ASN'}
                            </span>
                          </div>
                        </div>
                        <div className="geo-region-counts">
                          <span className="geo-region-count">{g.count}</span>
                          {g.threats > 0 && (
                            <span className="geo-region-threat">
                              {g.threats} active
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
