import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUpRight, RotateCcw } from 'lucide-react';
import type { FindingDto, GeoPointDto, SignalDto } from '../../types/proteus-api.ts';
import {
  CountryFlagBadge,
  DomainWithConfusables,
  formatPrimaryTier,
  formatStatusLabel,
  geoThreatLevel,
  getPrimaryIp,
  primaryTier,
} from './shared.tsx';
import { createThreatGlobe, type GlobeSceneHandle } from './globeScene.ts';
import { useThreeDisposal } from '../../hooks/useThreeDisposal.ts';
import { apiFetch } from '../../api/client.ts';

type GeoAttributionPrecision = 'normalized' | 'degree' | 'centroid' | 'unresolved';

interface WorldThreatMapProps {
  geo: GeoPointDto[];
  inspectedCountry: GeoPointDto | null;
  onSelectCountry: (country: GeoPointDto | null) => void;
  onSelectDomain: (domain: string) => void;
  findings?: FindingDto[];
  activeDomain?: string | null;
  onOpenDossier?: (domain: string) => void;
}

/**
 * Authoritative [lon, lat] country centroids (degrees) used both to disambiguate
 * degree-based coords and as fallback if normalized coords are missing/origin.
 */
const COUNTRY_CENTROIDS_LON_LAT: Record<string, [number, number]> = {
  AE: [54.37, 24.45],
  AR: [-63.62, -38.42],
  AT: [14.55, 47.52],
  AU: [133.77, -25.27],
  AZ: [47.58, 40.14],
  BE: [4.47, 50.5],
  BG: [25.49, 42.73],
  BR: [-51.93, -14.24],
  BY: [27.95, 53.71],
  CA: [-106.35, 56.13],
  CH: [8.23, 46.82],
  CL: [-71.54, -35.68],
  CN: [104.2, 35.86],
  CO: [-74.3, 4.57],
  CZ: [15.47, 49.82],
  DE: [10.45, 51.17],
  DK: [9.5, 56.26],
  EE: [25.01, 58.6],
  EG: [30.8, 26.82],
  ES: [-3.75, 40.46],
  FI: [25.75, 61.92],
  FR: [2.21, 46.23],
  GB: [-3.44, 55.38],
  GE: [43.36, 42.32],
  GR: [21.82, 39.07],
  HK: [114.17, 22.32],
  HR: [15.2, 45.1],
  HU: [19.5, 47.16],
  ID: [113.92, -0.79],
  IE: [-8.24, 53.41],
  IL: [34.85, 31.05],
  IN: [78.96, 20.59],
  IR: [53.69, 32.43],
  IS: [-19.02, 64.96],
  IT: [12.57, 41.87],
  JP: [138.25, 36.2],
  KR: [127.77, 35.91],
  KZ: [66.92, 48.02],
  LT: [23.88, 55.17],
  LU: [6.13, 49.82],
  LV: [24.6, 56.88],
  MA: [-7.09, 31.79],
  MD: [28.37, 47.41],
  MX: [-102.55, 23.63],
  MY: [101.98, 4.21],
  NG: [8.68, 9.08],
  NL: [5.29, 52.13],
  NO: [8.47, 60.47],
  NZ: [174.89, -40.9],
  PA: [-80.78, 8.54],
  PH: [121.77, 12.88],
  PK: [69.35, 30.38],
  PL: [19.15, 51.92],
  PT: [-8.22, 39.4],
  QA: [51.18, 25.35],
  RO: [24.97, 45.94],
  RS: [21.01, 44.02],
  RU: [105.32, 61.52],
  SA: [45.08, 23.89],
  SC: [55.49, -4.68],
  SE: [18.64, 60.13],
  SG: [103.82, 1.35],
  SK: [19.7, 48.67],
  TH: [100.99, 15.87],
  TR: [35.24, 38.96],
  TW: [120.96, 23.7],
  UA: [31.17, 48.38],
  US: [-98.58, 39.83],
  UZ: [64.59, 41.38],
  VN: [108.28, 14.06],
  ZA: [22.94, -30.56],
};

function clampNumber(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, val));
}

function lonLatToNormalized(lon: number, lat: number): [number, number] {
  const safeLon = clampNumber(lon, -180, 180);
  const safeLat = clampNumber(lat, -85, 85);
  return [
    clampNumber((safeLon + 180) / 360, 0.001, 0.999),
    clampNumber((90 - safeLat) / 180, 0.001, 0.999),
  ];
}

function resolveGeoCoords(
  code: string,
  rawCoords: [number, number] | undefined | null
): { coords: [number, number] | null; precision: GeoAttributionPrecision } {
  const centroid = COUNTRY_CENTROIDS_LON_LAT[code.toUpperCase()];

  if (
    Array.isArray(rawCoords) &&
    rawCoords.length >= 2 &&
    Number.isFinite(rawCoords[0]) &&
    Number.isFinite(rawCoords[1])
  ) {
    const a = rawCoords[0];
    const b = rawCoords[1];

    // Normalized equirectangular coordinates [u, v] in [0..1, 0..1]
    if (a >= 0 && a <= 1 && b >= 0 && b <= 1) {
      if (a === 0 && b === 0 && centroid) {
        return { coords: lonLatToNormalized(centroid[0], centroid[1]), precision: 'normalized' };
      }
      return { coords: [clampNumber(a, 0.001, 0.999), clampNumber(b, 0.001, 0.999)], precision: 'normalized' };
    }

    // Degree coordinates: convert [lon, lat] (or disambiguate [lat, lon] against centroid)
    const canBeLonLat = Math.abs(a) <= 180 && Math.abs(b) <= 90;
    const canBeLatLon = Math.abs(b) <= 180 && Math.abs(a) <= 90;

    if (canBeLonLat && canBeLatLon && centroid) {
      const distLonLat = (a - centroid[0]) ** 2 + (b - centroid[1]) ** 2;
      const distLatLon = (b - centroid[0]) ** 2 + (a - centroid[1]) ** 2;
      return { coords: distLonLat <= distLatLon ? lonLatToNormalized(a, b) : lonLatToNormalized(b, a), precision: 'degree' };
    }

    if (canBeLonLat) {
      return { coords: lonLatToNormalized(a, b), precision: 'degree' };
    }
    if (canBeLatLon) {
      return { coords: lonLatToNormalized(b, a), precision: 'degree' };
    }
  }

  if (centroid) {
    return { coords: lonLatToNormalized(centroid[0], centroid[1]), precision: 'centroid' };
  }
  return {
    coords: null,
    precision: 'unresolved',
  };
}

const SIGNAL_TAG_MAP: Record<string, { label: string; priority: number }> = {
  credential_form: { label: 'Credential Form', priority: 10 },
  confusable_homoglyph: { label: 'Confusable Homoglyph', priority: 9 },
  digit_lure_combo: { label: 'Brand Lookalike', priority: 9 },
  homoglyph_visual: { label: 'Visual Homoglyph', priority: 9 },
  brand_embedded: { label: 'Brand Lookalike', priority: 9 },
  brand_portal_lure: { label: 'Portal Lure', priority: 9 },
  portal_tld_swap: { label: 'Portal + TLD Swap', priority: 9 },
  verify_lure: { label: 'Verify Lure', priority: 9 },
  support_lure: { label: 'Support Lure', priority: 9 },
  support_keyword: { label: 'Support Lure', priority: 9 },
  billing_lure: { label: 'Billing Lure', priority: 9 },
  mx_without_dmarc: { label: 'Unprotected MX', priority: 8 },
  infra_drift: { label: 'DNS Drift', priority: 8 },
  active_tls_mx: { label: 'TLS + MX Active', priority: 8 },
  active_mail_host: { label: 'Active MX', priority: 7 },
  mail_host_mx: { label: 'MX Route', priority: 7 },
  mail_spf_active: { label: 'Active SPF', priority: 7 },
  shared_edge_overlap: { label: 'Shared Edge', priority: 6 },
  shared_edge_asn: { label: 'Shared Edge ASN', priority: 6 },
  cloud_ec2_hosting: { label: 'Cloud Origin', priority: 6 },
  cloud_edge: { label: 'Cloud Edge', priority: 6 },
  tls_issued: { label: 'Active TLS', priority: 5 },
  fresh_registration_7d: { label: 'Fresh Domain (<7d)', priority: 4 },
  newly_registered_30d: { label: 'New Domain (<30d)', priority: 4 },
  young_domain_30d: { label: 'New Domain (<30d)', priority: 4 },
  young_domain_60d: { label: 'Recent Domain (<60d)', priority: 4 },
  typo_distance_1: { label: 'Typo Edit-1', priority: 3 },
  typo_edit_1: { label: 'Typo Edit-1', priority: 3 },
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
        .slice(0, 3)
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase());
      label = words.join(' ');
    }

    if (label && !seen.has(label)) {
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

function conciseTlsIssuer(issuer: string): string {
  if (/Let's Encrypt\s*\(([^)]+)\)/i.test(issuer)) {
    return issuer.replace(/Let's Encrypt\s*\(([^)]+)\)/i, "Let's Encrypt $1");
  }
  if (/Google Trust Services\s*\(([^)]+)\)/i.test(issuer)) {
    return issuer.replace(/Google Trust Services\s*\(([^)]+)\)/i, 'Google Trust $1');
  }
  return issuer.trim();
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

  const [dailyBriefing, setDailyBriefing] = useState<{
    cache_date?: string;
    cached?: boolean;
    seed_domain?: string;
    countries?: Array<{
      country_code?: string;
      country?: string;
      details?: string;
      news_links?: Array<{ title?: string; url?: string; source?: string }>;
    }>;
    news_links?: Array<{ title?: string; url?: string; source?: string }>;
  } | null>(null);

  useEffect(() => {
    const seed =
      activeDomain ||
      findings?.[0]?.candidate?.registrable ||
      geo?.[0]?.domains?.[0] ||
      "example.com";
    const dayStr = new Date().toISOString().slice(0, 10);
    const storageKey = `proteus_world_daily_${dayStr}_${seed}`;

    try {
      const saved = sessionStorage.getItem(storageKey);
      if (saved) {
        setDailyBriefing(JSON.parse(saved));
        return;
      }
    } catch {
      // ignore storage errors
    }

    let cancelled = false;
    apiFetch(
      `/api/threat-map/daily?seed_domain=${encodeURIComponent(seed)}&max_hops=1&max_extra_searches=2`
    )
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (cancelled || !data || typeof data !== "object") return;
        setDailyBriefing(data);
        try {
          sessionStorage.setItem(storageKey, JSON.stringify(data));
        } catch {
          // ignore storage errors
        }
      })
      .catch(() => {
        // leave null if offline
      });

    return () => {
      cancelled = true;
    };
  }, [activeDomain]);

const shellRef = useRef<HTMLDivElement | null>(null);
  const globeMountRef = useRef<HTMLDivElement | null>(null);
  const globeRef = useRef<GlobeSceneHandle | null>(null);
  const initialFocusAppliedRef = useRef<boolean>(false);
  const disposal = useThreeDisposal();

  const [hoveredCountry, setHoveredCountry] = useState<GeoPointDto | null>(null);
  const [webglUnavailable, setWebglUnavailable] = useState<boolean>(false);
  const [isFlownAway, setIsFlownAway] = useState<boolean>(false);

  const geoAttributionByCode = useMemo<Record<string, GeoAttributionPrecision>>(() => {
    const map: Record<string, GeoAttributionPrecision> = {};
    for (const region of geo) {
      map[region.code.toUpperCase()] = resolveGeoCoords(region.code, region.coords).precision;
    }
    return map;
  }, [geo]);

  const normalizedGeo = useMemo<GeoPointDto[]>(() => {
    const plotted: GeoPointDto[] = [];
    for (const region of geo) {
      const resolved = resolveGeoCoords(region.code, region.coords);
      if (!resolved.coords) continue;
      plotted.push({
        ...region,
        coords: resolved.coords,
      });
    }
    return plotted;
  }, [geo]);

  const normalizedInspectedCountry = useMemo<GeoPointDto | null>(() => {
    if (!inspectedCountry) return null;
    const match = normalizedGeo.find(
      (g) => g.code.toUpperCase() === inspectedCountry.code.toUpperCase()
    );
    return (
      match ?? {
        ...inspectedCountry,
        coords: resolveGeoCoords(inspectedCountry.code, inspectedCountry.coords).coords ?? inspectedCountry.coords,
      }
    );
  }, [inspectedCountry, normalizedGeo]);

  const findingsByDomain = useMemo(() => {
    const map = new Map<string, FindingDto>();
    if (!findings) return map;
    for (const f of findings) {
      map.set(f.domain, f);
    }
    return map;
  }, [findings]);

  const callbacksRef = useRef({
    onSelectCountry,
    onSelectDomain,
    hasFindings: Boolean(findings && findings.length > 0),
    findingsByDomain,
  });
  callbacksRef.current = {
    onSelectCountry,
    onSelectDomain,
    hasFindings: Boolean(findings && findings.length > 0),
    findingsByDomain,
  };

  const totalMapped = useMemo(
    () => normalizedGeo.reduce((sum, g) => sum + g.count, 0),
    [normalizedGeo]
  );
  const totalThreats = useMemo(
    () => normalizedGeo.reduce((sum, g) => sum + g.threats, 0),
    [normalizedGeo]
  );

  const selectCountryAndSync = (country: GeoPointDto) => {
    const normalized: GeoPointDto = {
      ...country,
      coords: resolveGeoCoords(country.code, country.coords).coords ?? country.coords,
    };
    callbacksRef.current.onSelectCountry(normalized);
    if (normalized.domains.length > 0 && callbacksRef.current.hasFindings) {
      let bestDomain = normalized.domains[0];
      let bestScore = -1;
      for (const d of normalized.domains) {
        const matched = callbacksRef.current.findingsByDomain.get(d);
        if (matched && matched.score > bestScore) {
          bestScore = matched.score;
          bestDomain = d;
        }
      }
      callbacksRef.current.onSelectDomain(bestDomain);
    }
    globeRef.current?.focusCountry(normalized, true);
  };

  useEffect(() => {
    const mountEl = globeMountRef.current;
    if (!mountEl) return;

    const handle = createThreatGlobe(mountEl, normalizedGeo, {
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
    if (normalizedInspectedCountry) {
      handle.focusCountry(normalizedInspectedCountry, false);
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
    globeRef.current?.setGeoData(normalizedGeo);
  }, [normalizedGeo]);

  useEffect(() => {
    if (!globeRef.current) return;
    if (initialFocusAppliedRef.current && normalizedInspectedCountry) {
      initialFocusAppliedRef.current = false;
      return;
    }
    globeRef.current.focusCountry(normalizedInspectedCountry, true);
  }, [normalizedInspectedCountry]);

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

  const activeReadout = hoveredCountry ?? normalizedInspectedCountry;

  const activeFinding = useMemo<FindingDto | null>(() => {
    if (!findings || findings.length === 0 || !normalizedInspectedCountry) return null;
    if (activeDomain && normalizedInspectedCountry.domains.includes(activeDomain)) {
      const exact = findingsByDomain.get(activeDomain);
      if (exact) return exact;
    }
    const regionFindings: FindingDto[] = [];
    for (const d of normalizedInspectedCountry.domains) {
      const match = findingsByDomain.get(d);
      if (match) regionFindings.push(match);
    }
    if (regionFindings.length > 0) {
      return regionFindings.sort((a, b) => b.score - a.score)[0];
    }
    const byCountry = findings
      .filter(
        (f) => f.facts?.country?.toUpperCase() === normalizedInspectedCountry.code.toUpperCase()
      )
      .sort((a, b) => b.score - a.score);
    return byCountry[0] ?? null;
  }, [findings, normalizedInspectedCountry, activeDomain, findingsByDomain]);

  const variantIndex = normalizedInspectedCountry
    ? computeVariantIndex(normalizedInspectedCountry.code)
    : 0;

  const handleResetView = () => {
    onSelectCountry(null);
    globeRef.current?.resetOverview(true);
  };

  const facts = activeFinding?.facts ?? null;
  const primaryIp = activeFinding ? getPrimaryIp(activeFinding) : '—';
  const ipDisplay =
    primaryIp !== '—' && primaryIp !== 'No active IP'
      ? primaryIp
      : facts?.dns_status
        ? `Unresolved (${facts.dns_status})`
        : 'No A record observed';

  const signalTags = useMemo(
    () => (activeFinding ? conciseSignalTags(activeFinding.signals) : []),
    [activeFinding]
  );

  const asnLine = facts
    ? [facts.asn, facts.asn_org ? conciseOrg(facts.asn_org) : null]
        .filter(Boolean)
        .join(' · ') || 'No ASN attributed'
    : normalizedInspectedCountry?.asns[0] || 'No ASN attributed';

  const tlsStateLine = useMemo(() => {
    if (!facts) return 'No certificate or DNS facts';
    if (!facts.tls_issuer) return 'No TLS certificate';
    const issuerLabel = conciseTlsIssuer(facts.tls_issuer);
    if (facts.tls_not_after) {
      const expiryMs = Date.parse(facts.tls_not_after);
      const refMs = facts.observed_at ? Date.parse(facts.observed_at) : Date.now();
      if (Number.isFinite(expiryMs) && Number.isFinite(refMs) && expiryMs < refMs) {
        return `${issuerLabel} (Expired)`;
      }
    }
    return `${issuerLabel} (Active)`;
  }, [facts]);

  const rdapAgeLine = useMemo(() => {
    if (!facts) {
      const targetCount = normalizedInspectedCountry?.count ?? 0;
      return `${targetCount} ${targetCount === 1 ? 'target mapped' : 'targets mapped'}`;
    }
    const ageLabel =
      facts.created_days_ago != null ? `${facts.created_days_ago}d age` : 'Age unverified';
    return facts.registrar ? `${ageLabel} · ${facts.registrar}` : ageLabel;
  }, [facts, normalizedInspectedCountry]);

  const getRegionTier = (region: GeoPointDto): 'Critical' | 'Watch' | 'Low' => {
    const tier = geoThreatLevel(region);
    if (tier === 'CRITICAL') return 'Critical';
    if (tier === 'HIGH' || tier === 'WATCH') return 'Watch';

    // Ground low/empty geo buckets directly in matched finding tiers if findings are present.
    if (findings && findings.length > 0) {
      let hasCritical = false;
      let hasWatchOrHigh = false;
      for (const d of region.domains) {
        const matched = findingsByDomain.get(d);
        if (!matched) continue;
        const pTier = primaryTier(matched);
        if (pTier === 'CRITICAL') hasCritical = true;
        else if (pTier === 'HIGH' || pTier === 'WATCH') hasWatchOrHigh = true;
      }
      if (hasCritical) return 'Critical';
      if (hasWatchOrHigh) return 'Watch';
    }
    return 'Low';
  };

  const fallbackRegionLevel = normalizedInspectedCountry
    ? geoThreatLevel(normalizedInspectedCountry)
    : 'LOW';

  return (
    <div id="map-geo" className="map-pane active">
      <div
        ref={shellRef}
        className={`geo-globe-shell ${normalizedInspectedCountry ? 'has-selection' : ''} ${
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

          {normalizedGeo.length === 0 && !webglUnavailable && (
            <div className="geo-empty-state" role="status">
              <div className="geo-empty-title">No geographic attribution available</div>
              <p>
                Domains without trustworthy IP geolocation are not plotted.
                Registration and DNS evidence remain available in the dossier view.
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
        {!normalizedInspectedCountry ? (
          <>
            {normalizedGeo.length > 0 && (
              <aside className="hud-zone hud-tl" aria-label="Mapped threat regions">
                <div className="hud-rule-head">
                  <span className="hud-kicker">REGIONS</span>{' '}
                  <span className="hud-count">{normalizedGeo.length}</span>
                </div>
                <div className="hud-line-list" role="listbox" aria-label="Select region">
                  {normalizedGeo.map((region) => {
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
                          <span className="hud-region-code">
                            <CountryFlagBadge code={region.code} /> {region.code}
                          </span>{' '}
                          <span className="hud-region-name">{region.name}</span>
                        </span>{' '}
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
                    <CountryFlagBadge code={activeReadout.code} /> {activeReadout.code} / {activeReadout.name.toUpperCase()}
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
                    {normalizedGeo.length} regions · {totalMapped} domains · {totalThreats} active
                  </div>
                </>
              )}
            </div>

            <div className="hud-zone hud-bl" aria-label="Risk tier legend">
              <div className="geo-legend">
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-crit" aria-hidden="true" />
                  <span>Critical</span>
                </span>{' '}
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-watch" aria-hidden="true" />
                  <span>Watch</span>
                </span>{' '}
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
              key={`tl-${normalizedInspectedCountry.code}`}
              className="hud-zone hud-tl"
              aria-label="Selected region targets"
            >
              <div className="hud-rule-head">
                <span className="hud-kicker">
                  <CountryFlagBadge code={normalizedInspectedCountry.code} /> {normalizedInspectedCountry.code} / {normalizedInspectedCountry.name.toUpperCase()}
                </span>{' '}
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

              {normalizedGeo.length > 1 && (
                <div
                  className="hud-region-switcher"
                  role="group"
                  aria-label="Switch active region"
                >
                  {normalizedGeo.map((region, idx) => {
                    const isRegionActive = region.code === normalizedInspectedCountry.code;
                    const regionTier = getRegionTier(region);
                    return (
                      <Fragment key={region.code}>
                        {idx > 0 ? ' ' : null}
                        <button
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
                      </Fragment>
                    );
                  })}
                </div>
              )}

              <div className="hud-line-list" role="listbox" aria-label="Mapped domains">
                {normalizedInspectedCountry.domains.map((d) => {
                  const matchedFinding = findingsByDomain.get(d);
                  const tierLabel = matchedFinding ? formatPrimaryTier(matchedFinding) : 'OBSERVED';
                  const isCurrent = activeFinding
                    ? activeFinding.domain === d
                    : normalizedInspectedCountry.domains[0] === d;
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
                      </span>{' '}
                      <ArrowUpRight size={12} className="hud-inline-arrow" aria-hidden="true" />
                    </button>
                  );
                })}
              </div>
            </aside>

            {/* Top-Right: Unified Sharp Dark-Obsidian Telemetry Callout (IP, ASN, TLS, RDAP, Risk & Proof) */}
            <aside
              key={`tr-${normalizedInspectedCountry.code}-${activeFinding?.domain ?? 'summary'}`}
              className="hud-zone hud-tr hud-telemetry-callout"
              aria-label="Selected target telemetry"
              aria-live="polite"
            >
              {activeFinding ? (
                <>
                  <div className="hud-callout-head">
                    <div className="hud-callout-identity">
                      <span className="hud-callout-kicker">
                        <CountryFlagBadge code={normalizedInspectedCountry.code} /> {normalizedInspectedCountry.code} ? TARGET TELEMETRY
                      </span>
                      <div className="hud-domain-display">
                        <DomainWithConfusables domain={activeFinding.domain} />
                      </div>
                    </div>
                    <div className="hud-risk-line">
                      <span
                        className="hud-risk-score"
                        data-tier={primaryTier(activeFinding)}
                      >
                        {activeFinding.score}
                      </span>
                      <span className="hud-risk-sep" aria-hidden="true">
                        {' / '}
                      </span>
                      <span
                        className="hud-risk-tag"
                        data-tier={primaryTier(activeFinding)}
                      >
                        {formatPrimaryTier(activeFinding)}
                      </span>
                    </div>
                  </div>

                  <dl className="hud-callout-specs">
                    <div className="hud-callout-spec-row">
                      <dt>IP</dt>{' '}
                      <dd className="hud-spec-primary">{ipDisplay}</dd>
                    </div>
                    <div className="hud-callout-spec-row">
                      <dt>ASN</dt>{' '}
                      <dd className="hud-spec-secondary">{asnLine}</dd>
                    </div>
                    <div className="hud-callout-spec-row">
                      <dt>TLS</dt>{' '}
                      <dd className="hud-spec-tertiary">{tlsStateLine}</dd>
                    </div>
                    <div className="hud-callout-spec-row">
                      <dt>RDAP</dt>{' '}
                      <dd className="hud-spec-secondary">{rdapAgeLine}</dd>
                    </div>
                  </dl>

                  <div className="hud-callout-tags" aria-label="Classification signals">
                    {signalTags.length > 0 ? (
                      signalTags.map((tag) => (
                        <span key={tag} className="hud-signal-tag">
                          {tag}
                        </span>
                      ))
                    ) : (
                      <span className="hud-signal-tag hud-signal-tag-muted">
                        {formatStatusLabel(activeFinding.status)}
                      </span>
                    )}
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
                      <span className="hud-callout-kicker">
                        <CountryFlagBadge code={normalizedInspectedCountry.code} /> {normalizedInspectedCountry.code} ? REGION
                      </span>
                      <div className="hud-domain-display">
                        {normalizedInspectedCountry.name}
                      </div>
                    </div>
                    <div className="hud-risk-line">
                      <span className="hud-risk-score" data-tier={fallbackRegionLevel}>
                        {normalizedInspectedCountry.threats}
                      </span>
                      <span className="hud-risk-sep" aria-hidden="true">
                        {' / '}
                      </span>
                      <span className="hud-risk-tag" data-tier={fallbackRegionLevel}>
                        {normalizedInspectedCountry.threats > 0
                          ? `${fallbackRegionLevel} ACTIVE`
                          : 'OBSERVED'}
                      </span>
                    </div>
                  </div>
                  <dl className="hud-callout-specs">
                    <div className="hud-callout-spec-row">
                      <dt>ASN</dt>{' '}
                      <dd className="hud-spec-secondary">{asnLine}</dd>
                    </div>
                    <div className="hud-callout-spec-row">
                      <dt>SCOPE</dt>{' '}
                      <dd className="hud-spec-tertiary">{rdapAgeLine}</dd>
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
                </span>{' '}
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-watch" aria-hidden="true" />
                  <span>Watch</span>
                </span>{' '}
                <span className="geo-legend-item">
                  <span className="hud-beacon-dot is-low" aria-hidden="true" />
                  <span>Low</span>
                </span>
              </div>
            </div>
          </>
        )}
      </div>
    
      {dailyBriefing && ((dailyBriefing.countries && dailyBriefing.countries.length > 0) || (dailyBriefing.news_links && dailyBriefing.news_links.length > 0)) && (
        <div className="world-map-daily-briefing" style={{ marginTop: '12px', padding: '12px', border: '1px solid rgba(148,163,184,0.2)', borderRadius: '8px', background: 'rgba(15,23,42,0.75)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <strong>Daily Threat Intel ({dailyBriefing.cache_date || 'today'} · {dailyBriefing.seed_domain || 'target'})</strong>
            <span>{dailyBriefing.cached ? 'Cached (1x/day)' : 'Fresh'}</span>
          </div>
          {dailyBriefing.countries && dailyBriefing.countries.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginBottom: '8px' }}>
              {dailyBriefing.countries.slice(0, 6).map((c, i) => (
                <div key={`${c.country_code || c.country || 'c'}-${i}`}>
                  <strong>{c.country || c.country_code}</strong>
                  {c.details ? `: ${c.details}` : ''}
                </div>
              ))}
            </div>
          )}
          {dailyBriefing.news_links && dailyBriefing.news_links.length > 0 && (
            <div style={{ fontSize: '0.85rem' }}>
              <strong>News: </strong>
              {dailyBriefing.news_links.slice(0, 5).map((n, idx) => (
                <Fragment key={`${n.url || idx}-${idx}`}>
                  {idx > 0 && ' · '}
                  {n.url ? (
                    <a href={n.url} target="_blank" rel="noreferrer">
                      {n.title || n.source || 'Headline'}
                    </a>
                  ) : (
                    n.title || 'Headline'
                  )}
                </Fragment>
              ))}
            </div>
          )}
        </div>
      )}

</div>
  );
}

