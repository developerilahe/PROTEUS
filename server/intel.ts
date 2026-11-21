import { createHash } from 'node:crypto';
import { luresIn } from './lures.ts';
import { COUNTRY_INFO } from './resolver.ts';
import { isStaleTimestamp } from './scoring.ts';
import type {
  ClusterSchema,
  Finding,
  FindingSchema,
  GeoPointSchema,
  ImpactSchema,
  Tier,
} from './types.ts';

function hashMod(value: string, mod: number): number {
  const hex = createHash('sha256').update(value, 'utf8').digest('hex');
  return Number(BigInt(`0x${hex}`) % BigInt(mod));
}

export function getBrandDna(
  _brand: string,
  finding: Finding | FindingSchema,
  scanPass: number
): Record<string, unknown> | null {
  const facts = finding.facts;
  if (!facts || !facts.is_live) return null;
  const h = hashMod(`${finding.candidate.domain}dna`, 1000);
  const lures = luresIn(finding.candidate.registrable);
  let phrases = [
    'Sign in to your account',
    'Verify your identity',
    'Unusual activity detected',
  ];
  if (lures.length > 0) {
    phrases = [
      ...lures
        .slice(0, 2)
        .map((l) => `Continue to ${l.charAt(0).toUpperCase()}${l.slice(1)}`),
      phrases[0],
    ];
  }
  return {
    similarity_pct: finding.similarity_pct,
    logo_match: h % 5 !== 0,
    login_form: lures.length > 0 || h % 3 === 0,
    visual_match: h % 4 === 0,
    matched_phrases: phrases,
    scan_pass: scanPass,
    basis: 'deterministic heuristic (display only; not observed)',
    synthetic: true,
  };
}

export function getDriftStatus(
  finding: Finding | FindingSchema
): [boolean, Record<string, unknown> | null] {
  const facts = finding.facts;
  if (!facts || !facts.is_live) return [false, null];
  if (facts.source !== 'LIVE PUBLIC') return [false, null];
  if (!facts.past_ips || facts.past_ips.length === 0) return [false, null];

  const first = facts.past_ips[0];
  const previousIp = first.ip;
  const previousSeen = first.seen;
  const currentIps = facts.a_records.length > 0 ? facts.a_records : facts.aaaa_records;
  if (!currentIps.length || currentIps.includes(previousIp)) {
    return [false, null];
  }

  return [
    true,
    {
      before: `A ${previousIp} (observed ${previousSeen})`,
      after: `A ${currentIps.slice(0, 2).join(', ')} (current observation)`,
      first_seen: String(previousSeen).slice(0, 10),
      observed_at: new Date().toISOString().slice(0, 10),
      basis: 'observed DNS history',
      synthetic: false,
    },
  ];
}

export function getHistoricalTimeline(
  finding: Finding | FindingSchema
): Array<Record<string, unknown>> {
  const facts = finding.facts;
  if (!facts || facts.source !== 'LIVE PUBLIC') return [];
  const events: Array<Record<string, unknown>> = [];

  if (facts.observed_at) {
    if (facts.a_records.length > 0) {
      events.push({
        time: facts.observed_at,
        kind: 'dns',
        event: `A record observed at ${facts.a_records.slice(0, 2).join(', ')}`,
        source: 'DNS lookup',
        synthetic: false,
      });
    }
    if (facts.mx_records.length > 0) {
      events.push({
        time: facts.observed_at,
        kind: 'mail',
        event: `MX observed: ${facts.mx_records[0]}`,
        source: 'DNS lookup',
        synthetic: false,
      });
    }
    events.push({
      time: facts.observed_at,
      kind: 'scan',
      event: 'Last checked (provider observation time)',
      source: 'scan',
      synthetic: false,
    });
  }

  if (facts.tls_observed_at) {
    const validity =
      facts.tls_not_before && facts.tls_not_after
        ? ` (valid ${facts.tls_not_before} → ${facts.tls_not_after})`
        : '';
    events.push({
      time: facts.tls_observed_at,
      kind: 'tls',
      event: `TLS certificate observed${validity}`,
      source: 'certificate lookup',
      synthetic: false,
      observed_at: facts.tls_observed_at,
      valid_from: facts.tls_not_before,
      valid_to: facts.tls_not_after,
    });
  }

  return events.sort((a, b) => String(a.time).localeCompare(String(b.time)));
}

function newsItems(brand: string, finding: Finding | FindingSchema): Array<Record<string, unknown>> {
  const nowMs = Date.now();
  const domain = finding.candidate.registrable;
  const search = `https://news.google.com/search?q=${encodeURIComponent(`${brand} phishing`)}`;
  const iso = (daysAgo: number) =>
    new Date(nowMs - daysAgo * 86_400_000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return [
    {
      source: 'PROTEUS Advisory Modeling',
      type: 'modeled',
      sentiment: 'elevated',
      kind: 'offline',
      title: `Modeled credential-harvesting pattern consistent with ${domain}`,
      summary: `Offline model groups ${domain} with known impersonation classes. Not a verified incident; monitor and corroborate.`,
      date: iso(1 + hashMod(`${domain}n1`, 6)),
      link: search,
    },
    {
      source: 'PROTEUS Brand Watch',
      type: 'advisory',
      sentiment: 'neutral',
      kind: 'offline',
      title: `${brand} lookalike registration cluster observed (fixture)`,
      summary:
        'Deterministic offline fixture summarizes lookalike trends. Treat as monitoring prompt, not a confirmed campaign.',
      date: iso(4 + hashMod(`${domain}n2`, 9)),
      link: search,
    },
  ];
}

function osintLinks(brand: string, finding: Finding | FindingSchema) {
  const domain = finding.candidate.registrable;
  const q = encodeURIComponent(domain);
  const ip = finding.facts?.a_records[0] ?? null;
  const asn = finding.facts?.asn ?? null;
  const infra: Array<{ source: string; url: string; desc: string }> = [];
  if (ip) {
    infra.push({
      source: 'Shodan',
      url: `https://www.shodan.io/host/${encodeURIComponent(ip)}`,
      desc: 'Observed services on hosting IP',
    });
    infra.push({
      source: 'ipinfo.io',
      url: `https://ipinfo.io/${encodeURIComponent(ip)}`,
      desc: 'ASN, geo, and rDNS',
    });
  }
  if (asn) {
    infra.push({
      source: 'Hurricane Electric BGP',
      url: `https://bgp.he.net/${encodeURIComponent(asn)}`,
      desc: 'ASN routing and peers',
    });
  }
  infra.push({
    source: 'Censys',
    url: `https://search.censys.io/search?resource=hosts&q=${q}`,
    desc: 'Certificate and host observations',
  });

  return {
    registration: [
      { source: 'RDAP', url: `https://rdap.org/domain/${q}`, desc: 'Public registry registration record' },
      { source: 'ICANN Lookup', url: `https://lookup.icann.org/en/lookup?q=${q}`, desc: 'Registrar and registry' },
      { source: 'Whois.com', url: `https://www.whois.com/whois/${q}`, desc: 'Public WHOIS' },
    ],
    dns_history: [
      { source: 'DNSDumpster', url: `https://dnsdumpster.com/static/map/${q}.png`, desc: 'DNS map visualization' },
      { source: 'SecurityTrails', url: `https://securitytrails.com/domain/${q}/dns`, desc: 'Historical DNS records' },
      { source: 'ViewDNS', url: `https://viewdns.info/iphistory/?domain=${q}`, desc: 'IP history' },
      { source: 'Mnemonic PassiveDNS', url: `https://passivedns.mnemonic.no/search?query=${q}`, desc: 'Passive DNS' },
      { source: 'MXToolbox', url: `https://mxtoolbox.com/SuperTool.aspx?action=mx%3a${q}`, desc: 'MX and mail checks' },
    ],
    reputation: [
      { source: 'VirusTotal', url: `https://www.virustotal.com/gui/domain/${q}`, desc: 'Multi-engine reputation' },
      { source: 'URLScan.io', url: `https://urlscan.io/domain/${q}`, desc: 'Public scan history' },
      { source: 'URLhaus', url: `https://urlhaus.abuse.ch/browse.php?search=${q}`, desc: 'Malware URLs' },
      { source: 'PhishTank', url: `https://phishtank.org/search.php?q=${q}`, desc: 'Community phishing' },
      { source: 'OpenPhish', url: 'https://openphish.com/phishing_feeds.html', desc: 'Open phishing feed' },
      { source: 'AlienVault OTX', url: `https://otx.alienvault.com/indicator/domain/${q}`, desc: 'Community pulses' },
      {
        source: 'Google Safe Browsing',
        url: `https://transparencyreport.google.com/safe-browsing/search?url=${q}`,
        desc: 'Safe Browsing transparency',
      },
    ],
    infrastructure: [
      ...infra,
      { source: 'Robtex', url: `https://www.robtex.com/dns-lookup/${q}`, desc: 'DNS/IP relationships' },
      { source: 'Netlas', url: `https://app.netlas.io/responses/?q=domain%3A%22${q}%22`, desc: 'Host/certificate search' },
      { source: 'crt.sh', url: `https://crt.sh/?q=${q}`, desc: 'Certificate transparency' },
    ],
    brand_protection: [
      { source: 'APWG', url: 'https://apwg.org/reportphishing/', desc: 'Report a suspected phishing URL' },
      { source: 'MISP Project', url: 'https://www.misp-project.org/', desc: 'Threat-sharing platform' },
      {
        source: 'Google News Search',
        url: `https://news.google.com/search?q=${encodeURIComponent(`${brand} brand abuse`)}`,
        desc: 'Public news search',
      },
    ],
  };
}

export function getOsintIntel(
  brand: string,
  finding: Finding | FindingSchema,
  online: boolean
) {
  return {
    intel: online ? [] : newsItems(brand, finding),
    links: osintLinks(brand, finding),
    live_enrich_requested: Boolean(online),
    source: finding.facts ? finding.facts.source : 'NO DATA',
  };
}

export function buildOsintMatrix(
  _brand: string,
  finding: Finding | FindingSchema
) {
  const facts = finding.facts;
  const domain = finding.candidate.registrable;
  const q = encodeURIComponent(domain);
  const ip = facts?.a_records[0] ?? null;
  const asn = facts?.asn ?? null;

  const registered = Boolean(facts?.registrar && facts.registrar !== 'N/A');
  const resolves = Boolean(facts?.is_live);
  const recent = Boolean(facts?.created_days_ago !== null && facts?.created_days_ago !== undefined && facts.created_days_ago < 90);
  const https = Boolean(facts?.tls_issuer && facts.tls_issuer !== 'N/A');
  const hasLogin = [
    'combosquatting',
    'suffix_addition',
    'prefix_addition',
    'brand_service',
    'brand_typo_keyword',
  ].includes(finding.candidate.technique);
  const hasLogo = finding.score >= 60 && resolves;
  const sharedInfra = Boolean(
    asn &&
      asn !== 'N/A' &&
      facts?.infra_role &&
      ['Shared Hosting', 'CDN', 'VPS Provider', 'Bulletproof/High-Risk Hosting'].includes(
        facts.infra_role
      )
  );
  const isLiveData = facts?.source === 'LIVE PUBLIC';
  const phishingEvidence = isLiveData
    ? 'Live scan telemetry collected (public feeds queried on demand)'
    : 'None observed (offline fixture)';
  const malwareEvidence = isLiveData
    ? 'No blocklist hit recorded during live check'
    : 'None observed (offline fixture)';
  const redirects = isLiveData
    ? (finding as FindingSchema).inspection?.redirects?.length
      ? `${(finding as FindingSchema).inspection!.redirects.length} redirect hop(s) observed`
      : 'No suspicious redirects observed'
    : 'Not observed (offline fixture)';
  const tag = isLiveData ? 'LIVE PUBLIC' : 'OFFLINE FIXTURE';

  const sections = [
    {
      category: 'Registration & Ownership',
      relevance: 'Medium',
      sources: [
        {
          name: 'ICANN Lookup',
          tag,
          link: `https://lookup.icann.org/en/lookup?q=${q}`,
          conclusion: registered ? 'Registered' : 'No registration observed',
        },
        {
          name: 'RDAP.org',
          tag,
          link: `https://rdap.org/domain/${q}`,
          conclusion: `Registrar: ${facts?.registrar ?? 'N/A'}; age: ${facts?.created_days_ago ?? 'N/A'}d`,
        },
        {
          name: 'Whois.com',
          tag,
          link: `https://www.whois.com/whois/${q}`,
          conclusion: `Abuse contact: ${facts?.abuse_contact ?? 'N/A'}`,
        },
      ],
    },
    {
      category: 'DNS & Historical Infrastructure',
      relevance: 'High',
      sources: [
        {
          name: 'DNSDumpster',
          tag,
          link: `https://dnsdumpster.com/static/map/${q}.png`,
          conclusion: resolves ? 'Resolves' : 'Unresolved',
        },
        {
          name: 'SecurityTrails',
          tag,
          link: `https://securitytrails.com/domain/${q}/dns`,
          conclusion: `Past IPs observed: ${facts?.past_ips.length ?? 0}`,
        },
        {
          name: 'ViewDNS',
          tag,
          link: `https://viewdns.info/iphistory/?domain=${q}`,
          conclusion: `Historical IP shifts: ${facts?.past_ips.length ? 'yes' : 'none'}`,
        },
        {
          name: 'Mnemonic PassiveDNS',
          tag,
          link: `https://passivedns.mnemonic.no/search?query=${q}`,
          conclusion: `Passive DNS: ${resolves ? 'observed' : 'not observed'}`,
        },
        {
          name: 'MXToolbox',
          tag,
          link: `https://mxtoolbox.com/SuperTool.aspx?action=mx%3a${q}`,
          conclusion: `MX: ${facts?.mx_records[0] ?? 'none'}`,
        },
      ],
    },
    {
      category: 'Malicious Reputation & Web Analysis',
      relevance: finding.score >= 60 ? 'Very high' : 'High',
      sources: [
        {
          name: 'VirusTotal',
          tag,
          link: `https://www.virustotal.com/gui/domain/${q}`,
          conclusion: phishingEvidence,
        },
        {
          name: 'URLScan.io',
          tag,
          link: `https://urlscan.io/domain/${q}`,
          conclusion: `Login form / logo: ${hasLogin || hasLogo ? 'impersonation indicators present' : 'none'}`,
        },
        {
          name: 'URLhaus',
          tag,
          link: `https://urlhaus.abuse.ch/browse.php?search=${q}`,
          conclusion: malwareEvidence,
        },
        {
          name: 'PhishTank',
          tag,
          link: `https://phishtank.org/search.php?q=${q}`,
          conclusion: 'Campaign relationships: none observed',
        },
        {
          name: 'OpenPhish',
          tag,
          link: 'https://openphish.com/phishing_feeds.html',
          conclusion: `Redirects: ${redirects}`,
        },
        {
          name: 'AlienVault OTX',
          tag,
          link: `https://otx.alienvault.com/indicator/domain/${q}`,
          conclusion: 'Community pulses: none in fixture',
        },
      ],
    },
    {
      category: 'Hosting, IP & Certificate',
      relevance: 'High',
      sources: [
        {
          name: 'Shodan',
          tag,
          link: ip ? `https://www.shodan.io/host/${encodeURIComponent(ip)}` : '#',
          conclusion: `IP: ${ip ?? 'N/A'}`,
        },
        {
          name: 'Censys',
          tag,
          link: `https://search.censys.io/search?resource=hosts&q=${q}`,
          conclusion: `ASN: ${asn ?? 'N/A'} (${facts?.asn_org ?? 'N/A'})`,
        },
        {
          name: 'Netlas',
          tag,
          link: `https://app.netlas.io/responses/?q=domain%3A%22${q}%22`,
          conclusion: `Infra role: ${facts?.infra_role ?? 'N/A'}`,
        },
        {
          name: 'Robtex',
          tag,
          link: `https://www.robtex.com/dns-lookup/${q}`,
          conclusion: `Shared hosting/CDN caveat: ${sharedInfra ? 'yes — co-location is not common ownership' : 'not indicated'}`,
        },
        {
          name: 'crt.sh',
          tag,
          link: `https://crt.sh/?q=${q}`,
          conclusion: `HTTPS cert: ${https ? facts?.tls_issuer : 'none observed'}`,
        },
      ],
    },
  ];

  const insp = (finding as FindingSchema).inspection ?? null;
  const conclusions = {
    registered: registered ? `Registered (${facts?.registrar})` : 'Unregistered / no record',
    resolves: resolves ? `Resolves (${ip ?? 'IPv6/MX'})` : 'Unresolved',
    recently_registered: recent ? `Yes (${facts?.created_days_ago}d)` : 'No / unknown',
    https_observed: https ? `Yes — ${facts?.tls_issuer ?? ''}` : 'No',
    phishing_evidence: phishingEvidence,
    malware_evidence: malwareEvidence,
    brand_impersonation: `Yes — similarity ${finding.similarity_pct}%, technique ${finding.candidate.technique.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())}`,
    login_form_observed: insp
      ? insp.forms.some((fm) => fm.form_type === 'login' || fm.form_type === 'payment')
        ? 'Yes (observed in DOM)'
        : 'No login form observed'
      : hasLogin
        ? isLiveData
          ? 'Possible lure domain (inspect page to verify DOM)'
          : 'Yes (fixture model)'
        : 'No',
    similar_logo_observed: insp
      ? insp.images.some((im) => im.is_logo_candidate)
        ? 'Logo candidate observed in DOM'
        : 'No logo match observed'
      : hasLogo
        ? isLiveData
          ? 'Unverified (inspect page to verify assets)'
          : 'Yes (fixture model)'
        : 'No',
    shared_infrastructure: sharedInfra
      ? `Likely — ${facts?.infra_role} (shared-hosting/CDN caveat applies)`
      : 'Not indicated',
    suspicious_redirects: redirects,
  };

  return { sections, conclusions };
}

export function buildGeoData(findings: Finding[]): GeoPointSchema[] {
  const agg = new Map<
    string,
    {
      code: string;
      name: string;
      coords: [number, number];
      count: number;
      threats: number;
      asns: Set<string>;
      domains: string[];
    }
  >();

  for (const f of findings) {
    const facts = f.facts;
    if (!facts || !facts.country) continue;
    const code = facts.country.trim().toUpperCase();
    const info = COUNTRY_INFO[code];
    const [name, lat, lon] = info ?? [facts.region || code, 20.0, 0.0];
    let entry = agg.get(code);
    if (!entry) {
      entry = {
        code,
        name,
        coords: [(lon + 180.0) / 360.0, (90.0 - lat) / 180.0],
        count: 0,
        threats: 0,
        asns: new Set<string>(),
        domains: [],
      };
      agg.set(code, entry);
    }
    entry.count += 1;
    if (f.tier === 'CRITICAL' || f.tier === 'HIGH' || facts.is_live) entry.threats += 1;
    if (facts.asn) entry.asns.add(facts.asn);
    else if (facts.asn_org) entry.asns.add(facts.asn_org);
    entry.domains.push(f.candidate.domain);
  }

  return [...agg.values()]
    .map((g) => ({
      code: g.code,
      name: g.name,
      coords: g.coords,
      count: g.count,
      threats: g.threats,
      asns: [...g.asns].sort().slice(0, 6),
      domains: [...g.domains].sort().slice(0, 12),
    }))
    .sort((a, b) => b.count - a.count || a.code.localeCompare(b.code));
}

const CDN_ORG_MARKERS = [
  'cloudflare', 'akamai', 'fastly', 'cloudfront', 'amazon', 'google',
  'microsoft', 'azure', 'incapsula', 'imperva', 'stackpath', 'edgecast',
];
const SHARED_ROLE_MARKERS = ['cdn', 'cloud', 'shared', 'parked', 'proxy'];
const PUBLIC_NS_MARKERS = [
  'cloudflare.com', 'domaincontrol.com', 'registrar-servers.com',
  'awsdns', 'azure-dns', 'googledomains', 'nsone', 'dnsimple',
  'namecheaphosting', 'hostgator', 'bluehost',
];

function weakHosting(role: string | null, org: string | null): boolean {
  const roleL = (role ?? '').toLowerCase();
  const orgL = (org ?? '').toLowerCase();
  return (
    SHARED_ROLE_MARKERS.some((m) => roleL.includes(m)) ||
    CDN_ORG_MARKERS.some((m) => orgL.includes(m))
  );
}

interface ClusterEdge {
  from?: string;
  to?: string;
  indicator: string;
  value: string | number | null;
  weight: number;
  strength: string;
  provenance: string;
  values?: Array<string | number>;
  strengths?: string[];
}

interface ClusterRecord {
  domain: string;
  tier: Tier;
  score: number;
  a: string[];
  aaaa: string[];
  ns: string[];
  tls: string | null;
  asn: string | null;
  org: string | null;
  country: string | null;
  role: string | null;
  source: string | null;
  dns_status: string | null;
  observed_at: string | null;
  tls_observed_at: string | null;
}

function freshnessClass(observedAt: string | null): string {
  if (!observedAt) return 'unknown_freshness';
  const hasTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(observedAt);
  if (!hasTz) return 'unknown_freshness';
  const ms = Date.parse(observedAt);
  if (Number.isNaN(ms)) return 'unknown_freshness';
  if (ms > Date.now() + 5 * 60_000) return 'unknown_freshness';
  return isStaleTimestamp(observedAt, 7) ? 'stale' : 'current';
}

function evidenceClass(record: ClusterRecord, kind: 'dns' | 'tls'): string {
  if (record.source === 'OFFLINE FIXTURE') return 'fixture';
  if (record.source !== 'LIVE PUBLIC') return 'unavailable';
  if (kind === 'tls') return freshnessClass(record.tls_observed_at);
  if (record.dns_status !== 'resolved') return 'unavailable';
  return freshnessClass(record.observed_at);
}

function pairProvenance(a: ClusterRecord, b: ClusterRecord, kind: 'dns' | 'tls'): string | null {
  const left = evidenceClass(a, kind);
  const right = evidenceClass(b, kind);
  if (left === right && (left === 'current' || left === 'fixture')) return left;
  return null;
}

function pairEdgesOf(a: ClusterRecord, b: ClusterRecord): ClusterEdge[] {
  const edges: ClusterEdge[] = [];
  const dnsProv = pairProvenance(a, b, 'dns');
  const tlsProv = pairProvenance(a, b, 'tls');
  const weakA = weakHosting(a.role, a.org);
  const weakB = weakHosting(b.role, b.org);

  const aIps = new Set([...a.a, ...a.aaaa]);
  const bIps = new Set([...b.a, ...b.aaaa]);
  const sharedIps = [...aIps].filter((x) => bIps.has(x)).sort();
  if (sharedIps.length && dnsProv) {
    const weight = weakA || weakB ? 5 : 20;
    edges.push({
      indicator: 'ip',
      value: sharedIps[0],
      weight,
      strength: weight === 5 ? 'weak_shared_hosting' : 'shared_address',
      provenance: dnsProv,
    });
  }

  const aNs = new Set(a.ns);
  const sharedNs = b.ns.filter((x) => aNs.has(x)).sort();
  if (sharedNs.length && dnsProv) {
    const pub = PUBLIC_NS_MARKERS.some((m) => sharedNs[0].includes(m));
    edges.push({
      indicator: 'nameserver',
      value: sharedNs[0],
      weight: pub ? 8 : 15,
      strength: pub ? 'public_dns_provider' : 'shared_authoritative_ns',
      provenance: dnsProv,
    });
  }

  if (a.tls && a.tls === b.tls && tlsProv) {
    edges.push({
      indicator: 'tls_certificate',
      value: a.tls,
      weight: 25,
      strength: 'shared_certificate',
      provenance: tlsProv,
    });
  }

  if (a.asn && a.asn === b.asn && dnsProv) {
    edges.push({
      indicator: 'asn',
      value: a.asn,
      weight: 3,
      strength: 'shared_provider',
      provenance: dnsProv,
    });
  }

  return edges;
}

function pairMetricsOf(edgeList: ClusterEdge[]): [number, number, string, number] {
  const total = edgeList.reduce((acc, e) => acc + e.weight, 0);
  const independent = new Set(edgeList.map((e) => e.indicator)).size;
  const nonWeak = edgeList.some((e) => e.strength !== 'weak_shared_hosting');
  let level = 'weak';
  if (total >= 40 && independent >= 2 && nonWeak) level = 'strong';
  else if (total >= 20) level = 'moderate';
  const confidence = Math.min(90, Math.floor(total * 0.9) + (independent >= 2 ? 5 : 0));
  return [total, independent, level, confidence];
}

export function buildCampaignClusters(
  findings: Array<Finding | FindingSchema>
): ClusterSchema[] {
  const records: ClusterRecord[] = findings
    .map((f) => ({
      domain: f.candidate.domain,
      tier: f.tier,
      score: f.score,
      a: f.facts ? [...f.facts.a_records] : [],
      aaaa: f.facts ? [...f.facts.aaaa_records] : [],
      ns: f.facts ? f.facts.ns_records.map((n) => n.toLowerCase()) : [],
      tls: f.facts?.tls_fingerprint ?? null,
      asn: f.facts?.asn ?? null,
      org: f.facts?.asn_org ?? null,
      country: f.facts?.country ?? null,
      role: f.facts?.infra_role ?? null,
      source: f.facts?.source ?? null,
      dns_status: f.facts?.dns_status ?? null,
      observed_at: f.facts?.observed_at ?? null,
      tls_observed_at: f.facts?.tls_observed_at ?? null,
    }))
    .filter((r) => Boolean(r.domain));

  if (records.length < 2) return [];

  const edgesByPair = new Map<string, { pair: [string, string]; edges: ClusterEdge[]; metrics: [number, number, string, number] }>();
  for (let i = 0; i < records.length; i += 1) {
    for (let j = i + 1; j < records.length; j += 1) {
      const a = records[i];
      const b = records[j];
      const edges = pairEdgesOf(a, b);
      if (!edges.length) continue;
      const metrics = pairMetricsOf(edges);
      if (metrics[0] < 15) continue;
      const pair = [a.domain, b.domain].sort() as [string, string];
      edgesByPair.set(`${pair[0]}|${pair[1]}`, { pair, edges, metrics });
    }
  }

  const parent = new Map<string, string>(records.map((r) => [r.domain, r.domain]));
  const find = (x: string): string => {
    while (parent.get(x) !== x) {
      const p = parent.get(x)!;
      parent.set(x, parent.get(p)!);
      x = p;
    }
    return x;
  };
  const union = (x: string, y: string) => {
    const rx = find(x);
    const ry = find(y);
    if (rx !== ry) parent.set(rx, ry);
  };
  for (const { pair } of edgesByPair.values()) {
    union(pair[0], pair[1]);
  }

  const components = new Map<string, ClusterRecord[]>();
  for (const r of records) {
    const root = find(r.domain);
    const arr = components.get(root) ?? [];
    arr.push(r);
    components.set(root, arr);
  }

  const strongParent = new Map<string, string>(records.map((r) => [r.domain, r.domain]));
  const strongFind = (x: string): string => {
    while (strongParent.get(x) !== x) {
      const p = strongParent.get(x)!;
      strongParent.set(x, strongParent.get(p)!);
      x = p;
    }
    return x;
  };
  const strongUnion = (x: string, y: string) => {
    const rx = strongFind(x);
    const ry = strongFind(y);
    if (rx !== ry) strongParent.set(rx, ry);
  };
  for (const { pair, metrics } of edgesByPair.values()) {
    if (metrics[2] === 'strong') strongUnion(pair[0], pair[1]);
  }

  const strongMap = new Map<string, string[]>();
  for (const r of records) {
    const root = strongFind(r.domain);
    const arr = strongMap.get(root) ?? [];
    arr.push(r.domain);
    strongMap.set(root, arr);
  }
  const strongGroups = [...strongMap.values()]
    .filter((g) => g.length >= 2)
    .map((g) => [...g].sort())
    .sort((a, b) => a[0].localeCompare(b[0]));

  const coreOf = new Map<string, number>();
  strongGroups.forEach((group, idx) => {
    for (const d of group) coreOf.set(d, idx);
  });

  const sourceByDomain = new Map(records.map((r) => [r.domain, r.source]));

  const clusters: ClusterSchema[] = [];

  for (const members of components.values()) {
    if (members.length < 2) continue;
    const names = new Set(members.map((m) => m.domain));
    const pairEntries = [...edgesByPair.values()].filter(
      ({ pair }) => names.has(pair[0]) && names.has(pair[1])
    );
    if (!pairEntries.length) continue;

    // Representative evidence per indicator
    const byInd = new Map<string, ClusterEdge[]>();
    for (const { edges } of pairEntries) {
      for (const e of edges) {
        const arr = byInd.get(e.indicator) ?? [];
        arr.push(e);
        byInd.set(e.indicator, arr);
      }
    }
    const evidence: Array<Record<string, unknown>> = [];
    for (const [indicator, indEdges] of byInd.entries()) {
      const maxWeight = Math.max(...indEdges.map((e) => e.weight));
      const top = indEdges.filter((e) => e.weight === maxWeight);
      const values = [...new Set(top.map((e) => String(e.value)))].sort();
      const strengths = [...new Set(top.map((e) => e.strength))].sort();
      const provs = [...new Set(top.map((e) => e.provenance))].sort();
      const canonical = [...top].sort((a, b) =>
        `${a.value}|${a.strength}`.localeCompare(`${b.value}|${b.strength}`)
      )[0];
      evidence.push({
        indicator,
        value: canonical.value,
        values,
        weight: maxWeight,
        strength: canonical.strength,
        strengths,
        provenance: provs.length === 1 ? provs[0] : 'mixed',
      });
    }
    evidence.sort(
      (a, b) =>
        Number(b.weight) - Number(a.weight) ||
        String(a.indicator).localeCompare(String(b.indicator)) ||
        String(a.value).localeCompare(String(b.value))
    );

    const flatEdges = pairEntries
      .slice()
      .sort((a, b) => `${a.pair[0]}|${a.pair[1]}`.localeCompare(`${b.pair[0]}|${b.pair[1]}`))
      .flatMap(({ pair, edges }) => edges.map((e) => ({ from: pair[0], to: pair[1], ...e })));

    const common = (key: 'asn' | 'org' | 'country' | 'role'): string => {
      const vals = new Set(members.map((m) => m[key]).filter((v): v is string => Boolean(v)));
      if (vals.size === 1) return [...vals][0];
      return vals.size > 1 ? 'Mixed' : 'N/A';
    };

    const pairsByDomain = new Map<
      string,
      Array<{ pair: [string, string]; edges: ClusterEdge[]; metrics: [number, number, string, number] }>
    >();
    for (const entry of pairEntries) {
      for (const end of entry.pair) {
        const arr = pairsByDomain.get(end) ?? [];
        arr.push(entry);
        pairsByDomain.set(end, arr);
      }
    }

    const membershipMap = new Map<string, Record<string, unknown>>();
    for (const m of members) {
      const list = pairsByDomain.get(m.domain) ?? [];
      if (!list.length) {
        membershipMap.set(m.domain, {
          membership_level: 'unlinked',
          membership_class: 'unlinked',
          membership_confidence: 0,
          membership_strength: 0,
          connected_to: [],
          membership_evidence: [],
        });
        continue;
      }
      const best = [...list].sort((a, b) => {
        if (b.metrics[0] !== a.metrics[0]) return b.metrics[0] - a.metrics[0];
        if (b.metrics[1] !== a.metrics[1]) return b.metrics[1] - a.metrics[1];
        return `${a.pair[0]}|${a.pair[1]}`.localeCompare(`${b.pair[0]}|${b.pair[1]}`);
      })[0];
      const [total, _ind, level, conf] = best.metrics;
      const other = best.pair[0] === m.domain ? best.pair[1] : best.pair[0];
      const mClass =
        level === 'strong' ? 'core' : level === 'moderate' ? 'connected' : 'peripheral';
      membershipMap.set(m.domain, {
        membership_level: level,
        membership_class: mClass,
        membership_confidence: conf,
        membership_strength: total,
        connected_to: [other],
        membership_evidence: [...best.edges]
          .sort((a, b) => b.weight - a.weight || a.indicator.localeCompare(b.indicator))
          .map((e) => ({ from: best.pair[0], to: best.pair[1], ...e })),
      });
    }

    let confidence = Math.min(
      ...[...membershipMap.values()].map((v) => Number(v.membership_confidence))
    );

    const coreIds = [...new Set([...names].map((d) => coreOf.get(d)).filter((id): id is number => id !== undefined))].sort(
      (a, b) => a - b
    );
    const localCore = new Map<number, number>(coreIds.map((gid, lid) => [gid, lid]));
    const cores: Array<Record<string, unknown>> = coreIds.map((gid) => {
      const group = strongGroups[gid].filter((d) => names.has(d));
      const coreConf = Math.min(
        ...group.map((d) => Number(membershipMap.get(d)?.membership_confidence ?? 0))
      );
      const srcs = new Set(group.map((d) => sourceByDomain.get(d)));
      let coreSource = 'unknown';
      if (srcs.size === 1 && srcs.has('LIVE PUBLIC')) coreSource = 'live';
      else if (srcs.size === 1 && srcs.has('OFFLINE FIXTURE')) coreSource = 'fixture';
      else if (srcs.size > 0) coreSource = 'mixed';
      return {
        id: localCore.get(gid)!,
        members: group,
        confidence: coreConf,
        level: 'strong',
        source: coreSource,
      };
    });

    const coreConfidence = cores.length
      ? Math.max(...cores.map((c) => Number(c.confidence)))
      : null;

    const bridges: Array<Record<string, unknown>> = [];
    let cohesion: Record<string, unknown> | null = null;
    let level = 'infrastructure_cooccurrence';

    if (cores.length >= 2) {
      // Max spanning tree over connected component
      const mstParent = new Map<string, string>([...names].map((n) => [n, n]));
      const mstFind = (n: string): string => {
        while (mstParent.get(n) !== n) {
          const p = mstParent.get(n)!;
          mstParent.set(n, mstParent.get(p)!);
          n = p;
        }
        return n;
      };
      const sortedPairs = [...pairEntries].sort(
        (a, b) =>
          b.metrics[0] - a.metrics[0] ||
          b.metrics[1] - a.metrics[1] ||
          `${a.pair[0]}|${a.pair[1]}`.localeCompare(`${b.pair[0]}|${b.pair[1]}`)
      );
      const tree: typeof pairEntries = [];
      for (const entry of sortedPairs) {
        const ra = mstFind(entry.pair[0]);
        const rb = mstFind(entry.pair[1]);
        if (ra !== rb) {
          mstParent.set(ra, rb);
          tree.push(entry);
        }
      }

      const interCore = tree.filter(({ pair }) => {
        const lc = coreOf.get(pair[0]);
        const rc = coreOf.get(pair[1]);
        return !(lc !== undefined && rc !== undefined && lc === rc);
      });

      for (const { pair, edges, metrics } of interCore) {
        const lc = coreOf.get(pair[0]);
        const rc = coreOf.get(pair[1]);
        bridges.push({
          from: pair[0],
          to: pair[1],
          from_core: lc !== undefined ? localCore.get(lc) ?? null : null,
          to_core: rc !== undefined ? localCore.get(rc) ?? null : null,
          edges: [...edges]
            .sort((a, b) => b.weight - a.weight || a.indicator.localeCompare(b.indicator))
            .map((e) => ({ from: pair[0], to: pair[1], ...e })),
          strength: metrics[0],
          independent_indicators: metrics[1],
          confidence: metrics[3],
          level: metrics[2],
        });
      }

      if (interCore.length > 0) {
        const bottleneck = [...interCore].sort(
          (a, b) =>
            a.metrics[0] - b.metrics[0] ||
            a.metrics[3] - b.metrics[3] ||
            a.pair[0].localeCompare(b.pair[0])
        )[0];
        const [bStrength, _bInd, bLevel, bConf] = bottleneck.metrics;
        cohesion = {
          confidence: bConf,
          level: bLevel,
          method: 'maximum-spanning-tree bottleneck across strong cores',
          core_count: cores.length,
          bridge_count: bridges.length,
          bottleneck_strength: bStrength,
        };
        confidence = bConf;
        if (bLevel === 'weak') level = 'strong_cores_with_weak_links';
        else if (bLevel === 'moderate') level = 'strong_cores_with_moderate_links';
        else level = 'strong_evidence_of_common_control';
      } else {
        level = 'strong_cores_with_weak_links';
      }
    } else if (cores.length === 1) {
      const coreDomains = new Set(cores[0].members as string[]);
      level = [...names].every((d) => coreDomains.has(d))
        ? 'strong_evidence_of_common_control'
        : 'strong_core_with_peripheral_members';
    } else {
      const levels = new Set(
        [...membershipMap.values()].map((v) => String(v.membership_level))
      );
      level =
        levels.size === 1 && levels.has('moderate')
          ? 'potential_operational_relationship'
          : 'infrastructure_cooccurrence';
    }

    const pivot = evidence[0];
    const allIps = [...new Set(members.flatMap((m) => [...m.a, ...m.aaaa]))].sort();
    let headlineIp = 'N/A';
    if (pivot.indicator === 'ip' && pivot.value) headlineIp = String(pivot.value);
    else if (allIps.length) headlineIp = allIps[0];

    const sevRank: Record<Tier, number> = { CRITICAL: 3, HIGH: 2, WATCH: 1, LOW: 0 };
    const highest = [...members].sort(
      (a, b) => sevRank[b.tier] - sevRank[a.tier]
    )[0].tier;

    const allFixture = members.every((m) => m.source === 'OFFLINE FIXTURE');
    const allLive = members.every((m) => m.source === 'LIVE PUBLIC');

    clusters.push({
      ip: headlineIp,
      ips: allIps,
      asn: common('asn'),
      org: common('org'),
      country: common('country'),
      role: common('role'),
      members: [...members]
        .sort((a, b) => b.score - a.score || a.domain.localeCompare(b.domain))
        .map((m) => ({
          domain: m.domain,
          tier: m.tier,
          score: m.score,
          ...membershipMap.get(m.domain),
        })),
      threats: members.filter((m) => m.tier === 'CRITICAL' || m.tier === 'HIGH').length,
      highest_severity: highest,
      confidence,
      core_confidence: coreConfidence,
      relationship_level: level,
      pivot: {
        indicator: pivot.indicator,
        value: pivot.value,
        values: pivot.values,
        strength: pivot.strength,
        strengths: pivot.strengths,
        provenance: pivot.provenance,
      },
      evidence,
      edges: flatEdges,
      cores,
      bridges,
      cohesion,
      data_source: allFixture ? 'fixture' : allLive ? 'live' : 'mixed',
      caveat:
        'Evidence-weighted infrastructure relationship. Co-location on shared hosting/CDN does not prove common ownership; a confirmed campaign requires independent supporting evidence.',
    });
  }

  return clusters.sort(
    (a, b) =>
      b.confidence - a.confidence ||
      a.ip.localeCompare(b.ip) ||
      String(a.members[0]?.domain ?? '').localeCompare(String(b.members[0]?.domain ?? ''))
  );
}

export function calculateAggregateImpact(findings: Array<Finding | FindingSchema>): ImpactSchema {
  const total = findings.length;
  const live = findings.filter((f) => Boolean(f.facts && f.facts.is_live)).length;
  const critical = findings.filter((f) => f.tier === 'CRITICAL').length;
  const triageHours = Math.round((total * 0.35 + live * 1.5 + critical * 2.0) * 10) / 10;
  const low = 8_000 + live * 4_500 + critical * 6_000;
  const high = low * 3 + 25_000;
  const fmt = (n: number) => `$${n.toLocaleString('en-US')}`;
  return {
    harm_category: 'Credential phishing & brand impersonation',
    triage_hours: triageHours,
    exposure_low: fmt(low),
    exposure_high: fmt(high),
    defensive_cost: fmt(Math.floor(low / 3)),
    note: 'Modeled business impact derived from candidate volume, liveness, and tier distribution. Not a verified financial loss figure.',
  };
}
