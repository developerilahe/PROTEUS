import { createHash } from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import { isIP } from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { fromAscii, registrableDomain, toAscii } from './normalize.ts';
import type {
  Certificate,
  DnsEnrichment,
  DnsFacts,
  DomainEnrichment,
  IpInfrastructure,
  LookupResult,
  NetworkRegistration,
  PastIp,
  Registration,
  Reputation,
} from './types.ts';

export const LIVE_SCAN_BUDGET_MS = 22_000;
export const LIVE_DOMAIN_BUDGET_MS = 4_500;

export const COUNTRY_INFO: Record<string, [string, number, number]> = {
  AE: ['United Arab Emirates', 23.42, 53.85],
  AR: ['Argentina', -38.42, -63.62],
  AT: ['Austria', 47.52, 14.55],
  AU: ['Australia', -25.27, 133.78],
  AZ: ['Azerbaijan', 40.14, 47.58],
  BE: ['Belgium', 50.5, 4.47],
  BG: ['Bulgaria', 42.73, 25.49],
  BR: ['Brazil', -14.24, -51.93],
  BY: ['Belarus', 53.71, 27.95],
  CA: ['Canada', 56.13, -106.35],
  CH: ['Switzerland', 46.82, 8.23],
  CL: ['Chile', -35.68, -71.54],
  CN: ['China', 35.86, 104.2],
  CO: ['Colombia', 4.57, -74.3],
  CZ: ['Czechia', 49.82, 15.47],
  DE: ['Germany', 51.17, 10.45],
  DK: ['Denmark', 56.26, 9.5],
  EE: ['Estonia', 58.6, 25.01],
  EG: ['Egypt', 26.82, 30.8],
  ES: ['Spain', 40.46, -3.75],
  FI: ['Finland', 61.92, 25.75],
  FR: ['France', 46.23, 2.21],
  GB: ['United Kingdom', 55.38, -3.44],
  GE: ['Georgia', 42.32, 43.36],
  GR: ['Greece', 39.07, 21.82],
  HK: ['Hong Kong', 22.32, 114.17],
  HR: ['Croatia', 45.1, 15.2],
  HU: ['Hungary', 47.16, 19.5],
  ID: ['Indonesia', -0.79, 113.92],
  IE: ['Ireland', 53.14, -7.69],
  IL: ['Israel', 31.05, 34.85],
  IN: ['India', 20.59, 78.96],
  IR: ['Iran', 32.43, 53.69],
  IS: ['Iceland', 64.96, -19.02],
  IT: ['Italy', 41.87, 12.57],
  JP: ['Japan', 36.2, 138.25],
  KR: ['South Korea', 35.91, 127.77],
  KZ: ['Kazakhstan', 48.02, 66.92],
  LT: ['Lithuania', 55.17, 23.88],
  LU: ['Luxembourg', 49.82, 6.13],
  LV: ['Latvia', 56.88, 24.6],
  MA: ['Morocco', 31.79, -7.09],
  MD: ['Moldova', 47.41, 28.37],
  MX: ['Mexico', 23.63, -102.55],
  MY: ['Malaysia', 4.21, 101.98],
  NG: ['Nigeria', 9.08, 8.68],
  NL: ['Netherlands', 52.13, 5.29],
  NO: ['Norway', 60.47, 8.47],
  NZ: ['New Zealand', -40.9, 174.89],
  PA: ['Panama', 8.54, -80.78],
  PH: ['Philippines', 12.88, 121.77],
  PK: ['Pakistan', 30.38, 69.35],
  PL: ['Poland', 51.92, 19.15],
  PT: ['Portugal', 39.4, -8.22],
  QA: ['Qatar', 25.35, 51.18],
  RO: ['Romania', 45.94, 24.97],
  RS: ['Serbia', 44.02, 21.01],
  RU: ['Russia', 61.52, 105.32],
  SA: ['Saudi Arabia', 23.89, 45.08],
  SC: ['Seychelles', -4.68, 55.49],
  SE: ['Sweden', 60.13, 18.64],
  SG: ['Singapore', 1.35, 103.82],
  SK: ['Slovakia', 48.67, 19.7],
  TH: ['Thailand', 15.87, 100.99],
  TR: ['Turkey', 38.96, 35.24],
  TW: ['Taiwan', 23.7, 120.96],
  UA: ['Ukraine', 48.38, 31.17],
  US: ['United States', 37.09, -95.71],
  UZ: ['Uzbekistan', 41.38, 64.59],
  VN: ['Vietnam', 14.06, 108.28],
  ZA: ['South Africa', -30.56, 22.94],
};

const ORG_POOL = [
  'HostSlick B.V.', 'M247 Europe SRL', 'Cloudflare, Inc.', 'DigitalOcean, LLC',
  'OVH SAS', 'Hetzner Online GmbH', 'Amazon.com, Inc.', 'Namecheap, Inc.',
  'Contabo GmbH', 'Frantech Solutions', 'Stark Industries Networks',
];

const ROLE_POOL = [
  'Shared Hosting', 'Bulletproof/High-Risk Hosting', 'CDN',
  'VPS Provider', 'Cloud Hosting', 'Parked/Proxy',
];

const COUNTRY_CODES = Object.keys(COUNTRY_INFO);

const ISSUERS = [
  "Let's Encrypt", 'DigiCert', 'Sectigo', 'ZeroSSL', 'Google Trust Services',
];

function hashMod(value: string, mod: number): number {
  const hex = createHash('sha256').update(value, 'utf8').digest('hex');
  return Number(BigInt(`0x${hex}`) % BigInt(mod));
}

function netblock(ip: string): string {
  const parts = ip.split('.');
  if (parts.length === 4) {
    return `${parts[0]}.${parts[1]}.0.0/16`;
  }
  return 'N/A';
}

function fingerprint(seed: string): string {
  const digest = createHash('sha256').update(seed, 'utf8').digest('hex').slice(0, 32).toUpperCase();
  const pairs: string[] = [];
  for (let i = 0; i < digest.length; i += 2) {
    pairs.push(digest.slice(i, i + 2));
  }
  return pairs.join(':');
}

function makeFacts(partial: Partial<DnsFacts>): DnsFacts {
  const a_records = partial.a_records ?? [];
  const aaaa_records = partial.aaaa_records ?? [];
  const mx_records = partial.mx_records ?? [];
  return {
    a_records,
    aaaa_records,
    mx_records,
    ns_records: partial.ns_records ?? [],
    spf: partial.spf ?? null,
    dmarc: partial.dmarc ?? null,
    created_days_ago: partial.created_days_ago ?? null,
    registrar: partial.registrar ?? null,
    asn: partial.asn ?? null,
    asn_org: partial.asn_org ?? null,
    country: partial.country ?? null,
    region: partial.region ?? null,
    netblock: partial.netblock ?? null,
    infra_role: partial.infra_role ?? null,
    rdns: partial.rdns ?? null,
    abuse_contact: partial.abuse_contact ?? null,
    past_ips: partial.past_ips ?? [],
    tls_issuer: partial.tls_issuer ?? null,
    tls_subject: partial.tls_subject ?? null,
    tls_sans: partial.tls_sans ?? [],
    tls_not_before: partial.tls_not_before ?? null,
    tls_not_after: partial.tls_not_after ?? null,
    tls_fingerprint: partial.tls_fingerprint ?? null,
    tls_observed_at: partial.tls_observed_at ?? null,
    source: partial.source ?? 'OFFLINE FIXTURE',
    dns_status: partial.dns_status ?? 'unknown',
    observed_at: partial.observed_at ?? null,
    is_live: a_records.length > 0 || aaaa_records.length > 0 || mx_records.length > 0,
    is_mail_enabled: mx_records.length > 0,
  };
}

interface FixtureRecord {
  a_records?: string[];
  aaaa_records?: string[];
  mx_records?: string[];
  ns_records?: string[];
  spf?: string | null;
  dmarc?: string | null;
  created_days_ago?: number | null;
  registrar?: string | null;
  asn?: string | null;
  asn_org?: string | null;
  country?: string | null;
  region?: string | null;
  netblock?: string | null;
  infra_role?: string | null;
  rdns?: string | null;
  abuse_contact?: string | null;
  past_ips?: Array<[string, string] | PastIp>;
  tls_issuer?: string | null;
  tls_subject?: string | null;
  tls_sans?: string[];
  tls_fingerprint?: string | null;
}

function enrichFixture(registrable: string, data: FixtureRecord): DnsFacts {
  const nowMs = Date.now();
  const seed = registrable.toLowerCase();
  const h = hashMod(seed, 1_000_003);

  const a_records = [...(data.a_records ?? [])];
  const aaaa_records = [...(data.aaaa_records ?? [])];
  const mx_records = [...(data.mx_records ?? [])];
  const ns_records = [...(data.ns_records ?? [])];

  let ip: string | null = a_records.length ? a_records[0] : null;
  if (ip === null && (mx_records.length > 0 || aaaa_records.length > 0)) {
    ip = `185.${h % 250}.${Math.floor(h / 250) % 250}.${Math.floor(h / 62_500) % 250}`;
    a_records.push(ip);
  }

  let created = data.created_days_ago ?? null;
  if (created === null && (ip !== null || mx_records.length > 0)) {
    created = 30 + (h % 900);
  }

  const asn = data.asn || `AS${1000 + (h % 39000)}`;
  const org = data.asn_org || ORG_POOL[h % ORG_POOL.length];
  let country = data.country ?? null;
  if (!country || !(country in COUNTRY_INFO)) {
    country = COUNTRY_CODES[h % COUNTRY_CODES.length];
  }
  const role = data.infra_role || ROLE_POOL[h % ROLE_POOL.length];

  const slug = org
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .slice(0, 14);
  let rdns = data.rdns ?? null;
  if (!rdns && ip) {
    rdns = `host-${h % 9999}.${slug}.net`;
  }
  const abuse = data.abuse_contact || `abuse@${slug}.example`;

  let notBefore: string | null = null;
  let notAfter: string | null = null;
  if (ip !== null || mx_records.length > 0) {
    const age = Math.min(created ?? 90, 90);
    const nbMs = nowMs - age * 86_400_000;
    const naMs = nbMs + 90 * 86_400_000;
    notBefore = new Date(nbMs).toISOString();
    notAfter = new Date(naMs).toISOString();
  }

  const past_ips: PastIp[] = (data.past_ips ?? []).map((item) =>
    Array.isArray(item) ? { ip: item[0], seen: item[1] } : item
  );
  if (past_ips.length === 0 && created && h % 3 === 0) {
    const count = 1 + (h % 2);
    for (let i = 0; i < count; i += 1) {
      const oldIp = `45.${h % 200}.${(Math.floor(h / 3) + i) % 250}.${(Math.floor(h / 7) + i) % 250}`;
      const daysAgo = Math.floor((created * (i + 1)) / 4);
      const seen = new Date(nowMs - daysAgo * 86_400_000).toISOString();
      past_ips.push({ ip: oldIp, seen });
    }
  }

  return makeFacts({
    a_records,
    aaaa_records,
    mx_records,
    ns_records,
    spf: data.spf ?? null,
    dmarc: data.dmarc ?? null,
    created_days_ago: created,
    registrar: data.registrar || 'N/A',
    asn,
    asn_org: org,
    country,
    region: data.region || country,
    netblock: data.netblock || (ip ? netblock(ip) : 'N/A'),
    infra_role: role,
    rdns: rdns || 'N/A',
    abuse_contact: abuse,
    past_ips,
    tls_issuer: data.tls_issuer || ISSUERS[h % ISSUERS.length],
    tls_subject: data.tls_subject || registrable,
    tls_sans: data.tls_sans ?? [registrable, `www.${registrable}`],
    tls_not_before: notBefore || 'N/A',
    tls_not_after: notAfter || 'N/A',
    tls_fingerprint: data.tls_fingerprint || fingerprint(seed),
    source: 'OFFLINE FIXTURE',
    dns_status: 'fixture',
    observed_at: null,
  });
}

export class FixtureResolver {
  private readonly data: Record<string, FixtureRecord> = {};

  constructor(fixturePath: string) {
    if (fs.existsSync(fixturePath)) {
      const raw = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as {
        domains?: Record<string, FixtureRecord>;
      } & Record<string, FixtureRecord>;
      const domains =
        raw && typeof raw === 'object' && raw.domains && typeof raw.domains === 'object'
          ? raw.domains
          : raw;
      for (const [k, v] of Object.entries(domains)) {
        this.data[k.toLowerCase()] = v;
      }
    }
  }

  private keys(registrable: string): string[] {
    const out = [registrable.toLowerCase()];
    try {
      const a = toAscii(registrable).toLowerCase();
      if (!out.includes(a)) out.push(a);
    } catch {
      // ignore
    }
    try {
      const d = fromAscii(registrable).toLowerCase();
      if (!out.includes(d)) out.push(d);
    } catch {
      // ignore
    }
    return out;
  }

  lookup(registrable: string): DnsFacts | null {
    for (const key of this.keys(registrable)) {
      if (key in this.data) {
        return enrichFixture(key, this.data[key]);
      }
    }
    return null;
  }
}

export class EnrichmentCache {
  private readonly store = new Map<string, { value: unknown; expiresAt: number }>();

  get<T>(key: string): T | undefined {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return undefined;
    }
    return entry.value as T;
  }

  set<T>(key: string, value: T, ttlMs = 300_000): void {
    this.store.set(key, { value, expiresAt: Date.now() + ttlMs });
  }
}

function nowIso(): string {
  return new Date().toISOString();
}

function notCollectedDns(): DnsEnrichment {
  const nc: LookupResult<string[]> = { status: 'not_collected' };
  return { a: nc, aaaa: nc, mx: nc, ns: nc, txt: nc, spf: nc, dmarc: nc };
}

function timedOut<T>(source: string): LookupResult<T> {
  return {
    status: 'lookup_failed',
    source,
    checked_at: nowIso(),
    detail: 'Lookup timed out',
  };
}

async function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((resolve) => {
        timer = setTimeout(() => resolve(fallback), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function resolveViaDoh(
  hostname: string,
  rrtype: 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT',
  timeoutMs: number
): Promise<LookupResult<string[]> | null> {
  const checkedAt = nowIso();
  const rrTypeMap: Record<typeof rrtype, number> = {
    A: 1,
    AAAA: 28,
    MX: 15,
    NS: 2,
    TXT: 16,
  };
  try {
    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${rrtype}`,
      {
        headers: { accept: 'application/dns-json' },
        signal: AbortSignal.timeout(Math.min(1800, timeoutMs)),
      }
    );
    if (!res.ok) return null;
    const payload = (await res.json()) as {
      Status?: number;
      Answer?: Array<{ type?: number; data?: string }>;
    };
    const expectedType = rrTypeMap[rrtype];
    const answers = (payload.Answer ?? [])
      .filter((a) => a.type === expectedType && typeof a.data === 'string')
      .map((a) => {
        let v = String(a.data).trim();
        if (rrtype === 'TXT') {
          v = v.replace(/^"|"$/g, '').replace(/"\s*"/g, '');
        } else if (rrtype === 'NS') {
          v = v.replace(/\.$/, '');
        } else if (rrtype === 'MX') {
          v = v.replace(/\.$/, '');
        }
        return v;
      })
      .filter(Boolean);
    const deduped = [...new Set(answers)];
    if (deduped.length > 0) {
      return { status: 'found', data: deduped, source: 'Cloudflare DoH', checked_at: checkedAt };
    }
    if (payload.Status === 3) {
      return { status: 'no_records', source: 'Cloudflare DoH', checked_at: checkedAt, detail: 'NXDOMAIN' };
    }
    if (payload.Status === 0) {
      return { status: 'no_records', source: 'Cloudflare DoH', checked_at: checkedAt, detail: 'NODATA' };
    }
    return null;
  } catch {
    return null;
  }
}

async function resolveRecord(
  hostname: string,
  rrtype: 'A' | 'AAAA' | 'MX' | 'NS' | 'TXT',
  timeoutMs: number
): Promise<LookupResult<string[]>> {
  const checkedAt = nowIso();
  const source = 'System DNS';
  const task = (async (): Promise<LookupResult<string[]>> => {
    try {
      let values: string[] = [];
      if (rrtype === 'A') {
        values = await dns.resolve4(hostname);
      } else if (rrtype === 'AAAA') {
        values = await dns.resolve6(hostname);
      } else if (rrtype === 'MX') {
        const recs = await dns.resolveMx(hostname);
        values = recs.map((r) => `${r.priority} ${r.exchange}`);
      } else if (rrtype === 'NS') {
        values = await dns.resolveNs(hostname);
      } else if (rrtype === 'TXT') {
        const recs = await dns.resolveTxt(hostname);
        values = recs.map((parts) => parts.join(''));
      }
      const deduped = [...new Set(values)];
      if (!deduped.length) {
        return { status: 'no_records', source, checked_at: checkedAt };
      }
      return { status: 'found', data: deduped, source, checked_at: checkedAt };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code ?? 'DNS_ERROR';
      if (code === 'ENOTFOUND' || code === 'ENODATA') {
        return {
          status: 'no_records',
          source,
          checked_at: checkedAt,
          detail: code === 'ENOTFOUND' ? 'NXDOMAIN' : 'NODATA',
        };
      }
      const doh = await resolveViaDoh(hostname, rrtype, timeoutMs);
      if (doh) return doh;
      return {
        status: 'lookup_failed',
        source,
        checked_at: checkedAt,
        detail: code,
      };
    }
  })();

  const result = await withTimeout(task, timeoutMs, timedOut<string[]>(source));
  if (result.status === 'lookup_failed') {
    const doh = await resolveViaDoh(hostname, rrtype, timeoutMs);
    if (doh) return doh;
  }
  return result;
}

function filterPolicy(
  records: LookupResult<string[]>,
  pattern: RegExp
): LookupResult<string[]> {
  if (records.status !== 'found') return records;
  const matched = (records.data ?? []).filter((v) => pattern.test(v));
  if (!matched.length) {
    return { ...records, status: 'no_records', data: null };
  }
  return { ...records, data: matched };
}

export async function lookupDnsLive(
  hostname: string,
  timeoutMs: number,
  cache: EnrichmentCache
): Promise<DnsEnrichment> {
  const cacheKey = `dns:${hostname}`;
  const cached = cache.get<DnsEnrichment>(cacheKey);
  if (cached) return cached;

  const [a, aaaa, mx, ns, txt, dmarcTxt] = await Promise.all([
    resolveRecord(hostname, 'A', timeoutMs),
    resolveRecord(hostname, 'AAAA', timeoutMs),
    resolveRecord(hostname, 'MX', timeoutMs),
    resolveRecord(hostname, 'NS', timeoutMs),
    resolveRecord(hostname, 'TXT', timeoutMs),
    resolveRecord(`_dmarc.${hostname}`, 'TXT', timeoutMs),
  ]);

  const result: DnsEnrichment = {
    a,
    aaaa,
    mx,
    ns,
    txt,
    spf: filterPolicy(txt, /^v=spf1(?: |$)/i),
    dmarc: filterPolicy(dmarcTxt, /^v=DMARC1(?:\s*;|$)/),
  };
  cache.set(cacheKey, result);
  return result;
}

function extractVcardField(
  entity: Record<string, unknown>,
  fieldName: string
): string | null {
  const vcard = entity.vcardArray;
  if (Array.isArray(vcard) && vcard.length === 2 && Array.isArray(vcard[1])) {
    for (const item of vcard[1] as unknown[]) {
      if (
        Array.isArray(item) &&
        item.length >= 4 &&
        String(item[0]).toLowerCase() === fieldName &&
        typeof item[3] === 'string'
      ) {
        const val = item[3].trim();
        if (val) return val;
      }
    }
  }
  return null;
}

function extractAbuseFromEntities(entities: Array<Record<string, unknown>>): string | null {
  for (const ent of entities) {
    const roles = Array.isArray(ent.roles) ? ent.roles.map((r) => String(r).toLowerCase()) : [];
    if (roles.includes('abuse')) {
      const email = extractVcardField(ent, 'email');
      if (email) return email;
      const tel = extractVcardField(ent, 'tel');
      if (tel) return tel;
    }
    if (Array.isArray(ent.entities)) {
      const nested = extractAbuseFromEntities(ent.entities as Array<Record<string, unknown>>);
      if (nested) return nested;
    }
  }
  return null;
}

async function fetchRdapEndpoint(url: string, timeoutMs: number): Promise<Response | null> {
  try {
    return await fetch(url, {
      headers: { accept: 'application/rdap+json, application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return null;
  }
}

export async function lookupRdapLive(
  domain: string,
  timeoutMs: number,
  cache: EnrichmentCache
): Promise<LookupResult<Registration>> {
  const cacheKey = `rdap:domain:${domain}`;
  const cached = cache.get<LookupResult<Registration>>(cacheKey);
  if (cached) return cached;

  const checkedAt = nowIso();
  const bootstrap = 'rdap.org';
  try {
    let res = await fetchRdapEndpoint(`https://${bootstrap}/domain/${encodeURIComponent(domain)}`, timeoutMs);
    if ((!res || !res.ok) && domain.endsWith('.com')) {
      const vs = await fetchRdapEndpoint(
        `https://rdap.verisign.com/com/v1/domain/${encodeURIComponent(domain)}`,
        Math.min(2500, timeoutMs)
      );
      if (vs && vs.ok) res = vs;
    } else if ((!res || !res.ok) && domain.endsWith('.net')) {
      const vs = await fetchRdapEndpoint(
        `https://rdap.verisign.com/net/v1/domain/${encodeURIComponent(domain)}`,
        Math.min(2500, timeoutMs)
      );
      if (vs && vs.ok) res = vs;
    }

    if (!res) {
      return { status: 'lookup_failed', source: bootstrap, checked_at: checkedAt, detail: 'RDAP unreachable' };
    }

    const source = (() => {
      try {
        return new URL(res.url).hostname || bootstrap;
      } catch {
        return bootstrap;
      }
    })();

    if (res.status === 404) {
      const out: LookupResult<Registration> =
        source === bootstrap
          ? {
              status: 'source_unavailable',
              source,
              checked_at: checkedAt,
              detail: 'No authoritative RDAP service found',
            }
          : { status: 'no_records', source, checked_at: checkedAt };
      cache.set(cacheKey, out);
      return out;
    }
    if (!res.ok) {
      return {
        status: 'lookup_failed',
        source,
        checked_at: checkedAt,
        detail: `HTTP ${res.status}`,
      };
    }

    const payload = (await res.json()) as Record<string, unknown>;
    if (payload?.objectClassName !== 'domain') {
      throw new Error('Expected an RDAP domain response');
    }

    const events = Array.isArray(payload.events) ? (payload.events as Array<Record<string, unknown>>) : [];
    let regDate: string | null = null;
    let expDate: string | null = null;
    for (const ev of events) {
      const action = String(ev.eventAction ?? '').toLowerCase();
      if ((action === 'registration' || action === 'created') && typeof ev.eventDate === 'string' && !regDate) {
        regDate = ev.eventDate;
      }
      if ((action === 'expiration' || action === 'soft expiration') && typeof ev.eventDate === 'string' && !expDate) {
        expDate = ev.eventDate;
      }
    }

    let registrar: string | null = null;
    const entities = Array.isArray(payload.entities)
      ? (payload.entities as Array<Record<string, unknown>>)
      : [];
    for (const ent of entities) {
      const roles = Array.isArray(ent.roles) ? ent.roles.map((r) => String(r).toLowerCase()) : [];
      if (!roles.includes('registrar')) continue;
      registrar = extractVcardField(ent, 'fn') ?? extractVcardField(ent, 'org');
      if (!registrar && typeof ent.handle === 'string' && ent.handle.trim()) {
        registrar = `Registrar #${ent.handle.trim()}`;
      }
      if (registrar) break;
    }

    const abuseContact = extractAbuseFromEntities(entities);
    const rdapNameservers = Array.isArray(payload.nameservers)
      ? (payload.nameservers as Array<Record<string, unknown>>)
          .map((ns) => (typeof ns.ldhName === 'string' ? ns.ldhName.toLowerCase() : ''))
          .filter(Boolean)
      : [];

    const out: LookupResult<Registration> = {
      status: 'found',
      data: {
        registration_date: regDate,
        expiration_date: expDate,
        registrar,
        abuse_contact: abuseContact,
        domain_statuses: Array.isArray(payload.status)
          ? payload.status.filter((s): s is string => typeof s === 'string')
          : [],
        nameservers: rdapNameservers,
      },
      source,
      checked_at: checkedAt,
    };
    cache.set(cacheKey, out);
    return out;
  } catch (err) {
    return {
      status: 'lookup_failed',
      source: bootstrap,
      checked_at: checkedAt,
      detail: err instanceof Error ? err.message : 'RDAP error',
    };
  }
}

export async function lookupTlsDirectLive(
  hostname: string,
  timeoutMs: number,
  cache: EnrichmentCache
): Promise<LookupResult<Certificate[]>> {
  const cacheKey = `tls:direct:${hostname}`;
  const cached = cache.get<LookupResult<Certificate[]>>(cacheKey);
  if (cached) return cached;

  const checkedAt = nowIso();
  return new Promise((resolve) => {
    let settled = false;
    const finish = (out: LookupResult<Certificate[]>, store = true) => {
      if (settled) return;
      settled = true;
      if (store) cache.set(cacheKey, out);
      resolve(out);
    };

    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const peer = socket.getPeerCertificate(false);
          socket.end();
          if (!peer || !Object.keys(peer).length) {
            finish({ status: 'no_records', source: 'TLS Handshake', checked_at: checkedAt });
            return;
          }
          const issuerObj = (peer.issuer ?? {}) as Record<string, string | string[]>;
          const subjectObj = (peer.subject ?? {}) as Record<string, string | string[]>;
          const pickField = (obj: Record<string, string | string[]>, key: string) => {
            const val = obj[key];
            return Array.isArray(val) ? val[0] : val;
          };
          const issuer = pickField(issuerObj, 'O') ?? pickField(issuerObj, 'CN') ?? null;
          const subject = pickField(subjectObj, 'CN') ?? hostname;
          const sanRaw = typeof peer.subjectaltname === 'string' ? peer.subjectaltname : '';
          const sans = sanRaw
            .split(',')
            .map((part) => part.trim().replace(/^DNS:/i, '').toLowerCase())
            .filter(Boolean);
          const toIsoSafe = (raw?: string) => {
            if (!raw) return null;
            const ms = Date.parse(raw);
            return Number.isNaN(ms) ? raw : new Date(ms).toISOString();
          };
          const cert: Certificate = {
            names: sans.length ? sans : [hostname],
            issuer,
            subject,
            fingerprint: typeof peer.fingerprint256 === 'string' ? peer.fingerprint256 : null,
            not_before: toIsoSafe(peer.valid_from),
            not_after: toIsoSafe(peer.valid_to),
            logged_at: checkedAt,
          };
          finish({
            status: 'found',
            data: [cert],
            source: 'Direct TLS (:443)',
            checked_at: checkedAt,
          });
        } catch {
          socket.destroy();
          finish({ status: 'lookup_failed', source: 'TLS Handshake', checked_at: checkedAt }, false);
        }
      }
    );

    socket.setTimeout(Math.min(1800, timeoutMs), () => {
      socket.destroy();
      finish({ status: 'lookup_failed', source: 'TLS Handshake', checked_at: checkedAt, detail: 'Timeout' }, false);
    });
    socket.on('error', (err) => {
      socket.destroy();
      finish({
        status: 'lookup_failed',
        source: 'TLS Handshake',
        checked_at: checkedAt,
        detail: err.message,
      }, false);
    });
  });
}

export async function lookupCertificatesLive(
  domain: string,
  timeoutMs: number,
  cache: EnrichmentCache,
  hasIp = false
): Promise<LookupResult<Certificate[]>> {
  const cacheKey = `crt:${domain}`;
  const cached = cache.get<LookupResult<Certificate[]>>(cacheKey);
  if (cached) return cached;

  if (hasIp) {
    const direct = await lookupTlsDirectLive(domain, Math.min(2000, timeoutMs), cache);
    if (direct.status === 'found' && direct.data?.length) {
      cache.set(cacheKey, direct);
      return direct;
    }
  }

  const checkedAt = nowIso();
  const source = 'crt.sh';
  try {
    const url = `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`;
    const res = await fetch(url, { signal: AbortSignal.timeout(Math.min(2500, timeoutMs)) });
    if (!res.ok) {
      return { status: 'lookup_failed', source, checked_at: checkedAt, detail: `HTTP ${res.status}` };
    }
    const payload = (await res.json()) as unknown;
    if (!Array.isArray(payload)) {
      return { status: 'no_records', source, checked_at: checkedAt };
    }

    const certs: Certificate[] = [];
    for (const entry of payload.slice(0, 20)) {
      if (!entry || typeof entry !== 'object') continue;
      const rec = entry as Record<string, unknown>;
      if (typeof rec.name_value !== 'string') continue;
      const names = [
        ...new Set(
          rec.name_value
            .split(/\r?\n/)
            .map((n) => n.trim().replace(/\.+$/, '').toLowerCase())
            .filter(Boolean)
        ),
      ];
      if (!names.includes(domain)) continue;
      certs.push({
        names,
        issuer: typeof rec.issuer_name === 'string' ? rec.issuer_name : null,
        subject: domain,
        not_before: typeof rec.not_before === 'string' ? rec.not_before : null,
        not_after: typeof rec.not_after === 'string' ? rec.not_after : null,
        logged_at: typeof rec.entry_timestamp === 'string' ? rec.entry_timestamp : null,
      });
    }
    const out: LookupResult<Certificate[]> = certs.length
      ? { status: 'found', data: certs, source, checked_at: checkedAt }
      : { status: 'no_records', source, checked_at: checkedAt };
    cache.set(cacheKey, out);
    return out;
  } catch (err) {
    return {
      status: 'lookup_failed',
      source,
      checked_at: checkedAt,
      detail: err instanceof Error ? err.message : 'crt.sh error',
    };
  }
}

async function lookupReputationLive(
  domain: string,
  timeoutMs: number,
  cache: EnrichmentCache
): Promise<LookupResult<Reputation>> {
  const vtKey = (process.env.VIRUSTOTAL_API_KEY ?? '').trim();
  if (vtKey) {
    const cacheKey = `vt:${domain}`;
    const cached = cache.get<LookupResult<Reputation>>(cacheKey);
    if (cached) return cached;
    const checkedAt = nowIso();
    try {
      const res = await fetch(
        `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`,
        {
          headers: { 'x-apikey': vtKey },
          signal: AbortSignal.timeout(timeoutMs),
        }
      );
      if (res.status === 404) {
        const out: LookupResult<Reputation> = {
          status: 'no_records',
          source: 'VirusTotal',
          checked_at: checkedAt,
        };
        cache.set(cacheKey, out);
        return out;
      }
      if (!res.ok) {
        return {
          status: 'lookup_failed',
          source: 'VirusTotal',
          checked_at: checkedAt,
          detail: `HTTP ${res.status}`,
        };
      }
      const payload = (await res.json()) as {
        data?: { attributes?: { last_analysis_stats?: Record<string, number>; last_analysis_date?: number } };
      };
      const stats = payload?.data?.attributes?.last_analysis_stats ?? {};
      const ts = payload?.data?.attributes?.last_analysis_date;
      const out: LookupResult<Reputation> = {
        status: 'found',
        data: {
          malicious: typeof stats.malicious === 'number' ? stats.malicious : 0,
          suspicious: typeof stats.suspicious === 'number' ? stats.suspicious : 0,
          harmless: typeof stats.harmless === 'number' ? stats.harmless : 0,
          undetected: typeof stats.undetected === 'number' ? stats.undetected : 0,
          last_analysis_at: typeof ts === 'number' ? new Date(ts * 1000).toISOString() : null,
        },
        source: 'VirusTotal',
        checked_at: checkedAt,
      };
      cache.set(cacheKey, out);
      return out;
    } catch (err) {
      return {
        status: 'lookup_failed',
        source: 'VirusTotal',
        checked_at: checkedAt,
        detail: err instanceof Error ? err.message : 'VirusTotal error',
      };
    }
  }

  const urlhausKey = (process.env.URLHAUS_AUTH_KEY ?? '').trim();
  if (urlhausKey) {
    const cacheKey = `urlhaus:${domain}`;
    const cached = cache.get<LookupResult<Reputation>>(cacheKey);
    if (cached) return cached;
    const checkedAt = nowIso();
    try {
      const body = new URLSearchParams({ host: domain });
      const res = await fetch('https://urlhaus-api.abuse.ch/v1/host/', {
        method: 'POST',
        headers: { 'Auth-Key': urlhausKey },
        body,
        signal: AbortSignal.timeout(timeoutMs),
      });
      const payload = (await res.json()) as { query_status?: string; url_count?: number | string };
      if (payload.query_status === 'no_results') {
        const out: LookupResult<Reputation> = {
          status: 'no_records',
          source: 'URLhaus',
          checked_at: checkedAt,
        };
        cache.set(cacheKey, out);
        return out;
      }
      if (payload.query_status === 'ok') {
        const count = Number(payload.url_count ?? 0);
        const out: LookupResult<Reputation> = {
          status: 'found',
          data: { malicious: count > 0 ? 1 : 0, matched_url_count: count },
          source: 'URLhaus',
          checked_at: checkedAt,
        };
        cache.set(cacheKey, out);
        return out;
      }
      return {
        status: 'source_unavailable',
        source: 'URLhaus',
        checked_at: checkedAt,
        detail: payload.query_status ?? 'Authentication failed',
      };
    } catch (err) {
      return {
        status: 'lookup_failed',
        source: 'URLhaus',
        checked_at: checkedAt,
        detail: err instanceof Error ? err.message : 'URLhaus error',
      };
    }
  }

  return {
    status: 'source_unavailable',
    source: 'VirusTotal / URLhaus',
    detail: 'No reputation API credentials configured',
  };
}

function classifyInfraRole(orgName: string | null): string | null {
  if (!orgName) return null;
  const low = orgName.toLowerCase();
  if (/cloudflare|akamai|fastly|cloudfront|incapsula|imperva|stackpath|bunny/.test(low)) {
    return 'CDN';
  }
  if (/amazon|aws|google|microsoft|azure|oracle|alibaba|digitalocean|linode|vultr|hetzner|ovh|scaleway/.test(low)) {
    return 'Cloud Hosting';
  }
  if (/namecheap|godaddy|bluehost|hostgator|dreamhost|ionos|hostinger|wix|squarespace|shopify/.test(low)) {
    return 'Shared Hosting';
  }
  return 'Hosting Provider';
}

export async function lookupIpLive(
  address: string,
  timeoutMs: number,
  cache: EnrichmentCache
): Promise<IpInfrastructure> {
  if (!isIP(address)) {
    const skipped: LookupResult<never> = {
      status: 'not_collected',
      detail: 'Address is not valid IP',
    };
    return { address, registration: skipped, ptr: skipped };
  }

  const ptrTask = withTimeout(
    dns.reverse(address).then(
      (hosts): LookupResult<string[]> => ({
        status: hosts.length ? 'found' : 'no_records',
        data: hosts,
        source: 'System DNS',
        checked_at: nowIso(),
      }),
      (): LookupResult<string[]> => ({
        status: 'no_records',
        source: 'System DNS',
        checked_at: nowIso(),
      })
    ),
    timeoutMs,
    timedOut<string[]>('System DNS')
  );

  const geoRdapTask = (async (): Promise<LookupResult<NetworkRegistration>> => {
    const cacheKey = `ipinfo:merged:${address}`;
    const cached = cache.get<LookupResult<NetworkRegistration>>(cacheKey);
    if (cached) return cached;
    const checkedAt = nowIso();

    const geoPromise = (async () => {
      try {
        const res = await fetch(`https://ipwho.is/${encodeURIComponent(address)}`, {
          signal: AbortSignal.timeout(Math.min(2200, timeoutMs)),
        });
        if (!res.ok) return null;
        const json = (await res.json()) as {
          success?: boolean;
          country?: string;
          country_code?: string;
          region?: string;
          latitude?: number;
          longitude?: number;
          connection?: { asn?: number; org?: string; isp?: string; domain?: string };
        };
        if (json.success === false) return null;
        return json;
      } catch {
        return null;
      }
    })();

    const rdapPromise = (async () => {
      try {
        const res = await fetch(`https://rdap.org/ip/${encodeURIComponent(address)}`, {
          headers: { accept: 'application/rdap+json, application/json' },
          signal: AbortSignal.timeout(Math.min(2200, timeoutMs)),
        });
        if (!res.ok) return null;
        return (await res.json()) as Record<string, unknown>;
      } catch {
        return null;
      }
    })();

    const [geo, rdap] = await Promise.all([geoPromise, rdapPromise]);
    if (!geo && !rdap) {
      return { status: 'lookup_failed', source: 'ipwho.is / rdap.org', checked_at: checkedAt };
    }

    const rdapEntities = Array.isArray(rdap?.entities)
      ? (rdap.entities as Array<Record<string, unknown>>)
      : [];
    const abuseContact = extractAbuseFromEntities(rdapEntities);

    const cidrList = Array.isArray(rdap?.cidr0_cidrs)
      ? (rdap.cidr0_cidrs as Array<Record<string, unknown>>)
      : [];
    const firstCidr = cidrList[0];
    const cidrStr =
      firstCidr && typeof firstCidr.v4prefix === 'string' && typeof firstCidr.length === 'number'
        ? `${firstCidr.v4prefix}/${firstCidr.length}`
        : firstCidr && typeof firstCidr.v6prefix === 'string' && typeof firstCidr.length === 'number'
          ? `${firstCidr.v6prefix}/${firstCidr.length}`
          : null;

    const startAddr = typeof rdap?.startAddress === 'string' ? rdap.startAddress : null;
    const endAddr = typeof rdap?.endAddress === 'string' ? rdap.endAddress : null;
    const derivedNetblock =
      cidrStr ?? (startAddr && endAddr ? `${startAddr} - ${endAddr}` : netblock(address));

    const countryCode =
      (geo?.country_code && geo.country_code.toUpperCase()) ||
      (typeof rdap?.country === 'string' ? rdap.country.toUpperCase() : null);

    const orgName =
      geo?.connection?.org ||
      geo?.connection?.isp ||
      (typeof rdap?.name === 'string' ? rdap.name : null);

    const asnNum = geo?.connection?.asn;
    const asn = typeof asnNum === 'number' && asnNum > 0 ? `AS${asnNum}` : null;

    const out: LookupResult<NetworkRegistration> = {
      status: 'found',
      data: {
        name: typeof rdap?.name === 'string' ? rdap.name : orgName,
        handle: typeof rdap?.handle === 'string' ? rdap.handle : null,
        start_address: startAddr,
        end_address: endAddr,
        country_code: countryCode,
        country_name: geo?.country ?? null,
        region_name: geo?.region ?? countryCode ?? null,
        asn,
        asn_org: orgName,
        netblock: derivedNetblock,
        infra_role: classifyInfraRole(orgName),
        abuse_contact: abuseContact,
        latitude: typeof geo?.latitude === 'number' ? geo.latitude : null,
        longitude: typeof geo?.longitude === 'number' ? geo.longitude : null,
      },
      source: geo && rdap ? 'ipwho.is + rdap.org' : geo ? 'ipwho.is' : 'rdap.org',
      checked_at: checkedAt,
    };
    cache.set(cacheKey, out);
    return out;
  })();

  const [registration, ptr] = await Promise.all([geoRdapTask, ptrTask]);
  return { address, registration, ptr };
}

function dnsStatus(dnsEnrich: DnsEnrichment): [string, string | null] {
  const lookups = [
    dnsEnrich.a,
    dnsEnrich.aaaa,
    dnsEnrich.mx,
    dnsEnrich.ns,
    dnsEnrich.spf,
    dnsEnrich.dmarc,
  ];
  if (lookups.some((r) => r.status === 'found' && r.data && r.data.length > 0)) {
    const observed = lookups.find((r) => r.checked_at)?.checked_at ?? null;
    return ['resolved', observed];
  }
  const primary = dnsEnrich.a;
  const observed = primary.checked_at ?? lookups.find((r) => r.checked_at)?.checked_at ?? null;
  const detail = (primary.detail ?? '').toLowerCase();
  if (primary.status === 'no_records') {
    return [detail.includes('nxdomain') ? 'nxdomain' : 'nodata', observed];
  }
  if (primary.status === 'lookup_failed') {
    for (const marker of ['timeout', 'servfail', 'refused']) {
      if (detail.includes(marker)) return [marker, observed];
    }
    return ['lookup_failed', observed];
  }
  if (primary.status === 'source_unavailable') return ['source_unavailable', observed];
  if (primary.status === 'not_collected') return ['not_collected', observed];
  return ['unknown', observed];
}

export function liveFactsFromEnrichment(enrichment: DomainEnrichment): DnsFacts | null {
  const dnsEnrich = enrichment.dns;
  const reg = enrichment.rdap.data ?? null;
  let age: number | null = null;
  if (reg?.registration_date) {
    const parsed = Date.parse(reg.registration_date);
    if (!Number.isNaN(parsed)) {
      const days = Math.floor((Date.now() - parsed) / 86_400_000);
      if (days >= 0) age = days;
    }
  }
  const mx = (dnsEnrich.mx.data ?? []).filter((r) => r.trim() !== '0 .');
  const [status, observedAt] = dnsStatus(dnsEnrich);

  const certs = enrichment.certificates;
  const tlsObservedAt =
    certs.status === 'found' && certs.data && certs.data.length > 0
      ? (certs.checked_at ?? null)
      : null;

  let tlsIssuer: string | null = null;
  let tlsSubject: string | null = null;
  let tlsFingerprint: string | null = null;
  let tlsNotBefore: string | null = null;
  let tlsNotAfter: string | null = null;
  let tlsSans: string[] = [];
  if (certs.status === 'found' && certs.data && certs.data.length > 0) {
    const newest = [...certs.data].sort((a, b) =>
      `${b.not_before ?? ''}${b.logged_at ?? ''}`.localeCompare(
        `${a.not_before ?? ''}${a.logged_at ?? ''}`
      )
    )[0];
    tlsIssuer = newest.issuer ?? null;
    tlsSubject = newest.subject ?? null;
    tlsFingerprint = newest.fingerprint ?? null;
    tlsNotBefore = newest.not_before ?? null;
    tlsNotAfter = newest.not_after ?? null;
    tlsSans = newest.names ?? [];
  }

  const primaryIpInfra = enrichment.infrastructure[0];
  const ipReg = primaryIpInfra?.registration.status === 'found' ? primaryIpInfra.registration.data : null;
  const ptr = primaryIpInfra?.ptr.status === 'found' ? primaryIpInfra.ptr.data?.[0] ?? null : null;

  const nsRecords =
    dnsEnrich.ns.data && dnsEnrich.ns.data.length > 0
      ? dnsEnrich.ns.data
      : reg?.nameservers ?? [];

  const facts = makeFacts({
    a_records: dnsEnrich.a.data ?? [],
    aaaa_records: dnsEnrich.aaaa.data ?? [],
    mx_records: mx,
    ns_records: nsRecords,
    spf: dnsEnrich.spf.data?.[0] ?? null,
    dmarc: dnsEnrich.dmarc.data?.[0] ?? null,
    created_days_ago: age,
    registrar: reg?.registrar ?? null,
    asn: ipReg?.asn ?? null,
    asn_org: ipReg?.asn_org ?? ipReg?.name ?? null,
    country: ipReg?.country_code ?? null,
    region: ipReg?.region_name ?? ipReg?.country_name ?? null,
    netblock: ipReg?.netblock ?? null,
    infra_role: ipReg?.infra_role ?? null,
    rdns: ptr,
    abuse_contact: reg?.abuse_contact ?? ipReg?.abuse_contact ?? null,
    tls_issuer: tlsIssuer,
    tls_subject: tlsSubject,
    tls_sans: tlsSans,
    tls_not_before: tlsNotBefore,
    tls_not_after: tlsNotAfter,
    tls_fingerprint: tlsFingerprint,
    source: 'LIVE PUBLIC',
    dns_status: status,
    observed_at: observedAt,
    tls_observed_at: tlsObservedAt,
  });

  if (
    (status === 'not_collected' || status === 'unknown') &&
    enrichment.rdap.status === 'not_collected' &&
    !reg &&
    !facts.is_live &&
    !facts.ns_records.length &&
    !facts.spf &&
    !facts.dmarc
  ) {
    return null;
  }

  return facts;
}

export class DynamicResolver {
  static readonly LIVE_CAP = 24;
  static readonly IP_CAP = 3;

  readonly online: boolean;
  private readonly fixture: FixtureResolver | null;
  private readonly cache: EnrichmentCache;
  private readonly precheckedLive = new Set<string>();
  private readonly precheckedDead = new Set<string>();
  private liveAttempts = 0;
  private liveDeadlineMs: number | null = null;

  constructor(fixturePath: string, online = false, cache?: EnrichmentCache) {
    this.online = Boolean(online);
    this.fixture = this.online ? null : new FixtureResolver(fixturePath);
    this.cache = cache ?? new EnrichmentCache();
  }

  /**
   * Fast batch DNS pre-discovery across prioritized lookalike domains so we don't
   * exhaust the deep RDAP/TLS/GeoIP lookup budget on NXDOMAIN candidates.
   */
  async precheckLiveDomains(domains: string[]): Promise<Set<string>> {
    if (!this.online || !domains.length) return this.precheckedLive;
    const unique = [...new Set(domains.map((d) => toAscii(d).toLowerCase()).filter(Boolean))];
    const batchSize = 18;

    for (let i = 0; i < unique.length; i += batchSize) {
      const batch = unique.slice(i, i + batchSize);
      await Promise.all(
        batch.map(async (host) => {
          const [aRes, mxRes] = await Promise.all([
            resolveRecord(host, 'A', 1500),
            resolveRecord(host, 'MX', 1500),
          ]);
          const hasA = aRes.status === 'found' && (aRes.data?.length ?? 0) > 0;
          const hasMx = mxRes.status === 'found' && (mxRes.data?.length ?? 0) > 0;
          if (hasA || hasMx) {
            this.precheckedLive.add(host);
          } else {
            this.precheckedDead.add(host);
          }
        })
      );
    }
    return this.precheckedLive;
  }

  async resolve(
    domain: string,
    registrable: string
  ): Promise<[DnsFacts | null, DomainEnrichment]> {
    const enrichment = await this.lookupEnrichment(domain, registrable);
    if (this.fixture !== null) {
      return [this.fixture.lookup(registrable), enrichment];
    }
    return [liveFactsFromEnrichment(enrichment), enrichment];
  }

  async lookupEnrichment(
    domain: string,
    registrableOverride?: string
  ): Promise<DomainEnrichment> {
    const registrable = registrableOverride ?? registrableDomain(domain);
    const asciiDomain = toAscii(domain);
    const asciiBase = toAscii(registrable);
    const emptyLookup = <T>(): LookupResult<T> => ({ status: 'not_collected' });

    if (!this.online) {
      return {
        domain: asciiDomain,
        registrable: asciiBase,
        rdap: emptyLookup(),
        dns: notCollectedDns(),
        reputation: emptyLookup(),
        certificates: emptyLookup(),
        infrastructure: [],
        collection_note: 'Live lookup disabled',
      };
    }

    if (this.precheckedDead.has(asciiDomain) && this.precheckedLive.size >= 3) {
      return {
        domain: asciiDomain,
        registrable: asciiBase,
        rdap: emptyLookup(),
        dns: {
          ...notCollectedDns(),
          a: { status: 'no_records', source: 'DNS pre-check', detail: 'NXDOMAIN' },
        },
        reputation: emptyLookup(),
        certificates: emptyLookup(),
        infrastructure: [],
        collection_note: 'Skipped deep lookup for unresolved candidate',
      };
    }

    if (this.liveDeadlineMs === null) {
      this.liveDeadlineMs = Date.now() + LIVE_SCAN_BUDGET_MS;
    }
    const remaining = this.liveDeadlineMs - Date.now();
    if (remaining <= 0 || this.liveAttempts >= DynamicResolver.LIVE_CAP) {
      return {
        domain: asciiDomain,
        registrable: asciiBase,
        rdap: emptyLookup(),
        dns: notCollectedDns(),
        reputation: emptyLookup(),
        certificates: emptyLookup(),
        infrastructure: [],
        collection_note: 'Scan lookup budget reached',
      };
    }

    this.liveAttempts += 1;
    const budget = Math.max(400, Math.min(LIVE_DOMAIN_BUDGET_MS, remaining));
    const deadline = Date.now() + budget;

    const [dnsRes, rdapRes, repRes] = await Promise.all([
      lookupDnsLive(asciiDomain, Math.min(2000, budget), this.cache),
      lookupRdapLive(asciiBase, Math.min(2800, budget), this.cache),
      lookupReputationLive(asciiDomain, Math.min(2000, budget), this.cache),
    ]);

    const addresses = [
      ...new Set([...(dnsRes.a.data ?? []), ...(dnsRes.aaaa.data ?? [])]),
    ];
    const hasIp = addresses.length > 0;
    const certBudget = Math.max(400, deadline - Date.now());
    const certPromise = hasIp
      ? lookupCertificatesLive(asciiDomain, Math.min(2000, certBudget), this.cache, true)
      : Promise.resolve(emptyLookup<Certificate[]>());

    const infrastructure: IpInfrastructure[] = [];
    const ipPromise =
      hasIp && deadline - Date.now() > 150
        ? Promise.all(
            addresses
              .slice(0, DynamicResolver.IP_CAP)
              .map((ip) => lookupIpLive(ip, Math.min(2200, Math.max(500, deadline - Date.now())), this.cache))
          ).then((results) => {
            infrastructure.push(...results);
          })
        : Promise.resolve();

    const [certRes] = await Promise.all([certPromise, ipPromise]);

    for (const ip of addresses.slice(infrastructure.length)) {
      const skipped: LookupResult<never> = {
        status: 'not_collected',
        detail: 'IP lookup budget reached',
      };
      infrastructure.push({ address: ip, registration: skipped, ptr: skipped });
    }

    return {
      domain: asciiDomain,
      registrable: asciiBase,
      rdap: rdapRes,
      dns: dnsRes,
      reputation: repRes,
      certificates: certRes,
      infrastructure,
    };
  }
}

export function getFixturePath(): string {
  return path.resolve(process.cwd(), 'data', 'fixtures', 'dns_fixture.json');
}
