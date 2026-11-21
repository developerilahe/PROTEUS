import { domainToASCII, domainToUnicode } from 'node:url';

export const MULTI_PART_SUFFIXES = new Set<string>([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'net.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'net.nz', 'org.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.in', 'net.in', 'org.in',
  'com.br', 'net.br', 'org.br',
  'co.za', 'org.za', 'net.za',
  'com.mx', 'org.mx', 'net.mx',
  'com.cn', 'net.cn', 'org.cn',
  'co.kr', 'or.kr',
  'co.il', 'org.il',
  'com.sg', 'com.hk', 'com.tw',
  'co.id', 'or.id',
  'com.ar', 'com.tr', 'com.pl', 'com.ua', 'com.vn',
]);

const SCRIPT_RANGES: Array<[number, number, string]> = [
  [0x0041, 0x005a, 'latin'],
  [0x0061, 0x007a, 'latin'],
  [0x00c0, 0x024f, 'latin'],
  [0x0370, 0x03ff, 'greek'],
  [0x0400, 0x04ff, 'cyrillic'],
  [0x0500, 0x052f, 'cyrillic'],
];

function isAsciiString(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) > 0x7f) return false;
  }
  return true;
}

function scriptOf(ch: string): string | null {
  const cp = ch.codePointAt(0);
  if (cp === undefined) return null;
  for (const [lo, hi, script] of SCRIPT_RANGES) {
    if (cp >= lo && cp <= hi) return script;
  }
  return null;
}

export function scriptsIn(label: string): Set<string> {
  const out = new Set<string>();
  for (const ch of label) {
    const s = scriptOf(ch);
    if (s) out.add(s);
  }
  return out;
}

export function hasMixedScript(label: string): boolean {
  return scriptsIn(label).size > 1;
}

export function normalize(domain: string): string {
  if (!domain) return domain;
  const cleaned = domain.trim().replace(/\.+$/, '').toLowerCase();
  return cleaned.normalize('NFC');
}

export function toAsciiLabel(label: string): string {
  if (!label) return label;
  if (isAsciiString(label)) return label.toLowerCase();
  const converted = domainToASCII(`${label}.com`);
  if (!converted) return label.toLowerCase();
  const head = converted.split('.')[0];
  return head || label.toLowerCase();
}

export function fromAsciiLabel(label: string): string {
  if (!label) return label;
  const low = label.toLowerCase();
  if (!low.startsWith('xn--')) return low;
  const converted = domainToUnicode(`${low}.com`);
  if (!converted) return low;
  const head = converted.split('.')[0];
  return head || low;
}

export function toAscii(domain: string): string {
  const norm = normalize(domain);
  if (!norm) return norm;
  return norm
    .split('.')
    .filter(Boolean)
    .map(toAsciiLabel)
    .join('.');
}

export function fromAscii(domain: string): string {
  const norm = normalize(domain);
  if (!norm) return norm;
  return norm
    .split('.')
    .filter(Boolean)
    .map(fromAsciiLabel)
    .join('.');
}

export function registrableDomain(domain: string): string {
  const norm = normalize(domain);
  if (!norm) return norm;
  const decoded = fromAscii(norm);
  const labels = decoded.split('.').filter(Boolean);
  if (labels.length < 2) return decoded;
  if (labels.length >= 3 && MULTI_PART_SUFFIXES.has(labels.slice(-2).join('.'))) {
    return labels.slice(-3).join('.');
  }
  return labels.slice(-2).join('.');
}

export function brandInSubdomainOnly(brandLabel: string, domain: string): boolean {
  const brand = brandLabel.split('.')[0].toLowerCase();
  const decoded = fromAscii(normalize(domain));
  const reg = registrableDomain(domain);
  if (reg.toLowerCase().includes(brand)) return false;
  const regLabels = new Set(reg.toLowerCase().split('.'));
  const subLabels = decoded
    .split('.')
    .filter((l) => l && !regLabels.has(l.toLowerCase()))
    .map((l) => l.toLowerCase());
  return subLabels.some((l) => l.includes(brand));
}

export interface ParsedUrlInput {
  isUrl: boolean;
  href: string;
  hostname: string;
  registrable: string;
  protocol: string;
  port: string;
  pathname: string;
  search: string;
  hasUserinfo: boolean;
}

export function parseUrlInput(rawInput: string): ParsedUrlInput {
  const trimmed = rawInput.trim();
  const looksLikeUrl =
    /^https?:\/\//i.test(trimmed) ||
    trimmed.includes('/') ||
    trimmed.includes('?') ||
    trimmed.includes('@');

  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withScheme);
    const cleanHost = normalize(parsed.hostname.replace(/^www\./i, ''));
    return {
      isUrl: looksLikeUrl,
      href: parsed.toString(),
      hostname: normalize(parsed.hostname),
      registrable: registrableDomain(cleanHost || parsed.hostname),
      protocol: parsed.protocol,
      port: parsed.port,
      pathname: parsed.pathname,
      search: parsed.search,
      hasUserinfo: Boolean(parsed.username || parsed.password),
    };
  } catch {
    const fallbackHost = normalize(
      trimmed
        .replace(/^https?:\/\//i, '')
        .split(/[/?#]/)[0]
        .replace(/:\d+$/, '')
        .replace(/^www\./i, '')
    );
    return {
      isUrl: looksLikeUrl,
      href: withScheme,
      hostname: fallbackHost,
      registrable: registrableDomain(fallbackHost),
      protocol: 'https:',
      port: '',
      pathname: '/',
      search: '',
      hasUserinfo: false,
    };
  }
}

export function normalizeDomainInput(rawInput: string): string {
  const parsed = parseUrlInput(rawInput);
  return parsed.registrable || parsed.hostname || normalize(rawInput);
}
