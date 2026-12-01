export type PermutationFamily = 'homoglyph' | 'typosquat' | 'bit_flip' | 'tld_swap';

export interface ParsedDomain {
  unicode: string;
  ascii: string;
  isIdn: boolean;
  stemUnicode: string;
  stemAscii: string;
  suffix: string;
  tld: string;
}

export type DomainParseResult =
  | { ok: true; domain: ParsedDomain }
  | { ok: false; error: string };

export interface PermutationCandidate {
  id: string;
  domain: string;
  ascii_form: string;
  isIdn: boolean;
  family: PermutationFamily;
  familyLabel: string;
  shortTag: string;
  rule: string;
  technique: string;
  similarityPct: number;
  lexicalPriority: number;
}

export interface PermutationResult {
  parsed: ParsedDomain;
  candidates: PermutationCandidate[];
  totalCandidates: number;
  countsByFamily: Record<PermutationFamily, number>;
  featuredForGraph: PermutationCandidate[];
}

/* =========================================================================
   RFC 3492 PUNYCODE ENCODER / DECODER (PURE TYPESCRIPT, ZERO DEPENDENCIES)
   ========================================================================= */

const PUNY_BASE = 36;
const PUNY_TMIN = 1;
const PUNY_TMAX = 26;
const PUNY_SKEW = 38;
const PUNY_DAMP = 700;
const PUNY_INITIAL_BIAS = 72;
const PUNY_INITIAL_N = 128;
const MAX_INT = 0x7fffffff;

function punyAdapt(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / PUNY_DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) >> 1) {
    d = Math.floor(d / (PUNY_BASE - PUNY_TMIN));
    k += PUNY_BASE;
  }
  return Math.floor(k + ((PUNY_BASE - PUNY_TMIN + 1) * d) / (d + PUNY_SKEW));
}

function encodeDigit(d: number): string {
  return String.fromCharCode(d + 22 + 75 * (d < 26 ? 1 : 0));
}

function decodeDigit(cp: number): number {
  if (cp - 48 < 10) return cp - 22;
  if (cp - 65 < 26) return cp - 65;
  if (cp - 97 < 26) return cp - 97;
  return PUNY_BASE;
}

function toCodePoints(str: string): number[] {
  const out: number[] = [];
  for (const ch of str) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined) out.push(cp);
  }
  return out;
}

export function encodePunycode(input: string): string {
  const codePoints = toCodePoints(input);
  let output = '';
  let basicCount = 0;

  for (const cp of codePoints) {
    if (cp < 0x80) {
      output += String.fromCharCode(cp);
      basicCount += 1;
    }
  }

  let handled = basicCount;
  if (basicCount > 0) {
    output += '-';
  }

  let n = PUNY_INITIAL_N;
  let delta = 0;
  let bias = PUNY_INITIAL_BIAS;

  while (handled < codePoints.length) {
    let minCp = MAX_INT;
    for (const cp of codePoints) {
      if (cp >= n && cp < minCp) {
        minCp = cp;
      }
    }

    delta += (minCp - n) * (handled + 1);
    n = minCp;

    for (const cp of codePoints) {
      if (cp < n) {
        delta += 1;
      } else if (cp === n) {
        let q = delta;
        for (let k = PUNY_BASE; ; k += PUNY_BASE) {
          const t = k <= bias ? PUNY_TMIN : k >= bias + PUNY_TMAX ? PUNY_TMAX : k - bias;
          if (q < t) break;
          const digit = t + ((q - t) % (PUNY_BASE - t));
          output += encodeDigit(digit);
          q = Math.floor((q - t) / (PUNY_BASE - t));
        }
        output += encodeDigit(q);
        bias = punyAdapt(delta, handled + 1, handled === basicCount);
        delta = 0;
        handled += 1;
      }
    }

    delta += 1;
    n += 1;
  }

  return output;
}

export function decodePunycode(input: string): string | null {
  const output: number[] = [];
  let basicEnd = input.lastIndexOf('-');
  if (basicEnd < 0) basicEnd = 0;

  for (let i = 0; i < basicEnd; i++) {
    const cp = input.charCodeAt(i);
    if (cp >= 0x80) return null;
    output.push(cp);
  }

  let idx = basicEnd > 0 ? basicEnd + 1 : 0;
  let n = PUNY_INITIAL_N;
  let i = 0;
  let bias = PUNY_INITIAL_BIAS;

  while (idx < input.length) {
    const oldI = i;
    let w = 1;
    for (let k = PUNY_BASE; ; k += PUNY_BASE) {
      if (idx >= input.length) return null;
      const digit = decodeDigit(input.charCodeAt(idx++));
      if (digit >= PUNY_BASE) return null;
      i += digit * w;
      const t = k <= bias ? PUNY_TMIN : k >= bias + PUNY_TMAX ? PUNY_TMAX : k - bias;
      if (digit < t) break;
      w *= PUNY_BASE - t;
    }

    const outLen = output.length + 1;
    bias = punyAdapt(i - oldI, outLen, oldI === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    if (n < 0x80 || n > 0x10ffff) return null;
    output.splice(i, 0, n);
    i += 1;
  }

  return String.fromCodePoint(...output);
}

const ASCII_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const UNICODE_LABEL_ALLOWED_RE = /^[\p{L}\p{N}\p{M}-]+$/u;
const HAS_NON_ASCII_RE = /[^\u0000-\u007f]/;

function labelToAscii(label: string): string | null {
  const normalized = label.normalize('NFC').toLowerCase();
  if (!normalized) return null;
  if (!HAS_NON_ASCII_RE.test(normalized)) {
    return ASCII_LABEL_RE.test(normalized) ? normalized : null;
  }
  if (!UNICODE_LABEL_ALLOWED_RE.test(normalized)) return null;
  if (normalized.startsWith('-') || normalized.endsWith('-')) return null;
  const ascii = `xn--${encodePunycode(normalized)}`;
  return ascii.length <= 63 && ASCII_LABEL_RE.test(ascii) ? ascii : null;
}

function labelToUnicode(label: string): string {
  const lower = label.normalize('NFC').toLowerCase();
  if (lower.startsWith('xn--')) {
    const decoded = decodePunycode(lower.slice(4));
    if (decoded && !HAS_NON_ASCII_RE.test(decoded) === false) {
      return decoded.normalize('NFC').toLowerCase();
    }
  }
  return lower;
}

const MULTI_PART_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.tr',
  'co.in',
  'com.sg',
  'com.mx',
  'co.za',
]);

/* =========================================================================
   DOMAIN PARSING & EXPLICIT VALIDATION (ZERO SILENT FALLBACK)
   ========================================================================= */

export function parseAndValidateDomain(raw: string): DomainParseResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      ok: false,
      error: 'Enter a domain name to scan (for example example.com or münchen.de).',
    };
  }

  if (/[\s]/.test(trimmed)) {
    return { ok: false, error: 'Domain names cannot contain whitespace.' };
  }

  // Strip optional URL scheme, credentials/path/query/fragment, port, and www.
  let host = trimmed
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .split(/[/?#]/)[0]
    .replace(/^www\./i, '')
    .replace(/[\u3002\uff0e\uff61]/g, '.')
    .replace(/\.+$/, '');

  if (host.includes('@')) {
    return { ok: false, error: 'Enter a domain name without an email username prefix.' };
  }

  // Strip trailing :port if present
  const colonIdx = host.lastIndexOf(':');
  if (colonIdx !== -1) {
    const portPart = host.slice(colonIdx + 1);
    if (/^\d+$/.test(portPart)) {
      host = host.slice(0, colonIdx);
    } else {
      return { ok: false, error: 'Enter a valid domain hostname without invalid port syntax.' };
    }
  }

  if (!host) {
    return { ok: false, error: 'Enter a valid domain hostname.' };
  }

  const rawLabels = host.split('.');
  if (rawLabels.length < 2) {
    return {
      ok: false,
      error: 'Include a valid top-level domain suffix (for example example.com).',
    };
  }

  if (rawLabels.some((lbl) => lbl.length === 0)) {
    return { ok: false, error: 'Domain contains an empty label between dots.' };
  }

  const asciiLabels: string[] = [];
  const unicodeLabels: string[] = [];

  for (const rawLbl of rawLabels) {
    const normalized = rawLbl.normalize('NFC').toLowerCase();
    if (normalized.startsWith('-') || normalized.endsWith('-')) {
      return { ok: false, error: 'Domain labels cannot start or end with a hyphen.' };
    }
    const asciiLbl = labelToAscii(normalized);
    if (!asciiLbl) {
      return {
        ok: false,
        error: `Invalid domain label "${rawLbl}". Use letters, digits, hyphens, or valid IDN characters.`,
      };
    }
    asciiLabels.push(asciiLbl);
    unicodeLabels.push(labelToUnicode(asciiLbl));
  }

  const asciiDomain = asciiLabels.join('.');
  const unicodeDomain = unicodeLabels.join('.');

  if (asciiDomain.length > 253) {
    return { ok: false, error: 'Domain exceeds maximum DNS hostname length (253 characters).' };
  }

  const tldAscii = asciiLabels[asciiLabels.length - 1];
  const tldUnicode = unicodeLabels[unicodeLabels.length - 1];
  if (/^\d+$/.test(tldAscii)) {
    return { ok: false, error: 'Top-level domain cannot be purely numeric.' };
  }
  if (!tldAscii.startsWith('xn--') && tldAscii.length < 2) {
    return { ok: false, error: 'Top-level domain must be at least 2 characters.' };
  }
  if (!/^([a-z]{2,24}|xn--[a-z0-9-]{2,59})$/.test(tldAscii)) {
    return { ok: false, error: `Invalid top-level domain ".${tldUnicode}".` };
  }

  // Split into primary stem + registrable suffix
  const tailTwo = unicodeLabels.slice(-2).join('.');
  let stemIdx = unicodeLabels.length - 2;
  let suffix = tldUnicode;
  if (unicodeLabels.length >= 3 && MULTI_PART_SUFFIXES.has(tailTwo)) {
    stemIdx = unicodeLabels.length - 3;
    suffix = tailTwo;
  }

  const stemUnicode = unicodeLabels[stemIdx];
  const stemAscii = asciiLabels[stemIdx];

  return {
    ok: true,
    domain: {
      unicode: unicodeDomain,
      ascii: asciiDomain,
      isIdn: unicodeDomain !== asciiDomain,
      stemUnicode,
      stemAscii,
      suffix,
      tld: tldUnicode,
    },
  };
}

/* =========================================================================
   LEVENSHTEIN SIMILARITY & LEXICAL PERMUTATION GENERATORS
   ========================================================================= */

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;

  const prev = new Array<number>(n + 1);
  const curr = new Array<number>(n + 1);
  for (let j = 0; j <= n; j++) prev[j] = j;

  for (let i = 1; i <= m; i++) {
    curr[0] = i;
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= n; j++) prev[j] = curr[j];
  }
  return prev[n];
}

function computeSimilarityPct(base: string, candidate: string): number {
  const maxLen = Math.max(base.length, candidate.length, 1);
  const dist = levenshtein(base, candidate);
  const raw = Math.round((1 - dist / maxLen) * 100);
  return Math.max(52, Math.min(98, raw));
}

const ASCII_HOMOGLYPHS: Record<string, string[]> = {
  l: ['1', 'i'],
  i: ['1', 'l'],
  '1': ['l', 'i'],
  o: ['0'],
  '0': ['o'],
  a: ['4'],
  e: ['3'],
  s: ['5'],
  g: ['9'],
  b: ['6'],
};

const MULTI_HOMOGLYPHS: Array<{ from: string; to: string; label: string }> = [
  { from: 'rn', to: 'm', label: 'rn -> m' },
  { from: 'm', to: 'rn', label: 'm -> rn' },
  { from: 'vv', to: 'w', label: 'vv -> w' },
  { from: 'w', to: 'vv', label: 'w -> vv' },
  { from: 'cl', to: 'd', label: 'cl -> d' },
  { from: 'nn', to: 'm', label: 'nn -> m' },
];

const IDN_CONFUSABLES: Record<string, { char: string; scriptLabel: string }> = {
  a: { char: '\u0430', scriptLabel: 'Cyrillic а' },
  c: { char: '\u0441', scriptLabel: 'Cyrillic с' },
  e: { char: '\u0435', scriptLabel: 'Cyrillic е' },
  i: { char: '\u0456', scriptLabel: 'Cyrillic і' },
  j: { char: '\u0458', scriptLabel: 'Cyrillic ј' },
  k: { char: '\u043a', scriptLabel: 'Cyrillic к' },
  o: { char: '\u043e', scriptLabel: 'Cyrillic о' },
  p: { char: '\u0440', scriptLabel: 'Cyrillic р' },
  s: { char: '\u0455', scriptLabel: 'Cyrillic ѕ' },
  x: { char: '\u0445', scriptLabel: 'Cyrillic х' },
  y: { char: '\u0443', scriptLabel: 'Cyrillic у' },
};

const REVERSE_IDN_TO_ASCII: Record<string, string[]> = {
  '\u0430': ['a'],
  '\u0441': ['c'],
  '\u0435': ['e'],
  '\u0456': ['i'],
  '\u0458': ['j'],
  '\u043a': ['k'],
  '\u043e': ['o'],
  '\u0440': ['p'],
  '\u0455': ['s'],
  '\u0445': ['x'],
  '\u0443': ['y'],
  '\u00fc': ['u', 'ue'],
  '\u00f6': ['o', 'oe'],
  '\u00e4': ['a', 'ae'],
  '\u00e9': ['e'],
  '\u00e8': ['e'],
  '\u00ea': ['e'],
  '\u00e0': ['a'],
  '\u00e1': ['a'],
  '\u00f1': ['n'],
  '\u00e7': ['c'],
  '\u00df': ['ss'],
  '\u015f': ['s'],
  '\u0131': ['i'],
  '\u0259': ['e', 'a'],
  '\u011f': ['g'],
};

const QWERTY_ADJACENT: Record<string, readonly string[]> = {
  a: ['q', 's', 'z'],
  b: ['v', 'n', 'g'],
  c: ['x', 'v', 'd'],
  d: ['s', 'f', 'e'],
  e: ['w', 'r', 'd'],
  f: ['d', 'g', 'r'],
  g: ['f', 'h', 't'],
  h: ['g', 'j', 'y'],
  i: ['u', 'o', 'k'],
  j: ['h', 'k', 'u'],
  k: ['j', 'l', 'i'],
  l: ['k', 'o', 'p'],
  m: ['n', 'j', 'k'],
  n: ['b', 'm', 'h'],
  o: ['i', 'p', 'l'],
  p: ['o', 'l'],
  q: ['w', 'a'],
  r: ['e', 't', 'f'],
  s: ['a', 'd', 'w'],
  t: ['r', 'y', 'g'],
  u: ['y', 'i', 'j'],
  v: ['c', 'b', 'f'],
  w: ['q', 'e', 's'],
  x: ['z', 'c', 's'],
  y: ['t', 'u', 'h'],
  z: ['a', 'x', 's'],
};

const ALT_TLDS = [
  'com',
  'net',
  'org',
  'co',
  'io',
  'info',
  'xyz',
  'app',
  'biz',
  'online',
  'site',
  'cloud',
  'az',
  'de',
  'uk',
] as const;

const FAMILY_META: Record<PermutationFamily, { label: string; shortTag: string }> = {
  homoglyph: { label: 'Homoglyph', shortTag: 'HG' },
  typosquat: { label: 'Typosquat', shortTag: 'TYPO' },
  bit_flip: { label: 'Bit-flip', shortTag: 'BIT' },
  tld_swap: { label: 'TLD-swap', shortTag: 'TLD' },
};

export function generatePermutations(input: string | ParsedDomain): PermutationResult {
  const parsed =
    typeof input === 'string'
      ? (() => {
          const res = parseAndValidateDomain(input);
          if (!res.ok) throw new Error(res.error);
          return res.domain;
        })()
      : input;

  const seenAscii = new Set<string>([parsed.ascii]);
  const candidates: PermutationCandidate[] = [];

  const registerCandidate = (
    stemLabel: string,
    suffixLabel: string,
    family: PermutationFamily,
    rule: string,
    technique: string,
    priorityBoost = 0
  ) => {
    const cleanStem = stemLabel.normalize('NFC').toLowerCase();
    const cleanSuffix = suffixLabel.normalize('NFC').toLowerCase();
    if (!cleanStem || cleanStem.startsWith('-') || cleanStem.endsWith('-')) return;

    const asciiStem = labelToAscii(cleanStem);
    const asciiSuffixParts = cleanSuffix.split('.').map(labelToAscii);
    if (!asciiStem || asciiSuffixParts.some((p) => p === null)) return;

    const asciiForm = `${asciiStem}.${asciiSuffixParts.join('.')}`;
    if (asciiForm.length > 253 || seenAscii.has(asciiForm)) return;

    const unicodeForm = `${labelToUnicode(asciiStem)}.${cleanSuffix}`;
    seenAscii.add(asciiForm);

    const similarityPct = computeSimilarityPct(parsed.unicode, unicodeForm);
    const isIdn = unicodeForm !== asciiForm;
    const meta = FAMILY_META[family];

    candidates.push({
      id: asciiForm,
      domain: unicodeForm,
      ascii_form: asciiForm,
      isIdn,
      family,
      familyLabel: meta.label,
      shortTag: isIdn && family === 'homoglyph' ? 'IDN' : meta.shortTag,
      rule,
      technique,
      similarityPct,
      lexicalPriority: similarityPct + priorityBoost + (isIdn ? 4 : 0),
    });
  };

  const stemChars = Array.from(parsed.stemUnicode);

  // 1. HOMOGLYPH (ASCII visual + multi-char rn->m / m->rn + Cyrillic/IDN + IDN->ASCII folding)
  for (const multi of MULTI_HOMOGLYPHS) {
    let idx = parsed.stemUnicode.indexOf(multi.from);
    while (idx !== -1) {
      const nextStem =
        parsed.stemUnicode.slice(0, idx) +
        multi.to +
        parsed.stemUnicode.slice(idx + multi.from.length);
      registerCandidate(
        nextStem,
        parsed.suffix,
        'homoglyph',
        `homoglyph_${multi.from}_to_${multi.to}`,
        `Structural homoglyph (${multi.label})`,
        17
      );
      idx = parsed.stemUnicode.indexOf(multi.from, idx + 1);
    }
  }

  for (let i = 0; i < stemChars.length; i++) {
    const ch = stemChars[i];
    const asciiSubs = ASCII_HOMOGLYPHS[ch];
    if (asciiSubs) {
      for (const sub of asciiSubs) {
        const nextChars = [...stemChars];
        nextChars[i] = sub;
        registerCandidate(
          nextChars.join(''),
          parsed.suffix,
          'homoglyph',
          `homoglyph_${ch}_to_${sub}`,
          `Visual confusable (${ch} -> ${sub})`,
          sub === '1' || sub === '0' ? 17 : 12
        );
      }
    }

    const idnSub = IDN_CONFUSABLES[ch];
    if (idnSub) {
      const nextChars = [...stemChars];
      nextChars[i] = idnSub.char;
      registerCandidate(
        nextChars.join(''),
        parsed.suffix,
        'homoglyph',
        `idn_confusable_${ch}`,
        `IDN script confusable (${ch} -> ${idnSub.scriptLabel})`,
        12
      );
    }

    const reverseSubs = REVERSE_IDN_TO_ASCII[ch];
    if (reverseSubs) {
      for (const asciiFold of reverseSubs) {
        const nextChars = [...stemChars];
        nextChars[i] = asciiFold;
        registerCandidate(
          nextChars.join(''),
          parsed.suffix,
          'homoglyph',
          'idn_ascii_skeleton',
          `IDN skeleton folding (${ch} -> ${asciiFold})`,
          11
        );
      }
    }
  }

  // Also generate full-word ASCII skeleton when stem has multiple IDN chars (e.g. münchen -> munchen / muenchen)
  if (HAS_NON_ASCII_RE.test(parsed.stemUnicode)) {
    const folded = stemChars
      .map((c) => REVERSE_IDN_TO_ASCII[c]?.[0] ?? c)
      .join('');
    if (folded !== parsed.stemUnicode) {
      registerCandidate(
        folded,
        parsed.suffix,
        'homoglyph',
        'idn_full_ascii_fold',
        'Full IDN-to-ASCII lookalike skeleton',
        12
      );
    }
  }

  // 2. TYPOSQUAT (omission, adjacent transposition, repetition, hyphenation, QWERTY neighbors)
  if (stemChars.length > 2) {
    for (let i = 0; i < stemChars.length; i++) {
      const omitted = stemChars.filter((_, j) => j !== i).join('');
      registerCandidate(
        omitted,
        parsed.suffix,
        'typosquat',
        'char_omission',
        `Character omission (dropped "${stemChars[i]}")`,
        6
      );
    }
  }

  for (let i = 0; i < stemChars.length - 1; i++) {
    if (stemChars[i] === stemChars[i + 1]) continue;
    const swapped = [...stemChars];
    const tmp = swapped[i];
    swapped[i] = swapped[i + 1];
    swapped[i + 1] = tmp;
    registerCandidate(
      swapped.join(''),
      parsed.suffix,
      'typosquat',
      'adjacent_transposition',
      `Adjacent transposition (${stemChars[i]}${stemChars[i + 1]} -> ${stemChars[i + 1]}${stemChars[i]})`,
      8
    );
  }

  for (let i = 0; i < stemChars.length; i++) {
    if (stemChars[i] === '-') continue;
    const repeated = [...stemChars.slice(0, i + 1), stemChars[i], ...stemChars.slice(i + 1)].join('');
    registerCandidate(
      repeated,
      parsed.suffix,
      'typosquat',
      'char_repetition',
      `Character repetition (${stemChars[i]} -> ${stemChars[i]}${stemChars[i]})`,
      5
    );
  }

  for (let i = 0; i < stemChars.length; i++) {
    const neighbors = QWERTY_ADJACENT[stemChars[i]];
    if (!neighbors) continue;
    for (let k = 0; k < Math.min(2, neighbors.length); k++) {
      const nextChars = [...stemChars];
      nextChars[i] = neighbors[k];
      registerCandidate(
        nextChars.join(''),
        parsed.suffix,
        'typosquat',
        'qwerty_proximity',
        `Keyboard proximity (${stemChars[i]} -> ${neighbors[k]})`,
        2
      );
    }
  }

  if (stemChars.length >= 4) {
    for (let i = 1; i < stemChars.length; i++) {
      if (stemChars[i - 1] === '-' || stemChars[i] === '-') continue;
      const hyphenated = `${stemChars.slice(0, i).join('')}-${stemChars.slice(i).join('')}`;
      registerCandidate(
        hyphenated,
        parsed.suffix,
        'typosquat',
        'hyphen_insertion',
        `Hyphen split insertion at index ${i}`,
        4
      );
    }
  }

  // 3. BIT-FLIP (authentic DNS bitsquatting on ASCII stem characters)
  const bitTarget = parsed.stemAscii.startsWith('xn--')
    ? parsed.stemAscii.slice(4)
    : parsed.stemAscii;
  const bitPrefix = parsed.stemAscii.startsWith('xn--') ? 'xn--' : '';

  for (let i = 0; i < bitTarget.length; i++) {
    const code = bitTarget.charCodeAt(i);
    for (let bit = 0; bit < 7; bit++) {
      const flipped = code ^ (1 << bit);
      const ch = String.fromCharCode(flipped);
      if (!/^[a-z0-9-]$/.test(ch)) continue;
      if ((i === 0 || i === bitTarget.length - 1) && ch === '-' && !bitPrefix) continue;
      const candidateBody = bitTarget.slice(0, i) + ch + bitTarget.slice(i + 1);
      const nextStem = `${bitPrefix}${candidateBody}`;
      registerCandidate(
        nextStem,
        parsed.suffix,
        'bit_flip',
        `bit_flip_b${bit}`,
        `Single-bit DNS flip (${bitTarget[i]} ^ 2^${bit} -> ${ch})`,
        1
      );
    }
  }

  // 4. TLD-SWAP (high-frequency phishing / impersonation TLDs)
  for (const nextTld of ALT_TLDS) {
    if (nextTld === parsed.suffix) continue;
    registerCandidate(
      parsed.stemUnicode,
      nextTld,
      'tld_swap',
      `tld_swap_${nextTld}`,
      `TLD substitution (.${parsed.suffix} -> .${nextTld})`,
      7
    );
  }

  candidates.sort((a, b) => b.lexicalPriority - a.lexicalPriority || a.domain.localeCompare(b.domain));

  const countsByFamily: Record<PermutationFamily, number> = {
    homoglyph: 0,
    typosquat: 0,
    bit_flip: 0,
    tld_swap: 0,
  };
  for (const c of candidates) {
    countsByFamily[c.family] += 1;
  }

  // Build balanced 8-node sample across all active families for the central spider canvas
  const buckets: Record<PermutationFamily, PermutationCandidate[]> = {
    homoglyph: candidates.filter((c) => c.family === 'homoglyph'),
    typosquat: candidates.filter((c) => c.family === 'typosquat'),
    bit_flip: candidates.filter((c) => c.family === 'bit_flip'),
    tld_swap: candidates.filter((c) => c.family === 'tld_swap'),
  };

  const featuredForGraph: PermutationCandidate[] = [];
  const usedIds = new Set<string>();
  const familyOrder: PermutationFamily[] = ['homoglyph', 'typosquat', 'bit_flip', 'tld_swap'];

  for (let round = 0; round < 3 && featuredForGraph.length < 8; round++) {
    for (const fam of familyOrder) {
      if (featuredForGraph.length >= 8) break;
      const pick = buckets[fam][round];
      if (pick && !usedIds.has(pick.id)) {
        usedIds.add(pick.id);
        featuredForGraph.push(pick);
      }
    }
  }
  for (const c of candidates) {
    if (featuredForGraph.length >= 8) break;
    if (!usedIds.has(c.id)) {
      usedIds.add(c.id);
      featuredForGraph.push(c);
    }
  }

  return {
    parsed,
    candidates,
    totalCandidates: candidates.length,
    countsByFamily,
    featuredForGraph,
  };
}
