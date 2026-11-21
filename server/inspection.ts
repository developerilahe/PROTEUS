import { isIP } from 'node:net';
import type {
  Finding,
  FormEvidenceSchema,
  FormFieldSchema,
  ImageSchema,
  InspectionResultSchema,
  RedirectHopSchema,
} from './types.ts';

const MAX_INSPECTIONS = 20;
const MAX_REDIRECTS = 5;
const FETCH_TIMEOUT_MS = 4_000;

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.local') || lower.endsWith('.internal')) {
    return true;
  }
  if (isIP(lower)) {
    if (
      lower.startsWith('127.') ||
      lower.startsWith('10.') ||
      lower.startsWith('192.168.') ||
      lower.startsWith('169.254.') ||
      lower === '::1' ||
      lower.startsWith('fe80:') ||
      lower.startsWith('fc') ||
      lower.startsWith('fd')
    ) {
      return true;
    }
    const parts = lower.split('.').map(Number);
    if (parts.length === 4 && parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) {
      return true;
    }
  }
  return false;
}

function getAttr(tag: string, name: string): string | null {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = tag.match(re);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim() || null;
}

function stripTags(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function parseHtmlEvidence(
  html: string,
  finalUrl: string,
  brand: string
): {
  title: string | null;
  visible_text: string;
  metadata: Record<string, string>;
  brand_mentions: string[];
  images: ImageSchema[];
  forms: FormEvidenceSchema[];
} {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() || null : null;

  const metadata: Record<string, string> = {};
  const metaMatches = html.match(/<meta\b[^>]*>/gi) ?? [];
  for (const tag of metaMatches.slice(0, 30)) {
    const key = getAttr(tag, 'name') ?? getAttr(tag, 'property');
    const content = getAttr(tag, 'content');
    if (key && content) {
      metadata[key.toLowerCase()] = content.slice(0, 300);
    }
  }

  const visible_text = stripTags(html).slice(0, 4000);
  const brandLabel = brand.split('.')[0].toLowerCase();
  const brand_mentions: string[] = [];
  if (brandLabel && visible_text.toLowerCase().includes(brandLabel)) {
    brand_mentions.push(brandLabel);
  }

  const images: ImageSchema[] = [];
  const imgMatches = html.match(/<img\b[^>]*>/gi) ?? [];
  for (const tag of imgMatches.slice(0, 25)) {
    const src = getAttr(tag, 'src') ?? '';
    if (!src) continue;
    const alt = getAttr(tag, 'alt');
    const wRaw = getAttr(tag, 'width');
    const hRaw = getAttr(tag, 'height');
    const width = wRaw && /^\d+$/.test(wRaw) ? Number(wRaw) : null;
    const height = hRaw && /^\d+$/.test(hRaw) ? Number(hRaw) : null;
    const isLogo =
      /logo|brand|icon/i.test(src) || Boolean(alt && /logo|brand/i.test(alt));
    images.push({ src, alt, width, height, is_logo_candidate: isLogo });
  }

  let finalHost = '';
  try {
    finalHost = new URL(finalUrl).hostname.toLowerCase();
  } catch {
    // ignore
  }

  const forms: FormEvidenceSchema[] = [];
  const formRegex = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let formMatch: RegExpExecArray | null;
  let formIndex = 0;
  while ((formMatch = formRegex.exec(html)) !== null && formIndex < 15) {
    const formOpen = formMatch[1];
    const formBody = formMatch[2];
    const action = getAttr(formOpen, 'action');
    const method = (getAttr(formOpen, 'method') ?? 'GET').toUpperCase();

    let external_destination = false;
    let destination_domain: string | null = null;
    if (action && /^https?:\/\//i.test(action)) {
      try {
        const destHost = new URL(action).hostname.toLowerCase();
        if (destHost && finalHost && destHost !== finalHost) {
          external_destination = true;
          destination_domain = destHost;
        }
      } catch {
        // ignore
      }
    }

    const fields: FormFieldSchema[] = [];
    const inputTags = formBody.match(/<input\b[^>]*>/gi) ?? [];
    for (const inp of inputTags.slice(0, 25)) {
      fields.push({
        name: getAttr(inp, 'name'),
        type: getAttr(inp, 'type'),
        autocomplete: getAttr(inp, 'autocomplete'),
        placeholder: getAttr(inp, 'placeholder'),
        required: /\brequired\b/i.test(inp),
      });
    }

    let form_type: string | null = null;
    const hasPass = fields.some(
      (f) => f.type?.toLowerCase() === 'password' || /pass|secret/i.test(f.name ?? '')
    );
    const hasCard = fields.some((f) =>
      /card|cc_|cvv|cvc|expir|pan|iban/i.test(f.name ?? '')
    );
    const hasOtp = fields.some((f) => /otp|token|code|2fa|mfa/i.test(f.name ?? ''));
    if (hasCard) form_type = 'payment';
    else if (hasPass) form_type = 'login';
    else if (hasOtp) form_type = 'otp';
    else if (fields.length > 0) form_type = 'unknown';

    forms.push({
      form_index: formIndex,
      action,
      method,
      fields,
      external_destination,
      destination_domain,
      form_type,
    });
    formIndex += 1;
  }

  return { title, visible_text, metadata, brand_mentions, images, forms };
}

export async function inspectOneUrl(
  domain: string,
  brand: string,
  explicitUrl?: string
): Promise<InspectionResultSchema> {
  const startedAt = Date.now();
  const initialUrl = explicitUrl || `https://${domain}`;
  const redirects: RedirectHopSchema[] = [];
  const errors: string[] = [];

  if (isPrivateOrLoopbackHost(domain)) {
    return {
      domain,
      url: initialUrl,
      final_url: initialUrl,
      title: null,
      visible_text: '',
      metadata: {},
      brand_mentions: [],
      images: [],
      forms: [],
      redirects: [],
      screenshots: {},
      errors: ['Blocked private or loopback destination'],
      timestamp: new Date().toISOString(),
      inspection_duration_ms: Date.now() - startedAt,
    };
  }

  let currentUrl = initialUrl;
  let finalHtml = '';

  const tryFetch = async (startUrl: string): Promise<{ html: string; finalUrl: string; errs: string[]; hops: RedirectHopSchema[] }> => {
    let cur = startUrl;
    let html = '';
    const hops: RedirectHopSchema[] = [];
    const errs: string[] = [];
    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      const parsed = new URL(cur);
      if (isPrivateOrLoopbackHost(parsed.hostname)) {
        errs.push(`Blocked redirect to private host: ${parsed.hostname}`);
        break;
      }

      const res = await fetch(cur, {
        redirect: 'manual',
        headers: {
          'user-agent': 'Mozilla/5.0 (compatible; PROTEUS-Inspector/1.0)',
          accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
        },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });

      const location = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && location) {
        const nextUrl = new URL(location, cur).toString();
        hops.push({
          from_url: cur,
          to_url: nextUrl,
          status_code: res.status,
          redirect_type: 'http',
        });
        cur = nextUrl;
        continue;
      }

      const ct = res.headers.get('content-type') ?? '';
      if (ct.includes('html') || ct.includes('text') || !ct) {
        html = (await res.text()).slice(0, 250_000);
      }
      if (res.status >= 400) {
        errs.push(`HTTP ${res.status}`);
      }
      break;
    }
    return { html, finalUrl: cur, errs, hops };
  };

  try {
    const attempt = await tryFetch(currentUrl);
    finalHtml = attempt.html;
    currentUrl = attempt.finalUrl;
    redirects.push(...attempt.hops);
    errors.push(...attempt.errs);
  } catch (err) {
    if (!explicitUrl && initialUrl.startsWith('https://')) {
      try {
        const httpAttempt = await tryFetch(`http://${domain}`);
        finalHtml = httpAttempt.html;
        currentUrl = httpAttempt.finalUrl;
        redirects.push(...httpAttempt.hops);
        errors.push(...httpAttempt.errs);
      } catch (fallbackErr) {
        errors.push(
          `Inspection failed: ${fallbackErr instanceof Error ? fallbackErr.message : 'Network error'}`
        );
      }
    } else {
      errors.push(`Inspection failed: ${err instanceof Error ? err.message : 'Network error'}`);
    }
  }

  const parsed = finalHtml
    ? parseHtmlEvidence(finalHtml, currentUrl, brand)
    : {
        title: null,
        visible_text: '',
        metadata: {},
        brand_mentions: [],
        images: [],
        forms: [],
      };

  return {
    domain,
    url: initialUrl,
    final_url: currentUrl,
    title: parsed.title,
    visible_text: parsed.visible_text,
    metadata: parsed.metadata,
    brand_mentions: parsed.brand_mentions,
    images: parsed.images,
    forms: parsed.forms,
    redirects,
    screenshots: {},
    errors,
    timestamp: new Date().toISOString(),
    inspection_duration_ms: Date.now() - startedAt,
  };
}

export async function inspectFindings(
  findings: Finding[],
  brand: string
): Promise<Map<string, InspectionResultSchema>> {
  const results = new Map<string, InspectionResultSchema>();
  const eligible = findings
    .filter((f) => Boolean(f.facts && (f.facts.a_records.length || f.facts.aaaa_records.length)))
    .slice(0, MAX_INSPECTIONS);

  for (const finding of eligible) {
    const res = await inspectOneUrl(finding.candidate.domain, brand);
    results.set(finding.candidate.domain, res);
  }
  return results;
}
