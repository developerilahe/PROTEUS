/**
 * Non-sensitive, URL-synchronised scan view state (F-2).
 *
 * Only view and filter identifiers are allowed in the address bar. Search
 * text, selected domains, prompts and any tenant data stay out of the URL.
 */
import { FINDING_FILTERS, type FindingFilter } from '../lib/filter.ts';

export const SCAN_VIEWS = [
  'view-triage',
  'view-constellation',
  'view-osint',
  'view-history',
  'view-url-risk',
  'view-report',
] as const;

export type ScanView = (typeof SCAN_VIEWS)[number];
export const DEFAULT_SCAN_VIEW: ScanView = 'view-triage';
export const DEFAULT_SCAN_FILTER: FindingFilter = 'ALL';

const FILTER_IDS = new Set<string>(FINDING_FILTERS.map((item) => item.id));

export function normalizeScanView(raw: string | null | undefined): ScanView {
  return raw && (SCAN_VIEWS as readonly string[]).includes(raw)
    ? (raw as ScanView)
    : DEFAULT_SCAN_VIEW;
}

export function normalizeScanFilter(raw: string | null | undefined): FindingFilter {
  return raw && FILTER_IDS.has(raw) ? (raw as FindingFilter) : DEFAULT_SCAN_FILTER;
}

/** Safe local return destination for login redirects (no open redirects). */
export function safeReturnPath(raw: string | null | undefined): string | null {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//')) return null;
  // A backslash can be interpreted as a slash by some browsers.
  if (raw.includes('\\')) return null;
  try {
    const url = new URL(raw, 'http://localhost');
    if (url.origin !== 'http://localhost') return null;
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return null;
  }
}

export function loginTarget(returnPath: string): string {
  return `/login?next=${encodeURIComponent(returnPath)}`;
}
