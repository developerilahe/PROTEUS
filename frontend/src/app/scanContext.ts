/**
 * Per-tab persistence for investigation context.
 *
 * Stage 1 rule: nothing sensitive goes in the address bar. Search text, the
 * selected domain and the launch form contents are investigation content, so
 * they live here (sessionStorage, per tab) while only non-sensitive UI state
 * (view, filter, tabs) is mirrored into the URL by the router.
 *
 * CP6.1: keys are organization-scoped. Stored values are convenience only —
 * never proof of authorization. Every scan read is re-authorized by the server
 * with the active organization header and session cookie.
 *
 * Everything is best-effort: storage can be unavailable (private mode,
 * disabled cookies) and must never break scanning.
 */

export interface ScanContext {
  scanId: string;
  query: string;
  domain: string | null;
  osintDomain: string | null;
}

export interface LaunchPrefs {
  brand: string;
  pass: 1 | 2;
  online: boolean;
  inspect: boolean;
}

const LAST_SCAN_KEY = 'proteus:last-scan-id';
const LAUNCH_PREFS_KEY = 'proteus:launch-prefs';
const contextKey = (scanId: string) => `proteus:scan-context:${scanId}`;

/** Organization-scoped storage keys prevent cross-workspace restoration. */
function scoped(key: string, organizationId?: string | null): string {
  return organizationId ? `${key}:org:${organizationId}` : key;
}

function read(key: string): string | null {
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string): void {
  try {
    window.sessionStorage.setItem(key, value);
  } catch {
    // Storage unavailable — context simply does not survive a refresh.
  }
}

function remove(key: string): void {
  try {
    window.sessionStorage.removeItem(key);
  } catch {
    // Storage unavailable — nothing to clear.
  }
}

function keys(): string[] {
  try {
    return Object.keys(window.sessionStorage);
  } catch {
    return [];
  }
}

/* ------------------------------ last scan id ----------------------------- */

export function getLastScanId(organizationId?: string | null): string | null {
  const id = read(scoped(LAST_SCAN_KEY, organizationId));
  return id && id.trim() ? id.trim() : null;
}

export function setLastScanId(scanId: string, organizationId?: string | null): void {
  write(scoped(LAST_SCAN_KEY, organizationId), scanId);
}

/* ----------------------------- scan context ------------------------------ */

export function loadScanContext(
  scanId: string,
  organizationId?: string | null
): ScanContext | null {
  const raw = read(scoped(contextKey(scanId), organizationId));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<ScanContext>;
    if (parsed.scanId !== scanId) return null;
    return {
      scanId,
      query: typeof parsed.query === 'string' ? parsed.query : '',
      domain: typeof parsed.domain === 'string' ? parsed.domain : null,
      osintDomain: typeof parsed.osintDomain === 'string' ? parsed.osintDomain : null,
    };
  } catch {
    return null;
  }
}

export function saveScanContext(
  context: ScanContext,
  organizationId?: string | null
): void {
  write(scoped(contextKey(context.scanId), organizationId), JSON.stringify(context));
}

/* ----------------------------- launch prefs ------------------------------ */

export function loadLaunchPrefs(organizationId?: string | null): LaunchPrefs | null {
  const raw = read(scoped(LAUNCH_PREFS_KEY, organizationId));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<LaunchPrefs>;
    if (typeof parsed.brand !== 'string') return null;
    return {
      brand: parsed.brand,
      pass: parsed.pass === 2 ? 2 : 1,
      online: parsed.online === true,
      inspect: parsed.inspect === true,
    };
  } catch {
    return null;
  }
}

export function saveLaunchPrefs(
  prefs: LaunchPrefs,
  organizationId?: string | null
): void {
  write(scoped(LAUNCH_PREFS_KEY, organizationId), JSON.stringify(prefs));
}

/* ------------------------------- clearing -------------------------------- */

export function clearOrganizationScanState(organizationId?: string | null): void {
  if (!organizationId) return;
  remove(scoped(LAST_SCAN_KEY, organizationId));
  remove(scoped(LAUNCH_PREFS_KEY, organizationId));
  for (const key of keys()) {
    if (key.startsWith(`${contextKey('')}:org:${organizationId}`)) remove(key);
  }
}

export function clearAllScanState(): void {
  remove(LAST_SCAN_KEY);
  remove(LAUNCH_PREFS_KEY);
  for (const key of keys()) {
    if (key.startsWith('proteus:scan-context:')) remove(key);
  }
}
