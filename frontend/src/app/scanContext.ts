/**
 * Per-tab persistence for investigation context.
 *
 * Stage 1 rule: nothing sensitive goes in the address bar. Search text, the
 * selected domain and the launch form contents are investigation content, so
 * they live here (sessionStorage, per tab) while only non-sensitive UI state
 * (view, filter, tabs) is mirrored into the URL by the router.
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

/* ------------------------------ last scan id ----------------------------- */

export function getLastScanId(): string | null {
  const id = read(LAST_SCAN_KEY);
  return id && id.trim() ? id.trim() : null;
}

export function setLastScanId(scanId: string): void {
  write(LAST_SCAN_KEY, scanId);
}

/* ----------------------------- scan context ------------------------------ */

export function loadScanContext(scanId: string): ScanContext | null {
  const raw = read(contextKey(scanId));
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

export function saveScanContext(context: ScanContext): void {
  write(contextKey(context.scanId), JSON.stringify(context));
}

/* ----------------------------- launch prefs ------------------------------ */

export function loadLaunchPrefs(): LaunchPrefs | null {
  const raw = read(LAUNCH_PREFS_KEY);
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

export function saveLaunchPrefs(prefs: LaunchPrefs): void {
  write(LAUNCH_PREFS_KEY, JSON.stringify(prefs));
}
