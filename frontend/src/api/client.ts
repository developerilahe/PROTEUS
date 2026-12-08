/**
 * Shared fetch wrapper for protected API calls.
 *
 * It preserves the native Response contract used throughout the app and
 * centralises HTTP 401 handling. 403 (unauthorized), 404 (missing) and 429
 * (rate limited) are deliberately left to callers: none of them expire the
 * session.
 */
import { isPublicAuthPath, reportUnauthorized } from '../app/auth/sessionEvents.ts';

// Default to same-origin so a backend-served SPA calls its own /api. Deployments
// that host the frontend separately must set VITE_API_BASE_URL at build time.
const DEFAULT_API_BASE_URL = '';

export function getApiBaseUrl(): string {
  if (typeof import.meta === 'undefined' || !import.meta.env) {
    return '';
  }
  if (import.meta.env.DEV) {
    return '';
  }
  const configured = import.meta.env.VITE_API_BASE_URL;
  if (typeof configured === 'string') {
    const trimmed = configured.trim().replace(/\/+$/, '');
    if (trimmed.length > 0) return trimmed;
  }
  return import.meta.env.PROD ? DEFAULT_API_BASE_URL : '';
}

export function resolveApiUrl(path: string): string {
  if (path === '/api' || path.startsWith('/api/')) {
    const baseUrl = getApiBaseUrl();
    return baseUrl ? `${baseUrl}${path}` : path;
  }
  return path;
}

export function isCrossOriginUrl(url: string): boolean {
  if (!/^https?:\/\//i.test(url)) return false;
  if (typeof window === 'undefined' || !window.location?.origin) return true;
  try {
    return new URL(url).origin !== window.location.origin;
  } catch {
    return true;
  }
}

export function isCrossOriginApi(): boolean {
  return isCrossOriginUrl(resolveApiUrl('/api'));
}

function hasLocalSessionCookie(): boolean {
  if (typeof document === 'undefined' || !document.cookie) return false;
  return /(?:^|; )(?:proteus_csrf|__Host-proteus_csrf)=[^;]+/.test(document.cookie);
}

export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const method = (init.method ?? 'GET').toUpperCase();
  const targetUrl = resolveApiUrl(path);
  const crossOrigin = isCrossOriginUrl(targetUrl);
  const localSession = hasLocalSessionCookie();
  const headers = new Headers(init.headers);

  if (
    method === 'POST' &&
    init.body !== undefined &&
    typeof init.body === 'string' &&
    !headers.has('Content-Type')
  ) {
    headers.set('Content-Type', 'application/json');
  }

  if (crossOrigin || !localSession || !headers.get('X-CSRF-Token')?.trim()) {
    headers.delete('X-CSRF-Token');
  }
  if (!headers.get('X-Organization-Id')?.trim() || (crossOrigin && !localSession)) {
    headers.delete('X-Organization-Id');
  }

  const response = await fetch(
    targetUrl,
    crossOrigin
      ? { ...init, headers, credentials: 'omit' }
      : { ...init, headers, credentials: 'include' }
  );
  if (response.status === 401 && !isPublicAuthPath(path)) reportUnauthorized();
  return response;
}
