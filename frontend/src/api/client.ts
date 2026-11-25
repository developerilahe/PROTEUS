/**
 * Shared fetch wrapper for protected API calls.
 *
 * It preserves the native Response contract used throughout the app and
 * centralises HTTP 401 handling. 403 (unauthorized), 404 (missing) and 429
 * (rate limited) are deliberately left to callers: none of them expire the
 * session.
 */
import { isPublicAuthPath, reportUnauthorized } from '../app/auth/sessionEvents.ts';

export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const response = await fetch(path, { ...init, credentials: 'include' });
  if (response.status === 401 && !isPublicAuthPath(path)) reportUnauthorized();
  return response;
}
