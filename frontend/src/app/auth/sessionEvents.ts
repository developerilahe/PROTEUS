/**
 * Session-expiry event bus.
 *
 * Any API client that observes HTTP 401 from a protected endpoint reports it
 * here. AuthProvider is the single subscriber that clears session state.
 * Concurrent failures are coalesced so one expired session produces one
 * redirect. Public auth endpoints never report here.
 */

type UnauthorizedHandler = () => void;

const handlers = new Set<UnauthorizedHandler>();
let lastReportAt = 0;
const COALESCE_MS = 2000;

export function subscribeUnauthorized(handler: UnauthorizedHandler): () => void {
  handlers.add(handler);
  return () => {
    handlers.delete(handler);
  };
}

/** Test helper: allow a fresh report within the coalescing window. */
export function resetUnauthorizedCoalescing(): void {
  lastReportAt = 0;
}

export function reportUnauthorized(): void {
  const now = Date.now();
  if (now - lastReportAt < COALESCE_MS) return;
  lastReportAt = now;
  for (const handler of handlers) {
    handler();
  }
}

/** Endpoints where 401 is an expected result, not an expired session. */
export function isPublicAuthPath(path: string): boolean {
  return (
    path === '/api/auth/login' ||
    path === '/api/auth/logout' ||
    path === '/api/auth/me' ||
    path.startsWith('/api/auth/password-reset') ||
    path.startsWith('/api/auth/invitations')
  );
}
