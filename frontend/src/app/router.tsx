/**
 * PROTEUS routing.
 *
 * Stage 1 (D4): the app has a deliberately small route surface (four pages
 * plus one dynamic segment) and the brief rules out unnecessary abstraction
 * and dependencies, so the hand-rolled router is extended rather than
 * replaced with a routing library. It now provides what the previous
 * implementation lacked:
 *
 *   - a real 404 instead of silently rendering the homepage
 *   - dynamic `/scan/:scanId` so a scan is addressable and refreshable
 *   - back/forward support with scroll restoration
 *   - per-route document titles
 *   - URL-synced view/filter state
 *
 * Security note: only non-sensitive UI state (view, filter) is written to the
 * URL. Search text and the selected domain are investigation content and are
 * deliberately kept out of the address bar — they are restored from
 * sessionStorage instead. See `src/app/scanViewState.ts`.
 */

import {
  useCallback,
  useEffect,
  useState,
  type MouseEvent,
  type ReactElement,
  type ReactNode,
} from 'react';

export type RouteMatch =
  | { name: 'home' }
  | { name: 'briefing' }
  | { name: 'scan'; scanId: string }
  | { name: 'dashboard' }
  | { name: 'demo' }
  | { name: 'login' }
  | { name: 'register' }
  | { name: 'reset-password' }
  | { name: 'organizations' }
  | { name: 'mail-shield' }
  | { name: 'history' }
  | { name: 'monitoring' }
  | { name: 'cases' }
  | { name: 'settings' }
  | { name: 'assets' }
  | { name: 'reports' }
  | { name: 'url-check' }
  | { name: 'experimental-discovery' }
  | { name: 'not-found'; path: string };

export const ROUTE_TITLES: Record<RouteMatch['name'], string> = {
  home: 'PROTEUS - Brand Impersonation & Phishing Detection',
  briefing: 'How It Works - PROTEUS',
  scan: 'Scan Workspace - PROTEUS',
  dashboard: 'Overview - PROTEUS',
  demo: 'How It Works - PROTEUS',
  login: 'Sign in - PROTEUS',
  register: 'Create account - PROTEUS',
  'reset-password': 'Reset password - PROTEUS',
  organizations: 'Organizations - PROTEUS',
  'mail-shield': 'Mail Shield - PROTEUS',
  history: 'Scan history - PROTEUS',
  monitoring: 'Monitoring - PROTEUS',
  cases: 'Case workspace - PROTEUS',
  settings: 'Settings - PROTEUS',
  assets: 'Assets - PROTEUS',
  reports: 'Reports - PROTEUS',
  'url-check': 'URL Check - PROTEUS',
  'experimental-discovery': 'Experimental discovery - PROTEUS',
  'not-found': 'Page not found - PROTEUS',
};

/** Route used when the error boundary needs to send the user somewhere safe. */
export const SAFE_ROUTE = '/';

/**
 * Notify every subscriber that the address bar changed. Implemented as a DOM
 * event so `useLocation` and any future subscriber observe one mechanism.
 */
function emit(): void {
  window.dispatchEvent(new Event('proteus:navigate'));
}

/** Scroll position to apply once the next route has committed. */
let pendingScroll: 'top' | number | null = null;

function readLocation(): { pathname: string; search: string } {
  return { pathname: window.location.pathname, search: window.location.search };
}

/**
 * Normalise a pathname: collapse repeated slashes, drop the trailing slash
 * (except for the root) so `/scan/abc/` and `/scan/abc` are one route.
 */
function normalizePath(pathname: string): string {
  const collapsed = pathname.replace(/\/{2,}/g, '/');
  if (collapsed.length > 1) return collapsed.replace(/\/+$/, '');
  return collapsed;
}

export function matchRoute(pathname: string): RouteMatch {
  const path = normalizePath(pathname);
  if (path === '/') return { name: 'home' };
  if (path === '/how-it-works') return { name: 'briefing' };
  if (path === '/demo') return { name: 'demo' };
  if (path === '/dashboard') return { name: 'dashboard' };
  if (path === '/login') return { name: 'login' };
  if (path === '/register') return { name: 'register' };
  if (path === '/reset-password') return { name: 'reset-password' };
  if (path === '/organizations') return { name: 'organizations' };
  if (path === '/mail-shield') return { name: 'mail-shield' };
  if (path === '/history') return { name: 'history' };
  if (path === '/monitoring') return { name: 'monitoring' };
  if (path === '/cases') return { name: 'cases' };
  if (path === '/settings') return { name: 'settings' };
  if (path === '/assets') return { name: 'assets' };
  if (path === '/reports') return { name: 'reports' };
  if (path === '/tools/url-check') return { name: 'url-check' };
  if (path === '/experimental-discovery') return { name: 'experimental-discovery' };

  const scan = /^\/scan\/([^/]+)$/.exec(path);
  if (scan) {
    const scanId = decodeURIComponent(scan[1]).trim();
    if (scanId) return { name: 'scan', scanId };
  }

  // Anything else is a genuine not-found. Unknown paths must never fall back
  // to the homepage — that hid broken links for the whole life of the app.
  return { name: 'not-found', path: pathname };
}

function saveScrollForCurrentEntry(): void {
  const state = (window.history.state ?? {}) as Record<string, unknown>;
  state.__scrollY = window.scrollY;
  window.history.replaceState(state, '');
}

/**
 * Navigate without a full page load.
 *
 * `push` records history (page-level navigation) and scrolls to the top.
 * `replace` rewrites the current entry (used for view/filter query updates so
 * the address bar stays shareable without spamming the back button).
 */
export function navigate(to: string, options: { replace?: boolean } = {}): void {
  const current = readLocation();
  const next = new URL(to, window.location.origin);
  const sameDocument =
    next.pathname === current.pathname &&
    next.search === current.search &&
    next.hash === window.location.hash;
  if (sameDocument) return;

  saveScrollForCurrentEntry();

  const nextUrl = `${next.pathname}${next.search}${next.hash}`;
  const nextState = { __scrollY: 0 };
  if (options.replace) {
    // Preserve scroll: a query-only change should not move the viewport.
    nextState.__scrollY = window.scrollY;
    window.history.replaceState(nextState, '', nextUrl);
  } else {
    window.history.pushState(nextState, '', nextUrl);
    pendingScroll = next.hash ? null : 'top';
  }
  emit();
}

export function useLocation(): { pathname: string; search: string } {
  const [location, setLocation] = useState(readLocation);

  useEffect(() => {
    const update = () => setLocation(readLocation());
    window.addEventListener('popstate', update);
    window.addEventListener('proteus:navigate', update);
    return () => {
      window.removeEventListener('popstate', update);
      window.removeEventListener('proteus:navigate', update);
    };
  }, []);

  return location;
}

export function useRoute(): RouteMatch {
  const { pathname } = useLocation();
  return matchRoute(pathname);
}

/**
 * Read and write a query parameter. Writes replace the current history entry
 * so toggling a filter never forces the user to press Back repeatedly.
 */
export function useQueryParam(
  key: string,
  defaultValue: string,
  options: { history?: 'push' | 'replace' } = {}
): [string, (next: string) => void] {
  const { pathname, search } = useLocation();
  const params = new URLSearchParams(search);
  const value = params.get(key) ?? defaultValue;
  const mode = options.history ?? 'replace';

  const setValue = useCallback(
    (next: string) => {
      const current = new URLSearchParams(window.location.search);
      const unchanged = (current.get(key) ?? defaultValue) === next;
      if (unchanged) return;

      if (next === defaultValue || next === '') current.delete(key);
      else current.set(key, next);

      const query = current.toString();
      const target = `${window.location.pathname}${query ? `?${query}` : ''}`;
      if (mode === 'push') {
        // Scan view/filter changes are navigations: Back must restore them.
        window.history.pushState({ __scrollY: window.scrollY }, '', target);
        pendingScroll = null;
      } else {
        window.history.replaceState(window.history.state ?? {}, '', target);
      }
      emit();
    },
    [key, defaultValue, pathname, search, mode]
  );

  return [value, setValue];
}

/** Apply the scroll position decided by the last navigation or history move. */
export function useScrollRestoration(pathname: string): void {
  useEffect(() => {
    if (pendingScroll === null) return;
    const target = pendingScroll;
    pendingScroll = null;
    // Double frame: let React commit the new route before moving the viewport.
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        window.scrollTo(0, target === 'top' ? 0 : target);
      });
    });
  }, [pathname]);
}

/** Keep `document.title` in step with the active route. */
export function useDocumentTitle(match: RouteMatch): void {
  useEffect(() => {
    const next = ROUTE_TITLES[match.name];
    if (next && document.title !== next) document.title = next;
  }, [match]);
}

export function Redirect({ to, replace = true }: { to: string; replace?: boolean }): null {
  useEffect(() => {
    navigate(to, { replace });
    // `to` and `replace` are stable strings for each redirect site.
  }, [to, replace]);
  return null;
}

interface LinkProps {
  to: string;
  children: ReactNode;
  className?: string;
  replace?: boolean;
  ariaCurrent?: 'page' | undefined;
  onNavigate?: () => void;
  title?: string;
}

/**
 * Anchor that routes client-side while keeping real `href` semantics, so
 * middle-click, ctrl-click and "copy link" all behave the way users expect.
 */
export function Link({
  to,
  children,
  className,
  replace,
  ariaCurrent,
  onNavigate,
  title,
}: LinkProps): ReactElement {
  const handleClick = (event: MouseEvent<HTMLAnchorElement>) => {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    navigate(to, { replace });
    onNavigate?.();
  };

  return (
    <a href={to} className={className} aria-current={ariaCurrent} title={title} onClick={handleClick}>
      {children}
    </a>
  );
}
