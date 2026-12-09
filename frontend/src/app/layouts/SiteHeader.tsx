
/**
 * Shared navigation used by both the public layout and the application
 * layout, so the brand mark, primary links and focus behaviour are defined
 * once instead of drifting between pages.
 *
 * Stage 1 deliberately ships no account controls: the user-menu slot lives in
 * `AppLayout` and is filled in Stage 2 once authentication exists.
 */

import { useEffect, useState, type ReactNode } from 'react';
import { Menu, X } from 'lucide-react';
import { Link, useRoute } from '../router.tsx';
import { useAuth } from '../auth/AuthProvider.tsx';
import { OrganizationSwitcher } from '../organizations/OrganizationSwitcher.tsx';

interface SiteHeaderProps {
  /** `public` shows the marketing/exploration links; `app` is the workspace bar. */
  variant?: 'public' | 'app';
  /** Optional short label describing the current workspace route. */
  context?: string;
}

export function SiteHeader({ variant = 'public', context }: SiteHeaderProps): ReactNode {
  const route = useRoute();
  const { user, signOut } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    setMenuOpen(false);
  }, [route.name]);

  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setMenuOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [menuOpen]);

  return (
    <header className={variant === 'app' ? 'app-bar' : 'site-header'}>
      <div className={variant === 'app' ? 'app-bar-inner' : 'site-header-inner'}>
        <Link to="/" className="brand">
          <span className="brand-mark" aria-hidden="true" />
          <span>PROTEUS</span>
          {variant === 'public' && <span className="brand-sub">Brand defense</span>}
        </Link>

        {variant === 'app' && context && (
          <span className="app-bar-context">{context}</span>
        )}

        <nav
          id={variant === 'app' ? 'proteus-app-nav' : undefined}
          className={
            variant === 'app'
              ? `app-bar-actions${menuOpen ? ' is-open' : ''}`
              : 'site-nav'
          }
          aria-label={variant === 'app' ? 'Workspace' : 'Primary'}
        >
          {variant === 'public' ? (
            <>
              <Link
                to="/how-it-works"
                className="site-nav-link"
                ariaCurrent={route.name === 'briefing' ? 'page' : undefined}
              >
                How It Works
              </Link>
              <Link to="/#proteus-workbench" className="site-nav-cta">
                Open scanner
              </Link>
            </>
          ) : (
            <>
              <OrganizationSwitcher />

              <Link
                to="/dashboard"
                className="app-bar-btn"
                ariaCurrent={route.name === 'dashboard' || route.name === 'scan' ? 'page' : undefined}
              >
                Dashboard
              </Link>

              <Link
                to="/history"
                className="app-bar-btn"
                ariaCurrent={route.name === 'history' ? 'page' : undefined}
              >
                History
              </Link>

              <Link
                to="/cases"
                className="app-bar-btn"
                ariaCurrent={route.name === 'cases' ? 'page' : undefined}
              >
                Cases
              </Link>

              <Link
                to="/mail-shield"
                className="app-bar-btn"
                ariaCurrent={route.name === 'mail-shield' ? 'page' : undefined}
              >
                Mail Shield
              </Link>

              <Link
                to="/monitoring"
                className="app-bar-btn"
                ariaCurrent={route.name === 'monitoring' ? 'page' : undefined}
              >
                Monitoring
              </Link>

              <Link
                to="/organizations"
                className="app-bar-btn"
                ariaCurrent={route.name === 'organizations' ? 'page' : undefined}
              >
                Organizations
              </Link>

              <Link
                to="/settings"
                className="app-bar-btn"
                ariaCurrent={route.name === 'settings' ? 'page' : undefined}
              >
                Settings
              </Link>

              <Link
                to="/how-it-works"
                className="app-bar-btn"
                ariaCurrent={route.name === 'briefing' ? 'page' : undefined}
              >
                How It Works
              </Link>

              <Link to="/#proteus-workbench" className="app-bar-btn">
                New scan
              </Link>

              {user && (
                <button
                  type="button"
                  className="app-bar-btn"
                  onClick={() => {
                    void signOut().catch(() => undefined);
                  }}
                >
                  Sign out
                </button>
              )}
            </>
          )}
        </nav>

        {variant === 'app' && (
          <button
            type="button"
            className="app-bar-menu-toggle"
            aria-label={menuOpen ? 'Close workspace menu' : 'Open workspace menu'}
            aria-expanded={menuOpen}
            aria-controls="proteus-app-nav"
            onClick={() => setMenuOpen((previous) => !previous)}
          >
            {menuOpen ? <X size={18} aria-hidden="true" /> : <Menu size={18} aria-hidden="true" />}
          </button>
        )}
      </div>
    </header>
  );
}
