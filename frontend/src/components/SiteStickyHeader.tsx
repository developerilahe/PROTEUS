/**
 * Persistent public header for the marketing and walkthrough surface.
 *
 * Adapted from the newer landing design. The account slot reflects the first
 * party session from `AuthProvider`; it never renders a profile menu for a
 * signed-out visitor.
 */

import type { ReactNode } from 'react';
import { Link } from '../app/router.tsx';
import { useAuth } from '../app/auth/AuthProvider.tsx';
import { OrganizationSwitcher } from '../app/organizations/OrganizationSwitcher.tsx';

export type PublicHeaderRoute = 'home' | 'briefing' | 'other';

function AccountControls(): ReactNode {
  const { user, status, signOut } = useAuth();
  if (status === 'loading') return null;

  if (!user) {
    return (
      <Link to="/login" className="voxel-how-link auth-header-link">
        Sign in
      </Link>
    );
  }

  return (
    <div className="auth-account">
      <Link to="/organizations" className="voxel-how-link auth-header-link">
        Organizations
      </Link>
      <span className="auth-account-email" title={user.email}>
        {user.email}
      </span>
      <button
        type="button"
        className="auth-signout"
        onClick={() => {
          void signOut().catch(() => undefined);
        }}
      >
        Sign out
      </button>
    </div>
  );
}

interface SiteStickyHeaderProps {
  route: PublicHeaderRoute;
  onNavigateHome: () => void;
  onNavigateHowItWorks: () => void;
  onScrollToScanner: () => void;
}

export function SiteStickyHeader({
  route,
  onNavigateHome,
  onNavigateHowItWorks,
  onScrollToScanner,
}: SiteStickyHeaderProps) {
  const isBriefing = route === 'briefing';

  return (
    <header className="proteus-site-header" role="banner">
      <div className="proteus-site-header-inner">
        <a
          href="/"
          className="voxel-wordmark"
          onClick={(e) => {
            e.preventDefault();
            onNavigateHome();
          }}
          title="PROTEUS Home"
        >
          PROTEUS
        </a>

        <nav className="voxel-nav-links" aria-label="Primary navigation">
          {route === 'home' && (
            <>
              <a href="#demo-dashboard" className="voxel-how-link">
                Demo
              </a>
              <a href="#overview" className="voxel-how-link">
                Overview
              </a>
              <a href="#capabilities" className="voxel-how-link">
                Capabilities
              </a>
              <a href="#pricing" className="voxel-how-link">
                Packaging
              </a>
              <a
                href="/how-it-works"
                className="voxel-how-link"
                onClick={(e) => {
                  e.preventDefault();
                  onNavigateHowItWorks();
                }}
              >
                How It Works
              </a>
            </>
          )}

          {isBriefing && (
            <>
              <a
                href="/"
                className="voxel-how-link"
                onClick={(e) => {
                  e.preventDefault();
                  onNavigateHome();
                }}
              >
                Home
              </a>
              <a href="#proteus-briefing" className="voxel-how-link">
                3D Walkthrough
              </a>
              <a href="#about-us" className="voxel-how-link">
                About Us
              </a>
            </>
          )}

          {route === 'other' && (
            <a
              href="/"
              className="voxel-how-link"
              onClick={(e) => {
                e.preventDefault();
                onNavigateHome();
              }}
            >
              Home
            </a>
          )}
        </nav>

        <div className="voxel-topbar-actions">
          <OrganizationSwitcher />
          <button
            type="button"
            className="voxel-cta-btn"
            onClick={onScrollToScanner}
          >
            Scan Domain
          </button>
          <AccountControls />
        </div>
      </div>
    </header>
  );
}
