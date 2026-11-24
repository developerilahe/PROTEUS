import { useEffect, useState, type CSSProperties, type ReactNode } from 'react';
import { Menu, X } from 'lucide-react';
import { Link } from '../app/router.tsx';
import { useAuth } from '../app/auth/AuthProvider.tsx';
import { OrganizationSwitcher } from '../app/organizations/OrganizationSwitcher.tsx';

export type PublicHeaderRoute = 'home' | 'briefing' | 'other';

function AccountControls({ onAction }: { onAction?: () => void }): ReactNode {
  const { user, status, signOut } = useAuth();
  if (status === 'loading') return null;

  if (!user) {
    return (
      <Link
        to="/login"
        className="voxel-how-link auth-header-link"
        onNavigate={onAction}
      >
        Sign in
      </Link>
    );
  }

  return (
    <div className="auth-account">
      <Link
        to="/organizations"
        className="voxel-how-link auth-header-link"
        onNavigate={onAction}
      >
        Organizations
      </Link>
      <span className="auth-account-email" title={user.email}>
        {user.email}
      </span>
      <button
        type="button"
        className="auth-signout"
        onClick={() => {
          onAction?.();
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

const navDelay = (idx: number): CSSProperties =>
  ({ '--nav-idx': idx } as CSSProperties);

export function SiteStickyHeader({
  route,
  onNavigateHome,
  onNavigateHowItWorks,
  onScrollToScanner,
}: SiteStickyHeaderProps) {
  const isHome = route === 'home';
  const isBriefing = route === 'briefing';
  const [menuOpen, setMenuOpen] = useState(false);
  const [settled, setSettled] = useState<boolean>(() => !isHome);

  useEffect(() => {
    setMenuOpen(false);
  }, [route]);

  useEffect(() => {
    if (!isHome) {
      setSettled(true);
      return;
    }

    let rafId = 0;
    const evaluateDock = () => {
      rafId = 0;
      const specimenEl = document.getElementById('demo-dashboard');
      if (specimenEl) {
        const rect = specimenEl.getBoundingClientRect();
        // Settle cleanly as the second section rises into the upper half of the viewport
        setSettled(rect.top <= window.innerHeight * 0.58);
      } else {
        setSettled(window.scrollY > window.innerHeight * 0.42);
      }
    };

    const scheduleCheck = () => {
      if (rafId) return;
      rafId = window.requestAnimationFrame(evaluateDock);
    };

    evaluateDock();
    window.addEventListener('scroll', scheduleCheck, { passive: true });
    window.addEventListener('resize', scheduleCheck, { passive: true });

    const heroEl = document.getElementById('proteus-intro');
    let observer: IntersectionObserver | null = null;
    if (heroEl && typeof IntersectionObserver !== 'undefined') {
      observer = new IntersectionObserver(scheduleCheck, {
        threshold: [0, 0.25, 0.5, 0.75, 1],
      });
      observer.observe(heroEl);
    }

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.removeEventListener('scroll', scheduleCheck);
      window.removeEventListener('resize', scheduleCheck);
      observer?.disconnect();
    };
  }, [isHome]);

  useEffect(() => {
    if (!menuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [menuOpen]);

  const closeMenu = () => setMenuOpen(false);

  const renderLinks = (isMobile: boolean) => {
    const linkClass = isMobile ? 'voxel-mobile-link' : 'voxel-how-link';
    if (route === 'home') {
      return (
        <>
          <a
            href="#demo-dashboard"
            className={linkClass}
            style={!isMobile ? navDelay(0) : undefined}
            onClick={closeMenu}
          >
            Specimen
          </a>
          <a
            href="#proteus-workbench"
            className={linkClass}
            style={!isMobile ? navDelay(1) : undefined}
            onClick={closeMenu}
          >
            Scanner
          </a>
          <a
            href="#overview"
            className={linkClass}
            style={!isMobile ? navDelay(2) : undefined}
            onClick={closeMenu}
          >
            Architecture
          </a>
          <a
            href="#capabilities"
            className={linkClass}
            style={!isMobile ? navDelay(3) : undefined}
            onClick={closeMenu}
          >
            Capabilities
          </a>
          <a
            href="#pricing"
            className={linkClass}
            style={!isMobile ? navDelay(4) : undefined}
            onClick={closeMenu}
          >
            Editions
          </a>
          <a
            href="/how-it-works"
            className={linkClass}
            style={!isMobile ? navDelay(5) : undefined}
            onClick={(e) => {
              e.preventDefault();
              closeMenu();
              onNavigateHowItWorks();
            }}
          >
            How It Works
          </a>
        </>
      );
    }

    if (isBriefing) {
      return (
        <>
          <a
            href="/"
            className={linkClass}
            onClick={(e) => {
              e.preventDefault();
              closeMenu();
              onNavigateHome();
            }}
          >
            Home
          </a>
          <a href="#proteus-briefing" className={linkClass} onClick={closeMenu}>
            3D Walkthrough
          </a>
          <a href="#about-us" className={linkClass} onClick={closeMenu}>
            About Us
          </a>
        </>
      );
    }

    return (
      <a
        href="/"
        className={linkClass}
        onClick={(e) => {
          e.preventDefault();
          closeMenu();
          onNavigateHome();
        }}
      >
        Home
      </a>
    );
  };

  const headerClass = [
    'proteus-site-header',
    isHome ? 'is-home' : 'is-docked',
    settled || menuOpen ? 'is-settled' : 'is-floating',
  ].join(' ');

  return (
    <header className={headerClass} role="banner">
      <div className="proteus-site-header-inner">
        <a
          href="/"
          className="voxel-wordmark"
          onClick={(e) => {
            e.preventDefault();
            closeMenu();
            onNavigateHome();
          }}
          title="PROTEUS Home"
        >
          PROTEUS
        </a>

        <nav className="voxel-nav-links" aria-label="Primary navigation">
          {renderLinks(false)}
        </nav>

        <div className="voxel-topbar-actions">
          <OrganizationSwitcher />
          <button
            type="button"
            className="voxel-cta-btn"
            style={navDelay(6)}
            onClick={() => {
              closeMenu();
              onScrollToScanner();
            }}
          >
            Run Scan
          </button>
          <div className="voxel-desktop-account" style={navDelay(7)}>
            <AccountControls />
          </div>
          <button
            type="button"
            className="voxel-menu-toggle"
            aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((prev) => !prev)}
          >
            {menuOpen ? <X size={18} aria-hidden="true" /> : <Menu size={18} aria-hidden="true" />}
          </button>
        </div>
      </div>

      {menuOpen && (
        <div className="voxel-mobile-drawer">
          <nav className="voxel-mobile-nav" aria-label="Mobile navigation">
            {renderLinks(true)}
          </nav>
          <div className="voxel-mobile-account">
            <AccountControls onAction={closeMenu} />
          </div>
        </div>
      )}
    </header>
  );
}
