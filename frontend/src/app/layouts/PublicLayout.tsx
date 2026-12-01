/**
 * Public application layout: skip link, persistent site header, main landmark
 * and (optionally) a footer.
 *
 * The header is the newer sticky marketing navigation. It is deliberately
 * split from `AppLayout`'s workspace bar so authenticated chrome can evolve
 * separately in Stage 2. No account controls are rendered because
 * authentication does not exist in the backend yet.
 */

import type { ReactNode } from 'react';
import { SiteStickyHeader, type PublicHeaderRoute } from '../../components/SiteStickyHeader.tsx';
import { Link, navigate } from '../router.tsx';

function SkipLink(): ReactNode {
  return (
    <a className="skip-link" href="#main">
      Skip to main content
    </a>
  );
}

function scrollToScanner(): void {
  document
    .getElementById('proteus-workbench')
    ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  window.setTimeout(() => {
    const input = document.getElementById('brand-input') as HTMLInputElement | null;
    input?.focus();
  }, 350);
}

/** From any public route: go home if needed, then surface the scanner. */
function goToScanner(): void {
  if (window.location.pathname === '/') {
    scrollToScanner();
    return;
  }
  navigate('/');
  window.setTimeout(scrollToScanner, 200);
}

function SiteFooter(): ReactNode {
  return (
    <footer className="site-footer">
      <div className="site-footer-inner">
        <p className="site-footer-note">
          PROTEUS generates lookalike-domain candidates and scores them. Results
          are labelled by evidence source — live observation, offline fixture, or
          display-only heuristic — and are never presented as equivalent. Modeled
          impact figures are estimates, not verified losses.
        </p>
        <nav className="site-footer-links" aria-label="Footer">
          <Link to="/">Scanner</Link>
          <Link to="/how-it-works">How It Works</Link>
        </nav>
      </div>
    </footer>
  );
}

interface PublicLayoutProps {
  children: ReactNode;
  variant?: PublicHeaderRoute;
  showFooter?: boolean;
}

export function PublicLayout({
  children,
  variant = 'other',
  showFooter = true,
}: PublicLayoutProps): ReactNode {
  return (
    <>
      <SkipLink />
      <SiteStickyHeader
        route={variant}
        onNavigateHome={() => navigate('/')}
        onNavigateHowItWorks={() => navigate('/how-it-works')}
        onScrollToScanner={goToScanner}
      />
      <main id="main" className="layout-main" tabIndex={-1}>
        {children}
      </main>
      {showFooter && <SiteFooter />}
    </>
  );
}
