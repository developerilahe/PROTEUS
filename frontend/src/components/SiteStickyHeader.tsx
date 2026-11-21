import { UserProfileButton } from './UserProfileControl.tsx';

export type StickyHeaderRoute = '/' | '/how-it-works' | '/demo' | '/signin' | '/dashboard';

interface SiteStickyHeaderProps {
  route: StickyHeaderRoute;
  onNavigateHome: (scrollTarget?: 'workbench') => void;
  onNavigateRoute: (nextRoute: StickyHeaderRoute) => void;
  onScrollToScanner: () => void;
}

export function SiteStickyHeader({
  route,
  onNavigateHome,
  onNavigateRoute,
  onScrollToScanner,
}: SiteStickyHeaderProps) {
  const isBriefing = route === '/how-it-works' || route === '/demo';
  const isSignIn = route === '/signin';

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
          {route === '/' && (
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
                Pricing
              </a>
              <a
                href="/how-it-works"
                className="voxel-how-link"
                onClick={(e) => {
                  e.preventDefault();
                  onNavigateRoute('/how-it-works');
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

          {isSignIn && (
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
          {!isSignIn && (
            <button
              type="button"
              className="voxel-cta-btn"
              onClick={() => {
                if (route === '/') {
                  onScrollToScanner();
                } else {
                  onNavigateHome('workbench');
                }
              }}
            >
              Scan Domain
            </button>
          )}
          <UserProfileButton />
        </div>
      </div>
    </header>
  );
}
