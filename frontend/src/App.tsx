/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { DemoDashboardPreview } from './components/DemoDashboardPreview.tsx';
import { FloatingAiAssistant } from './components/FloatingAiAssistant.tsx';
import { ProteusAboutUs } from './components/ProteusAboutUs.tsx';
import { ProteusBriefing3D } from './components/ProteusBriefing3D.tsx';
import { ProteusLandingSections } from './components/ProteusLandingSections.tsx';
import { ProteusVoxelHero } from './components/ProteusVoxelHero.tsx';
import {
  ProteusWorkbench,
  type ExternalBrandScanRequest,
} from './components/ProteusWorkbench.tsx';
import { SignInPage } from './components/SignInPage.tsx';
import { SiteStickyHeader, type StickyHeaderRoute } from './components/SiteStickyHeader.tsx';
import { UserProfileModal } from './components/UserProfileControl.tsx';
import { AccountProvider, useAccount } from './lib/account-context.tsx';
import { AuthProvider, useAuth } from './lib/auth-context.tsx';

type AppRoute = StickyHeaderRoute;

function readPathname(): AppRoute {
  const path = window.location.pathname.toLowerCase();
  if (path === '/dashboard') return '/dashboard';
  if (path === '/signin') return '/signin';
  if (path === '/how-it-works') return '/how-it-works';
  if (path === '/demo') return '/demo';
  return '/';
}

interface AppContentProps {
  route: AppRoute;
  navigateTo: (nextRoute: AppRoute) => void;
  navigateHome: (scrollTarget?: 'workbench') => void;
  scrollToScanner: () => void;
  workbenchRef: React.RefObject<HTMLDivElement | null>;
  brandRequest: ExternalBrandScanRequest | null;
}

function AppContent({
  route,
  navigateTo,
  navigateHome,
  scrollToScanner,
  workbenchRef,
  brandRequest,
}: AppContentProps) {
  const { user, loading: authLoading, guestSession } = useAuth();
  const { pendingDomainScan, queueDomainScan } = useAccount();

  useEffect(() => {
    if (route === '/signin' && !authLoading && user) {
      navigateTo('/dashboard');
    }
  }, [route, authLoading, user, navigateTo]);

  const handleRequestDomainScan = useCallback(
    (domain: string) => {
      queueDomainScan(domain);
      if (user || guestSession) {
        navigateTo('/dashboard');
      } else {
        navigateTo('/signin');
      }
    },
    [queueDomainScan, user, guestSession, navigateTo]
  );

  const isBriefingRoute = route === '/how-it-works' || route === '/demo';
  const showSiteHeader = route !== '/dashboard';

  return (
    <>
      {showSiteHeader && (
        <SiteStickyHeader
          route={route}
          onNavigateHome={navigateHome}
          onNavigateRoute={navigateTo}
          onScrollToScanner={scrollToScanner}
        />
      )}

      <main className="w-full">
        {route === '/' && (
          <>
            <ProteusVoxelHero
              onOpenHowItWorks={() => navigateTo('/how-it-works')}
              onScrollToScanner={scrollToScanner}
            />
            <DemoDashboardPreview onJumpToScanner={scrollToScanner} />
            <div ref={workbenchRef}>
              <ProteusWorkbench
                mode="launch"
                onRequestDomainScan={handleRequestDomainScan}
                onBackTo3D={() => navigateTo('/how-it-works')}
                externalBrandRequest={brandRequest}
              />
            </div>
            <ProteusLandingSections
              onSelectScanner={scrollToScanner}
              onOpenHowItWorks={() => navigateTo('/how-it-works')}
            />
          </>
        )}

        {isBriefingRoute && (
          <>
            <ProteusBriefing3D />
            <ProteusAboutUs
              onStartScan={() => navigateHome('workbench')}
              onBackTop={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
              onBackHome={() => navigateTo('/')}
            />
          </>
        )}

        {route === '/signin' && (
          <SignInPage
            pendingDomain={pendingDomainScan}
            onSuccess={() => navigateTo('/dashboard')}
            onBackHome={() => navigateTo('/')}
          />
        )}

        {route === '/dashboard' &&
          (authLoading ? (
            <div
              className="signin-page"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#a9b2c1',
                fontFamily: "'Poppins', 'Inter', sans-serif",
                fontSize: '14px',
              }}
            >
              Loading workspace…
            </div>
          ) : user || guestSession ? (
            <ProteusWorkbench
              mode="dashboard"
              onExitDashboard={() => navigateHome('workbench')}
              onBackTo3D={() => navigateTo('/how-it-works')}
              onNavigateHome={() => navigateHome()}
              onOpenSignIn={() => navigateTo('/signin')}
              externalBrandRequest={brandRequest}
            />
          ) : (
            <SignInPage
              pendingDomain={pendingDomainScan}
              onSuccess={() => navigateTo('/dashboard')}
              onBackHome={() => navigateTo('/')}
              showHeader
            />
          ))}
      </main>
      <FloatingAiAssistant route={route} />
      <UserProfileModal />
    </>
  );
}

export default function App() {
  const [route, setRoute] = useState<AppRoute>(() => readPathname());
  const workbenchRef = useRef<HTMLDivElement | null>(null);
  const pendingScrollTargetRef = useRef<'workbench' | null>(null);
  const [brandRequest] = useState<ExternalBrandScanRequest | null>(null);

  useEffect(() => {
    const onPopState = () => {
      setRoute(readPathname());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (route === '/dashboard' || route === '/signin' || route === '/how-it-works' || route === '/demo') {
      window.scrollTo(0, 0);
      return;
    }
    const target = pendingScrollTargetRef.current;
    if (!target) return;
    pendingScrollTargetRef.current = null;
    window.requestAnimationFrame(() => {
      if (target === 'workbench') {
        workbenchRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
    });
  }, [route]);

  const navigateTo = useCallback((nextRoute: AppRoute) => {
    if (window.location.pathname !== nextRoute) {
      window.history.pushState({}, '', nextRoute);
    }
    setRoute(nextRoute);
    window.scrollTo(0, 0);
  }, []);

  const navigateToDashboard = useCallback(() => {
    navigateTo('/dashboard');
  }, [navigateTo]);

  const navigateHome = useCallback((scrollTarget?: 'workbench') => {
    if (scrollTarget) {
      pendingScrollTargetRef.current = scrollTarget;
    }
    if (window.location.pathname !== '/') {
      window.history.pushState({}, '', '/');
    }
    setRoute('/');
    if (!scrollTarget) {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else {
      window.requestAnimationFrame(() => {
        workbenchRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      });
    }
  }, []);

  const scrollToScanner = useCallback(() => {
    workbenchRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    window.setTimeout(() => {
      const input = document.getElementById('brand-input') as HTMLInputElement | null;
      input?.focus();
    }, 350);
  }, []);

  return (
    <AuthProvider>
      <AccountProvider onNavigateToDashboard={navigateToDashboard}>
        <AppContent
          route={route}
          navigateTo={navigateTo}
          navigateHome={navigateHome}
          scrollToScanner={scrollToScanner}
          workbenchRef={workbenchRef}
          brandRequest={brandRequest}
        />
      </AccountProvider>
    </AuthProvider>
  );
}
