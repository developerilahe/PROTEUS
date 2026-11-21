/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { ProteusVoxelHero } from './components/ProteusVoxelHero.tsx';
import { ProteusBriefing3D } from './components/ProteusBriefing3D.tsx';
import {
  ProteusWorkbench,
  type ExternalBrandScanRequest,
} from './components/ProteusWorkbench.tsx';

type AppRoute = '/' | '/how-it-works' | '/demo' | '/dashboard';

function readPathname(): AppRoute {
  const path = window.location.pathname.toLowerCase();
  if (path === '/dashboard') return '/dashboard';
  if (path === '/how-it-works') return '/how-it-works';
  if (path === '/demo') return '/demo';
  return '/';
}

export default function App() {
  const [route, setRoute] = useState<AppRoute>(() => readPathname());
  const workbenchRef = useRef<HTMLDivElement | null>(null);
  const pendingScrollTargetRef = useRef<'workbench' | null>(null);
  const [brandRequest] = useState<ExternalBrandScanRequest | null>(null);

  // Sync view state when the browser Back/Forward buttons are used
  useEffect(() => {
    const onPopState = () => {
      setRoute(readPathname());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Scroll to top on sub-routes, or smoothly scroll back to the scanner on home return
  useEffect(() => {
    if (route === '/dashboard' || route === '/how-it-works' || route === '/demo') {
      window.scrollTo(0, 0);
      return;
    }
    const target = pendingScrollTargetRef.current;
    if (!target) return;
    pendingScrollTargetRef.current = null;
    window.requestAnimationFrame(() => {
      if (target === 'workbench') {
        workbenchRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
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
      window.scrollTo(0, 0);
    } else {
      window.requestAnimationFrame(() => {
        workbenchRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    }
  }, []);

  const isBriefingRoute = route === '/how-it-works' || route === '/demo';

  return (
    <main className="w-full">
      {/* Route '/': 3D Hero -> Platform Overview Band -> Domain Scanner */}
      {route === '/' ? (
        <>
          <ProteusVoxelHero onOpenHowItWorks={() => navigateTo('/how-it-works')} />

          {/* Platform Overview Band: Flex column with standalone large title above paragraph */}
          <section className="proteus-intro-band" aria-label="About Proteus">
            <div className="proteus-intro-band-inner">
              <h2 className="proteus-intro-title">Proteus</h2>
              <div className="proteus-intro-rule" aria-hidden="true" />
              <p className="proteus-intro-statement">
                A smart cybersecurity platform that protects your brand by detecting fake websites,
                identifying online impersonation, and spotting potential phishing threats before
                they put your business and customers at risk.
              </p>
            </div>
          </section>
        </>
      ) : isBriefingRoute ? (
        /* Routes '/how-it-works' & '/demo': Full-screen 3D pipeline walkthrough */
        <ProteusBriefing3D onBackHome={() => navigateTo('/')} />
      ) : null}

      {/* Scanner Launch View on '/' or Full-Screen Dashboard on '/dashboard' */}
      {!isBriefingRoute && (
        <div ref={workbenchRef}>
          <ProteusWorkbench
            onScanStart={navigateToDashboard}
            onExitDashboard={() => navigateHome('workbench')}
            onBackTo3D={() => navigateTo('/how-it-works')}
            externalBrandRequest={brandRequest}
          />
        </div>
      )}
    </main>
  );
}
