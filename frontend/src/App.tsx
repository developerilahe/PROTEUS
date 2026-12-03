import { ProteusBottomRightChat } from "./ProteusBottomRightChat";
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { ErrorBoundary } from './app/ErrorBoundary.tsx';
import { AuthProvider } from './app/auth/AuthProvider.tsx';
import { OrganizationProvider } from './app/organizations/OrganizationProvider.tsx';
import { PublicLayout } from './app/layouts/PublicLayout.tsx';
import { ProtectedRoute } from './app/auth/ProtectedRoute.tsx';
import { BriefingPage } from './app/pages/BriefingPage.tsx';
import { CasesPage } from './app/pages/CasesPage.tsx';
import { DashboardRedirect } from './app/pages/DashboardRedirect.tsx';
import { HistoryPage } from './app/pages/HistoryPage.tsx';
import { MonitoringPage } from './app/pages/MonitoringPage.tsx';
import { HomePage } from './app/pages/HomePage.tsx';
import { MailShieldPage } from './app/pages/MailShieldPage.tsx';
import { LoginPage } from './app/pages/LoginPage.tsx';
import { NotFoundPage } from './app/pages/NotFoundPage.tsx';
import { OrganizationsPage } from './app/pages/OrganizationsPage.tsx';
import { RegisterPage } from './app/pages/RegisterPage.tsx';
import { ResetPasswordPage } from './app/pages/ResetPasswordPage.tsx';
import { ScanPage } from './app/pages/ScanPage.tsx';
import { SettingsPage } from './app/pages/SettingsPage.tsx';
import { ExperimentalDiscoveryPage } from './app/pages/ExperimentalDiscoveryPage.tsx';
import {
  Redirect,
  matchRoute,
  useDocumentTitle,
  useLocation,
  useScrollRestoration,
  type RouteMatch,
} from './app/router.tsx';
import { FloatingAiAssistant } from './components/FloatingAiAssistant.tsx';

/**
 * Route table. Unknown paths render the 404 page â€” they never fall back to
 * the homepage, which is what previously hid every broken link.
 *
 * `/demo` and `/dashboard` are legacy addresses kept alive as redirects:
 * `/demo` duplicated `/how-it-works`, and `/dashboard` could not survive a
 * refresh (its state was in memory only), so it now forwards to the
 * addressable workspace `/scan/{id}` when one is known.
 */
function renderRoute(match: RouteMatch): React.ReactNode {
  switch (match.name) {
    case 'home':
      return (
        <PublicLayout variant="home" showFooter={false}>
          <HomePage />
        </PublicLayout>
      );
    case 'briefing':
      // Full-screen takeover: the walkthrough owns its own chrome and 100vh
      // geometry, so it intentionally renders without the site shell.
      return <BriefingPage />;
    case 'demo':
      return <Redirect to="/how-it-works" />;
    case 'dashboard':
      return (
        <ProtectedRoute>
          <DashboardRedirect />
        </ProtectedRoute>
      );
    case 'scan':
      return (
        <ProtectedRoute>
          <ScanPage scanId={match.scanId} />
        </ProtectedRoute>
      );
    case 'login':
      return (
        <PublicLayout variant="other" showFooter={false}>
          <LoginPage />
        </PublicLayout>
      );
    case 'register':
      return (
        <PublicLayout variant="other" showFooter={false}>
          <RegisterPage />
        </PublicLayout>
      );
    case 'reset-password':
      return (
        <PublicLayout variant="other" showFooter={false}>
          <ResetPasswordPage />
        </PublicLayout>
      );
    case 'organizations':
      return (
        <ProtectedRoute>
          <PublicLayout variant="other" showFooter={false}>
            <OrganizationsPage />
          </PublicLayout>
        </ProtectedRoute>
      );
    case 'mail-shield':
      return (
        <ProtectedRoute>
          <MailShieldPage />
        </ProtectedRoute>
      );
    case 'history':
      return (
        <ProtectedRoute>
          <HistoryPage />
        </ProtectedRoute>
      );
    case 'monitoring':
      return (
        <ProtectedRoute>
          <MonitoringPage />
        </ProtectedRoute>
      );
    case 'cases':
      return (
        <ProtectedRoute>
          <CasesPage />
        </ProtectedRoute>
      );
    case 'settings':
      return (
        <ProtectedRoute>
          <SettingsPage />
        </ProtectedRoute>
      );
    case 'experimental-discovery':
      return <ProtectedRoute><ExperimentalDiscoveryPage /></ProtectedRoute>;
    case 'not-found':
      return (
        <PublicLayout variant="other">
          <NotFoundPage path={match.path} />
        </PublicLayout>
      );
  }
}

export default function App() {
  const { pathname } = useLocation();
  const match = matchRoute(pathname);

  useDocumentTitle(match);
  useScrollRestoration(pathname);

  return (
    <ErrorBoundary resetKey={pathname}>
      <AuthProvider>
        <OrganizationProvider>
          {renderRoute(match)}
          <FloatingAiAssistant route={pathname} />
          <ProteusBottomRightChat />
        </OrganizationProvider>
      </AuthProvider>
    </ErrorBoundary>
  );
}


