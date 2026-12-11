/**
 * Authentication-aware route gate (CP6.1).
 *
 * While the session is loading, nothing private is rendered. Once resolved,
 * unauthenticated visitors are sent to login with their intended destination
 * preserved; the destination is validated before it is ever used.
 */
import type { ReactNode } from 'react';

import { Redirect, useLocation } from '../router.tsx';
import { loginTarget, safeReturnPath } from '../scanViewState.ts';
import { useAuth } from './AuthProvider.tsx';
import { LoadingSkeleton } from '../ui/states.tsx';

export function ProtectedRoute({ children }: { children: ReactNode }): ReactNode {
  const { user, status } = useAuth();
  const { pathname, search } = useLocation();

  if (status === 'loading') {
    return (
      <div className="auth-loading" role="status" aria-live="polite">
        <LoadingSkeleton label="Checking session…" lines={4} />
      </div>
    );
  }

  if (!user) {
    const destination = safeReturnPath(`${pathname}${search}`) ?? '/';
    return <Redirect to={loginTarget(destination)} />;
  }

  return <>{children}</>;
}
