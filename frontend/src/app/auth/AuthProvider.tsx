/**
 * Authentication state for the public shell (CP2).
 *
 * `me` is the single source of truth: the provider asks the API once on load,
 * and any endpoint returning 401 clears the local user so expired sessions stop
 * rendering authenticated chrome.
 */

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  AuthApiError,
  acceptInvitation,
  fetchMe,
  login as loginRequest,
  logout as logoutRequest,
  type AuthResponse,
  type AuthUser,
  type InvitationAcceptInput,
} from '../../api/auth.ts';
import { clearAllScanState } from '../scanContext.ts';
import {
  resetUnauthorizedCoalescing,
  subscribeUnauthorized,
} from './sessionEvents.ts';

type AuthStatus = 'loading' | 'ready' | 'expired';

interface AuthContextValue {
  user: AuthUser | null;
  status: AuthStatus;
  signIn: (email: string, password: string) => Promise<void>;
  acceptInvite: (input: InvitationAcceptInput) => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }): ReactNode {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [status, setStatus] = useState<AuthStatus>('loading');

  useEffect(() => {
    let active = true;
    fetchMe()
      .then((result) => {
        if (active) setUser(result?.user ?? null);
      })
      .catch(() => {
        // Unreachable backend or database: treat the shell as signed out.
        if (active) setUser(null);
      })
      .finally(() => {
        if (active) setStatus('ready');
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(
    () =>
      subscribeUnauthorized(() => {
        // A protected request returned 401: the session is gone. Clear every
        // organization-scoped convenience value so no private data flashes.
        clearAllScanState();
        setUser(null);
        setStatus('expired');
      }),
    []
  );

  const apply = useCallback((result: AuthResponse) => {
    resetUnauthorizedCoalescing();
    setUser(result.user);
    setStatus('ready');
  }, []);

  const signIn = useCallback(
    async (email: string, password: string) => {
      apply(await loginRequest(email, password));
    },
    [apply]
  );

  const acceptInvite = useCallback(
    async (input: InvitationAcceptInput) => {
      apply(await acceptInvitation(input));
    },
    [apply]
  );

  const signOut = useCallback(async () => {
    try {
      await logoutRequest();
    } catch (error) {
      // An already-expired session still signs the user out locally.
      if (!(error instanceof AuthApiError && error.status === 401)) throw error;
    }
    clearAllScanState();
    setUser(null);
  }, []);

  const value = useMemo(
    () => ({ user, status, signIn, acceptInvite, signOut }),
    [user, status, signIn, acceptInvite, signOut]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used inside AuthProvider');
  return context;
}
