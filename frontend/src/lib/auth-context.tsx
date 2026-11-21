import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';
import {
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import { auth, googleAuthProvider } from './firebase.ts';

const GUEST_SESSION_KEY = 'proteus_guest_session';

function readGuestSession(): boolean {
  try {
    return window.sessionStorage.getItem(GUEST_SESSION_KEY) === '1';
  } catch {
    return false;
  }
}

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  authError: string | null;
  authDomainError: boolean;
  guestSession: boolean;
  signInWithGoogle: () => Promise<User | null>;
  signOutUser: () => Promise<void>;
  continueAsGuest: () => void;
  exitGuestMode: () => void;
  getIdToken: () => Promise<string | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authDomainError, setAuthDomainError] = useState<boolean>(false);
  const [guestSession, setGuestSession] = useState<boolean>(() => readGuestSession());

  const exitGuestMode = useCallback(() => {
    setGuestSession(false);
    try {
      window.sessionStorage.removeItem(GUEST_SESSION_KEY);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const continueAsGuest = useCallback(() => {
    setAuthError(null);
    setAuthDomainError(false);
    setGuestSession(true);
    try {
      window.sessionStorage.setItem(GUEST_SESSION_KEY, '1');
    } catch {
      // Ignore storage errors
    }
  }, []);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (nextUser) => {
      setUser(nextUser);
      setLoading(false);
      if (nextUser) {
        setAuthError(null);
        setAuthDomainError(false);
        setGuestSession(false);
        try {
          window.sessionStorage.removeItem(GUEST_SESSION_KEY);
        } catch {
          // Ignore storage errors
        }
        try {
          const token = await nextUser.getIdToken();
          await fetch('/api/auth/sync', {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${token}`,
            },
          });
        } catch {
          // Non-fatal sync failure; auth state remains valid
        }
      }
    });
    return () => unsubscribe();
  }, []);

  const signInWithGoogle = useCallback(async (): Promise<User | null> => {
    setAuthError(null);
    setAuthDomainError(false);
    try {
      const credential = await signInWithPopup(auth, googleAuthProvider);
      return credential.user;
    } catch (err) {
      const errCode =
        typeof (err as { code?: unknown })?.code === 'string'
          ? (err as { code: string }).code
          : '';
      const rawMessage =
        err instanceof Error ? err.message : 'Unable to complete sign-in.';
      const isUnauthorizedDomain =
        errCode === 'auth/unauthorized-domain' ||
        /unauthorized-domain/i.test(rawMessage);
      setAuthDomainError(isUnauthorizedDomain);
      if (isUnauthorizedDomain) {
        const host =
          typeof window !== 'undefined' && window.location.hostname
            ? window.location.hostname
            : 'this domain';
        setAuthError(
          `Firebase rejected Google Sign-In because "${host}" is not listed under Authentication -> Settings -> Authorized domains for this project. Add "${host}" in Firebase Console, or click "Continue without signing in" below to launch your scan immediately.`
        );
      } else {
        setAuthError(rawMessage);
      }
      return null;
    }
  }, []);

  const signOutUser = useCallback(async () => {
    setAuthError(null);
    setAuthDomainError(false);
    exitGuestMode();
    try {
      await signOut(auth);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unable to sign out.';
      setAuthError(message);
    }
  }, [exitGuestMode]);

  const getIdToken = useCallback(async (): Promise<string | null> => {
    const current = auth.currentUser;
    if (!current) return null;
    try {
      return await current.getIdToken();
    } catch {
      return null;
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        authError,
        authDomainError,
        guestSession,
        signInWithGoogle,
        signOutUser,
        continueAsGuest,
        exitGuestMode,
        getIdToken,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return ctx;
}
