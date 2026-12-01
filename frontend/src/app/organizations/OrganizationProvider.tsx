/**
 * Organization selection and list state (CP3).
 *
 * The active organization is selection context only; the server re-authorizes
 * every request. Selection is persisted locally for convenience, never as an
 * authorization decision, and is cleared on sign-out.
 */

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  fetchOrganizations,
  type Organization,
} from '../../api/organizations.ts';
import { pickActiveOrganization } from '../../lib/organization.ts';
import { useAuth } from '../auth/AuthProvider.tsx';

const STORAGE_KEY = 'proteus.activeOrganizationId';

type OrganizationStatus = 'idle' | 'loading' | 'ready' | 'error';

interface OrganizationContextValue {
  organizations: Organization[];
  activeOrganization: Organization | null;
  status: OrganizationStatus;
  error: string | null;
  refresh: () => Promise<void>;
  switchOrganization: (organizationId: string) => void;
}

const OrganizationContext = createContext<OrganizationContextValue | null>(null);

function readStoredId(): string | null {
  try {
    return window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function writeStoredId(id: string | null): void {
  try {
    if (id) window.localStorage.setItem(STORAGE_KEY, id);
    else window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Storage can be unavailable; the selection simply does not persist.
  }
}

export function OrganizationProvider({
  children,
}: {
  children: ReactNode;
}): ReactNode {
  const { user, status: authStatus } = useAuth();
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [status, setStatus] = useState<OrganizationStatus>('idle');
  const [error, setError] = useState<string | null>(null);
  const requestId = useRef(0);

  const load = useCallback(async () => {
    const current = ++requestId.current;
    setStatus('loading');
    setError(null);
    try {
      const list = await fetchOrganizations();
      if (current !== requestId.current) return;
      setOrganizations(list);
      setActiveId((previous) => {
        const next = pickActiveOrganization(list, previous ?? readStoredId());
        writeStoredId(next?.id ?? null);
        return next?.id ?? null;
      });
      setStatus('ready');
    } catch (caught) {
      if (current !== requestId.current) return;
      setOrganizations([]);
      setActiveId(null);
      setError('Could not load organizations.');
      setStatus('error');
      void caught;
    }
  }, []);

  useEffect(() => {
    if (authStatus === 'loading') return;
    if (!user) {
      requestId.current += 1;
      setOrganizations([]);
      setActiveId(null);
      setStatus('idle');
      setError(null);
      writeStoredId(null);
      return;
    }
    void load();
  }, [authStatus, user, load]);

  const switchOrganization = useCallback((organizationId: string) => {
    // Selection context only; the server still authorizes every request.
    setActiveId(organizationId);
    writeStoredId(organizationId);
  }, []);

  const activeOrganization =
    organizations.find((org) => org.id === activeId) ?? null;

  const value = useMemo(
    () => ({
      organizations,
      activeOrganization,
      status,
      error,
      refresh: load,
      switchOrganization,
    }),
    [organizations, activeOrganization, status, error, load, switchOrganization]
  );

  return (
    <OrganizationContext.Provider value={value}>
      {children}
    </OrganizationContext.Provider>
  );
}

export function useOrganizations(): OrganizationContextValue {
  const context = useContext(OrganizationContext);
  if (!context) {
    throw new Error('useOrganizations must be used inside OrganizationProvider');
  }
  return context;
}
