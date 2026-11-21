import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';
import type { SavedScanSummaryDto, UserPreferencesDto } from '../types/proteus-api.ts';
import { useAuth } from './auth-context.tsx';

export type ProfileModalTab = 'preferences' | 'scans';

const DEFAULT_PREFERENCES: UserPreferencesDto = {
  live_lookup_enabled: true,
  inspect_websites_enabled: false,
  auto_drift_check: false,
  default_takedown_channel: 'Domain Registrar',
  allowlist_csv: '',
  updated_at: null,
};

export function parseAllowlistCsv(csv: string): string[] {
  return csv
    .split(/[\n,;]+/)
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
}

interface PendingScanLoad {
  scanId: string;
  nonce: number;
}

const PENDING_SCAN_DOMAIN_KEY = 'proteus_pending_scan_domain';

interface AccountContextValue {
  preferences: UserPreferencesDto;
  prefsLoaded: boolean;
  savingPrefs: boolean;
  savePreferences: (
    next: Omit<UserPreferencesDto, 'updated_at'>
  ) => Promise<{ ok: boolean; error?: string }>;
  savedScans: SavedScanSummaryDto[];
  refreshSavedScans: () => Promise<void>;
  deleteSavedScan: (scanId: string) => Promise<void>;
  profileOpen: boolean;
  setProfileOpen: (open: boolean) => void;
  profileTab: ProfileModalTab;
  setProfileTab: (tab: ProfileModalTab) => void;
  openProfileModal: (tab?: ProfileModalTab) => void;
  pendingScanLoad: PendingScanLoad | null;
  triggerLoadSavedScan: (scanId: string) => void;
  clearPendingScanLoad: () => void;
  pendingDomainScan: string | null;
  queueDomainScan: (domain: string) => void;
  clearPendingDomainScan: () => void;
}

const AccountContext = createContext<AccountContextValue | null>(null);

export function AccountProvider({
  children,
  onNavigateToDashboard,
}: {
  children: ReactNode;
  onNavigateToDashboard?: () => void;
}) {
  const { user, getIdToken } = useAuth();
  const [preferences, setPreferences] = useState<UserPreferencesDto>(DEFAULT_PREFERENCES);
  const [prefsLoaded, setPrefsLoaded] = useState<boolean>(false);
  const [savingPrefs, setSavingPrefs] = useState<boolean>(false);
  const [savedScans, setSavedScans] = useState<SavedScanSummaryDto[]>([]);
  const [profileOpen, setProfileOpen] = useState<boolean>(false);
  const [profileTab, setProfileTab] = useState<ProfileModalTab>('preferences');
  const [pendingScanLoad, setPendingScanLoad] = useState<PendingScanLoad | null>(null);
  const [pendingDomainScan, setPendingDomainScan] = useState<string | null>(() => {
    try {
      return window.sessionStorage.getItem(PENDING_SCAN_DOMAIN_KEY) || null;
    } catch {
      return null;
    }
  });

  const refreshSavedScans = useCallback(async () => {
    const token = await getIdToken();
    if (!token) {
      setSavedScans([]);
      return;
    }
    try {
      const res = await fetch('/api/history/scans', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) return;
      const data = (await res.json()) as { scans?: SavedScanSummaryDto[] };
      if (Array.isArray(data.scans)) {
        setSavedScans(data.scans);
      }
    } catch {
      // Ignore transient history failures
    }
  }, [getIdToken]);

  const refreshPreferences = useCallback(async () => {
    const token = await getIdToken();
    if (!token) {
      setPreferences(DEFAULT_PREFERENCES);
      setPrefsLoaded(false);
      return;
    }
    try {
      const res = await fetch('/api/preferences', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        setPrefsLoaded(true);
        return;
      }
      const data = (await res.json()) as Partial<UserPreferencesDto>;
      setPreferences({
        live_lookup_enabled:
          typeof data.live_lookup_enabled === 'boolean'
            ? data.live_lookup_enabled
            : true,
        inspect_websites_enabled:
          typeof data.inspect_websites_enabled === 'boolean'
            ? data.inspect_websites_enabled
            : false,
        auto_drift_check:
          typeof data.auto_drift_check === 'boolean' ? data.auto_drift_check : false,
        default_takedown_channel:
          typeof data.default_takedown_channel === 'string' &&
          data.default_takedown_channel.trim()
            ? data.default_takedown_channel
            : 'Domain Registrar',
        allowlist_csv: typeof data.allowlist_csv === 'string' ? data.allowlist_csv : '',
        updated_at: data.updated_at ?? null,
      });
      setPrefsLoaded(true);
    } catch {
      setPrefsLoaded(true);
    }
  }, [getIdToken]);

  useEffect(() => {
    if (user) {
      void refreshPreferences();
      void refreshSavedScans();
    } else {
      setPreferences(DEFAULT_PREFERENCES);
      setPrefsLoaded(false);
      setSavedScans([]);
      setProfileOpen(false);
    }
  }, [user, refreshPreferences, refreshSavedScans]);

  const savePreferences = useCallback(
    async (
      next: Omit<UserPreferencesDto, 'updated_at'>
    ): Promise<{ ok: boolean; error?: string }> => {
      const token = await getIdToken();
      if (!token) {
        return { ok: false, error: 'Sign in required to save preferences.' };
      }
      setSavingPrefs(true);
      try {
        const res = await fetch('/api/preferences', {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify(next),
        });
        if (!res.ok) {
          const text = await res.text();
          return { ok: false, error: `Failed to save preferences (${res.status}): ${text.slice(0, 120)}` };
        }
        const saved = (await res.json()) as UserPreferencesDto;
        setPreferences(saved);
        return { ok: true };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : 'Unable to save preferences.',
        };
      } finally {
        setSavingPrefs(false);
      }
    },
    [getIdToken]
  );

  const deleteSavedScan = useCallback(
    async (scanId: string) => {
      const token = await getIdToken();
      if (!token) return;
      try {
        const res = await fetch(`/api/history/scans/${scanId}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.ok) {
          setSavedScans((prev) => prev.filter((item) => item.scan_id !== scanId));
        }
      } catch {
        // Ignore transient failures
      }
    },
    [getIdToken]
  );

  const openProfileModal = useCallback((tab: ProfileModalTab = 'preferences') => {
    setProfileTab(tab);
    setProfileOpen(true);
  }, []);

  const triggerLoadSavedScan = useCallback(
    (scanId: string) => {
      setProfileOpen(false);
      setPendingScanLoad({ scanId, nonce: Date.now() });
      onNavigateToDashboard?.();
    },
    [onNavigateToDashboard]
  );

  const clearPendingScanLoad = useCallback(() => {
    setPendingScanLoad(null);
  }, []);

  const queueDomainScan = useCallback((domain: string) => {
    const clean = domain.trim();
    if (!clean) return;
    setPendingDomainScan(clean);
    try {
      window.sessionStorage.setItem(PENDING_SCAN_DOMAIN_KEY, clean);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const clearPendingDomainScan = useCallback(() => {
    setPendingDomainScan(null);
    try {
      window.sessionStorage.removeItem(PENDING_SCAN_DOMAIN_KEY);
    } catch {
      // Ignore storage errors
    }
  }, []);

  return (
    <AccountContext.Provider
      value={{
        preferences,
        prefsLoaded,
        savingPrefs,
        savePreferences,
        savedScans,
        refreshSavedScans,
        deleteSavedScan,
        profileOpen,
        setProfileOpen,
        profileTab,
        setProfileTab,
        openProfileModal,
        pendingScanLoad,
        triggerLoadSavedScan,
        clearPendingScanLoad,
        pendingDomainScan,
        queueDomainScan,
        clearPendingDomainScan,
      }}
    >
      {children}
    </AccountContext.Provider>
  );
}

export function useAccount(): AccountContextValue {
  const ctx = useContext(AccountContext);
  if (!ctx) {
    throw new Error('useAccount must be used within AccountProvider');
  }
  return ctx;
}
