import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUp,
  LogIn,
  RotateCcw,
  Search,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import type {
  FindingDto,
  GeoPointDto,
  ScanProgressDto,
  ScanResultsApiDto,
  ScanResultsDto,
} from '../types/proteus-api.ts';
import { buildScanRequest, normalizeScanResults } from '../api/normalize.ts';
import { parseAllowlistCsv, useAccount } from '../lib/account-context.tsx';
import { useAuth } from '../lib/auth-context.tsx';
import { FINDING_FILTERS, filterFindings, type FindingFilter } from '../lib/filter.ts';
import { UrlRiskEvaluator } from './UrlRiskEvaluator.tsx';
import { UserProfileButton } from './UserProfileControl.tsx';
import { DossierPane, type DossierTab } from './workbench/DossierPane.tsx';
import {
  DomainWithConfusables,
  describeDnsFreshness,
  describeTlsFreshness,
  formatRiskLevel,
  formatTechnique,
  safeExternalUrl,
  threatIntelEvidence,
  triggerUrlDownload,
} from './workbench/shared.tsx';
import { TakedownModal } from './workbench/TakedownModal.tsx';
import { WorldThreatMap } from './workbench/WorldThreatMap.tsx';

type MainView =
  | 'view-triage'
  | 'view-constellation'
  | 'view-osint'
  | 'view-history'
  | 'view-url-risk';
type MapTab = 'geo' | 'clusters' | 'matrix';

const FILTER_OPTIONS = FINDING_FILTERS;

export interface ExternalBrandScanRequest {
  brand: string;
  nonce: number;
}

interface ProteusWorkbenchProps {
  mode?: 'launch' | 'dashboard';
  onRequestDomainScan?: (domain: string) => void;
  onScanStart?: () => void;
  onExitDashboard?: () => void;
  onBackTo3D?: () => void;
  onNavigateHome?: () => void;
  onOpenSignIn?: () => void;
  externalBrandRequest?: ExternalBrandScanRequest | null;
}

export function ProteusWorkbench({
  mode,
  onRequestDomainScan,
  onScanStart,
  onExitDashboard,
  onBackTo3D,
  onNavigateHome,
  onOpenSignIn,
  externalBrandRequest,
}: ProteusWorkbenchProps) {
  const [hasStartedScan, setHasStartedScan] = useState<boolean>(mode === 'dashboard');
  const [brandInput, setBrandInput] = useState<string>('');
  const [scanPass, setScanPass] = useState<1 | 2>(1);
  const [onlineEnrich, setOnlineEnrich] = useState<boolean>(true);
  const [inspectWebsites, setInspectWebsites] = useState<boolean>(false);

  const [activeView, setActiveView] = useState<MainView>('view-triage');
  const [activeFilter, setActiveFilter] = useState<FindingFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [filterOpen, setFilterOpen] = useState<boolean>(false);
  const [dossierTab, setDossierTab] = useState<DossierTab>('tab-overview');
  const [mapTab, setMapTab] = useState<MapTab>('geo');

  const [scanning, setScanning] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [progress, setProgress] = useState<ScanProgressDto | null>(null);
  const [currentScanId, setCurrentScanId] = useState<string | null>(null);
  const [currentData, setCurrentData] = useState<ScanResultsDto | null>(null);

  const [selectedDomain, setSelectedDomain] = useState<string | null>(null);
  const [activeOsintDomain, setActiveOsintDomain] = useState<string | null>(null);
  const [inspectedCountry, setInspectedCountry] = useState<GeoPointDto | null>(null);

  const [modalOpen, setModalOpen] = useState<boolean>(false);
  const [modalDomain, setModalDomain] = useState<string | null>(null);
  const [takedownChannel, setTakedownChannel] = useState<string>('Domain Registrar');
  const [reportText, setReportText] = useState<string>('');
  const [copiedNote, setCopiedNote] = useState<boolean>(false);

  const { user, authError, guestSession, signInWithGoogle, continueAsGuest, getIdToken } =
    useAuth();
  const {
    preferences,
    prefsLoaded,
    refreshSavedScans,
    pendingScanLoad,
    clearPendingScanLoad,
    pendingDomainScan,
    clearPendingDomainScan,
  } = useAccount();
  const [pendingAuthDomain, setPendingAuthDomain] = useState<string | null>(null);
  const [authSubmitting, setAuthSubmitting] = useState<boolean>(false);
  const lastRestoredRef = useRef<boolean>(false);

  const pollTimerRef = useRef<number | null>(null);
  const mountedRef = useRef<boolean>(true);
  const filterPopoverRef = useRef<HTMLDivElement | null>(null);

  const clearPoll = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  useEffect(() => {
    if (!prefsLoaded) return;
    setOnlineEnrich(preferences.live_lookup_enabled);
    setInspectWebsites(preferences.inspect_websites_enabled);
    setScanPass(preferences.auto_drift_check ? 2 : 1);
    setTakedownChannel(preferences.default_takedown_channel || 'Domain Registrar');
  }, [
    prefsLoaded,
    preferences.live_lookup_enabled,
    preferences.inspect_websites_enabled,
    preferences.auto_drift_check,
    preferences.default_takedown_channel,
  ]);

  const executeScan = useCallback(
    async (
      brandValue: string,
      passValue: 1 | 2,
      onlineValue: boolean,
      inspectValue: boolean
    ) => {
      const targetBrand = brandValue.trim();
      if (!targetBrand) return;

      clearPoll();
      setHasStartedScan(true);
      onScanStart?.();
      setActiveView('view-triage');
      setFilterOpen(false);
      setScanning(true);
      setScanError(null);
      setSearchQuery('');
      setActiveFilter('ALL');
      setInspectedCountry(null);
      setProgress({
        scan_id: '',
        status: 'pending',
        progress_pct: 0,
        current_step: 'Starting scan',
        domains_total: 0,
        domains_processed: 0,
        findings_so_far: 0,
      });

      try {
        const token = await getIdToken();
        const authHeaders: Record<string, string> = token
          ? { Authorization: `Bearer ${token}` }
          : {};

        const allowlist = parseAllowlistCsv(preferences.allowlist_csv);
        const scanPayload = buildScanRequest(
          targetBrand,
          passValue,
          onlineValue,
          inspectValue
        );
        if (allowlist.length > 0) {
          scanPayload.allowlist = allowlist;
        }

        const res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...authHeaders },
          body: JSON.stringify(scanPayload),
        });

        if (!res.ok) {
          const text = await res.text();
          throw new Error(`HTTP ${res.status} — ${text.slice(0, 200)}`);
        }

        const startData = (await res.json()) as { scan_id: string };
        if (!mountedRef.current) return;
        const scanId = startData.scan_id;
        setCurrentScanId(scanId);

        await new Promise<void>((resolve, reject) => {
          const pollOnce = async () => {
            try {
              const sRes = await fetch(`/api/scan/${scanId}/status`);
              if (!sRes.ok) {
                const text = await sRes.text();
                throw new Error(`HTTP ${sRes.status} — ${text.slice(0, 200)}`);
              }
              const st = (await sRes.json()) as ScanProgressDto;
              if (!mountedRef.current) return;
              setProgress(st);
              if (st.status === 'complete') {
                clearPoll();
                resolve();
              } else if (st.status === 'failed') {
                clearPoll();
                reject(new Error(st.error || 'Scan failed'));
              }
            } catch (err) {
              clearPoll();
              reject(err);
            }
          };

          void pollOnce();
          pollTimerRef.current = window.setInterval(() => {
            void pollOnce();
          }, 300);
        });

        const resultsRes = await fetch(`/api/scan/${scanId}/results`, {
          headers: authHeaders,
        });
        if (!resultsRes.ok) {
          const text = await resultsRes.text();
          throw new Error(`HTTP ${resultsRes.status} — ${text.slice(0, 200)}`);
        }
        const results = normalizeScanResults(
          (await resultsRes.json()) as ScanResultsApiDto
        );
        if (!mountedRef.current) return;

        setCurrentData(results);
        setProgress(null);
        const firstDomain = results.findings[0]?.domain ?? null;
        setSelectedDomain(firstDomain);
        setActiveOsintDomain(firstDomain);
        setDossierTab('tab-overview');
        if (user?.uid) {
          try {
            window.sessionStorage.setItem(`proteus_last_scan_${user.uid}`, scanId);
          } catch {
            // Ignore storage errors
          }
        }
        if (token) {
          void refreshSavedScans();
        }
      } catch (err) {
        if (!mountedRef.current) return;
        setProgress(null);
        setScanError(err instanceof Error ? err.message : 'Scan failed');
      } finally {
        clearPoll();
        if (mountedRef.current) setScanning(false);
      }
    },
    [clearPoll, getIdToken, onScanStart, preferences.allowlist_csv, refreshSavedScans, user?.uid]
  );

  const loadSavedScan = useCallback(
    async (scanId: string) => {
      const token = await getIdToken();
      if (!token) return;
      clearPoll();
      setHasStartedScan(true);
      onScanStart?.();
      setActiveView('view-triage');
      setScanning(true);
      setScanError(null);
      setProgress(null);
      try {
        const res = await fetch(`/api/history/scans/${scanId}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok) {
          const text = await res.text();
          throw new Error(`HTTP ${res.status} — ${text.slice(0, 200)}`);
        }
        const raw = (await res.json()) as ScanResultsApiDto;
        const normalized = normalizeScanResults(raw);
        if (!mountedRef.current) return;
        setBrandInput(normalized.brand);
        setCurrentScanId(normalized.scan_id);
        setCurrentData(normalized);
        const firstDomain = normalized.findings[0]?.domain ?? null;
        setSelectedDomain(firstDomain);
        setActiveOsintDomain(firstDomain);
        setDossierTab('tab-overview');
      } catch (err) {
        if (!mountedRef.current) return;
        setScanError(err instanceof Error ? err.message : 'Failed to load saved scan');
      } finally {
        if (mountedRef.current) setScanning(false);
      }
    },
    [clearPoll, getIdToken, onScanStart]
  );

  useEffect(() => {
    if (!pendingScanLoad || mode === 'launch') return;
    const targetId = pendingScanLoad.scanId;
    lastRestoredRef.current = true;
    clearPendingScanLoad();
    void loadSavedScan(targetId);
  }, [pendingScanLoad, mode, clearPendingScanLoad, loadSavedScan]);

  useEffect(() => {
    if (mode !== 'dashboard' || (!user && !guestSession)) return;
    if (pendingDomainScan) {
      const targetDomain = pendingDomainScan;
      lastRestoredRef.current = true;
      clearPendingDomainScan();
      setBrandInput(targetDomain);
      void executeScan(
        targetDomain,
        preferences.auto_drift_check ? 2 : scanPass,
        prefsLoaded ? preferences.live_lookup_enabled : onlineEnrich,
        prefsLoaded ? preferences.inspect_websites_enabled : inspectWebsites
      );
      return;
    }
    if (user?.uid && !lastRestoredRef.current && !currentData && !scanning && !pendingScanLoad) {
      lastRestoredRef.current = true;
      try {
        const lastId = window.sessionStorage.getItem(`proteus_last_scan_${user.uid}`);
        if (lastId) {
          void loadSavedScan(lastId);
        }
      } catch {
        // Ignore storage errors
      }
    }
  }, [
    mode,
    user,
    guestSession,
    pendingDomainScan,
    clearPendingDomainScan,
    executeScan,
    preferences.auto_drift_check,
    preferences.live_lookup_enabled,
    preferences.inspect_websites_enabled,
    prefsLoaded,
    scanPass,
    onlineEnrich,
    inspectWebsites,
    currentData,
    scanning,
    pendingScanLoad,
    loadSavedScan,
  ]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      clearPoll();
    };
  }, [clearPoll]);

  useEffect(() => {
    if (!externalBrandRequest || externalBrandRequest.nonce === 0) return;
    const requested = externalBrandRequest.brand.trim().toLowerCase();
    if (!requested) return;
    setBrandInput(requested);
    void executeScan(requested, scanPass, onlineEnrich, inspectWebsites);
  }, [externalBrandRequest, executeScan, scanPass, onlineEnrich, inspectWebsites]);

  useEffect(() => {
    if (!filterOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        filterPopoverRef.current &&
        !filterPopoverRef.current.contains(e.target as Node)
      ) {
        setFilterOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setFilterOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [filterOpen]);

  const findings = currentData?.findings ?? [];

  const filteredFindings = useMemo(
    () => filterFindings(findings, activeFilter, searchQuery),
    [findings, activeFilter, searchQuery]
  );

  const activeFinding = useMemo(() => {
    if (!findings.length) return null;
    return findings.find((f) => f.domain === selectedDomain) ?? findings[0];
  }, [findings, selectedDomain]);

  const osintTarget = useMemo(() => {
    if (!findings.length) return null;
    return findings.find((f) => f.domain === activeOsintDomain) ?? findings[0];
  }, [findings, activeOsintDomain]);

  const driftFindings = useMemo(() => findings.filter((f) => f.drift), [findings]);

  const fetchTakedown = useCallback(
    async (domain: string, channel: string) => {
      if (!currentScanId) return;
      try {
        const res = await fetch(
          `/api/takedown/${encodeURIComponent(domain)}?channel=${encodeURIComponent(channel)}&scan_id=${currentScanId}`
        );
        const data = (await res.json()) as { report?: string; error?: string };
        if (data.error) {
          setReportText(data.error);
          return;
        }
        setReportText(data.report ?? '');
      } catch (err) {
        setReportText(
          `Failed to load notice: ${err instanceof Error ? err.message : 'Unknown error'}`
        );
      }
    },
    [currentScanId]
  );

  const openTakedown = (domain: string) => {
    setModalDomain(domain);
    setSelectedDomain(domain);
    setCopiedNote(false);
    setModalOpen(true);
    void fetchTakedown(domain, takedownChannel);
  };

  const handleChannelChange = (channel: string) => {
    setTakedownChannel(channel);
    if (modalDomain) {
      void fetchTakedown(modalDomain, channel);
    }
  };

  const copyReport = async () => {
    if (!reportText) return;
    try {
      await navigator.clipboard.writeText(reportText);
      setCopiedNote(true);
      window.setTimeout(() => setCopiedNote(false), 1800);
    } catch {
      // Clipboard API may be restricted
    }
  };

  const downloadTakedownTxt = () => {
    if (!reportText) return;
    const blob = new Blob([reportText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    triggerUrlDownload(url, `proteus_takedown_${modalDomain || 'report'}.txt`);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const selectFindingFromAnywhere = (f: FindingDto, switchToTriage = false) => {
    setSelectedDomain(f.domain);
    setActiveOsintDomain(f.domain);
    if (switchToTriage) {
      setActiveView('view-triage');
    }
  };

  const jumpToDomainByName = (domainName: string) => {
    const match = findings.find(
      (f) => f.domain === domainName || f.candidate.ascii_form === domainName
    );
    if (match) {
      selectFindingFromAnywhere(match, true);
      setDossierTab('tab-overview');
    }
  };

  const handleListKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (!filteredFindings.length) return;
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const curIdx = filteredFindings.findIndex((f) => f.domain === activeFinding?.domain);
    const nextIdx =
      e.key === 'ArrowDown'
        ? Math.min(filteredFindings.length - 1, curIdx + 1)
        : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
    const target = filteredFindings[nextIdx];
    if (target) selectFindingFromAnywhere(target);
  };

  const triggerDriftCheck = () => {
    setScanPass(2);
    if (!scanning && brandInput.trim()) {
      void executeScan(brandInput, 2, onlineEnrich, inspectWebsites);
    }
  };

  const resetToLaunch = () => {
    clearPoll();
    setHasStartedScan(false);
    setScanning(false);
    setScanError(null);
    setProgress(null);
    setCurrentData(null);
    setCurrentScanId(null);
    setSelectedDomain(null);
    setFilterOpen(false);
    setSearchQuery('');
    setActiveFilter('ALL');
    onExitDashboard?.();
  };

  const hasActiveFilter = activeFilter !== 'ALL' || searchQuery.trim().length > 0;

  useEffect(() => {
    if (!pendingAuthDomain) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !authSubmitting) {
        setPendingAuthDomain(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [pendingAuthDomain, authSubmitting]);

  const handleLaunchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const target = brandInput.trim();
    if (!target || scanning) return;
    if (onRequestDomainScan) {
      onRequestDomainScan(target);
      return;
    }
    if (!user && !guestSession) {
      setPendingAuthDomain(target);
      return;
    }
    void executeScan(target, scanPass, onlineEnrich, inspectWebsites);
  };

  const handleAuthGateContinue = async () => {
    if (!pendingAuthDomain || authSubmitting) return;
    setAuthSubmitting(true);
    try {
      const signedInUser = await signInWithGoogle();
      if (signedInUser) {
        const domainToScan = pendingAuthDomain;
        setPendingAuthDomain(null);
        void executeScan(domainToScan, scanPass, onlineEnrich, inspectWebsites);
      }
    } finally {
      if (mountedRef.current) setAuthSubmitting(false);
    }
  };

  const handleAuthGateGuestContinue = () => {
    if (!pendingAuthDomain || authSubmitting) return;
    const domainToScan = pendingAuthDomain;
    continueAsGuest();
    setPendingAuthDomain(null);
    void executeScan(domainToScan, scanPass, onlineEnrich, inspectWebsites);
  };

  const showDashboard = mode === 'dashboard' || (mode !== 'launch' && hasStartedScan);

  return (
    <section
      id="proteus-workbench"
      className={showDashboard ? 'is-dashboard' : 'is-launch'}
      aria-label="PROTEUS Domain Scanner"
    >
      {!showDashboard ? (
        /* ============================================================
           MINIMALIST CENTERED LAUNCH BLOCK (BEFORE SCAN RUNS)
           ============================================================ */
        <div className="wb-launch-screen">
          <form className="wb-launch-card" onSubmit={handleLaunchSubmit}>
            <h2 className="wb-launch-title">Enter Your Domain</h2>

            <div className="wb-launch-input-wrap">
              <Search size={16} className="wb-launch-icon" aria-hidden="true" />
              <input
                type="text"
                id="brand-input"
                aria-label="Domain to scan"
                placeholder="example.com"
                value={brandInput}
                onChange={(e) => setBrandInput(e.target.value)}
                autoComplete="off"
                spellCheck={false}
              />
            </div>

            <button
              type="submit"
              id="scan-btn"
              className="wb-launch-submit"
              disabled={!brandInput.trim() || scanning}
            >
              Start Scan
            </button>
          </form>
        </div>
      ) : (
        /* ============================================================
           FULL-SCREEN DASHBOARD (100vw ON SCAN)
           ============================================================ */
        <div className="wb-dashboard-screen">
          {/* Sticky Compact Top Bar */}
          <header className="wb-dash-topbar">
            <div className="wb-dash-brand-bar">
              {onNavigateHome && (
                <a
                  href="/"
                  className="wb-dash-logo"
                  onClick={(e) => {
                    e.preventDefault();
                    onNavigateHome();
                  }}
                  title="Return to PROTEUS Home"
                >
                  PROTEUS
                </a>
              )}
              <form
                className="wb-dash-search-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (!scanning && brandInput.trim()) {
                    void executeScan(brandInput, scanPass, onlineEnrich, inspectWebsites);
                  }
                }}
              >
                <Search size={14} className="wb-dash-search-icon" aria-hidden="true" />
                <input
                  type="text"
                  id="brand-input"
                  aria-label="Target domain"
                  placeholder="Enter domain"
                  value={brandInput}
                  onChange={(e) => setBrandInput(e.target.value)}
                />
                <button
                  type="submit"
                  id="scan-btn"
                  className="wb-btn-compact"
                  disabled={!brandInput.trim() || scanning}
                >
                  {scanning ? 'Scanning…' : 'Scan'}
                </button>
              </form>

              <button
                type="button"
                className="btn-outline"
                onClick={resetToLaunch}
                title="Start a new domain scan"
              >
                <RotateCcw size={12} aria-hidden="true" />
                <span>New</span>
              </button>
            </div>

            <nav className="nav-links" role="tablist" aria-label="Dashboard views">
              <button
                type="button"
                role="tab"
                aria-selected={activeView === 'view-triage'}
                className={`nav-tab ${activeView === 'view-triage' ? 'active' : ''}`}
                onClick={() => setActiveView('view-triage')}
              >
                Domains ({findings.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === 'view-constellation'}
                className={`nav-tab ${activeView === 'view-constellation' ? 'active' : ''}`}
                onClick={() => setActiveView('view-constellation')}
              >
                Threat Map
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === 'view-osint'}
                className={`nav-tab ${activeView === 'view-osint' ? 'active' : ''}`}
                onClick={() => setActiveView('view-osint')}
              >
                OSINT
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === 'view-history'}
                className={`nav-tab ${activeView === 'view-history' ? 'active' : ''}`}
                onClick={() => setActiveView('view-history')}
              >
                Changes
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeView === 'view-url-risk'}
                className={`nav-tab ${activeView === 'view-url-risk' ? 'active' : ''}`}
                onClick={() => setActiveView('view-url-risk')}
              >
                URL Risk
              </button>
            </nav>

            <div className="wb-dash-actions">
              <label
                className="toggle-switch"
                title="Query live public DNS, RDAP, and SSL certificates"
              >
                <input
                  type="checkbox"
                  id="online-toggle"
                  checked={onlineEnrich}
                  onChange={(e) => setOnlineEnrich(e.target.checked)}
                />
                <span>Live DNS</span>
              </label>

              <label
                className="toggle-switch"
                title="Inspect candidate websites with the local browser service"
              >
                <input
                  type="checkbox"
                  id="inspect-toggle"
                  checked={inspectWebsites}
                  onChange={(e) => setInspectWebsites(e.target.checked)}
                />
                <span>Inspect Sites</span>
              </label>

              <button
                type="button"
                className="btn-outline"
                disabled={!currentScanId || !currentData}
                onClick={() => {
                  if (!currentScanId) return;
                  triggerUrlDownload(
                    `/api/export/csv?scan_id=${currentScanId}`,
                    `proteus_scan_${currentScanId}.csv`
                  );
                }}
              >
                CSV
              </button>
              <button
                type="button"
                className="btn-outline"
                disabled={!currentScanId || !currentData}
                onClick={() => {
                  if (!currentScanId) return;
                  triggerUrlDownload(
                    `/api/export/json?scan_id=${currentScanId}`,
                    `proteus_scan_${currentScanId}.json`
                  );
                }}
              >
                JSON
              </button>

              {onBackTo3D && (
                <button type="button" className="btn-back-3d" onClick={onBackTo3D}>
                  <ArrowUp size={12} aria-hidden="true" />
                  <span>3D View</span>
                </button>
              )}

              {user ? (
                <UserProfileButton compact />
              ) : (
                onOpenSignIn && (
                  <button type="button" className="btn-outline" onClick={onOpenSignIn}>
                    <LogIn size={12} aria-hidden="true" />
                    <span>Sign in</span>
                  </button>
                )
              )}
            </div>
          </header>

          {/* Compact Progress Strip */}
          {progress && (
            <div id="scan-progress" className="scan-progress" aria-live="polite">
              <div className="scan-progress-meta">
                <span id="progress-step">{progress.current_step}</span>
                <span id="progress-counts">
                  {progress.domains_processed}/{progress.domains_total} ({progress.progress_pct}%)
                </span>
              </div>
              <div className="scan-progress-track">
                <div
                  id="progress-bar"
                  className="scan-progress-fill"
                  style={{ width: `${Math.min(100, progress.progress_pct)}%` }}
                />
              </div>
            </div>
          )}

          {currentData && (
            <div
              className="wb-scan-summary"
              style={{
                padding: '10px 24px',
                borderBottom: '1px solid var(--border)',
                color: 'var(--text-dim)',
                fontSize: 12,
                display: 'flex',
                flexWrap: 'wrap',
                gap: '8px 18px',
              }}
            >
              <span>
                <strong>Scan aggregate impact (modeled):</strong>{' '}
                {currentData.impact.triage_hours}h triage
              </span>
              <span>
                Exposure {currentData.impact.exposure_low} –{' '}
                {currentData.impact.exposure_high}
              </span>
              <span>Defensive cost {currentData.impact.defensive_cost}</span>
              <span style={{ color: 'var(--text-mute)' }}>
                {currentData.impact.note}
              </span>
            </div>
          )}

          {/* Full-Screen Workspace Body */}
          <div className="wb-container">
            {/* VIEW 1: SCANNED DOMAINS SPLIT VIEW */}
            {activeView === 'view-triage' && (
              <div id="view-triage" className="view active">
                <div className="split-layout">
                  {/* Left Domain List with Single Filter Icon Popover */}
                  <div className="list-pane">
                    <div className="list-pane-header" ref={filterPopoverRef}>
                      <div className="list-pane-title-wrap">
                        <span className="list-pane-title">Scanned Domains</span>
                        <span className="list-pane-count">{filteredFindings.length}</span>
                      </div>

                      <button
                        type="button"
                        className={`filter-icon-btn ${hasActiveFilter ? 'is-filtered' : ''}`}
                        aria-label="Filter scanned domains"
                        aria-expanded={filterOpen}
                        onClick={() => setFilterOpen((v) => !v)}
                        title="Filter domains"
                      >
                        <SlidersHorizontal size={15} aria-hidden="true" />
                      </button>

                      {filterOpen && (
                        <div className="filter-popover" role="dialog" aria-label="Filter domains">
                          <div className="filter-popover-search">
                            <Search size={13} className="filter-pop-icon" aria-hidden="true" />
                            <input
                              type="text"
                              id="search-input"
                              aria-label="Search domain or IP"
                              placeholder="Search domain or IP…"
                              value={searchQuery}
                              onChange={(e) => setSearchQuery(e.target.value)}
                              autoFocus
                            />
                            {searchQuery && (
                              <button
                                type="button"
                                className="search-clear-btn"
                                aria-label="Clear search"
                                onClick={() => setSearchQuery('')}
                              >
                                <X size={12} aria-hidden="true" />
                              </button>
                            )}
                          </div>

                          <div className="filter-popover-options">
                            {FILTER_OPTIONS.map((flt) => (
                              <button
                                key={flt.id}
                                type="button"
                                className={`filter-pop-opt ${
                                  activeFilter === flt.id ? 'active' : ''
                                }`}
                                onClick={() => {
                                  setActiveFilter(flt.id);
                                  setFilterOpen(false);
                                }}
                              >
                                {flt.label}
                              </button>
                            ))}
                          </div>

                          {hasActiveFilter && (
                            <button
                              type="button"
                              className="filter-pop-reset"
                              onClick={() => {
                                setActiveFilter('ALL');
                                setSearchQuery('');
                                setFilterOpen(false);
                              }}
                            >
                              Reset filters
                            </button>
                          )}
                        </div>
                      )}
                    </div>

                    <div
                      id="findings-list"
                      role="listbox"
                      aria-label="Scanned domains"
                      tabIndex={0}
                      onKeyDown={handleListKeyDown}
                    >
                      {scanError ? (
                        <div className="empty-state" style={{ color: 'var(--crit)' }}>
                          Error: {scanError}
                        </div>
                      ) : !currentData ? (
                        <div className="empty-state">Scanning domains…</div>
                      ) : filteredFindings.length === 0 ? (
                        <div className="empty-state">No domains match your filter.</div>
                      ) : (
                        filteredFindings.map((f) => {
                          const isActive = activeFinding?.domain === f.domain;
                          const scoreToneClass = `tier-${f.tier}`;

                          return (
                            <div
                              key={f.domain + '|' + f.candidate.rule}
                              role="option"
                              aria-selected={isActive}
                              className={`finding-row ${scoreToneClass} ${isActive ? 'active' : ''}`}
                              onClick={() => selectFindingFromAnywhere(f)}
                            >
                              <div className="f-row-left">
                                <span className="f-domain">
                                  <DomainWithConfusables domain={f.domain} />
                                </span>
                              </div>
                              <span className="f-score">{f.score}</span>
                            </div>
                          );
                        })
                      )}
                    </div>
                  </div>

                  {/* Right Inspector Pane (First Domain Pre-Opened) */}
                  <DossierPane
                    activeFinding={activeFinding}
                    currentData={currentData}
                    currentScanId={currentScanId}
                    scanning={scanning}
                    scanError={scanError}
                    dossierTab={dossierTab}
                    onChangeTab={setDossierTab}
                    onOpenTakedown={openTakedown}
                  />
                </div>
              </div>
            )}

            {/* VIEW 2: THREAT MAP & INFRASTRUCTURE */}
            {activeView === 'view-constellation' && (
              <div id="view-constellation" className="view active">
                <div className="map-tabs" role="tablist" aria-label="Infrastructure views">
                  {(
                    [
                      ['geo', `Global Map (${currentData?.geo.length ?? 0})`],
                      ['clusters', `Shared Servers (${currentData?.clusters.length ?? 0})`],
                      ['matrix', 'Server Table'],
                    ] as Array<[MapTab, string]>
                  ).map(([tab, label]) => (
                    <button
                      key={tab}
                      type="button"
                      role="tab"
                      aria-selected={mapTab === tab}
                      className={`map-tab ${mapTab === tab ? 'active' : ''}`}
                      onClick={() => setMapTab(tab)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className="map-content">
                  {mapTab === 'geo' && (
                    <WorldThreatMap
                      geo={currentData?.geo ?? []}
                      inspectedCountry={inspectedCountry}
                      onSelectCountry={setInspectedCountry}
                      onSelectDomain={jumpToDomainByName}
                    />
                  )}

                  {mapTab === 'clusters' && (
                    <div id="map-clusters" className="map-pane active">
                      <div id="clusters-container" className="clusters-grid">
                        {!currentData || currentData.clusters.length === 0 ? (
                          <div className="empty-state" style={{ gridColumn: '1 / -1' }}>
                            No shared hosting clusters detected.
                          </div>
                        ) : (
                          currentData.clusters.map((c) => (
                            <div
                              key={(c.ips?.join('|') || c.ip) + c.asn}
                              className="cluster-card"
                            >
                              <div className="cluster-header">
                                <div>
                                  <div className="cluster-ip">
                                    {c.ips?.length ? c.ips.join(' · ') : c.ip}
                                  </div>
                                  <div className="cluster-meta">
                                    {c.asn} · {c.org} · {c.country}
                                  </div>
                                  <div className="cluster-meta">
                                    {(c.data_source === 'fixture'
                                      ? 'FIXTURE DATA'
                                      : c.data_source === 'mixed'
                                        ? 'MIXED DATA'
                                        : 'LIVE DATA')}{' '}
                                    · {c.relationship_level}
                                  </div>
                                  <div className="cluster-meta">
                                    Cluster confidence: {c.confidence}%
                                    {c.core_confidence != null
                                      ? ` · Strongest core: ${c.core_confidence}%`
                                      : ''}
                                  </div>
                                </div>
                                <div className="cluster-conf">
                                  {c.members.length} domains
                                  <br />
                                  {c.threats} threats
                                </div>
                              </div>

                              {(c.cores ?? []).length > 0 && (
                                <div className="cluster-caveat">
                                  Cores:{' '}
                                  {c.cores.map((core) => (
                                    <span key={core.id}>
                                      Core {core.id + 1} [{core.members.join(', ')}]{' '}
                                      {core.confidence}% ({core.source || 'unknown'})
                                      {' · '}
                                    </span>
                                  ))}
                                </div>
                              )}

                              {(c.bridges ?? []).map((bridge, idx) => (
                                <div className="cluster-caveat" key={idx}>
                                  Bridge {idx + 1}: {bridge.from} → {bridge.to} ·
                                  {' '}{bridge.strength} ({bridge.level})
                                </div>
                              ))}

                              {c.cohesion && (
                                <div className="cluster-caveat">
                                  {c.cohesion.level} cohesion: {c.cohesion.confidence}%
                                  {' · '}{c.cohesion.method} · cores {c.cohesion.core_count},
                                  {' '}bridges {c.cohesion.bridge_count}
                                </div>
                              )}

                              {c.members.map((m) => (
                                <button
                                  key={m.domain}
                                  type="button"
                                  className="cluster-member cluster-member-btn"
                                  onClick={() => jumpToDomainByName(m.domain)}
                                >
                                  <span>
                                    <DomainWithConfusables domain={m.domain} />
                                  </span>
                                  <span style={{ fontVariantNumeric: 'tabular-nums' }}>
                                    {m.membership_class || 'unlinked'}
                                    {m.membership_confidence != null
                                      ? ` ${m.membership_confidence}%`
                                      : ''}
                                    {' · '}{m.score}
                                  </span>
                                </button>
                              ))}

                              <div className="cluster-caveat">
                                Evidence:{' '}
                                {(c.evidence ?? [])
                                  .map(
                                    (e) =>
                                      `${e.indicator}=${
                                        (e.values && e.values.length > 1
                                          ? e.values
                                          : [e.value]
                                        ).join('|')
                                      }`
                                  )
                                  .join(' · ') || 'not recorded'}
                              </div>

                              {(c.edges ?? []).map((edge, idx) => (
                                <div className="cluster-caveat" key={idx}>
                                  Edge: {edge.from} → {edge.to} · {edge.indicator}=
                                  {String(edge.value)} (+{edge.weight}
                                  {edge.strength ? `, ${edge.strength}` : ''}
                                  {edge.provenance ? `, ${edge.provenance}` : ''})
                                </div>
                              ))}

                              <div className="cluster-caveat">⚠ {c.caveat}</div>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  )}

                  {mapTab === 'matrix' && (
                    <div id="map-matrix" className="map-pane active">
                      <div style={{ padding: 24, overflowY: 'auto' }}>
                        <table className="data-table" id="ip-table">
                          <thead>
                            <tr>
                              <th>IP Address</th>
                              <th>Provider</th>
                              <th>Country</th>
                              <th>Role</th>
                              <th>Domains</th>
                            </tr>
                          </thead>
                          <tbody>
                            {!currentData || currentData.clusters.length === 0 ? (
                              <tr>
                                <td
                                  colSpan={5}
                                  style={{
                                    textAlign: 'center',
                                    color: 'var(--text-mute)',
                                    padding: 32,
                                  }}
                                >
                                  No shared servers detected.
                                </td>
                              </tr>
                            ) : (
                              currentData.clusters.map((c) => (
                                <tr key={c.ip + c.asn}>
                                  <td style={{ color: 'var(--accent-text)' }}>{c.ip}</td>
                                  <td>{c.org}</td>
                                  <td>{c.country}</td>
                                  <td>{c.role}</td>
                                  <td>
                                    <div className="matrix-domain-links">
                                      {c.members.map((m) => (
                                        <button
                                          key={m.domain}
                                          type="button"
                                          className="matrix-domain-chip"
                                          onClick={() => jumpToDomainByName(m.domain)}
                                        >
                                          {m.domain}
                                        </button>
                                      ))}
                                    </div>
                                  </td>
                                </tr>
                              ))
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* VIEW 3: OSINT MATRIX */}
            {activeView === 'view-osint' && (
              <div id="view-osint" className="view active">
                <div className="view-scroll-pad">
                  <h3 className="view-heading" style={{ marginBottom: 18 }}>
                    Public Records &amp; Threat Checks
                  </h3>

                  {!osintTarget ? (
                    <div className="empty-state">No domain selected.</div>
                  ) : (
                    <>
                      <div className="osint-selector-row">
                        <label
                          htmlFor="osint-domain-select"
                          style={{ color: 'var(--text-dim)', fontSize: 12 }}
                        >
                          Domain:
                        </label>
                        <select
                          id="osint-domain-select"
                          value={osintTarget.domain}
                          onChange={(e) => setActiveOsintDomain(e.target.value)}
                        >
                          {findings.slice(0, 40).map((f) => (
                            <option key={f.domain} value={f.domain}>
                              {f.domain} · {formatRiskLevel(f.score, f.status)} ({f.score})
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          className="btn-inline-action"
                          onClick={() => selectFindingFromAnywhere(osintTarget, true)}
                        >
                          Open Overview ↗
                        </button>
                      </div>

                      <div className="dossier-stack">
                        <section>
                          <div className="section-title">DNS &amp; Observation</div>
                          <p className="quiet-note">{describeDnsFreshness(osintTarget.facts)}</p>
                          <p className="quiet-note">{describeTlsFreshness(osintTarget.facts)}</p>
                        </section>
                        <section>
                          <div className="section-title">Threat Intelligence Evidence</div>
                          <p className="quiet-note">{threatIntelEvidence(osintTarget).text}</p>
                        </section>
                      </div>

                      <div className="osint-conclusions">
                        <div
                          className="osint-section-title"
                          style={{ marginBottom: 12 }}
                        >
                          Summary
                        </div>
                        {Object.entries(
                          osintTarget.osint_matrix.conclusions ?? {}
                        ).map(([k, v]) => (
                          <div key={k} className="conclusion-item">
                            <span className="conclusion-key">{formatTechnique(k)}</span>
                            <span className="conclusion-val">{v}</span>
                          </div>
                        ))}
                      </div>

                      {(osintTarget.osint_matrix.sections ?? []).map((sec) => (
                        <div key={sec.category} className="osint-section">
                          <div className="osint-section-head">
                            <div className="osint-section-title">{sec.category}</div>
                          </div>
                          <div className="osint-sources">
                            {sec.sources.map((s) => {
                              const href = safeExternalUrl(s.link);
                              return (
                                <div key={s.name} className="osint-source-row">
                                  <div className="osint-source-name">
                                    <span>{s.name}</span>
                                  </div>
                                  <div className="osint-source-conclusion">
                                    {s.conclusion}
                                  </div>
                                  {href ? (
                                    <a
                                      className="intel-link"
                                      href={href}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                    >
                                      Open ↗
                                    </a>
                                  ) : (
                                    <span
                                      className="intel-link"
                                      style={{ color: 'var(--text-mute)' }}
                                    >
                                      —
                                    </span>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </>
                  )}
                </div>
              </div>
            )}

            {/* VIEW 4: OBSERVED CHANGES */}
            {activeView === 'view-history' && (
              <div id="view-history" className="view active">
                <div className="view-scroll-pad">
                  <div className="history-head-row">
                    <div>
                      <h3 className="view-heading">Observed Changes</h3>
                    </div>
                    {currentData?.scan_pass !== 2 && (
                      <button
                        type="button"
                        className="wb-btn-compact"
                        disabled={scanning}
                        onClick={triggerDriftCheck}
                      >
                        Check for Changes
                      </button>
                    )}
                  </div>

                  <div id="drift-matrix" className="matrix-grid">
                    {driftFindings.length === 0 ? (
                      <div className="empty-state" style={{ gridColumn: '1 / -1' }}>
                        <button
                          type="button"
                          className="wb-btn-compact"
                          disabled={scanning}
                          onClick={triggerDriftCheck}
                        >
                          Run Change Check
                        </button>
                      </div>
                    ) : (
                      <>
                        {driftFindings.map((f) => (
                          <div
                            key={`drift-${f.domain}`}
                            className="matrix-card"
                            role="button"
                            tabIndex={0}
                            onClick={() => selectFindingFromAnywhere(f, true)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.preventDefault();
                                selectFindingFromAnywhere(f, true);
                              }
                            }}
                          >
                            <div className="matrix-card-top">
                              <div className="f-domain" style={{ fontSize: 15 }}>
                                <DomainWithConfusables domain={f.domain} />
                              </div>
                              <span className="badge drift">Changed</span>
                            </div>
                            <div className="drift-step-label">Before</div>
                            <div className="drift-step-val" style={{ marginBottom: 10 }}>
                              {f.drift_data?.before || 'N/A'}
                            </div>
                            <div className="drift-step-label">Now</div>
                            <div className="drift-step-val" style={{ color: 'var(--crit)' }}>
                              {f.drift_data?.after || 'N/A'}
                            </div>
                          </div>
                        ))}
                      </>
                    )}
                  </div>
                </div>
              </div>
            )}
            {/* VIEW 5: FREE ZERO-API URL RISK CALCULATOR */}
            {activeView === 'view-url-risk' && (
              <UrlRiskEvaluator
                defaultBrand={currentData?.brand || brandInput}
                onRunBrandScan={(domain) => {
                  setBrandInput(domain);
                  void executeScan(domain, scanPass, onlineEnrich, inspectWebsites);
                }}
              />
            )}
          </div>
        </div>
      )}

      {/* Account Sign-In Gate after Start Scan */}
      {pendingAuthDomain && (
        <div
          className="wb-auth-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="wb-auth-gate-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !authSubmitting) {
              setPendingAuthDomain(null);
            }
          }}
        >
          <div className="wb-auth-modal">
            <div className="wb-auth-modal-head">
              <h3 id="wb-auth-gate-title" className="wb-auth-modal-title">
                Sign in to view results
              </h3>
              <button
                type="button"
                className="wb-auth-modal-close"
                aria-label="Close sign-in dialog"
                disabled={authSubmitting}
                onClick={() => setPendingAuthDomain(null)}
              >
                <X size={16} aria-hidden="true" />
              </button>
            </div>

            <p className="wb-auth-modal-desc">
              Create an account or sign in with Google to run the domain scan for{' '}
              <span className="wb-auth-modal-domain">{pendingAuthDomain}</span> and open your
              report.
            </p>

            {authError && <div className="wb-auth-error">{authError}</div>}

            <button
              type="button"
              className="wb-launch-submit wb-auth-modal-cta"
              disabled={authSubmitting}
              onClick={() => void handleAuthGateContinue()}
            >
              <LogIn size={15} aria-hidden="true" />
              <span>{authSubmitting ? 'Connecting Google account…' : 'Continue with Google'}</span>
            </button>

            <button
              type="button"
              className="wb-auth-modal-secondary"
              disabled={authSubmitting}
              onClick={handleAuthGateGuestContinue}
            >
              Continue without signing in
            </button>
          </div>
        </div>
      )}

      {/* Takedown Modal */}
      <TakedownModal
        open={modalOpen}
        domain={modalDomain}
        channel={takedownChannel}
        reportText={reportText}
        copiedNote={copiedNote}
        onClose={() => setModalOpen(false)}
        onChannelChange={handleChannelChange}
        onCopy={() => void copyReport()}
        onDownload={downloadTakedownTxt}
      />
    </section>
  );
}
