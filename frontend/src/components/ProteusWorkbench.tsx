import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUp,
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
import { apiFetch, resolveApiUrl } from '../api/client.ts';
import { buildScanRequest, normalizeScanResults } from '../api/normalize.ts';
import { readCsrfToken } from '../api/auth.ts';
import { useAuth } from '../app/auth/AuthProvider.tsx';
import { useOrganizations } from '../app/organizations/OrganizationProvider.tsx';
import {
  clearOrganizationScanState,
  loadLaunchPrefs,
  loadScanContext,
  saveLaunchPrefs,
  saveScanContext,
  setLastScanId,
} from '../app/scanContext.ts';
import { Link } from '../app/router.tsx';
import { DEMO_EXAMPLE_SCAN } from '../data/demoExampleScan.ts';
import { SavedInvestigationReport } from './SavedInvestigationReport.tsx';
import { FINDING_FILTERS, filterFindings, type FindingFilter } from '../lib/filter.ts';
import { DossierPane, type DossierTab } from './workbench/DossierPane.tsx';
import {
  DomainWithConfusables,
  describeDnsFreshness,
  describeTlsFreshness,
  formatPrimaryTier,
  formatPrimaryTierShort,
  formatStatusLabel,
  findingStatusLabel,
  formatTechnique,
  isLegacyAssessment,
  primaryTier,
  safeExternalUrl,
  threatIntelEvidence,
  triggerUrlDownload,
} from './workbench/shared.tsx';
import { TakedownModal } from './workbench/TakedownModal.tsx';
import { WorldThreatMap } from './workbench/WorldThreatMap.tsx';
import { UrlRiskEvaluator } from './UrlRiskEvaluator.tsx';

export type MainView = 'view-triage' | 'view-constellation' | 'view-osint' | 'view-history' | 'view-url-risk' | 'view-report';
type MapTab = 'geo' | 'clusters' | 'matrix';

const FILTER_OPTIONS = FINDING_FILTERS;

export interface ExternalBrandScanRequest {
  brand: string;
  nonce: number;
}

interface ProteusWorkbenchProps {
  onScanStart?: (scanId: string) => void;
  onBackTo3D?: () => void;
  externalBrandRequest?: ExternalBrandScanRequest | null;
  initialScanId?: string;
  /** Controlled URL state (CP6.1 F-2); omitted on public launch pages. */
  view?: MainView;
  filter?: FindingFilter;
  onViewChange?: (view: MainView) => void;
  onFilterChange?: (filter: FindingFilter) => void;
  /** Server preferences used when no local launch preferences are stored. */
  launchPrefs?: { brand: string; pass: 1 | 2; online: boolean; inspect: boolean };
}

export function ProteusWorkbench({
  onScanStart,
  onBackTo3D,
  externalBrandRequest,
  initialScanId,
  view: controlledView,
  filter: controlledFilter,
  onViewChange,
  onFilterChange,
  launchPrefs,
}: ProteusWorkbenchProps) {
  const { user } = useAuth();
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;

  const [hasStartedScan, setHasStartedScan] = useState<boolean>(Boolean(initialScanId));
  const [brandInput, setBrandInput] = useState<string>('');
  const [scanPass, setScanPass] = useState<1 | 2>(1);
  const [onlineEnrich, setOnlineEnrich] = useState<boolean>(false);
  const [inspectWebsites, setInspectWebsites] = useState<boolean>(false);

  const [internalView, setInternalView] = useState<MainView>('view-triage');
  const [internalFilter, setInternalFilter] = useState<FindingFilter>('ALL');
  const activeView = controlledView ?? internalView;
  const activeFilter = controlledFilter ?? internalFilter;
  const setActiveView = useCallback(
    (next: MainView) => {
      if (controlledView === undefined) setInternalView(next);
      onViewChange?.(next);
    },
    [controlledView, onViewChange]
  );
  const setActiveFilter = useCallback(
    (next: FindingFilter) => {
      if (controlledFilter === undefined) setInternalFilter(next);
      onFilterChange?.(next);
    },
    [controlledFilter, onFilterChange]
  );
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [filterOpen, setFilterOpen] = useState<boolean>(false);
  const [dossierTab, setDossierTab] = useState<DossierTab>('tab-overview');
  const [mapTab, setMapTab] = useState<MapTab>('geo');

  const [scanning, setScanning] = useState<boolean>(Boolean(initialScanId));
  const [scanError, setScanError] = useState<string | null>(null);
  const [progress, setProgress] = useState<ScanProgressDto | null>(null);
  const [currentScanId, setCurrentScanId] = useState<string | null>(null);
  const [currentData, setCurrentData] = useState<ScanResultsDto | null>(null);
  const [scanHistory, setScanHistory] = useState<
    Array<{
      scan_id: string;
      brand: string;
      status: string;
      created_at: string;
      findings_count: number;
    }>
  >([]);
  const previousOrganizationRef = useRef<string | null>(null);
  const prefsLoadedFor = useRef<string | null>(null);

  const [selectedDomain, setSelectedDomain] = useState<string | null>(null);
  // UIX-02R: findings are selected by position as well as domain. Several
  // findings can share one candidate domain (e.g. fixture evidence angles),
  // so domain-only selection always resolved to the first match. The key is
  // `<domain>::<index into findings>`; domain-only flows (session restore,
  // takedown) keep working through the fallback in activeFinding.
  const [selectedFindingKey, setSelectedFindingKey] = useState<string | null>(null);
  const [activeOsintDomain, setActiveOsintDomain] = useState<string | null>(null);
  const [inspectedCountry, setInspectedCountry] = useState<GeoPointDto | null>(null);

  const [modalOpen, setModalOpen] = useState<boolean>(false);
  const [modalDomain, setModalDomain] = useState<string | null>(null);
  const [takedownChannel, setTakedownChannel] = useState<string>('Domain Registrar');
  const [reportText, setReportText] = useState<string>('');
  const [copiedNote, setCopiedNote] = useState<boolean>(false);

  const pollTimerRef = useRef<number | null>(null);
  const mountedRef = useRef<boolean>(true);
  const filterPopoverRef = useRef<HTMLDivElement | null>(null);

  const clearPoll = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const apiHeaders = useCallback(
    (json: boolean): Record<string, string> => {
      const headers: Record<string, string> = {};
      if (json) headers['Content-Type'] = 'application/json';
      if (organizationId) headers['X-Organization-Id'] = organizationId;
      const csrf = readCsrfToken();
      if (csrf) headers['X-CSRF-Token'] = csrf;
      return headers;
    },
    [organizationId]
  );

  useEffect(() => {
    if (!user || !organizationId) {
      setScanHistory([]);
      return;
    }
    let active = true;
    apiFetch('/api/scans?limit=10', {
      headers: { 'X-Organization-Id': organizationId },
      credentials: 'include',
    })
      .then((response) => (response.ok ? response.json() : null))
      .then((data: { items?: typeof scanHistory } | null) => {
        if (active) setScanHistory(data?.items ?? []);
      })
      .catch(() => {
        if (active) setScanHistory([]);
      });
    return () => {
      active = false;
    };
  }, [user, organizationId]);

  useEffect(() => {
    if (previousOrganizationRef.current === organizationId) return;
    const previous = previousOrganizationRef.current;
    const changed = previous !== null;
    previousOrganizationRef.current = organizationId;
    if (!changed) return;
    // Never leave another organization's scan or cached context visible.
    if (previous) clearOrganizationScanState(previous);
    prefsLoadedFor.current = null;
    clearPoll();
    setHasStartedScan(false);
    setScanning(false);
    setScanError(null);
    setProgress(null);
    setCurrentData(null);
    setCurrentScanId(null);
    setSelectedDomain(null);
    setSelectedFindingKey(null);
    setActiveOsintDomain(null);
  }, [organizationId, clearPoll]);

  // F-3: restore launch preferences for the active organization only.
  useEffect(() => {
    if (!organizationId || initialScanId) return;
    if (prefsLoadedFor.current === organizationId) return;
    prefsLoadedFor.current = organizationId;
    const prefs = loadLaunchPrefs(organizationId) ?? launchPrefs;
    if (!prefs) return;
    setBrandInput(prefs.brand);
    setScanPass(prefs.pass);
    setOnlineEnrich(prefs.online);
    setInspectWebsites(prefs.inspect);
  }, [organizationId, initialScanId, launchPrefs]);

  const executeScan = useCallback(
    async (
      brandValue: string,
      passValue: 1 | 2,
      onlineValue: boolean,
      inspectValue: boolean
    ) => {
      const targetBrand = brandValue.trim();
      if (!targetBrand) return;
      if (!user || !organizationId) {
        setScanError(
          'Sign in and select an organization before starting a scan.'
        );
        return;
      }

      clearPoll();
      setHasStartedScan(true);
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
        const res = await apiFetch('/api/scan', {
          method: 'POST',
          headers: apiHeaders(true),
          credentials: 'include',
          body: JSON.stringify(
            buildScanRequest(targetBrand, passValue, onlineValue, inspectValue)
          ),
        });

        if (!res.ok) {
          const text = await res.text();
          throw new Error(`HTTP ${res.status} — ${text.slice(0, 200)}`);
        }

        const startData = (await res.json()) as { scan_id: string };
        if (!mountedRef.current) return;
        const scanId = startData.scan_id;
        setCurrentScanId(scanId);
        // F-3: record only identifiers/preferences here. Results remain
        // server-authoritative and are re-fetched on every restore.
        setLastScanId(scanId, organizationId);
        saveLaunchPrefs(
          { brand: targetBrand, pass: passValue, online: onlineValue, inspect: inspectValue },
          organizationId
        );
        saveScanContext(
          { scanId, query: '', domain: null, osintDomain: null },
          organizationId
        );

        // When the host route owns the URL, hand the id over immediately and let
        // that page's restore path load progress/results. The launching instance
        // unmounts; continuing to poll here would duplicate work and leak a
        // promise that can never settle.
        if (onScanStart) {
          onScanStart(scanId);
          return;
        }

        await new Promise<void>((resolve, reject) => {
          const pollOnce = async () => {
            try {
              const sRes = await apiFetch(`/api/scan/${scanId}/status`, {
                headers: apiHeaders(false),
                credentials: 'include',
              });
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

        const resultsRes = await apiFetch(`/api/scan/${scanId}/results`, {
          headers: apiHeaders(false),
          credentials: 'include',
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
        setSelectedFindingKey(null);
        setActiveOsintDomain(firstDomain);
        setDossierTab('tab-overview');
      } catch (err) {
        if (!mountedRef.current) return;
        setProgress(null);
        setScanError(err instanceof Error ? err.message : 'Scan failed');
      } finally {
        clearPoll();
        if (mountedRef.current) setScanning(false);
      }
    },
    [apiHeaders, clearPoll, onScanStart, organizationId, user]
  );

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

  /**
   * Restore a scan addressed by the URL (`/scan/{id}`).
   *
   * Without this, a refresh, a shared link or a server restart would show the
   * launch form while the URL claims a scan exists. The id is the only input:
   * the backend remains the source of truth for status and results.
   */
  const loadScan = useCallback(
    async (scanId: string) => {
      if (scanId === 'demo-example-com') {
        // Demo fixture: render bundled sample data without any API call.
        setCurrentScanId(scanId);
        setCurrentData(DEMO_EXAMPLE_SCAN);
        setProgress(null);
        const demoDomain = DEMO_EXAMPLE_SCAN.findings[0]?.domain ?? null;
        setSelectedDomain(demoDomain);
        setSelectedFindingKey(null);
        setActiveOsintDomain(demoDomain);
        setDossierTab('tab-overview');
        setScanning(false);
        return;
      }
      clearPoll();
      setHasStartedScan(true);
      setScanning(true);
      setScanError(null);
      setProgress({
        scan_id: scanId,
        status: 'pending',
        progress_pct: 0,
        current_step: 'Loading scan',
        domains_total: 0,
        domains_processed: 0,
        findings_so_far: 0,
      });

      try {
        const statusUrl = `/api/scan/${encodeURIComponent(scanId)}/status`;
        const sRes = await apiFetch(statusUrl, {
          headers: apiHeaders(false),
          credentials: 'include',
        });
        if (!mountedRef.current) return;
        if (sRes.status === 404) {
          throw new Error('This scan is no longer available. Start a new scan.');
        }
        if (!sRes.ok) {
          const text = await sRes.text();
          throw new Error(`HTTP ${sRes.status} — ${text.slice(0, 200)}`);
        }
        let st = (await sRes.json()) as ScanProgressDto;

        while (st.status === 'pending' || st.status === 'running') {
          if (!mountedRef.current) return;
          setProgress(st);
          await new Promise((resolve) => window.setTimeout(resolve, 500));
          if (!mountedRef.current) return;
          const pRes = await apiFetch(statusUrl, {
            headers: apiHeaders(false),
            credentials: 'include',
          });
          if (!pRes.ok) {
            const text = await pRes.text();
            throw new Error(`HTTP ${pRes.status} — ${text.slice(0, 200)}`);
          }
          st = (await pRes.json()) as ScanProgressDto;
        }

        if (st.status === 'failed') {
          throw new Error(st.error || 'Scan failed');
        }
        setProgress(st);

        const resultsRes = await apiFetch(
          `/api/scan/${encodeURIComponent(scanId)}/results`,
          { headers: apiHeaders(false), credentials: 'include' }
        );
        if (!resultsRes.ok) {
          const text = await resultsRes.text();
          throw new Error(`HTTP ${resultsRes.status} — ${text.slice(0, 200)}`);
        }
        const results = normalizeScanResults(
          (await resultsRes.json()) as ScanResultsApiDto
        );
        if (!mountedRef.current) return;

        setCurrentScanId(scanId);
        setCurrentData(results);
        setProgress(null);
        const stored = loadScanContext(scanId, organizationId);
        if (stored) setSearchQuery(stored.query);
        const domains = new Set(results.findings.map((f) => f.domain));
        const firstDomain = results.findings[0]?.domain ?? null;
        const restoredDomain =
          stored?.domain && domains.has(stored.domain) ? stored.domain : firstDomain;
        const restoredOsintDomain =
          stored?.osintDomain && domains.has(stored.osintDomain)
            ? stored.osintDomain
            : restoredDomain;
        setSelectedDomain(restoredDomain);
        setSelectedFindingKey(null);
        setActiveOsintDomain(restoredOsintDomain);
        setDossierTab('tab-overview');
        setLastScanId(scanId, organizationId);
        saveScanContext(
          {
            scanId,
            query: stored?.query ?? '',
            domain: restoredDomain,
            osintDomain: restoredOsintDomain,
          },
          organizationId
        );
      } catch (err) {
        if (!mountedRef.current) return;
        setProgress(null);
        setScanError(
          err instanceof Error ? err.message : 'Scan could not be loaded'
        );
      } finally {
        if (mountedRef.current) setScanning(false);
      }
    },
    [apiHeaders, clearPoll, organizationId]
  );

  useEffect(() => {
    if (!initialScanId) return;
    // Only when the id in the URL changes (or on mount). State updates from
    // loadScan must not re-trigger this.
    void loadScan(initialScanId);
  }, [initialScanId, loadScan]);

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

  // The backend emits either modelled metric fields or a single business-impact
  // phrase. Render only what exists: empty "h triage / Exposure –" fragments are
  // worse than no strip at all.
  const impact = currentData?.impact;
  const impactMetrics: string[] = [];
  if (typeof impact?.triage_hours === 'number' && Number.isFinite(impact.triage_hours)) {
    impactMetrics.push(`${impact.triage_hours}h triage`);
  }
  if (impact?.exposure_low && impact?.exposure_high) {
    impactMetrics.push(`Exposure ${impact.exposure_low} – ${impact.exposure_high}`);
  }
  if (impact?.defensive_cost) {
    impactMetrics.push(`Defensive cost ${impact.defensive_cost}`);
  }
  const impactNote = impact?.business_impact ?? impact?.note ?? '';

  const techniqueBreakdown = useMemo(() => {
    const counts = new Map<string, number>();
    const add = (key: string | null | undefined) => {
      if (!key) return;
      counts.set(key, (counts.get(key) ?? 0) + 1);
    };
    for (const finding of currentData?.findings ?? []) {
      add(finding.candidate.technique ?? finding.candidate.rule);
    }
    for (const candidate of currentData?.discovery_candidates ?? []) {
      add(candidate.technique ?? candidate.rule);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [currentData]);

  const coverage = useMemo(() => {
    const findings = currentData?.findings ?? [];
    const discovery = currentData?.discovery_candidates ?? [];
    const deferred = discovery.filter((candidate) =>
      /budget/i.test(candidate.verification?.reason ?? '')
    ).length;
    // DEMO-02 canonical counts: backend `generated` is authoritative for
    // candidate records; finding records and unique finding domains are
    // distinct quantities and must never be conflated.
    const generated = typeof currentData?.generated === 'number'
      ? currentData.generated
      : findings.length + (currentData?.discovery_candidates_total ?? discovery.length);
    const uniqueDomains = new Set(findings.map((f) => f.domain.toLowerCase())).size;
    const representatives: typeof findings = [];
    const seenDomains = new Set<string>();
    for (const finding of findings) {
      const key = finding.domain.toLowerCase();
      if (!seenDomains.has(key)) {
        seenDomains.add(key);
        representatives.push(finding);
      }
    }
    return {
      generated,
      evaluated: Math.max(0, generated - deferred),
      findings: findings.length,
      uniqueDomains,
      ips: representatives.filter((finding) => (finding.facts?.a_records ?? []).length > 0).length,
      registered: representatives.filter((finding) => finding.verification?.registration === 'REGISTERED').length,
      resolving: representatives.filter((finding) => finding.verification?.dns === 'RESOLVING').length,
      unresolved: representatives.filter((finding) => finding.verification?.dns === 'NON_RESOLVING').length,
      unavailable: representatives.filter((finding) =>
        !['RESOLVING', 'NON_RESOLVING'].includes(finding.verification?.dns ?? '')
      ).length,
      deferred,
    };
  }, [currentData]);


  const filteredFindings = useMemo(
    () => filterFindings(findings, activeFilter, searchQuery),
    [findings, activeFilter, searchQuery]
  );

  // DEMO-02: domain-level groups preserving record order and stable indices.
  const findingGroups = useMemo(() => {
    const groups: { domain: string; items: { finding: (typeof findings)[number]; index: number }[] }[] = [];
    const byDomain = new Map<string, (typeof groups)[number]>();
    for (const finding of filteredFindings) {
      const key = finding.domain.toLowerCase();
      let group = byDomain.get(key);
      if (!group) {
        group = { domain: finding.domain, items: [] };
        byDomain.set(key, group);
        groups.push(group);
      }
      group.items.push({ finding, index: findings.indexOf(finding) });
    }
    return groups;
  }, [filteredFindings, findings]);
  const [collapsedDomains, setCollapsedDomains] = useState<ReadonlySet<string>>(new Set());

  const activeFinding = useMemo(() => {
    if (!findings.length) return null;
    if (selectedFindingKey) {
      const separator = selectedFindingKey.lastIndexOf('::');
      const index = Number(selectedFindingKey.slice(separator + 2));
      const byKey = findings[index];
      if (byKey && byKey.domain === selectedFindingKey.slice(0, separator)) {
        return byKey;
      }
    }
    return findings.find((f) => f.domain === selectedDomain) ?? findings[0];
  }, [findings, selectedDomain, selectedFindingKey]);

  const osintTarget = useMemo(() => {
    if (!findings.length) return null;
    return findings.find((f) => f.domain === activeOsintDomain) ?? findings[0];
  }, [findings, activeOsintDomain]);

  const driftFindings = useMemo(() => findings.filter((f) => f.drift), [findings]);

  const fetchTakedown = useCallback(
    async (domain: string, channel: string) => {
      if (!currentScanId) return;
      try {
        const res = await apiFetch(
          `/api/takedown/${encodeURIComponent(domain)}?channel=${encodeURIComponent(channel)}&scan_id=${currentScanId}`,
          { headers: apiHeaders(false), credentials: 'include' }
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
    [apiHeaders, currentScanId]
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
    const index = findings.indexOf(f);
    setSelectedFindingKey(index >= 0 ? `${f.domain}::${index}` : null);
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
    const curIdx = filteredFindings.indexOf(activeFinding as FindingDto);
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


  const hasActiveFilter = activeFilter !== 'ALL' || searchQuery.trim().length > 0;

  const handleLaunchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!brandInput.trim() || scanning) return;
    void executeScan(brandInput, scanPass, onlineEnrich, inspectWebsites);
  };

  const scanForm = (
    <div className="wb-dash-brand-bar">
      <form
        className="wb-dash-search-form"
        onSubmit={handleLaunchSubmit}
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
    </div>
  );

  const scanOptions = (
    <>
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
    </>
  );

  const exportActions = (
    <>
      <button
        type="button"
        className="btn-outline"
        disabled={!currentScanId || !currentData}
        onClick={() => {
          if (!currentScanId) return;
          triggerUrlDownload(
            resolveApiUrl(`/api/export/csv?scan_id=${currentScanId}`),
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
            resolveApiUrl(`/api/export/json?scan_id=${currentScanId}`),
            `proteus_scan_${currentScanId}.json`
          );
        }}
      >
        JSON
      </button>
    </>
  );

  return (
    <section
      id="proteus-workbench"
      className={hasStartedScan ? 'is-dashboard' : 'is-launch'}
      aria-label="PROTEUS Domain Scanner"
    >
      {!hasStartedScan ? (
        /* ============================================================
           MINIMALIST CENTERED LAUNCH BLOCK (BEFORE SCAN RUNS)
           ============================================================ */
        <div className="wb-launch-screen">
          <form className="wb-launch-card" onSubmit={handleLaunchSubmit}>
            <h2 className="wb-launch-title">Inspect a Target Domain</h2>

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

            <div
              className="wb-launch-options"
              style={{ display: 'flex', gap: 16, flexWrap: 'wrap', justifyContent: 'center' }}
            >
              <label className="toggle-switch" title="Query live public DNS and certificate data">
                <input
                  type="checkbox"
                  id="online-toggle"
                  checked={onlineEnrich}
                  onChange={(e) => setOnlineEnrich(e.target.checked)}
                />
                <span>Live DNS</span>
              </label>
              <label className="toggle-switch" title="Inspect candidate websites with the local browser service">
                <input
                  type="checkbox"
                  id="inspect-toggle"
                  checked={inspectWebsites}
                  onChange={(e) => setInspectWebsites(e.target.checked)}
                />
                <span>Inspect Sites</span>
              </label>
            </div>

            <button
              type="submit"
              id="scan-btn"
              className="wb-launch-submit"
              disabled={!brandInput.trim() || scanning || !user || !organizationId}
            >
              Scan Domain
            </button>
          </form>

          {(!user || !organizationId) && (
            <p className="wb-launch-note">
              Sign in and select an organization to run persistent scans.{' '}
              <Link to="/login">Sign in</Link>
            </p>
          )}

          {user && organizationId && scanHistory.length > 0 && (
            <div className="wb-scan-history" aria-label="Recent scans">
              <h3 className="wb-scan-history-title">
                Recent scans · {activeOrganization?.name}
              </h3>
              <ul className="wb-scan-history-list">
                {scanHistory.map((item) => (
                  <li key={item.scan_id}>
                    <Link to={`/scan/${encodeURIComponent(item.scan_id)}`}>
                      <span className="wb-scan-history-brand">{item.brand}</span>
                      <span className="wb-scan-history-meta">
                        {item.status} · {item.findings_count} findings ·{' '}
                        {new Date(item.created_at).toLocaleString()}
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      ) : (
        /* ============================================================
           FULL-SCREEN DASHBOARD (100vw ON SCAN)
           ============================================================ */
        <div className="wb-dashboard-screen">
          {controlledView !== undefined ? (
            <header className="scan-result-heading">
              <div className="scan-result-title">
                <h1>{currentData?.brand ?? 'Scan results'}</h1>
                <p role="status">
                  {initialScanId === 'demo-example-com' ? 'Demo scan' :
                    scanError ? 'Scan unavailable' : scanning ? 'Scan in progress' :
                      currentData ? 'Scan complete' : 'Loading scan…'}
                </p>
              </div>
              {currentData && currentScanId && (
                <div className="scan-result-actions" role="group" aria-label="Export scan">
                  {exportActions}
                </div>
              )}
              <details className="scan-result-options">
                <summary>Run another scan</summary>
                <div className="scan-result-options-content">
                  {scanForm}
                  <div className="wb-dash-actions">{scanOptions}</div>
                </div>
              </details>
            </header>
          ) : (
            <header className="wb-dash-topbar">
              {scanForm}
              <nav className="nav-links" role="tablist" aria-label="Workspace views">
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
                  URL Check
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeView === 'view-report'}
                  className={`nav-tab ${activeView === 'view-report' ? 'active' : ''}`}
                  onClick={() => setActiveView('view-report')}
                >
                  Report
                </button>
              </nav>

              <div className="wb-dash-actions">
                {scanOptions}
                {exportActions}

                {onBackTo3D && (
                  <button
                    type="button"
                    className="btn-back-3d"
                    title="Leave the workspace and open the How It Works walkthrough"
                    onClick={onBackTo3D}
                  >
                    <ArrowUp size={12} aria-hidden="true" />
                    <span>How It Works</span>
                  </button>
                )}
              </div>
            </header>
          )}

          {controlledView !== undefined && scanError && (
            <p className="auth-error scan-result-error" role="alert">{scanError}</p>
          )}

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
                  className="scan-progress-fill width-100"
                  style={{ width: `${Math.min(100, progress.progress_pct)}%` }}aria-live="polite"
                />
              </div>
            </div>
          )}

          {currentData && (controlledView === undefined ? activeView !== 'view-url-risk' : activeView === 'view-report') && (impactMetrics.length > 0 || impactNote) && (
            <div className="wb-scan-summary">
              <span className="wb-summary-label">Scan aggregate impact (modeled):</span>
              {impactMetrics.map((metric) => (
                <span key={metric}>{metric}</span>
              ))}
              {impactNote && <span className="wb-summary-note">{impactNote}</span>}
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
                        <span className="list-pane-count">
                          {new Set(filteredFindings.map((f) => f.domain.toLowerCase())).size}
                        </span>
                        <span className="list-pane-records-label">
                          {filteredFindings.length ===
                          new Set(filteredFindings.map((f) => f.domain.toLowerCase())).size
                            ? 'unique domains'
                            : `${filteredFindings.length} finding records`}
                        </span>
                      </div>

                      <button
                        type="button"
                        className={`filter-icon-btn${controlledView !== undefined ? ' scan-result-filter' : ''} ${hasActiveFilter ? 'is-filtered' : ''}`}
                        aria-label="Filter scanned domains"
                        aria-expanded={filterOpen}
                        onClick={() => setFilterOpen((v) => !v)}
                        title="Filter domains"
                      >
                        <SlidersHorizontal size={15} aria-hidden="true" />
                        {controlledView !== undefined && <span className="scan-result-filter-label">Filters</span>}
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

                    {currentData && techniqueBreakdown.length > 0 && (
                      <details className="detection-coverage" aria-label="Detection coverage" open={controlledView === undefined ? true : undefined}>
                        <summary className="detection-coverage-head scan-result-coverage-summary">
                          <span className="detection-coverage-title">Detection coverage</span>
                          <span className="detection-coverage-meta">
                            {coverage.generated} generated · {coverage.evaluated} evaluated ·{' '}
                            {coverage.findings} finding records · {coverage.uniqueDomains} unique{' '}
                            {coverage.uniqueDomains === 1 ? 'domain' : 'domains'}
                          </span>
                        </summary>
                        <div className="detection-coverage-chips">
                          {techniqueBreakdown.slice(0, 8).map(([key, count]) => (
                            <span className="detection-chip" key={key} title={formatTechnique(key)}>
                              {formatTechnique(key)} <b>{count}</b>
                            </span>
                          ))}
                          {techniqueBreakdown.length > 8 && (
                            <span className="detection-chip detection-chip-more">
                              +{techniqueBreakdown.length - 8} more
                            </span>
                          )}
                        </div>
                        <div className="detection-outcomes">
                          <span className="detection-outcome is-live">{coverage.ips} IP observed</span>
                          <span className="detection-outcome">{coverage.registered} registered</span>
                          <span className="detection-outcome">{coverage.resolving} resolving</span>
                          <span className="detection-outcome">{coverage.unresolved} unresolved</span>
                          <span className="detection-outcome is-unknown">{coverage.unavailable} unavailable</span>
                          <span className="detection-outcome is-deferred">{coverage.deferred} deferred</span>
                          <span className="detection-outcome">{techniqueBreakdown.length} of 18 techniques</span>
                        </div>
                      </details>
                    )}

                    <div
                      id="findings-list"
                      role="listbox"
                      aria-label="Scanned domains"
                      tabIndex={0}
                      onKeyDown={handleListKeyDown}
                    >
                      {scanError ? (
                        <div className="empty-state" style={{ color: 'var(--crit)' }}>
                          {controlledView === undefined ? `Error: ${scanError}` : 'No scan results available.'}
                        </div>
                      ) : !currentData ? (
                        <div className="empty-state">Scanning domains…</div>
                      ) : filteredFindings.length === 0 ? (
                        <div className="empty-state">
                          No domains match your filter.
                          {hasActiveFilter && (
                            <button
                              type="button"
                              className="btn-outline"
                              style={{ marginTop: 8 }}
                              onClick={() => {
                                setActiveFilter('ALL');
                                setSearchQuery('');
                              }}
                            >
                              Clear filter
                            </button>
                          )}
                        </div>
                      ) : (
                        findingGroups.flatMap((group) => {
                          const multi = group.items.length > 1;
                          const groupKey = group.domain.toLowerCase();
                          const expanded = !multi
                            || group.items.some(({ finding }) => finding === activeFinding)
                            || !collapsedDomains.has(groupKey);
                          const header = multi ? (
                            <button
                              type="button"
                              key={`group:${groupKey}`}
                              className="finding-group-header"
                              aria-expanded={expanded}
                              onClick={(e) => {
                                e.stopPropagation();
                                setCollapsedDomains((prev) => {
                                  const next = new Set(prev);
                                  if (next.has(groupKey)) next.delete(groupKey);
                                  else next.add(groupKey);
                                  return next;
                                });
                              }}
                            >
                              <span className="f-domain"><DomainWithConfusables domain={group.domain} /></span>
                              <span className="finding-group-meta">
                                {group.items.length} finding records ·{' '}
                                {[...new Set(group.items.map(({ finding }) => formatPrimaryTierShort(finding)))].join(' / ')}
                              </span>
                            </button>
                          ) : null;
                          if (!expanded) return [header];
                          return [header, ...group.items.map(({ finding: f, index }) => {
                          const isActive = activeFinding === f;
                          // CP9.1E: primary tier drives the row; legacy score is detail.
                          const primary = primaryTier(f);
                          const scoreToneClass = primary === 'UNDETERMINED'
                            ? 'tier-LOW'
                            : `tier-${primary}`;
                          const technique = f.candidate.technique ?? f.candidate.rule;
                          const statusLabel = findingStatusLabel(f);

                          return (
                            <div
                              key={`${f.domain}|${f.candidate.rule}|${technique}|${index}`}
                              role="option"
                              aria-selected={isActive}
                              className={`finding-row ${scoreToneClass} ${isActive ? 'active' : ''}${multi ? ' is-grouped-child' : ''}`}
                              onClick={() => selectFindingFromAnywhere(f)}
                            >
                              <div className="f-row-left">
                                <span className="f-domain">
                                  <DomainWithConfusables domain={f.domain} />
                                </span>
                                <span className="f-subrow">
                                  {technique && <span className="sub-label">{technique}</span>}
                                  {statusLabel && <span className="f-status-inline">{statusLabel}</span>}
                                </span>
                              </div>
                              <span className="f-score" title={`${formatPrimaryTier(f)}${isLegacyAssessment(f)
                                ? ` · legacy heuristic score ${f.score}/100`
                                : ` · evidence-aware confidence ${f.threat_assessment?.evidence_confidence_level ?? 'unknown'}`}`}>
                                {formatPrimaryTierShort(f)}
                              </span>
                            </div>
                          );
                        })];
                        })
                      )}
                    </div>
                  </div>

                  {/* Unverified hypotheses are kept separate from evidence-backed findings. */}
                  {(currentData?.discovery_candidates?.length ?? 0) > 0 && (
                    <div className="list-pane" style={{ marginTop: '0.75rem' }}>
                      <div className="list-pane-header">
                        <span>Discovery candidates (unverified)</span>
                        <span className="list-pane-count">
                          {currentData?.discovery_candidates_total_is_exact === false ? '≥' : ''}
                          {currentData?.discovery_candidates_total ??
                            currentData?.discovery_candidates?.length ?? 0}
                        </span>
                      </div>
                      <div className="empty-state" style={{ padding: '0.5rem 0.75rem' }}>
                        Generated hypotheses — not independently observed. No risk score applies.
                      </div>
                      <div style={{ maxHeight: '180px', overflowY: 'auto' }}>
                        {(currentData?.discovery_candidates ?? []).slice(0, 50).map((candidate) => (
                          <div
                            key={`${candidate.domain}|${candidate.rule}`}
                            className="finding-row"
                            title={candidate.verification?.label ?? 'Verification not recorded'}
                          >
                            <div className="f-row-left">
                              <span className="f-domain">
                                <DomainWithConfusables domain={candidate.domain} />
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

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
                                  {c.evidence_aware_highest_severity && (
                                    <div className="cluster-meta">
                                      Evidence-aware severity: {c.evidence_aware_highest_severity}
                                      {c.threat_tier_basis && c.threat_tier_basis !== 'legacy'
                                        ? ` (${c.threat_tier_basis})`
                                        : ''}
                                    </div>
                                  )}
                                </div>
                                <div className="cluster-conf">
                                  {c.members.length} domains
                                  <br />
                                  {c.threats} legacy threat flags
                                  {c.evidence_aware_highest_severity
                                    ? ` · primary ${c.evidence_aware_highest_severity}`
                                    : ''}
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
                              {f.domain} · {formatPrimaryTier(f)}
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

                                                                    <p className="quiet-note" data-provenance-standard="explicit">
                          Provenance &amp; Attribution Standard: Separate observed DNS/TLS/RDAP facts from lexical similarity; treat unverified geo or shared-host links as non-conclusive until corroborated.
                        </p>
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

            {/* VIEW 5: SINGLE-URL RISK CALCULATOR */}
            {activeView === 'view-url-risk' && (
              <UrlRiskEvaluator
                defaultBrand={currentData?.brand || brandInput}
                onRunBrandScan={(domain) => {
                  setBrandInput(domain);
                  void executeScan(domain, scanPass, onlineEnrich, inspectWebsites);
                }}
              />
            )}

            {/* VIEW 6: INVESTIGATION REPORT — generated after the analysis views. */}
            {activeView === 'view-report' && (
              <div id="view-report" className="view active">
                <div className="view-scroll-pad">
                  {organizationId && currentScanId ? (
                    <SavedInvestigationReport
                      organizationId={organizationId}
                      investigationId={currentScanId}
                      investigationLabel={currentData?.brand}
                    />
                  ) : (
                    <div className="empty-state">
                      Reports are available once a saved scan is loaded in a workspace.
                    </div>
                  )}
                </div>
              </div>
            )}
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






