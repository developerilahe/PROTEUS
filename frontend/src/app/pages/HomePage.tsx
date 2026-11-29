/**
 * Public home route: kinetic 3D hero, interactive specimen,
 * scanner workbench, and minimal editorial architecture/licensing index.
 *
 * A scan started here navigates to `/scan/{id}` once the backend returns an
 * id, so the workspace is addressable, refreshable and shareable. When live
 * authentication is unavailable, it computes real client-side domain
 * permutations with an explicit preview provenance banner.
 */

import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { readCsrfToken } from '../../api/auth.ts';
import { apiFetch } from '../../api/client.ts';
import { buildScanRequest } from '../../api/normalize.ts';
import { DemoDashboardPreview } from '../../components/DemoDashboardPreview.tsx';
import {
  EvidenceArchitectureSection,
  EvidenceProofSection,
  ProteusClosingSection,
  ScannerPreviewStage,
  type ScannerPreviewSession,
} from '../../components/ProteusLandingSections.tsx';
import {
  ProteusWorkbench,
  type WorkbenchScanLaunchStatus,
} from '../../components/ProteusWorkbench.tsx';
import { ProteusVoxelHero } from '../../components/ProteusVoxelHero.tsx';
import { ScannerCenterpiece } from '../../components/ScannerCenterpiece.tsx';
import { ScrollDepthStage } from '../../components/ScrollDepthStage.tsx';
import { generatePermutations, parseAndValidateDomain } from '../../lib/permutations.ts';
import { useAuth } from '../auth/AuthProvider.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { navigate } from '../router.tsx';
import { saveLaunchPrefs, saveScanContext, setLastScanId } from '../scanContext.ts';

function scrollToSampleCase(): void {
  document
    .getElementById('demo-dashboard')
    ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

export function HomePage(): ReactNode {
  const { user } = useAuth();
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;

  const scannerBandRef = useRef<HTMLDivElement | null>(null);
  const mountedRef = useRef<boolean>(true);
  const focusTimerRef = useRef<number | null>(null);
  const activeAbortRef = useRef<AbortController | null>(null);

  const [target, setTarget] = useState<string>('');
  const [validationError, setValidationError] = useState<string | null>(null);
  const [focusInputNonce, setFocusInputNonce] = useState<number>(0);
  const [previewSession, setPreviewSession] = useState<ScannerPreviewSession>({ mode: 'idle' });

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      activeAbortRef.current?.abort();
      if (focusTimerRef.current !== null) {
        window.clearTimeout(focusTimerRef.current);
      }
    };
  }, []);

  const triggerFocusInput = useCallback(() => {
    setFocusInputNonce((n) => n + 1);
  }, []);

  const scrollToScanner = useCallback(() => {
    scannerBandRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    if (focusTimerRef.current !== null) {
      window.clearTimeout(focusTimerRef.current);
    }
    focusTimerRef.current = window.setTimeout(() => {
      if (mountedRef.current) triggerFocusInput();
    }, 350);
  }, [triggerFocusInput]);

  const handleTargetChange = useCallback((nextTarget: string) => {
    setTarget(nextTarget);
    setValidationError(null);
  }, []);

  const handleSelectSampleTarget = useCallback(
    (domain: string) => {
      setTarget(domain);
      setValidationError(null);
      triggerFocusInput();
    },
    [triggerFocusInput]
  );

  const handleResetScan = useCallback(() => {
    activeAbortRef.current?.abort();
    activeAbortRef.current = null;
    setPreviewSession({ mode: 'idle' });
    setValidationError(null);
    triggerFocusInput();
  }, [triggerFocusInput]);

  const handleStartScan = useCallback(
    async ({
      target: rawTarget,
      pass,
      online,
      inspect,
    }: {
      target: string;
      pass: 1 | 2;
      online: boolean;
      inspect: boolean;
    }) => {
      const parsedRes = parseAndValidateDomain(rawTarget);
      if (!parsedRes.ok) {
        setValidationError(parsedRes.error);
        triggerFocusInput();
        return;
      }

      setValidationError(null);
      setTarget(parsedRes.domain.unicode);

      if (!user || !organizationId) {
        const result = generatePermutations(parsedRes.domain);
        setPreviewSession({
          mode: 'preview',
          result,
          provenanceReason: 'Requires sign-in',
        });
        return;
      }

      activeAbortRef.current?.abort();
      const controller = new AbortController();
      activeAbortRef.current = controller;

      setPreviewSession({
        mode: 'live-starting',
        domain: parsedRes.domain,
        progress: {
          scan_id: '',
          status: 'pending',
          progress_pct: 12,
          current_step: 'Submitting authenticated scan',
          domains_total: 0,
          domains_processed: 0,
          findings_so_far: 0,
        },
      });

      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Organization-Id': organizationId,
      };
      const csrf = readCsrfToken();
      if (csrf) headers['X-CSRF-Token'] = csrf;

      try {
        const res = await apiFetch('/api/scan', {
          method: 'POST',
          headers,
          credentials: 'include',
          signal: controller.signal,
          body: JSON.stringify(
            buildScanRequest(parsedRes.domain.ascii, pass, online, inspect)
          ),
        });

        if (!mountedRef.current || controller.signal.aborted) return;

        if (res.ok) {
          const startData = (await res.json()) as { scan_id?: string };
          if (startData.scan_id) {
            setLastScanId(startData.scan_id, organizationId);
            saveLaunchPrefs(
              {
                brand: parsedRes.domain.unicode,
                pass,
                online,
                inspect,
              },
              organizationId
            );
            saveScanContext(
              {
                scanId: startData.scan_id,
                query: '',
                domain: null,
                osintDomain: null,
              },
              organizationId
            );
            setPreviewSession({ mode: 'idle' });
            navigate(`/scan/${encodeURIComponent(startData.scan_id)}`);
            return;
          }
        }

        if (res.status === 400 || res.status === 422 || res.status === 429) {
          let detail = `Scan rejected (HTTP ${res.status}).`;
          try {
            const errBody = (await res.json()) as { detail?: string; message?: string };
            if (typeof errBody.detail === 'string' && errBody.detail.trim()) {
              detail = errBody.detail;
            } else if (typeof errBody.message === 'string' && errBody.message.trim()) {
              detail = errBody.message;
            }
          } catch {
            // Keep default HTTP rejection message
          }
          setPreviewSession({ mode: 'idle' });
          setValidationError(detail);
          triggerFocusInput();
          return;
        }

        const result = generatePermutations(parsedRes.domain);
        setPreviewSession({
          mode: 'preview',
          result,
          provenanceReason:
            res.status === 401 || res.status === 403
              ? 'Authentication required'
              : `Backend unavailable (HTTP ${res.status})`,
        });
      } catch {
        if (!mountedRef.current || controller.signal.aborted) return;
        const result = generatePermutations(parsedRes.domain);
        setPreviewSession({
          mode: 'preview',
          result,
          provenanceReason: 'Backend unreachable',
        });
      }
    },
    [organizationId, triggerFocusInput, user]
  );

  const launchStatus: WorkbenchScanLaunchStatus =
    previewSession.mode === 'live-starting'
      ? 'scanning'
      : previewSession.mode === 'preview'
        ? 'results'
        : validationError
          ? 'error'
          : 'idle';

  const hasActivePreview = previewSession.mode !== 'idle';

  return (
    <div className="proteus-home-canvas">
      <ScrollDepthStage />

      <ProteusVoxelHero
        onInvestigateDomain={scrollToScanner}
        onInspectSampleCase={scrollToSampleCase}
      />

      <EvidenceArchitectureSection
        onOpenHowItWorks={() => navigate('/how-it-works')}
      />

      <div ref={scannerBandRef} className="proteus-scanner-band">
        <ScannerCenterpiece
          target={target}
          onSelectTarget={handleSelectSampleTarget}
          hasActivePreview={hasActivePreview}
          previewContent={
            hasActivePreview ? (
              <ScannerPreviewStage session={previewSession} onResetScan={handleResetScan} />
            ) : null
          }
        >
          <ProteusWorkbench
            target={target}
            onTargetChange={handleTargetChange}
            onStartScan={handleStartScan}
            scanStatus={launchStatus}
            validationError={validationError}
            focusInputNonce={focusInputNonce}
            onScanStart={(scanId) => navigate(`/scan/${encodeURIComponent(scanId)}`)}
            onBackTo3D={() => navigate('/how-it-works')}
          />
        </ScannerCenterpiece>
      </div>

      <DemoDashboardPreview onJumpToScanner={scrollToScanner} />

      <EvidenceProofSection onInvestigateDomain={scrollToScanner} />

      <ProteusClosingSection
        onSelectScanner={scrollToScanner}
        onOpenHowItWorks={() => navigate('/how-it-works')}
      />
    </div>
  );
}

