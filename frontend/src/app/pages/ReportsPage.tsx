/**
 * Reports list (UIX-02): every persisted AI investigation report for the
 * active organization, over the existing GET /api/reports contract.
 *
 * Rows link back to their investigation and download the frozen PDF via
 * the same blob pattern as ReportDownloads (the endpoint is tenant-scoped
 * by header, so a plain anchor download cannot carry the organization).
 */

import { useEffect, useState, type ReactNode } from 'react';
import { apiFetch } from '../../api/client.ts';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { Link } from '../router.tsx';
import { PageHeader, StatusChip } from '../ui/primitives.tsx';
import { EmptyState, ErrorState, LoadingSkeleton } from '../ui/states.tsx';

interface ReportSummary {
  report_id: string;
  investigation_id: string;
  title: string;
  status: string;
  version: number;
  created_at: string | null;
  updated_at: string | null;
}

function reportTone(status: string): 'neutral' | 'accent' | 'success' | 'warning' | 'danger' | 'muted' {
  const value = status.trim().toUpperCase();
  if (value === 'DRAFT') return 'warning';
  if (value === 'FINAL' || value === 'COMPLETE' || value === 'PUBLISHED') return 'success';
  if (value === 'FAILED' || value === 'ERROR') return 'danger';
  return 'neutral';
}

export function ReportsPage(): ReactNode {
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;
  const [reports, setReports] = useState<ReportSummary[]>([]);
  // investigation_id -> brand, from the existing scans list. Report metadata
  // carries no domain title (titles are backend-generated with the UUID), so
  // the display title prefers the investigation's brand when known and
  // keeps the backend title + ids visible for traceability.
  const [brandByScanId, setBrandByScanId] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [statusFilter, setStatusFilter] = useState('ALL');

  useEffect(() => {
    if (!organizationId) {
      setLoading(false);
      setReports([]);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    apiFetch('/api/reports', {
      headers: { 'X-Organization-Id': organizationId },
      credentials: 'include',
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return (await response.json()) as ReportSummary[];
      })
      .then((items) => setReports(Array.isArray(items) ? items : []))
      .catch((caught: unknown) => {
        if (!controller.signal.aborted) {
          setError(caught instanceof Error ? caught.message : 'Could not load reports.');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [organizationId, attempt]);

  useEffect(() => {
    if (!organizationId) {
      setBrandByScanId({});
      return;
    }
    const controller = new AbortController();
    apiFetch('/api/scans?limit=100&offset=0', {
      headers: { 'X-Organization-Id': organizationId },
      credentials: 'include',
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) return null;
        return (await response.json()) as {
          items?: Array<{ scan_id: string; brand: string }>;
        };
      })
      .then((data) => {
        if (controller.signal.aborted || !data?.items) return;
        setBrandByScanId(
          Object.fromEntries(
            data.items
              .filter((item) => item.scan_id && item.brand)
              .map((item) => [item.scan_id, item.brand])
          )
        );
      })
      .catch(() => undefined);
    return () => controller.abort();
  }, [organizationId, attempt]);

  async function downloadPdf(report: ReportSummary): Promise<void> {
    if (!organizationId) return;
    setDownloadError(null);
    try {
      const response = await apiFetch(`/api/reports/${encodeURIComponent(report.report_id)}/pdf`, {
        credentials: 'include',
        headers: { 'X-Organization-Id': organizationId },
      });
      if (!response.ok) throw new Error('Report PDF unavailable for this workspace.');
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `proteus-report-${report.report_id}.pdf`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (caught) {
      setDownloadError(caught instanceof Error ? caught.message : 'Report download failed.');
    }
  }

  const visibleReports =
    statusFilter === 'ALL' ? reports : reports.filter((report) => report.status === statusFilter);

  return (
    <AppLayout context="Reports">
      <div className="app-page">
        <PageHeader
          title="Reports"
          description="Persisted AI investigation reports for the active organization, newest first."
        />

        {downloadError && <p className="auth-error" role="alert">{downloadError}</p>}

        {!loading && !error && reports.length > 0 && (
          <label className="quiet-note">
            Status{' '}
            <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
              <option value="ALL">All statuses</option>
              {[...new Set(reports.map((report) => report.status))].sort().map((status) => (
                <option key={status} value={status}>{status}</option>
              ))}
            </select>
          </label>
        )}

        {loading ? (
          <LoadingSkeleton label="Loading reports" lines={4} />
        ) : error ? (
          <ErrorState
            title="Could not load reports"
            description="The report list could not be read from the server."
            detail={error}
            onRetry={() => setAttempt((value) => value + 1)}
          />
        ) : reports.length === 0 ? (
          <EmptyState
            kind="no-records"
            title="No reports yet"
            description="Reports are created from an investigation's Report tab. Frozen evidence PDFs do not send notifications and use no additional AI quota on download."
            detail="Report generation uses the AI report pipeline for the active organization; if AI is disabled for this organization, report creation is unavailable (not configured/disabled), which is different from having no reports."
            action={
              <Link to="/history" className="btn-inline-action">
                Open investigations
              </Link>
            }
          />
        ) : (
          <div className="table-scroll">
            <table className="app-table">
              <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
                {visibleReports.length} report(s)
              </caption>
              <thead>
                <tr>
                  <th scope="col">Title</th>
                  <th scope="col">Status</th>
                  <th scope="col">Version</th>
                  <th scope="col">Created</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {visibleReports.map((report) => {
                  const brand = brandByScanId[report.investigation_id];
                  return (
                  <tr key={report.report_id} title={`Report ${report.report_id} · Investigation ${report.investigation_id}`}>
                    <td>
                      {brand ? (
                        <>
                          <strong>{brand}</strong>
                          <span className="quiet-note" style={{ display: 'block', marginTop: 2 }}>
                            Investigation report
                          </span>
                        </>
                      ) : (
                        report.title || report.report_id
                      )}
                    </td>
                    <td><StatusChip tone={reportTone(report.status)}>{report.status}</StatusChip></td>
                    <td>v{report.version}</td>
                    <td>{report.created_at ? new Date(report.created_at).toLocaleString() : '—'}</td>
                    <td>
                      <span className="ui-row-actions">
                        <Link
                          to={`/scan/${encodeURIComponent(report.investigation_id)}?view=view-report`}
                          className="btn-inline-action"
                        >
                          Open investigation
                        </Link>
                        <button
                          type="button"
                          className="btn-inline-action"
                          onClick={() => void downloadPdf(report)}
                        >
                          Download PDF
                        </button>
                      </span>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppLayout>
  );
}
