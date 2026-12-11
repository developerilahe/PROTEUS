/** Authenticated, organization-scoped scan history (CP6.2). */
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';

import { apiFetch } from '../../api/client.ts';
import type { ScanHistoryResponseDto } from '../../types/proteus-api.ts';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { Link } from '../router.tsx';

const PAGE_SIZE = 20;

export function HistoryPage(): ReactNode {
  const { activeOrganization, status: organizationStatus } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;
  const [items, setItems] = useState<ScanHistoryResponseDto['items']>([]);
  const [nextOffset, setNextOffset] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const requestId = useRef(0);
  const controller = useRef<AbortController | null>(null);

  const load = useCallback(
    async (offset: number, append: boolean) => {
      if (!organizationId) return;
      const id = ++requestId.current;
      controller.current?.abort();
      const active = new AbortController();
      controller.current = active;
      setLoading(true);
      setError(null);
      if (!append) setItems([]);
      try {
        const response = await apiFetch(
          `/api/scans?limit=${PAGE_SIZE}&offset=${offset}`,
          { headers: { 'X-Organization-Id': organizationId }, signal: active.signal }
        );
        if (id !== requestId.current) return;
        if (!response.ok) {
          setError(
            response.status === 403
              ? 'You do not have access to this workspace.'
              : 'Could not load scan history.'
          );
          return;
        }
        const data = (await response.json()) as ScanHistoryResponseDto;
        if (id !== requestId.current) return;
        setItems((previous) => (append ? [...previous, ...data.items] : data.items));
        setNextOffset(data.next_offset);
      } catch (caught) {
        if (id === requestId.current && caught instanceof Error && caught.name !== 'AbortError') {
          setError('Could not load scan history.');
        }
      } finally {
        if (id === requestId.current) setLoading(false);
      }
    },
    [organizationId]
  );

  useEffect(() => {
    requestId.current += 1;
    controller.current?.abort();
    setItems([]);
    setNextOffset(null);
    setError(null);
    if (organizationStatus === 'ready' && organizationId) {
      void load(0, false);
    } else if (organizationStatus === 'error') {
      // A failed organization lookup is terminal: never leave the page on an
      // indefinite loading state while the session itself is still valid.
      setLoading(false);
      setError('Could not load organizations. Select a workspace to view scan history.');
    } else if (organizationStatus === 'ready') {
      setLoading(false);
    }
    return () => controller.current?.abort();
  }, [organizationId, organizationStatus, load]);

  return (
    <AppLayout context="Scan history">
      <div className="app-page app-page--narrow">
      <section className="auth-card history-card" aria-labelledby="history-title">
        <h1 id="history-title" className="auth-title">Scan history</h1>
        <p className="auth-lede">
          Scans saved for the active organization. Opening a scan re-reads it from the server.
        </p>

        {error && (
          <p className="auth-error" role="alert">
            {error}
          </p>
        )}

        {loading && items.length === 0 && (
          <p className="auth-note" role="status">Loading scan history…</p>
        )}

        {!loading && !error && items.length === 0 && (
          <p className="auth-note">
            No scans have been saved in this workspace yet.{' '}
            <Link to="/dashboard">Start a scan</Link>.
          </p>
        )}

        {items.length > 0 && (
          <ul className="history-list">
            {items.map((item) => (
              <li key={item.scan_id} className="history-item">
                <Link to={`/scan/${encodeURIComponent(item.scan_id)}`} className="history-link">
                  <span className="history-brand">{item.brand}</span>
                  <span className="history-meta">
                    {item.status} · {item.findings_count} findings ·{' '}
                    {new Date(item.created_at).toLocaleString()}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}

        {nextOffset !== null && (
          <button
            type="button"
            className="auth-submit"
            disabled={loading}
            onClick={() => void load(nextOffset, true)}
          >
            {loading ? 'Loading…' : 'Load more'}
          </button>
        )}
      </section>
      </div>
    </AppLayout>
  );
}
