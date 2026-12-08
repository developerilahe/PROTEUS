import { useEffect, useState, type ReactNode } from 'react';
import { apiFetch } from '../../api/client.ts';
import { readCsrfToken } from '../../api/auth.ts';
import { deliveryStatus, reportPath } from '../../lib/delivery.ts';

interface Integration {
  id: string; kind: string; destination: string; event_types: string[];
  enabled: boolean; authorized: boolean; version: number; credential_configured: boolean;
}
interface Delivery {
  id: string; state: string; attempt: number; last_code: string | null; created_at: string;
}

async function request<T>(org: string, path: string, method = 'GET', body?: unknown): Promise<T> {
  const headers: Record<string, string> = { 'X-Organization-Id': org, Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET') headers['X-CSRF-Token'] = readCsrfToken() ?? '';
  const response = await apiFetch(path, { method, headers, credentials: 'include',
    body: body === undefined ? undefined : JSON.stringify(body) });
  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    throw new Error(typeof payload.detail === 'string' ? payload.detail : `HTTP ${response.status}`);
  }
  return response.json() as Promise<T>;
}

export function ReportDownloads({ organizationId, kind, sourceId }: {
  organizationId: string; kind: string; sourceId: string;
}): ReactNode {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function download(format: string) {
    setBusy(true); setError('');
    try {
      const response = await apiFetch(reportPath(organizationId, kind, sourceId, format),
        { credentials: 'include', headers: { 'X-Organization-Id': organizationId } });
      if (!response.ok) throw new Error('Report unavailable: check source permissions and evidence.');
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url; link.download = `proteus-report.${format}`; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Report failed');
    } finally { setBusy(false); }
  }
  return <div className="report-downloads" aria-label="Evidence-backed report downloads">
    <p className="quiet-note">Frozen permitted evidence. AI narrative is advisory; downloads do not send notifications.</p>
    <div className="report-downloads-actions">
      {['json', 'csv', 'pdf', 'stix'].map(format =>
        <button type="button" key={format} className="btn-inline-action" disabled={busy || !sourceId}
          onClick={() => void download(format)}>Download {format.toUpperCase()} report</button>)}
    </div>
    {error && <p role="alert">{error}</p>}
  </div>;
}

export function IntegrationSettings({ organizationId, canManage }: {
  organizationId: string; canManage: boolean;
}): ReactNode {
  const base = `/api/organizations/${encodeURIComponent(organizationId)}`;
  const [items, setItems] = useState<Integration[]>([]);
  const [history, setHistory] = useState<Delivery[]>([]);
  const [target, setTarget] = useState('');
  const [kind, setKind] = useState('webhook');
  const [subscriptions, setSubscriptions] = useState(['monitoring.observation']);
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [authorized, setAuthorized] = useState<Record<string, boolean>>({});
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [reportKind, setReportKind] = useState('investigation');
  const [source, setSource] = useState('');
  async function refresh() {
    const [configs, deliveries] = await Promise.all([
      request<{items: Integration[]}>(organizationId, `${base}/integrations`),
      request<{items: Delivery[]}>(organizationId, `${base}/deliveries`),
    ]);
    setItems(configs.items); setHistory(deliveries.items);
  }
  useEffect(() => {
    let active = true;
    Promise.all([
      request<{items: Integration[]}>(organizationId, `${base}/integrations`),
      request<{items: Delivery[]}>(organizationId, `${base}/deliveries`),
    ]).then(([configs, deliveries]) => {
      if (active) { setItems(configs.items); setHistory(deliveries.items); }
    }).catch(caught => { if (active) setError(String(caught)); });
    return () => { active = false; };
  }, [organizationId, base]);
  async function mutate(path: string, method: string, body?: unknown) {
    setBusy(true); setError('');
    try { await request(organizationId, path, method, body); await refresh(); }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Request failed'); }
    finally { setBusy(false); }
  }
  return <section aria-label="Reporting and SOC integrations">
    <h2>Reporting and SOC integrations</h2>
    <p>Disabled by default. Configuration is not a live connectivity test.
      Delivery is at least once; receivers must deduplicate stable delivery IDs.</p>
    {error && <p role="alert">{error}</p>}
    {canManage && <form onSubmit={event => { event.preventDefault(); void mutate(`${base}/integrations`, 'POST',
      { kind, destination: target, event_types: subscriptions }); }}>
      <label>Integration type <select value={kind} onChange={e => setKind(e.target.value)}>
        <option value="webhook">Signed HTTPS webhook</option><option value="siem">Generic SIEM JSON</option>
        <option value="smtp">Constrained SMTP</option></select></label>
      <label>Destination <input required value={target} onChange={e => setTarget(e.target.value)} /></label>
      {['monitoring.observation', 'case.activity'].map(eventType =>
        <label key={eventType}><input type="checkbox" checked={subscriptions.includes(eventType)}
          onChange={e => setSubscriptions(e.target.checked ? [...subscriptions, eventType]
            : subscriptions.filter(value => value !== eventType))} />{eventType}</label>)}
      <button disabled={busy || !subscriptions.length}>Create disabled integration</button>
    </form>}
    {items.map(item => <article key={item.id}>
      <h3>{item.kind}: {item.destination}</h3>
      <p>{item.enabled ? 'Enabled — live connectivity not verified' : 'Disabled'} ·
        {item.credential_configured ? ' Credential configured' : ' No credential'}</p>
      {canManage && <>
        <label>Write-only signing secret / SMTP password
          <input type="password" autoComplete="new-password" value={secrets[item.id] ?? ''}
            onChange={e => setSecrets({ ...secrets, [item.id]: e.target.value })} /></label>
        <button disabled={busy || !(secrets[item.id]?.length >= 32)} onClick={() => {
          const secret = secrets[item.id]; setSecrets({ ...secrets, [item.id]: '' });
          void mutate(`${base}/integrations/${item.id}/credential`, 'POST', { version: item.version, secret });
        }}>Replace credential</button>
        <button disabled={busy || !item.credential_configured}
          onClick={() => void mutate(`${base}/integrations/${item.id}/credential?version=${item.version}`, 'DELETE')}>
          Revoke integration credential</button>
        <label><input type="checkbox" checked={authorized[item.id] ?? false}
          onChange={e => setAuthorized({ ...authorized, [item.id]: e.target.checked })} />
          I authorize transmission of permitted subscribed events to this destination</label>
        <button disabled={busy || (!item.enabled && (!authorized[item.id] || !item.credential_configured))}
          onClick={() => void mutate(`${base}/integrations/${item.id}`, 'PATCH',
            { version: item.version, enabled: !item.enabled, authorized: !item.enabled })}>
          {item.enabled ? 'Disable delivery' : 'Activate authorized delivery'}</button>
      </>}
    </article>)}
    <h3>Delivery history</h3>
    <button disabled={busy} onClick={() => void refresh().catch(caught => setError(String(caught)))}>Refresh delivery history</button>
    {history.length === 0 && <p>No deliveries recorded.</p>}
    {history.map(item => <div key={item.id}>
      <p>{item.id} · {deliveryStatus(item.state)} · Attempts: {item.attempt} · {item.last_code}</p>
      {canManage && ['retry_scheduled', 'terminal_failure'].includes(item.state) && item.attempt < 8 &&
        <button disabled={busy} onClick={() => void mutate(`${base}/deliveries/${item.id}/retry`, 'POST')}>Retry delivery</button>}
    </div>)}
    <h3>Evidence-backed reports</h3>
    <label>Report kind <select value={reportKind} onChange={e => setReportKind(e.target.value)}>
      {['investigation', 'case', 'monitoring', 'history', 'relationship', 'executive', 'technical'].map(value =>
        <option key={value} value={value}>{value}</option>)}</select></label>
    <label>Persisted source ID <input value={source} onChange={e => setSource(e.target.value)} /></label>
    <ReportDownloads organizationId={organizationId} kind={reportKind} sourceId={source} />
  </section>;
}
