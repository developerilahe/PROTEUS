import { useEffect, useRef, useState } from 'react';
import { apiFetch } from '../api/client.ts';
import { readCsrfToken } from '../api/auth.ts';

interface Report {
  report_id: string;
  investigation_id: string;
  title: string;
  version: number;
  latest_version: number;
  status: string;
  generated_at: string | null;
  narrative: Record<string, unknown>;
  editable: boolean;
  stale: boolean;
  limitations: string[];
  history: { version: number; status: string; created_at: string }[];
}

export function SavedInvestigationReport({ organizationId, investigationId }: {
  organizationId: string; investigationId: string;
}) {
  const [open, setOpen] = useState(false);
  const [reports, setReports] = useState<Report[]>([]);
  const [report, setReport] = useState<Report | null>(null);
  const [draft, setDraft] = useState<Record<string, unknown>>({});
  const [mode, setMode] = useState('executive');
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const sequence = useRef(0);
  const headers = { 'X-Organization-Id': organizationId };
  useEffect(() => {
    sequence.current++;
    setReport(null); setReports([]); setOpen(false); setDraft({});
    setError(''); setMessage(''); setBusy(false);
    return () => { sequence.current++; };
  }, [organizationId, investigationId]);

  async function request(path: string, init: RequestInit = {}) {
    const response = await apiFetch(path, {
      credentials: 'include', ...init, headers: { ...headers, ...init.headers },
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => null);
      throw new Error(typeof detail?.detail === 'string' ? detail.detail : `Request failed (${response.status})`);
    }
    return response;
  }
  async function load(id: string, version?: number) {
    const value = await (await request(`/api/reports/${id}${version ? `?version=${version}` : ''}`)).json() as Report;
    return value;
  }
  async function run(action: () => Promise<void>) {
    const current = ++sequence.current;
    setBusy(true); setError(''); setMessage('');
    try { await action(); }
    catch (err) { if (current === sequence.current) setError(err instanceof Error ? err.message : 'Report unavailable'); }
    finally { if (current === sequence.current) setBusy(false); }
  }
  function display(value: Report) { setReport(value); setDraft(value.narrative || {}); }
  async function openReport() {
    setOpen(true);
    const identity = sequence.current;
    const values = await (await request('/api/reports')).json() as Report[];
    if (identity !== sequence.current) return;
    const filtered = values.filter(item => item.investigation_id === investigationId);
    setReports(filtered);
    if (filtered.length) {
      const value = await load(filtered[0].report_id);
      if (identity === sequence.current) display(value);
    }
  }
  async function createReport() {
    setCreating(true); setError(''); setMessage('');
    const identity = sequence.current;
    try {
      const created = await (await request('/api/reports', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': readCsrfToken() || '',
        },
        body: JSON.stringify({ investigation_id: investigationId }),
      })).json() as { report_id: string };
      if (identity !== sequence.current) return;
      setOpen(true);
      const values = await (await request('/api/reports')).json() as Report[];
      if (identity !== sequence.current) return;
      const filtered = values.filter(item => item.investigation_id === investigationId);
      setReports(filtered);
      const value = await load(created.report_id);
      if (identity === sequence.current) {
        display(value);
        setMessage('AI report generated and saved. Review the evidence references before finalizing.');
      }
    } catch (err) {
      if (identity === sequence.current) setError(err instanceof Error ? err.message : 'Report generation failed');
    } finally {
      if (identity === sequence.current) setCreating(false);
    }
  }
  async function save(finalize = false, refresh = false) {
    if (!report) return;
    const identity = sequence.current;
    await request(`/api/reports/${report.report_id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': readCsrfToken() || '' },
      body: JSON.stringify({ narrative: draft, expected_version: report.latest_version,
        finalize, refresh_snapshot: refresh }),
    });
    const value = await load(report.report_id);
    if (identity === sequence.current) {
      display(value); setMessage(finalize ? 'Report finalized.' : 'New report version saved.');
    }
  }
  async function download() {
    if (!report) return;
    const identity = sequence.current;
    const response = await request(`/api/reports/${report.report_id}/pdf?version=${report.version}&mode=${mode}`);
    const blob = await response.blob();
    if (identity !== sequence.current) return;
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url; link.download = `proteus-report-v${report.version}-${mode}.pdf`;
    link.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setMessage('PDF downloaded. No additional AI quota used.');
  }
  return <section className="ai-report-card" aria-label="Saved investigation report">
    <div className="ai-report-head">
      <div className="ai-report-copy">
        <h3 className="ai-block-title">Saved investigation report</h3>
        <p className="ai-disclaimer">Review saved evidence and narrative. PDF export uses no additional AI quota.</p>
      </div>
      <div className="ai-report-actions">
        <button className="btn-inline-action" disabled={busy || creating} onClick={() => void run(openReport)}>Open saved report</button>
        <button className="btn-inline-action" disabled={busy || creating} onClick={() => void createReport()}>
          {creating ? 'Generating AI report…' : 'Generate AI report'}
        </button>
      </div>
    </div>
    {(busy || creating) && <p role="status">{creating ? 'Generating AI report…' : 'Loading report…'}</p>}
    {error && <p role="alert">{error}</p>}
    {message && <p role="status">{message}</p>}
    {open && !busy && reports.length === 0 && <p>No saved report exists for this investigation.</p>}
    {open && report && <>
      <label>Report <select aria-label="Saved report" disabled={busy} value={report.report_id}
        onChange={e => { const id = e.target.value; void run(async () => {
          const identity = sequence.current; const value = await load(id);
          if (identity === sequence.current) display(value);
        }); }}>
        {reports.map(r => <option key={r.report_id} value={r.report_id}>{r.title}</option>)}
      </select></label>
      <h4>{report.title}</h4>
      <p>Version {report.version} · {report.status} · Generated {report.generated_at || 'Not recorded'}</p>
      {report.stale && <p role="status">Stale report: investigation evidence has changed. Historical exports retain the selected snapshot.</p>}
      {report.limitations?.map(text => <p key={text}>{text}</p>)}
      <label>Version <select aria-label="Report version" disabled={busy} value={report.version}
        onChange={e => { const version = Number(e.target.value); void run(async () => {
          const identity = sequence.current; const value = await load(report.report_id, version);
          if (identity === sequence.current) display(value);
        }); }}>
        {report.history.map(v => <option key={v.version} value={v.version}>v{v.version} · {v.status}</option>)}
      </select></label>
      {Object.entries(draft).filter(([, value]) => typeof value === 'string').map(([key, value]) =>
        <label key={key} style={{ display: 'block', marginTop: 12 }}>
          {key.replaceAll('_', ' ')}
          <textarea aria-label={`Report ${key.replaceAll('_', ' ')}`} className="ai-ask-input"
            style={{ width: '100%' }} rows={4} value={String(value)}
            readOnly={!report.editable || busy}
            onChange={e => setDraft({ ...draft, [key]: e.target.value })} />
        </label>)}
      {Object.entries(draft).filter(([, value]) => Array.isArray(value) && value.every(v => typeof v === 'string'))
        .map(([key, value]) => <label key={key} style={{ display: 'block', marginTop: 12 }}>
          {key.replaceAll('_', ' ')} (one per line)
          <textarea aria-label={`Report ${key.replaceAll('_', ' ')}`} className="ai-ask-input"
            style={{ width: '100%' }} rows={4} value={(value as string[]).join('\n')}
            readOnly={!report.editable || busy}
            onChange={e => setDraft({ ...draft, [key]: e.target.value.split('\n').filter(Boolean) })} />
        </label>)}
      {report.editable && <div>
        <button disabled={busy} onClick={() => void run(() => save())}>Save draft version</button>
        <button disabled={busy} onClick={() => void run(() => save(false, true))}>Save with current evidence</button>
        <button disabled={busy} onClick={() => void run(() => save(true))}>Finalize report</button>
      </div>}
      <label>Presentation <select aria-label="Report presentation" value={mode} disabled={busy}
        onChange={e => setMode(e.target.value)}>
        <option value="executive">Executive</option><option value="detailed">Detailed</option>
      </select></label>
      <button disabled={busy} onClick={() => void run(download)}>Download selected PDF</button>
    </>}
  </section>;
}
