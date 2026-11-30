/** DIE-14: bounded analyst case queue and case workspace (additive). */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';

import { readCsrfToken } from '../../api/auth.ts';
import { apiFetch } from '../../api/client.ts';
import { DomainAiPanel } from '../../components/DomainAiPanel.tsx';
import { ReportDownloads } from './IntegrationSettings.tsx';
import {
  CASE_ENDPOINTS,
  CASE_NONE_RECORDED,
  CASE_SCOPE_NOTE,
  CASE_UNAVAILABLE,
  alertToCaseKey,
  allowedTransitions,
  caseAiContext,
  caseAssignee,
  caseEvidenceTimeline,
  caseId,
  casePriority,
  caseStatus,
  caseTaskSummary,
  checkDisposition,
  filterCases,
  findingForCase,
  presentCaseText,
  type CaseDto,
  type CaseEnvelopeDto,
  type CaseFilters,
  type CaseLinkDto,
} from '../../lib/cases.ts';
import {
  ORG_AI_ENDPOINTS,
  ORG_AI_MODE_NOTICE,
  normalizeOrgAiSettings,
  orgAiStateSummary,
  orgAiStatusNotice,
  type OrgAiStateSummary,
} from '../../lib/orgAi.ts';
import { useAuth } from '../auth/AuthProvider.tsx';
import { AppLayout } from '../layouts/AppLayout.tsx';
import { useOrganizations } from '../organizations/OrganizationProvider.tsx';
import { useQueryParam } from '../router.tsx';

const TABLE_STYLE = { width: '100%', borderCollapse: 'collapse', fontSize: 12 } as const;
const CELL_STYLE = { padding: '6px 0', verticalAlign: 'top' } as const;
const GRID_STYLE = {
  display: 'grid',
  gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 340px), 1fr))',
  gap: 12,
} as const;

function extractCases(payload: unknown): CaseDto[] {
  if (Array.isArray(payload)) return payload as CaseDto[];
  const envelope = payload as CaseEnvelopeDto | null;
  return Array.isArray(envelope?.cases) ? envelope.cases : envelope?.items ?? [];
}

function linkRows(links: CaseLinkDto[] | null | undefined): Array<[string, string, string]> {
  return (links ?? []).map((link) => [
    String(link.kind ?? link.investigation_id ?? link.alert_id ?? link.finding_id ?? 'link'),
    String(link.id ?? link.investigation_id ?? link.alert_id ?? link.finding_id ?? link.entity ?? CASE_UNAVAILABLE),
    `${presentCaseText(link.label)} · ${presentCaseText(link.status)}`,
  ]);
}

function LinkTable({ title, rows }: { title: string; rows: Array<[string, string, string]> }) {
  return (
    <section>
      <div className="section-title">{title}</div>
      <table style={TABLE_STYLE}>
        <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
          {title} — {rows.length ? `${rows.length} linked item(s)` : CASE_NONE_RECORDED}
        </caption>
        <thead>
          <tr>
            <th scope="col" style={{ textAlign: 'left' }}>Type</th>
            <th scope="col" style={{ textAlign: 'left' }}>Reference</th>
            <th scope="col" style={{ textAlign: 'left' }}>Detail</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr><td colSpan={3} style={CELL_STYLE}>{CASE_NONE_RECORDED}</td></tr>
          ) : rows.map(([kind, reference, detail], index) => (
            <tr key={`${kind}-${reference}-${index}`} style={{ borderTop: '1px solid var(--border)' }}>
              <td style={CELL_STYLE}>{presentCaseText(kind)}</td>
              <td style={CELL_STYLE}>{presentCaseText(reference)}</td>
              <td style={CELL_STYLE}>{detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

export function CasesPage(): ReactNode {
  const { user } = useAuth();
  const { activeOrganization, status: organizationStatus } = useOrganizations();
  const organizationId = activeOrganization?.id ?? null;
  const [selectedParam, setSelectedParam] = useQueryParam('case', '');
  const [cases, setCases] = useState<CaseDto[]>([]);
  const [detail, setDetail] = useState<CaseDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionNote, setActionNote] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [filters, setFilters] = useState<CaseFilters>({ status: 'ALL', priority: 'ALL', assignee: 'ALL' });
  const [commentDraft, setCommentDraft] = useState('');
  const [taskDraft, setTaskDraft] = useState('');
  const [disposition, setDisposition] = useState('');
  const [justification, setJustification] = useState('');
  const [evidenceSelection, setEvidenceSelection] = useState<string[]>([]);
  const [alertId, setAlertId] = useState('');
  const [alertTargetCase, setAlertTargetCase] = useState('');
  const [orgAiState, setOrgAiState] = useState<OrgAiStateSummary | null>(null);

  const headers = useCallback((mutation = false): Record<string, string> => {
    const result: Record<string, string> = {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-Organization-Id': organizationId ?? '',
    };
    if (mutation) {
      const csrf = readCsrfToken();
      if (csrf) result['X-CSRF-Token'] = csrf;
    }
    return result;
  }, [organizationId]);

  const loadList = useCallback(async () => {
    if (!organizationId) return;
    try {
      const response = await apiFetch(CASE_ENDPOINTS.list, { headers: headers(), credentials: 'include' });
      if (!response.ok) {
        setError(response.status === 403
          ? 'You do not have access to this workspace.'
          : 'Cases are UNAVAILABLE for this workspace.');
        setCases([]);
        return;
      }
      setCases(extractCases(await response.json()));
      setError(null);
    } catch {
      setCases([]);
      setError('Cases are UNAVAILABLE — the case queue could not be loaded.');
    }
  }, [headers, organizationId]);

  const loadDetail = useCallback(async (id: string) => {
    if (!organizationId || !id) return;
    try {
      const response = await apiFetch(CASE_ENDPOINTS.detail(id), {
        headers: headers(),
        credentials: 'include',
      });
      if (!response.ok) {
        setDetail(null);
        setActionNote('Case details are UNAVAILABLE for this selector.');
        return;
      }
      const next = (await response.json()) as CaseDto;
      setDetail(next);
      setDisposition(String(next.disposition ?? ''));
      setJustification(String(next.justification ?? next.disposition_justification ?? ''));
      setEvidenceSelection(next.disposition_evidence_ids ?? next.evidence_refs ?? []);
    } catch {
      setDetail(null);
      setActionNote('Case details are UNAVAILABLE — the readback failed.');
    }
  }, [headers, organizationId]);

  useEffect(() => {
    setCases([]);
    setDetail(null);
    setLoading(true);
    if (organizationStatus === 'ready' && organizationId) {
      void loadList().finally(() => setLoading(false));
    } else if (organizationStatus === 'ready') {
      setLoading(false);
      setError('Select an organization to view cases.');
    } else if (organizationStatus === 'error') {
      setLoading(false);
      setError('Could not load organizations. Select a workspace to view cases.');
    }
  }, [loadList, organizationId, organizationStatus]);

  useEffect(() => {
    if (selectedParam) void loadDetail(selectedParam);
    else setDetail(null);
  }, [loadDetail, selectedParam]);

  const visibleCases = useMemo(() => filterCases(cases, filters), [cases, filters]);
  const assignees = useMemo(
    () => [...new Set(cases.map((item) => caseAssignee(item)))].sort(),
    [cases]
  );
  const selectedId = detail ? caseId(detail) : selectedParam;
  const evidenceRows = caseEvidenceTimeline(detail);
  const dispositionCheck = checkDisposition(disposition, justification, evidenceSelection);
  const transitions = allowedTransitions(caseStatus(detail));

  async function mutate(
    path: string,
    method: 'POST' | 'PATCH',
    body: Record<string, unknown>,
    key: string,
    success: string,
    extraHeaders: Record<string, string> = {}
  ): Promise<boolean> {
    if (!organizationId || !user) {
      setActionNote('Sign in and select an organization to change a case.');
      return false;
    }
    setPending(key);
    setActionNote(null);
    try {
      const response = await apiFetch(path, {
        method,
        headers: { ...headers(true), ...extraHeaders },
        credentials: 'include',
        body: JSON.stringify(body),
      });
      if (!response.ok) {
        setActionNote(response.status === 409
          ? 'No change: this action was already recorded for this case.'
          : response.status === 403
            ? 'You do not have access to this workspace.'
            : 'The case change could not be saved.');
        return false;
      }
      setActionNote(success);
      if (selectedParam) await loadDetail(selectedParam);
      await loadList();
      return true;
    } catch {
      setActionNote('The case change could not be saved.');
      return false;
    } finally {
      setPending(null);
    }
  }

  const selectCase = (id: string): void => {
    setSelectedParam(id);
    setActionNote(null);
  };

  const addComment = async (): Promise<void> => {
    if (!commentDraft.trim() || selectedId === CASE_UNAVAILABLE) return;
    const saved = await mutate(
      CASE_ENDPOINTS.comments(selectedId),
      'POST',
      { body: commentDraft.trim() },
      'comment',
      'Comment added to this case.'
    );
    if (saved) setCommentDraft('');
  };

  const addTask = async (): Promise<void> => {
    if (!taskDraft.trim() || selectedId === CASE_UNAVAILABLE) return;
    const saved = await mutate(
      CASE_ENDPOINTS.tasks(selectedId),
      'POST',
      { title: taskDraft.trim() },
      'task',
      'Investigation task added.'
    );
    if (saved) setTaskDraft('');
  };

  const createFromAlert = async (): Promise<void> => {
    const key = alertToCaseKey(alertId, alertTargetCase);
    if (!key) {
      setActionNote('Enter an alert reference to create or locate a case.');
      return;
    }
    const response = await mutate(
      CASE_ENDPOINTS.alertToCase,
      'POST',
      {
        alert_id: alertId.trim(),
        source_alert_id: alertId.trim(),
        case_id: alertTargetCase.trim() || undefined,
      },
      'alert-case',
      'Alert linked to its case.',
      { 'Idempotency-Key': key }
    );
    if (response && alertTargetCase.trim()) selectCase(alertTargetCase.trim());
  };

  return (
    <AppLayout context="Cases">
      <section className="auth-card" aria-labelledby="cases-title">
        <h1 id="cases-title" className="auth-title">Case workspace</h1>
        <p className="auth-lede">Analyst-controlled case queue, evidence, tasks and disposition history.</p>
        <p className="quiet-note">{CASE_SCOPE_NOTE}</p>
        {error && <p className="auth-error" role="alert">{error}</p>}
        {actionNote && <p className="auth-note" role="status">{actionNote}</p>}
        {loading && <p className="auth-note" role="status">Loading case queue…</p>}
      </section>

      <section className="auth-card" aria-labelledby="case-queue-title">
        <h2 id="case-queue-title" className="auth-title">Case queue</h2>
        <div role="group" aria-label="Case filters" style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
          <label className="quiet-note">
            Status{' '}
            <select value={filters.status} onChange={(event) => setFilters({ ...filters, status: event.target.value })}>
              <option value="ALL">All statuses</option>
              {[...new Set(cases.map((item) => caseStatus(item)))].sort().map((status) => (
                <option key={status} value={status}>{status}</option>
              ))}
            </select>
          </label>
          <label className="quiet-note">
            Priority{' '}
            <select value={filters.priority} onChange={(event) => setFilters({ ...filters, priority: event.target.value })}>
              <option value="ALL">All priorities</option>
              {[...new Set(cases.map((item) => casePriority(item)))].sort().map((priority) => (
                <option key={priority} value={priority}>{priority}</option>
              ))}
            </select>
          </label>
          <label className="quiet-note">
            Assignee{' '}
            <select value={filters.assignee} onChange={(event) => setFilters({ ...filters, assignee: event.target.value })}>
              <option value="ALL">All assignees</option>
              {assignees.map((assignee) => (
                <option key={assignee} value={assignee}>{assignee}</option>
              ))}
            </select>
          </label>
        </div>
        <p className="quiet-note">Stable order: priority, then most recently updated, then opaque case reference.</p>
        <table style={TABLE_STYLE}>
          <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
            {visibleCases.length} case(s) in view
          </caption>
          <thead>
            <tr>
              <th scope="col" style={{ textAlign: 'left' }}>Case</th>
              <th scope="col" style={{ textAlign: 'left' }}>Status</th>
              <th scope="col" style={{ textAlign: 'left' }}>Priority</th>
              <th scope="col" style={{ textAlign: 'left' }}>Assignee</th>
              <th scope="col" style={{ textAlign: 'left' }}>Updated</th>
              <th scope="col" style={{ textAlign: 'left' }}>Open</th>
            </tr>
          </thead>
          <tbody>
            {visibleCases.length === 0 ? (
              <tr><td colSpan={6} style={CELL_STYLE}>{CASE_NONE_RECORDED}</td></tr>
            ) : visibleCases.map((item) => (
              <tr key={caseId(item)} style={{ borderTop: '1px solid var(--border)' }}>
                <td style={CELL_STYLE}>{presentCaseText(item.title ?? caseId(item))}</td>
                <td style={CELL_STYLE}>{caseStatus(item)}</td>
                <td style={CELL_STYLE}>{casePriority(item)}</td>
                <td style={CELL_STYLE}>{caseAssignee(item)}</td>
                <td style={CELL_STYLE}>{presentCaseText(item.updated_at ?? item.created_at)}</td>
                <td style={CELL_STYLE}>
                  <button type="button" className="btn-inline-action" onClick={() => selectCase(caseId(item))}>
                    Open case
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {selectedId && selectedId !== CASE_UNAVAILABLE && (
        <>
          <section className="auth-card" aria-labelledby="case-detail-title">
            <h2 id="case-detail-title" className="auth-title">Case {selectedId}</h2>
            {organizationId && <ReportDownloads key={`${organizationId}:${selectedId}`}
              organizationId={organizationId} kind="case" sourceId={selectedId} />}
            {!detail ? (
              <p className="auth-note" role="status">Case details are UNAVAILABLE.</p>
            ) : (
              <>
                <div className="data-block">
                  <div className="data-row"><span className="data-label">Summary</span><span>{presentCaseText(detail.summary ?? detail.title)}</span></div>
                  <div className="data-row"><span className="data-label">Status</span><span>{caseStatus(detail)}</span></div>
                  <div className="data-row"><span className="data-label">Priority</span><span>{casePriority(detail)}</span></div>
                  <div className="data-row"><span className="data-label">Assignee</span><span>{caseAssignee(detail)}</span></div>
                  <div className="data-row"><span className="data-label">Disposition</span><span>{presentCaseText(detail.disposition)}</span></div>
                  <div className="data-row"><span className="data-label">Tasks</span><span>{caseTaskSummary(detail)}</span></div>
                </div>

                <div style={{ ...GRID_STYLE, marginTop: 12 }}>
                  <LinkTable title="Linked investigations" rows={linkRows(detail.investigations)} />
                  <LinkTable title="Linked alerts" rows={linkRows(detail.alerts)} />
                  <LinkTable title="Linked findings" rows={linkRows(detail.findings)} />
                  <LinkTable title="Linked entities" rows={linkRows(detail.entities)} />
                </div>
              </>
            )}
          </section>

          {detail && (
            <>
              <section className="auth-card" aria-labelledby="case-evidence-title">
                <h2 id="case-evidence-title" className="auth-title">Evidence and historical timeline</h2>
                <table style={TABLE_STYLE}>
                  <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>
                    Observation-ordered references; unavailable times are never presented as current evidence
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col" style={{ textAlign: 'left' }}>Observed</th>
                      <th scope="col" style={{ textAlign: 'left' }}>Reference</th>
                      <th scope="col" style={{ textAlign: 'left' }}>Description</th>
                      <th scope="col" style={{ textAlign: 'left' }}>Provenance</th>
                      <th scope="col" style={{ textAlign: 'left' }}>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {evidenceRows.length === 0 ? (
                      <tr><td colSpan={5} style={CELL_STYLE}>{CASE_NONE_RECORDED}</td></tr>
                    ) : evidenceRows.map((row, index) => (
                      <tr key={`${row.reference}-${index}`} style={{ borderTop: '1px solid var(--border)' }}>
                        <td style={CELL_STYLE}>{presentCaseText(row.observed)}</td>
                        <td style={CELL_STYLE}>{presentCaseText(row.reference)}</td>
                        <td style={CELL_STYLE}>{presentCaseText(row.label ?? row.summary ?? row.evidence_kind ?? row.unavailable_reason)}</td>
                        <td style={CELL_STYLE}>{presentCaseText(row.provenance ?? row.source)}</td>
                        <td style={CELL_STYLE}>{presentCaseText(row.status)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>

              <section className="auth-card" aria-labelledby="case-work-title">
                <h2 id="case-work-title" className="auth-title">Investigation tasks and internal comments</h2>
                <div style={GRID_STYLE}>
                  <div>
                    <div className="section-title">Tasks — {caseTaskSummary(detail)}</div>
                    {(detail.tasks ?? []).length === 0 ? (
                      <p className="quiet-note">{CASE_NONE_RECORDED}</p>
                    ) : (detail.tasks ?? []).map((task, index) => (
                      <label className="quiet-note" key={`${task.task_id ?? task.id ?? index}`} style={{ display: 'block', marginTop: 6 }}>
                        <input
                          type="checkbox"
                          checked={task.completed === true || String(task.status ?? '').toUpperCase() === 'COMPLETED'}
                          disabled={pending !== null}
                          onChange={() => void mutate(
                            CASE_ENDPOINTS.task(selectedId, String(task.task_id ?? task.id ?? index)),
                            'PATCH',
                            { completed: task.completed !== true },
                            `task:${task.task_id ?? task.id ?? index}`,
                            'Task completion updated.'
                          )}
                        />{' '}
                        {presentCaseText(task.title ?? task.description)}
                      </label>
                    ))}
                    <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                      <input
                        className="ai-ask-input"
                        aria-label="New investigation task"
                        value={taskDraft}
                        maxLength={240}
                        onChange={(event) => setTaskDraft(event.target.value)}
                      />
                      <button type="button" className="btn-inline-action" disabled={!taskDraft.trim() || pending !== null} onClick={() => void addTask()}>
                        Add task
                      </button>
                    </div>
                  </div>
                  <div>
                    <div className="section-title">Internal comments</div>
                    {(detail.comments ?? []).length === 0 ? (
                      <p className="quiet-note">{CASE_NONE_RECORDED}</p>
                    ) : (detail.comments ?? []).map((comment, index) => (
                      <div className="data-block" key={`${comment.comment_id ?? comment.id ?? index}`} style={{ marginBottom: 8 }}>
                        <div className="data-row">
                          <span className="data-label">{presentCaseText(comment.author ?? 'analyst')} · {presentCaseText(comment.created_at)}</span>
                          <span>{presentCaseText(comment.body ?? comment.text)}</span>
                        </div>
                      </div>
                    ))}
                    <textarea
                      className="ai-ask-input"
                      aria-label="New internal case comment"
                      rows={3}
                      style={{ width: '100%', marginTop: 8 }}
                      value={commentDraft}
                      maxLength={2000}
                      onChange={(event) => setCommentDraft(event.target.value)}
                    />
                    <button type="button" className="btn-inline-action" disabled={!commentDraft.trim() || pending !== null} onClick={() => void addComment()}>
                      Add internal comment
                    </button>
                  </div>
                </div>
              </section>

              <section className="auth-card" aria-labelledby="case-decision-title">
                <h2 id="case-decision-title" className="auth-title">Disposition, transitions and audit history</h2>
                <div style={GRID_STYLE}>
                  <div>
                    <div className="section-title">Analyst disposition</div>
                    <p className="quiet-note">A disposition requires a justification and at least one evidence reference. No automatic or external action follows.</p>
                    <label className="quiet-note">
                      Disposition{' '}
                      <select value={disposition} onChange={(event) => setDisposition(event.target.value)}>
                        <option value="">Select…</option>
                        {['insufficient_evidence', 'legitimate_association', 'suspected_impersonation', 'independently_confirmed_abuse'].map((value) => (
                          <option key={value} value={value}>{value}</option>
                        ))}
                      </select>
                    </label>
                    <textarea
                      className="ai-ask-input"
                      aria-label="Disposition justification"
                      rows={3}
                      style={{ width: '100%', marginTop: 8 }}
                      value={justification}
                      maxLength={2000}
                      onChange={(event) => setJustification(event.target.value)}
                    />
                    <div role="group" aria-label="Evidence supporting disposition" style={{ marginTop: 8 }}>
                      {evidenceRows.length === 0 ? (
                        <p className="quiet-note">No evidence references available; a disposition cannot be saved.</p>
                      ) : evidenceRows.map((row, index) => (
                        <label className="quiet-note" key={`${row.reference}-${index}`} style={{ display: 'block' }}>
                          <input
                            type="checkbox"
                            checked={evidenceSelection.includes(String(row.reference))}
                            onChange={(event) => setEvidenceSelection((previous) =>
                              event.target.checked
                                ? [...previous, String(row.reference)]
                                : previous.filter((id) => id !== String(row.reference)))}
                          />{' '}
                          {presentCaseText(row.reference)}
                        </label>
                      ))}
                    </div>
                    <p className="quiet-note">{dispositionCheck.reason}</p>
                    <button
                      type="button"
                      className="wb-btn-sm"
                      disabled={!dispositionCheck.valid || pending !== null}
                      onClick={() => void mutate(
                        CASE_ENDPOINTS.disposition(selectedId),
                        'POST',
                        { disposition, justification: justification.trim(), evidence_ids: evidenceSelection },
                        'disposition',
                        'Disposition recorded.'
                      )}
                    >
                      Save disposition
                    </button>
                  </div>
                  <div>
                    <div className="section-title">Status transitions</div>
                    {transitions.length === 0 ? (
                      <p className="quiet-note">No transition is available from {caseStatus(detail)}.</p>
                    ) : (
                      <div role="group" aria-label="Case status transitions" style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                        {transitions.map((target) => (
                          <button
                            key={target}
                            type="button"
                            className="btn-inline-action"
                            disabled={pending !== null}
                            onClick={() => void mutate(
                              CASE_ENDPOINTS.transitions(selectedId),
                              'POST',
                              { status: target },
                              `transition:${target}`,
                              `Case moved to ${target}.`
                            )}
                          >
                            {target === 'REOPENED' || (caseStatus(detail) === 'CLOSED' && target === 'OPEN')
                              ? 'Reopen case'
                              : target === 'ESCALATED' ? 'Escalate case' : `Move to ${target}`}
                          </button>
                        ))}
                      </div>
                    )}
                    <div className="section-title" style={{ marginTop: 14 }}>Activity and audit history</div>
                    {([...(detail.activity ?? []), ...(detail.audit_history ?? [])]).length === 0 ? (
                      <p className="quiet-note">{CASE_NONE_RECORDED}</p>
                    ) : (
                      <table style={TABLE_STYLE}>
                        <caption className="quiet-note" style={{ textAlign: 'left', paddingBottom: 6 }}>Backend-supplied case history</caption>
                        <thead>
                          <tr>
                            <th scope="col" style={{ textAlign: 'left' }}>When</th>
                            <th scope="col" style={{ textAlign: 'left' }}>Actor</th>
                            <th scope="col" style={{ textAlign: 'left' }}>Event</th>
                            <th scope="col" style={{ textAlign: 'left' }}>Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {[...(detail.activity ?? []), ...(detail.audit_history ?? [])].map((event, index) => (
                            <tr key={`${event.activity_id ?? event.id ?? index}`} style={{ borderTop: '1px solid var(--border)' }}>
                              <td style={CELL_STYLE}>{presentCaseText(event.created_at)}</td>
                              <td style={CELL_STYLE}>{presentCaseText(event.actor ?? event.actor_user_id)}</td>
                              <td style={CELL_STYLE}>{presentCaseText(event.event ?? event.event_type ?? event.action)}</td>
                              <td style={CELL_STYLE}>{presentCaseText(event.detail ?? event.new_state)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                </div>
              </section>

              <section className="auth-card" aria-labelledby="case-ai-title">
                <h2 id="case-ai-title" className="auth-title">AI analyst (case context)</h2>
                <p className="quiet-note">
                  The panel receives case_id {selectedId} as context only. It cannot change the case status, disposition or evidence.
                </p>
                {(detail.domain || detail.entity || (detail.entities ?? []).length > 0) ? (
                  <DomainAiPanel
                    finding={findingForCase(detail)}
                    caseId={selectedId}
                    caseContext={caseAiContext(detail)}
                    contextSource="investigation"
                  />
                ) : (
                  <p className="auth-note" role="status">No domain or entity is linked to this case; the AI panel is not shown.</p>
                )}
              </section>
            </>
          )}
        </>
      )}

      <section className="auth-card" aria-labelledby="alert-case-title">
        <h2 id="alert-case-title" className="auth-title">Alert to case</h2>
        <p className="quiet-note">
          Analyst-triggered only. The idempotency key is derived from the alert and target case, so repeat clicks cannot create duplicate cases.
        </p>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          <input
            className="ai-ask-input"
            aria-label="Alert reference"
            placeholder="Alert reference"
            value={alertId}
            maxLength={128}
            onChange={(event) => setAlertId(event.target.value)}
          />
          <input
            className="ai-ask-input"
            aria-label="Existing case reference (optional)"
            placeholder="Existing case (optional)"
            value={alertTargetCase}
            maxLength={128}
            onChange={(event) => setAlertTargetCase(event.target.value)}
          />
          <button type="button" className="btn-inline-action" disabled={pending !== null || !alertId.trim()} onClick={() => void createFromAlert()}>
            Link alert to case
          </button>
        </div>
      </section>
    </AppLayout>
  );
}
