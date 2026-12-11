/**
 * DIE-14: analyst case workspace (additive).
 *
 * All values are rendered from backend readback only. An absent or failed
 * response stays UNAVAILABLE: the UI never invents a case, an investigation
 * link, an audit event or an evidence item. Helpers here are pure so the node
 * tests can check ordering, filters, transitions and disposition gates without
 * a DOM.
 */
import { presentMonitoringText } from './presentation.ts';
import type { FindingDto } from '../types/proteus-api.ts';

export const CASE_SCOPE_NOTE =
  'Cases are analyst-controlled work items. Nothing here takes autonomous action, sends notifications or performs a takedown. Relationship and assessment values are descriptive, not threat probabilities or verdicts.';
export const CASE_UNAVAILABLE = 'UNAVAILABLE — no value supplied by the backend';
export const CASE_NONE_RECORDED = 'NONE RECORDED — not proof of complete coverage';

export const CASE_ENDPOINTS = {
  list: '/api/cases',
  detail: (caseId: string) => `/api/cases/${encodeURIComponent(caseId)}`,
  comments: (caseId: string) => `${CASE_ENDPOINTS.detail(caseId)}/comments`,
  tasks: (caseId: string) => `${CASE_ENDPOINTS.detail(caseId)}/tasks`,
  task: (caseId: string, taskId: string) =>
    `${CASE_ENDPOINTS.tasks(caseId)}/${encodeURIComponent(taskId)}`,
  transitions: (caseId: string) => `${CASE_ENDPOINTS.detail(caseId)}/transitions`,
  disposition: (caseId: string) => `${CASE_ENDPOINTS.detail(caseId)}/disposition`,
  // UIX-05: no dedicated /api/alerts/to-case route exists (verified live:
  // 405). Alert-to-case is case creation with alert_id — the service dedupes
  // by alert_id. Linking to an *existing* case has no API support.
  alertToCase: '/api/cases',
  operations: '/api/ai/operations',
} as const;

export interface CaseLinkDto {
  id?: string | null;
  kind?: string | null;
  label?: string | null;
  investigation_id?: string | null;
  alert_id?: string | null;
  finding_id?: string | null;
  entity?: string | null;
  status?: string | null;
}

export interface CaseEvidenceDto {
  evidence_id?: string | null;
  observation_id?: string | null;
  evidence_ref?: string | null;
  evidence_kind?: string | null;
  id?: string | null;
  label?: string | null;
  summary?: string | null;
  observed_at?: string | null;
  created_at?: string | null;
  provenance?: string | null;
  source?: string | null;
  status?: string | null;
  available?: boolean | null;
  unavailable_reason?: string | null;
}

export interface CaseCommentDto {
  comment_id?: string | null;
  id?: string | null;
  author?: string | null;
  body?: string | null;
  text?: string | null;
  created_at?: string | null;
}

export interface CaseTaskDto {
  task_id?: string | null;
  id?: string | null;
  title?: string | null;
  description?: string | null;
  completed?: boolean | null;
  status?: string | null;
  assignee?: string | null;
}

export interface CaseActivityDto {
  activity_id?: string | null;
  id?: string | null;
  event?: string | null;
  event_type?: string | null;
  action?: string | null;
  actor?: string | null;
  actor_user_id?: string | null;
  created_at?: string | null;
  detail?: string | null;
  new_state?: unknown;
}

export interface CaseDto {
  case_id?: string | null;
  id?: string | null;
  title?: string | null;
  summary?: string | null;
  status?: string | null;
  priority?: string | null;
  assignee?: string | null;
  assignee_user_id?: string | null;
  domain?: string | null;
  entity?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  investigations?: CaseLinkDto[] | null;
  alerts?: CaseLinkDto[] | null;
  findings?: CaseLinkDto[] | null;
  entities?: CaseLinkDto[] | null;
  evidence?: CaseEvidenceDto[] | null;
  comments?: CaseCommentDto[] | null;
  tasks?: CaseTaskDto[] | null;
  activity?: CaseActivityDto[] | null;
  audit_history?: CaseActivityDto[] | null;
  disposition?: string | null;
  justification?: string | null;
  disposition_justification?: string | null;
  disposition_evidence_ids?: string[] | null;
  evidence_refs?: string[] | null;
  /** Persisted on create/alert-link; the detail `investigations[]` collection may stay empty. */
  source_investigation_id?: string | null;
  source_alert_id?: string | null;
}

export interface CaseEnvelopeDto {
  cases?: CaseDto[] | null;
  items?: CaseDto[] | null;
  status?: string | null;
  reason?: string | null;
}

export interface CaseFilters {
  status: string;
  priority: string;
  assignee: string;
}

/** Case ids are opaque selectors; never fall back to a guessed identifier. */
export function caseId(value: CaseDto | null | undefined): string {
  return value?.case_id || value?.id || CASE_UNAVAILABLE;
}

export function caseStatus(value: CaseDto | null | undefined): string {
  const status = String(value?.status ?? '').trim().toUpperCase();
  return status || CASE_UNAVAILABLE;
}

export function casePriority(value: CaseDto | null | undefined): string {
  const priority = String(value?.priority ?? '').trim().toUpperCase();
  return priority || CASE_UNAVAILABLE;
}

export function caseAssignee(value: CaseDto | null | undefined): string {
  const assignee = String(value?.assignee ?? value?.assignee_user_id ?? '').trim();
  return assignee || 'UNASSIGNED';
}

const PRIORITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  UNAVAILABLE: 4,
};

/** Priority first, newest update second, opaque id last: deterministic and stable. */
export function orderCases(cases: CaseDto[]): CaseDto[] {
  return cases
    .map((value, index) => ({ value, index }))
    .sort((a, b) => {
      const rank =
        (PRIORITY_ORDER[casePriority(a.value)] ?? 5) -
        (PRIORITY_ORDER[casePriority(b.value)] ?? 5);
      if (rank !== 0) return rank;
      const left = String(a.value.updated_at ?? '');
      const right = String(b.value.updated_at ?? '');
      if (left !== right) return right.localeCompare(left);
      return caseId(a.value).localeCompare(caseId(b.value)) || a.index - b.index;
    })
    .map(({ value }) => value);
}

export function filterCases(cases: CaseDto[], filters: CaseFilters): CaseDto[] {
  const matches = (actual: string, expected: string): boolean =>
    !expected || expected === 'ALL' || actual === expected;
  return orderCases(
    cases.filter(
      (value) =>
        matches(caseStatus(value), filters.status) &&
        matches(casePriority(value), filters.priority) &&
        matches(caseAssignee(value), filters.assignee)
    )
  );
}

export interface CaseEvidenceRow extends CaseEvidenceDto {
  observed: string;
  reference: string;
}

/** Historical evidence is shown in observation order, with gaps left explicit. */
export function caseEvidenceTimeline(value: CaseDto | null | undefined): CaseEvidenceRow[] {
  return (value?.evidence ?? [])
    .map((item, index) => ({
      ...item,
      observed: String(item.observed_at ?? item.created_at ?? CASE_UNAVAILABLE),
      reference: String(item.evidence_id ?? item.observation_id ?? item.evidence_ref ?? item.id ?? CASE_UNAVAILABLE),
      index,
    }))
    .sort((a, b) => a.observed.localeCompare(b.observed) || a.index - b.index)
    .map(({ index: _index, ...row }) => row);
}

export function caseTaskSummary(value: CaseDto | null | undefined): string {
  const tasks = value?.tasks ?? [];
  if (!tasks.length) return CASE_NONE_RECORDED;
  const done = tasks.filter(
    (task) => task.completed === true || String(task.status ?? '').toUpperCase() === 'COMPLETED'
  ).length;
  return `${done} of ${tasks.length} completed`;
}

/**
 * Candidate transitions shown to the analyst; the backend service is the
 * authority and rejects any transition its own state machine disallows.
 */
const TRANSITIONS: Record<string, string[]> = {
  OPEN: ['TRIAGING', 'INVESTIGATING', 'CLOSED'],
  TRIAGING: ['INVESTIGATING', 'AWAITING_EVIDENCE', 'CLOSED'],
  INVESTIGATING: ['AWAITING_EVIDENCE', 'RESOLVED', 'CLOSED'],
  AWAITING_EVIDENCE: ['INVESTIGATING', 'RESOLVED', 'CLOSED'],
  RESOLVED: ['CLOSED', 'OPEN'],
  CLOSED: ['OPEN'],
  // Legacy queue labels retained so existing case payloads remain operable.
  NEW: ['IN_PROGRESS', 'ESCALATED', 'CLOSED'],
  IN_PROGRESS: ['PENDING_REVIEW', 'ESCALATED', 'CLOSED'],
  PENDING_REVIEW: ['IN_PROGRESS', 'ESCALATED', 'CLOSED'],
  ESCALATED: ['IN_PROGRESS', 'CLOSED'],
  REOPENED: ['IN_PROGRESS', 'ESCALATED', 'CLOSED'],
};

export function allowedTransitions(status: string | null | undefined): string[] {
  return TRANSITIONS[String(status ?? '').trim().toUpperCase()] ?? [];
}

export function canTransition(from: string | null | undefined, to: string): boolean {
  return allowedTransitions(from).includes(String(to).trim().toUpperCase());
}

export interface DispositionCheck {
  valid: boolean;
  reason: string;
}

/** A disposition is analyst-controlled and needs a reason plus an evidence anchor. */
export function checkDisposition(
  disposition: string,
  justification: string,
  evidenceIds: string[]
): DispositionCheck {
  if (!String(disposition ?? '').trim()) {
    return { valid: false, reason: 'Select a disposition before saving.' };
  }
  if (String(justification ?? '').trim().length < 10) {
    return { valid: false, reason: 'Justification requires at least 10 characters.' };
  }
  if (!evidenceIds.some((id) => Boolean(String(id ?? '').trim()))) {
    return { valid: false, reason: 'Select at least one evidence reference.' };
  }
  return { valid: true, reason: 'Ready to save.' };
}

export function presentCaseText(value: unknown): string {
  return presentMonitoringText(value);
}

/** Deterministic idempotency key: repeated alert-to-case clicks cannot double-create. */
export function alertToCaseKey(alertId: string, caseIdValue?: string | null): string {
  const alert = String(alertId ?? '').trim();
  const target = String(caseIdValue ?? '').trim() || 'new';
  if (!alert) return '';
  return `alert-case:${alert}:${target}`;
}

export function caseAiContext(value: CaseDto | null | undefined): string {
  const lines = [
    `case_id: ${caseId(value)}`,
    `status: ${caseStatus(value)}`,
    `priority: ${casePriority(value)}`,
    `assignee: ${caseAssignee(value)}`,
    `entities: ${(value?.entities ?? []).map((item) => item.entity ?? item.label ?? item.id).filter(Boolean).join(', ') || CASE_NONE_RECORDED}`,
  ];
  return lines.join('\n');
}

/** Minimal, explicitly derived finding so the existing AI panel can take case context. */
export function findingForCase(value: CaseDto): FindingDto {
  const domain = String(value.domain ?? value.entity ?? '').trim() ||
    String(value.entities?.[0]?.entity ?? '').trim();
  return {
    brand: 'case',
    domain,
    candidate: {
      domain,
      ascii_form: domain,
      registrable: domain,
      family: '',
      rule: '',
      technique: '',
      importance: '',
      weight: 0,
      provenance: {},
    },
    facts: null,
    signals: [],
    tier: 'WATCH',
    score: 0,
    similarity_pct: 0,
    mutation_type: '',
    status: 'UNRESOLVED',
    osint: {},
    osint_matrix: {},
    timeline: [],
    dna: null,
    drift: false,
    drift_data: null,
    inspection: null,
    confidence_score: null,
    confidence_level: null,
    confidence_factors: [],
    confidence_missing: [],
    business_impact: null,
    signal_total: null,
    score_capped: false,
    initial_score: null,
    initial_tier: null,
    initial_signals: null,
  };
}
