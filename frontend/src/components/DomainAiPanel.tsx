import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { FileText, Lock, Send, ShieldCheck } from 'lucide-react';
import { readCsrfToken } from '../api/auth.ts';
import { apiFetch, isCrossOriginApi } from '../api/client.ts';
import { useAuth } from '../app/auth/AuthProvider.tsx';
import { useOrganizations } from '../app/organizations/OrganizationProvider.tsx';
import { aiCacheKey, isCurrentRequest } from '../lib/ai-cache.ts';
import {
  ORG_AI_ENDPOINTS,
  ORG_AI_MODE_NOTICE,
  isAiRequestAllowed,
  normalizeOrgAiSettings,
  orgAiStateCode,
  orgAiStateSummary,
  orgAiStatusNotice,
  type OrgAiStateSummary,
} from '../lib/orgAi.ts';
import {
  AI_CONTEXT_QUESTIONS,
  DIE10_ASSESSMENT_SCOPE_NOTE,
  DIE10_SHADOW_LABEL,
  DIE13_AI_SCOPE_NOTE,
  DIE13_REPORT_DRAFT_NOTE,
  HISTORICAL_INTELLIGENCE_SCOPE_NOTE,
  INTELLIGENCE_SCOPE_NOTE,
  VISUAL_EVIDENCE_SCOPE_NOTE,
  aiStateNotice,
  type AiStateInput,
  buildAiAnswerSections,
  buildAiCitations,
  buildAiReportDraft,
  buildBehavioralIntelligence,
  buildCollectedIntelligence,
  buildHistoricalIntelligence,
  buildUnifiedAssessment,
  buildVisualIntelligence,
  classifyAiState,
  formatPrimaryTier,
  isDomainAiExplanation,
  presentAiText,
} from '../lib/presentation.ts';
import type {
  AiContextSource,
  DomainAiExplanationDto,
  FindingDto,
} from '../types/proteus-api.ts';

interface DomainAiPanelProps {
  finding: FindingDto;
  compact?: boolean;
  // Server-side lookup selector only; provenance is derived by the backend.
  scanId?: string | null;
  // Which dossier view opened the panel; controls suggested questions only.
  contextSource?: AiContextSource;
  /** DIE-14: analyst case selector; never widens evidence authorization. */
  caseId?: string | null;
  caseContext?: string | null;
  /** Incremented by a dossier action to open the local-only report draft. */
  reportDraftRequestNonce?: number;
}

interface QaTurn {
  question: string;
  response: DomainAiExplanationDto;
}

// Shared in-memory cache so switching between Overview and AI Analyst tabs retains answers per domain
const analysisCache = new Map<string, DomainAiExplanationDto>();
const turnsCache = new Map<string, QaTurn[]>();
const cacheListeners = new Set<() => void>();

function notifyCacheListeners() {
  cacheListeners.forEach((listener) => listener());
}

function GeminiBrandMark() {
  const gradId = useId();
  return (
    <svg
      width="18"
      height="18"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="ai-gemini-logo"
    >
      <path
        d="M12 2C12.35 7.45 16.55 11.65 22 12C16.55 12.35 12.35 16.55 12 22C11.65 16.55 7.45 12.35 2 12C7.45 11.65 11.65 7.45 12 2Z"
        fill={`url(#${gradId})`}
      />
      <defs>
        <linearGradient
          id={gradId}
          x1="2"
          y1="2"
          x2="22"
          y2="22"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#7dd3fc" />
          <stop offset="55%" stopColor="#38bdf8" />
          <stop offset="100%" stopColor="#0284c7" />
        </linearGradient>
      </defs>
    </svg>
  );
}

export function DomainAiPanel({
  finding,
  compact = false,
  scanId = null,
  contextSource = 'investigation',
  caseId = null,
  caseContext = null,
  reportDraftRequestNonce = 0,
}: DomainAiPanelProps) {
  const { user } = useAuth();
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id;
  // A case-scoped answer must never reuse a scan-scoped cache entry.
  const cacheKey = `${aiCacheKey({
    userId: user?.id,
    organizationId,
    domain: finding.domain,
    scanId,
  })}|case:${caseId || 'none'}`;
  const [questionInput, setQuestionInput] = useState<string>('');
  const [reportDraftOpen, setReportDraftOpen] = useState(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [aiStateInput, setAiStateInput] = useState<AiStateInput | null>(null);
  const [reportDraft, setReportDraft] = useState<string>('');
  const [orgAiState, setOrgAiState] = useState<OrgAiStateSummary | null>(null);
  const [persistedMeta, setPersistedMeta] = useState<{
    createdAt: string | null; provider: string; model: string; stale: boolean;
  } | null>(null);
  const [generatedUnsaved, setGeneratedUnsaved] = useState(false);
  const [, setStoreTick] = useState<number>(0);
  const activeDomainRef = useRef<string>(cacheKey);
  activeDomainRef.current = cacheKey;
  // Increment on every identity change so in-flight responses from a prior
  // scan can never write to, or render over, the newly selected scan.
  const requestSeqRef = useRef<number>(0);
  const activeRequestRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const onUpdate = () => setStoreTick((t) => t + 1);
    cacheListeners.add(onUpdate);
    return () => {
      cacheListeners.delete(onUpdate);
      activeRequestRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (reportDraftRequestNonce > 0) setReportDraftOpen(true);
  }, [reportDraftRequestNonce]);

  // DIE-14B: the analyst panel reflects the organization's selected AI mode
  // and availability. No secret is read here; only safe server readback.
  useEffect(() => {
    let active = true;
    setOrgAiState(null);
    if (!organizationId) {
      setOrgAiState(orgAiStateSummary(null));
      return () => {
        active = false;
      };
    }
    const controller = new AbortController();
    apiFetch(ORG_AI_ENDPOINTS.settings(organizationId), {
      headers: { 'X-Organization-Id': organizationId },
      credentials: 'include',
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return normalizeOrgAiSettings(await response.json().catch(() => null));
      })
      .then((settings) => {
        if (active) setOrgAiState(orgAiStateSummary(settings));
      })
      .catch(() => {
        if (active) setOrgAiState(orgAiStateSummary(null));
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [organizationId]);

  // UIX-05R: restore a durable saved assessment without inference. Runs once
  // per cacheKey when no in-session analysis exists yet.
  useEffect(() => {
    if (!scanId || !organizationId || analysisCache.has(cacheKey)) return;
    let active = true;
    const controller = new AbortController();
    apiFetch(
      `/api/organizations/${organizationId}/ai/assessments?investigation_id=${encodeURIComponent(scanId)}&domain=${encodeURIComponent(finding.domain)}`,
      {
        headers: { 'X-Organization-Id': organizationId },
        credentials: 'include',
        signal: controller.signal,
      }
    )
      .then(async (response) => (response.ok ? await response.json() : null))
      .then((data) => {
        if (!active || !data?.assessment || !isDomainAiExplanation(data.assessment)) return;
        analysisCache.set(cacheKey, data.assessment as DomainAiExplanationDto);
        notifyCacheListeners();
        setPersistedMeta({
          createdAt: typeof data.created_at === 'string' ? data.created_at : null,
          provider: String(data.provider ?? ''),
          model: String(data.model ?? ''),
          stale: data.stale === true,
        });
      })
      .catch(() => undefined);
    return () => {
      active = false;
      controller.abort();
    };
  }, [cacheKey, scanId, organizationId, finding.domain]);

  useEffect(() => {
    requestSeqRef.current += 1;
    activeRequestRef.current?.abort();
    activeRequestRef.current = null;
    setError(null);
    setQuestionInput('');
    setLoading(false);
    setAiStateInput(null);
    setReportDraft('');
    setPersistedMeta(null);
    setGeneratedUnsaved(false);
  }, [cacheKey]);

  const currentAnalysis = analysisCache.get(cacheKey) ?? null;
  const currentTurns = turnsCache.get(cacheKey) ?? [];
  const orgAiBlocked = orgAiState !== null && !isAiRequestAllowed(orgAiState.status);
  const orgAiNotice = orgAiState ? orgAiStatusNotice(orgAiState.status) : null;

  useEffect(() => {
    if (currentAnalysis) setReportDraft(buildAiReportDraft(currentAnalysis, finding));
  }, [currentAnalysis, finding]);

  const runAiQuery = useCallback(
    async (customQuestion?: string) => {
      if (!user || !organizationId) {
        setError('Sign in and select an organization to use AI.');
        return;
      }
      if (orgAiState && !isAiRequestAllowed(orgAiState.status)) {
        const notice = orgAiStatusNotice(orgAiState.status);
        const detail = `Organization AI — ${notice.label}: ${notice.message}`;
        setError(detail);
        setAiStateInput({ explicit: { code: orgAiStateCode(orgAiState.status), detail } });
        return;
      }
      const targetDomain = finding.domain;
      const targetKey = cacheKey;
      const requestSeq = ++requestSeqRef.current;
      const isStillCurrent = () =>
        isCurrentRequest(requestSeqRef.current, requestSeq) &&
        activeDomainRef.current === targetKey;
      const trimmedQuestion = customQuestion?.trim() ?? '';
      setLoading(true);
      setError(null);
      setAiStateInput(null);

      const priorTurns = turnsCache.get(targetKey) ?? [];
      const historyPayload = priorTurns.flatMap((t) => [
        { role: 'user' as const, text: t.question },
        { role: 'assistant' as const, text: t.response.answer },
      ]);

      const controller = new AbortController();
      activeRequestRef.current = controller;
      // UIX-05: measured provider latency is ~45s (transport ceiling 120s);
      // the previous 28s abort guaranteed failure. 290s matches the chat bound.
      const timeoutId = window.setTimeout(() => controller.abort(), 290000);

      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          'X-Organization-Id': organizationId,
        };
        const csrf = readCsrfToken();
        if (csrf && !isCrossOriginApi()) headers['X-CSRF-Token'] = csrf;
        const res = await apiFetch('/api/ai/explain-domain', {
          method: 'POST',
          headers,
          credentials: 'include',
          signal: controller.signal,
          body: JSON.stringify({
            domain: targetDomain,
            question: trimmedQuestion || undefined,
            finding,
            history: historyPayload,
            scan_id: scanId || undefined,
            // DIE-14: case selector only; it never widens evidence access.
            case_id: caseId || undefined,
            case_context: caseContext || undefined,
            // Additive hint only; the backend never accepts caller-supplied
            // provenance and ignores fields it does not model.
            context: contextSource,
          }),
        });

        const rawText = await res.text();
        if (!isStillCurrent()) return;
        let data: Partial<DomainAiExplanationDto> & { detail?: string; error?: string } = {};
        let parseFailed = false;
        try {
          data = JSON.parse(rawText);
        } catch {
          data = {};
          parseFailed = true;
        }

        if (!res.ok) {
          const textFallback = rawText.trim() ? rawText.trim().slice(0, 160) : '';
          const detail =
            data.detail ||
            data.error ||
            (textFallback
              ? `HTTP ${res.status} — ${textFallback}`
              : `HTTP ${res.status} — Unable to reach AI analyst`);
          if (isStillCurrent()) {
            setAiStateInput({ httpStatus: res.status, detail, parseFailed });
          }
          throw new Error(detail);
        }

        if (parseFailed || !isDomainAiExplanation(data)) {
          const detail = 'The AI reply did not match the expected response shape';
          if (isStillCurrent()) setAiStateInput({ parseFailed: true, detail });
          throw new Error('Invalid provider response — the AI reply could not be validated and was discarded.');
        }

        const parsed = data as DomainAiExplanationDto;
        if (isStillCurrent()) {
          // Truthful persistence labelling: only claim "saved" when the
          // server confirmed the durable write.
          setGeneratedUnsaved(parsed.assessment_persisted !== true);
          setAiStateInput({
            explicit: parsed.state ?? null,
            inScope: parsed.in_scope,
            evidenceContext: parsed.evidence_context
              ? {
                  verified: parsed.evidence_context.verified,
                  missing_evidence: parsed.evidence_context.missing_evidence ?? [],
                }
              : null,
            answerPresent: Boolean(parsed.answer),
          });
        }

        if (trimmedQuestion) {
          const updatedTurns = [
            ...(turnsCache.get(targetKey) ?? []).slice(-4),
            { question: trimmedQuestion, response: parsed },
          ];
          turnsCache.set(targetKey, updatedTurns);
          if (parsed.in_scope && !analysisCache.has(targetKey)) {
            analysisCache.set(targetKey, parsed);
          }
          notifyCacheListeners();
          if (isStillCurrent()) {
            setQuestionInput('');
          }
        } else {
          analysisCache.set(targetKey, parsed);
          notifyCacheListeners();
        }
      } catch (err) {
        if (isStillCurrent()) {
          if (err instanceof DOMException && err.name === 'AbortError') {
            const detail = 'AI explanation timed out waiting for a response. Please try again.';
            setError(detail);
            setAiStateInput((previous) => previous ?? { detail });
          } else {
            const detail = err instanceof Error ? err.message : 'Unable to run AI explanation.';
            setError(detail);
            setAiStateInput((previous) => previous ?? { detail });
          }
        }
      } finally {
        window.clearTimeout(timeoutId);
        if (activeRequestRef.current === controller) activeRequestRef.current = null;
        if (isStillCurrent()) setLoading(false);
      }
    },
    [finding, user, organizationId, cacheKey, scanId, contextSource, caseId, caseContext, orgAiState]
  );

  const quickQuestions = [
    `Why is ${finding.domain} classified ${formatPrimaryTier(finding)} by the evidence-aware assessment?`,
    'Explain DNS, mail records & TLS risk',
    'What evidence is missing and what should I verify next?',
    'Which findings are observed versus inferred?',
    ...AI_CONTEXT_QUESTIONS[contextSource],
  ];

  // Trust only the backend-provided provenance classification; frontend
  // assumptions about scan status must never claim live evidence.
  const evidenceContext = currentAnalysis?.evidence_context;
  const isFixtureAnalysis =
    evidenceContext?.is_offline_fixture === true ||
    evidenceContext?.data_origin === 'offline_fixture' ||
    evidenceContext?.has_synthetic_display_data === true;
  const isUnverifiedAnalysis =
    currentAnalysis != null &&
    !isFixtureAnalysis &&
    (evidenceContext?.verified === false ||
      evidenceContext?.data_origin === 'unverified' ||
      evidenceContext?.data_origin === 'unresolved' ||
      evidenceContext?.data_origin === 'partial_or_unspecified');

  const activeStateInput: AiStateInput = aiStateInput ?? {
    inScope: currentAnalysis?.in_scope ?? null,
    evidenceContext: evidenceContext
      ? { verified: evidenceContext.verified, missing_evidence: evidenceContext.missing_evidence ?? [] }
      : null,
    answerPresent: Boolean(currentAnalysis?.answer),
  };
  const aiState = classifyAiState(activeStateInput);
  const notice = aiStateNotice(aiState);
  const answerSections = currentAnalysis ? buildAiAnswerSections(currentAnalysis, finding) : [];
  const citations = buildAiCitations(finding, currentAnalysis?.citations ?? null);
  const showStateNotice =
    (aiStateInput != null || currentAnalysis != null) && aiState !== 'READY';

  const handleAskSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (loading || !questionInput.trim()) return;
    void runAiQuery(questionInput.trim());
  };

  return (
    <div className={`ai-analyst-panel ${compact ? 'is-compact' : ''}`}>
      <div className="ai-analyst-header">
        <div className="ai-provider-row">
          <div className="ai-provider-badge">
            <GeminiBrandMark />
            <div className="ai-provider-text">
              {currentAnalysis?.execution === 'stub' ? (
                <>
                  <span className="ai-provider-name">Deterministic stub — not a provider response</span>
                  <span className="ai-model-id">Test endpoint output; never persisted as a saved assessment</span>
                </>
              ) : (
                <>
                  <span className="ai-provider-name">
                    {currentAnalysis?.provider || 'Google Gemini'} · {currentAnalysis?.model_label || 'AI model'}
                  </span>
                  <span className="ai-model-id">AI-generated advisory analysis</span>
                </>
              )}
            </div>
          </div>

          <span
            className="ai-scope-pill"
            title="Guardrailed strictly to PROTEUS domain telemetry and defensive security questions"
          >
            <Lock size={11} aria-hidden="true" />
            <span>Domain-Scoped</span>
          </span>
        </div>

        <button
          type="button"
          className="ai-analyze-btn"
          disabled={loading || orgAiBlocked}
          onClick={() => void runAiQuery()}
        >
          {loading
            ? 'Analyzing…'
            : currentAnalysis
              ? 'Refresh AI Analysis'
              : `Explain ${finding.domain}`}
        </button>
      </div>

      <p className="ai-disclaimer" role="status" aria-live="polite">
        {isFixtureAnalysis
          ? 'Offline fixture or synthetic sample telemetry — this AI output illustrates analysis, not a real observed attack. Verify live telemetry before acting.'
          : isUnverifiedAnalysis
            ? 'Unverified evidence — provenance could not be confirmed from an authorized scan. Treat this AI output as analysis only, not verified live telemetry.'
            : "AI-generated from this finding's evidence. Verify against the dossier before acting."}
      </p>
      {persistedMeta && currentAnalysis && !loading && (
        <p className="ai-disclaimer" role="status">
          Saved assessment · {persistedMeta.provider || 'provider'} · {persistedMeta.model || 'model'}
          {persistedMeta.createdAt ? ` · ${persistedMeta.createdAt.slice(0, 10)}` : ''}
          {persistedMeta.stale
            ? ' — evidence changed since this assessment was generated; regenerate to refresh.'
            : ' — reopened without new inference.'}
        </p>
      )}
      {generatedUnsaved && currentAnalysis && !loading && !persistedMeta && (
        <p className="ai-disclaimer" role="status">
          Generated but not saved — this assessment will not persist after the panel closes.
        </p>
      )}
      {orgAiNotice && orgAiState && (
        <p className="ai-disclaimer" data-testid="org-ai-mode-state" role="status">
          Organization AI:{' '}
          {orgAiState.mode && orgAiState.status !== 'AVAILABLE'
            ? `${ORG_AI_MODE_NOTICE[orgAiState.mode].label} — `
            : ''}
          {orgAiNotice.label}: {orgAiNotice.message}
        </p>
      )}

      {showStateNotice && (
        <div className="ai-state-card" role="status" aria-live="polite">
          <div className="ai-block-title">{notice.label}</div>
          <p className="ai-block-copy">{notice.message}</p>
        </div>
      )}

      {currentAnalysis && currentAnalysis.in_scope && aiState === 'READY' && (
        <div className="ai-answer-card" role="group" aria-label="Contextual AI answer">
          {answerSections.map((section) => (
            <div className="ai-block" key={section.key}>
              <div className="ai-block-title">{section.label}</div>
              <ul className="ai-bullet-list">
                {section.items.map((item, idx) => (
                  <li key={`${section.key}-${idx}`}>{item}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}

      <div className="ai-quick-chips" role="group" aria-label="Suggested security questions">        {quickQuestions.map((prompt) => (
          <button
            key={prompt}
            type="button"
            className="ai-chip-btn"
            disabled={loading || orgAiBlocked}
            onClick={() => void runAiQuery(prompt)}
          >
            {prompt}
          </button>
        ))}
      </div>

      <form className="ai-ask-form" onSubmit={handleAskSubmit}>
        <input
          type="text"
          className="ai-ask-input"
          aria-label={`Ask Google Gemini about ${finding.domain}`}
          placeholder={`Ask a security question about ${finding.domain}…`}
          value={questionInput}
          maxLength={600}
          onChange={(e) => setQuestionInput(e.target.value)}
        />
        <button
          type="submit"
          className="ai-ask-submit"
          disabled={loading || orgAiBlocked || !questionInput.trim()}
        >
          <Send size={13} aria-hidden="true" />
          <span>Ask</span>
        </button>
      </form>

      {error && <div className="ai-error-box">{error}</div>}

      {currentAnalysis && currentAnalysis.in_scope && aiState === 'READY' && (
        <details className="ai-citation-card" role="group" aria-label="Authorized evidence citations">
          <summary className="ai-block-title">Evidence citations &amp; technical details</summary>
          <p className="ai-disclaimer">
            Only collected, non-synthetic, display-permitted observations are shown. Select a citation to jump to its evidence detail below.
          </p>
          {citations.length ? (
            <ul className="ai-bullet-list">
              {citations.map((row) => (
                <li key={row.anchor}>
                  <a
                    href={`#${row.anchor}`}
                    className="intel-link"
                    aria-label={`Open authorized evidence ${row.label}`}
                  >
                    [{row.id}] {row.label}
                  </a>
                  {' — '}{row.detail}
                </li>
              ))}
            </ul>
          ) : (
            <p className="ai-block-copy">
              NONE RECORDED — no display-permitted evidence reference was supplied. This is not a clean result.
            </p>
          )}
          {citations.map((row) => (
            <div className="ai-block" id={row.anchor} key={`detail-${row.anchor}`}>
              <div className="ai-block-title">{row.label}</div>
              <p className="ai-block-copy">{row.detail}</p>
            </div>
          ))}
          <p className="ai-disclaimer">{DIE13_AI_SCOPE_NOTE}</p>
        </details>
      )}

      <div className="ai-report-card" role="group" aria-label="Editable report draft">
        <div className="ai-block-title">Takedown Report — editable local draft</div>
        <p className="ai-disclaimer">{DIE13_REPORT_DRAFT_NOTE}</p>
        <button
          type="button"
          className="btn-inline-action"
          aria-expanded={reportDraftOpen}
          onClick={() => setReportDraftOpen((open) => !open)}
        >
          <FileText size={12} aria-hidden="true" />
          <span>{reportDraftOpen ? 'Hide Takedown Report draft' : 'Open Takedown Report draft'}</span>
        </button>
        {reportDraftOpen && (
          <>
            {!currentAnalysis && (
              <p className="ai-block-copy">
                No AI analysis is available to prefill this draft. Local notes are permitted; no text is generated or sent.
              </p>
            )}
            <textarea
              className="ai-ask-input"
              aria-label="Editable AI report draft"
              value={reportDraft}
              rows={10}
              style={{ width: '100%', resize: 'vertical', fontFamily: 'var(--font-data)', fontSize: 11.5, lineHeight: 1.5 }}
              onChange={(event) => setReportDraft(event.target.value)}
            />
            <p className="ai-disclaimer">
              <FileText size={12} aria-hidden="true" /> LOCAL ONLY — draft text stays in this panel; the application provides no submit or distribution action.
            </p>
          </>
        )}
      </div>

      <div
        className="ai-result-card"
        role="group"
        aria-label="Collected Intelligence (by source)"
      >
        <div className="ai-block-title">Collected Intelligence (by source)</div>
        <p className="ai-disclaimer">{INTELLIGENCE_SCOPE_NOTE}</p>
        {buildCollectedIntelligence(finding).map((category) => (
          <div className="ai-block" key={`collected-${category.key}`}>
            <div className="ai-block-title">{category.label}</div>
            <ul className="ai-bullet-list">
              {category.items.map((row, idx) => (
                <li key={`${category.key}-${idx}`}>{row}</li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      <div
        className="ai-result-card"
        role="group"
        aria-label="Visual and behavioral evidence"
      >
        <p className="ai-disclaimer">{VISUAL_EVIDENCE_SCOPE_NOTE}</p>
        {[
          ...buildVisualIntelligence(finding),
          ...buildBehavioralIntelligence(finding),
        ].map((category) => (
          <div className="ai-block" key={category.key}>
            <div className="ai-block-title">{category.label}</div>
            <ul className="ai-bullet-list">
              {category.rows.map((row) => (
                <li key={`${category.key}-${row.label}`}>
                  <strong>{row.label}:</strong> {row.value}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      <div
        className="ai-result-card"
        role="group"
        aria-label="Historical intelligence"
      >
        <p className="ai-disclaimer">{HISTORICAL_INTELLIGENCE_SCOPE_NOTE}</p>
        {buildHistoricalIntelligence(finding).map((category) => (
          <div className="ai-block" key={category.key}>
            <div className="ai-block-title">{category.label}</div>
            <ul className="ai-bullet-list">
              {category.rows.map((row) => (
                <li key={`${category.key}-${row.label}`}>
                  <strong>{row.label}:</strong> {row.value}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      <div
        className="ai-result-card"
        role="group"
        aria-label="Unified assessment (shadow)"
      >
        <div className="ai-block-title">Unified Assessment — {DIE10_SHADOW_LABEL}</div>
        <p className="ai-disclaimer">{DIE10_ASSESSMENT_SCOPE_NOTE}</p>
        {buildUnifiedAssessment(finding).map((category) => (
          <div className="ai-block" key={`die10-${category.key}`}>
            <div className="ai-block-title">{category.label}</div>
            <ul className="ai-bullet-list">
              {category.rows.map((row) => (
                <li key={`die10-${category.key}-${row.label}`}>
                  <strong>{row.label}:</strong> {row.value}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      {currentTurns.length > 0 && (
        <div className="ai-qa-thread">
          {currentTurns.map((turn, idx) => (
            <div
              key={`${turn.question}-${idx}`}
              className={`ai-qa-item ${turn.response.in_scope ? '' : 'is-refused'}`}
            >
              <div className="ai-qa-q">Q: {turn.question}</div>
              <div className="ai-qa-a">
                {!turn.response.in_scope && (
                  <span className="ai-refusal-tag">
                    <ShieldCheck size={12} aria-hidden="true" />
                    <span>Scope Guard</span>
                  </span>
                )}
                <p>{presentAiText(turn.response.answer)}</p>
                {turn.response.in_scope && turn.response.recommended_next_steps.length > 0 && (
                  <ul className="ai-bullet-list">
                    {turn.response.recommended_next_steps.map((step, sIdx) => (
                      <li key={sIdx}>{presentAiText(step)}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
