import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { Lock, Send, ShieldCheck } from 'lucide-react';
import { readCsrfToken } from '../api/auth.ts';
import { useAuth } from '../app/auth/AuthProvider.tsx';
import { useOrganizations } from '../app/organizations/OrganizationProvider.tsx';
import type {
  DomainAiExplanationDto,
  FindingDto,
} from '../types/proteus-api.ts';

interface DomainAiPanelProps {
  finding: FindingDto;
  compact?: boolean;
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

export function DomainAiPanel({ finding, compact = false }: DomainAiPanelProps) {
  const { user } = useAuth();
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id;
  const cacheKey = `${user?.id}:${organizationId}:${finding.domain}`;
  const [questionInput, setQuestionInput] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [, setStoreTick] = useState<number>(0);
  const activeDomainRef = useRef<string>(cacheKey);
  activeDomainRef.current = cacheKey;

  useEffect(() => {
    const onUpdate = () => setStoreTick((t) => t + 1);
    cacheListeners.add(onUpdate);
    return () => {
      cacheListeners.delete(onUpdate);
    };
  }, []);

  useEffect(() => {
    setError(null);
    setQuestionInput('');
    setLoading(false);
  }, [cacheKey]);

  const currentAnalysis = analysisCache.get(cacheKey) ?? null;
  const currentTurns = turnsCache.get(cacheKey) ?? [];

  const runAiQuery = useCallback(
    async (customQuestion?: string) => {
      if (!user || !organizationId) {
        setError('Sign in and select an organization to use AI.');
        return;
      }
      const targetDomain = finding.domain;
      const targetKey = cacheKey;
      const trimmedQuestion = customQuestion?.trim() ?? '';
      setLoading(true);
      setError(null);

      const priorTurns = turnsCache.get(targetKey) ?? [];
      const historyPayload = priorTurns.flatMap((t) => [
        { role: 'user' as const, text: t.question },
        { role: 'assistant' as const, text: t.response.answer },
      ]);

      const controller = new AbortController();
      const timeoutId = window.setTimeout(() => controller.abort(), 28000);

      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
          'X-Organization-Id': organizationId,
        };
        const csrf = readCsrfToken();
        if (csrf) headers['X-CSRF-Token'] = csrf;
        const res = await fetch('/api/ai/explain-domain', {
          method: 'POST',
          headers,
          credentials: 'include',
          signal: controller.signal,
          body: JSON.stringify({
            domain: targetDomain,
            question: trimmedQuestion || undefined,
            finding,
            history: historyPayload,
          }),
        });

        const rawText = await res.text();
        if (activeDomainRef.current !== targetKey) return;
        let data: Partial<DomainAiExplanationDto> & { detail?: string; error?: string } = {};
        try {
          data = JSON.parse(rawText);
        } catch {
          data = {};
        }

        if (!res.ok) {
          throw new Error(
            data.detail || data.error || `HTTP ${res.status} — Unable to reach AI analyst`
          );
        }

        const parsed = data as DomainAiExplanationDto;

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
          if (activeDomainRef.current === targetKey) {
            setQuestionInput('');
          }
        } else {
          analysisCache.set(targetKey, parsed);
          notifyCacheListeners();
        }
      } catch (err) {
        if (activeDomainRef.current === targetKey) {
          if (err instanceof DOMException && err.name === 'AbortError') {
            setError('AI explanation timed out waiting for a response. Please try again.');
          } else {
            setError(err instanceof Error ? err.message : 'Unable to run AI explanation.');
          }
        }
      } finally {
        window.clearTimeout(timeoutId);
        if (activeDomainRef.current === targetKey) setLoading(false);
      }
    },
    [finding, user, organizationId, cacheKey]
  );

  const quickQuestions = [
    `Why is ${finding.domain} scored ${finding.score}/100?`,
    'Explain DNS, mail records & TLS risk',
    'Assess registrar, age & server location',
    'What takedown or remediation applies?',
  ];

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
              <span className="ai-provider-name">
                {currentAnalysis?.provider || 'Google Gemini'}
              </span>
              <span className="ai-model-id">
                {currentAnalysis?.model || 'configured model'} · AI-generated
              </span>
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
          disabled={loading}
          onClick={() => void runAiQuery()}
        >
          {loading
            ? 'Analyzing…'
            : currentAnalysis
              ? 'Refresh AI Analysis'
              : `Explain ${finding.domain}`}
        </button>
      </div>

      <p className="ai-disclaimer">
        AI-generated from this finding's evidence. Verify against the dossier before acting.
      </p>
      <div className="ai-quick-chips" role="group" aria-label="Suggested security questions">        {quickQuestions.map((prompt) => (
          <button
            key={prompt}
            type="button"
            className="ai-chip-btn"
            disabled={loading}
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
          disabled={loading || !questionInput.trim()}
        >
          <Send size={13} aria-hidden="true" />
          <span>Ask</span>
        </button>
      </form>

      {error && <div className="ai-error-box">{error}</div>}

      {currentAnalysis && currentAnalysis.in_scope && (
        <div className="ai-result-card">
          {currentAnalysis.executive_summary && (
            <div className="ai-block">
              <div className="ai-block-title">Executive Assessment</div>
              <p className="ai-block-copy">{currentAnalysis.executive_summary}</p>
            </div>
          )}

          {currentAnalysis.answer && (
            <div className="ai-block">
              <div className="ai-block-title">Detailed Explanation</div>
              <p className="ai-block-copy">{currentAnalysis.answer}</p>
            </div>
          )}

          {currentAnalysis.key_risk_drivers.length > 0 && (
            <div className="ai-block">
              <div className="ai-block-title">Key Risk Drivers</div>
              <ul className="ai-bullet-list">
                {currentAnalysis.key_risk_drivers.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          {currentAnalysis.infrastructure_and_registration_notes.length > 0 && (
            <div className="ai-block">
              <div className="ai-block-title">Infrastructure &amp; Registration</div>
              <ul className="ai-bullet-list">
                {currentAnalysis.infrastructure_and_registration_notes.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          {currentAnalysis.recommended_next_steps.length > 0 && (
            <div className="ai-block">
              <div className="ai-block-title">Recommended Actions</div>
              <ul className="ai-bullet-list">
                {currentAnalysis.recommended_next_steps.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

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
                <p>{turn.response.answer}</p>
                {turn.response.in_scope && turn.response.recommended_next_steps.length > 0 && (
                  <ul className="ai-bullet-list">
                    {turn.response.recommended_next_steps.map((step, sIdx) => (
                      <li key={sIdx}>{step}</li>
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
