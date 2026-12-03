import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { RotateCcw, Send, ShieldCheck, X } from 'lucide-react';
import { readCsrfToken } from '../api/auth.ts';
import { apiFetch, isCrossOriginApi } from '../api/client.ts';
import { useAuth } from '../app/auth/AuthProvider.tsx';
import { useOrganizations } from '../app/organizations/OrganizationProvider.tsx';

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  inScope?: boolean;
}

interface FloatingAiAssistantProps {
  route: string;
}

const STARTER_QUESTIONS = [
  'How does PROTEUS detect lookalike domains?',
  'What do Risk Score and Confidence mean?',
  'How does Live Enrich collect DNS, RDAP & TLS?',
  'How do I check a single suspicious URL?',
];

function GeminiSparkleIcon({ size = 20 }: { size?: number }) {
  const gradId = useId();
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="proteus-ai-fab-sparkle"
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
          <stop offset="0%" stopColor="#e0f2fe" />
          <stop offset="55%" stopColor="#38bdf8" />
          <stop offset="100%" stopColor="#0284c7" />
        </linearGradient>
      </defs>
    </svg>
  );
}

function renderFormattedInline(text: string): React.ReactNode[] {
  const parts = text.split(/(`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('`') && part.endsWith('`') && part.length >= 2) {
      return (
        <code key={idx} className="proteus-ai-fab-inline-code">
          {part.slice(1, -1)}
        </code>
      );
    }
    if (part.startsWith('**') && part.endsWith('**') && part.length >= 4) {
      return <strong key={idx}>{part.slice(2, -2)}</strong>;
    }
    return <span key={idx}>{part}</span>;
  });
}

function FormattedReply({ text }: { text: string }) {
  const lines = text.split(/\r?\n/);
  const blocks: React.ReactNode[] = [];
  let listItems: string[] = [];

  const flushList = (keyPrefix: string) => {
    if (listItems.length === 0) return;
    blocks.push(
      <ul key={`${keyPrefix}-ul`} className="proteus-ai-fab-list">
        {listItems.map((item, i) => (
          <li key={i}>{renderFormattedInline(item)}</li>
        ))}
      </ul>
    );
    listItems = [];
  };

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    const bulletMatch = line.match(/^(?:[-*]|\d+\.)\s+(.*)$/);
    if (bulletMatch) {
      listItems.push(bulletMatch[1]);
      return;
    }
    flushList(`b-${idx}`);
    if (line.length > 0) {
      blocks.push(
        <p key={`p-${idx}`} className="proteus-ai-fab-para">
          {renderFormattedInline(line)}
        </p>
      );
    }
  });
  flushList('end');

  return <>{blocks}</>;
}

export function FloatingAiAssistant({ route }: FloatingAiAssistantProps) {
  const { user } = useAuth();
  const { activeOrganization } = useOrganizations();
  const organizationId = activeOrganization?.id;
  const scopeKey = `${user?.id}:${organizationId}`;
  const scopeRef = useRef(scopeKey);
  scopeRef.current = scopeKey;
  const [open, setOpen] = useState<boolean>(false);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [modelLabel, setModelLabel] = useState<string>('AI assistant');

  const inputRef = useRef<HTMLInputElement | null>(null);
  const threadRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setMessages([]);
    setInput('');
    setError(null);
    setLoading(false);
    setModelLabel('AI assistant');
  }, [scopeKey]);

  useEffect(() => {
    if (typeof document !== 'undefined' && document.body) {
      document.body.dataset.floatingAiOpen = open ? 'true' : 'false';
      window.dispatchEvent(new CustomEvent('proteus:ai-drawer-toggle'));
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => {
      inputRef.current?.focus();
    }, 60);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const el = threadRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [messages, loading, open]);

  const sendMessage = useCallback(
    async (rawText: string) => {
      const text = rawText.trim();
      if (!text || loading) return;
      if (!user || !organizationId) {
        setError('Sign in and select an organization to use AI.');
        return;
      }

      const userMsg: ChatMessage = {
        id: `u-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        role: 'user',
        text,
      };
      const historyPayload = messages.slice(-8).map((m) => ({
        role: m.role,
        text: m.text,
      }));

      setMessages((prev) => [...prev, userMsg]);
      setInput('');
      setError(null);
      setLoading(true);

      const controller = new AbortController();
      const timeoutId = window.setTimeout(() => controller.abort(), 28000);

      try {
        const crossOrigin = isCrossOriginApi();
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
        };
        if (!crossOrigin) {
          headers['X-Organization-Id'] = organizationId;
          const csrf = readCsrfToken();
          if (csrf) headers['X-CSRF-Token'] = csrf;
        }
        const res = await apiFetch('/api/ai/assistant', {
          method: 'POST',
          headers,
          credentials: crossOrigin ? 'omit' : 'include',
          signal: controller.signal,
          body: JSON.stringify({
            message: text,
            history: historyPayload,
            context: { route },
          }),
        });

        const rawBody = await res.text();
        if (scopeRef.current !== scopeKey) return;
        let data: {
          reply?: string;
          in_scope?: boolean;
          model_label?: string;
          detail?: string;
          error?: string;
          message?: string;
        } = {};
        try {
          data = JSON.parse(rawBody);
        } catch {
          data = {};
        }

        if (!res.ok) {
          const textFallback = rawBody.trim() ? rawBody.trim().slice(0, 160) : '';
          throw new Error(
            data.detail ||
              data.error ||
              data.message ||
              (textFallback
                ? `HTTP ${res.status} — ${textFallback}`
                : `HTTP ${res.status} — Unable to reach PROTEUS AI`)
          );
        }

        const replyText = typeof data.reply === 'string' ? data.reply.trim() : '';
        if (!replyText) {
          throw new Error('Empty response received from PROTEUS AI. Please try again.');
        }

        if (typeof data.model_label === 'string' && data.model_label.trim()) {
          setModelLabel(data.model_label.trim());
        }

        const assistantMsg: ChatMessage = {
          id: `a-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          role: 'assistant',
          text: replyText,
          inScope: data.in_scope !== false,
        };
        setMessages((prev) => [...prev, assistantMsg]);
      } catch (err) {
        if (scopeRef.current !== scopeKey) return;
        if (err instanceof DOMException && err.name === 'AbortError') {
          setError('PROTEUS AI timed out waiting for a response. Please try again.');
        } else {
          setError(err instanceof Error ? err.message : 'Unable to reach PROTEUS AI.');
        }
      } finally {
        window.clearTimeout(timeoutId);
        if (scopeRef.current === scopeKey) setLoading(false);
      }
    },
    [loading, messages, route, user, organizationId, scopeKey]
  );

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void sendMessage(input);
  };

  return (
    <div className="proteus-ai-fab-root" aria-live="polite">
      {open && (
        <section
          className="proteus-ai-fab-panel"
          role="dialog"
          aria-label="PROTEUS AI Assistant"
        >
          <header className="proteus-ai-fab-header">
            <div className="proteus-ai-fab-brand">
              <div className="proteus-ai-fab-brand-icon">
                <GeminiSparkleIcon size={18} />
              </div>
              <div className="proteus-ai-fab-brand-text">
                <span className="proteus-ai-fab-title">PROTEUS AI</span>
                <span className="proteus-ai-fab-subtitle">{modelLabel} · AI-generated</span>
              </div>
            </div>

            <div className="proteus-ai-fab-header-actions">
              {messages.length > 0 && (
                <button
                  type="button"
                  className="proteus-ai-fab-icon-btn"
                  title="Clear conversation"
                  aria-label="Clear conversation"
                  onClick={() => {
                    setMessages([]);
                    setError(null);
                  }}
                >
                  <RotateCcw size={14} aria-hidden="true" />
                </button>
              )}
              <button
                type="button"
                className="proteus-ai-fab-icon-btn"
                title="Close assistant"
                aria-label="Close PROTEUS AI"
                onClick={() => setOpen(false)}
              >
                <X size={16} aria-hidden="true" />
              </button>
            </div>
          </header>

          <div className="proteus-ai-fab-thread" ref={threadRef}>
            {messages.length === 0 ? (
              <div className="proteus-ai-fab-welcome">
                <p className="proteus-ai-fab-welcome-text">
                  Ask about PROTEUS scans, lookalike detection, risk scoring, or DNS and TLS telemetry.
                </p>
                <div className="proteus-ai-fab-starters">
                  {STARTER_QUESTIONS.map((q) => (
                    <button
                      key={q}
                      type="button"
                      className="proteus-ai-fab-starter-btn"
                      disabled={loading}
                      onClick={() => void sendMessage(q)}
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((msg) => (
                <div
                  key={msg.id}
                  className={`proteus-ai-fab-msg ${
                    msg.role === 'user' ? 'is-user' : 'is-assistant'
                  } ${msg.inScope === false ? 'is-refused' : ''}`}
                >
                  {msg.role === 'assistant' && msg.inScope === false && (
                    <span className="proteus-ai-fab-guard">
                      <ShieldCheck size={12} aria-hidden="true" />
                      <span>Safety Guard</span>
                    </span>
                  )}
                  {msg.role === 'user' ? (
                    <p className="proteus-ai-fab-para">{msg.text}</p>
                  ) : (
                    <FormattedReply text={msg.text} />
                  )}
                </div>
              ))
            )}

            {loading && (
              <div className="proteus-ai-fab-msg is-assistant is-loading">
                <span className="proteus-ai-fab-dots" aria-label="Thinking">
                  <span />
                  <span />
                  <span />
                </span>
              </div>
            )}

            {error && <div className="proteus-ai-fab-error">{error}</div>}
          </div>

          <form className="proteus-ai-fab-form" onSubmit={handleSubmit}>
            <input
              ref={inputRef}
              type="text"
              className="proteus-ai-fab-input"
              aria-label="Ask PROTEUS AI a question"
              placeholder="Ask a question…"
              value={input}
              maxLength={1000}
              onChange={(e) => setInput(e.target.value)}
            />
            <button
              type="submit"
              className="proteus-ai-fab-send"
              disabled={loading || !input.trim()}
              aria-label="Send message"
            >
              <Send size={15} aria-hidden="true" />
            </button>
          </form>
        </section>
      )}

      <button
        type="button"
        className={`proteus-ai-fab-trigger ${open ? 'is-open' : ''}`}
        aria-label={open ? 'Close PROTEUS AI assistant' : 'Open PROTEUS AI assistant'}
        aria-expanded={open}
        title="Ask PROTEUS AI"
        onClick={() => setOpen((prev) => !prev)}
      >
        {open ? <X size={20} aria-hidden="true" /> : <GeminiSparkleIcon size={22} />}
        {!open && <span className="proteus-ai-fab-trigger-label">AI</span>}
      </button>
    </div>
  );
}
