import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Maximize2, Minimize2 } from "lucide-react";
import { useCurrentInvestigation } from "./app/investigations/useCurrentInvestigation";
import { onAssistantOpenRequest } from "./app/assistant/assistantBus.ts";
import { readCsrfToken } from "./api/auth.ts";
import {
  normalizeOrgAiSettings,
  orgAiStatus,
  orgAiStatusNotice,
  type OrgAiStatus,
} from "./lib/orgAi.ts";

interface Citation {
  observation_id?: string;
}

interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  citations?: Citation[];
}

const COLORS = {
  bg: "#0b0e14",
  panel: "#0f172a",
  surface: "#151c2b",
  border: "#2b3547",
  text: "#e2e8f0",
  dim: "#94a3b8",
  user: "#4338ca",
  accent: "#38bdf8",
  error: "#f87171",
};

/**
 * Send bound: provider transport ceiling is 120s upstream; measured demo
 * responses take ~45s, with occasional multi-minute hosting stalls. 290s
 * covers the transport plus queueing; on abort the send path recovers via
 * conversation readback instead of re-asking.
 */
const CHAT_TIMEOUT_MS = 290_000;
const CHAT_SLOW_HINT_MS = 20_000;
const SUGGESTED_QUESTIONS = [
  "What are the strongest observed risk indicators?",
  "What evidence is missing?",
  "Explain the infrastructure relationships.",
  "Summarize this investigation for management.",
  "What should an analyst verify next?",
] as const;

/**
 * Bottom-right PROTEUS AI square. Clicking it opens a panel that hosts the
 * real, investigation-scoped assistant (/api/ai/chat: evidence-grounded answers,
 * citations and persisted conversation turns). Styled self-contained so it does
 * not depend on the workbench CSS scope.
 */
export function ProteusBottomRightChat({ inShell = false }: { inShell?: boolean } = {}) {
  const [mounted, setMounted] = useState(false);
  const [open, setOpen] = useState(false);
  const [expanded, setExpanded] = useState(false);
  // UIX-05: mounted by AppLayout (inShell) — the shell top bar is the single
  // visible entry point; the floating square renders only for non-shell
  // mounts. Sends are bounded (290s) with server-readback recovery: a
  // timed-out request may already have been persisted, so recovery re-reads
  // turns instead of blindly re-asking (no duplicate inference).

  // One shared notion of the current investigation: the route scan when
  // present, otherwise the last scan of the active organization.
  const { scanId: investigationId, organizationId, source } = useCurrentInvestigation();
  const ready = Boolean(organizationId && investigationId);

  const [aiStatus, setAiStatus] = useState<OrgAiStatus | null>(null);
  const [availabilityFailed, setAvailabilityFailed] = useState(false);
  const [availabilityAttempt, setAvailabilityAttempt] = useState(0);
  const [slowHint, setSlowHint] = useState(false);
  const [recoveredNotice, setRecoveredNotice] = useState(false);
  const contextRef = useRef<string>("");
  const activeControllerRef = useRef<AbortController | null>(null);
  contextRef.current = `${organizationId ?? ""}|${investigationId ?? ""}`;
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const threadRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setMounted(true);
    return () => {
      // Unmount cancels an in-flight send; the server may still persist the
      // turn, which the next mount recovers via conversation readback.
      activeControllerRef.current?.abort();
    };
  }, []);

  // Shell top-bar button toggles this panel via the shared bus (UIX-02R).
  useEffect(() => {
    return onAssistantOpenRequest(() => setOpen((prev) => !prev));
  }, []);

  // Escape closes the panel (keyboard parity with the drawer).
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  useEffect(() => {
    if (typeof document !== "undefined" && document.body) {
      document.body.dataset.bottomAiOpen = open ? "true" : "false";
    }
  }, [open]);

  const orgFetch = useCallback(
    (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (organizationId) headers.set("X-Organization-Id", organizationId);
      const csrf = readCsrfToken();
      if (csrf) headers.set("X-CSRF-Token", csrf);
      return fetch(path, { ...init, headers, credentials: "include" });
    },
    [organizationId]
  );

  // Reset when the investigation/organization changes.
  useEffect(() => {
    setMessages([]);
    setConversationId(null);
    setInput("");
    setError(null);
    setLoading(false);
    setAiStatus(null);
    setAvailabilityFailed(false);
    setSlowHint(false);
    setRecoveredNotice(false);
  }, [organizationId, investigationId]);

  // Restore the persisted conversation for the current investigation.
  // Returns the restored turns, or null when nothing was restored.
  const restoreConversation = useCallback(async (): Promise<ChatMessage[] | null> => {
    if (!organizationId || !investigationId) return null;
    const lres = await orgFetch(
      `/api/organizations/${organizationId}/ai/conversations?investigation_id=${investigationId}`
    );
    if (!lres.ok) return null;
    const ldata = await lres.json();
    const convs = Array.isArray(ldata.conversations) ? ldata.conversations : [];
    if (convs.length === 0) return null;
    const conv = convs[0];
    const tres = await orgFetch(
      `/api/organizations/${organizationId}/ai/conversations/${conv.conversation_id}/turns`
    );
    if (!tres.ok) return null;
    const tdata = await tres.json();
    const turns = Array.isArray(tdata.turns) ? tdata.turns : [];
    const mapped: ChatMessage[] = turns.map((t: any, i: number) => ({
      id: String(t.turn_id ?? i),
      role: t.role === "user" ? "user" : "assistant",
      text: String(t.text ?? ""),
      citations: Array.isArray(t.citations) ? t.citations : [],
    }));
    setConversationId(conv.conversation_id);
    setMessages(mapped);
    return mapped;
  }, [organizationId, investigationId, orgFetch]);

  // On open, read AI availability (unified orgAiStatus semantics) and
  // restore the most recent conversation.
  useEffect(() => {
    if (!open || !ready) return;
    let active = true;
    (async () => {
      try {
        const sres = await orgFetch(`/api/organizations/${organizationId}/ai/settings`);
        if (sres.ok) {
          const sdata = await sres.json();
          if (active) {
            setAiStatus(orgAiStatus(normalizeOrgAiSettings(sdata)));
            setAvailabilityFailed(false);
          }
        } else if (active) {
          setAvailabilityFailed(true);
        }
      } catch {
        if (active) setAvailabilityFailed(true);
      }
      try {
        await restoreConversation();
      } catch {
        /* optional readback; stay usable */
      }
    })();
    return () => {
      active = false;
    };
  }, [open, ready, organizationId, orgFetch, restoreConversation, availabilityAttempt]);

  useEffect(() => {
    if (!open) return;
    const el = threadRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages, loading, open]);

  const send = useCallback(
    async (raw: string) => {
      const question = raw.trim();
      if (!question || loading || !ready) return;
      if (aiStatus !== "AVAILABLE") return;
      const controller = new AbortController();
      activeControllerRef.current = controller;
      const sendContext = `${organizationId}|${investigationId}`;
      const timeoutId = window.setTimeout(() => controller.abort(), CHAT_TIMEOUT_MS);
      const slowId = window.setTimeout(() => setSlowHint(true), CHAT_SLOW_HINT_MS);
      setInput("");
      setError(null);
      setRecoveredNotice(false);
      setSlowHint(false);
      setMessages((prev) => [
        ...prev,
        { id: `u-${Date.now()}`, role: "user", text: question },
      ]);
      setLoading(true);
      try {
        const res = await orgFetch("/api/ai/chat", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            // Per-submission idempotency: the ledger reserves this key, so a
            // double-click/retry of THIS submission cannot double-infer.
            "Idempotency-Key": crypto.randomUUID(),
          },
          signal: controller.signal,
          body: JSON.stringify({
            investigation_id: investigationId,
            conversation_id: conversationId,
            question,
          }),
        });
        const rawBody = await res.text();
        if (!res.ok) {
          let detail = rawBody;
          try {
            const parsed = JSON.parse(rawBody);
            detail = parsed.detail ?? parsed.error ?? rawBody;
          } catch {
            /* keep raw */
          }
          setError(`AI error (${res.status}): ${String(detail).slice(0, 240)}`);
          return;
        }
        const data = JSON.parse(rawBody);
        const turn = data.turn ?? {};
        if (contextRef.current !== sendContext) return;
        setConversationId(data.conversation_id ?? conversationId);
        setMessages((prev) => [
          ...prev,
          {
            id: String(turn.turn_id ?? `a-${Date.now()}`),
            role: "assistant",
            text: String(turn.text ?? data.summary ?? ""),
            citations: Array.isArray(turn.citations) ? turn.citations : [],
          },
        ]);
      } catch (err) {
        const aborted = err instanceof DOMException && err.name === "AbortError";
        if (aborted) {
          // The request may already have succeeded server-side (turns persist
          // before the response returns). Recover by readback only when the
          // restored thread ends with THIS question + an assistant reply, so
          // an unrelated newer turn (other session) is never claimed as ours.
          // Context-switch guard: never write into a different org/investigation.
          let recovered: ChatMessage[] | null = null;
          if (contextRef.current === sendContext) {
            try {
              recovered = await restoreConversation();
            } catch {
              recovered = null;
            }
          }
          const candidates = recovered
            ? recovered
                .map((turn, idx) =>
                  turn.role === "user" &&
                  turn.text === question &&
                  recovered[idx + 1]?.role === "assistant"
                    ? idx
                    : -1
                )
                .filter((idx) => idx >= 0)
            : [];
          // Claim recovery only when exactly one matching exchange exists:
          // identical repeated questions (incl. from another session) are
          // ambiguous and must never be misattributed.
          if (candidates.length === 1 && contextRef.current === sendContext) {
            setRecoveredNotice(true);
          } else {
            if (contextRef.current === sendContext) {
              setError(
                "The request timed out before a response arrived. It may still complete; reopening this panel re-reads the saved conversation. Retrying below sends the question again and may duplicate it."
              );
            }
          }
        } else {
          setError(err instanceof Error ? err.message : "AI request failed");
        }
      } finally {
        window.clearTimeout(timeoutId);
        window.clearTimeout(slowId);
        if (activeControllerRef.current === controller) activeControllerRef.current = null;
        setSlowHint(false);
        setLoading(false);
      }
    },
    [aiStatus, conversationId, investigationId, loading, messages.length, orgFetch, ready, restoreConversation]
  );

  if (!mounted || typeof document === "undefined" || !document.body) {
    return null;
  }

  const canChat = ready && aiStatus === "AVAILABLE";
  const statusNotice = aiStatus ? orgAiStatusNotice(aiStatus) : null;
  const contextLabel = ready
    ? source === "recent"
      ? "last investigation"
      : "investigation assistant"
    : null;
  const header = (label: string, color: string) => (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
      <span style={{ width: 8, height: 8, borderRadius: 99, background: color }} />
      <span style={{ fontWeight: 700, fontSize: 12.5, letterSpacing: "0.03em" }}>{label}</span>
    </span>
  );

  return createPortal(
    <div
      id="proteus-bottom-right-chat"
      style={{
        position: "fixed",
        right: 20,
        bottom: 20,
        zIndex: 2147483647,
        pointerEvents: "auto",
        display: "flex",
        flexDirection: "column",
        alignItems: "flex-end",
        gap: 12,
        fontFamily: "system-ui, -apple-system, sans-serif",
      }}
    >
      {open && (
        <div
          style={{
            width: expanded ? "min(720px, calc(100vw - 32px))" : 440,
            maxWidth: "calc(100vw - 40px)",
            height: expanded ? "min(760px, calc(100dvh - 100px))" : "min(640px, calc(100dvh - 120px))",
            background: COLORS.bg,
            color: COLORS.text,
            border: `1px solid ${COLORS.border}`,
            borderRadius: 14,
            boxShadow: "0 20px 48px rgba(2,6,23,0.85)",
            display: "flex",
            flexDirection: "column",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              padding: "11px 14px",
              background: COLORS.panel,
              borderBottom: `1px solid ${COLORS.border}`,
              flex: "0 0 auto",
            }}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
              {header(
                "PROTEUS AI",
                availabilityFailed
                  ? COLORS.error
                  : aiStatus === "AVAILABLE"
                    ? COLORS.accent
                    : COLORS.dim
              )}
              <span style={{ fontSize: 11, color: COLORS.dim }}>
                {ready
                  ? availabilityFailed
                    ? "status unavailable"
                    : aiStatus === "AVAILABLE"
                    ? `${contextLabel} · ${String(investigationId).slice(0, 8)}…`
                    : aiStatus
                    ? statusNotice?.label.toLowerCase() ?? "checking…"
                    : "checking…"
                  : "no investigation open"}
              </span>
            </span>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <button
                type="button"
                onClick={() => setExpanded((prev) => !prev)}
                aria-label={expanded ? "Shrink PROTEUS AI chat panel" : "Expand PROTEUS AI chat panel"}
                aria-expanded={expanded}
                style={{
                  background: "transparent",
                  color: COLORS.dim,
                  border: `1px solid ${COLORS.border}`,
                  borderRadius: 6,
                  cursor: "pointer",
                  padding: "3px 7px",
                  display: "inline-flex",
                  alignItems: "center",
                }}
              >
                {expanded ? <Minimize2 size={13} aria-hidden="true" /> : <Maximize2 size={13} aria-hidden="true" />}
              </button>
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close PROTEUS AI chat"
                style={{
                  background: "transparent",
                  color: COLORS.dim,
                  border: "none",
                  cursor: "pointer",
                  fontSize: 18,
                  fontWeight: 700,
                  lineHeight: 1,
                  padding: "0 4px",
                }}
              >
                ×
              </button>
            </span>
          </div>

          <div
            ref={threadRef}
            style={{
              flex: "1 1 auto",
              minHeight: 0,
              overflowY: "auto",
              padding: 14,
              display: "flex",
              flexDirection: "column",
              gap: 10,
              background: COLORS.bg,
            }}
          >
            {!ready && (
              <div style={{ color: COLORS.dim, fontSize: 13, lineHeight: 1.55 }}>
                Open an investigation in the Scan workspace to chat with PROTEUS AI
                about its evidence, then reopen this panel.
              </div>
            )}
            {ready && availabilityFailed && (
              <div
                style={{
                  color: COLORS.error,
                  fontSize: 12.5,
                  border: "1px solid rgba(248,113,113,0.3)",
                  background: "rgba(248,113,113,0.08)",
                  borderRadius: 8,
                  padding: "9px 11px",
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                  flexWrap: "wrap",
                }}
              >
                <span>Could not read this organization&rsquo;s AI status. Chat stays off until the status is known.</span>
                <button
                  type="button"
                  onClick={() => setAvailabilityAttempt((value) => value + 1)}
                  style={{
                    background: "transparent",
                    color: COLORS.text,
                    border: `1px solid ${COLORS.border}`,
                    borderRadius: 6,
                    padding: "4px 10px",
                    fontSize: 12,
                    fontWeight: 700,
                    cursor: "pointer",
                  }}
                >
                  Retry
                </button>
              </div>
            )}
            {ready && aiStatus && aiStatus !== "AVAILABLE" && statusNotice && (
              <div
                style={{
                  color: COLORS.error,
                  fontSize: 12.5,
                  border: "1px solid rgba(248,113,113,0.3)",
                  background: "rgba(248,113,113,0.08)",
                  borderRadius: 8,
                  padding: "9px 11px",
                }}
              >
                <strong>{statusNotice.label}.</strong> {statusNotice.message}
              </div>
            )}
            {ready && messages.length === 0 && aiStatus === "AVAILABLE" && (
              <>
                <div style={{ color: COLORS.dim, fontSize: 13, lineHeight: 1.55 }}>
                  Ask about this investigation’s evidence, risk and confidence, or what
                  to check next.
                </div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }} role="group" aria-label="Suggested questions">
                  {SUGGESTED_QUESTIONS.map((suggestion) => (
                    <button
                      key={suggestion}
                      type="button"
                      disabled={loading}
                      onClick={() => void send(suggestion)}
                      style={{
                        background: COLORS.surface,
                        color: COLORS.text,
                        border: `1px solid ${COLORS.border}`,
                        borderRadius: 999,
                        padding: "5px 11px",
                        fontSize: 12,
                        cursor: loading ? "not-allowed" : "pointer",
                      }}
                    >
                      {suggestion}
                    </button>
                  ))}
                </div>
              </>
            )}
            {recoveredNotice && (
              <div style={{ color: COLORS.dim, fontSize: 12.5 }} role="status">
                Response recovered from the saved conversation after the wait timed out.
              </div>
            )}
            {messages.map((m) => (
              <div
                key={m.id}
                style={{
                  alignSelf: m.role === "user" ? "flex-end" : "flex-start",
                  maxWidth: "88%",
                  background: m.role === "user" ? COLORS.user : COLORS.surface,
                  border: `1px solid ${m.role === "user" ? "#6366f1" : COLORS.border}`,
                  color: COLORS.text,
                  padding: "9px 12px",
                  borderRadius: 10,
                  fontSize: 13.5,
                  lineHeight: 1.5,
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                }}
              >
                {m.text}
                {m.role === "assistant" && m.citations && m.citations.length > 0 && (
                  <div style={{ marginTop: 7, display: "flex", flexWrap: "wrap", gap: 5 }}>
                    {m.citations.slice(0, 6).map((c, i) => (
                      <span
                        key={`${c.observation_id ?? i}`}
                        style={{
                          fontFamily: "ui-monospace, monospace",
                          fontSize: 10.5,
                          color: "#93c5fd",
                          background: "rgba(56,189,248,0.10)",
                          border: "1px solid rgba(56,189,248,0.3)",
                          borderRadius: 5,
                          padding: "1px 5px",
                          maxWidth: 260,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                        title={String(c.observation_id ?? "")}
                      >
                        {String(c.observation_id ?? "evidence")}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
            {loading && (
              <div style={{ color: COLORS.dim, fontSize: 12.5 }} role="status">
                Thinking…{slowHint ? " Still waiting for the provider — this can take over a minute on the free demo tier." : ""}
              </div>
            )}
            {error && (
              <div
                style={{
                  color: COLORS.error,
                  fontSize: 12.5,
                  border: "1px solid rgba(248,113,113,0.3)",
                  background: "rgba(248,113,113,0.08)",
                  borderRadius: 8,
                  padding: "9px 11px",
                }}
              >
                {error}
              </div>
            )}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void send(input);
            }}
            style={{
              display: "flex",
              gap: 8,
              padding: "10px 12px",
              borderTop: `1px solid ${COLORS.border}`,
              background: COLORS.panel,
              flex: "0 0 auto",
            }}
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={
                !ready
                  ? "Open an investigation to chat…"
                  : canChat
                  ? "Ask about this investigation…"
                  : "AI unavailable"
              }
              disabled={!canChat || loading}
              style={{
                flex: 1,
                minWidth: 0,
                background: COLORS.bg,
                color: COLORS.text,
                border: `1px solid ${COLORS.border}`,
                borderRadius: 8,
                padding: "9px 11px",
                fontSize: 13.5,
                outline: "none",
                opacity: canChat ? 1 : 0.6,
              }}
            />
            <button
              type="submit"
              disabled={!canChat || loading || !input.trim()}
              style={{
                background: canChat ? COLORS.user : "#1f2937",
                color: "#fff",
                border: `1px solid ${canChat ? "#6366f1" : COLORS.border}`,
                borderRadius: 8,
                padding: "9px 15px",
                fontWeight: 700,
                fontSize: 12.5,
                cursor: canChat && input.trim() && !loading ? "pointer" : "not-allowed",
                opacity: canChat && input.trim() && !loading ? 1 : 0.55,
              }}
            >
              Send
            </button>
          </form>
        </div>
      )}

      {!inShell && (
      <div
        role="button"
        tabIndex={0}
        onClick={() => setOpen((prev) => !prev)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            setOpen((prev) => !prev);
          }
        }}
        aria-label={open ? "Close PROTEUS AI chat" : "Open PROTEUS AI chat"}
        aria-expanded={open}
        style={{
          width: 76,
          height: 76,
          background: "#1e293b",
          border: "1.5px solid #6366f1",
          borderRadius: 14,
          color: "#f8fafc",
          fontWeight: 800,
          fontSize: 12,
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          cursor: "pointer",
          boxShadow: "0 12px 28px rgba(2,6,23,0.8)",
        }}
      >
        <span style={{ color: "#a5b4fc" }}>PROTEUS</span>
        <span>AI</span>
      </div>
      )}
    </div>,
    document.body
  );
}
