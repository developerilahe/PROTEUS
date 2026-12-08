import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useOrganizations } from "./app/organizations/OrganizationProvider";
import { readCsrfToken } from "./api/auth.ts";

interface ProteusBottomRightChatProps {
  route: string;
}

interface Citation {
  observation_id?: string;
}

interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  text: string;
  citations?: Citation[];
}

function investigationIdFromRoute(route: string): string | null {
  const match = route.match(/^\/scan\/([0-9a-fA-F-]{36})(?:\/|$)/);
  return match ? match[1] : null;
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
 * Bottom-right PROTEUS AI square. Clicking it opens a panel that hosts the
 * real, investigation-scoped assistant (/api/ai/chat: evidence-grounded answers,
 * citations and persisted conversation turns). Styled self-contained so it does
 * not depend on the workbench CSS scope.
 */
export function ProteusBottomRightChat({ route }: ProteusBottomRightChatProps) {
  const { activeOrganization } = useOrganizations();
  const [mounted, setMounted] = useState(false);
  const [open, setOpen] = useState(false);

  const investigationId = investigationIdFromRoute(route);
  const organizationId = activeOrganization?.id ?? null;
  const ready = Boolean(organizationId && investigationId);

  const [availability, setAvailability] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const threadRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setMounted(true);
  }, []);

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
  }, [organizationId, investigationId]);

  // On open, read AI availability and restore the most recent conversation.
  useEffect(() => {
    if (!open || !ready) return;
    let active = true;
    (async () => {
      try {
        const sres = await orgFetch(`/api/organizations/${organizationId}/ai/settings`);
        if (sres.ok) {
          const sdata = await sres.json();
          if (active) setAvailability(String(sdata.availability ?? "").toUpperCase() || null);
        }
        const lres = await orgFetch(
          `/api/organizations/${organizationId}/ai/conversations?investigation_id=${investigationId}`
        );
        if (!lres.ok) return;
        const ldata = await lres.json();
        const convs = Array.isArray(ldata.conversations) ? ldata.conversations : [];
        if (convs.length === 0) return;
        const conv = convs[0];
        const tres = await orgFetch(
          `/api/organizations/${organizationId}/ai/conversations/${conv.conversation_id}/turns`
        );
        if (!tres.ok) return;
        const tdata = await tres.json();
        const turns = Array.isArray(tdata.turns) ? tdata.turns : [];
        if (!active) return;
        setConversationId(conv.conversation_id);
        setMessages(
          turns.map((t: any, i: number) => ({
            id: String(t.turn_id ?? i),
            role: t.role === "user" ? "user" : "assistant",
            text: String(t.text ?? ""),
            citations: Array.isArray(t.citations) ? t.citations : [],
          }))
        );
      } catch {
        /* optional readback; stay usable */
      }
    })();
    return () => {
      active = false;
    };
  }, [open, ready, organizationId, investigationId, orgFetch]);

  useEffect(() => {
    if (!open) return;
    const el = threadRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages, loading, open]);

  const send = useCallback(
    async (raw: string) => {
      const question = raw.trim();
      if (!question || loading || !ready) return;
      if (availability !== "AVAILABLE") return;
      setInput("");
      setError(null);
      setMessages((prev) => [
        ...prev,
        { id: `u-${Date.now()}`, role: "user", text: question },
      ]);
      setLoading(true);
      try {
        const res = await orgFetch("/api/ai/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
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
        setError(err instanceof Error ? err.message : "AI request failed");
      } finally {
        setLoading(false);
      }
    },
    [availability, conversationId, investigationId, loading, orgFetch, ready]
  );

  if (!mounted || typeof document === "undefined" || !document.body) {
    return null;
  }

  const canChat = ready && availability === "AVAILABLE";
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
            width: 440,
            maxWidth: "calc(100vw - 40px)",
            height: "min(640px, calc(100vh - 120px))",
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
              {header("PROTEUS AI", COLORS.accent)}
              <span style={{ fontSize: 11, color: COLORS.dim }}>
                {ready
                  ? availability === "AVAILABLE"
                    ? "investigation assistant"
                    : availability
                    ? `AI ${availability.toLowerCase()}`
                    : "checking…"
                  : "no investigation open"}
              </span>
            </span>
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
            {ready && availability && availability !== "AVAILABLE" && (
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
                AI is not available for this organization ({availability.toLowerCase()}).
              </div>
            )}
            {ready && messages.length === 0 && availability === "AVAILABLE" && (
              <div style={{ color: COLORS.dim, fontSize: 13, lineHeight: 1.55 }}>
                Ask about this investigation’s evidence, risk and confidence, or what
                to check next.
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
              <div style={{ color: COLORS.dim, fontSize: 12.5 }}>Thinking…</div>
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
    </div>,
    document.body
  );
}
