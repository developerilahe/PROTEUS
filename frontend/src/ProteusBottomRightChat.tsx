import { useEffect, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";

type ChatMessage = {
  id: number;
  role: "user" | "assistant";
  text: string;
};

export function ProteusBottomRightChat() {
  const [mounted, setMounted] = useState(false);
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 1,
      role: "assistant",
      text: "PROTEUS AI ready. Enter a prompt below.",
    },
  ]);

  useEffect(() => {
    setMounted(true);
  }, []);

  useEffect(() => {
    if (typeof document !== "undefined" && document.body) {
      document.body.dataset.bottomAiOpen = open ? "true" : "false";
      window.dispatchEvent(new CustomEvent("proteus:ai-drawer-toggle"));
    }
  }, [open]);

  async function handleSend(e: FormEvent) {
    e.preventDefault();
    const prompt = input.trim();
    if (!prompt || loading) return;

    const historyPayload = messages.map((m) => ({
      role: m.role,
      text: m.text,
    }));

    setMessages((prev) => [...prev, { id: Date.now(), role: "user", text: prompt }]);
    setInput("");
    setLoading(true);

    try {
      const res = await fetch("/api/ai/assistant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({
          message: prompt,
          history: historyPayload,
        }),
      });

      const ct = res.headers.get("content-type") || "";
      let reply = `HTTP ${res.status}`;
      if (ct.includes("application/json")) {
        const data = await res.json();
        reply =
          data?.reply ??
          data?.response ??
          data?.answer ??
          data?.summary ??
          data?.detail ??
          data?.error ??
          data?.message ??
          JSON.stringify(data);
        if (!res.ok) {
          reply = `HTTP ${res.status}: ${reply}`;
        }
      } else {
        const txt = await res.text();
        if (txt) reply = res.ok ? txt : `HTTP ${res.status}: ${txt}`;
      }

      setMessages((prev) => [
        ...prev,
        { id: Date.now() + 1, role: "assistant", text: reply },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: "assistant",
          text: `Error: ${err instanceof Error ? err.message : String(err)}`,
        },
      ]);
    } finally {
      setLoading(false);
    }
  }

  if (!mounted || typeof document === "undefined" || !document.body) {
    return null;
  }

  return createPortal(
    <div
      id="proteus-bottom-right-chat"
      style={{
        position: "fixed",
        right: "20px",
        bottom: "20px",
        zIndex: 2147483647,
        pointerEvents: "auto",
        display: "flex",
        flexDirection: "column",
        alignItems: "flex-end",
        gap: "12px",
        fontFamily: "system-ui, -apple-system, sans-serif",
      }}
    >
      {open && (
        <div
          style={{
            width: "430px",
            maxWidth: "calc(100vw - 40px)",
            maxHeight: "560px",
            background: "#0f172a",
            color: "#f8fafc",
            border: "1px solid #334155",
            borderRadius: "12px",
            boxShadow: "0 16px 40px rgba(2, 6, 23, 0.8)",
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
              background: "#1e293b",
              borderBottom: "1px solid #334155",
              color: "#f8fafc",
              fontWeight: 700,
              fontSize: "13px",
              letterSpacing: "0.02em",
            }}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
              <span
                style={{
                  width: "9px",
                  height: "9px",
                  borderRadius: "9999px",
                  background: "#6366f1",
                  display: "inline-block",
                }}
              />
              PROTEUS AI
            </span>
            <button
              type="button"
              onClick={() => setOpen(false)}
              style={{
                background: "transparent",
                color: "#cbd5e1",
                border: "none",
                cursor: "pointer",
                fontSize: "18px",
                fontWeight: 700,
                lineHeight: 1,
                padding: "0 4px",
              }}
              aria-label="Close PROTEUS AI chat"
            >
              ×
            </button>
          </div>

          <div
            style={{
              padding: "12px 14px",
              overflowY: "auto",
              minHeight: "270px",
              maxHeight: "380px",
              display: "flex",
              flexDirection: "column",
              gap: "10px",
              fontSize: "14px",
              lineHeight: 1.45,
            }}
          >
            {messages.map((m) => (
              <div
                key={m.id}
                style={{
                  alignSelf: m.role === "user" ? "flex-end" : "flex-start",
                  background: m.role === "user" ? "#4f46e5" : "#1e293b",
                  border: m.role === "user" ? "1px solid #6366f1" : "1px solid #334155",
                  color: "#f8fafc",
                  padding: "9px 12px",
                  borderRadius: "9px",
                  maxWidth: "88%",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                }}
              >
                {m.text}
              </div>
            ))}
            {loading && (
              <div style={{ color: "#a5b4fc", fontSize: "13px" }}>Thinking...</div>
            )}
          </div>

          <form
            onSubmit={handleSend}
            style={{
              display: "flex",
              gap: "8px",
              padding: "10px 12px",
              borderTop: "1px solid #1e293b",
              background: "#090d16",
            }}
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Chat with PROTEUS AI..."
              style={{
                flex: 1,
                background: "#0f172a",
                color: "#f8fafc",
                border: "1px solid #334155",
                borderRadius: "8px",
                padding: "9px 11px",
                fontSize: "14px",
                outline: "none",
              }}
            />
            <button
              type="submit"
              disabled={loading}
              style={{
                background: "#4f46e5",
                color: "#ffffff",
                border: "1px solid #6366f1",
                borderRadius: "8px",
                padding: "9px 14px",
                fontWeight: 700,
                cursor: "pointer",
                fontSize: "13px",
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
        style={{
          width: "76px",
          height: "76px",
          background: "#1e293b",
          border: "1.5px solid #6366f1",
          borderRadius: "14px",
          color: "#f8fafc",
          fontWeight: 800,
          fontSize: "12px",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          cursor: "pointer",
          boxShadow: "0 12px 28px rgba(2, 6, 23, 0.8)",
        }}
      >
        <span style={{ color: "#a5b4fc" }}>PROTEUS</span>
        <span>AI</span>
      </div>
    </div>,
    document.body
  );
}
