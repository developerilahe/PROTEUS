import { useEffect, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { isCrossOriginUrl, resolveApiUrl } from "./api/client.ts";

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
    console.log("[PROTEUS] ProteusBottomRightChat mounted");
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
      const targetUrl = resolveApiUrl("/api/ai/assistant");
      const res = await fetch(targetUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: isCrossOriginUrl(targetUrl) ? "omit" : "same-origin",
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
        right: "18px",
        bottom: "18px",
        zIndex: 2147483647,
        pointerEvents: "auto",
        display: "flex",
        flexDirection: "column",
        alignItems: "flex-end",
        gap: "10px",
        fontFamily: "system-ui, -apple-system, sans-serif",
      }}
    >
      {open && (
        <div
          style={{
            width: "340px",
            maxHeight: "420px",
            background: "#111111",
            color: "#ffffff",
            border: "2px solid #ef4444",
            borderRadius: "8px",
            boxShadow: "0 12px 32px rgba(0, 0, 0, 0.75)",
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
              padding: "8px 12px",
              background: "#dc2626",
              color: "#ffffff",
              fontWeight: 700,
              fontSize: "12px",
            }}
          >
            <span>PROTEUS AI</span>
            <button
              type="button"
              onClick={() => setOpen(false)}
              style={{
                background: "transparent",
                color: "#ffffff",
                border: "none",
                cursor: "pointer",
                fontSize: "16px",
                fontWeight: 700,
              }}
              aria-label="Close PROTEUS AI chat"
            >
              ×
            </button>
          </div>

          <div
            style={{
              padding: "10px 12px",
              overflowY: "auto",
              minHeight: "170px",
              maxHeight: "250px",
              display: "flex",
              flexDirection: "column",
              gap: "8px",
              fontSize: "13px",
            }}
          >
            {messages.map((m) => (
              <div
                key={m.id}
                style={{
                  alignSelf: m.role === "user" ? "flex-end" : "flex-start",
                  background: m.role === "user" ? "#dc2626" : "#262626",
                  color: "#ffffff",
                  padding: "7px 10px",
                  borderRadius: "6px",
                  maxWidth: "88%",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                }}
              >
                {m.text}
              </div>
            ))}
            {loading && (
              <div style={{ color: "#fca5a5", fontSize: "12px" }}>Sending...</div>
            )}
          </div>

          <form
            onSubmit={handleSend}
            style={{
              display: "flex",
              gap: "6px",
              padding: "8px",
              borderTop: "1px solid #333333",
              background: "#18181b",
            }}
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Chat with PROTEUS AI..."
              style={{
                flex: 1,
                background: "#09090b",
                color: "#ffffff",
                border: "1px solid #ef4444",
                borderRadius: "6px",
                padding: "7px 9px",
                fontSize: "13px",
                outline: "none",
              }}
            />
            <button
              type="submit"
              disabled={loading}
              style={{
                background: "#dc2626",
                color: "#ffffff",
                border: "none",
                borderRadius: "6px",
                padding: "7px 12px",
                fontWeight: 700,
                cursor: "pointer",
                fontSize: "12px",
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
          width: "68px",
          height: "68px",
          background: "#dc2626",
          border: "2px solid #ffffff",
          borderRadius: "8px",
          color: "#ffffff",
          fontWeight: 800,
          fontSize: "11px",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          cursor: "pointer",
          boxShadow: "0 8px 24px rgba(0, 0, 0, 0.75)",
        }}
      >
        <span>PROTEUS</span>
        <span>AI</span>
      </div>
    </div>,
    document.body
  );
}

