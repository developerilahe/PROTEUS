import { useState, type FormEvent } from "react";

type ChatMessage = {
  id: number;
  role: "user" | "assistant";
  text: string;
};

export function ProteusBottomLeftChat() {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 1,
      role: "assistant",
      text: "PROTEUS prompt ready. Ask about domains, DNS/mail auth, IPs, or threat intel.",
    },
  ]);

  async function handleSend(e: FormEvent) {
    e.preventDefault();
    const prompt = input.trim();
    if (!prompt || loading) return;

    const userMsg: ChatMessage = { id: Date.now(), role: "user", text: prompt };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");
    setLoading(true);

    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt, message: prompt }),
      });

      let replyText = `Status ${res.status}`;
      const contentType = res.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        const data = await res.json();
        replyText =
          data.reply ??
          data.response ??
          data.answer ??
          data.message ??
          JSON.stringify(data);
      } else {
        replyText = await res.text();
      }

      setMessages((prev) => [
        ...prev,
        { id: Date.now() + 1, role: "assistant", text: replyText },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: "assistant",
          text: `Request error: ${err instanceof Error ? err.message : String(err)}`,
        },
      ]);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div
      id="proteus-bottom-left-chat"
      style={{
        position: "fixed",
        left: "18px",
        bottom: "18px",
        zIndex: 9999,
        display: "flex",
        flexDirection: "column",
        alignItems: "flex-start",
        gap: "10px",
        fontFamily: "system-ui, -apple-system, sans-serif",
      }}
    >
      {open && (
        <div
          style={{
            width: "340px",
            maxHeight: "420px",
            background: "#0d1117",
            color: "#e6edf3",
            border: "1px solid #facc15",
            borderRadius: "10px",
            boxShadow: "0 12px 32px rgba(0, 0, 0, 0.55)",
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
              padding: "10px 12px",
              background: "#161b22",
              borderBottom: "1px solid #30363d",
              fontWeight: 700,
              fontSize: "13px",
            }}
          >
            <span>PROTEUS PROMPT</span>
            <button
              type="button"
              onClick={() => setOpen(false)}
              style={{
                background: "transparent",
                color: "#facc15",
                border: "none",
                cursor: "pointer",
                fontSize: "15px",
                fontWeight: 700,
              }}
              aria-label="Close PROTEUS chat"
            >
              ×
            </button>
          </div>

          <div
            style={{
              padding: "10px 12px",
              overflowY: "auto",
              flex: 1,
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
                  background: m.role === "user" ? "#facc15" : "#21262d",
                  color: m.role === "user" ? "#0d1117" : "#e6edf3",
                  padding: "7px 10px",
                  borderRadius: "8px",
                  maxWidth: "88%",
                  whiteSpace: "pre-wrap",
                  wordBreak: "break-word",
                }}
              >
                {m.text}
              </div>
            ))}
            {loading && (
              <div style={{ color: "#facc15", fontSize: "12px" }}>Thinking...</div>
            )}
          </div>

          <form
            onSubmit={handleSend}
            style={{
              display: "flex",
              gap: "6px",
              padding: "8px",
              borderTop: "1px solid #30363d",
              background: "#161b22",
            }}
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Type a prompt..."
              style={{
                flex: 1,
                background: "#0d1117",
                color: "#e6edf3",
                border: "1px solid #30363d",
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
                background: "#facc15",
                color: "#0d1117",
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
          if (e.key === "Enter" || e.key === " ") setOpen((prev) => !prev);
        }}
        title="Open PROTEUS Prompt Chat"
        style={{
          display: "inline-flex",
          alignItems: "center",
          gap: "8px",
          padding: "8px 12px",
          borderRadius: "999px",
          background: "#0d1117",
          border: "1.5px solid #facc15",
          color: "#facc15",
          fontWeight: 700,
          fontSize: "12px",
          letterSpacing: "0.06em",
          cursor: "pointer",
          boxShadow: "0 6px 20px rgba(0, 0, 0, 0.45)",
        }}
      >
        <img
          src="/proteus-logo.png"
          alt="PROTEUS logo"
          onError={(e) => {
            (e.currentTarget as HTMLImageElement).style.display = "none";
          }}
          style={{ width: "22px", height: "22px", borderRadius: "50%", objectFit: "cover" }}
        />
        <span>PROTEUS</span>
      </div>
    </div>
  );
}
