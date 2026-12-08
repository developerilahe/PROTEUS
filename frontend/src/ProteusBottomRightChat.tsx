import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { AIConversationPanel } from "./components/AIConversationPanel";
import { useOrganizations } from "./app/organizations/OrganizationProvider";

interface ProteusBottomRightChatProps {
  route: string;
}

function investigationIdFromRoute(route: string): string | null {
  // The investigation workspace route is /scan/{uuid}; only there does the
  // contextual assistant have a tenant-scoped evidence package to chat over.
  const match = route.match(/^\/scan\/([0-9a-fA-F-]{36})(?:\/|$)/);
  return match ? match[1] : null;
}

/**
 * Persistent bottom-right "PROTEUS AI" square. On an investigation workspace it
 * hosts the real, evidence-grounded conversation (same component and gateway as
 * the workspace assistant); elsewhere it explains that no investigation is open.
 */
export function ProteusBottomRightChat({ route }: ProteusBottomRightChatProps) {
  const [mounted, setMounted] = useState(false);
  const [open, setOpen] = useState(false);
  const { activeOrganization } = useOrganizations();

  const investigationId = investigationIdFromRoute(route);
  const organizationId = activeOrganization?.id ?? null;
  const ready = Boolean(organizationId && investigationId);

  useEffect(() => {
    setMounted(true);
  }, []);

  useEffect(() => {
    if (typeof document !== "undefined" && document.body) {
      document.body.dataset.bottomAiOpen = open ? "true" : "false";
      window.dispatchEvent(new CustomEvent("proteus:ai-drawer-toggle"));
    }
  }, [open]);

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
            width: "440px",
            maxWidth: "calc(100vw - 40px)",
            height: "min(640px, calc(100vh - 140px))",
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
              flex: "0 0 auto",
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
              <span style={{ color: "#94a3b8", fontWeight: 500, fontSize: "11px" }}>
                {ready ? "investigation assistant" : "no investigation open"}
              </span>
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

          <div style={{ flex: "1 1 auto", minHeight: 0, overflowY: "auto" }}>
            {ready ? (
              <AIConversationPanel
                organizationId={organizationId as string}
                investigationId={investigationId as string}
                contextSource="investigation"
              />
            ) : (
              <div style={{ padding: "18px", color: "#cbd5e1", fontSize: "13px", lineHeight: 1.5 }}>
                Open an investigation in the Scan workspace to chat with PROTEUS AI
                about its evidence, then reopen this panel.
              </div>
            )}
          </div>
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
