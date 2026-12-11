/**
 * Shared AI-assistant open request (UIX-02R).
 *
 * The authenticated shell's top-bar "AI assistant" button and the existing
 * investigation-scoped chat panel (ProteusBottomRightChat) communicate
 * through this bus instead of DOM-click forwarding. One visible entry point
 * inside the shell; the panel's own floating trigger stays for any
 * non-shell mount. Conversation state, persistence and API contracts are
 * unchanged — this module only carries the open/toggle intent.
 */

export const ASSISTANT_OPEN_EVENT = 'proteus:assistant:open';

/** Ask the mounted assistant panel to toggle open/closed. */
export function requestAssistantOpen(): void {
  if (typeof window === 'undefined') return;
  window.dispatchEvent(new CustomEvent(ASSISTANT_OPEN_EVENT));
}

/** Subscribe to open requests. Returns an unsubscribe function. */
export function onAssistantOpenRequest(handler: () => void): () => void {
  if (typeof window === 'undefined') return () => undefined;
  window.addEventListener(ASSISTANT_OPEN_EVENT, handler);
  return () => window.removeEventListener(ASSISTANT_OPEN_EVENT, handler);
}
