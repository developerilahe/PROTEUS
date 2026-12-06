"""Hard request limits for the AI endpoints.

The AI routes accept a caller-supplied `finding` object plus conversation
history. Both are user-controlled and were previously unbounded. This module
enforces two independent layers:

1. A byte cap on the HTTP body, applied before routing/parsing. It works with a
   missing, low, or misleading `Content-Length` header by counting the streamed
   chunks and replaying the accepted body downstream.
2. Field/structure caps used by the Pydantic models (see `core.schemas`).
   Those reject oversized nested values before any sanitization or provider call.

Limits are deliberately far above real payloads (measured findings are ~8-13 KB;
browser visible text is capped at 256 KiB) while remaining bounded.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from starlette.responses import JSONResponse

# Whole-request cap. A worst-case inspected finding (~270 KiB) fits twice over.
AI_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB

# Per-finding caps. 768 KiB accommodates the 256 KiB visible-text ceiling plus
# facts/signals/osint/inspection metadata with headroom.
AI_MAX_FINDING_BYTES = 768 * 1024
AI_MAX_FINDING_STRING = 300_000
AI_MAX_FINDING_KEYS = 2_000
AI_MAX_FINDING_LIST = 500
AI_MAX_FINDING_DEPTH = 10

# Signals arrays are displayed/capped at 14 by the sanitizer; 50 is headroom.
AI_MAX_SIGNALS = 50

# History: the UI keeps at most 8 turns. Assistant answers can be up to 1,200
# characters, so 2,000 avoids rejecting legitimate follow-up questions.
AI_MAX_HISTORY = 8
AI_MAX_HISTORY_TEXT = 2_000

AI_BODY_LIMITS: dict[str, int] = {
    "/api/ai/explain-domain": AI_MAX_BODY_BYTES,
    "/api/ai/assistant": AI_MAX_BODY_BYTES,
}


class BodySizeLimitMiddleware:
    """Reject oversized bodies on selected paths; replay accepted bodies.

    Pure ASGI so it works before/independent of Starlette's request parsing and
    does not depend on `Content-Length` being present or truthful.
    """

    def __init__(self, app, *, limits: dict[str, int] | None = None) -> None:
        self.app = app
        self.limits = dict(limits or AI_BODY_LIMITS)

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        limit = self.limits.get(scope.get("path", ""))
        if limit is None:
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers") or [])
        declared = headers.get(b"content-length")
        if declared is not None:
            try:
                declared_length = int(declared)
            except (TypeError, ValueError):
                declared_length = None
            if declared_length is not None and declared_length > limit:
                await self._too_large(scope, receive, send)
                return

        body = bytearray()
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            if message.get("type") != "http.request":
                continue
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > limit:
                await self._too_large(scope, receive, send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _too_large(scope, receive, send) -> None:
        response = JSONResponse(
            {"detail": "Request body too large."}, status_code=413
        )
        await response(scope, receive, send)


# --- DIE-13: gateway context/output and validation bounds --------------------
# These are conservative ceilings. The provider's *measured* token counts, when
# returned, always take precedence over the deterministic estimates below.

AI_MAX_CONTEXT_TOKENS = 8192
# Absolute approved output ceiling. Per-operation/model ceilings below are
# always <= this value; raising the global constant does not raise them.
AI_MAX_OUTPUT_TOKENS = 8192
# Bounded defaults. A global 8192 ceiling is retained only for reasoning
# models, whose thinking tokens are emitted before the final answer. Normal
# narrative operations stay far smaller so a single response cannot consume
# the whole context/processing budget.
AI_DEFAULT_OUTPUT_TOKENS = 2048
AI_REPORT_OUTPUT_TOKENS = 4096
AI_REASONING_OUTPUT_TOKENS = 8192
AI_MAX_HISTORY_TURNS = 8
AI_MAX_REPAIR_ATTEMPTS = 2
AI_CHARS_PER_TOKEN_ESTIMATE = 4

AI_VALIDATION_MAX_CLAIMS = 64
AI_VALIDATION_MAX_TEXT = 4000
AI_VALIDATION_MAX_LIST_ITEMS = 12
AI_VALIDATION_MAX_EVIDENCE_IDS = 128


@dataclass(frozen=True)
class TokenBudget:
    """A bounded token view. `source` is always explicit: measured provider
    counts are never presented as estimates and estimates are never presented
    as measured values."""

    prompt_tokens: int
    output_tokens: int

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.output_tokens


_REASONING_MODEL_MARKERS = (
    "nemotron", "reasoning", "deepseek-r1", "o1", "o3", "o4-mini", "qwq",
)
_REPORT_OPERATIONS = frozenset({"investigation_summary", "report_summary", "report"})


def output_token_ceiling(operation: Any = None, model_id: Any = None) -> int:
    """Return the approved output-token ceiling for one operation/model.

    Reasoning models keep the full approved ceiling because they spend tokens
    on hidden thinking before the answer. Other operations are bounded well
    below the global maximum. The result is never above
    ``AI_MAX_OUTPUT_TOKENS``.
    """
    model = str(model_id or "").strip().lower()
    if any(marker in model for marker in _REASONING_MODEL_MARKERS):
        return AI_REASONING_OUTPUT_TOKENS
    if str(operation or "").strip().lower() in _REPORT_OPERATIONS:
        return AI_REPORT_OUTPUT_TOKENS
    return min(AI_DEFAULT_OUTPUT_TOKENS, AI_MAX_OUTPUT_TOKENS)


def estimate_tokens(*parts: Any) -> int:
    """Deterministic, conservative estimate for a bundle of strings.

    This is an upper-bound approximation used for admission control only; it is
    not a provider measurement and is never recorded as one.
    """
    total = 0
    for part in parts:
        if isinstance(part, str):
            total += (len(part) + AI_CHARS_PER_TOKEN_ESTIMATE - 1) // AI_CHARS_PER_TOKEN_ESTIMATE
        elif isinstance(part, (Mapping, Sequence)) and not isinstance(part, (str, bytes)):
            total += estimate_tokens(*[
                value for value in (
                    list(part.values()) if isinstance(part, Mapping) else list(part)
                )
            ])
    return total


def bound_history(
    history: Any,
    *,
    max_turns: int = AI_MAX_HISTORY_TURNS,
    max_chars: int = AI_MAX_HISTORY_TEXT,
) -> list[dict[str, str]]:
    """Keep only the most recent bounded turns with sanitized text."""
    if not isinstance(history, (list, tuple)):
        return []
    turns = max(0, min(int(max_turns), AI_MAX_HISTORY_TURNS))
    out: list[dict[str, str]] = []
    for item in history[-turns:] if turns else []:
        if not isinstance(item, Mapping):
            continue
        role = "assistant" if item.get("role") == "assistant" else "user"
        text = str(item.get("text") or "")[:max_chars]
        if text.strip():
            out.append({"role": role, "text": text})
    return out
