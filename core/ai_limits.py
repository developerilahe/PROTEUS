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
