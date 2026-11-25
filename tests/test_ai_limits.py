"""CP0.5 tests for AI request body and field limits."""
from __future__ import annotations

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

import app as app_module
import core.ai_analyst as ai
from core.ai_limits import (
    AI_MAX_BODY_BYTES,
    AI_MAX_FINDING_STRING,
    AI_MAX_HISTORY,
    AI_MAX_HISTORY_TEXT,
    AI_MAX_SIGNALS,
    BodySizeLimitMiddleware,
)
from core.ratelimit import SlidingWindowLimiter
from persistence.ai_deps import get_ai_ledger


@pytest.fixture(autouse=True)
def ai_validation_context(monkeypatch):
    # Isolate body/schema protection; CP5.2 tests exercise the real auth dependency.
    class _Tenant:
        db = None

    class _Ledger:
        tenant = _Tenant()
        organization_id = "org-unit"
        user_id = "user-unit"

        async def admit(self):
            return None

        async def pre_provider(self, category):
            return None

    async def _allow(db, key):
        from core.ratelimit import RateLimitDecision
        return RateLimitDecision(True, 11, 0)

    monkeypatch.setattr(app_module.AI_EXPLAIN_LIMITER, "check", _allow)
    monkeypatch.setattr(app_module.AI_ASSISTANT_LIMITER, "check", _allow)
    monkeypatch.setitem(app_module.app.dependency_overrides, get_ai_ledger, lambda: _Ledger())

PATH = "/api/ai/assistant"


class _EchoApp:
    def __init__(self) -> None:
        self.called = False
        self.body: bytes | None = None

    async def __call__(self, scope, receive, send) -> None:
        self.called = True
        message = await receive()
        self.body = message.get("body", b"")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def _scope(headers: list[tuple[bytes, bytes]]) -> dict:
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": PATH,
        "raw_path": PATH.encode(),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
        "root_path": "",
    }


def _run(limit: int, headers: list[tuple[bytes, bytes]], chunks: list[bytes]):
    app = _EchoApp()
    middleware = BodySizeLimitMiddleware(app, limits={PATH: limit})
    sent: list[dict] = []
    queue = list(chunks)

    async def receive():
        if queue:
            chunk = queue.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(queue)}
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    asyncio.run(middleware(_scope(headers), receive, send))
    status = next(
        (m["status"] for m in sent if m.get("type") == "http.response.start"), None
    )
    return app, status


def test_body_under_limit_is_replayed_to_app() -> None:
    app, status = _run(100, [], [b"a" * 10, b"b" * 10])
    assert app.called is True
    assert app.body == b"a" * 10 + b"b" * 10
    assert status == 200


def test_content_length_over_limit_rejects_before_app() -> None:
    app, status = _run(
        100, [(b"content-length", b"101")], [b"x" * 101]
    )
    assert app.called is False
    assert status == 413


def test_streamed_body_over_limit_without_content_length_is_rejected() -> None:
    app, status = _run(100, [], [b"x" * 60, b"y" * 60])
    assert app.called is False
    assert status == 413


def test_misleading_low_content_length_is_still_rejected() -> None:
    app, status = _run(
        100, [(b"content-length", b"1")], [b"x" * 150]
    )
    assert app.called is False
    assert status == 413


def test_exact_boundary_is_accepted() -> None:
    app, status = _run(100, [], [b"x" * 100])
    assert app.called is True
    assert app.body == b"x" * 100
    assert status == 200


def _client(monkeypatch) -> TestClient:
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(ai, "_limiter", SlidingWindowLimiter(1000, 60))
    return TestClient(app_module.app)


def test_oversized_http_body_returns_413_without_reaching_endpoint(monkeypatch) -> None:
    client = _client(monkeypatch)

    async def must_not_run(**kwargs):
        raise AssertionError("endpoint must not be reached")

    monkeypatch.setattr(app_module, "ask_assistant", must_not_run)
    body = json.dumps(
        {"message": "hi", "pad": "x" * (AI_MAX_BODY_BYTES + 64)},
        separators=(",", ":"),
    )
    res = client.post(PATH, content=body, headers={"content-type": "application/json"})
    assert res.status_code == 413
    assert res.json() == {"detail": "Request body too large."}


def test_oversized_finding_string_is_rejected_before_provider(monkeypatch) -> None:
    client = _client(monkeypatch)

    async def must_not_run(**kwargs):
        raise AssertionError("provider must not be reached")

    monkeypatch.setattr(app_module, "explain_domain", must_not_run)
    res = client.post(
        "/api/ai/explain-domain",
        json={
            "domain": "x.example",
            "finding": {"brand": "x", "blob": "a" * (AI_MAX_FINDING_STRING + 1)},
        },
    )
    assert res.status_code == 422


def test_excessive_signal_count_is_rejected(monkeypatch) -> None:
    client = _client(monkeypatch)
    res = client.post(
        "/api/ai/explain-domain",
        json={
            "domain": "x.example",
            "finding": {"signals": [{} for _ in range(AI_MAX_SIGNALS + 1)]},
        },
    )
    assert res.status_code == 422


def test_oversized_history_text_and_entries_are_rejected(monkeypatch) -> None:
    client = _client(monkeypatch)
    too_long = client.post(
        "/api/ai/explain-domain",
        json={
            "domain": "x.example",
            "finding": {},
            "history": [
                {"role": "user", "text": "a" * (AI_MAX_HISTORY_TEXT + 1)}
            ],
        },
    )
    assert too_long.status_code == 422

    too_many = client.post(
        "/api/ai/assistant",
        json={
            "message": "hi",
            "history": [
                {"role": "user", "text": "x"} for _ in range(AI_MAX_HISTORY + 1)
            ],
        },
    )
    assert too_many.status_code == 422


def test_unknown_context_fields_are_rejected(monkeypatch) -> None:
    client = _client(monkeypatch)
    res = client.post(
        "/api/ai/assistant",
        json={"message": "hi", "context": {"route": "/", "extra": "x"}},
    )
    assert res.status_code == 422


def test_validation_error_does_not_echo_submitted_content(monkeypatch) -> None:
    client = _client(monkeypatch)
    secret = "S" * (AI_MAX_HISTORY_TEXT + 1)
    res = client.post(
        "/api/ai/explain-domain",
        json={
            "domain": "x.example",
            "finding": {},
            "history": [{"role": "user", "text": secret}],
        },
    )
    assert res.status_code == 422
    assert secret not in res.text
    assert '"input"' not in res.text


def test_valid_finding_at_string_boundary_is_accepted(monkeypatch) -> None:
    client = _client(monkeypatch)

    async def fake_explain(**kwargs):
        return {
            "provider": "test",
            "model": "test-model",
            "model_label": "Test Model",
            "domain": kwargs["domain"],
            "in_scope": True,
            "answer": "ok",
            "executive_summary": "",
            "key_risk_drivers": [],
            "infrastructure_and_registration_notes": [],
            "recommended_next_steps": [],
        }

    monkeypatch.setattr(app_module, "explain_domain", fake_explain)
    res = client.post(
        "/api/ai/explain-domain",
        json={
            "domain": "x.example",
            "finding": {"brand": "x", "blob": "a" * AI_MAX_FINDING_STRING},
        },
    )
    assert res.status_code == 200, res.text


def test_exact_body_boundary_is_accepted_and_one_byte_more_is_rejected(monkeypatch) -> None:
    client = _client(monkeypatch)

    async def fake_assistant(**kwargs):
        return {
            "provider": "test",
            "model": "test-model",
            "model_label": "Test Model",
            "reply": "ok",
            "in_scope": True,
        }

    monkeypatch.setattr(app_module, "ask_assistant", fake_assistant)

    prefix = '{"message":"hi","pad":"'
    suffix = '"}'
    fill = AI_MAX_BODY_BYTES - len(prefix) - len(suffix)
    exact = prefix + ("x" * fill) + suffix
    assert len(exact.encode()) == AI_MAX_BODY_BYTES
    ok = client.post(
        "/api/ai/assistant",
        content=exact,
        headers={"content-type": "application/json"},
    )
    assert ok.status_code == 200, ok.text

    over = exact[:-2] + "x" + suffix  # one extra body byte
    assert len(over.encode()) == AI_MAX_BODY_BYTES + 1
    rejected = client.post(
        "/api/ai/assistant",
        content=over,
        headers={"content-type": "application/json"},
    )
    assert rejected.status_code == 413
