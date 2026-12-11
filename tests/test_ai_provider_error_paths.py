"""Provider error-path coverage reconciled from PR #3.

All provider I/O is mocked; no external API calls occur. Tests assert safe,
bounded error mapping without suppressing failures or weakening the hardened AI
architecture.
"""
from __future__ import annotations

import io
import json
import urllib.error

import pytest
from fastapi.testclient import TestClient

import app as app_module
import core.ai_analyst as ai


@pytest.fixture(autouse=True)
def provider_key(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _urlopen(body: str, monkeypatch):
    calls = []

    def fake(request, *, timeout):
        calls.append((request, timeout))
        return _Response(body.encode("utf-8"))

    monkeypatch.setattr(ai.urllib.request, "urlopen", fake)
    return calls


def test_http_error_is_mapped_without_leaking_raw_detail(monkeypatch):
    def fail(request, *, timeout):
        raise urllib.error.HTTPError(
            request.full_url, 429, "rate limited", {},
            io.BytesIO(b"INTERNAL SECRET DETAIL"),
        )
    monkeypatch.setattr(ai.urllib.request, "urlopen", fail)
    with pytest.raises(ai.AiUpstreamError) as exc:
        ai._generate_once("model", "system", "prompt", json_mode=True)
    assert exc.value.status == 429

    # The endpoint maps upstream detail to a generic public message.
    class _Tenant:
        db = None
    class _Ledger:
        tenant = _Tenant()
        organization_id = "org"
        user_id = "user"
        async def admit(self): return None
        async def pre_provider(self, category): return None
    async def _allow(db, key):
        from core.ratelimit import RateLimitDecision
        return RateLimitDecision(True, 11, 0)
    async def _raise(*args, **kwargs):
        raise ai.AiUpstreamError(429, "INTERNAL SECRET DETAIL")
    monkeypatch.setattr(app_module.AI_EXPLAIN_LIMITER, "check", _allow)
    monkeypatch.setattr(ai, "_generate", _raise)
    monkeypatch.setitem(
        app_module.app.dependency_overrides,
        __import__("persistence.ai_deps", fromlist=["get_ai_ledger"]).get_ai_ledger,
        lambda: _Ledger(),
    )
    res = TestClient(app_module.app).post(
        "/api/ai/explain-domain",
        json={"domain": "example.com", "finding": {"domain": "example.com", "brand": "x"}},
    )
    assert res.status_code == 429
    assert "INTERNAL SECRET DETAIL" not in res.text


def test_connection_error_is_uncertain_and_bounded(monkeypatch):
    def fail(request, *, timeout):
        raise urllib.error.URLError("dns failure")
    monkeypatch.setattr(ai.urllib.request, "urlopen", fail)
    with pytest.raises(ai.AiUpstreamError) as exc:
        ai._generate_once("model", "system", "prompt", json_mode=False)
    assert exc.value.status == 502
    assert exc.value.uncertain is True


def test_timeout_is_uncertain_gateway_timeout(monkeypatch):
    def fail(request, *, timeout):
        raise TimeoutError("too slow")
    monkeypatch.setattr(ai.urllib.request, "urlopen", fail)
    with pytest.raises(ai.AiUpstreamError) as exc:
        ai._generate_once("model", "system", "prompt", json_mode=False)
    assert exc.value.status == 504
    assert exc.value.uncertain is True


def test_non_json_response_is_malformed(monkeypatch):
    _urlopen("not json", monkeypatch)
    with pytest.raises(ai.AiUpstreamError) as exc:
        ai._generate_once("model", "system", "prompt", json_mode=True)
    assert exc.value.category == "malformed_response"


def test_non_dict_and_empty_candidates_are_rejected(monkeypatch):
    _urlopen("[]", monkeypatch)
    with pytest.raises(ai.AiUpstreamError) as exc:
        ai._generate_once("model", "system", "prompt", json_mode=True)
    assert exc.value.category == "malformed_response"

    _urlopen(json.dumps({"candidates": []}), monkeypatch)
    with pytest.raises(ai.AiUpstreamError) as exc:
        ai._generate_once("model", "system", "prompt", json_mode=True)
    assert exc.value.category == "malformed_response"


def test_missing_api_key_fails_before_provider(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY")
    monkeypatch.delenv("KILO_API_KEY", raising=False)  # PIC-08 env isolation
    def fail(request, *, timeout):
        raise AssertionError("provider called without API key")
    monkeypatch.setattr(ai.urllib.request, "urlopen", fail)
    with pytest.raises(ai.AiConfigurationError):
        ai._generate_once("model", "system", "prompt", json_mode=True)
