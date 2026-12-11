"""CP5.5 AI endpoint shared limiting and response headers."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app as app_module
import core.ai_analyst as ai
from core.ai_provider import ProviderReply
from core.ratelimit import RateLimitDecision
from persistence.ai_deps import get_ai_ledger

FINDING = {
    "domain": "brand.example", "brand": "example", "score": 80,
    "tier": "HIGH", "status": "FIXTURE", "similarity_pct": 90,
    "mutation_type": "Homoglyph",
    "candidate": {"technique": "homoglyph", "ascii_form": "brand.example"},
    "signals": [], "facts": {"source": "OFFLINE FIXTURE", "dns_status": "fixture"},
}


@pytest.fixture()
def client(monkeypatch):
    class _Tenant:
        # PIC-09: production skips limiting when tenant.db is None; a sentinel
        # object lets the (monkeypatched) limiter.check run as intended.
        db = object()

    class _Ledger:
        tenant = _Tenant()
        organization_id = "org-1"
        user_id = "user-1"
        request_id = "test-req"

    async def _admit(*args, **kwargs):
        return None

    async def _pre_provider(*args, **kwargs):
        return None

    async def _start_attempt(*args, **kwargs):
        from types import SimpleNamespace

        return SimpleNamespace(completed_at=None, usage=None, status=None,
                               failure_category=None)

    async def _finalize(*args, **kwargs):
        return None

    _Ledger.admit = _admit
    _Ledger.pre_provider = _pre_provider
    _Ledger.start_attempt = _start_attempt
    _Ledger.finalize = _finalize
    monkeypatch.setitem(app_module.app.dependency_overrides, get_ai_ledger, lambda: _Ledger())
    async def _generate(system, prompt, *, json_mode, ledger=None):
        return '{"in_scope":true,"answer":"ok","executive_summary":"s","key_risk_drivers":[],"infrastructure_and_registration_notes":[],"recommended_next_steps":[]}', "m", "l"
    monkeypatch.setattr(ai, "_generate", _generate)
    return TestClient(app_module.app)


def test_ai_rate_headers(client, monkeypatch):
    async def _check(db, key):
        return RateLimitDecision(True, 7, 0)
    monkeypatch.setattr(app_module.AI_EXPLAIN_LIMITER, "check", _check)
    res = client.post("/api/ai/explain-domain", json={"domain": "brand.example", "finding": FINDING})
    assert res.status_code == 200, res.text
    assert res.headers["X-RateLimit-Limit"] == str(app_module.AI_EXPLAIN_LIMITER.limit)
    assert res.headers["X-RateLimit-Remaining"] == "7"


def test_ai_rate_limit_denied_before_provider(client, monkeypatch):
    calls = []
    async def _deny(db, key):
        calls.append(key)
        return RateLimitDecision(False, 0, 42)
    async def _forbidden(*args, **kwargs):
        raise AssertionError("provider called after rate-limit denial")
    monkeypatch.setattr(app_module.AI_EXPLAIN_LIMITER, "check", _deny)
    monkeypatch.setattr(ai, "_generate", _forbidden)
    res = client.post("/api/ai/explain-domain", json={"domain": "brand.example", "finding": FINDING})
    assert res.status_code == 429
    assert res.headers["Retry-After"] == "42"
    assert len(calls) == 1
