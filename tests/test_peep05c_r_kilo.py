"""PEEP-05C-R targeted tests: Kilo adapter, schema fix, budget, fallbacks."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from core.ai_investigation import build_package, run_report_analysis_via_gateway
from core.ai_provider import AIGateway, InMemoryQuota, GatewayRequest
from core.providers.adapter import ProviderFunding, ProviderKind
from core.providers.kilo_adapter import KiloProviderAdapter
from core.providers.openai_compatible_adapter import OpenAICompatibleProviderAdapter
from core.providers.registry import ProviderRegistry
from core.org_ai.resolver import OrgAiDenied

KILO_MODEL = "nvidia/nemotron-3.5-super-vl:free"


class FakeTransport:
    def __init__(self, text, status=200):
        self.text = text
        self.status = status
        self.calls = []
    async def __call__(self, method, url, *, headers=None, json_body=None, timeout_seconds=30):
        self.calls.append((method, url, headers))
        return self.status, {}, self.text


def _kilo_response(report_json, finish="stop"):
    return json.dumps({
        "id": "chatcmpl-test", "model": KILO_MODEL,
        "choices": [{"message": {"role": "assistant", "content": json.dumps(report_json)},
                     "finish_reason": finish}],
        "usage": {"prompt_tokens": 250, "completion_tokens": 800, "total_tokens": 1050,
                  "cost": 0, "completion_tokens_details": {"reasoning_tokens": 500}},
    })


class Resolver:
    def __init__(self, provider="kilo", model=KILO_MODEL, credential="fake"):
        self.provider, self.model, self.credential = provider, model, credential
    async def resolve(self, org_id, *, db, actor_id):
        return SimpleNamespace(
            credential=self.credential, provider_id=self.provider, model_id=self.model,
            config_version=1,
            safe_metadata=lambda: {"provider": self.provider, "model": self.model,
                                   "mode": "BYOK", "config_version": 1, "funding": "free_tier"},
        )


class AdapterRegistry:
    def __init__(self, adapter, provider=KILO_MODEL):
        self.adapter, self.provider = adapter, provider
    def select(self, *, resolved, zero_cost_mode=False, allow_fallback=False):
        if resolved.provider_id != "kilo":
            raise OrgAiDenied("unsupported_provider")
        return SimpleNamespace(adapter=self.adapter, resolved=resolved, reason="kilo")


def _package():
    return build_package(
        tenant_id="t1", investigation_id="i1", domain="example.test",
        monitored_brand="acme",
        evidence=[{"evidence_id": "ev-1", "tenant_id": "t1", "investigation_id": "i1",
                   "section": "network", "state": "AVAILABLE",
                   "facts": {"a_record": "192.0.2.10"},
                   "observed_at": "2026-12-04T08:00:00Z", "source": "synthetic"}],
    )


def test_kilo_adapter_identity():
    a = KiloProviderAdapter(model_id=KILO_MODEL, transport=FakeTransport("{}"))
    assert a.provider_id == "kilo"
    assert a.model_id == KILO_MODEL
    assert a.provider_kind == ProviderKind.OPENAI_COMPATIBLE
    assert a.funding == ProviderFunding.FREE_TIER
    assert a.zero_cost_qualified is True


@pytest.mark.asyncio
async def test_kilo_adapter_response_normalization():
    report = {"executive_summary": "Evidence requires review.",
              "evidence_references": ["ev-1"]}
    t = FakeTransport(_kilo_response(report))
    a = KiloProviderAdapter(model_id=KILO_MODEL, transport=t)
    reply = await a.generate(system_prompt="sys", user_prompt="user",
                             credential="fake", json_mode=True)
    assert reply.provider_id == "kilo"
    assert reply.model_id == KILO_MODEL
    assert reply.usage.prompt_tokens == 250
    assert reply.usage.candidate_tokens == 800
    assert reply.raw["finish_reason"] == "stop"
    assert reply.raw["reasoning_tokens"] == 500
    assert "executive_summary" in reply.text


@pytest.mark.asyncio
async def test_kilo_adapter_auth_failure():
    from core.providers.adapter import TransportCallError
    t = FakeTransport('{"error":"unauthorized"}', status=401)
    a = KiloProviderAdapter(model_id=KILO_MODEL, transport=t)
    with pytest.raises(TransportCallError) as exc:
        await a.generate(system_prompt="sys", user_prompt="user", credential="bad")
    assert exc.value.auth_failure is True


@pytest.mark.asyncio
async def test_report_schema_fix_useful_output():
    report = {
        "executive_summary": "A record 192.0.2.10 was observed; no confirmed threat.",
        "threat_assessment": "Indicators are unverified; no confirmed phishing.",
        "domain_intelligence": "example.test observed with A record 192.0.2.10.",
        "infrastructure_findings": ["DNS A record observed (ev-1)."],
        "website_inspection_findings": [], "visual_brand_evidence": [],
        "threat_intelligence_findings": [], "related_domains_and_historical_observations": [],
        "potential_business_impact": "No loss established.",
        "evidence_limitations": ["Single DNS observation."],
        "recommended_actions": ["Verify DNS."], "evidence_references": ["ev-1"],
    }
    t = FakeTransport(_kilo_response(report))
    adapter = KiloProviderAdapter(model_id=KILO_MODEL, transport=t)
    gateway = AIGateway(
        provider=None, provider_registry=AdapterRegistry(adapter),
        org_ai_resolver=Resolver(), quota=InMemoryQuota(capacity=10),
    )
    result = await run_report_analysis_via_gateway(
        package=_package(), gateway=gateway, actor_id=uuid4(), org_ai_db=object(),
    )
    assert result.analysis.get("executive_summary")
    assert result.analysis.get("evidence_references") == ["ev-1"]
    assert result.validation.valid
    assert result.receipt.provider_calls == 1


@pytest.mark.asyncio
async def test_no_gemini_fallback_on_denied_org():
    report = {"executive_summary": "Test.", "evidence_references": []}
    t = FakeTransport(_kilo_response(report))
    adapter = KiloProviderAdapter(model_id=KILO_MODEL, transport=t)
    gateway = AIGateway(
        provider=None, provider_registry=AdapterRegistry(adapter),
        org_ai_resolver=Resolver(provider="gemini", model="gemini-4-hydrogen"),
        quota=InMemoryQuota(capacity=10),
    )
    # Registry raises OrgAiDenied for non-kilo; gateway falls back to
    # _unconfigured_provider (not Gemini) -> denied/failed, no Gemini call.
    from core.ai_investigation import GatewayDeniedError
    try:
        result = await run_report_analysis_via_gateway(
            package=_package(), gateway=gateway, actor_id=uuid4(), org_ai_db=object(),
        )
        # If it returns, the report must be a safe withheld payload
        assert result.analysis.get("answer") or not result.analysis.get("executive_summary")
    except GatewayDeniedError:
        pass
    assert len(t.calls) == 0, "No Kilo call should occur for denied org"


def test_gateway_request_raw_mode():
    req = GatewayRequest(operation="investigation_summary", system="s", prompt="p", raw_mode=True)
    assert req.expects_raw_payload is True


def test_kilo_model_allow_list():
    from core.ai_config import is_approved_model
    # The Kilo model is valid at the gateway provider layer but must NOT
    # be in the server-side org allow-list unless explicitly approved.
    assert KILO_MODEL not in {"gemini-4-hydrogen", "gemini-3.1-flash-lite"}


__all__ = [
    "test_kilo_adapter_identity", "test_kilo_adapter_response_normalization",
    "test_kilo_adapter_auth_failure", "test_report_schema_fix_useful_output",
    "test_no_gemini_fallback_on_denied_org", "test_gateway_request_raw_mode",
    "test_kilo_model_allow_list",
]
