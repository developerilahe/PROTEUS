"""PEEP-05C-PROVIDER-GENERALIZATION: Deterministic tests for provider adapters.

These tests verify the provider-agnostic AI gateway architecture without making
any live AI requests. All provider interactions use deterministic fixtures.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from core.ai_investigation import (
    build_package, GatewayAnalysisResult, GatewayDeniedError,
    ControlledProvider, run_report_analysis_via_gateway,
)
from core.ai_provider import AIGateway, InMemoryQuota
from core.providers.adapter import (
    ProviderAdapter,
    ProviderCapability,
    ProviderCapabilityDeclared,
    ProviderErrorInfo,
    ProviderFunding,
    ProviderIdentity,
    ProviderKind,
    ProviderReply,
    ProviderSelection,
    TransportCallError,
    select_provider,
)
from core.providers.config import ProviderConfig, provider_config_from_env, provider_config_from_mapping
from core.providers.gemini_adapter import GeminiProviderAdapter
from core.providers.openai_adapter import OpenAIProviderAdapter
from core.providers.anthropic_adapter import AnthropicProviderAdapter
from core.providers.openai_compatible_adapter import OpenAICompatibleProviderAdapter
from core.providers.ollama_adapter import OllamaProviderAdapter
from core.providers.registry import ProviderRegistry, ProviderRegistryError
from core.providers.security import (
    validate_custom_endpoint, validate_provider_endpoint, is_safe_endpoint,
    EndpointValidationResult,
)
from core.org_ai.resolver import OrgAiDenied


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

GEMINI_REPLY = json.dumps({
    "candidates": [{"content": {"parts": [{"text": "Hello world"}]}}],
    "usageMetadata": {"promptTokenCount": 10,
                      "candidatesTokenCount": 5, "totalTokenCount": 15},
})

OPENAI_REPLY = json.dumps({
    "id": "chatcmpl-123",
    "choices": [{"message": {"role": "assistant", "content": "Hello"}}],
    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
})

ANTHROPIC_REPLY = json.dumps({
    "id": "msg_123",
    "content": [{"type": "text", "text": "Hello from Claude"}],
    "usage": {"input_tokens": 10, "output_tokens": 5},
})

GROQ_REPLY = json.dumps({
    "id": "chatcmpl-custom",
    "choices": [{"message": {"role": "assistant", "content": "Hello from Groq"}}],
    "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8},
})

OLLAMA_REPLY = json.dumps({
    "model": "llama3",
    "message": {"role": "assistant", "content": "Hello from Ollama"},
    "done": True,
})


class FakeTransport:
    """Deterministic transport that returns a fixed reply."""

    def __init__(self, reply_text: str = '{"answer":"placeholder"}'):
        self.reply_text = reply_text
        self.calls: list = []

    async def __call__(self, method: str, url: str, *,
                       headers: dict | None = None,
                       json_body: dict | None = None,
                       timeout_seconds: float = 30.0) -> tuple:
        self.calls.append((method, url, {"headers": headers,
                                         "json_body": json_body,
                                         "timeout_seconds": timeout_seconds}))
        return 200, {"content-type": "application/json"}, self.reply_text


class FailingTransport:
    """Transport that always raises."""

    def __init__(self, exc: Exception):
        self.exc = exc

    async def __call__(self, method: str, url: str, *,
                       headers: dict | None = None,
                       json_body: dict | None = None,
                       timeout_seconds: float = 30.0) -> tuple:
        raise self.exc


class AllowResolver:
    """Organization resolver stub that always allows."""

    async def resolve(self, org_id, *, db, actor_id):
        from types import SimpleNamespace
        return SimpleNamespace(
            credential=None, provider_id="gemini", model_id="gemini-4-hydrogen",
            safe_metadata=lambda: {
                "provider": "gemini", "model": "gemini-4-hydrogen",
                "mode": "BYOK", "config_version": 1, "funding": "org_byok",
            },
        )


# ---------------------------------------------------------------------------
# ProviderAdapter base class tests
# ---------------------------------------------------------------------------

def test_provider_adapter_identity():
    adapter = GeminiProviderAdapter(
        model_id="gemini-4-hydrogen",
        funding=ProviderFunding.FREE_TIER,
        zero_cost_qualified=True,
    )
    ident = adapter.identity
    assert ident.provider_id == "gemini"
    assert ident.model_id == "gemini-4-hydrogen"
    assert ident.provider_kind == ProviderKind.GEMINI
    assert ident.funding == ProviderFunding.FREE_TIER
    assert ident.zero_cost_qualified is True
    assert len(ident.capabilities) > 0
    assert any(c.capability == ProviderCapability.CHAT_COMPLETION and c.supported
               for c in ident.capabilities)


def test_provider_adapter_has_capability():
    adapter = GeminiProviderAdapter(model_id="gemini-4-hydrogen")
    assert adapter.has_capability(ProviderCapability.CHAT_COMPLETION) is True
    assert adapter.has_capability(ProviderCapability.STRUCTURED_OUTPUT) is True
    anthropic = AnthropicProviderAdapter(model_id="claude-3-haiku-20240307")
    assert anthropic.has_capability(ProviderCapability.STRUCTURED_OUTPUT) is False


# ---------------------------------------------------------------------------
# GeminiProviderAdapter tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_gemini_adapter_generate_success():
    transport = FakeTransport(reply_text=GEMINI_REPLY)
    adapter = GeminiProviderAdapter(model_id="gemini-4-hydrogen",
                                     transport=transport)
    result = await adapter.generate(
        system_prompt="You are helpful",
        user_prompt="Say hello",
        credential="fake-key",
    )
    assert result.text == "Hello world"
    assert result.provider_id == "gemini"
    assert result.model_id == "gemini-4-hydrogen"
    assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_gemini_adapter_auth_failure():
    transport = FailingTransport(TransportCallError("auth failed",
                                                    auth_failure=True))
    adapter = GeminiProviderAdapter(model_id="gemini-4-hydrogen",
                                     transport=transport)
    with pytest.raises(TransportCallError) as exc:
        await adapter.generate(
            system_prompt="test", user_prompt="test",
            credential="bad-key",
        )
    assert exc.value.auth_failure is True


@pytest.mark.asyncio
async def test_gemini_adapter_rate_limit():
    transport = FailingTransport(TransportCallError("rate limited",
                                                   retryable=True,
                                                   rate_limited=True))
    adapter = GeminiProviderAdapter(model_id="gemini-4-hydrogen",
                                     transport=transport)
    with pytest.raises(TransportCallError) as exc:
        await adapter.generate(
            system_prompt="test", user_prompt="test",
            credential="key",
        )
    assert exc.value.rate_limited is True
    assert exc.value.retryable is True


# ---------------------------------------------------------------------------
# OpenAIProviderAdapter tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_openai_adapter_generate_success():
    transport = FakeTransport(reply_text=OPENAI_REPLY)
    adapter = OpenAIProviderAdapter(model_id="gpt-4o-mini",
                                     transport=transport)
    result = await adapter.generate(
        system_prompt="You are helpful",
        user_prompt="Say hello",
        credential="sk-fake",
    )
    assert result.text == "Hello"
    assert result.provider_id == "openai"
    assert result.model_id == "gpt-4o-mini"
    assert len(transport.calls) == 1


# ---------------------------------------------------------------------------
# AnthropicProviderAdapter tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_anthropic_adapter_generate_success():
    transport = FakeTransport(reply_text=ANTHROPIC_REPLY)
    adapter = AnthropicProviderAdapter(model_id="claude-3-haiku-20240307",
                                        transport=transport)
    result = await adapter.generate(
        system_prompt="You are helpful",
        user_prompt="Say hello",
        credential="sk-ant-fake",
    )
    assert result.text == "Hello from Claude"
    assert result.provider_id == "anthropic"
    assert result.model_id == "claude-3-haiku-20240307"


# ---------------------------------------------------------------------------
# OpenAICompatibleProviderAdapter tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_openai_compatible_adapter_generate():
    transport = FakeTransport(reply_text=GROQ_REPLY)
    adapter = OpenAICompatibleProviderAdapter(
        provider_id="groq", model_id="llama3-8b-8192",
        transport=transport,
    )
    result = await adapter.generate(
        system_prompt="You are helpful",
        user_prompt="Say hello",
        credential="groq-fake-key",
    )
    assert result.text == "Hello from Groq"
    assert result.provider_id == "groq"
    assert result.model_id == "llama3-8b-8192"


# ---------------------------------------------------------------------------
# OllamaProviderAdapter tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_ollama_adapter_generate():
    transport = FakeTransport(reply_text=OLLAMA_REPLY)
    adapter = OllamaProviderAdapter(model_id="llama3",
                                     transport=transport)
    result = await adapter.generate(
        system_prompt="You are helpful",
        user_prompt="Say hello",
        credential=None,
    )
    assert result.text == "Hello from Ollama"
    assert result.provider_id == "ollama"
    assert result.model_id == "llama3"
    assert adapter.identity.provider_id == "ollama"
    assert adapter.identity.zero_cost_qualified is True


# ---------------------------------------------------------------------------
# ProviderRegistry tests
# ---------------------------------------------------------------------------

def test_provider_registry_register_and_get():
    registry = ProviderRegistry()
    adapter = GeminiProviderAdapter(model_id="gemini-4-hydrogen")
    registry.register(adapter)
    retrieved = registry.get("gemini")
    assert retrieved is adapter


def test_provider_registry_select():
    registry = ProviderRegistry()
    adapter = GeminiProviderAdapter(model_id="gemini-4-hydrogen")
    registry.register(adapter)

    from types import SimpleNamespace
    resolved = SimpleNamespace(
        credential=None, provider_id="gemini",
        model_id="gemini-4-hydrogen",
        safe_metadata=lambda: {"provider": "gemini",
                               "model": "gemini-4-hydrogen",
                               "mode": "BYOK", "config_version": 1,
                               "funding": "org_byok"},
    )
    selection = registry.select(resolved=resolved,
                                zero_cost_mode=False,
                                allow_fallback=False)
    assert selection.adapter is adapter
    assert selection.resolved is resolved


def test_provider_registry_select_not_found():
    registry = ProviderRegistry()
    adapter = GeminiProviderAdapter(model_id="gemini-4-hydrogen")
    registry.register(adapter)

    from types import SimpleNamespace
    resolved = SimpleNamespace(
        credential=None, provider_id="openai", model_id="gpt-4",
        safe_metadata=lambda: {"provider": "openai", "model": "gpt-4",
                               "mode": "BYOK", "config_version": 1,
                               "funding": "org_byok"},
    )
    with pytest.raises(OrgAiDenied):
        registry.select(resolved=resolved,
                        zero_cost_mode=False,
                        allow_fallback=False)


def test_provider_registry_zero_cost_budget():
    registry = ProviderRegistry()
    adapter = registry.get("gemini")
    assert adapter.zero_cost_qualified is True

    from types import SimpleNamespace
    resolved = SimpleNamespace(
        credential=None, provider_id="gemini",
        model_id="gemini-3.1-flash-lite",
        safe_metadata=lambda: {"provider": "gemini",
                               "model": "gemini-3.1-flash-lite",
                               "mode": "BYOK", "config_version": 1,
                               "funding": "org_byok"},
    )
    selection = registry.select(resolved=resolved,
                                zero_cost_mode=True,
                                allow_fallback=False)
    assert selection.adapter.zero_cost_qualified is True


# ---------------------------------------------------------------------------
# ProviderConfig tests
# ---------------------------------------------------------------------------

def test_provider_config_from_mapping():
    config = provider_config_from_mapping({
        "provider_id": "gemini",
        "model_id": "gemini-4-hydrogen",
        "provider_kind": "gemini",
        "funding": "free_tier",
        "zero_cost_qualified": "true",
        "zero_cost_mode": "true",
        "allow_fallback": "false",
    })
    assert config.provider_id == "gemini"
    assert config.model_id == "gemini-4-hydrogen"
    assert config.provider_kind == ProviderKind.GEMINI
    assert config.funding == ProviderFunding.FREE_TIER
    assert config.zero_cost_qualified is True
    assert config.zero_cost_mode is True
    assert config.allow_fallback is False


def test_provider_config_duplicate_model():
    gemini_adapter = GeminiProviderAdapter(model_id="gemini-4-hydrogen")
    openai_adapter = OpenAIProviderAdapter(model_id="gpt-4o-mini")
    registry = ProviderRegistry()
    registry.register(gemini_adapter)
    registry.register(openai_adapter)
    assert registry.get("gemini") is gemini_adapter
    assert registry.get("openai") is openai_adapter


# ---------------------------------------------------------------------------
# Security tests
# ---------------------------------------------------------------------------

def test_validate_custom_endpoint_https_required():
    result = validate_custom_endpoint("http://internal.example.com/api",
                                       require_https=True)
    assert result.allowed is False
    assert "https" in result.reason.lower()


def test_validate_custom_endpoint_private_network():
    result = validate_custom_endpoint("https://10.0.0.1/api",
                                       require_https=False)
    assert result.allowed is False
    assert "private" in result.reason.lower()


def test_validate_custom_endpoint_forbidden_host():
    result = validate_custom_endpoint("https://169.254.169.254/metadata",
                                       require_https=False)
    assert result.allowed is False
    assert "forbidden" in result.reason.lower()


def test_validate_custom_endpoint_valid():
    result = validate_custom_endpoint("https://api.example.com/v1/chat",
                                       require_https=True)
    assert result.allowed is True
    assert result.reason is None


def test_validate_provider_endpoint_none():
    result = validate_provider_endpoint(None, None, require_https=True)
    assert result.allowed is True


# ---------------------------------------------------------------------------
# Integration: run_report_analysis_via_gateway with ControlledProvider
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_report_analysis_via_gateway_controlled():
    pkg = build_package(
        tenant_id="t1", investigation_id="i1", domain="example.test",
        monitored_brand="acme",
        evidence=[{"evidence_id": "ev-1", "tenant_id": "t1",
                   "investigation_id": "i1", "section": "network",
                   "state": "AVAILABLE", "facts": {"a_record": "192.0.2.10"}}],
    )
    gateway = AIGateway(
        provider=ControlledProvider(reply_text=json.dumps({
            "executive_summary": "Test summary",
            "threat_assessment": "No threat",
            "domain_intelligence": "Domain info",
            "infrastructure_findings": ["DNS: 192.0.2.10"],
            "website_inspection_findings": [],
            "visual_brand_evidence": [],
            "threat_intelligence_findings": [],
            "related_domains_and_historical_observations": [],
            "potential_business_impact": "No impact",
            "evidence_limitations": ["Some gaps"],
            "recommended_actions": ["Verify DNS"],
            "evidence_references": ["ev-1"],
        })),
        org_ai_resolver=AllowResolver(),
        quota=InMemoryQuota(capacity=100),
    )
    result = await run_report_analysis_via_gateway(
        package=pkg, gateway=gateway,
        actor_id=uuid.uuid4(), org_ai_db=object(),
    )
    assert result.analysis is not None
    assert result.receipt.provider_calls == 1


# ---------------------------------------------------------------------------
# Registry selection tests
# ---------------------------------------------------------------------------

def test_select_provider_zero_cost_required_not_qualified():
    registry = ProviderRegistry()
    adapter = registry.get("gemini")
    assert adapter.zero_cost_qualified is True

    from types import SimpleNamespace
    resolved = SimpleNamespace(
        credential=None, provider_id="openai", model_id="gpt-4o",
        safe_metadata=lambda: {"provider": "openai", "model": "gpt-4o",
                               "mode": "BYOK", "config_version": 1,
                               "funding": "org_byok"},
    )
    with pytest.raises(OrgAiDenied):
        registry.select(resolved=resolved,
                        zero_cost_mode=True,
                        allow_fallback=False)


def test_select_provider_fallback():
    registry = ProviderRegistry()
    fallback = OpenAICompatibleProviderAdapter(
        provider_id="groq", model_id="llama3-8b-8192",
        zero_cost_qualified=True,
    )
    registry.register(fallback)

    from types import SimpleNamespace
    resolved = SimpleNamespace(
        credential=None, provider_id="nonexistent", model_id="unknown",
        safe_metadata=lambda: {"provider": "nonexistent",
                               "model": "unknown",
                               "mode": "BYOK", "config_version": 1,
                               "funding": "org_byok"},
    )
    selection = registry.select(resolved=resolved,
                                zero_cost_mode=True,
                                allow_fallback=True)
    assert selection.adapter.zero_cost_qualified is True
    assert selection.adapter.provider_id in ("groq", "gemini")


__all__ = [
    "test_provider_adapter_identity",
    "test_provider_adapter_has_capability",
    "test_gemini_adapter_generate_success",
    "test_gemini_adapter_auth_failure",
    "test_gemini_adapter_rate_limit",
    "test_openai_adapter_generate_success",
    "test_anthropic_adapter_generate_success",
    "test_openai_compatible_adapter_generate",
    "test_ollama_adapter_generate",
    "test_provider_registry_register_and_get",
    "test_provider_registry_select",
    "test_provider_registry_select_not_found",
    "test_provider_registry_zero_cost_budget",
    "test_provider_config_from_mapping",
    "test_provider_config_duplicate_model",
    "test_validate_custom_endpoint_https_required",
    "test_validate_custom_endpoint_private_network",
    "test_validate_custom_endpoint_forbidden_host",
    "test_validate_custom_endpoint_valid",
    "test_validate_provider_endpoint_none",
    "test_run_report_analysis_via_gateway_controlled",
    "test_select_provider_zero_cost_required_not_qualified",
    "test_select_provider_fallback",
]