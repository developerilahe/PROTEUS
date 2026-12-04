"""Provider-agnostic AI gateway adapter interface and implementations.

This module defines a unified provider interface so the application is not
exclusively dependent on Google Gemini. Each provider adapter encapsulates
provider-specific transport, credential handling, response normalization,
usage accounting and error normalization. All provider adapters are injected
into the existing ``AIGateway`` so that enforcement (auth, quota, rate-limit,
budget, validation, prompt-injection controls) remains centralized.

No network I/O happens in this module itself: adapters declare capabilities
and declare what they *can* do; actual HTTP execution happens through the
injected transport callable passed to each adapter constructor. Production
callers wire a real transport (urllib/httpx); tests use deterministic fixtures.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Mapping

from core.ai_limits import estimate_tokens
from core.ai_provider import ProviderUsage, GatewayError


class ProviderKind(str, Enum):
    """Supported provider families."""
    GEMINI = "gemini"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    OPENAI_COMPATIBLE = "openai_compatible"
    OLLAMA = "ollama"


class ProviderCapability(str, Enum):
    """Capabilities a provider may declare."""
    CHAT_COMPLETION = "chat_completion"
    STRUCTURED_OUTPUT = "structured_output"
    JSON_MODE = "json_mode"
    SYSTEM_PROMPT = "system_prompt"
    TEMPERATURE_CONTROL = "temperature_control"
    MAX_OUTPUT_TOKENS = "max_output_tokens"


class ProviderFunding(str, Enum):
    """Funding model as declared by the operator, never assumed from a key."""
    FREE_TIER = "free_tier"
    PAID = "paid"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ProviderCapabilityDeclared:
    """A single capability declaration with optional notes."""
    capability: ProviderCapability
    supported: bool = False
    notes: str | None = None


@dataclass(frozen=True)
class ProviderIdentity:
    """Immutable provider identity, never containing secrets."""
    provider_id: str
    model_id: str
    provider_kind: ProviderKind
    funding: ProviderFunding = ProviderFunding.UNKNOWN
    zero_cost_qualified: bool = False
    capabilities: tuple[ProviderCapabilityDeclared, ...] = ()

    def has_capability(self, cap: ProviderCapability) -> bool:
        return any(
            c.capability == cap and c.supported for c in self.capabilities
        )


@dataclass(frozen=True)
class ProviderReply:
    """Normalized provider response."""
    text: str
    usage: ProviderUsage
    provider_id: str
    model_id: str
    raw: dict[str, Any] | None = None  # redacted trace only, no secrets


@dataclass(frozen=True)
class ProviderErrorInfo:
    """Normalized provider error, safe for logging/response."""
    code: str
    message: str
    retryable: bool = False
    rate_limited: bool = False
    auth_failure: bool = False


class TransportCallError(RuntimeError):
    """Raised when the underlying transport call fails."""
    def __init__(self, message: str, *, retryable: bool = False,
                 rate_limited: bool = False, auth_failure: bool = False,
                 raw: str | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.rate_limited = rate_limited
        self.auth_failure = auth_failure
        self.raw = raw


class ProviderAdapter(ABC):
    """Abstract provider adapter.

    Adapters are constructed with a *transport callable* that performs the
    actual HTTP request. The adapter is responsible for request shaping,
    response parsing, usage normalization and error normalization. It never
    stores credentials itself; credentials are passed per-call.
    """

    def __init__(
        self,
        *,
        provider_id: str,
        model_id: str,
        provider_kind: ProviderKind,
        funding: ProviderFunding = ProviderFunding.UNKNOWN,
        zero_cost_qualified: bool = False,
        transport: Callable[..., Any] | None = None,
    ) -> None:
        self.provider_id = provider_id
        self.model_id = model_id
        self.provider_kind = provider_kind
        self.funding = funding
        self.zero_cost_qualified = zero_cost_qualified
        self._transport = transport
        self._caps: tuple[ProviderCapabilityDeclared, ...] = ()
        self._declare_capabilities()

    # -- identity ---------------------------------------------------------
    @property
    def identity(self) -> ProviderIdentity:
        return ProviderIdentity(
            provider_id=self.provider_id,
            model_id=self.model_id,
            provider_kind=self.provider_kind,
            funding=self.funding,
            zero_cost_qualified=self.zero_cost_qualified,
            capabilities=self._caps,
        )

    def has_capability(self, cap: ProviderCapability) -> bool:
        return any(c.capability == cap and c.supported for c in self._caps)

    # -- capability declaration ------------------------------------------
    def _declare_capabilities(self) -> None:
        """Subclasses override to declare supported capabilities."""
        self._caps = ()

    # -- transport --------------------------------------------------------
    async def _call(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout_seconds: float = 30.0,
    ) -> tuple[int, dict[str, str], str]:
        """Invoke the injected transport. Subclasses may override."""
        if self._transport is None:
            raise TransportCallError(
                f"No transport configured for {self.provider_id}",
                auth_failure=True,
            )
        result = await self._transport(
            method=method, url=url, headers=headers,
            json_body=json_body, timeout_seconds=timeout_seconds,
        )
        if isinstance(result, tuple) and len(result) == 3:
            return result
        raise TransportCallError("transport returned unsupported shape")

    # -- abstract API -----------------------------------------------------
    @abstractmethod
    async def generate(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        credential: str | None,
        temperature: float = 0.2,
        max_output_tokens: int = 1024,
        json_mode: bool = False,
        timeout_seconds: float = 30.0,
    ) -> ProviderReply:
        """Generate a completion through this provider."""
        raise NotImplementedError

    @abstractmethod
    async def test_connection(
        self,
        *,
        credential: str | None,
        timeout_seconds: float = 10.0,
    ) -> tuple[bool, str | None]:
        """Test connectivity and credentials. Returns (ok, error_message)."""
        raise NotImplementedError

    @abstractmethod
    async def discover_capabilities(
        self,
        *,
        credential: str | None,
        timeout_seconds: float = 10.0,
    ) -> tuple[tuple[ProviderCapabilityDeclared, ...], str | None]:
        """Discover model capabilities from the provider. Returns
        (capabilities, error_message)."""
        raise NotImplementedError

    # -- helpers ----------------------------------------------------------
    def _normalize_usage(
        self,
        prompt_tokens: int | None,
        output_tokens: int | None,
        total_tokens: int | None,
        provider_request_id: str | None = None,
    ) -> ProviderUsage:
        return ProviderUsage(
            prompt_tokens=prompt_tokens,
            candidate_tokens=output_tokens,
            total_tokens=total_tokens,
            provider_id=self.provider_id,
            model_id=self.model_id,
            provider_request_id=provider_request_id,
        )

    def _normalize_error(
        self,
        exc: BaseException,
        *,
        retryable: bool = False,
        rate_limited: bool = False,
        auth_failure: bool = False,
    ) -> ProviderErrorInfo:
        return ProviderErrorInfo(
            code=type(exc).__name__,
            message=redact_error(exc),
            retryable=retryable,
            rate_limited=rate_limited,
            auth_failure=auth_failure,
        )


def redact_error(exc: BaseException) -> str:
    """Bounded, key-free error text safe for receipts/logs."""
    from core.ai_provider import redact_error
    return redact_error(exc)


def _estimate_tokens(text: str) -> int:
    return estimate_tokens(text)


def _estimate_json_tokens(obj: dict[str, Any]) -> int:
    return estimate_tokens(json.dumps(obj, sort_keys=True))


@dataclass(frozen=True)
class ProviderSelection:
    """Result of provider selection for an organization."""
    adapter: ProviderAdapter
    resolved: Any  # ResolvedAi from core.org_ai.resolver
    reason: str  # human-readable why this provider was chosen


def select_provider(
    *,
    resolved: Any,
    adapters: Mapping[str, ProviderAdapter],
    zero_cost_mode: bool = False,
    allow_fallback: bool = False,
) -> ProviderSelection:
    """Select the provider adapter for an organization.

    Fail-closed: if the organization's configured provider/model is not
    available as an adapter, or zero-cost mode requires qualification that
    is missing, raises ``OrgAiDenied``.
    """
    from core.org_ai.resolver import OrgAiDenied

    provider_id = resolved.provider_id
    model_id = resolved.model_id

    # Try primary provider first
    adapter = adapters.get(provider_id)
    if adapter is not None and adapter.model_id == model_id:
        if not (zero_cost_mode and not adapter.zero_cost_qualified):
            reason = (
                f"provider={adapter.provider_id} model={adapter.model_id} "
                f"kind={adapter.provider_kind.value} funding={adapter.funding.value}"
            )
            if adapter.zero_cost_qualified:
                reason += " zero_cost_qualified=True"
            return ProviderSelection(
                adapter=adapter, resolved=resolved, reason=reason
            )

    # Fallback: try any adapter matching the model_id
    if allow_fallback:
        for adapter in adapters.values():
            if adapter.model_id == model_id:
                if not (zero_cost_mode and not adapter.zero_cost_qualified):
                    reason = (
                        f"fallback provider={adapter.provider_id} "
                        f"model={adapter.model_id} "
                        f"kind={adapter.provider_kind.value} "
                        f"funding={adapter.funding.value}"
                    )
                    if adapter.zero_cost_qualified:
                        reason += " zero_cost_qualified=True"
                    return ProviderSelection(
                        adapter=adapter, resolved=resolved, reason=reason
                    )

    # Final fallback: any zero-cost-qualified adapter
    if allow_fallback and zero_cost_mode:
        for adapter in adapters.values():
            if adapter.zero_cost_qualified:
                reason = (
                    f"fallback provider={adapter.provider_id} "
                    f"model={adapter.model_id} "
                    f"kind={adapter.provider_kind.value} "
                    f"funding={adapter.funding.value} "
                    f"zero_cost_qualified=True"
                )
                return ProviderSelection(
                    adapter=adapter, resolved=resolved, reason=reason
                )

    raise OrgAiDenied(f"no_suitable_provider:{provider_id}:{model_id}")


__all__ = [
    "ProviderKind",
    "ProviderCapability",
    "ProviderFunding",
    "ProviderCapabilityDeclared",
    "ProviderIdentity",
    "ProviderReply",
    "ProviderErrorInfo",
    "ProviderAdapter",
    "ProviderSelection",
    "TransportCallError",
    "redact_error",
    "select_provider",
    "estimate_tokens as estimate_provider_tokens",
]