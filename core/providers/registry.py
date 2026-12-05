"""Provider registry and factory.

Maintains the registry of available provider adapters and selects the correct
adapter for an organization based on its resolved AI configuration. Provider
adapters are constructed with transport callables; credentials are supplied
per-call and never stored in the adapter.
"""
from __future__ import annotations

import os
from typing import Any, Mapping

from core.ai_provider import GatewayError
from core.org_ai.resolver import OrgAiDenied

from .adapter import (
    ProviderAdapter,
    ProviderFunding,
    ProviderKind,
    ProviderSelection,
    select_provider,
)
from .anthropic_adapter import AnthropicProviderAdapter
from .gemini_adapter import GeminiProviderAdapter
from .ollama_adapter import OllamaProviderAdapter
from .openai_adapter import OpenAIProviderAdapter
from .openai_compatible_adapter import OpenAICompatibleProviderAdapter
from .kilo_adapter import KiloProviderAdapter


class ProviderRegistryError(RuntimeError):
    """Raised when the provider registry cannot satisfy a request."""


class ProviderRegistry:
    """Registry of provider adapters keyed by provider ID.

    Adapters are constructed with transport callables; credentials are never
    stored here. The registry selects the appropriate adapter for a resolved
    organization configuration and enforces zero-cost mode.
    """

    def __init__(self, adapters: Mapping[str, ProviderAdapter] | None = None) -> None:
        self._adapters: dict[str, ProviderAdapter] = {}
        if adapters:
            for adapter in adapters.values():
                self.register(adapter)
        else:
            self._register_defaults()

    def _register_defaults(self) -> None:
        """Register built-in adapters without credentials (transport injected
        later via ``set_transport`` or per-call)."""
        # Gemini - primary, free-tier qualified
        self.register(
            GeminiProviderAdapter(
                model_id="gemini-3.1-flash-lite",
                funding=ProviderFunding.FREE_TIER,
                zero_cost_qualified=True,
            )
        )
        # OpenAI - paid by default unless explicitly qualified
        self.register(
            OpenAIProviderAdapter(
                model_id="gpt-3.5-turbo",
                funding=ProviderFunding.PAID,
                zero_cost_qualified=False,
            )
        )
        # Anthropic - paid by default
        self.register(
            AnthropicProviderAdapter(
                model_id="claude-3-haiku-20240307",
                funding=ProviderFunding.PAID,
                zero_cost_qualified=False,
            )
        )
        # Ollama - local, free-tier qualified
        self.register(
            OllamaProviderAdapter(
                model_id="llama3",
                funding=ProviderFunding.FREE_TIER,
                zero_cost_qualified=True,
            )
        )
        # Kilo - free-tier qualified
        self.register(
            KiloProviderAdapter(
                model_id="nvidia/nemotron-3.5-super-vl:free",
                funding=ProviderFunding.FREE_TIER,
                zero_cost_qualified=True,
            )
        )

    def register(self, adapter: ProviderAdapter) -> None:
        self._adapters[adapter.provider_id] = adapter

    def get(self, provider_id: str) -> ProviderAdapter | None:
        return self._adapters.get(provider_id)

    def all(self) -> tuple[ProviderAdapter, ...]:
        return tuple(self._adapters.values())

    def select(
        self,
        *,
        resolved: Any,
        zero_cost_mode: bool = False,
        allow_fallback: bool = False,
    ) -> ProviderSelection:
        """Select the provider adapter for an organization.

        Fail-closed: if the organization's configured provider/model is not
        available as an adapter, or zero-cost mode requires qualification
        that is missing, raises ``OrgAiDenied``.

        If ``allow_fallback`` is true and the primary provider is unavailable
        but a fallback is configured, the fallback is selected and recorded.
        """
        try:
            return select_provider(
                resolved=resolved,
                adapters=self._adapters,
                zero_cost_mode=zero_cost_mode,
                allow_fallback=allow_fallback,
            )
        except OrgAiDenied:
            if allow_fallback:
                fallback = self._select_fallback(resolved, zero_cost_mode)
                if fallback is not None:
                    return fallback
            raise

    def _select_fallback(
        self,
        resolved: Any,
        zero_cost_mode: bool,
    ) -> ProviderSelection | None:
        """Select a fallback adapter when the primary is unavailable.

        Only considers adapters that match the resolved model if the resolved
        model is known; otherwise falls back to any zero-cost-qualified
        adapter.
        """
        candidates = [
            a for a in self._adapters.values()
            if a.zero_cost_qualified or not zero_cost_mode
        ]
        if not candidates:
            return None
        # Prefer an adapter matching the resolved model if possible
        target_model = getattr(resolved, "model_id", None)
        for adapter in candidates:
            if adapter.model_id == target_model:
                from core.org_ai.resolver import OrgAiDenied
                return ProviderSelection(
                    adapter=adapter,
                    resolved=resolved,
                    reason=(
                        f"fallback provider={adapter.provider_id} "
                        f"model={adapter.model_id} kind={adapter.provider_kind.value}"
                    ),
                )
        # Otherwise return the first zero-cost candidate
        for adapter in candidates:
            if adapter.zero_cost_qualified:
                from core.org_ai.resolver import OrgAiDenied
                return ProviderSelection(
                    adapter=adapter,
                    resolved=resolved,
                    reason=(
                        f"fallback provider={adapter.provider_id} "
                        f"model={adapter.model_id} kind={adapter.provider_kind.value}"
                    ),
                )
        return None

    def capabilities_for(self, provider_id: str) -> tuple[ProviderAdapter, ...]:
        """Return all adapters for a provider ID (usually one)."""
        adapter = self._adapters.get(provider_id)
        return (adapter,) if adapter else ()


__all__ = ["ProviderRegistry", "ProviderRegistryError"]