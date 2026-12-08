"""Provider configuration from environment variables.

Reads AI provider configuration from the environment without exposing secret
values. Only non-secret configuration (provider identity, model IDs, funding
mode, zero-cost mode, endpoint URLs) is exposed.

Credentials are read per-request from the organization's encrypted configuration
or from environment variables for fallback scenarios; they never appear in
configuration output or logs.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Mapping

from core.providers.adapter import ProviderFunding, ProviderKind


@dataclass(frozen=True)
class ProviderConfig:
    """Resolved provider configuration for an organization.

    All fields are safe to log or return in API responses. No secrets are
    stored here.
    """
    provider_id: str
    model_id: str
    provider_kind: ProviderKind
    funding: ProviderFunding = ProviderFunding.UNKNOWN
    zero_cost_qualified: bool = False
    zero_cost_mode: bool = False
    allow_fallback: bool = False
    api_base: str | None = None
    custom_endpoint: str | None = None
    require_https: bool = True
    timeout_seconds: float = 30.0
    max_retries: int = 2

    @property
    def is_live_qualified(self) -> bool:
        """True only if the provider/model has been explicitly qualified for
        live (non-fixture) execution. Zero-cost qualification implies the
        provider has been verified against its free-tier documentation and
        a live smoke test."""
        return self.zero_cost_qualified

    @property
    def requires_credential(self) -> bool:
        """True unless the provider is known to work without credentials
        (e.g. local Ollama)."""
        return self.provider_kind != ProviderKind.OLLAMA


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name, "").strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on"}


def _env_float(name: str, default: float) -> float:
    value = os.environ.get(name, "").strip()
    if not value:
        return default
    try:
        return float(value)
    except ValueError:
        return default


def provider_config_from_env() -> ProviderConfig:
    """Build provider configuration from environment variables.

    Reads only non-secret configuration. Credential values are never read
    here; they are supplied per-request from the organization's encrypted
    configuration or from environment variables at call time.
    """
    provider_id = os.environ.get("AI_PROVIDER", "gemini").strip().lower()
    model_id = os.environ.get("AI_MODEL", "").strip()

    provider_kind = ProviderKind.GEMINI
    if provider_id == "openai":
        provider_kind = ProviderKind.OPENAI
    elif provider_id == "anthropic":
        provider_kind = ProviderKind.ANTHROPIC
    elif provider_id == "openai_compatible":
        provider_kind = ProviderKind.OPENAI_COMPATIBLE
    elif provider_id == "ollama":
        provider_kind = ProviderKind.OLLAMA
    elif provider_id == "kilo":
        provider_kind = ProviderKind.OPENAI_COMPATIBLE

    funding = ProviderFunding.UNKNOWN
    funding_env = os.environ.get("AI_FUNDING", "").strip().lower()
    if funding_env == "free_tier":
        funding = ProviderFunding.FREE_TIER
    elif funding_env == "paid":
        funding = ProviderFunding.PAID

    zero_cost_qualified = _env_bool("AI_ZERO_COST_MODE", False)
    allow_fallback = _env_bool("AI_ALLOW_FALLBACK", False)

    api_base = os.environ.get("AI_API_BASE", "").strip() or None
    custom_endpoint = os.environ.get("CUSTOM_API_BASE_URL", "").strip() or None
    require_https = _env_bool("AI_REQUIRE_HTTPS", True)
    timeout_seconds = _env_float("AI_TIMEOUT_SECONDS", 30.0)
    max_retries = int(os.environ.get("AI_MAX_RETRIES", "2") or "2")

    # Map provider-specific model defaults
    if not model_id:
        defaults = {
            "gemini": "gemini-3.1-flash-lite",
            "openai": "gpt-3.5-turbo",
            "anthropic": "claude-3-haiku-20240307",
            "openai_compatible": "gpt-3.5-turbo",
            "ollama": "llama3",
            "kilo": "nvidia/nemotron-3.5-super-vl:free",
        }
        model_id = defaults.get(provider_id, "gpt-3.5-turbo")

    return ProviderConfig(
        provider_id=provider_id,
        model_id=model_id,
        provider_kind=provider_kind,
        funding=funding,
        zero_cost_qualified=zero_cost_qualified,
        zero_cost_mode=zero_cost_mode,
        allow_fallback=allow_fallback,
        api_base=api_base,
        custom_endpoint=custom_endpoint,
        require_https=require_https,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
    )


def provider_config_from_mapping(mapping: Mapping[str, str]) -> ProviderConfig:
    """Build provider configuration from a mapping (e.g. org settings dict).

    Useful for tests and for constructing configuration from organization
    settings without touching environment variables.
    """
    provider_id = str(mapping.get("provider_id", "gemini")).strip().lower()
    model_id = str(mapping.get("model_id", "")).strip()

    provider_kind = ProviderKind.GEMINI
    if provider_id == "openai":
        provider_kind = ProviderKind.OPENAI
    elif provider_id == "anthropic":
        provider_kind = ProviderKind.ANTHROPIC
    elif provider_id == "openai_compatible":
        provider_kind = ProviderKind.OPENAI_COMPATIBLE
    elif provider_id == "ollama":
        provider_kind = ProviderKind.OLLAMA

    funding_str = str(mapping.get("funding", "unknown")).strip().lower()
    funding = ProviderFunding.UNKNOWN
    if funding_str == "free_tier":
        funding = ProviderFunding.FREE_TIER
    elif funding_str == "paid":
        funding = ProviderFunding.PAID

    zero_cost_qualified = str(mapping.get("zero_cost_qualified", "false")).strip().lower() == "true"
    zero_cost_mode = str(mapping.get("zero_cost_mode", "false")).strip().lower() == "true"
    allow_fallback = str(mapping.get("allow_fallback", "false")).strip().lower() == "true"

    api_base = mapping.get("api_base") or None
    custom_endpoint = mapping.get("custom_endpoint") or None
    require_https = str(mapping.get("require_https", "true")).strip().lower() == "true"
    try:
        timeout_seconds = float(mapping.get("timeout_seconds", "30.0"))
    except ValueError:
        timeout_seconds = 30.0
    try:
        max_retries = int(mapping.get("max_retries", "2"))
    except ValueError:
        max_retries = 2

    return ProviderConfig(
        provider_id=provider_id,
        model_id=model_id,
        provider_kind=provider_kind,
        funding=funding,
        zero_cost_qualified=zero_cost_qualified,
        zero_cost_mode=zero_cost_mode,
        allow_fallback=allow_fallback,
        api_base=api_base,
        custom_endpoint=custom_endpoint,
        require_https=require_https,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
    )


__all__ = [
    "ProviderConfig",
    "provider_config_from_env",
    "provider_config_from_mapping",
]