"""Ollama provider adapter.

Wraps the local Ollama API (http://localhost:11434/api/chat) through the
provider-agnostic ``ProviderAdapter`` interface. Ollama is a local execution
path: no external AI provider credentials are required and no data leaves the
local machine.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Mapping

from core.ai_limits import estimate_tokens

from .adapter import (
    ProviderAdapter,
    ProviderCapability,
    ProviderCapabilityDeclared,
    ProviderFunding,
    ProviderKind,
    ProviderReply,
    TransportCallError,
    _estimate_tokens,
)

logger = logging.getLogger(__name__)


class OllamaProviderAdapter(ProviderAdapter):
    """Ollama local LLM adapter.

    Uses the Ollama /api/chat endpoint. Suitable for local, air-gapped or
    zero-cost local inference. Model availability depends on what is pulled
    into the local Ollama instance.
    """

    DEFAULT_MODEL = "llama3"
    DEFAULT_BASE_URL = "http://localhost:11434/api/chat"

    def __init__(
        self,
        *,
        model_id: str = "llama3",
        funding: ProviderFunding = ProviderFunding.FREE_TIER,
        zero_cost_qualified: bool = True,
        transport: Callable[..., Any] | None = None,
        api_base: str | None = None,
    ) -> None:
        super().__init__(
            provider_id="ollama",
            model_id=model_id,
            provider_kind=ProviderKind.OLLAMA,
            funding=funding,
            zero_cost_qualified=zero_cost_qualified,
            transport=transport,
        )
        self.api_base = api_base or self.DEFAULT_BASE_URL

    def _declare_capabilities(self) -> None:
        from .adapter import ProviderCapabilityDeclared
        self._caps = (
            ProviderCapabilityDeclared(ProviderCapability.CHAT_COMPLETION, True),
            ProviderCapabilityDeclared(ProviderCapability.STRUCTURED_OUTPUT, False),
            ProviderCapabilityDeclared(ProviderCapability.JSON_MODE, False),
            ProviderCapabilityDeclared(ProviderCapability.SYSTEM_PROMPT, True),
            ProviderCapabilityDeclared(ProviderCapability.TEMPERATURE_CONTROL, True),
            ProviderCapabilityDeclared(ProviderCapability.MAX_OUTPUT_TOKENS, True),
        )

    def _headers(self) -> dict[str, str]:
        return {"Content-Type": "application/json"}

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
        # Ollama does not require credentials; credential is ignored.
        payload: dict[str, Any] = {
            "model": self.model_id,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_predict": max_output_tokens,
            },
        }
        if json_mode:
            payload["format"] = "json"

        url = self.api_base
        headers = self._headers()

        status, headers_map, body = await self._transport(
            method="POST", url=url, headers=headers, json_body=payload,
            timeout_seconds=timeout_seconds,
        )

        if status >= 400:
            if status in (401, 403):
                raise TransportCallError(
                    "Ollama authentication failed", auth_failure=True,
                    raw=body[:200],
                )
            if status == 429:
                raise TransportCallError(
                    "Ollama rate limit exceeded", retryable=True,
                    rate_limited=True, raw=body[:200],
                )
            if status >= 500:
                raise TransportCallError(
                    "Ollama server error", retryable=True, raw=body[:200],
                )
            raise TransportCallError(
                f"Ollama provider error (HTTP {status})", raw=body[:200],
            )

        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise TransportCallError(
                "Ollama returned non-JSON response", raw=body[:200],
            ) from exc

        if not isinstance(data, dict):
            raise TransportCallError("Ollama returned invalid data shape")

        message = data.get("message") or {}
        if not isinstance(message, dict):
            raise TransportCallError("Ollama message is not an object")

        text = message.get("content") or ""
        if not isinstance(text, str):
            text = str(text)
        text = text.strip()
        if not text:
            raise TransportCallError("Ollama returned an empty response")

        # Ollama usage reporting is best-effort; fields may be absent.
        usage = data.get("usage") or {}
        prompt_tokens = usage.get("prompt_tokens")
        output_tokens = usage.get("completion_tokens")
        total_tokens = usage.get("total_tokens")

        # Ollama may also report eval_count / prompt_tokens under different keys
        if prompt_tokens is None:
            prompt_tokens = usage.get("prompt_tokens")
        if output_tokens is None:
            output_tokens = usage.get("eval_count")

        return ProviderReply(
            text=text,
            usage=self._normalize_usage(
                prompt_tokens if isinstance(prompt_tokens, int) else None,
                output_tokens if isinstance(output_tokens, int) else None,
                total_tokens if isinstance(total_tokens, int) else None,
                provider_request_id=data.get("id"),
            ),
            provider_id=self.provider_id,
            model_id=self.model_id,
            raw={"usage": usage, "id": data.get("id"), "model": data.get("model")},
        )

    async def test_connection(
        self,
        *,
        credential: str | None,
        timeout_seconds: float = 10.0,
    ) -> tuple[bool, str | None]:
        try:
            status, _headers, body = await self._transport(
                method="GET",
                url=self.api_base.replace("/api/chat", "/api/tags"),
                headers={"Content-Type": "application/json"},
                timeout_seconds=timeout_seconds,
            )
            if status >= 400:
                return False, f"HTTP {status}"
            return True, None
        except TransportCallError as exc:
            return False, exc.message
        except Exception as exc:  # pragma: no cover
            return False, str(exc)

    async def discover_capabilities(
        self,
        *,
        credential: str | None,
        timeout_seconds: float = 10.0,
    ) -> tuple[tuple, str | None]:
        return self._caps, None


__all__ = ["OllamaProviderAdapter"]