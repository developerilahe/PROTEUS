"""OpenAI provider adapter.

Wraps the OpenAI Chat Completions API (api.openai.com/v1/chat/completions)
through the provider-agnostic ``ProviderAdapter`` interface.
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
    ProviderIdentity,
    ProviderKind,
    ProviderReply,
    TransportCallError,
    _estimate_tokens,
)

logger = logging.getLogger(__name__)


class OpenAIProviderAdapter(ProviderAdapter):
    """OpenAI Chat Completions adapter.

    Supports gpt-4o, gpt-4o-mini, gpt-3.5-turbo and other OpenAI chat models
    through the standard /v1/chat/completions endpoint.
    """

    DEFAULT_MODEL = "gpt-4o-mini"
    BASE_URL = "https://api.openai.com/v1/chat/completions"

    def __init__(
        self,
        *,
        model_id: str = "gpt-4o-mini",
        funding: ProviderFunding = ProviderFunding.UNKNOWN,
        zero_cost_qualified: bool = False,
        transport: Callable[..., Any] | None = None,
        api_base: str | None = None,
    ) -> None:
        super().__init__(
            provider_id="openai",
            model_id=model_id,
            provider_kind=ProviderKind.OPENAI,
            funding=funding,
            zero_cost_qualified=zero_cost_qualified,
            transport=transport,
        )
        self.api_base = api_base or self.BASE_URL

    def _declare_capabilities(self) -> None:
        from .adapter import ProviderCapabilityDeclared
        self._caps = (
            ProviderCapabilityDeclared(ProviderCapability.CHAT_COMPLETION, True),
            ProviderCapabilityDeclared(ProviderCapability.STRUCTURED_OUTPUT, True),
            ProviderCapabilityDeclared(ProviderCapability.JSON_MODE, True),
            ProviderCapabilityDeclared(ProviderCapability.SYSTEM_PROMPT, True),
            ProviderCapabilityDeclared(ProviderCapability.TEMPERATURE_CONTROL, True),
            ProviderCapabilityDeclared(ProviderCapability.MAX_OUTPUT_TOKENS, True),
        )

    def _headers(self, credential: str | None) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if credential:
            headers["Authorization"] = f"Bearer {credential}"
        return headers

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
        if not credential:
            raise TransportCallError(
                "OpenAI credential is required", auth_failure=True
            )

        messages: list[dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": user_prompt})

        payload: dict[str, Any] = {
            "model": self.model_id,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_output_tokens,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        url = self.api_base
        headers = self._headers(credential)

        status, headers_map, body = await self._transport(
            method="POST", url=url, headers=headers, json_body=payload,
            timeout_seconds=timeout_seconds,
        )

        if status >= 400:
            if status in (401, 403):
                raise TransportCallError(
                    "OpenAI authentication failed", auth_failure=True,
                    raw=body[:200],
                )
            if status == 429:
                raise TransportCallError(
                    "OpenAI rate limit exceeded", retryable=True,
                    rate_limited=True, raw=body[:200],
                )
            if status >= 500:
                raise TransportCallError(
                    "OpenAI server error", retryable=True, raw=body[:200],
                )
            raise TransportCallError(
                f"OpenAI provider error (HTTP {status})", raw=body[:200],
            )

        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise TransportCallError(
                "OpenAI returned non-JSON response", raw=body[:200],
            ) from exc

        if not isinstance(data, dict):
            raise TransportCallError("OpenAI returned invalid data shape")

        error = data.get("error")
        if error is not None:
            msg = error.get("message", str(error)) if isinstance(error, dict) else str(error)
            raise TransportCallError(
                f"OpenAI API error: {msg}", raw=body[:200],
            )

        choices = data.get("choices") or []
        if not isinstance(choices, list) or not choices:
            raise TransportCallError("OpenAI returned no choices")

        choice = choices[0]
        if not isinstance(choice, dict):
            raise TransportCallError("OpenAI choice is not an object")

        message = choice.get("message")
        if not isinstance(message, dict):
            raise TransportCallError("OpenAI message is not an object")

        text = message.get("content") or ""
        if not isinstance(text, str):
            text = str(text)
        text = text.strip()
        if not text:
            raise TransportCallError("OpenAI returned an empty response")

        usage = data.get("usage") or {}
        prompt_tokens = usage.get("prompt_tokens")
        output_tokens = usage.get("completion_tokens")
        total_tokens = usage.get("total_tokens")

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
            raw={"usage": usage, "id": data.get("id")},
        )

    async def test_connection(
        self,
        *,
        credential: str | None,
        timeout_seconds: float = 10.0,
    ) -> tuple[bool, str | None]:
        if not credential:
            return False, "no credential configured"
        try:
            # Use models endpoint as a lightweight auth check
            status, _headers, body = await self._transport(
                method="GET",
                url="https://api.openai.com/v1/models",
                headers={"Authorization": f"Bearer {credential}"},
                timeout_seconds=timeout_seconds,
            )
            if status >= 400:
                if status in (401, 403):
                    return False, "authentication failed"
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


__all__ = ["OpenAIProviderAdapter"]