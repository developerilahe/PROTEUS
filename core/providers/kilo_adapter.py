"""Kilo AI gateway adapter.

Wraps the Kilo AI API (https://ai-gateway.kilo.ai) which implements the
OpenAI Chat Completions API contract. Uses nvidia/nemotron-3.5-super-vl:free
as the default model on the Free tier.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Callable, Mapping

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


class KiloProviderAdapter(ProviderAdapter):
    """Kilo AI adapter for the Kilo Gateway API.

    Uses the OpenAI Chat Completions API contract at
    https://ai-gateway.kilo.ai/api/v1/chat/completions

    Default model: nvidia/nemotron-3.5-super-vl:free (Free tier)
    """

    DEFAULT_MODEL = "nvidia/nemotron-3.5-super-vl:free"
    DEFAULT_BASE_URL = "https://ai-gateway.kilo.ai/api/v1/chat/completions"

    def __init__(
        self,
        *,
        model_id: str = DEFAULT_MODEL,
        funding: ProviderFunding = ProviderFunding.FREE_TIER,
        zero_cost_qualified: bool = True,
        transport: Callable[..., Any] | None = None,
        api_base: str | None = None,
        allow_anonymous: bool = False,
    ) -> None:
        super().__init__(
            provider_id="kilo",
            model_id=model_id,
            provider_kind=ProviderKind.OPENAI_COMPATIBLE,
            funding=funding,
            zero_cost_qualified=zero_cost_qualified,
            transport=transport,
        )
        self.api_base = api_base or self.DEFAULT_BASE_URL
        # Anonymous (credential-less) access is only ever valid for the
        # explicitly provisioned demonstration path. Every normal organization
        # must present a credential; a missing/invalid credential fails closed
        # and never silently falls back to anonymous free-tier inference.
        self.allow_anonymous = bool(allow_anonymous)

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
        if not credential and not self.allow_anonymous:
            raise TransportCallError(
                "Kilo credential is required", auth_failure=True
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
                    "Kilo authentication failed", auth_failure=True,
                    raw=body[:200],
                )
            if status == 429:
                raise TransportCallError(
                    "Kilo rate limit exceeded", retryable=True,
                    rate_limited=True, raw=body[:200],
                )
            if status >= 500:
                raise TransportCallError(
                    "Kilo server error", retryable=True, raw=body[:200],
                )
            raise TransportCallError(
                f"Kilo provider error (HTTP {status})", raw=body[:200],
            )

        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise TransportCallError(
                "Kilo returned non-JSON response", raw=body[:200],
            ) from exc

        if not isinstance(data, dict):
            raise TransportCallError("Kilo returned invalid data shape")

        error = data.get("error")
        if error is not None:
            msg = error.get("message", str(error)) if isinstance(error, dict) else str(error)
            raise TransportCallError(
                f"Kilo API error: {msg}", raw=body[:200],
            )

        choices = data.get("choices") or []
        if not isinstance(choices, list) or not choices:
            raise TransportCallError("Kilo returned no choices")

        choice = choices[0]
        if not isinstance(choice, dict):
            raise TransportCallError("Kilo choice is not an object")

        message = choice.get("message")
        if not isinstance(message, dict):
            raise TransportCallError("Kilo message is not an object")

        # PEEP-05C-R: prefer final content; some reasoning models place the
        # final answer in a separate field rather than ``content``.
        text = message.get("content") or ""
        if not isinstance(text, str):
            text = str(text)
        text = text.strip()
        if not text:
            text = str(message.get("reasoning_content") or message.get("reasoning") or "").strip()
        if not text:
            raise TransportCallError("Kilo returned an empty response")

        # Record finish reason separately (not part of ProviderReply) via raw.
        finish_reason = choice.get("finish_reason")
        usage = data.get("usage") or {}
        prompt_tokens = usage.get("prompt_tokens")
        output_tokens = usage.get("completion_tokens")
        total_tokens = usage.get("total_tokens")
        reasoning_tokens = usage.get("completion_tokens_details", {}).get("reasoning_tokens")

        return ProviderReply(
            text=text,
            usage=self._normalize_usage(
                prompt_tokens if isinstance(prompt_tokens, int) else None,
                output_tokens if isinstance(output_tokens, int) else None,
                total_tokens if isinstance(total_tokens, int) else None,
                provider_request_id=data.get("id"),
            ),
            provider_id=self.provider_id,
            model_id=str(data.get("model") or self.model_id),
            raw={"usage": usage, "id": data.get("id"),
                 "finish_reason": finish_reason,
                 "reasoning_tokens": reasoning_tokens,
                 "returned_model": data.get("model")},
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
            status, _headers, body = await self._transport(
                method="GET",
                url=self.api_base.replace("/chat/completions", "/models"),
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


__all__ = ["KiloProviderAdapter"]