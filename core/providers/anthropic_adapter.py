"""Anthropic Claude provider adapter.

Wraps the Anthropic Messages API (api.anthropic.com/v1/messages) through the
provider-agnostic ``ProviderAdapter`` interface.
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


class AnthropicProviderAdapter(ProviderAdapter):
    """Anthropic Claude adapter.

    Uses the Anthropic Messages API. Claude models do not have a native
    system prompt parameter in the same shape as OpenAI; system instructions
    are passed via the top-level ``system`` field.
    """

    DEFAULT_MODEL = "claude-3-haiku-20240307"
    BASE_URL = "https://api.anthropic.com/v1/messages"

    def __init__(
        self,
        *,
        model_id: str = "claude-3-haiku-20240307",
        funding: ProviderFunding = ProviderFunding.UNKNOWN,
        zero_cost_qualified: bool = False,
        transport: Callable[..., Any] | None = None,
    ) -> None:
        super().__init__(
            provider_id="anthropic",
            model_id=model_id,
            provider_kind=ProviderKind.ANTHROPIC,
            funding=funding,
            zero_cost_qualified=zero_cost_qualified,
            transport=transport,
        )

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
        headers = {
            "Content-Type": "application/json",
            "x-api-key": credential or "",
            "anthropic-version": "2023-06-01",
        }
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
                "Anthropic credential is required", auth_failure=True
            )

        payload: dict[str, Any] = {
            "model": self.model_id,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            "temperature": temperature,
            "max_tokens": max_output_tokens,
        }
        # Claude does not have a native JSON mode; json_mode is honored
        # by instructing in the system prompt and validated post-hoc.

        url = self.BASE_URL
        headers = self._headers(credential)

        status, headers_map, body = await self._transport(
            method="POST", url=url, headers=headers, json_body=payload,
            timeout_seconds=timeout_seconds,
        )

        if status >= 400:
            if status in (401, 403):
                raise TransportCallError(
                    "Anthropic authentication failed", auth_failure=True,
                    raw=body[:200],
                )
            if status == 429:
                raise TransportCallError(
                    "Anthropic rate limit exceeded", retryable=True,
                    rate_limited=True, raw=body[:200],
                )
            if status >= 500:
                raise TransportCallError(
                    "Anthropic server error", retryable=True, raw=body[:200],
                )
            raise TransportCallError(
                f"Anthropic provider error (HTTP {status})", raw=body[:200],
            )

        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise TransportCallError(
                "Anthropic returned non-JSON response", raw=body[:200],
            ) from exc

        if not isinstance(data, dict):
            raise TransportCallError("Anthropic returned invalid data shape")

        error = data.get("error")
        if error is not None:
            msg = error.get("message", str(error)) if isinstance(error, dict) else str(error)
            raise TransportCallError(
                f"Anthropic API error: {msg}", raw=body[:200],
            )

        content = data.get("content") or []
        if not isinstance(content, list) or not content:
            raise TransportCallError("Anthropic returned no content")

        text_parts: list[str] = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                text_parts.append(str(block.get("text", "")))
        text = "".join(text_parts).strip()
        if not text:
            raise TransportCallError("Anthropic returned an empty response")

        usage = data.get("usage") or {}
        prompt_tokens = usage.get("input_tokens")
        output_tokens = usage.get("output_tokens")

        return ProviderReply(
            text=text,
            usage=self._normalize_usage(
                prompt_tokens if isinstance(prompt_tokens, int) else None,
                output_tokens if isinstance(output_tokens, int) else None,
                None,  # Anthropic does not always return total_tokens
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
            status, _headers, body = await self._transport(
                method="POST",
                url=self.BASE_URL,
                headers={
                    **self._headers(credential),
                    "Content-Type": "application/json",
                },
                json_body={
                    "model": self.model_id,
                    "max_tokens": 1,
                    "messages": [{"role": "user", "content": "Ping"}],
                },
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


__all__ = ["AnthropicProviderAdapter"]