"""Google Gemini provider adapter.

Wraps the Gemini REST API (generativelanguage.googleapis.com) using the same
transport semantics as the existing ``core.ai_analyst._generate_once`` but
exposed through the provider-agnostic ``ProviderAdapter`` interface.
"""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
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


class GeminiProviderAdapter(ProviderAdapter):
    """Gemini (Google Generative Language API) adapter.

    Uses the same REST endpoint and request/response shape as the existing
    ``core.ai_analyst._generate_once`` but is exposed through the
    provider-agnostic interface.
    """

    DEFAULT_MODEL = "gemini-3.1-flash-lite"
    BASE_URL = "https://generativelanguage.googleapis.com/v1beta/models"

    def __init__(
        self,
        *,
        model_id: str = "gemini-3.1-flash-lite",
        funding: ProviderFunding = ProviderFunding.UNKNOWN,
        zero_cost_qualified: bool = False,
        transport: Callable[..., Any] | None = None,
    ) -> None:
        super().__init__(
            provider_id="gemini",
            model_id=model_id,
            provider_kind=ProviderKind.GEMINI,
            funding=funding,
            zero_cost_qualified=zero_cost_qualified,
            transport=transport,
        )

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

    def _endpoint(self) -> str:
        return f"{self.BASE_URL}/{self.model_id}:generateContent"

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
                "Gemini credential is required", auth_failure=True
            )

        generation_config: dict[str, Any] = {
            "temperature": temperature,
            "maxOutputTokens": max_output_tokens,
        }
        if json_mode:
            generation_config["responseMimeType"] = "application/json"

        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": generation_config,
        }

        url = self._endpoint()
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": credential,
        }

        status, headers_map, body = await self._transport(
            method="POST", url=url, headers=headers, json_body=payload,
            timeout_seconds=timeout_seconds,
        )

        if status >= 400:
            if status == 401 or status == 403:
                raise TransportCallError(
                    "Gemini authentication failed", auth_failure=True,
                    raw=body[:200],
                )
            if status == 429:
                raise TransportCallError(
                    "Gemini rate limit exceeded", retryable=True,
                    rate_limited=True, raw=body[:200],
                )
            if status >= 500:
                raise TransportCallError(
                    "Gemini server error", retryable=True, raw=body[:200],
                )
            raise TransportCallError(
                f"Gemini provider error (HTTP {status})",
                raw=body[:200],
            )

        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise TransportCallError(
                "Gemini returned non-JSON response", raw=body[:200],
            ) from exc

        if not isinstance(data, dict):
            raise TransportCallError("Gemini returned invalid data shape")

        usage = data.get("usageMetadata") or {}
        prompt_tokens = usage.get("promptTokenCount")
        output_tokens = usage.get("candidatesTokenCount")
        total_tokens = usage.get("totalTokenCount")

        candidates = data.get("candidates") or []
        if not isinstance(candidates, list) or not candidates:
            raise TransportCallError("Gemini returned no candidates")

        candidate = candidates[0]
        if not isinstance(candidate, dict):
            raise TransportCallError("Gemini candidate is not an object")

        content = candidate.get("content")
        if not isinstance(content, dict):
            raise TransportCallError("Gemini content is not an object")

        parts = content.get("parts")
        if not isinstance(parts, list):
            raise TransportCallError("Gemini parts is not a list")

        text = "".join(
            part.get("text", "")
            for part in parts
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        ).strip()

        if not text:
            raise TransportCallError("Gemini returned an empty response")

        return ProviderReply(
            text=text,
            usage=self._normalize_usage(
                prompt_tokens if isinstance(prompt_tokens, int) else None,
                output_tokens if isinstance(output_tokens, int) else None,
                total_tokens if isinstance(total_tokens, int) else None,
                provider_request_id=data.get("responseId"),
            ),
            provider_id=self.provider_id,
            model_id=self.model_id,
            raw={"usageMetadata": usage},  # redacted trace only
        )

    async def test_connection(
        self,
        *,
        credential: str | None,
        timeout_seconds: float = 10.0,
    ) -> tuple[bool, str | None]:
        """Minimal connectivity test: list models (cheap, no generation)."""
        if not credential:
            return False, "no credential configured"
        try:
            status, _headers, body = await self._transport(
                method="GET",
                url="https://generativelanguage.googleapis.com/v1beta/models",
                headers={"x-goog-api-key": credential},
                timeout_seconds=timeout_seconds,
            )
            if status >= 400:
                if status in (401, 403):
                    return False, "authentication failed"
                return False, f"HTTP {status}"
            return True, None
        except TransportCallError as exc:
            return False, exc.message
        except Exception as exc:  # pragma: no cover - defensive
            return False, str(exc)

    async def discover_capabilities(
        self,
        *,
        credential: str | None,
        timeout_seconds: float = 10.0,
    ) -> tuple[tuple, str | None]:
        """Gemini does not publish a machine-readable capability endpoint;
        capabilities are declared statically in this adapter."""
        return self._caps, None


__all__ = ["GeminiProviderAdapter"]