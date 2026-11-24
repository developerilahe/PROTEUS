"""Content-free provider accounting metadata."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ProviderUsage:
    prompt_tokens: int | None = None
    candidate_tokens: int | None = None
    total_tokens: int | None = None
    cached_tokens: int | None = None
    provider_request_id: str | None = None

    @property
    def token_source(self) -> str:
        known = sum(v is not None for v in (
            self.prompt_tokens, self.candidate_tokens, self.total_tokens
        ))
        return "provider" if known == 3 else "partial" if known else "unavailable"

    @classmethod
    def from_gemini(cls, data: dict[str, Any]) -> ProviderUsage:
        metadata = data.get("usageMetadata")
        metadata = metadata if isinstance(metadata, dict) else {}
        def count(name: str) -> int | None:
            value = metadata.get(name)
            return value if type(value) is int and 0 <= value <= 2147483647 else None
        request_id = data.get("responseId")
        return cls(
            count("promptTokenCount"), count("candidatesTokenCount"),
            count("totalTokenCount"), count("cachedContentTokenCount"),
            request_id if isinstance(request_id, str) and len(request_id) <= 128 else None,
        )


@dataclass(frozen=True)
class ProviderReply:
    text: str
    usage: ProviderUsage = ProviderUsage()
