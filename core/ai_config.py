"""CP5 provider timing contract; quota/rate/idempotency enforcement is separate."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AiSettings:
    max_attempts: int = 2
    attempt_timeout_seconds: int = 12
    fallback_overhead_seconds: int = 2
    frontend_abort_seconds: int = 28
    admission_grace_seconds: int = 60
    reconciliation_grace_seconds: int = 120

    @property
    def logical_deadline_seconds(self) -> int:
        return self.max_attempts * self.attempt_timeout_seconds + self.fallback_overhead_seconds

    @classmethod
    def from_env(cls) -> AiSettings:
        if "PROTEUS_AI_TIMEOUT_SECONDS" in os.environ:
            raise ValueError("Replace PROTEUS_AI_TIMEOUT_SECONDS with PROTEUS_AI_ATTEMPT_TIMEOUT_SECONDS")
        values = {
            name: int(os.environ.get("PROTEUS_AI_" + name.upper(), str(default)))
            for name, default in (
                ("max_attempts", 2), ("attempt_timeout_seconds", 12),
                ("fallback_overhead_seconds", 2), ("frontend_abort_seconds", 28),
                ("admission_grace_seconds", 60), ("reconciliation_grace_seconds", 120),
            )
        }
        settings = cls(**values)
        if not 1 <= settings.max_attempts <= 3:
            raise ValueError("AI max attempts must be 1..3")
        if (
            settings.attempt_timeout_seconds < 1
            or settings.fallback_overhead_seconds < 0
            or settings.admission_grace_seconds < 1
            or settings.reconciliation_grace_seconds < 1
            or settings.frontend_abort_seconds != 28
            or settings.logical_deadline_seconds >= settings.frontend_abort_seconds
        ):
            raise ValueError("Invalid AI timing budget (must fit the shipped 28 second abort)")
        return settings


# DIE-14B server allow-lists. These are the only provider/model identifiers the
# organization configuration backend may approve; they are not tenant-writable.
ORG_AI_PROVIDERS: frozenset[str] = frozenset({"gemini", "kilo"})
ORG_AI_APPROVED_MODELS: frozenset[str] = frozenset({
    "gemini-4-hydrogen", "gemini-3.1-flash-lite",
    "nvidia/nemotron-3.5-super-vl:free",
})
ORG_AI_MODES: frozenset[str] = frozenset({"DISABLED", "MANAGED", "BYOK"})


def is_supported_provider(provider_id: object) -> bool:
    return isinstance(provider_id, str) and provider_id.strip().lower() in ORG_AI_PROVIDERS


def is_approved_model(model_id: object) -> bool:
    return isinstance(model_id, str) and model_id.strip() in ORG_AI_APPROVED_MODELS


def is_supported_mode(mode: object) -> bool:
    return isinstance(mode, str) and mode.strip() in ORG_AI_MODES
