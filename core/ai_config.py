"""CP5 provider timing contract; quota/rate/idempotency enforcement is separate."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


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


# PEEP-05-DEMO: Demo mode configuration for capstone demonstration.
# Demo mode uses Kilo's free model with anonymous access - no API key required.
# Disabled by default. Only applies to explicitly designated demo organizations.
PROTEUS_AI_DEMO_MODE = os.environ.get("PROTEUS_AI_DEMO_MODE", "").lower() == "true"
PROTEUS_AI_DEMO_PROVIDER = os.environ.get("PROTEUS_AI_DEMO_PROVIDER", "kilo")
PROTEUS_AI_DEMO_MODEL = os.environ.get("PROTEUS_AI_DEMO_MODEL", "nvidia/nemotron-3.5-super-vl:free")
PROTEUS_AI_DEMO_ANONYMOUS = os.environ.get("PROTEUS_AI_DEMO_ANONYMOUS", "").lower() == "true"
PROTEUS_AI_DEMO_ORGANIZATIONS: frozenset[str] = frozenset(
    s.strip() for s in os.environ.get("PROTEUS_AI_DEMO_ORGANIZATIONS", "").split(",")
    if s.strip()
)


class DemoQuotaSettings:
    """Bounded demo quota caps.

    Demo organizations keep their own database quota row. These caps are an
    upper bound on that row; a row above any cap fails closed rather than
    granting unrestricted free inference. ``shared_daily`` bounds the pooled
    anonymous demo provider across every demo organization.
    """

    def __init__(
        self, *, org_daily: int = 100, org_monthly: int = 1000,
        user_daily: int = 25, shared_daily: int = 100,
    ) -> None:
        self.org_daily = org_daily
        self.org_monthly = org_monthly
        self.user_daily = user_daily
        self.shared_daily = shared_daily

    @classmethod
    def from_env(cls) -> "DemoQuotaSettings":
        def _int(name: str, default: int, minimum: int, maximum: int) -> int:
            raw = os.environ.get("PROTEUS_AI_DEMO_" + name, str(default)).strip()
            try:
                value = int(raw)
            except ValueError as exc:
                raise ValueError(f"Invalid demo quota setting {name}") from exc
            if not minimum <= value <= maximum:
                raise ValueError(f"Demo quota setting {name} is out of bounds")
            return value

        return cls(
            org_daily=_int("ORG_DAILY_REQUESTS", 100, 1, 10000),
            org_monthly=_int("ORG_MONTHLY_REQUESTS", 1000, 1, 100000),
            user_daily=_int("USER_DAILY_REQUESTS", 25, 1, 1000),
            shared_daily=_int("SHARED_DAILY_REQUESTS", 100, 1, 10000),
        )

    def permits(self, quota) -> bool:
        """True only when the stored demo quota row is within every demo cap."""
        return all(
            isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= cap
            for value, cap in (
                (quota.daily_requests, self.org_daily),
                (quota.monthly_requests, self.org_monthly),
                (quota.user_daily_requests, self.user_daily),
            )
        )


def demo_quota_settings() -> DemoQuotaSettings:
    """Read the effective demo quota caps from the current environment."""
    return DemoQuotaSettings.from_env()


def is_demo_mode_enabled() -> bool:
    """Return True if demo mode is explicitly enabled via environment."""
    return PROTEUS_AI_DEMO_MODE


def is_demo_strict_synthetic_enabled() -> bool:
    """Return True only when strict synthetic-only demo gating is explicitly enabled."""
    return os.environ.get("PROTEUS_AI_DEMO_STRICT_SYNTHETIC", "").strip().lower() == "true"


def is_demo_organization(org_id: object) -> bool:
    """Return True if the organization is explicitly designated as a demo organization."""
    if org_id is None:
        return False
    return str(org_id) in PROTEUS_AI_DEMO_ORGANIZATIONS


class DemoOrgAiResolver:
    """Resolve Kilo anonymous access for designated demo organizations.

    Demo mode bypasses the organization's stored BYOK credentials and uses
    Kilo's free tier anonymously (credential=None). The organization's own
    provider settings and credentials remain unchanged in the database.
    """

    def __init__(
        self,
        provider_id: str = PROTEUS_AI_DEMO_PROVIDER,
        model_id: str = PROTEUS_AI_DEMO_MODEL,
    ) -> None:
        self.provider_id = provider_id
        self.model_id = model_id

    async def resolve(
        self,
        org_id: object,
        *,
        db: Any,
        actor_id: object,
    ) -> "ResolvedAi":
        from core.org_ai.config import OrgAiDenied, OrgAiMode
        from core.org_ai.resolver import ResolvedAi

        if not is_demo_organization(org_id):
            raise OrgAiDenied("not_a_demo_organization")
        return ResolvedAi(
            mode=OrgAiMode.BYOK.value,
            provider_id=self.provider_id,
            model_id=self.model_id,
            config_version=1,
            credential_ref=None,
            funding="free_tier",
            credential=None,  # Anonymous access - no API key required
        )


def is_supported_provider(provider_id: object) -> bool:
    return isinstance(provider_id, str) and provider_id.strip().lower() in ORG_AI_PROVIDERS


def is_approved_model(model_id: object) -> bool:
    return isinstance(model_id, str) and model_id.strip() in ORG_AI_APPROVED_MODELS


def is_supported_mode(mode: object) -> bool:
    return isinstance(mode, str) and mode.strip() in ORG_AI_MODES
