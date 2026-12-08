"""Owner-approved request quota ceilings; effective limits remain database-owned."""
import os
from dataclasses import dataclass

from core.ai_limits import AI_MAX_CONTEXT_TOKENS, AI_MAX_OUTPUT_TOKENS


@dataclass(frozen=True)
class QuotaSettings:
    org_daily: int = 10000
    org_monthly: int = 100000
    user_daily: int = 1000

    @classmethod
    def from_env(cls):
        values = {
            field: int(os.environ.get("PROTEUS_AI_HARD_MAX_" + suffix, str(default)))
            for field, suffix, default in (
                ("org_daily", "ORG_DAILY_REQUESTS", 10000),
                ("org_monthly", "ORG_MONTHLY_REQUESTS", 100000),
                ("user_daily", "USER_DAILY_REQUESTS", 1000),
            )
        }
        if any(not minimum <= values[field] <= maximum for field, minimum, maximum in (
            ("org_daily", 100, 10000), ("org_monthly", 1000, 100000), ("user_daily", 25, 1000),
        )):
            raise ValueError("Quota hard maxima must contain the provisioning defaults and not exceed owner-approved ceilings")
        return cls(**values)

    def permits(self, quota) -> bool:
        return all(isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= cap
                   for value, cap in (
                       (quota.daily_requests, self.org_daily),
                       (quota.monthly_requests, self.org_monthly),
                       (quota.user_daily_requests, self.user_daily),
                   ))


@dataclass(frozen=True)
class GatewayQuotaConfig:
    """DIE-13 local admission bounds for the consolidated gateway.

    Effective request quotas remain database-owned (``QuotaSettings`` and the
    ledger). These ceilings only bound what one in-process gateway may hold or
    send; they never raise a database quota.
    """

    max_in_flight: int = 8
    max_attempts: int = 2
    max_repair_attempts: int = 2
    max_context_tokens: int = AI_MAX_CONTEXT_TOKENS
    max_output_tokens: int = AI_MAX_OUTPUT_TOKENS
    # PEEP-05C-R: reasoning models (e.g. nvidia/nemotron-3.5-super-vl:free)
    # emit thinking tokens before the final answer. The gateway's measured
    # token ceiling applies to the final output; reasoning tokens are tracked
    # separately via usage. A higher per-request ceiling is permitted here
    # only when the provider adapter reports reasoning token accounting.
    max_reasoning_tokens: int = 4096
    attempt_timeout_seconds: int = 12
    idempotency_ttl_seconds: int = 86400
    zero_cost_mode: bool = False
    allow_fallback: bool = False
    temperature: float = 0.2
    json_mode: bool = False

    @classmethod
    def from_env(cls) -> "GatewayQuotaConfig":
        values = {
            name: int(os.environ.get("PROTEUS_AI_GATEWAY_" + name.upper(), str(default)))
            for name, default in (
                ("max_in_flight", 8), ("max_attempts", 2),
                ("max_repair_attempts", 2),
                ("max_context_tokens", AI_MAX_CONTEXT_TOKENS),
                ("max_output_tokens", AI_MAX_OUTPUT_TOKENS),
                ("max_reasoning_tokens", 4096),
                ("attempt_timeout_seconds", 12),
                ("idempotency_ttl_seconds", 86400),
            )
        }
        # Boolean/float fields are not int-convertible; read them separately.
        values["zero_cost_mode"] = os.environ.get(
            "PROTEUS_AI_GATEWAY_ZERO_COST_MODE", "false"
        ).strip().lower() in {"1", "true", "yes", "on"}
        values["allow_fallback"] = os.environ.get(
            "PROTEUS_AI_GATEWAY_ALLOW_FALLBACK", "false"
        ).strip().lower() in {"1", "true", "yes", "on"}
        try:
            values["temperature"] = float(os.environ.get(
                "PROTEUS_AI_GATEWAY_TEMPERATURE", "0.2"
            ))
        except ValueError:
            values["temperature"] = 0.2
        values["json_mode"] = os.environ.get(
            "PROTEUS_AI_GATEWAY_JSON_MODE", "false"
        ).strip().lower() in {"1", "true", "yes", "on"}
        settings = cls(**values)
        if not 1 <= settings.max_in_flight <= 64:
            raise ValueError("Gateway in-flight ceiling must be 1..64")
        if not 1 <= settings.max_attempts <= 3:
            raise ValueError("Gateway max attempts must be 1..3")
        if not 0 <= settings.max_repair_attempts <= 3:
            raise ValueError("Gateway repair attempts must be 0..3")
        if not 256 <= settings.max_context_tokens <= AI_MAX_CONTEXT_TOKENS:
            raise ValueError("Gateway context token ceiling exceeds the approved bound")
        if not 64 <= settings.max_output_tokens <= AI_MAX_OUTPUT_TOKENS:
            raise ValueError("Gateway output token ceiling exceeds the approved bound")
        if not 0 <= settings.max_reasoning_tokens <= 8192:
            raise ValueError("Gateway reasoning token ceiling must be 0..8192")
        if not 1 <= settings.attempt_timeout_seconds <= 120:
            raise ValueError("Gateway attempt timeout must be 1..120 seconds")
        if not 60 <= settings.idempotency_ttl_seconds <= 86400:
            raise ValueError("Gateway idempotency TTL must be 60..86400 seconds")
        if not 0.0 <= settings.temperature <= 2.0:
            raise ValueError("Gateway temperature must be 0..2")
        return settings
