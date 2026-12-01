"""DIE-12 monitoring quotas and budget accounting.

Every limit is operational, never a threat signal: exhausting a budget produces
an operational event, not a security alert and not a maliciousness inference.
All accounting is delegated to the injected store. If the store cannot supply
or update a counter ``reserve`` fails closed (``allowed=False``).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any

from .schedule import Clock, _aware


class QuotaKind(str, Enum):
    ACTIVE_ITEMS = "ACTIVE_ITEMS"
    SCHEDULED_DAY = "SCHEDULED_DAY"
    SCHEDULED_MONTH = "SCHEDULED_MONTH"
    CONCURRENCY = "CONCURRENCY"
    BROWSER_CAPACITY = "BROWSER_CAPACITY"
    NATIVE_COLLECTION = "NATIVE_COLLECTION"
    PROVIDER_REQUESTS = "PROVIDER_REQUESTS"
    ARTIFACT_BYTES = "ARTIFACT_BYTES"
    JOB_TIME_SECONDS = "JOB_TIME_SECONDS"
    RETRIES = "RETRIES"


GAUGE_KINDS = frozenset({
    QuotaKind.CONCURRENCY,
    QuotaKind.BROWSER_CAPACITY,
    QuotaKind.NATIVE_COLLECTION,
    QuotaKind.PROVIDER_REQUESTS,
})
OPERATIONAL_CATEGORY = "operational"


@dataclass(frozen=True)
class MonitoringQuotaLimits:
    """Qualitative operational ceilings; no scores, probabilities or weights."""

    active_items: int = 50
    scheduled_day: int = 100
    scheduled_month: int = 1000
    concurrency: int = 4
    browser_capacity: int = 2
    native_collection: int = 8
    provider_requests: int = 200
    artifact_bytes: int = 500_000_000
    job_time_seconds: int = 300
    retries: int = 3

    def limit_for(self, kind: QuotaKind) -> int:
        return {
            QuotaKind.ACTIVE_ITEMS: self.active_items,
            QuotaKind.SCHEDULED_DAY: self.scheduled_day,
            QuotaKind.SCHEDULED_MONTH: self.scheduled_month,
            QuotaKind.CONCURRENCY: self.concurrency,
            QuotaKind.BROWSER_CAPACITY: self.browser_capacity,
            QuotaKind.NATIVE_COLLECTION: self.native_collection,
            QuotaKind.PROVIDER_REQUESTS: self.provider_requests,
            QuotaKind.ARTIFACT_BYTES: self.artifact_bytes,
            QuotaKind.JOB_TIME_SECONDS: self.job_time_seconds,
            QuotaKind.RETRIES: self.retries,
        }[kind]


@dataclass(frozen=True)
class QuotaDecision:
    tenant_id: str
    kind: QuotaKind
    allowed: bool
    reason: str
    limit: int
    used: int
    remaining: int
    category: str = OPERATIONAL_CATEGORY

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "kind": self.kind.value,
            "allowed": self.allowed,
            "reason": self.reason,
            "limit": self.limit,
            "used": self.used,
            "remaining": self.remaining,
            "category": self.category,
        }


_BUCKETS: dict[QuotaKind, str] = {
    QuotaKind.ACTIVE_ITEMS: "total",
    QuotaKind.SCHEDULED_DAY: "day",
    QuotaKind.SCHEDULED_MONTH: "month",
    QuotaKind.CONCURRENCY: "total",
    QuotaKind.BROWSER_CAPACITY: "total",
    QuotaKind.NATIVE_COLLECTION: "total",
    QuotaKind.PROVIDER_REQUESTS: "day",
    QuotaKind.ARTIFACT_BYTES: "day",
    QuotaKind.JOB_TIME_SECONDS: "day",
    QuotaKind.RETRIES: "total",
}


class MonitoringQuotaManager:
    """Check-and-reserve operational budgets through an injected store."""

    def __init__(
        self,
        store: Any,
        limits: MonitoringQuotaLimits | None = None,
        clock: Clock | None = None,
    ) -> None:
        self.store = store
        self.limits = limits or MonitoringQuotaLimits()
        self.clock = clock or Clock()

    @staticmethod
    def _kind(kind: Any) -> QuotaKind:
        if isinstance(kind, QuotaKind):
            return kind
        try:
            return QuotaKind(str(kind).strip().upper())
        except ValueError as exc:
            raise ValueError(f"unknown quota kind: {kind!r}") from exc

    def _bucket(self, kind: QuotaKind, now: datetime) -> str:
        granularity = _BUCKETS[kind]
        if granularity == "day":
            return now.astimezone().strftime("%Y-%m-%d") if now.tzinfo else now.strftime("%Y-%m-%d")
        if granularity == "month":
            return now.astimezone().strftime("%Y-%m") if now.tzinfo else now.strftime("%Y-%m")
        return "total"

    def _key(self, tenant_id: str, kind: QuotaKind, now: datetime) -> str:
        return f"monitoring|{tenant_id}|{kind.value}|{self._bucket(kind, now)}"

    def check(
        self, tenant_id: str, kind: Any, *, now: datetime | None = None, amount: int = 1
    ) -> QuotaDecision:
        """Read-only availability check; also fails closed on store errors."""
        quota_kind = self._kind(kind)
        at = _aware(now) if now is not None else self.clock.now()
        limit = self.limits.limit_for(quota_kind)
        try:
            used = int(self.store.quota_value(self._key(tenant_id, quota_kind, at)) or 0)
        except Exception:
            return self._decision(tenant_id, quota_kind, False, "QUOTA_ACCOUNTING_UNAVAILABLE", limit, 0)
        allowed = used + amount <= limit
        return self._decision(
            tenant_id, quota_kind, allowed,
            "AVAILABLE" if allowed else "BUDGET_EXHAUSTED",
            limit, used,
        )

    def reserve(
        self, tenant_id: str, kind: Any, *, now: datetime | None = None, amount: int = 1
    ) -> QuotaDecision:
        """Atomically reserve ``amount`` units, failing closed on errors."""
        quota_kind = self._kind(kind)
        at = _aware(now) if now is not None else self.clock.now()
        limit = self.limits.limit_for(quota_kind)
        key = self._key(tenant_id, quota_kind, at)
        size = max(0, int(amount))
        try:
            current = int(self.store.quota_value(key) or 0)
            if current + size > limit:
                return self._decision(
                    tenant_id, quota_kind, False, "BUDGET_EXHAUSTED", limit, current
                )
            updated = int(self.store.quota_increment(key, size, at))
        except Exception:
            return self._decision(
                tenant_id, quota_kind, False, "QUOTA_ACCOUNTING_UNAVAILABLE", limit, 0
            )
        if updated > limit:
            # Lost an atomic race: give the units back and fail closed.
            try:
                self.store.quota_increment(key, -size, at)
            except Exception:
                pass
            return self._decision(
                tenant_id, quota_kind, False, "BUDGET_EXHAUSTED", limit, updated
            )
        return self._decision(
            tenant_id, quota_kind, True, "RESERVED", limit, updated
        )

    def release(
        self, tenant_id: str, kind: Any, *, now: datetime | None = None, amount: int = 1
    ) -> bool:
        """Release a gauge reservation. Returns ``False`` if accounting failed."""
        quota_kind = self._kind(kind)
        if quota_kind not in GAUGE_KINDS:
            return False
        at = _aware(now) if now is not None else self.clock.now()
        try:
            self.store.quota_increment(
                self._key(tenant_id, quota_kind, at), -max(0, int(amount)), at
            )
        except Exception:
            return False
        return True

    @staticmethod
    def _decision(
        tenant_id: str, kind: QuotaKind, allowed: bool, reason: str, limit: int, used: int
    ) -> QuotaDecision:
        return QuotaDecision(
            tenant_id=tenant_id,
            kind=kind,
            allowed=allowed,
            reason=reason,
            limit=limit,
            used=used,
            remaining=max(0, limit - used),
        )


__all__ = [
    "QuotaKind",
    "GAUGE_KINDS",
    "OPERATIONAL_CATEGORY",
    "MonitoringQuotaLimits",
    "QuotaDecision",
    "MonitoringQuotaManager",
]
