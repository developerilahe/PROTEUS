"""Deterministic monitoring schedule materialization (DIE-12).

A schedule is a caller-visible recurrence request. ``materialize`` expands due
occurrences from an injected clock; it performs no I/O, no collection and no
scoring. Catch-up is bounded so a long outage produces a small, explicit set of
occurrences rather than an unbounded backlog.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

from .watchlist import POLICY_VERSION

DEFAULT_CATCHUP_LIMIT = 3


class Clock:
    """Minimal injectable clock. Override ``now`` for deterministic tests."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class FixedClock(Clock):
    """A clock that always returns one UTC instant."""

    def __init__(self, at: datetime) -> None:
        self._at = _aware(at)

    def now(self) -> datetime:
        return self._at

    def advance(self, seconds: float) -> None:
        self._at = self._at + timedelta(seconds=seconds)


def _aware(value: datetime | str | None) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            parsed = datetime.now(timezone.utc)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def _seconds(value: Any) -> int:
    if isinstance(value, timedelta):
        return int(value.total_seconds())
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


@dataclass(frozen=True)
class MonitoringSchedule:
    """One recurrence for one watchlist item."""

    schedule_id: str
    tenant_id: str
    item_id: str
    interval: int
    next_due_at: datetime
    enabled: bool = True
    policy_version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "schedule_id", str(self.schedule_id or "").strip())
        object.__setattr__(self, "tenant_id", str(self.tenant_id or "").strip())
        object.__setattr__(self, "item_id", str(self.item_id or "").strip())
        object.__setattr__(self, "interval", _seconds(self.interval))
        object.__setattr__(self, "next_due_at", _aware(self.next_due_at))
        object.__setattr__(self, "enabled", bool(self.enabled))
        object.__setattr__(self, "policy_version", str(self.policy_version or POLICY_VERSION))

    @property
    def delta(self) -> timedelta:
        return timedelta(seconds=self.interval)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schedule_id": self.schedule_id,
            "tenant_id": self.tenant_id,
            "item_id": self.item_id,
            "interval": self.interval,
            "next_due_at": self.next_due_at.isoformat(),
            "enabled": self.enabled,
            "policy_version": self.policy_version,
        }

    @classmethod
    def from_mapping(cls, raw: Any) -> MonitoringSchedule:
        if isinstance(raw, MonitoringSchedule):
            return raw
        return cls(
            schedule_id=raw.get("schedule_id", ""),
            tenant_id=raw.get("tenant_id", ""),
            item_id=raw.get("item_id", ""),
            interval=raw.get("interval", 0),
            next_due_at=raw.get("next_due_at", _aware(None)),
            enabled=raw.get("enabled", True),
            policy_version=raw.get("policy_version", POLICY_VERSION),
        )


@dataclass(frozen=True)
class ScheduleOccurrence:
    """A single bounded due occurrence materialized from a schedule."""

    schedule_id: str
    tenant_id: str
    item_id: str
    due_at: datetime
    policy_version: str
    interval: int
    catchup_index: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schedule_id": self.schedule_id,
            "tenant_id": self.tenant_id,
            "item_id": self.item_id,
            "due_at": self.due_at.isoformat(),
            "policy_version": self.policy_version,
            "interval": self.interval,
            "catchup_index": self.catchup_index,
        }


def is_due(schedule: MonitoringSchedule, now: datetime) -> bool:
    return (
        schedule.enabled
        and schedule.interval > 0
        and schedule.next_due_at <= _aware(now)
    )


def materialize(
    schedules: Iterable[MonitoringSchedule],
    now: datetime | None,
    clock: Clock,
    *,
    catchup_limit: int = DEFAULT_CATCHUP_LIMIT,
) -> list[ScheduleOccurrence]:
    """Return the bounded set of occurrences due at or before ``now``.

    ``now`` is normally supplied by the caller; when omitted it is read from
    ``clock.now()``. Disabled schedules, non-positive intervals and invalid
    rows produce no occurrences. At most ``catchup_limit`` occurrences per
    schedule are emitted, oldest first, so the result is deterministic.
    """
    reference = _aware(now) if now is not None else clock.now()
    limit = max(1, int(catchup_limit))
    occurrences: list[ScheduleOccurrence] = []
    for raw in schedules or ():
        schedule = MonitoringSchedule.from_mapping(raw)
        if not is_due(schedule, reference):
            continue
        for index in range(limit):
            due_at = schedule.next_due_at + timedelta(seconds=schedule.interval * index)
            if due_at > reference:
                break
            occurrences.append(ScheduleOccurrence(
                schedule_id=schedule.schedule_id,
                tenant_id=schedule.tenant_id,
                item_id=schedule.item_id,
                due_at=due_at,
                policy_version=schedule.policy_version,
                interval=schedule.interval,
                catchup_index=index,
            ))
    occurrences.sort(key=lambda o: (o.due_at, o.schedule_id, o.catchup_index))
    return occurrences


__all__ = [
    "Clock",
    "FixedClock",
    "MonitoringSchedule",
    "ScheduleOccurrence",
    "DEFAULT_CATCHUP_LIMIT",
    "is_due",
    "materialize",
]
