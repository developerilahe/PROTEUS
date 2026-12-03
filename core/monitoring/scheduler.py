"""DIE-12 job claiming, leasing and bounded retry scheduler.

Offline and deterministic. Every state change is delegated to the injected
``store`` so the engine itself performs no I/O. Claims carry a fencing token:
a stale worker's heartbeat, completion or failure is rejected after a lease
expires or a job is reclaimed. Retries are bounded, use exponential backoff
with deterministic jitter and stop at ``max_attempts`` or on cancellation.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Iterable, Mapping

from .schedule import Clock, _aware


class ClaimStrategy(str, Enum):
    FAIR = "FAIR"
    FIFO = "FIFO"
    CATCHUP = "CATCHUP"


@dataclass(frozen=True)
class RetryPolicy:
    base_delay_seconds: float = 2.0
    max_delay_seconds: float = 300.0
    max_attempts: int = 3
    jitter: bool = True

    def backoff(self, job_id: str, attempt: int) -> float:
        """Exponential delay with deterministic, job-scoped jitter.

        The jitter is derived from a hash of ``(job_id, attempt)`` instead of a
        random source so replaying the same inputs yields the same schedule.
        """
        step = max(0, int(attempt) - 1)
        base = min(float(self.max_delay_seconds), float(self.base_delay_seconds) * (2 ** step))
        if not self.jitter:
            return base
        digest = hashlib.sha256(f"{job_id}|{attempt}".encode("utf-8")).hexdigest()
        fraction = int(digest[:8], 16) / 0xFFFFFFFF  # [0, 1)
        return round(base * (1.0 + 0.25 * fraction), 6)


@dataclass(frozen=True)
class SchedulerConfig:
    lease_seconds: int = 60
    catchup_limit: int = 3
    max_claims_per_call: int = 8
    retry: RetryPolicy = RetryPolicy()


@dataclass(frozen=True)
class Job:
    """A unit of collection work derived from a due schedule occurrence."""

    job_id: str
    tenant_id: str
    item_id: str
    target: str
    schedule_id: str
    due_at: datetime
    policy_version: str
    interval: int = 3600
    attempt: int = 0
    not_before: datetime | None = None
    cancelled: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "due_at", _aware(self.due_at))
        object.__setattr__(self, "not_before", _aware(self.not_before) if self.not_before else None)
        object.__setattr__(self, "attempt", max(0, int(self.attempt)))
        object.__setattr__(self, "cancelled", bool(self.cancelled))

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "item_id": self.item_id,
            "target": self.target,
            "schedule_id": self.schedule_id,
            "due_at": self.due_at.isoformat(),
            "policy_version": self.policy_version,
            "interval": self.interval,
            "attempt": self.attempt,
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "cancelled": self.cancelled,
        }


@dataclass(frozen=True)
class JobClaim:
    """An exclusive, fenced lease on one job."""

    job_id: str
    tenant_id: str
    item_id: str
    target: str
    attempt: int
    fencing_token: str
    lease_until: datetime
    policy_version: str
    worker_id: str = ""


def _job(raw: Any) -> Job:
    if isinstance(raw, Job):
        return raw
    return Job(
        job_id=str(raw.get("job_id", "")),
        tenant_id=str(raw.get("tenant_id", "")),
        item_id=str(raw.get("item_id", "")),
        target=str(raw.get("target") or raw.get("entity") or raw.get("item_id") or ""),
        schedule_id=str(raw.get("schedule_id", "")),
        due_at=raw.get("due_at", _aware(None)),
        policy_version=str(raw.get("policy_version", "")),
        interval=int(raw.get("interval", 0) or 0),
        attempt=int(raw.get("attempt", 0) or 0),
        not_before=raw.get("not_before"),
        cancelled=bool(raw.get("cancelled", False)),
    )


def _claim(raw: Any) -> JobClaim:
    if isinstance(raw, JobClaim):
        return raw
    return JobClaim(
        job_id=str(raw.get("job_id", "")),
        tenant_id=str(raw.get("tenant_id", "")),
        item_id=str(raw.get("item_id", "")),
        target=str(raw.get("target", "")),
        attempt=int(raw.get("attempt", 0) or 0),
        fencing_token=str(raw.get("fencing_token", "")),
        lease_until=_aware(raw.get("lease_until")),
        policy_version=str(raw.get("policy_version", "")),
        worker_id=str(raw.get("worker_id", "")),
    )


def catchup_bound(overdue_seconds: float, interval: int, limit: int) -> int:
    """Bounded number of catch-up occurrences for an overdue job."""
    if interval <= 0 or overdue_seconds <= 0:
        return 0
    return max(0, min(max(1, int(limit)), int(overdue_seconds // interval)))


class JobClaimer:
    """Select, claim, renew and finish jobs using only the injected store."""

    def __init__(
        self,
        store: Any,
        clock: Clock | None = None,
        *,
        config: SchedulerConfig | None = None,
        worker_id: str = "monitoring-worker",
    ) -> None:
        self.store = store
        self.clock = clock or Clock()
        self.config = config or SchedulerConfig()
        self.worker_id = worker_id

    # -- selection ---------------------------------------------------------
    def _ready(self, now: datetime, strategy: ClaimStrategy) -> list[Job]:
        rows = self.store.list_ready_jobs(now) or ()
        jobs = [_job(row) for row in rows]
        eligible: list[Job] = []
        for job in jobs:
            if job.cancelled or self.is_cancelled(job.job_id):
                continue
            if job.attempt >= self.config.retry.max_attempts:
                continue
            if job.not_before is not None and job.not_before > now:
                continue
            if job.due_at > now:
                continue
            eligible.append(job)
        return self._order(eligible, strategy, now)

    def _order(self, jobs: Iterable[Job], strategy: ClaimStrategy, now: datetime) -> list[Job]:
        key = ClaimStrategy(str(strategy).split(".")[-1].upper())
        if key is ClaimStrategy.FIFO:
            return sorted(jobs, key=lambda j: (j.due_at, j.job_id))
        if key is ClaimStrategy.CATCHUP:
            return sorted(
                jobs,
                key=lambda j: (-max(0.0, (now - j.due_at).total_seconds()), j.due_at, j.job_id),
            )
        # FAIR: interleave tenants so one organization cannot monopolize a run.
        groups: dict[str, list[Job]] = {}
        for job in jobs:
            groups.setdefault(job.tenant_id, []).append(job)
        ordered: list[Job] = []
        tenants = sorted(groups, key=lambda t: (min(j.due_at for j in groups[t]), t))
        while any(groups[tenant] for tenant in tenants):
            for tenant in tenants:
                if groups[tenant]:
                    ordered.append(groups[tenant].pop(0))
        return ordered

    # -- claiming ----------------------------------------------------------
    def claim(self, strategy: ClaimStrategy = ClaimStrategy.FAIR, *, now: datetime | None = None) -> JobClaim | None:
        claims = self.claim_many(strategy, limit=1, now=now)
        return claims[0] if claims else None

    def claim_many(
        self, strategy: ClaimStrategy = ClaimStrategy.FAIR, *,
        limit: int | None = None, now: datetime | None = None,
    ) -> list[JobClaim]:
        now = _aware(now) if now is not None else self.clock.now()
        cap = min(self.config.max_claims_per_call, limit or self.config.max_claims_per_call)
        active_targets = set(self.store.active_targets() or ())
        local_targets: set[tuple[str, str]] = set()
        claims: list[JobClaim] = []
        for job in self._ready(now, strategy):
            if len(claims) >= cap:
                break
            job_key = (job.tenant_id, job.target)
            if job_key in active_targets or job_key in local_targets:
                continue  # no overlapping jobs for the same tenant+target
            lease_until = now + timedelta(seconds=self.config.lease_seconds)
            token = self.store.claim_job(
                job.job_id,
                worker_id=self.worker_id,
                lease_until=lease_until,
                now=now,
            )
            if not token:
                continue  # another worker won the race
            local_targets.add(job_key)
            claims.append(JobClaim(
                job_id=job.job_id,
                tenant_id=job.tenant_id,
                item_id=job.item_id,
                target=job.target,
                attempt=job.attempt,
                fencing_token=str(token),
                lease_until=_aware(lease_until),
                policy_version=job.policy_version,
                worker_id=self.worker_id,
            ))
        return claims

    # -- lifecycle ---------------------------------------------------------
    def heartbeat(self, claim: JobClaim, *, now: datetime | None = None) -> bool:
        at = _aware(now) if now is not None else self.clock.now()
        claim = _claim(claim)
        return bool(self.store.heartbeat_job(
            claim.job_id,
            fencing_token=claim.fencing_token,
            lease_until=at + timedelta(seconds=self.config.lease_seconds),
            now=at,
        ))

    def complete(self, claim: JobClaim, *, now: datetime | None = None) -> bool:
        at = _aware(now) if now is not None else self.clock.now()
        claim = _claim(claim)
        return bool(self.store.complete_job(
            claim.job_id, fencing_token=claim.fencing_token, now=at
        ))

    def fail(
        self, claim: JobClaim, error: str, *, now: datetime | None = None
    ) -> dict[str, Any]:
        """Apply bounded retry with deterministic exponential backoff."""
        at = _aware(now) if now is not None else self.clock.now()
        claim = _claim(claim)
        next_attempt = claim.attempt + 1
        cancelled = self.is_cancelled(claim.job_id)
        exhausted = next_attempt >= self.config.retry.max_attempts
        if cancelled or exhausted:
            store_result = self.store.fail_job(
                claim.job_id,
                fencing_token=claim.fencing_token,
                now=at,
                attempt=next_attempt,
                next_due_at=None,
                error=error,
            )
            return {
                "job_id": claim.job_id,
                "attempt": next_attempt,
                "requeued": False,
                "terminal": True,
                "reason": "CANCELLED" if cancelled else "MAX_ATTEMPTS_REACHED",
                "stored": bool(store_result),
            }
        delay = self.config.retry.backoff(claim.job_id, next_attempt)
        next_due_at = at + timedelta(seconds=delay)
        store_result = self.store.fail_job(
            claim.job_id,
            fencing_token=claim.fencing_token,
            now=at,
            attempt=next_attempt,
            next_due_at=next_due_at,
            error=error,
        )
        return {
            "job_id": claim.job_id,
            "attempt": next_attempt,
            "requeued": True,
            "terminal": False,
            "reason": "BACKOFF",
            "delay_seconds": delay,
            "next_due_at": next_due_at.isoformat(),
            "stored": bool(store_result),
        }

    def cancel(self, job_id: str) -> None:
        self.store.cancel_job(job_id)

    def is_cancelled(self, job_id: str) -> bool:
        checker = getattr(self.store, "is_cancelled", None)
        return bool(checker(job_id)) if callable(checker) else False

    def expire_leases(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        """Requeue jobs whose leases lapsed; old fencing tokens become invalid."""
        at = _aware(now) if now is not None else self.clock.now()
        rows = self.store.list_expired_leases(at) or ()
        expired: list[dict[str, Any]] = []
        for raw in rows:
            record = raw if isinstance(raw, Mapping) else dict(raw or {})
            job_id = str(record.get("job_id", ""))
            requeuer = getattr(self.store, "requeue_expired_job", None)
            if callable(requeuer):
                requeuer(
                    job_id,
                    fencing_token=str(record.get("fencing_token", "")),
                    now=at,
                    attempt=int(record.get("attempt", 0) or 0),
                )
            expired.append({
                "job_id": job_id,
                "tenant_id": str(record.get("tenant_id", "")),
                "attempt": int(record.get("attempt", 0) or 0),
                "reason": "LEASE_EXPIRED",
            })
        return expired


__all__ = [
    "ClaimStrategy",
    "RetryPolicy",
    "SchedulerConfig",
    "Job",
    "JobClaim",
    "JobClaimer",
    "catchup_bound",
]
