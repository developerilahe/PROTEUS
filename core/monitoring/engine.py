"""DIE-12 monitoring engine: due runs, execution, recovery and alerts.

Offline and deterministic. The engine performs no I/O of its own: every read or
write goes through the injected ``store`` (including collection, which is a
store callback). Automatic external monitoring execution is disabled until an
explicit :class:`ActivationContext` is supplied via :meth:`activate`.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping

from .alerts import AlertLifecycle, AlertOccurrence
from .policy import AlertPolicy
from .quotas import OPERATIONAL_CATEGORY, MonitoringQuotaManager, QuotaKind
from .schedule import Clock, FixedClock, _aware, materialize
from .scheduler import (
    ClaimStrategy,
    Job,
    JobClaim,
    JobClaimer,
    SchedulerConfig,
)
from .watchlist import (
    AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT,
    AuthorizationState,
    Lifecycle,
    POLICY_VERSION,
    WatchlistItem,
)


@dataclass(frozen=True)
class ActivationContext:
    """Explicit, caller-supplied permission to run automatic collection."""

    token: str
    scopes: tuple[str, ...] = ()
    tenant_ids: tuple[str, ...] = ()
    issued_at: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "scopes", tuple(self.scopes or ()))
        object.__setattr__(self, "tenant_ids", tuple(self.tenant_ids or ()))

    def allows(self, item: WatchlistItem) -> bool:
        if not self.token:
            return False
        scopes = {str(scope).upper() for scope in self.scopes}
        return (
            "MONITORING:EXECUTE" in scopes
            or item.item_id.upper() in scopes
            or item.tenant_id in self.tenant_ids
            or item.tenant_id.upper() in scopes
        )


class MonitoringEngine:
    """Coordinate due schedules, fenced jobs, quotas and alert lifecycle.

    Required store surface (all methods optional-safe where noted):
    ``list_schedules(now)``, ``get_watchlist_item(tenant, item)``,
    ``create_job(job) -> bool``, ``collect(job) -> mapping``,
    ``save_observations(tenant, item, payload, now)``,
    ``record_operational_event(event)``, plus the job methods consumed by
    :class:`~core.monitoring.scheduler.JobClaimer` and the alert-state methods
    consumed by :class:`~core.monitoring.alerts.AlertLifecycle`.
    """

    def __init__(
        self,
        store: Any,
        quotas: MonitoringQuotaManager,
        policy: AlertPolicy,
        clock: Clock,
    ) -> None:
        self.store = store
        self.quotas = quotas
        self.policy = policy
        self.clock = clock
        self.config = SchedulerConfig()
        self.claimer = JobClaimer(store, clock, config=self.config)
        self.alerts = AlertLifecycle(store, clock)
        self.lifecycle = self.alerts
        self._activation: ActivationContext | None = None

    # -- activation --------------------------------------------------------
    def activate(self, context: ActivationContext | Mapping[str, Any]) -> ActivationContext:
        ctx = (
            context if isinstance(context, ActivationContext)
            else ActivationContext(
                token=str(context.get("token", "")),
                scopes=tuple(context.get("scopes") or ()),
                tenant_ids=tuple(context.get("tenant_ids") or ()),
                issued_at=str(context.get("issued_at", "")),
            )
        )
        if not ctx.token:
            raise ValueError("explicit activation token is required")
        self._activation = ctx
        return ctx

    def deactivate(self) -> None:
        self._activation = None

    @property
    def active(self) -> bool:
        return self._activation is not None and bool(self._activation.token)

    # -- due runs ----------------------------------------------------------
    def run_due(self, now: datetime | None = None) -> dict[str, Any]:
        """Materialize due occurrences and execute eligible jobs.

        With no activation context this is a no-op that only counts suppressed
        occurrences; no collection, provider request or external I/O occurs.
        """
        at = _aware(now) if now is not None else self.clock.now()
        schedules = self.store.list_schedules(at) or ()
        occurrences = materialize(
            schedules, at, self.clock, catchup_limit=self.config.catchup_limit
        )
        result: dict[str, Any] = {
            "enabled": self.active,
            "now": at.isoformat(),
            "occurrences": [item.to_dict() for item in occurrences],
            "created_jobs": [],
            "suppressed": 0,
            "budget_denied": 0,
            "executions": [],
        }
        if not self.active:
            result["suppressed"] = len(occurrences)
            self._event("AUTOMATIC_EXECUTION_DISABLED", "", "", result["suppressed"])
            return result

        for occurrence in occurrences:
            item = self._item(occurrence.tenant_id, occurrence.item_id)
            if item is None or not self._eligible(item):
                result["suppressed"] += 1
                continue
            decision = self.quotas.reserve(
                item.tenant_id, QuotaKind.SCHEDULED_DAY, now=at
            )
            if not decision.allowed:
                result["budget_denied"] += 1
                self._event(
                    "BUDGET_EXHAUSTED", item.tenant_id, item.entity, 1,
                    reason=decision.reason,
                )
                continue
            job = Job(
                job_id=self._job_id(occurrence.schedule_id, occurrence.tenant_id,
                                    occurrence.item_id, occurrence.due_at.isoformat()),
                tenant_id=occurrence.tenant_id,
                item_id=occurrence.item_id,
                target=item.entity,
                schedule_id=occurrence.schedule_id,
                due_at=occurrence.due_at,
                policy_version=occurrence.policy_version,
                interval=occurrence.interval,
            )
            if not self.store.create_job(job):
                result["suppressed"] += 1  # duplicate or overlapping target
                continue
            result["created_jobs"].append(job.job_id)

        claims = self.claimer.claim_many(ClaimStrategy.FAIR, now=at)
        for claim in claims:
            result["executions"].append(self.execute_job(claim, now=at))
        return result

    # -- execution ---------------------------------------------------------
    @staticmethod
    def _job_id(schedule_id: str, tenant_id: str, item_id: str, due_at: str) -> str:
        raw = f"{schedule_id}|{tenant_id}|{item_id}|{due_at}"
        return "mj-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def _item(self, tenant_id: str, item_id: str) -> WatchlistItem | None:
        raw = self.store.get_watchlist_item(tenant_id, item_id)
        if raw is None:
            return None
        return raw if isinstance(raw, WatchlistItem) else WatchlistItem.from_mapping(raw)

    def _eligible(self, item: WatchlistItem) -> bool:
        return (
            item.lifecycle is Lifecycle.ACTIVE
            and item.authorization_state is AuthorizationState.AUTHORIZED
            and self._activation is not None
            and self._activation.allows(item)
        )

    def _claim(self, job: Job | JobClaim | Mapping[str, Any], now: datetime) -> JobClaim | None:
        if isinstance(job, JobClaim):
            return job
        target = job
        if isinstance(target, Mapping):
            target = Job(
                job_id=str(target.get("job_id", "")),
                tenant_id=str(target.get("tenant_id", "")),
                item_id=str(target.get("item_id", "")),
                target=str(target.get("target") or target.get("entity") or target.get("item_id") or ""),
                schedule_id=str(target.get("schedule_id", "")),
                due_at=target.get("due_at", now),
                policy_version=str(target.get("policy_version", POLICY_VERSION)),
                interval=int(target.get("interval", 0) or 0),
            )
        token = self.store.claim_job(
            target.job_id,
            worker_id=self.claimer.worker_id,
            lease_until=now + timedelta(seconds=self.config.lease_seconds),
            now=now,
        )
        if not token:
            return None
        return JobClaim(
            job_id=target.job_id,
            tenant_id=target.tenant_id,
            item_id=target.item_id,
            target=target.target,
            attempt=target.attempt,
            fencing_token=str(token),
            lease_until=now + timedelta(seconds=self.config.lease_seconds),
            policy_version=target.policy_version,
            worker_id=self.claimer.worker_id,
        )

    def execute_job(
        self, job: Job | JobClaim | Mapping[str, Any], *, now: datetime | None = None
    ) -> dict[str, Any]:
        """Run one fenced job. Collection is delegated to ``store.collect``."""
        at = _aware(now) if now is not None else self.clock.now()
        claim = self._claim(job, at)
        if claim is None:
            return {"job_id": str(getattr(job, "job_id", "")), "status": "NOT_CLAIMED"}
        item = self._item(claim.tenant_id, claim.item_id)
        if item is None or not self._eligible(item):
            self.claimer.fail(claim, "NOT_ELIGIBLE", now=at)
            return {"job_id": claim.job_id, "status": "NOT_ELIGIBLE"}

        reserved: list[QuotaKind] = []
        plan = [QuotaKind.CONCURRENCY]
        options = item.collection_options
        if options.get("browser"):
            plan.append(QuotaKind.BROWSER_CAPACITY)
        if options.get("native"):
            plan.append(QuotaKind.NATIVE_COLLECTION)
        if options.get("provider"):
            plan.append(QuotaKind.PROVIDER_REQUESTS)
        for kind in plan:
            decision = self.quotas.reserve(item.tenant_id, kind, now=at)
            if not decision.allowed:
                for done in reversed(reserved):
                    self.quotas.release(item.tenant_id, done, now=at)
                self._event(
                    "BUDGET_EXHAUSTED", item.tenant_id, item.entity, 1,
                    reason=decision.reason,
                )
                self.claimer.fail(claim, "BUDGET_EXHAUSTED", now=at)
                return {
                    "job_id": claim.job_id,
                    "status": "BUDGET_DENIED",
                    "kind": kind.value,
                    "reason": decision.reason,
                    "category": OPERATIONAL_CATEGORY,
                }
            reserved.append(kind)

        if not self.claimer.heartbeat(claim, now=at):
            for done in reversed(reserved):
                self.quotas.release(item.tenant_id, done, now=at)
            return {"job_id": claim.job_id, "status": "FENCED"}

        try:
            payload = self.store.collect(claim)
        except Exception as exc:  # operational failure, never a threat alert
            for done in reversed(reserved):
                self.quotas.release(item.tenant_id, done, now=at)
            self._event("JOB_FAILURE", item.tenant_id, item.entity, 1, reason=str(exc))
            outcome = self.claimer.fail(claim, f"JOB_FAILURE: {exc}", now=at)
            return {"job_id": claim.job_id, "status": "FAILED", "retry": outcome}

        if not isinstance(payload, Mapping):
            payload = {}
        context = dict(payload.get("context") or {})
        context.setdefault("tenant_id", item.tenant_id)
        context.setdefault("entity", item.entity)
        context.setdefault("entity_scope", item.scope)
        context.setdefault("observed_at", at.isoformat())
        context.setdefault("policy_version", claim.policy_version or item.policy_version)

        occurrences = self.evaluate_alerts(
            payload.get("previous") or (),
            payload.get("current") or (),
            context=context,
        )
        saver = getattr(self.store, "save_observations", None)
        if callable(saver):
            saver(item.tenant_id, item.item_id, dict(payload), at)
        completed = self.claimer.complete(claim, now=at)
        for done in reversed(reserved):
            self.quotas.release(item.tenant_id, done, now=at)
        return {
            "job_id": claim.job_id,
            "status": "COMPLETED" if completed else "FENCED",
            "occurrences": [occurrence.to_dict() for occurrence in occurrences],
            "category": OPERATIONAL_CATEGORY,
        }

    # -- recovery ----------------------------------------------------------
    def recover(self, now: datetime | None = None) -> dict[str, Any]:
        """Expire stale leases and surface overdue work as operational events."""
        at = _aware(now) if now is not None else self.clock.now()
        expired = self.claimer.expire_leases(now=at)
        for record in expired:
            self._event(
                "OVERDUE", record["tenant_id"], "", 1,
                reason=f"lease expired for {record['job_id']}",
            )
        lister = getattr(self.store, "list_overdue_jobs", None)
        overdue = lister(at) if callable(lister) else ()
        for record in overdue or ():
            self._event(
                "OVERDUE", str(record.get("tenant_id", "")), "", 1,
                reason=f"overdue job {record.get('job_id', '')}",
            )
        return {"expired_leases": expired, "overdue": list(overdue or ())}

    # -- alerts ------------------------------------------------------------
    def evaluate_alerts(
        self,
        previous_observations: Iterable[Mapping[str, Any]],
        current_observations: Iterable[Mapping[str, Any]],
        *,
        context: Mapping[str, Any] | None = None,
    ) -> list[AlertOccurrence]:
        """Evaluate the policy and record every candidate via the lifecycle."""
        ctx = context or {}
        candidates = self.policy.evaluate(
            previous_observations, current_observations, context=ctx
        )
        occurrences: list[AlertOccurrence] = []
        for candidate in candidates:
            occurrences.append(self.alerts.record(candidate, context=ctx))
        return occurrences

    # -- operational events ------------------------------------------------
    def _event(
        self, event_type: str, tenant_id: str, entity: str, count: int,
        *, reason: str = "",
    ) -> None:
        recorder = getattr(self.store, "record_operational_event", None)
        if not callable(recorder):
            return
        recorder({
            "event_type": event_type,
            "tenant_id": tenant_id,
            "entity": entity,
            "count": count,
            "reason": reason,
            "category": OPERATIONAL_CATEGORY,
            "policy_version": POLICY_VERSION,
        })


__all__ = [
    "ActivationContext",
    "MonitoringEngine",
    "AUTOMATIC_EXECUTION_ENABLED_BY_DEFAULT",
    "ClaimStrategy",
    "QuotaKind",
    "FixedClock",
]
