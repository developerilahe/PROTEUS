"""PostgreSQL-backed monitoring store adapter.

Wraps ``persistence.monitoring_store.MonitoringStore`` so the experimental
monitoring workflow reuses the existing PostgreSQL persistence, tenancy,
scheduling, quota, alert and notification-outbox architecture instead of a
separate SQLite store.

All calls are async and delegate to ``persistence.monitoring_store``, which owns
commit/rollback, transaction-local tenant context (RLS), fencing,
deduplication, and the transactional notification outbox
(``core.integrations.service.enqueue_monitoring``).

The only SQLite left in the monitoring path is the unrelated legacy
``core.experimental.inspection_controller.Controller`` reservation ledger, which
this workflow deliberately does not use: inspection eligibility is evaluated
directly from the approved scope with ``inspection_policy.eligibility``.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from persistence import monitoring_models as pg_models
from persistence.monitoring_store import MonitoringStore as PGMonitoringStore
from persistence.monitoring_store import canonical_json

DEFAULT_POLICY_VERSION = "die12-monitoring-alert-policy-v1"


class PostgresMonitoringStore:
    """Async facade over ``persistence.monitoring_store.MonitoringStore``."""

    def __init__(self, session_factory: Any, *, now_fn: Any = None):
        self._store = PGMonitoringStore(session_factory, now_fn=now_fn)
        self._session_factory = session_factory

    # -- now ----------------------------------------------------------------
    def now(self) -> datetime:
        return self._store.now()

    # -- watchlist ----------------------------------------------------------
    async def create_watchlist(
        self,
        tenant_id: str,
        watchlist_id: str,
        entity: str,
        interval_seconds: int,
        *,
        items: list[Any] | None = None,
        created_by_user_id: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        tenant = uuid.UUID(str(tenant_id))
        watchlist_uuid = uuid.UUID(str(watchlist_id))
        now = now or self.now()
        payload = {
            "watchlist_id": watchlist_uuid,
            "watchlist_key": watchlist_id,
            "name": f"monitoring:{entity}",
            "entity_type": "DOMAIN",
            "status": pg_models.ITEM_ACTIVE,
            "policy_version": DEFAULT_POLICY_VERSION,
            "metadata": {"entity": entity, "interval_seconds": interval_seconds},
            "restrictions": [],
        }
        if items is not None:
            payload["items"] = items
        if created_by_user_id is not None:
            payload["created_by_user_id"] = created_by_user_id
        return await self._store.create_watchlist(tenant_id=tenant, payload=payload, now=now)

    async def list_watchlist_items(
        self,
        tenant_id: str,
        *,
        watchlist_id: str | None = None,
        status: str | None = pg_models.ITEM_ACTIVE,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        return await self._store.list_watchlist_items(
            tenant_id=uuid.UUID(str(tenant_id)),
            watchlist_id=uuid.UUID(str(watchlist_id)) if watchlist_id else None,
            status=status,
            limit=limit,
        )

    async def update_watchlist_item_evidence(
        self,
        tenant_id: str,
        item_id: str,
        *,
        evidence_ref: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        return await self._store.update_watchlist_item_evidence(
            uuid.UUID(str(tenant_id)),
            uuid.UUID(str(item_id)),
            evidence_ref=evidence_ref,
            now=now or self.now(),
        )

    # -- investigation ------------------------------------------------------
    async def ensure_investigation(
        self,
        tenant_id: str,
        investigation_id: str,
        brand: str,
        *,
        created_by_user_id: str | None = None,
        now: datetime | None = None,
    ) -> None:
        """Create the durable ``scans`` row that owns evidence observations.

        ``evidence_observations.investigation_id`` is a foreign key to
        ``scans``. The monitoring investigation therefore reuses the existing
        investigation table instead of introducing a parallel store.
        """
        from sqlalchemy import text

        tenant = uuid.UUID(str(tenant_id))
        iid = uuid.UUID(str(investigation_id))
        moment = now or self.now()
        async with self._store._session() as session:
            try:
                await self._store._set_tenant(session, tenant)
                creator = created_by_user_id
                if creator is None:
                    creator = (await session.execute(
                        text("SELECT owner_user_id FROM organizations WHERE id=:org"),
                        {"org": str(tenant)},
                    )).scalar_one_or_none()
                if creator is None:
                    raise ValueError("investigation_creator_required")
                await session.execute(
                    text("SELECT set_config('app.current_user_id', :user, true)"),
                    {"user": str(creator)},
                )
                await session.execute(
                    text(
                        "INSERT INTO scans (id, organization_id, created_by_user_id, "
                        "brand, scan_pass, online_enrich, inspect_websites, status, "
                        "progress_pct, current_step) "
                        "VALUES (:id, :org, :user, :brand, 1, false, true, "
                        "'running', 0, 'monitoring') ON CONFLICT (id) DO NOTHING"
                    ),
                    {
                        "id": str(iid), "org": str(tenant), "user": str(creator),
                        "brand": str(brand)[:253],
                    },
                )
                await session.commit()
            except Exception:
                await self._store._rollback(session)
                raise

    # -- schedule -----------------------------------------------------------
    async def create_schedule(
        self,
        tenant_id: str,
        watchlist_id: str,
        schedule_id: str,
        cadence_seconds: int,
        next_run_at: datetime,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        return await self._store.create_schedule(
            tenant_id=uuid.UUID(str(tenant_id)),
            watchlist_id=uuid.UUID(str(watchlist_id)),
            schedule_id=uuid.UUID(str(schedule_id)),
            cadence_seconds=cadence_seconds,
            next_run_at=next_run_at,
            now=now or self.now(),
        )

    async def list_due_schedules(
        self, tenant_id: str, *, now: datetime | None = None, limit: int = 100,
    ) -> list[dict[str, Any]]:
        return await self._store.list_due_schedules(
            uuid.UUID(str(tenant_id)), now=now or self.now(), limit=limit,
        )

    async def advance_schedule(
        self, tenant_id: str, schedule_id: str, *, next_run_at: datetime,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        return await self._store.resume_schedule(
            uuid.UUID(str(tenant_id)),
            uuid.UUID(str(schedule_id)),
            next_run_at=next_run_at,
            now=now or self.now(),
        )

    async def pause_all_schedules(self, tenant_id: str, *, now: datetime | None = None) -> int:
        """Pause every active schedule for a tenant; used to stop acceptance jobs."""
        schedules = await self._store.list_due_schedules(
            uuid.UUID(str(tenant_id)), now=datetime.max.replace(tzinfo=timezone.utc),
            limit=500,
        )
        paused = 0
        for schedule in schedules:
            await self._store.pause_schedule(
                uuid.UUID(str(tenant_id)), schedule["schedule_id"],
                now=now or self.now(),
            )
            paused += 1
        return paused

    # -- materialize due schedules ------------------------------------------
    async def materialize_due(
        self,
        schedules: list[dict[str, Any]],
        now: datetime | None = None,
        *,
        authorization: Any = None,
    ) -> dict[str, Any]:
        return await self._store.materialize_due(
            schedules=schedules, now=now or self.now(), authorization=authorization
        )

    # -- job lifecycle ------------------------------------------------------
    async def claim_job(
        self,
        tenant_id: str,
        now: datetime | None = None,
        lease_seconds: int = 60,
        worker_id: str = "monitoring-worker",
    ) -> dict[str, Any] | None:
        return await self._store.claim_job(
            tenant_id=uuid.UUID(str(tenant_id)),
            now=now or self.now(),
            lease_seconds=lease_seconds,
            worker_id=worker_id,
        )

    async def heartbeat_job(
        self,
        job_id: str,
        generation: int,
        *,
        tenant_id: str,
        now: datetime | None = None,
        lease_seconds: int = 60,
        worker_id: str = "monitoring-worker",
    ) -> dict[str, Any] | None:
        return await self._store.heartbeat_job(
            job_id=uuid.UUID(str(job_id)), generation=generation,
            tenant_id=uuid.UUID(str(tenant_id)), now=now or self.now(),
            lease_seconds=lease_seconds, worker_id=worker_id,
        )

    async def complete_job(
        self,
        job_id: str,
        generation: int,
        *,
        tenant_id: str,
        now: datetime | None = None,
        result_ref: str | None = None,
    ) -> dict[str, Any] | None:
        return await self._store.complete_job(
            job_id=uuid.UUID(str(job_id)), generation=generation,
            tenant_id=uuid.UUID(str(tenant_id)), now=now or self.now(),
            result_ref=result_ref,
        )

    async def fail_job(
        self,
        job_id: str,
        generation: int,
        *,
        tenant_id: str,
        now: datetime | None = None,
        error_code: str | None = None,
    ) -> dict[str, Any] | None:
        return await self._store.fail_job(
            job_id=uuid.UUID(str(job_id)), generation=generation,
            tenant_id=uuid.UUID(str(tenant_id)), now=now or self.now(),
            error_code=error_code,
        )

    # -- quotas -------------------------------------------------------------
    async def reserve_quota(
        self,
        tenant_id: str,
        kind: str = "job_run",
        *,
        window_kind: str = pg_models.WINDOW_DAY,
        units: int = 1,
        job_id: str | None = None,
        now: datetime | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        return await self._store.reserve_quota(
            tenant_id=uuid.UUID(str(tenant_id)),
            window=window_kind,
            kind=kind,
            units=units,
            job_id=uuid.UUID(str(job_id)) if job_id else None,
            now=now or self.now(),
            limit=limit,
        )

    # -- alert conditions and occurrences -----------------------------------
    async def upsert_alert_condition(
        self,
        tenant_id: str,
        *,
        fingerprint: str,
        policy_version: str,
        rule: dict[str, Any],
        name: str,
        severity: str,
        status: str = "ACTIVE",
        watchlist_id: str | None = None,
        schedule_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        return await self._store.upsert_alert_condition(
            tenant_id=uuid.UUID(str(tenant_id)),
            fingerprint=fingerprint,
            policy_version=policy_version,
            rule=rule,
            name=name,
            severity=severity,
            status=status,
            watchlist_id=uuid.UUID(str(watchlist_id)) if watchlist_id else None,
            schedule_id=uuid.UUID(str(schedule_id)) if schedule_id else None,
            metadata=metadata,
            now=now or self.now(),
        )

    async def record_alert_occurrence(
        self,
        tenant_id: str,
        *,
        condition_id: str,
        entity: str,
        occurrence_key: str,
        occurrence_digest: str,
        severity: str,
        evidence_ref: str | None = None,
        observation_digest: str | None = None,
        job_id: str | None = None,
        watchlist_item_id: str | None = None,
        detail: dict[str, Any] | None = None,
        first_seen_at: datetime | None = None,
        last_seen_at: datetime | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        return await self._store.record_alert_occurrence(
            tenant_id=uuid.UUID(str(tenant_id)),
            condition_id=uuid.UUID(str(condition_id)),
            entity=entity,
            occurrence_key=occurrence_key,
            occurrence_digest=occurrence_digest,
            severity=severity,
            evidence_ref=evidence_ref,
            observation_digest=observation_digest,
            job_id=uuid.UUID(str(job_id)) if job_id else None,
            watchlist_item_id=uuid.UUID(str(watchlist_item_id)) if watchlist_item_id else None,
            detail=detail,
            first_seen_at=first_seen_at,
            last_seen_at=last_seen_at,
            now=now or self.now(),
        )

    async def list_alerts(
        self, tenant_id: str, *, status: str | None = None, limit: int = 100,
    ) -> list[dict[str, Any]]:
        return await self._store.list_alerts(
            uuid.UUID(str(tenant_id)), status=status, limit=limit,
        )

    async def audit(
        self,
        tenant_id: str,
        event_type: str,
        *,
        action: str = "RECORD",
        target_type: str | None = None,
        target_id: str | None = None,
        detail: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        return await self._store.audit(
            uuid.UUID(str(tenant_id)),
            event_type,
            action=action,
            target_type=target_type,
            target_id=target_id,
            detail=detail,
            now=now or self.now(),
        )

    # -- recovery -----------------------------------------------------------
    async def recover_expired(
        self,
        now: datetime | None = None,
        *,
        tenants: list[str] | None = None,
        authorization: Any = None,
    ) -> dict[str, Any]:
        return await self._store.recover_expired(
            now=now or self.now(), tenants=tenants, authorization=authorization,
        )


def canonical_condition(condition: dict[str, Any]) -> str:
    """Stable JSON for condition fingerprints."""
    return canonical_json(condition)


__all__ = ["DEFAULT_POLICY_VERSION", "PostgresMonitoringStore", "canonical_condition"]
