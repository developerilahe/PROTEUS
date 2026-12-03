"""PostgreSQL-backed monitoring scheduler driver.

This is the scheduler-triggered execution layer for PEEP-04R-A. It uses the
existing DIE-12 PostgreSQL persistence for watchlists, schedules, fenced jobs,
quotas, alert conditions/occurrences and the transactional notification outbox.
The collection work itself is delegated to ``MonitoringWorkflow``.

A cycle is:

1. Candidate discovery -> canonical deduplication -> infrastructure
   verification -> inspection eligibility -> watchlist/schedule registration
2. Due schedule materialization (PostgreSQL ``materialize_due``)
3. Fenced job claim (PostgreSQL ``claim_job``)
4. Quota reservation (PostgreSQL ``reserve_quota``)
5. Workflow collection (screenshot + HTML, URL/HTML/OCR/CLIP, evidence,
   durable observation)
6. Escalation classification and, only for a material transition, an alert
   occurrence + transactional outbox event
7. Fenced completion/failure and schedule advancement

Repeated execution of the same material transition uses a content-derived
occurrence key, so retries upsert the same occurrence and the outbox delivery
is idempotent. Unchanged and insignificant changes update the investigation but
never emit an alert notification.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping

from core.experimental.inspection_transport import resolve_public
from core.experimental.monitoring_workflow import canonical_entity
from core.monitoring.watchlist import POLICY_VERSION

SCHEDULER_ROLE = "die12_scheduler"


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


def verify_infrastructure(entity: str, resolver=None) -> dict[str, Any]:
    """Resolve the entity to public addresses; never infer safety from DNS."""
    try:
        addresses = resolve_public(entity, resolver) if resolver is not None else resolve_public(entity)
    except Exception as exc:  # noqa: BLE001 - explicit unverified outcome
        return {
            "verified": False,
            "public_addresses": [],
            "resolved_at": datetime.now(timezone.utc).isoformat(),
            "reason": type(exc).__name__,
        }
    return {
        "verified": bool(addresses),
        "public_addresses": list(addresses),
        "resolved_at": datetime.now(timezone.utc).isoformat(),
        "reason": "verified" if addresses else "no_public_address",
    }


class MonitoringScheduler:
    """Candidate discovery and scheduler-triggered execution over PostgreSQL."""

    def __init__(
        self,
        store: Any,
        workflow: Any,
        tenant_ids: Iterable[str],
        *,
        verifier: Callable[[str], Mapping[str, Any]] | None = None,
        scope: Mapping[str, Mapping[str, Any]] | None = None,
        quota_limit: int | None = None,
        interval_seconds: int = 3600,
        worker_id: str = "monitoring-worker",
    ) -> None:
        self.store = store
        self.workflow = workflow
        self.tenant_ids = [str(item) for item in tenant_ids]
        self.verifier = verifier or (lambda entity: verify_infrastructure(entity))
        self.scope = dict(scope or {})
        self.quota_limit = quota_limit
        self.interval_seconds = int(interval_seconds)
        self.worker_id = worker_id
        self.active = False
        self.cycles: list[dict[str, Any]] = []
        self._discovered: dict[str, set[str]] = {tenant: set() for tenant in self.tenant_ids}

    # -- discovery ---------------------------------------------------------
    def discover(self, tenant_id: str, candidates: Iterable[Any]) -> dict[str, Any]:
        """Canonicalize, deduplicate, verify and scope-filter candidates.

        Discovery is deliberately separate from the existing watchlist: the
        caller supplies a discovery result (live/replay/controlled fixture) and
        this method decides what becomes eligible monitoring work.
        """
        tenant = str(tenant_id)
        seen: set[str] = set()
        accepted: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        for raw in candidates:
            value = raw.get("canonical_hostname") if isinstance(raw, Mapping) else raw
            try:
                entity = canonical_entity(str(value))
            except ValueError:
                rejected.append({"candidate": str(value), "reason": "INVALID_HOSTNAME"})
                continue
            if entity in seen:
                rejected.append({"candidate": entity, "reason": "DUPLICATE_CANDIDATE"})
                continue
            seen.add(entity)
            if self.scope and entity not in self.scope:
                rejected.append({"candidate": entity, "reason": "OUTSIDE_APPROVED_SCOPE"})
                continue
            verification = dict(self.verifier(entity))
            if not verification.get("verified"):
                rejected.append({"candidate": entity, "reason": "INFRASTRUCTURE_UNVERIFIED"})
                continue
            accepted.append({
                "canonical_hostname": entity,
                "verification": verification,
            })
        return {"tenant_id": tenant, "accepted": accepted, "rejected": rejected}

    async def register(
        self,
        tenant_id: str,
        candidates: Iterable[Any],
        *,
        created_by_user_id: str | None = None,
        now: datetime | None = None,
        interval_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Discover candidates and create one watchlist+schedule per entity."""
        tenant = str(tenant_id)
        moment = now or self.store.now()
        cadence = int(interval_seconds or self.interval_seconds)
        discovery = self.discover(tenant, candidates)
        registered: list[dict[str, Any]] = []
        for candidate in discovery["accepted"]:
            entity = candidate["canonical_hostname"]
            if entity in self._discovered[tenant]:
                discovery["rejected"].append({"candidate": entity, "reason": "ALREADY_REGISTERED"})
                continue
            watchlist_id = str(uuid.uuid4())
            schedule_id = str(uuid.uuid4())
            await self.store.create_watchlist(
                tenant,
                watchlist_id,
                entity,
                cadence,
                items=[{
                    "entity": entity,
                    "entity_type": "DOMAIN",
                    "metadata": {
                        "discovered": True,
                        "interval_seconds": cadence,
                        "created_by_user_id": str(created_by_user_id or ""),
                    },
                }],
                created_by_user_id=created_by_user_id,
                now=moment,
            )
            await self.store.create_schedule(
                tenant,
                watchlist_id,
                schedule_id,
                cadence,
                moment,
                now=moment,
            )
            self._discovered[tenant].add(entity)
            registered.append({
                "entity": entity,
                "watchlist_id": watchlist_id,
                "schedule_id": schedule_id,
                "verification": candidate["verification"],
            })
        return {
            "tenant_id": tenant,
            "registered": registered,
            "rejected": discovery["rejected"],
            "accepted_count": len(registered),
        }

    # -- cycles ------------------------------------------------------------
    async def run_cycle(self, *, now: datetime | None = None) -> dict[str, Any]:
        moment = now or self.store.now()
        self.active = True
        record: dict[str, Any] = {
            "executed_at": moment.isoformat(),
            "tenants": {},
            "executions": [],
            "notifications": 0,
            "material": 0,
            "unchanged": 0,
            "insignificant": 0,
        }
        for tenant in self.tenant_ids:
            authorization = {"role": SCHEDULER_ROLE, "tenants": [tenant]}
            due = await self.store.list_due_schedules(tenant, now=moment)
            materialized = await self.store.materialize_due(
                schedules=[{
                    "tenant_id": tenant,
                    "schedule_id": item["schedule_id"],
                    "watchlist_id": item["watchlist_id"],
                    "next_run_at": item["next_run_at"],
                } for item in due],
                now=moment,
                authorization=authorization,
            ) if due else {"inserted": 0, "skipped": 0, "jobs": []}
            tenant_record = {
                "due_schedules": len(due),
                "materialized": materialized,
                "executions": [],
            }
            for _ in range(max(1, len(due) * 2)):
                claim = await self.store.claim_job(
                    tenant, now=moment, lease_seconds=300, worker_id=self.worker_id,
                )
                if claim is None:
                    break
                execution = await self._execute_claim(tenant, claim, moment, authorization)
                tenant_record["executions"].append(execution)
                record["executions"].append(execution)
                if execution.get("escalation") in {"INITIAL", "MATERIAL_ESCALATION", "DE_ESCALATION"}:
                    record["material"] += 1
                elif execution.get("escalation") == "UNCHANGED":
                    record["unchanged"] += 1
                elif execution.get("escalation") == "INSIGNIFICANT_CHANGE":
                    record["insignificant"] += 1
                if execution.get("notification_enqueued"):
                    record["notifications"] += 1
            record["tenants"][tenant] = tenant_record
        self.cycles.append(record)
        return record

    async def _execute_claim(
        self, tenant: str, claim: Mapping[str, Any], moment: datetime,
        authorization: Mapping[str, Any],
    ) -> dict[str, Any]:
        job_id = str(claim["job_id"])
        generation = int(claim["generation"])
        schedule_id = str(claim.get("schedule_id") or "")
        watchlist_id = str(claim.get("watchlist_id") or "")
        items = await self.store.list_watchlist_items(
            tenant, watchlist_id=watchlist_id, limit=10,
        ) if watchlist_id else []
        if not items:
            await self.store.fail_job(
                job_id, generation, tenant_id=tenant, now=moment,
                error_code="NO_WATCHLIST_ITEM",
            )
            return {
                "job_id": job_id, "status": "FAILED", "reason": "NO_WATCHLIST_ITEM",
                "escalation": None,
            }
        item = items[0]
        target = str(item["entity"])
        execution: dict[str, Any] = {
            "tenant_id": tenant,
            "job_id": job_id,
            "generation": generation,
            "schedule_id": schedule_id,
            "watchlist_id": watchlist_id,
            "item_id": str(item["item_id"]),
            "entity": target,
            "status": "CLAIMED",
            "escalation": None,
            "notification_enqueued": False,
        }

        await self.store.heartbeat_job(
            job_id, generation, tenant_id=tenant, now=moment,
            lease_seconds=300, worker_id=self.worker_id,
        )

        quota = await self.store.reserve_quota(
            tenant, kind="job_run", window_kind="day", units=1,
            job_id=job_id, now=moment, limit=self.quota_limit,
        )
        if not quota.get("allowed"):
            await self.store.fail_job(
                job_id, generation, tenant_id=tenant, now=moment,
                error_code="BUDGET_EXHAUSTED",
            )
            execution.update({"status": "BUDGET_DENIED", "reason": quota.get("reason_code")})
            return execution
        execution["quota"] = quota

        item_metadata = dict(item.get("metadata") or {})
        try:
            payload = await self.workflow.collect({
                "tenant_id": tenant,
                "item_id": str(item["item_id"]),
                "target": target,
                "job_id": job_id,
                "generation": generation,
                "schedule_id": schedule_id,
                "watchlist_id": watchlist_id,
                "created_by_user_id": item_metadata.get("created_by_user_id") or None,
                "policy_version": item.get("policy_version") or POLICY_VERSION,
            })
        except Exception as exc:  # noqa: BLE001 - operational failure, never a threat alert
            await self.store.fail_job(
                job_id, generation, tenant_id=tenant, now=moment,
                error_code="WORKFLOW_FAILURE",
            )
            execution.update({
                "status": "FAILED",
                "reason": "WORKFLOW_FAILURE",
                "error": str(exc)[:200],
            })
            return execution
        context = dict(payload.get("context") or {})
        execution["context"] = context
        skip = context.get("skip_reason")
        if skip:
            if skip in {"OUTSIDE_APPROVED_SCOPE", "INVALID_HOSTNAME"}:
                await self.store.complete_job(
                    job_id, generation, tenant_id=tenant, now=moment,
                    result_ref=f"skipped:{skip}",
                )
                execution.update({"status": "COMPLETED", "reason": skip})
                await self.store.advance_schedule(
                    tenant, schedule_id,
                    next_run_at=moment + timedelta(seconds=self.interval_seconds),
                    now=moment,
                )
            else:
                await self.store.fail_job(
                    job_id, generation, tenant_id=tenant, now=moment,
                    error_code=skip,
                )
                execution.update({"status": "FAILED", "reason": skip})
        else:
            escalation = str(context.get("escalation") or "UNCHANGED")
            execution["escalation"] = escalation
            execution.update({
                "classification": context.get("classification"),
                "severity": context.get("severity"),
                "score": context.get("score"),
                "investigation_id": context.get("investigation_id"),
                "evidence_id": context.get("evidence_id"),
                "ocr_status": context.get("ocr_status"),
                "clip_status": context.get("clip_status"),
                "screenshot_stored": context.get("screenshot_stored"),
                "screenshot_sha256": context.get("screenshot_sha256"),
            })
            if escalation in {"INITIAL", "MATERIAL_ESCALATION", "DE_ESCALATION"}:
                occurrence = await self._record_escalation(
                    tenant, item, context, escalation, moment,
                )
                execution["occurrence_id"] = occurrence["occurrence_id"]
                execution["notification_enqueued"] = True
            await self.store.complete_job(
                job_id, generation, tenant_id=tenant, now=moment,
                result_ref=context.get("evidence_id") or context.get("investigation_id"),
            )
            execution["status"] = "COMPLETED"
            await self.store.advance_schedule(
                tenant, schedule_id,
                next_run_at=moment + timedelta(seconds=self.interval_seconds),
                now=moment,
            )
        return execution

    async def _record_escalation(
        self, tenant: str, item: Mapping[str, Any], context: Mapping[str, Any],
        escalation: str, moment: datetime,
    ) -> dict[str, Any]:
        entity = str(context.get("entity") or item["entity"])
        severity = str(context.get("severity") or "WARNING")
        classification = str(context.get("classification") or "ABSTAIN")
        content_fingerprint = str(context.get("content_fingerprint") or "")
        policy_version = str(item.get("policy_version") or POLICY_VERSION)
        condition_fingerprint = _digest(
            tenant, entity, "monitoring.classification", policy_version,
        )
        condition = await self.store.upsert_alert_condition(
            tenant,
            fingerprint=condition_fingerprint,
            policy_version=policy_version,
            rule={
                "event_type": "monitoring.classification",
                "policy": policy_version,
                "rule": "monitoring.security_classification",
            },
            name=f"monitoring:{entity}"[:255],
            severity=severity,
            watchlist_id=str(item.get("watchlist_id") or "") or None,
            schedule_id=str(item.get("schedule_id") or "") or None,
            metadata={"entity": entity},
            now=moment,
        )
        occurrence_key = _digest(
            tenant, entity, "monitoring.classification", policy_version,
            escalation, severity, content_fingerprint,
        )
        occurrence_digest = _digest(
            tenant, entity, classification, severity, content_fingerprint,
        )
        return await self.store.record_alert_occurrence(
            tenant,
            condition_id=str(condition["condition_id"]),
            entity=entity,
            occurrence_key=occurrence_key,
            occurrence_digest=occurrence_digest,
            severity=severity,
            evidence_ref=context.get("evidence_id"),
            observation_digest=context.get("observation_digest"),
            job_id=str(context.get("job_id") or "") or None,
            watchlist_item_id=str(item.get("item_id") or "") or None,
            detail={
                "escalation": escalation,
                "investigation_id": context.get("investigation_id"),
                "evidence_id": context.get("evidence_id"),
                "content_fingerprint": content_fingerprint,
                "ocr_status": context.get("ocr_status"),
                "clip_status": context.get("clip_status"),
            },
            first_seen_at=moment,
            last_seen_at=moment,
            now=moment,
        )

    # -- recovery / stop ---------------------------------------------------
    async def recover(self, *, now: datetime | None = None) -> dict[str, Any]:
        moment = now or self.store.now()
        return await self.store.recover_expired(
            now=moment,
            tenants=self.tenant_ids,
            authorization={"role": SCHEDULER_ROLE, "tenants": self.tenant_ids},
        )

    async def stop(self, *, now: datetime | None = None) -> dict[str, Any]:
        moment = now or self.store.now()
        stopped = {}
        for tenant in self.tenant_ids:
            stopped[tenant] = await self.store.pause_all_schedules(tenant, now=moment)
        self.active = False
        return {"active": False, "paused_schedules": stopped}


__all__ = [
    "MonitoringScheduler",
    "SCHEDULER_ROLE",
    "verify_infrastructure",
]
