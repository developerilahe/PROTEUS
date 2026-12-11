"""DIE-12 tenant-scoped continuous-monitoring persistence.

PostgreSQL holds watchlists, schedules, leased jobs with a fencing token,
tenant window accounting, deduplicated alert conditions/occurrences and an
append-only audit trail.  Alert rows carry only opaque references to durable
evidence and relationship identities; provider bodies, credentials, secrets and
filesystem paths are rejected before any DML.

Every call sets a transaction-local tenant context and scopes each statement by
``organization_id``.  There is no SECURITY DEFINER helper and no RLS bypass:
the two cross-tenant scheduler operations (``materialize_due`` and
``recover_expired``) require explicit authorization and run one tenant at a
time.  The store owns commit/rollback; call methods with keywords where shown.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Iterable, Mapping

import sqlalchemy as sa
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from . import monitoring_models as models

_HEX64 = frozenset("0123456789abcdef")
_FORBIDDEN_KEYS = frozenset({
    "payload", "body", "raw", "raw_body", "content", "provider_response",
    "response_body", "response", "screenshot", "screenshot_bytes", "secret",
    "api_key", "password", "credential", "credentials", "token", "authorization",
})
_SCHEDULER_ROLE = "die12_scheduler"

_WATCHLIST_FIELDS = (
    "watchlist_id", "watchlist_key", "name", "entity_type", "status",
    "target_count", "policy_version", "created_by_user_id", "metadata",
    "restrictions", "created_at", "updated_at", "deleted_at",
)
_ITEM_FIELDS = (
    "item_id", "watchlist_id", "item_key", "entity", "entity_type", "status",
    "evidence_ref", "observation_digest", "edge_id", "artifact_id",
    "metadata", "restrictions", "created_at", "updated_at",
)
_SCHEDULE_FIELDS = (
    "schedule_id", "schedule_key", "watchlist_id", "cadence_seconds", "status",
    "next_run_at", "last_run_at", "last_occurrence_at", "last_occurrence_key",
    "occurrence_count", "policy_version", "metadata", "restrictions",
    "created_at", "updated_at",
)
_JOB_FIELDS = (
    "job_id", "schedule_id", "watchlist_id", "occurrence_key", "occurrence_at",
    "state", "generation", "attempt", "worker_id", "lease_until", "queued_at",
    "started_at", "heartbeat_at", "finished_at", "result_ref", "error_code",
    "metadata", "restrictions", "created_at", "updated_at",
)
_CONDITION_FIELDS = (
    "condition_id", "condition_fingerprint", "policy_version", "watchlist_id",
    "schedule_id", "name", "severity", "status", "rule", "created_by_user_id",
    "metadata", "restrictions", "created_at", "updated_at",
)
_OCCURRENCE_FIELDS = (
    "occurrence_id", "occurrence_key", "occurrence_digest", "condition_id",
    "job_id", "watchlist_item_id", "entity", "severity", "status",
    "evidence_ref", "observation_digest", "edge_id", "artifact_id", "detail",
    "first_seen_at", "last_seen_at", "ack_user_id", "ack_at", "resolved_at",
    "resolution_code", "created_at", "updated_at",
)
_AUDIT_FIELDS = (
    "audit_id", "event_type", "action", "actor", "actor_user_id",
    "target_type", "target_id", "reason_code", "detail", "created_at",
)


class MonitoringStoreError(RuntimeError):
    """Invalid or unsafe monitoring input."""


class MonitoringAuthorizationError(MonitoringStoreError):
    """Cross-tenant scheduler operation without explicit authorization."""


class MonitoringConflict(MonitoringStoreError):
    """Conflicting state transition or fencing token."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, default=str)


def _digest(value: Any) -> str:
    if isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raw = canonical_json(value).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _stable_uuid(digest: str) -> uuid.UUID:
    return uuid.UUID(bytes=bytes.fromhex(digest)[:16], version=5)


def _as_uuid(value: Any, field: str) -> uuid.UUID:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"invalid {field}") from exc


def _as_text(value: Any, field: str, maximum: int = 255) -> str:
    raw = str(value).strip()
    if not raw or len(raw) > maximum:
        raise ValueError(f"invalid {field}")
    return raw


def _as_int(value: Any, field: str, minimum: int = 0) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {field}") from exc
    if parsed < minimum:
        raise ValueError(f"invalid {field}")
    return parsed


def _as_datetime(value: Any, field: str) -> datetime:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"invalid {field}") from exc
    if not isinstance(value, datetime):
        raise ValueError(f"invalid {field}")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    return None if value is None else _as_datetime(value, "timestamp").isoformat()


def _value(item: Any, *names: str) -> Any:
    if item is None:
        return None
    if isinstance(item, Mapping):
        for name in names:
            if name in item and item[name] is not None:
                return item[name]
        return None
    for name in names:
        found = getattr(item, name, None)
        if found is not None:
            return found
    return None


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (str, bytes, Mapping)):
        return [value]
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def _json_object(value: Any, field: str = "detail") -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        result = dict(value)
    elif isinstance(value, (list, tuple)):
        result = {"values": [str(item) for item in value]}
    else:
        result = {"value": str(value)}
    for key in _FORBIDDEN_KEYS:
        if key in result and result[key] not in (None, "", [], {}):
            raise MonitoringStoreError("raw_provider_body_rejected")
    return {str(key): entry for key, entry in result.items()
            if isinstance(entry, (str, int, float, bool)) or entry is None}


def _json_list(value: Any) -> list[str]:
    return [str(entry) for entry in _list(value)]


def _opaque_ref(value: Any, field: str, maximum: int = 255) -> str | None:
    if value is None:
        return None
    if isinstance(value, Mapping):
        if any(key in value for key in _FORBIDDEN_KEYS):
            raise MonitoringStoreError("raw_provider_body_rejected")
        return _as_text(_value(value, "ref", "result_ref", "evidence_ref", "id")
                        or _digest(value), field, maximum)
    return _as_text(value, field, maximum)


def _serialize(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return _iso(value)
    return value


def _row(row: Any, fields: Iterable[str]) -> dict[str, Any]:
    mapping = row._mapping if hasattr(row, "_mapping") else row
    return {field: _serialize(mapping[field]) for field in fields}


def _enrich_alert_occurrence(occurrence: dict[str, Any],
                             condition: dict[str, Any] | None) -> dict[str, Any]:
    """Fill inbox presentation fields from the defining condition/detail.

    Only fields actually present in stored condition rule/metadata or the
    occurrence detail are surfaced; nothing is invented for absent data.
    """
    item = dict(occurrence)
    rule = condition.get("rule") if condition else None
    rule = rule if isinstance(rule, Mapping) else {}
    metadata = condition.get("metadata") if condition else None
    metadata = metadata if isinstance(metadata, Mapping) else {}
    detail = item.get("detail")
    detail = detail if isinstance(detail, Mapping) else {}

    def _pick(*sources: Any) -> str:
        for source in sources:
            if isinstance(source, str) and source.strip():
                return source.strip()
        return ""

    event_type = _pick(
        rule.get("event_type"), metadata.get("event_type"),
        detail.get("event_type"), condition.get("name") if condition else "",
    )
    kind = _pick(
        rule.get("kind"), rule.get("category"), metadata.get("kind"),
        metadata.get("category"), detail.get("kind"), detail.get("category"),
    )
    if event_type:
        item.setdefault("event_type", event_type[:64])
    if kind:
        item.setdefault("kind", kind[:64])
        item.setdefault("category", kind[:64])
    if condition:
        item.setdefault("severity_category", str(condition.get("severity") or "")[:32])
        item.setdefault("condition_name", str(condition.get("name") or "")[:128])
    explanation = _pick(
        detail.get("evidence_explanation"), detail.get("explanation"),
        detail.get("summary"), rule.get("explanation"), metadata.get("explanation"),
    )
    if explanation:
        item.setdefault("evidence_explanation", explanation[:600])
    refs = detail.get("evidence_refs") or detail.get("evidence_references")
    if isinstance(refs, (list, tuple)) and refs:
        item.setdefault("evidence_refs", [str(ref)[:128] for ref in refs][:20])
    elif item.get("evidence_ref"):
        item.setdefault("evidence_refs", [str(item["evidence_ref"])[:128]])
    related = _pick(
        detail.get("related_investigation_id"), detail.get("investigation_id"),
        metadata.get("related_investigation_id"),
    )
    if related:
        item.setdefault("related_investigation_id", related[:128])
    uncertainty = _pick(detail.get("uncertainty"), rule.get("uncertainty"))
    if uncertainty:
        item.setdefault("uncertainty", uncertainty[:300])
    return item


def _window_start(value: Any, kind: str) -> datetime:
    moment = _as_datetime(value, "window_start")
    if kind == models.WINDOW_MINUTE:
        return moment.replace(second=0, microsecond=0)
    if kind == models.WINDOW_DAY:
        return moment.replace(hour=0, minute=0, second=0, microsecond=0)
    return moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


class MonitoringStore:
    def __init__(self, sessions: Any = None, *, now_fn: Any = None,
                 scheduler_tenants: Iterable[Any] | None = None,
                 scheduler_role: str = _SCHEDULER_ROLE) -> None:
        self._sessions = sessions
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._scheduler_role = scheduler_role
        self._scheduler_tenants = (
            None if scheduler_tenants is None
            else {_as_uuid(item, "scheduler_tenant") for item in scheduler_tenants}
        )

    def now(self) -> datetime:
        return _as_datetime(self._now_fn(), "now")

    def _as_dt(self, value: Any) -> datetime:
        return self.now() if value is None else _as_datetime(value, "timestamp")

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[AsyncSession]:
        if isinstance(self._sessions, AsyncSession):
            yield self._sessions
            return
        if isinstance(self._sessions, async_sessionmaker):
            async with self._sessions() as session:
                yield session
            return
        if hasattr(self._sessions, "session") and callable(self._sessions.session):
            async with self._sessions.session() as session:
                yield session
            return
        if callable(self._sessions):
            async with self._sessions() as session:
                yield session
            return
        raise TypeError("unsupported session source")

    @staticmethod
    async def _set_tenant(session: AsyncSession, tenant: uuid.UUID) -> None:
        await session.execute(
            text("SELECT set_config('app.current_organization_id', :org, true)"),
            {"org": str(tenant)},
        )

    @staticmethod
    async def _rollback(session: AsyncSession) -> None:
        try:
            await session.rollback()
        except Exception:
            pass

    def _authorize(self, authorization: Any, tenants: Iterable[Any]) -> set[uuid.UUID]:
        if authorization is None and self._scheduler_tenants is not None:
            authorization = {"role": self._scheduler_role,
                             "tenants": [str(item) for item in self._scheduler_tenants]}
        if authorization is None:
            raise MonitoringAuthorizationError("scheduler_authorization_required")
        role = _value(authorization, "role", "scheduler_role")
        if role != self._scheduler_role:
            raise MonitoringAuthorizationError("invalid_scheduler_role")
        raw = _value(authorization, "tenants", "tenant_ids", "organizations")
        allowed = (None if raw in (None, "all", "*")
                   else {_as_uuid(item, "authorized_tenant") for item in _list(raw)})
        requested = {_as_uuid(item, "tenant_id") for item in tenants}
        if allowed is not None and not requested.issubset(allowed):
            raise MonitoringAuthorizationError("tenant_not_authorized")
        if not requested:
            raise MonitoringAuthorizationError("no_tenant_selected")
        return requested

    async def _audit(self, session: AsyncSession, tenant: uuid.UUID,
                     event_type: str, *, action: str, now: datetime,
                     target_type: str | None = None, target_id: Any = None,
                     reason_code: str | None = None, detail: Any = None,
                     actor: str = "system", actor_user_id: Any = None) -> dict[str, Any]:
        detail_obj = _json_object(detail, "detail")
        target = _as_uuid(target_id, "target_id") if target_id is not None else None
        actor_id = (_as_uuid(actor_user_id, "actor_user_id")
                    if actor_user_id is not None else None)
        audit_id = _stable_uuid(_digest(canonical_json([
            str(tenant), event_type, action, str(target), reason_code,
            _iso(now), detail_obj,
        ])))
        table = models.monitoring_audit
        values = dict(
            organization_id=tenant, audit_id=audit_id, event_type=event_type,
            action=action, actor=_as_text(actor, "actor", 128),
            actor_user_id=actor_id, target_type=target_type, target_id=target,
            reason_code=reason_code, detail=detail_obj, created_at=now,
        )
        stmt = pg_insert(table).values(**values).on_conflict_do_nothing(
            index_elements=["organization_id", "audit_id"]
        ).returning(table.c.audit_id)
        result = await session.execute(stmt)
        if result.first() is None:
            existing = (await session.execute(
                select(table).where(table.c.organization_id == tenant,
                                    table.c.audit_id == audit_id)
            )).first()
            return _row(existing, _AUDIT_FIELDS)
        return _row(values, _AUDIT_FIELDS)

    # -- watchlists -----------------------------------------------------------

    async def create_watchlist(self, tenant_id: Any = None, payload: Any = None,
                               *, watchlist_id: Any = None, name: Any = None,
                               entity_type: Any = None, items: Any = None,
                               metadata: Any = None, restrictions: Any = None,
                               policy_version: Any = None,
                               created_by_user_id: Any = None,
                               now: Any = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id if tenant_id is not None
                          else _value(payload, "tenant_id", "organization_id", "org_id"),
                          "tenant_id")
        name = _as_text(name if name is not None
                        else _value(payload, "name", "label", "watchlist_name"),
                        "name", 255)
        entity_type = _as_text(
            entity_type if entity_type is not None
            else _value(payload, "entity_type", "target_type") or "DOMAIN",
            "entity_type", 32,
        ).upper()
        policy_version = _as_text(
            policy_version if policy_version is not None
            else _value(payload, "policy_version") or "v1", "policy_version", 32,
        )
        if items is None:
            items = _value(payload, "items", "entities", "targets")
        if metadata is None:
            metadata = _value(payload, "metadata")
        if restrictions is None:
            restrictions = _value(payload, "restrictions")
        if created_by_user_id is None:
            created_by_user_id = _value(payload, "created_by_user_id", "user_id")
        if watchlist_id is None:
            watchlist_id = _value(payload, "watchlist_id", "id")
        moment = self._as_dt(now)
        key = _digest(canonical_json([str(tenant), name, entity_type, policy_version]))
        wid = (_as_uuid(watchlist_id, "watchlist_id") if watchlist_id is not None
               else _stable_uuid(key))
        table = models.watchlists
        values = dict(
            organization_id=tenant, watchlist_id=wid, watchlist_key=key,
            name=name, entity_type=entity_type, status=models.WATCHLIST_ACTIVE,
            target_count=0, policy_version=policy_version,
            created_by_user_id=(_as_uuid(created_by_user_id, "created_by_user_id")
                                if created_by_user_id is not None else None),
            metadata=_json_object(metadata, "metadata"),
            restrictions=_json_list(restrictions),
            created_at=moment, updated_at=moment, deleted_at=None,
        )
        added = 0
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                stmt = pg_insert(table).values(**values).on_conflict_do_nothing(
                    index_elements=["organization_id", "watchlist_key"]
                ).returning(table.c.watchlist_id)
                inserted = (await session.execute(stmt)).first()
                created = inserted is not None
                if not created:
                    existing = (await session.execute(
                        select(table).where(table.c.organization_id == tenant,
                                            table.c.watchlist_key == key)
                    )).first()
                    if existing is None:
                        raise MonitoringStoreError("watchlist_write_failed")
                    wid = existing._mapping.watchlist_id
                if items:
                    added = await self._insert_items(
                        session, tenant, wid, _list(items), moment
                    )
                row = (await session.execute(
                    select(table).where(table.c.organization_id == tenant,
                                        table.c.watchlist_id == wid)
                )).first()
                result = _row(row, _WATCHLIST_FIELDS)
                result.update(created=created, items_added=added)
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def _insert_items(self, session: AsyncSession, tenant: uuid.UUID,
                            watchlist_id: uuid.UUID, items: Iterable[Any],
                            now: datetime) -> int:
        table = models.watchlist_items
        added = 0
        for raw in items:
            entity = (_as_text(raw, "entity", 512) if isinstance(raw, (str, uuid.UUID))
                      else _as_text(_value(raw, "entity", "domain", "value", "name"),
                                    "entity", 512))
            entity_type = _as_text(
                _value(raw, "entity_type", "target_type") or "DOMAIN",
                "entity_type", 32,
            ).upper()
            key = _digest(canonical_json(
                [str(tenant), str(watchlist_id), entity, entity_type]
            ))
            supplied = _value(raw, "item_id", "id")
            item_id = (_as_uuid(supplied, "item_id") if supplied is not None
                       else _stable_uuid(key))
            digest = _value(raw, "observation_digest", "content_fingerprint")
            values = dict(
                organization_id=tenant, watchlist_id=watchlist_id,
                item_id=item_id, item_key=key, entity=entity,
                entity_type=entity_type, status=models.ITEM_ACTIVE,
                evidence_ref=_opaque_ref(_value(raw, "evidence_ref", "artifact_ref"),
                                         "evidence_ref"),
                observation_digest=(_as_text(digest, "observation_digest", 64).lower()
                                    if digest is not None else None),
                edge_id=(_as_uuid(_value(raw, "edge_id"), "edge_id")
                         if _value(raw, "edge_id") is not None else None),
                artifact_id=(_as_uuid(_value(raw, "artifact_id"), "artifact_id")
                             if _value(raw, "artifact_id") is not None else None),
                metadata=_json_object(_value(raw, "metadata")),
                restrictions=_json_list(_value(raw, "restrictions")),
                created_at=now, updated_at=now,
            )
            stmt = pg_insert(table).values(**values).on_conflict_do_nothing(
                index_elements=["organization_id", "watchlist_id", "item_key"]
            ).returning(table.c.item_id)
            if (await session.execute(stmt)).first() is not None:
                added += 1
        count = (await session.execute(
            select(func.count()).select_from(table).where(
                table.c.organization_id == tenant,
                table.c.watchlist_id == watchlist_id,
                table.c.status == models.ITEM_ACTIVE,
            )
        )).scalar_one()
        await session.execute(
            update(models.watchlists)
            .where(models.watchlists.c.organization_id == tenant,
                   models.watchlists.c.watchlist_id == watchlist_id)
            .values(target_count=count, updated_at=now)
        )
        return added

    async def update_watchlist(self, tenant_id: Any = None, payload: Any = None,
                               *, watchlist_id: Any = None, **fields: Any) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id if tenant_id is not None
                          else _value(payload, "tenant_id", "organization_id"),
                          "tenant_id")
        if watchlist_id is None and isinstance(payload, (uuid.UUID, str)):
            watchlist_id = payload
        wid = _as_uuid(watchlist_id if watchlist_id is not None
                       else _value(payload, "watchlist_id", "id"), "watchlist_id")
        moment = self._as_dt(fields.pop("now", None))
        allowed = {}
        for key in ("name", "status", "policy_version", "metadata",
                    "restrictions", "deleted_at"):
            value = fields.get(key, _value(payload, key))
            if value is None:
                continue
            if key == "metadata":
                value = _json_object(value, "metadata")
            elif key == "restrictions":
                value = _json_list(value)
            elif key == "name":
                value = _as_text(value, "name", 255)
            elif key == "policy_version":
                value = _as_text(value, "policy_version", 32)
            elif key == "status":
                value = _as_text(value, "status", 16).upper()
                if value not in (models.WATCHLIST_ACTIVE, models.WATCHLIST_PAUSED,
                                 models.WATCHLIST_ARCHIVED):
                    raise ValueError("invalid watchlist status")
            else:
                value = _as_datetime(value, "deleted_at")
            allowed[key] = value
        allowed["updated_at"] = moment
        table = models.watchlists
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                result = (await session.execute(
                    update(table)
                    .where(table.c.organization_id == tenant,
                           table.c.watchlist_id == wid)
                    .values(**allowed)
                    .returning(*[table.c[field] for field in _WATCHLIST_FIELDS])
                )).first()
                if result is None:
                    raise MonitoringStoreError("watchlist_not_found")
                value = _row(result, _WATCHLIST_FIELDS)
                await session.commit()
                return value
            except Exception:
                await self._rollback(session)
                raise

    async def list_watchlists(self, tenant_id: Any = None, *, status: Any = None,
                              limit: int = 100) -> list[dict[str, Any]]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        maximum = _as_int(limit, "limit", 1)
        table = models.watchlists
        stmt = select(table).where(table.c.organization_id == tenant)
        if status is not None:
            stmt = stmt.where(table.c.status == _as_text(status, "status", 16).upper())
        stmt = stmt.order_by(table.c.created_at.desc(), table.c.watchlist_id).limit(maximum)
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                rows = (await session.execute(stmt)).all()
                await session.commit()
                return [_row(row, _WATCHLIST_FIELDS) for row in rows]
            except Exception:
                await self._rollback(session)
                raise

    async def list_watchlist_items(
        self, tenant_id: Any = None, *, watchlist_id: Any = None,
        status: Any = models.ITEM_ACTIVE, limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List active items for one tenant (optionally one watchlist).

        Schedule materialization produces jobs keyed by watchlist, not by item.
        A monitoring driver therefore resolves the target item(s) through this
        tenant-scoped read before claiming work.
        """
        tenant = _as_uuid(tenant_id, "tenant_id")
        maximum = _as_int(limit, "limit", 1)
        table = models.watchlist_items
        stmt = select(table).where(table.c.organization_id == tenant)
        if watchlist_id is not None:
            stmt = stmt.where(table.c.watchlist_id == _as_uuid(watchlist_id, "watchlist_id"))
        if status is not None:
            stmt = stmt.where(table.c.status == _as_text(status, "status", 16).upper())
        stmt = stmt.order_by(table.c.created_at, table.c.item_id).limit(maximum)
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                rows = (await session.execute(stmt)).all()
                await session.commit()
                return [_row(row, _ITEM_FIELDS) for row in rows]
            except Exception:
                await self._rollback(session)
                raise

    async def update_watchlist_item_evidence(
        self, tenant_id: Any, item_id: Any, *, evidence_ref: Any = None,
        now: Any = None,
    ) -> dict[str, Any] | None:
        """Point an item at its latest durable evidence/investigation record.

        Only ``evidence_ref`` and ``updated_at`` are mutable for the application
        role; observation history lives in ``evidence_observations``.
        """
        tenant = _as_uuid(tenant_id, "tenant_id")
        iid = _as_uuid(item_id, "item_id")
        moment = self._as_dt(now)
        values: dict[str, Any] = {"updated_at": moment}
        if evidence_ref is not None:
            values["evidence_ref"] = _opaque_ref(evidence_ref, "evidence_ref")
        table = models.watchlist_items
        stmt = (
            update(table)
            .where(table.c.organization_id == tenant, table.c.item_id == iid)
            .values(**values)
            .returning(*[table.c[field] for field in _ITEM_FIELDS])
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                await session.commit()
                return None if row is None else _row(row, _ITEM_FIELDS)
            except Exception:
                await self._rollback(session)
                raise

    # -- schedules ------------------------------------------------------------

    async def list_due_schedules(
        self, tenant_id: Any = None, *, now: Any = None, limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Return active schedules whose next run is due for one tenant."""
        tenant = _as_uuid(tenant_id, "tenant_id")
        moment = self._as_dt(now)
        maximum = _as_int(limit, "limit", 1)
        table = models.monitoring_schedules
        stmt = (
            select(table)
            .where(
                table.c.organization_id == tenant,
                table.c.status == models.SCHEDULE_ACTIVE,
                table.c.next_run_at <= moment,
            )
            .order_by(table.c.next_run_at, table.c.schedule_id)
            .limit(maximum)
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                rows = (await session.execute(stmt)).all()
                await session.commit()
                return [_row(row, _SCHEDULE_FIELDS) for row in rows]
            except Exception:
                await self._rollback(session)
                raise

    async def create_schedule(self, tenant_id: Any = None, payload: Any = None,
                              *, watchlist_id: Any = None, cadence_seconds: Any = None,
                              next_run_at: Any = None, schedule_id: Any = None,
                              policy_version: Any = None, metadata: Any = None,
                              restrictions: Any = None, status: Any = None,
                              now: Any = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id if tenant_id is not None
                          else _value(payload, "tenant_id", "organization_id"),
                          "tenant_id")
        wid = _as_uuid(watchlist_id if watchlist_id is not None
                       else _value(payload, "watchlist_id"), "watchlist_id")
        cadence = _as_int(cadence_seconds if cadence_seconds is not None
                          else _value(payload, "cadence_seconds", "interval_seconds"),
                          "cadence_seconds", 1)
        policy = _as_text(policy_version if policy_version is not None
                          else _value(payload, "policy_version") or "v1",
                          "policy_version", 32)
        moment = self._as_dt(now)
        due = (self._as_dt(next_run_at) if next_run_at is not None
               else self._as_dt(_value(payload, "next_run_at", "due_at")) if
               _value(payload, "next_run_at", "due_at") is not None else moment)
        key = _digest(canonical_json([str(tenant), str(wid), cadence, policy]))
        sid = (_as_uuid(schedule_id, "schedule_id") if schedule_id is not None
               else _stable_uuid(key))
        supplied_status = status if status is not None else _value(payload, "status")
        state = (_as_text(supplied_status, "status", 16).upper()
                 if supplied_status is not None else models.SCHEDULE_ACTIVE)
        if state not in (models.SCHEDULE_ACTIVE, models.SCHEDULE_PAUSED,
                         models.SCHEDULE_ARCHIVED):
            raise ValueError("invalid schedule status")
        table = models.monitoring_schedules
        values = dict(
            organization_id=tenant, schedule_id=sid, schedule_key=key,
            watchlist_id=wid, cadence_seconds=cadence, status=state,
            next_run_at=due, last_run_at=None, last_occurrence_at=None,
            last_occurrence_key=None, occurrence_count=0, policy_version=policy,
            metadata=_json_object(metadata if metadata is not None
                                  else _value(payload, "metadata")),
            restrictions=_json_list(restrictions if restrictions is not None
                                    else _value(payload, "restrictions")),
            created_at=moment, updated_at=moment,
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                stmt = pg_insert(table).values(**values).on_conflict_do_nothing(
                    index_elements=["organization_id", "schedule_key"]
                ).returning(table.c.schedule_id)
                created = (await session.execute(stmt)).first() is not None
                row = (await session.execute(
                    select(table).where(table.c.organization_id == tenant,
                                        table.c.schedule_key == key)
                )).first()
                if row is None:
                    raise MonitoringStoreError("schedule_write_failed")
                result = _row(row, _SCHEDULE_FIELDS)
                result["created"] = created
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def _set_schedule_status(self, tenant_id: Any, schedule_id: Any,
                                   status: str, *, next_run_at: Any = None,
                                   now: Any = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        sid = _as_uuid(schedule_id, "schedule_id")
        moment = self._as_dt(now)
        values = dict(status=status, updated_at=moment)
        if next_run_at is not None:
            values["next_run_at"] = self._as_dt(next_run_at)
        table = models.monitoring_schedules
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(
                    update(table)
                    .where(table.c.organization_id == tenant,
                           table.c.schedule_id == sid)
                    .values(**values)
                    .returning(*[table.c[field] for field in _SCHEDULE_FIELDS])
                )).first()
                if row is None:
                    raise MonitoringStoreError("schedule_not_found")
                result = _row(row, _SCHEDULE_FIELDS)
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def pause_schedule(self, tenant_id: Any, schedule_id: Any,
                             *, now: Any = None) -> dict[str, Any]:
        return await self._set_schedule_status(
            tenant_id, schedule_id, models.SCHEDULE_PAUSED, now=now
        )

    async def resume_schedule(self, tenant_id: Any, schedule_id: Any,
                              *, next_run_at: Any = None,
                              now: Any = None) -> dict[str, Any]:
        return await self._set_schedule_status(
            tenant_id, schedule_id, models.SCHEDULE_ACTIVE,
            next_run_at=next_run_at, now=now,
        )

    # -- scheduler (explicitly authorized, one tenant at a time) ---------------

    async def materialize_due(self, schedules: Any = None, now: Any = None,
                              *, authorization: Any = None) -> dict[str, Any]:
        moment = self._as_dt(now)
        entries = [item for item in _list(schedules)]
        if not entries:
            return {"inserted": 0, "skipped": 0, "jobs": [], "by_tenant": {}}
        parsed: list[tuple[uuid.UUID, uuid.UUID, uuid.UUID, datetime, uuid.UUID | None, str]] = []
        for entry in entries:
            tenant = _as_uuid(_value(entry, "tenant_id", "organization_id", "org_id"),
                              "tenant_id")
            sid = _as_uuid(_value(entry, "schedule_id", "id"), "schedule_id")
            due = _value(entry, "next_run_at", "occurrence_at", "due_at")
            due = self._as_dt(due) if due is not None else moment
            wid = _value(entry, "watchlist_id")
            key = _digest(canonical_json([str(tenant), str(sid), _iso(due)]))
            parsed.append((tenant, sid, _stable_uuid(key), due,
                           _as_uuid(wid, "watchlist_id") if wid is not None else None,
                           key))
        tenants = self._authorize(authorization, {item[0] for item in parsed})
        result: dict[str, Any] = {
            "inserted": 0, "skipped": 0, "jobs": [], "by_tenant": {},
        }
        table = models.monitoring_jobs
        async with self._session() as session:
            try:
                for tenant in sorted(tenants, key=str):
                    await self._set_tenant(session, tenant)
                    counts = {"inserted": 0, "skipped": 0}
                    for org, sid, jid, due, wid, key in parsed:
                        if org != tenant:
                            continue
                        values = dict(
                            organization_id=org, job_id=jid, schedule_id=sid,
                            watchlist_id=wid, occurrence_key=key, occurrence_at=due,
                            state=models.JOB_SCHEDULED, generation=0, attempt=0,
                            metadata={}, restrictions=[],
                            created_at=moment, updated_at=moment,
                        )
                        stmt = pg_insert(table).values(**values).on_conflict_do_nothing(
                            index_elements=["organization_id", "schedule_id",
                                            "occurrence_key"]
                        ).returning(table.c.job_id)
                        result["jobs"].append(str(jid))
                        if (await session.execute(stmt)).first() is not None:
                            counts["inserted"] += 1
                            await session.execute(
                                update(models.monitoring_schedules)
                                .where(
                                    models.monitoring_schedules.c.organization_id == org,
                                    models.monitoring_schedules.c.schedule_id == sid,
                                )
                                .values(
                                    last_run_at=moment, last_occurrence_at=due,
                                    last_occurrence_key=key,
                                    occurrence_count=(
                                        models.monitoring_schedules.c.occurrence_count + 1
                                    ),
                                    updated_at=moment,
                                )
                            )
                        else:
                            counts["skipped"] += 1
                    result["by_tenant"][str(tenant)] = counts
                    result["inserted"] += counts["inserted"]
                    result["skipped"] += counts["skipped"]
                    await self._audit(
                        session, tenant, "monitoring.materialize_due",
                        action="MATERIALIZE", now=moment,
                        detail=counts, reason_code="scheduler_authorized",
                    )
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    # -- job lifecycle --------------------------------------------------------

    async def claim_job(self, tenant_id: Any, now: Any = None,
                        lease_seconds: int = 60, worker_id: Any = "worker",
                        generation: Any = None) -> dict[str, Any] | None:
        tenant = _as_uuid(tenant_id, "tenant_id")
        moment = self._as_dt(now)
        lease = _as_int(lease_seconds, "lease_seconds", 0)
        worker = _as_text(worker_id, "worker_id", 128)
        table = models.monitoring_jobs
        expected = (_as_int(generation, "generation", 0)
                    if generation is not None else None)
        candidate_conditions = [
            table.c.organization_id == tenant,
            table.c.state.in_([models.JOB_SCHEDULED, models.JOB_QUEUED]),
            or_(table.c.lease_until.is_(None), table.c.lease_until <= moment),
        ]
        if expected is not None:
            candidate_conditions.append(table.c.generation == expected)
        candidates = (
            select(table.c.id)
            .where(*candidate_conditions)
            .order_by(table.c.created_at, table.c.id)
            .with_for_update(skip_locked=True)
            .limit(1)
            .cte("die12_claim_candidates")
        )
        stmt = (
            update(table)
            .where(table.c.id == select(candidates.c.id).scalar_subquery())
            .values(
                state=models.JOB_QUEUED,
                generation=table.c.generation + 1,
                attempt=table.c.attempt + 1,
                worker_id=worker,
                lease_until=moment + timedelta(seconds=lease),
                queued_at=moment, updated_at=moment,
            )
            .returning(*[table.c[field] for field in _JOB_FIELDS])
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                if row is None:
                    await session.commit()
                    return None
                result = _row(row, _JOB_FIELDS)
                await self._audit(
                    session, tenant, "monitoring.claim_job", action="CLAIM",
                    now=moment, target_type="monitoring_job",
                    target_id=row._mapping.job_id, reason_code=worker,
                    detail={"generation": result["generation"], "lease_seconds": lease},
                )
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def heartbeat_job(self, job_id: Any, generation: Any = None, *,
                            tenant_id: Any = None, now: Any = None,
                            lease_seconds: int = 60, worker_id: Any = None
                            ) -> dict[str, Any] | None:
        tenant = _as_uuid(tenant_id, "tenant_id")
        jid = _as_uuid(job_id, "job_id")
        token = _as_int(generation, "generation", 0)
        moment = self._as_dt(now)
        lease = _as_int(lease_seconds, "lease_seconds", 0)
        table = models.monitoring_jobs
        conditions = [
            table.c.organization_id == tenant, table.c.job_id == jid,
            table.c.generation == token,
            table.c.state.in_([models.JOB_QUEUED, models.JOB_RUNNING]),
        ]
        if worker_id is not None:
            conditions.append(table.c.worker_id == _as_text(worker_id, "worker_id", 128))
        stmt = (
            update(table).where(*conditions)
            .values(
                state=models.JOB_RUNNING,
                started_at=func.coalesce(table.c.started_at, moment),
                heartbeat_at=moment,
                lease_until=moment + timedelta(seconds=lease),
                updated_at=moment,
            )
            .returning(*[table.c[field] for field in _JOB_FIELDS])
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                await session.commit()
                return None if row is None else _row(row, _JOB_FIELDS)
            except Exception:
                await self._rollback(session)
                raise

    async def _finish_job(self, tenant_id: Any, job_id: Any, generation: Any,
                          state: str, *, now: Any = None, **extra: Any
                          ) -> dict[str, Any] | None:
        tenant = _as_uuid(tenant_id, "tenant_id")
        jid = _as_uuid(job_id, "job_id")
        token = _as_int(generation, "generation", 0)
        moment = self._as_dt(now)
        allowed = {
            models.JOB_COMPLETED: [models.JOB_QUEUED, models.JOB_RUNNING],
            models.JOB_FAILED: [models.JOB_QUEUED, models.JOB_RUNNING],
            models.JOB_CANCELLED: [models.JOB_SCHEDULED, models.JOB_QUEUED,
                                   models.JOB_RUNNING],
        }[state]
        values = dict(state=state, finished_at=moment, updated_at=moment)
        if state == models.JOB_COMPLETED:
            values["result_ref"] = _opaque_ref(extra.get("result_ref"), "result_ref")
        elif state == models.JOB_FAILED:
            code = extra.get("error_code")
            values["error_code"] = (_as_text(code, "error_code", 64).upper()
                                    if code is not None else "job_failed")
        else:
            code = extra.get("reason_code")
            values["error_code"] = (_as_text(code, "reason_code", 64).lower()
                                    if code is not None else "cancelled")
        table = models.monitoring_jobs
        stmt = (
            update(table)
            .where(table.c.organization_id == tenant, table.c.job_id == jid,
                   table.c.generation == token, table.c.state.in_(allowed))
            .values(**values)
            .returning(*[table.c[field] for field in _JOB_FIELDS])
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                if row is not None:
                    await self._audit(
                        session, tenant, "monitoring.job_state", action=state,
                        now=moment, target_type="monitoring_job", target_id=jid,
                        reason_code=values.get("error_code"),
                        detail={"generation": token, "from": allowed},
                    )
                await session.commit()
                return None if row is None else _row(row, _JOB_FIELDS)
            except Exception:
                await self._rollback(session)
                raise

    async def complete_job(self, job_id: Any, generation: Any,
                           result_ref: Any = None, *, tenant_id: Any = None,
                           now: Any = None) -> dict[str, Any] | None:
        return await self._finish_job(tenant_id, job_id, generation,
                                      models.JOB_COMPLETED, now=now,
                                      result_ref=result_ref)

    async def fail_job(self, job_id: Any, generation: Any, *,
                       tenant_id: Any = None, now: Any = None,
                       error_code: Any = None) -> dict[str, Any] | None:
        return await self._finish_job(tenant_id, job_id, generation,
                                      models.JOB_FAILED, now=now,
                                      error_code=error_code)

    async def cancel_job(self, job_id: Any, generation: Any = None, *,
                         tenant_id: Any = None, now: Any = None,
                         reason_code: Any = None) -> dict[str, Any] | None:
        token = _as_int(generation, "generation", 0) if generation is not None else None
        tenant = _as_uuid(tenant_id, "tenant_id")
        jid = _as_uuid(job_id, "job_id")
        moment = self._as_dt(now)
        table = models.monitoring_jobs
        conditions = [
            table.c.organization_id == tenant, table.c.job_id == jid,
            table.c.state.in_([models.JOB_SCHEDULED, models.JOB_QUEUED,
                               models.JOB_RUNNING]),
        ]
        if token is not None:
            conditions.append(table.c.generation == token)
        stmt = (
            update(table).where(*conditions)
            .values(state=models.JOB_CANCELLED, finished_at=moment,
                    error_code=_as_text(reason_code or "cancelled", "reason_code", 64),
                    updated_at=moment)
            .returning(*[table.c[field] for field in _JOB_FIELDS])
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                await session.commit()
                return None if row is None else _row(row, _JOB_FIELDS)
            except Exception:
                await self._rollback(session)
                raise

    async def recover_expired(self, now: Any = None, *, tenants: Any = None,
                              authorization: Any = None) -> dict[str, Any]:
        moment = self._as_dt(now)
        raw = tenants if tenants is not None else _value(
            authorization, "tenants", "tenant_ids", "organizations"
        )
        selected = self._authorize(authorization, _list(raw))
        table = models.monitoring_jobs
        result: dict[str, Any] = {"expired": 0, "by_tenant": {}, "jobs": []}
        async with self._session() as session:
            try:
                for tenant in sorted(selected, key=str):
                    await self._set_tenant(session, tenant)
                    stmt = (
                        update(table)
                        .where(table.c.organization_id == tenant,
                               table.c.state.in_([models.JOB_QUEUED,
                                                  models.JOB_RUNNING]),
                               table.c.lease_until < moment)
                        .values(state=models.JOB_EXPIRED,
                                generation=table.c.generation + 1,
                                finished_at=moment, updated_at=moment)
                        .returning(table.c.job_id)
                    )
                    rows = (await session.execute(stmt)).all()
                    ids = [str(row._mapping.job_id) for row in rows]
                    result["by_tenant"][str(tenant)] = len(ids)
                    result["expired"] += len(ids)
                    result["jobs"].extend(ids)
                    await self._audit(
                        session, tenant, "monitoring.recover_expired",
                        action="EXPIRE", now=moment,
                        detail={"count": len(ids)},
                        reason_code="scheduler_authorized",
                    )
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def retry_job(self, job_id: Any, generation: Any = None, *,
                        tenant_id: Any = None, now: Any = None,
                        lease_seconds: int = 0) -> dict[str, Any] | None:
        tenant = _as_uuid(tenant_id, "tenant_id")
        jid = _as_uuid(job_id, "job_id")
        moment = self._as_dt(now)
        lease = _as_int(lease_seconds, "lease_seconds", 0)
        table = models.monitoring_jobs
        conditions = [
            table.c.organization_id == tenant, table.c.job_id == jid,
            table.c.state.in_(list(models.JOB_RETRYABLE)),
        ]
        if generation is not None:
            conditions.append(table.c.generation == _as_int(generation, "generation", 0))
        stmt = (
            update(table).where(*conditions)
            .values(state=models.JOB_QUEUED,
                    generation=table.c.generation + 1,
                    attempt=table.c.attempt + 1,
                    lease_until=moment + timedelta(seconds=lease),
                    queued_at=moment, finished_at=None,
                    error_code=None, updated_at=moment)
            .returning(*[table.c[field] for field in _JOB_FIELDS])
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                if row is not None:
                    await self._audit(
                        session, tenant, "monitoring.retry_job", action="RETRY",
                        now=moment, target_type="monitoring_job", target_id=jid,
                        detail={"generation": _serialize(row._mapping.generation)},
                    )
                await session.commit()
                return None if row is None else _row(row, _JOB_FIELDS)
            except Exception:
                await self._rollback(session)
                raise

    # -- accounting -----------------------------------------------------------

    async def reserve_quota(self, tenant_id: Any = None, window: Any = None,
                            kind: Any = None, *, units: int = 1,
                            job_id: Any = None, now: Any = None,
                            limit: Any = None, metadata: Any = None
                            ) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        if isinstance(window, str):
            window_kind = _as_text(window, "window_kind", 8).lower()
            start_value = None
            name = _as_text(kind or "job_run", "kind", 48)
        else:
            window_kind = _as_text(
                _value(window, "window_kind", "window") or kind or "day",
                "window_kind", 8,
            ).lower()
            start_value = _value(window, "window_start", "start", "at")
            name = _as_text(_value(window, "kind", "quota_kind") or kind or "job_run",
                            "kind", 48)
        if window_kind not in models.WINDOWS:
            raise ValueError("invalid window_kind")
        moment = self._as_dt(now)
        start = _window_start(start_value if start_value is not None else moment,
                              window_kind)
        amount = _as_int(units, "units", 1)
        jid = _as_uuid(job_id, "job_id") if job_id is not None else None
        aid = _stable_uuid(_digest(canonical_json([
            str(tenant), str(jid), name, window_kind, _iso(start),
        ])))
        table = models.monitoring_accounting
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                existing = (await session.execute(
                    select(table.c.units).where(
                        table.c.organization_id == tenant,
                        table.c.accounting_id == aid,
                    )
                )).first()
                if existing is not None:
                    await session.commit()
                    return {"allowed": True, "idempotent": True,
                            "accounting_id": str(aid), "window_kind": window_kind,
                            "window_start": _iso(start), "units": existing._mapping.units}
                if limit is not None:
                    used = (await session.execute(
                        select(func.coalesce(func.sum(table.c.units), 0))
                        .where(table.c.organization_id == tenant,
                               table.c.kind == name,
                               table.c.window_kind == window_kind,
                               table.c.window_start == start)
                    )).scalar_one()
                    if int(used) + amount > _as_int(limit, "limit", 0):
                        await session.commit()
                        return {"allowed": False, "idempotent": False,
                                "reason_code": "quota_exceeded",
                                "accounting_id": str(aid),
                                "window_kind": window_kind,
                                "window_start": _iso(start), "units": int(used)}
                values = dict(
                    organization_id=tenant, accounting_id=aid, job_id=jid,
                    kind=name, window_kind=window_kind, window_start=start,
                    units=amount, reserved_at=moment,
                    metadata=_json_object(metadata), created_at=moment,
                )
                stmt = pg_insert(table).values(**values).on_conflict_do_nothing(
                    index_elements=["organization_id", "job_id", "kind",
                                    "window_kind", "window_start"]
                )
                await session.execute(stmt)
                await session.commit()
                return {"allowed": True, "idempotent": False,
                        "accounting_id": str(aid), "window_kind": window_kind,
                        "window_start": _iso(start), "units": amount}
            except Exception:
                await self._rollback(session)
                raise

    # -- alerts ---------------------------------------------------------------

    async def upsert_alert_condition(self, tenant_id: Any = None,
                                     payload: Any = None, *,
                                     condition_id: Any = None,
                                     fingerprint: Any = None,
                                     policy_version: Any = None,
                                     rule: Any = None, name: Any = None,
                                     severity: Any = None, status: Any = None,
                                     watchlist_id: Any = None,
                                     schedule_id: Any = None,
                                     metadata: Any = None, restrictions: Any = None,
                                     created_by_user_id: Any = None,
                                     now: Any = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id if tenant_id is not None
                          else _value(payload, "tenant_id", "organization_id"),
                          "tenant_id")
        if rule is None:
            rule = _value(payload, "rule", "condition", "expression")
        rule_obj = _json_object(rule, "rule")
        value = (fingerprint if fingerprint is not None
                 else _value(payload, "condition_fingerprint", "fingerprint"))
        digest = (_as_text(value, "condition_fingerprint", 64).lower()
                  if value is not None else _digest(canonical_json(rule_obj)))
        if len(digest) != 64 or any(char not in _HEX64 for char in digest):
            raise ValueError("invalid condition_fingerprint")
        policy = _as_text(policy_version if policy_version is not None
                          else _value(payload, "policy_version") or "v1",
                          "policy_version", 32)
        label = _as_text(name if name is not None
                         else _value(payload, "name", "label") or "condition",
                         "name", 255)
        level = _as_text(severity if severity is not None
                         else _value(payload, "severity") or "INFO",
                         "severity", 16).upper()
        if level not in {"INFO", "WARNING", "CRITICAL"}:
            raise ValueError("invalid severity")
        state = _as_text(status if status is not None
                         else _value(payload, "status") or "ACTIVE",
                         "status", 16).upper()
        if state not in {"ACTIVE", "DISABLED"}:
            raise ValueError("invalid condition status")
        moment = self._as_dt(now)
        cid = _as_uuid(condition_id if condition_id is not None
                       else _value(payload, "condition_id", "id"), "condition_id") \
            if (condition_id is not None or _value(payload, "condition_id", "id")) \
            else _stable_uuid(_digest(canonical_json(
                [str(tenant), digest, policy]
            )))
        wid = _value(payload, "watchlist_id") if watchlist_id is None else watchlist_id
        sid = _value(payload, "schedule_id") if schedule_id is None else schedule_id
        creator = (_value(payload, "created_by_user_id", "user_id")
                   if created_by_user_id is None else created_by_user_id)
        table = models.alert_conditions
        values = dict(
            organization_id=tenant, condition_id=cid,
            condition_fingerprint=digest, policy_version=policy,
            watchlist_id=_as_uuid(wid, "watchlist_id") if wid is not None else None,
            schedule_id=_as_uuid(sid, "schedule_id") if sid is not None else None,
            name=label, severity=level, status=state, rule=rule_obj,
            created_by_user_id=(_as_uuid(creator, "created_by_user_id")
                                if creator is not None else None),
            metadata=_json_object(metadata if metadata is not None
                                  else _value(payload, "metadata")),
            restrictions=_json_list(restrictions if restrictions is not None
                                    else _value(payload, "restrictions")),
            created_at=moment, updated_at=moment,
        )
        stmt = pg_insert(table).values(**values).on_conflict_do_update(
            index_elements=["organization_id", "condition_fingerprint",
                            "policy_version"],
            set_=dict(name=label, severity=level, status=state, rule=rule_obj,
                      updated_at=moment),
        ).returning(*[table.c[field] for field in _CONDITION_FIELDS])
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                result = _row(row, _CONDITION_FIELDS)
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def record_alert_occurrence(self, tenant_id: Any = None,
                                      payload: Any = None, *,
                                      condition_id: Any = None,
                                      entity: Any = None,
                                      occurrence_key: Any = None,
                                      occurrence_digest: Any = None,
                                      severity: Any = None,
                                      evidence_ref: Any = None,
                                      observation_digest: Any = None,
                                      edge_id: Any = None, artifact_id: Any = None,
                                      job_id: Any = None, watchlist_item_id: Any = None,
                                      detail: Any = None, first_seen_at: Any = None,
                                      last_seen_at: Any = None,
                                      now: Any = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id if tenant_id is not None
                          else _value(payload, "tenant_id", "organization_id"),
                          "tenant_id")
        cid = _as_uuid(condition_id if condition_id is not None
                       else _value(payload, "condition_id"), "condition_id")
        label = _as_text(entity if entity is not None
                         else _value(payload, "entity", "domain", "target"),
                         "entity", 512)
        moment = self._as_dt(now)
        first = (self._as_dt(first_seen_at) if first_seen_at is not None
                 else self._as_dt(_value(payload, "first_seen_at")) if
                 _value(payload, "first_seen_at") is not None else moment)
        last = (self._as_dt(last_seen_at) if last_seen_at is not None
                else self._as_dt(_value(payload, "last_seen_at", "observed_at")) if
                _value(payload, "last_seen_at", "observed_at") is not None else moment)
        detail_obj = _json_object(detail if detail is not None
                                  else _value(payload, "detail", "metadata"))
        raw_key = (occurrence_key if occurrence_key is not None
                   else _value(payload, "occurrence_key", "dedup_key"))
        key = (_as_text(raw_key, "occurrence_key", 64).lower()
               if raw_key is not None else _digest(canonical_json(
                   [str(tenant), str(cid), label, _iso(first)]
               )))
        raw_digest = (occurrence_digest if occurrence_digest is not None
                      else _value(payload, "occurrence_digest", "content_fingerprint"))
        digest = (_as_text(raw_digest, "occurrence_digest", 64).lower()
                  if raw_digest is not None else _digest(canonical_json(
                      [str(tenant), str(cid), label, detail_obj]
                  )))
        for name, value in (("occurrence_key", key), ("occurrence_digest", digest)):
            if len(value) != 64 or any(char not in _HEX64 for char in value):
                raise ValueError(f"invalid {name}")
        level = _as_text(severity if severity is not None
                         else _value(payload, "severity") or "INFO",
                         "severity", 16).upper()
        if level not in {"INFO", "WARNING", "CRITICAL"}:
            raise ValueError("invalid severity")
        observation = (observation_digest if observation_digest is not None
                       else _value(payload, "observation_digest"))
        ref = (evidence_ref if evidence_ref is not None
               else _value(payload, "evidence_ref", "artifact_ref"))
        values = dict(
            organization_id=tenant,
            occurrence_id=(_as_uuid(_value(payload, "occurrence_id", "id"),
                                    "occurrence_id")
                           if _value(payload, "occurrence_id", "id") is not None
                           else _stable_uuid(key)),
            occurrence_key=key, occurrence_digest=digest, condition_id=cid,
            job_id=(_as_uuid(job_id if job_id is not None
                             else _value(payload, "job_id"), "job_id")
                    if (job_id is not None or _value(payload, "job_id")) else None),
            watchlist_item_id=(_as_uuid(
                watchlist_item_id if watchlist_item_id is not None
                else _value(payload, "watchlist_item_id"), "watchlist_item_id")
                if (watchlist_item_id is not None
                    or _value(payload, "watchlist_item_id")) else None),
            entity=label, severity=level, status=models.ALERT_NEW,
            evidence_ref=_opaque_ref(ref, "evidence_ref"),
            observation_digest=(_as_text(observation, "observation_digest", 64).lower()
                                if observation is not None else None),
            edge_id=(_as_uuid(edge_id if edge_id is not None
                              else _value(payload, "edge_id"), "edge_id")
                     if (edge_id is not None or _value(payload, "edge_id")) else None),
            artifact_id=(_as_uuid(artifact_id if artifact_id is not None
                                  else _value(payload, "artifact_id"), "artifact_id")
                         if (artifact_id is not None
                             or _value(payload, "artifact_id")) else None),
            detail=detail_obj, first_seen_at=first, last_seen_at=last,
            ack_user_id=None, ack_at=None, resolved_at=None,
            resolution_code=None, created_at=moment, updated_at=moment,
        )
        table = models.alert_occurrences
        stmt = pg_insert(table).values(**values).on_conflict_do_update(
            index_elements=["organization_id", "occurrence_key"],
            set_=dict(last_seen_at=last, severity=level, updated_at=moment),
        ).returning(*[table.c[field] for field in _OCCURRENCE_FIELDS])
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                result = _row(row, _OCCURRENCE_FIELDS)
                from core.integrations.service import enqueue_monitoring
                await enqueue_monitoring(session, tenant, result["occurrence_id"])
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def acknowledge_alert(self, tenant_id: Any, occurrence_id: Any,
                                *, user_id: Any = None, now: Any = None
                                ) -> dict[str, Any] | None:
        tenant = _as_uuid(tenant_id, "tenant_id")
        oid = _as_uuid(occurrence_id, "occurrence_id")
        moment = self._as_dt(now)
        actor = _as_uuid(user_id, "user_id") if user_id is not None else None
        table = models.alert_occurrences
        stmt = (
            update(table)
            .where(table.c.organization_id == tenant, table.c.occurrence_id == oid,
                   table.c.status.in_([models.ALERT_NEW, models.ALERT_ACKNOWLEDGED]))
            .values(status=models.ALERT_ACKNOWLEDGED,
                    ack_user_id=func.coalesce(table.c.ack_user_id, actor),
                    ack_at=func.coalesce(table.c.ack_at, moment),
                    updated_at=moment)
            .returning(*[table.c[field] for field in _OCCURRENCE_FIELDS])
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                if row is None:
                    existing = (await session.execute(
                        select(table).where(table.c.organization_id == tenant,
                                            table.c.occurrence_id == oid)
                    )).first()
                    result = None if existing is None else _row(existing, _OCCURRENCE_FIELDS)
                else:
                    result = _row(row, _OCCURRENCE_FIELDS)
                    await self._audit(
                        session, tenant, "monitoring.alert_acknowledged",
                        action="ACKNOWLEDGE", now=moment,
                        target_type="alert_occurrence", target_id=oid,
                        actor_user_id=actor, reason_code="analyst_ack",
                    )
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def resolve_alert(self, tenant_id: Any, occurrence_id: Any, *,
                            user_id: Any = None, resolution_code: Any = None,
                            now: Any = None) -> dict[str, Any] | None:
        tenant = _as_uuid(tenant_id, "tenant_id")
        oid = _as_uuid(occurrence_id, "occurrence_id")
        moment = self._as_dt(now)
        actor = _as_uuid(user_id, "user_id") if user_id is not None else None
        code = (_as_text(resolution_code, "resolution_code", 64).lower()
                if resolution_code is not None else "resolved")
        table = models.alert_occurrences
        stmt = (
            update(table)
            .where(table.c.organization_id == tenant, table.c.occurrence_id == oid,
                   table.c.status.in_([models.ALERT_NEW, models.ALERT_ACKNOWLEDGED]))
            .values(status=models.ALERT_RESOLVED, resolved_at=moment,
                    resolution_code=code,
                    ack_user_id=func.coalesce(table.c.ack_user_id, actor),
                    ack_at=func.coalesce(table.c.ack_at, moment),
                    updated_at=moment)
            .returning(*[table.c[field] for field in _OCCURRENCE_FIELDS])
        )
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                row = (await session.execute(stmt)).first()
                if row is None:
                    existing = (await session.execute(
                        select(table).where(table.c.organization_id == tenant,
                                            table.c.occurrence_id == oid)
                    )).first()
                    result = None if existing is None else _row(existing, _OCCURRENCE_FIELDS)
                else:
                    result = _row(row, _OCCURRENCE_FIELDS)
                    await self._audit(
                        session, tenant, "monitoring.alert_resolved",
                        action="RESOLVE", now=moment,
                        target_type="alert_occurrence", target_id=oid,
                        actor_user_id=actor, reason_code=code,
                    )
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def list_alerts(self, tenant_id: Any, *, status: Any = None,
                          condition_id: Any = None, limit: int = 100,
                          offset: int = 0) -> list[dict[str, Any]]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        maximum = _as_int(limit, "limit", 1)
        skip = _as_int(offset, "offset", 0)
        table = models.alert_occurrences
        stmt = select(table).where(table.c.organization_id == tenant)
        if status is not None:
            stmt = stmt.where(table.c.status == _as_text(status, "status", 16).upper())
        if condition_id is not None:
            stmt = stmt.where(table.c.condition_id == _as_uuid(condition_id, "condition_id"))
        stmt = stmt.order_by(table.c.created_at.desc(), table.c.occurrence_id).limit(
            maximum).offset(skip)
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                rows = (await session.execute(stmt)).all()
                occurrences = [_row(row, _OCCURRENCE_FIELDS) for row in rows]
                # DEMO-02: occurrences carry no kind/event fields of their
                # own; enrich from the defining condition so the inbox DTO
                # can classify the event instead of defaulting every alert
                # to "unclassified".
                condition_ids = {
                    str(item.get("condition_id"))
                    for item in occurrences if item.get("condition_id") is not None
                }
                conditions: dict[str, dict[str, Any]] = {}
                if condition_ids:
                    cond_table = models.alert_conditions
                    cond_rows = (await session.execute(
                        select(cond_table).where(
                            cond_table.c.organization_id == tenant,
                            cond_table.c.condition_id.in_(
                                [_as_uuid(cid, "condition_id") for cid in condition_ids]
                            ),
                        )
                    )).all()
                    conditions = {}
                    for row in cond_rows:
                        record = _row(row, _CONDITION_FIELDS)
                        conditions[str(record["condition_id"])] = record
                await session.commit()
                return [_enrich_alert_occurrence(item, conditions.get(str(item.get("condition_id"))))
                        for item in occurrences]
            except Exception:
                await self._rollback(session)
                raise

    async def alert_history(self, tenant_id: Any, *, condition_id: Any = None,
                            occurrence_id: Any = None, limit: int = 100
                            ) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        maximum = _as_int(limit, "limit", 1)
        table = models.alert_occurrences
        audit_table = models.monitoring_audit
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                if occurrence_id is not None:
                    oid = _as_uuid(occurrence_id, "occurrence_id")
                    row = (await session.execute(
                        select(table).where(table.c.organization_id == tenant,
                                            table.c.occurrence_id == oid)
                    )).first()
                    events = (await session.execute(
                        select(audit_table)
                        .where(audit_table.c.organization_id == tenant,
                               audit_table.c.target_id == oid)
                        .order_by(audit_table.c.created_at.desc()).limit(maximum)
                    )).all()
                    result = {
                        "occurrence": None if row is None else _row(row, _OCCURRENCE_FIELDS),
                        "audit": [_row(item, _AUDIT_FIELDS) for item in events],
                    }
                else:
                    query = select(table).where(table.c.organization_id == tenant)
                    if condition_id is not None:
                        query = query.where(
                            table.c.condition_id == _as_uuid(condition_id, "condition_id")
                        )
                    rows = (await session.execute(
                        query.order_by(table.c.last_seen_at.desc()).limit(maximum)
                    )).all()
                    events = (await session.execute(
                        select(audit_table)
                        .where(audit_table.c.organization_id == tenant)
                        .order_by(audit_table.c.created_at.desc()).limit(maximum)
                    )).all()
                    result = {
                        "occurrences": [_row(item, _OCCURRENCE_FIELDS) for item in rows],
                        "audit": [_row(item, _AUDIT_FIELDS) for item in events],
                    }
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise

    async def audit(self, tenant_id: Any, event_type: Any, *, action: Any = None,
                    target_type: Any = None, target_id: Any = None,
                    reason_code: Any = None, detail: Any = None,
                    actor: Any = "system", actor_user_id: Any = None,
                    now: Any = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        moment = self._as_dt(now)
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                result = await self._audit(
                    session, tenant, _as_text(event_type, "event_type", 64),
                    action=_as_text(action or "RECORD", "action", 64),
                    now=moment, target_type=target_type, target_id=target_id,
                    reason_code=reason_code, detail=detail, actor=actor,
                    actor_user_id=actor_user_id,
                )
                await session.commit()
                return result
            except Exception:
                await self._rollback(session)
                raise


__all__ = [
    "MonitoringAuthorizationError", "MonitoringConflict", "MonitoringStore",
    "MonitoringStoreError", "canonical_json",
]
