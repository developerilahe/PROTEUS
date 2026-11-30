"""DIE-14 raw-SQL case store.

References are stored, never evidence payloads. Every session binds the
transaction-local tenant context before touching a table; FORCE RLS is the
second line of defence. Retrieval rechecks evidence retention/availability and
reports unavailable references explicitly instead of fabricating content.
"""
from __future__ import annotations

import hashlib
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Mapping

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core.cases.models import (
    CaseActivity,
    CaseComment,
    CaseError,
    CaseEvidenceLink,
    CaseNotFoundError,
    CasePermissionError,
    CaseRecord,
    CaseTask,
    CaseVersionConflict,
)

_CASE_COLUMNS = (
    "id", "organization_id", "case_id", "title", "description",
    "creator_user_id", "assignee_user_id", "status", "priority",
    "disposition", "justification", "version", "source_alert_id",
    "source_investigation_id", "created_at", "updated_at", "closed_at",
    "archived_at",
)
_CASE_SELECT = ", ".join(_CASE_COLUMNS)

# Availability rechecks. Only a boolean sentinel is selected: no evidence value
# ever crosses into the case store.
_EVIDENCE_SOURCES: dict[str, dict[str, Any]] = {
    "observation": {
        "table": "evidence_observations", "column": "identity_digest",
        "kind": "digest", "active": "lifecycle_status = 'ACTIVE'",
        "retention": True,
    },
    "artifact": {
        "table": "intel_artifacts", "column": "artifact_id", "kind": "uuid",
        "active": "retention_status = 'ACTIVE'", "retention": True,
    },
    "investigation": {
        "table": "scans", "column": "id", "kind": "uuid",
        "active": "true", "retention": False,
    },
    "finding": {
        "table": "scan_findings", "column": "id", "kind": "uuid",
        "active": "true", "retention": False,
    },
    "entity": {
        "table": "relationship_clusters", "column": "cluster_id",
        "kind": "uuid", "active": "status = 'ACTIVE'", "retention": False,
    },
    "alert": {
        "table": "alert_occurrences", "column": "occurrence_id",
        "kind": "uuid", "active": "true", "retention": False,
    },
}


def idempotency_hash(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(str(part) for part in parts).encode()).hexdigest()


class CaseStore:
    def __init__(self, sessions: Any = None, *, now_fn: Any = None) -> None:
        self._sessions = sessions
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))

    def now(self) -> datetime:
        value = self._now_fn()
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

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
        raise TypeError("unsupported case session source")

    @staticmethod
    async def _bind(
        session: AsyncSession, org: uuid.UUID, user: uuid.UUID | None = None
    ) -> None:
        await session.execute(
            text("SELECT set_config('app.current_organization_id', :org, true)"),
            {"org": str(org)},
        )
        if user is not None:
            await session.execute(
                text("SELECT set_config('app.current_user_id', :user, true)"),
                {"user": str(user)},
            )

    @staticmethod
    def _case(row: Mapping[str, Any]) -> CaseRecord:
        return CaseRecord(**{
            key: row[key] for key in _CASE_COLUMNS
        })

    async def _fetch(
        self, session: AsyncSession, org: uuid.UUID, case_id: uuid.UUID
    ) -> CaseRecord | None:
        row = (
            await session.execute(
                text(f"SELECT {_CASE_SELECT} FROM public.analyst_cases "
                     "WHERE organization_id = :org AND case_id = :cid"),
                {"org": str(org), "cid": str(case_id)},
            )
        ).mappings().first()
        return self._case(row) if row is not None else None

    async def _existing_for_creation(
        self, session: AsyncSession, org: uuid.UUID, hash_value: str | None,
        alert_id: str | None,
    ) -> CaseRecord | None:
        if hash_value is None and alert_id is None:
            return None
        row = (
            await session.execute(
                text(f"SELECT {_CASE_SELECT} FROM public.analyst_cases "
                     "WHERE organization_id = :org "
                     "AND ((CAST(:hash AS text) IS NOT NULL AND idempotency_key_hash = :hash) "
                     "OR (CAST(:alert AS text) IS NOT NULL AND source_alert_id = :alert)) "
                     "ORDER BY created_at, id LIMIT 1"),
                {"org": str(org), "hash": hash_value, "alert": alert_id},
            )
        ).mappings().first()
        return self._case(row) if row is not None else None

    async def assert_active_member(
        self, org: uuid.UUID, user: uuid.UUID | None
    ) -> str:
        """Re-read membership on every operation; revocation takes effect at once."""
        if user is None:
            raise CasePermissionError("an authenticated member is required")
        async with self._session() as session:
            await self._bind(session, org, user)
            role = (
                await session.execute(
                    text("SELECT role FROM public.organization_memberships "
                         "WHERE organization_id = :org AND user_id = :user "
                         "AND status = 'active'"),
                    {"org": str(org), "user": str(user)},
                )
            ).scalar_one_or_none()
        if role not in ("owner", "admin", "member", "viewer"):
            raise CasePermissionError("membership is not active")
        return str(role)

    async def create_case(
        self, *, org: uuid.UUID, case_id: uuid.UUID, title: str,
        description: str, creator: uuid.UUID | None, assignee: uuid.UUID | None,
        priority: str, source_alert_id: str | None,
        source_investigation_id: uuid.UUID | None,
        hash_value: str | None, metadata: Mapping[str, Any],
        actor: uuid.UUID | None,
    ) -> tuple[CaseRecord, bool]:
        import json

        async with self._session() as session:
            await self._bind(session, org, actor or creator)
            existing = await self._existing_for_creation(
                session, org, hash_value, source_alert_id
            )
            if existing is not None:
                return existing, False
            try:
                row = (
                    await session.execute(
                        text(
                            f"INSERT INTO public.analyst_cases "
                            f"(organization_id, case_id, title, description, "
                            f"creator_user_id, assignee_user_id, priority, "
                            f"status, source_alert_id, source_investigation_id, "
                            f"idempotency_key_hash, metadata) "
                            f"VALUES (:org, :cid, :title, :description, :creator, "
                            f":assignee, :priority, 'OPEN', :alert, :inv, :hash, "
                            f"CAST(:metadata AS jsonb)) "
                            f"ON CONFLICT DO NOTHING RETURNING {_CASE_SELECT}"
                        ),
                        {
                            "org": str(org), "cid": str(case_id), "title": title,
                            "description": description,
                            "creator": str(creator) if creator else None,
                            "assignee": str(assignee) if assignee else None,
                            "priority": priority, "alert": source_alert_id,
                            "inv": str(source_investigation_id) if source_investigation_id else None,
                            "hash": hash_value,
                            "metadata": json.dumps(dict(metadata), sort_keys=True),
                        },
                    )
                ).mappings().first()
                if row is None:
                    await session.rollback()
                    await self._bind(session, org, actor or creator)
                    existing = await self._existing_for_creation(
                        session, org, hash_value, source_alert_id
                    )
                    if existing is None:
                        raise CaseError("case creation was not persisted")
                    return existing, False
                await self._activity(
                    session, org, case_id, actor or creator, "CASE_CREATED",
                    {}, {"status": "OPEN", "priority": priority},
                    {"source": "alert" if source_alert_id else "analyst"},
                )
                await session.commit()
                return self._case(row), True
            except IntegrityError:
                await session.rollback()
                await self._bind(session, org, actor or creator)
                existing = await self._existing_for_creation(
                    session, org, hash_value, source_alert_id
                )
                if existing is None:
                    raise CaseError("case creation conflicted with no case")
                return existing, False

    async def get_case(
        self, org: uuid.UUID, case_id: uuid.UUID, *, user: uuid.UUID | None = None
    ) -> CaseRecord:
        async with self._session() as session:
            await self._bind(session, org, user)
            record = await self._fetch(session, org, case_id)
        if record is None:
            raise CaseNotFoundError("case not found")
        return record

    async def list_cases(
        self, org: uuid.UUID, *, status: str | None = None,
        priority: str | None = None, assignee: uuid.UUID | None = None,
        limit: int = 20, offset: int = 0, user: uuid.UUID | None = None,
    ) -> list[CaseRecord]:
        clauses = ["organization_id = :org"]
        params: dict[str, Any] = {
            "org": str(org), "limit": int(limit), "offset": int(offset),
        }
        if status is not None:
            clauses.append("status = :status")
            params["status"] = str(status)
        if priority is not None:
            clauses.append("priority = :priority")
            params["priority"] = str(priority)
        if assignee is not None:
            clauses.append("assignee_user_id = :assignee")
            params["assignee"] = str(assignee)
        async with self._session() as session:
            await self._bind(session, org, user)
            rows = (
                await session.execute(
                    text(f"SELECT {_CASE_SELECT} FROM public.analyst_cases "
                         f"WHERE {' AND '.join(clauses)} "
                         "ORDER BY updated_at DESC, id DESC "
                         "LIMIT :limit OFFSET :offset"),
                    params,
                )
            ).mappings().all()
        return [self._case(row) for row in rows]

    async def mutate_case(
        self, *, org: uuid.UUID, case_id: uuid.UUID, expected_version: int,
        changes: Mapping[str, Any], actor: uuid.UUID | None,
        events: list[tuple[str, dict[str, Any]]],
    ) -> CaseRecord:
        """Optimistic update: a stale version never overwrites a decision.

        An empty ``changes`` mapping records activity only; it still bumps the
        version so concurrent writers cannot lose an audit event.
        """
        allowed = {
            "title", "description", "assignee_user_id", "status", "priority",
            "disposition", "justification", "closed_at", "archived_at",
        }
        unknown = set(changes) - allowed
        if unknown:
            raise CaseError("unsupported case field")
        assignments = []
        params: dict[str, Any] = {
            "org": str(org), "cid": str(case_id),
            "expected": int(expected_version),
        }
        for index, (name, value) in enumerate(changes.items()):
            params[f"v{index}"] = value
            assignments.append(f"{name} = :v{index}")
        assignments.append("version = version + 1")
        assignments.append("updated_at = now()")
        async with self._session() as session:
            await self._bind(session, org, actor)
            current = await self._fetch(session, org, case_id)
            if current is None:
                raise CaseNotFoundError("case not found")
            if current.archived:
                raise CaseError("case is archived")
            row = (
                await session.execute(
                    text(f"UPDATE public.analyst_cases "
                         f"SET {', '.join(assignments)} "
                         "WHERE organization_id = :org AND case_id = :cid "
                         "AND version = :expected AND archived_at IS NULL "
                         f"RETURNING {_CASE_SELECT}"),
                    params,
                )
            ).mappings().first()
            if row is None:
                await session.rollback()
                raise CaseVersionConflict("case version is stale")
            old_state = {
                "status": current.status, "priority": current.priority,
                "disposition": current.disposition,
                "assignee": str(current.assignee_user_id) if current.assignee_user_id else None,
                "version": current.version,
            }
            new_state = {
                key: (str(value) if isinstance(value, uuid.UUID) else value)
                for key, value in changes.items() if key in old_state
            }
            new_state["version"] = current.version + 1
            for event_type, detail in events:
                await self._activity(
                    session, org, case_id, actor, event_type,
                    old_state, new_state, detail,
                )
            await session.commit()
            return self._case(row)

    async def _activity(
        self, session: AsyncSession, org: uuid.UUID, case_id: uuid.UUID,
        actor: uuid.UUID | None, event_type: str,
        old_state: Mapping[str, Any], new_state: Mapping[str, Any],
        detail: Mapping[str, Any],
    ) -> None:
        # Only codes and opaque selectors; justification/comment/body text is
        # never copied into the audit trail.
        safe_detail = {
            str(key)[:48]: str(value)[:120] if not isinstance(value, (int, bool)) else value
            for key, value in dict(detail).items()
            if str(key) not in {"justification", "body", "description", "title"}
        }
        await session.execute(
            text("INSERT INTO public.analyst_case_activity "
                 "(organization_id, case_id, actor_user_id, event_type, "
                 "old_state, new_state, detail) "
                 "VALUES (:org, :cid, :actor, :event, "
                 "CAST(:old AS jsonb), CAST(:new AS jsonb), "
                 "CAST(:detail AS jsonb))"),
            {
                "org": str(org), "cid": str(case_id),
                "actor": str(actor) if actor else None,
                "event": event_type[:48],
                "old": _json(old_state), "new": _json(new_state),
                "detail": _json(safe_detail),
            },
        )

    async def list_activity(
        self, org: uuid.UUID, case_id: uuid.UUID, *, limit: int,
        user: uuid.UUID | None = None,
    ) -> list[CaseActivity]:
        async with self._session() as session:
            await self._bind(session, org, user)
            rows = (
                await session.execute(
                    text("SELECT id, case_id, actor_user_id, event_type, "
                         "old_state, new_state, detail, created_at "
                         "FROM public.analyst_case_activity "
                         "WHERE organization_id = :org AND case_id = :cid "
                         "ORDER BY created_at DESC, id DESC LIMIT :limit"),
                    {"org": str(org), "cid": str(case_id), "limit": int(limit)},
                )
            ).mappings().all()
        return [CaseActivity(**dict(row)) for row in rows]

    async def add_comment(
        self, org: uuid.UUID, case_id: uuid.UUID, author: uuid.UUID | None,
        body: str, *, max_comments: int,
    ) -> CaseComment:
        import json

        async with self._session() as session:
            await self._bind(session, org, author)
            await session.execute(
                text("SELECT id FROM public.analyst_cases WHERE organization_id = :org "
                     "AND case_id = :cid FOR UPDATE"),
                {"org": str(org), "cid": str(case_id)},
            )
            count = (
                await session.execute(
                    text("SELECT count(*) FROM public.analyst_case_comments "
                         "WHERE organization_id = :org AND case_id = :cid"),
                    {"org": str(org), "cid": str(case_id)},
                )
            ).scalar_one()
            if int(count) >= max_comments:
                raise CaseError("comment limit reached")
            row = (
                await session.execute(
                    text("INSERT INTO public.analyst_case_comments "
                         "(organization_id, case_id, author_user_id, body) "
                         "VALUES (:org, :cid, :author, :body) "
                         "RETURNING id, case_id, author_user_id, body, created_at"),
                    {"org": str(org), "cid": str(case_id),
                     "author": str(author) if author else None, "body": body},
                )
            ).mappings().first()
            await session.commit()
        return CaseComment(**dict(row))

    async def list_comments(
        self, org: uuid.UUID, case_id: uuid.UUID, *, limit: int,
        user: uuid.UUID | None = None,
    ) -> list[CaseComment]:
        async with self._session() as session:
            await self._bind(session, org, user)
            rows = (
                await session.execute(
                    text("SELECT id, case_id, author_user_id, body, created_at "
                         "FROM public.analyst_case_comments "
                         "WHERE organization_id = :org AND case_id = :cid "
                         "ORDER BY created_at DESC, id DESC LIMIT :limit"),
                    {"org": str(org), "cid": str(case_id), "limit": int(limit)},
                )
            ).mappings().all()
        return [CaseComment(**dict(row)) for row in rows]

    async def add_task(
        self, *, org: uuid.UUID, case_id: uuid.UUID, actor: uuid.UUID | None,
        task_id: uuid.UUID, title: str, description: str,
        assignee: uuid.UUID | None, max_tasks: int,
    ) -> CaseTask:
        async with self._session() as session:
            await self._bind(session, org, actor)
            await session.execute(
                text("SELECT id FROM public.analyst_cases WHERE organization_id = :org "
                     "AND case_id = :cid FOR UPDATE"),
                {"org": str(org), "cid": str(case_id)},
            )
            count = (
                await session.execute(
                    text("SELECT count(*) FROM public.analyst_case_tasks "
                         "WHERE organization_id = :org AND case_id = :cid"),
                    {"org": str(org), "cid": str(case_id)},
                )
            ).scalar_one()
            if int(count) >= max_tasks:
                raise CaseError("task limit reached")
            row = (
                await session.execute(
                    text("INSERT INTO public.analyst_case_tasks "
                         "(organization_id, case_id, task_id, title, description, "
                         "created_by_user_id, assignee_user_id) "
                         "VALUES (:org, :cid, :task, :title, :description, :actor, :assignee) "
                         "RETURNING id, task_id, case_id, title, description, "
                         "assignee_user_id, completed, completed_by_user_id, "
                         "completed_at, version, created_at"),
                    {
                        "org": str(org), "cid": str(case_id), "task": str(task_id),
                        "title": title, "description": description,
                        "actor": str(actor) if actor else None,
                        "assignee": str(assignee) if assignee else None,
                    },
                )
            ).mappings().first()
            await self._activity(
                session, org, case_id, actor, "TASK_ADDED", {},
                {"task": str(task_id)}, {"action": "task_added"},
            )
            await session.commit()
        return CaseTask(**dict(row))

    async def complete_task(
        self, *, org: uuid.UUID, case_id: uuid.UUID, task_id: uuid.UUID,
        actor: uuid.UUID | None, expected_version: int | None,
    ) -> CaseTask:
        clauses = ("organization_id = :org AND case_id = :cid AND task_id = :task "
                   "AND completed = false")
        params: dict[str, Any] = {
            "org": str(org), "cid": str(case_id), "task": str(task_id),
            "actor": str(actor) if actor else None,
        }
        if expected_version is not None:
            clauses += " AND version = :expected"
            params["expected"] = int(expected_version)
        async with self._session() as session:
            await self._bind(session, org, actor)
            row = (
                await session.execute(
                    text(f"UPDATE public.analyst_case_tasks SET completed = true, "
                         "completed_by_user_id = :actor, completed_at = now(), "
                         "version = version + 1, updated_at = now() "
                         f"WHERE {clauses} "
                         "RETURNING id, task_id, case_id, title, description, "
                         "assignee_user_id, completed, completed_by_user_id, "
                         "completed_at, version, created_at"),
                    params,
                )
            ).mappings().first()
            if row is None:
                existing = (
                    await session.execute(
                        text("SELECT completed FROM public.analyst_case_tasks "
                             "WHERE organization_id = :org AND case_id = :cid "
                             "AND task_id = :task"),
                        {"org": str(org), "cid": str(case_id), "task": str(task_id)},
                    )
                ).scalar_one_or_none()
                if existing is None:
                    raise CaseNotFoundError("task not found")
                # Repeating completion is idempotent; a stale version is not
                # silently ignored when the task is still open.
                if existing is False and expected_version is not None:
                    raise CaseVersionConflict("task version is stale")
                existing_row = (
                    await session.execute(
                        text("SELECT id, task_id, case_id, title, description, "
                             "assignee_user_id, completed, completed_by_user_id, "
                             "completed_at, version, created_at "
                             "FROM public.analyst_case_tasks "
                             "WHERE organization_id = :org AND case_id = :cid "
                             "AND task_id = :task"),
                        {"org": str(org), "cid": str(case_id), "task": str(task_id)},
                    )
                ).mappings().one()
                return CaseTask(**dict(existing_row))
            await self._activity(
                session, org, case_id, actor, "TASK_COMPLETED", {},
                {"task": str(task_id)}, {"action": "task_completed"},
            )
            await session.commit()
        return CaseTask(**dict(row))

    async def list_tasks(
        self, org: uuid.UUID, case_id: uuid.UUID, *, limit: int,
        user: uuid.UUID | None = None,
    ) -> list[CaseTask]:
        async with self._session() as session:
            await self._bind(session, org, user)
            rows = (
                await session.execute(
                    text("SELECT id, task_id, case_id, title, description, "
                         "assignee_user_id, completed, completed_by_user_id, "
                         "completed_at, version, created_at "
                         "FROM public.analyst_case_tasks "
                         "WHERE organization_id = :org AND case_id = :cid "
                         "ORDER BY created_at, id LIMIT :limit"),
                    {"org": str(org), "cid": str(case_id), "limit": int(limit)},
                )
            ).mappings().all()
        return [CaseTask(**dict(row)) for row in rows]

    @staticmethod
    async def _evidence_available(
        session: AsyncSession, org: uuid.UUID, kind: str, ref: str
    ) -> tuple[bool, str | None]:
        source = _EVIDENCE_SOURCES.get(kind)
        if source is None:
            return False, "unsupported_evidence_kind"
        if source["kind"] == "uuid":
            try:
                uuid.UUID(ref)
            except (ValueError, AttributeError, TypeError):
                return False, "invalid_evidence_reference"
        elif kind == "observation":
            import re
            if not re.fullmatch(r"[0-9a-f]{64}", ref or ""):
                return False, "invalid_evidence_reference"
        tail = ""
        if source["retention"]:
            tail = " AND deleted_at IS NULL AND (retention_until IS NULL OR retention_until > now())"
        sql = (
            f"SELECT 1 FROM public.{source['table']} "
            f"WHERE organization_id = :org AND {source['column']} = :ref "
            f"AND {source['active']}{tail} LIMIT 1"
        )
        try:
            row = (
                await session.execute(text(sql), {"org": str(org), "ref": ref})
            ).first()
        except Exception:  # noqa: BLE001 - missing table/column is unavailable
            return False, "evidence_source_unavailable"
        if row is None:
            return False, "evidence_not_available"
        return True, None

    async def add_evidence(
        self, *, org: uuid.UUID, case_id: uuid.UUID, actor: uuid.UUID | None,
        evidence_id: uuid.UUID, kind: str, ref: str, digest: str | None,
        max_evidence: int,
    ) -> CaseEvidenceLink:
        async with self._session() as session:
            await self._bind(session, org, actor)
            await session.execute(
                text("SELECT id FROM public.analyst_cases WHERE organization_id = :org "
                     "AND case_id = :cid FOR UPDATE"),
                {"org": str(org), "cid": str(case_id)},
            )
            count = (
                await session.execute(
                    text("SELECT count(*) FROM public.analyst_case_evidence "
                         "WHERE organization_id = :org AND case_id = :cid"),
                    {"org": str(org), "cid": str(case_id)},
                )
            ).scalar_one()
            if int(count) >= max_evidence:
                raise CaseError("evidence link limit reached")
            available, _ = await self._evidence_available(session, org, kind, ref)
            row = (
                await session.execute(
                    text("INSERT INTO public.analyst_case_evidence "
                         "(organization_id, case_id, evidence_id, evidence_kind, "
                         "evidence_ref, digest, added_by_user_id) "
                         "VALUES (:org, :cid, :eid, :kind, :ref, :digest, :actor) "
                         "ON CONFLICT (organization_id, case_id, evidence_kind, evidence_ref) "
                         "DO NOTHING "
                         "RETURNING id, case_id, evidence_kind, evidence_ref, digest, created_at"),
                    {
                        "org": str(org), "cid": str(case_id), "eid": str(evidence_id),
                        "kind": kind, "ref": ref, "digest": digest,
                        "actor": str(actor) if actor else None,
                    },
                )
            ).mappings().first()
            if row is None:
                row = (
                    await session.execute(
                        text("SELECT id, case_id, evidence_kind, evidence_ref, digest, "
                             "created_at FROM public.analyst_case_evidence "
                             "WHERE organization_id = :org AND case_id = :cid "
                             "AND evidence_kind = :kind AND evidence_ref = :ref"),
                        {"org": str(org), "cid": str(case_id), "kind": kind, "ref": ref},
                    )
                ).mappings().one()
            await self._activity(
                session, org, case_id, actor, "EVIDENCE_LINKED", {},
                {"evidence": str(evidence_id)},
                {"kind": kind, "available_at_link": available},
            )
            await session.commit()
        return CaseEvidenceLink(**dict(row), available=available,
                                unavailable_reason=None if available else "evidence_not_available")

    async def list_evidence(
        self, org: uuid.UUID, case_id: uuid.UUID, *, limit: int,
        user: uuid.UUID | None = None,
    ) -> list[CaseEvidenceLink]:
        async with self._session() as session:
            await self._bind(session, org, user)
            rows = (
                await session.execute(
                    text("SELECT id, case_id, evidence_kind, evidence_ref, digest, "
                         "created_at FROM public.analyst_case_evidence "
                         "WHERE organization_id = :org AND case_id = :cid "
                         "ORDER BY created_at, id LIMIT :limit"),
                    {"org": str(org), "cid": str(case_id), "limit": int(limit)},
                )
            ).mappings().all()
            links: list[CaseEvidenceLink] = []
            for row in rows:
                ref = str(row["evidence_ref"])
                available, reason = await self._evidence_available(
                    session, org, str(row["evidence_kind"]), ref
                )
                links.append(CaseEvidenceLink(
                    **dict(row), available=available, unavailable_reason=reason,
                ))
        return links

    async def remove_evidence(
        self, org: uuid.UUID, case_id: uuid.UUID, evidence_id: uuid.UUID,
        actor: uuid.UUID | None,
    ) -> bool:
        async with self._session() as session:
            await self._bind(session, org, actor)
            result = await session.execute(
                text("DELETE FROM public.analyst_case_evidence "
                     "WHERE organization_id = :org AND case_id = :cid AND evidence_id = :eid"),
                {"org": str(org), "cid": str(case_id), "eid": str(evidence_id)},
            )
            if result.rowcount == 0:
                raise CaseNotFoundError("evidence link not found")
            await self._activity(
                session, org, case_id, actor, "EVIDENCE_UNLINKED", {},
                {"evidence": str(evidence_id)}, {"action": "evidence_unlinked"},
            )
            await session.commit()
        return True


def _json(value: Mapping[str, Any]) -> str:
    import json
    return json.dumps(dict(value), sort_keys=True, default=str)
