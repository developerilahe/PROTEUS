"""DIE-14 case service: authorization, lifecycle orchestration and DTO shaping."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

from . import lifecycle, permissions
from .models import (
    DESCRIPTION_MAX, JUSTIFICATION_MAX, MAX_ACTIVITY, MAX_COMMENTS,
    MAX_EVIDENCE, MAX_PAGE, MAX_TASKS, COMMENT_MAX, EVIDENCE_REF_MAX,
    TASK_DESCRIPTION_MAX, TASK_TITLE_MAX, TITLE_MAX,
    CaseAction, CaseError, CaseValidationError,
)
from persistence.case_store import CaseStore, idempotency_hash


def _text(value: Any, limit: int, *, required: bool = False, field: str = "value") -> str:
    if value is None:
        if required:
            raise CaseValidationError(f"{field} is required")
        return ""
    if not isinstance(value, str):
        raise CaseValidationError(f"{field} must be a string")
    cleaned = value.strip()
    if len(cleaned) > limit:
        raise CaseValidationError(f"{field} exceeds {limit} characters")
    if required and not cleaned:
        raise CaseValidationError(f"{field} must not be empty")
    return cleaned


def _uuid(value: Any, *, field: str) -> uuid.UUID | None:
    if value is None or value == "":
        return None
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        raise CaseValidationError(f"{field} must be a UUID") from None


def _record(value: Any) -> dict[str, Any]:
    return {
        key: (str(item) if isinstance(item, uuid.UUID) else
              item.isoformat() if isinstance(item, datetime) else item)
        for key, item in vars(value).items()
    }


class CaseService:
    def __init__(self, store: CaseStore) -> None:
        self.store = store

    async def _authorize(
        self, org: uuid.UUID, actor: uuid.UUID | None, action: CaseAction
    ) -> str:
        # Role is re-read from live membership on every call: revocation is
        # effective even for a previously authenticated request context.
        role = await self.store.assert_active_member(org, actor)
        permissions.require(role, action)
        return role

    async def create_case(
        self, *, org: uuid.UUID, actor: uuid.UUID | None,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.CREATE)
        title = _text(payload.get("title"), TITLE_MAX, required=True, field="title")
        description = _text(payload.get("description"), DESCRIPTION_MAX, field="description")
        assignee = _uuid(payload.get("assignee_id"), field="assignee_id")
        investigation = _uuid(payload.get("investigation_id"), field="investigation_id")
        alert_id = _text(payload.get("alert_id"), 128, field="alert_id") or None
        priority = lifecycle.validate_priority(
            payload.get("priority"), default=lifecycle.CasePriority.MEDIUM
        ).value
        request_key = _text(payload.get("idempotency_key"), 128, field="idempotency_key") or None
        if alert_id:
            hash_value = idempotency_hash("alert", str(org), alert_id)
        elif request_key:
            hash_value = idempotency_hash("request", str(org), str(actor), request_key)
        else:
            hash_value = None
        metadata_in = payload.get("metadata") or {}
        if not isinstance(metadata_in, Mapping):
            raise CaseValidationError("metadata must be an object")
        metadata = {
            str(key)[:40]: _text(value, 200, field="metadata")
            for key, value in list(metadata_in.items())[:16]
        }
        record, created = await self.store.create_case(
            org=org, case_id=uuid.uuid4(), title=title, description=description,
            creator=actor, assignee=assignee, priority=priority,
            source_alert_id=alert_id, source_investigation_id=investigation,
            hash_value=hash_value, metadata=metadata, actor=actor,
        )
        return {"case": _record(record), "created": created}

    async def list_cases(
        self, *, org: uuid.UUID, actor: uuid.UUID | None,
        status: str | None = None, priority: str | None = None,
        assignee: uuid.UUID | None = None, limit: int = 20, offset: int = 0,
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.READ)
        if status is not None:
            status = lifecycle.validate_status(str(status)).value
        if priority is not None:
            priority = lifecycle.validate_priority(str(priority)).value
        limit = max(1, min(int(limit), MAX_PAGE))
        offset = max(0, min(int(offset), 100_000))
        records = await self.store.list_cases(
            org, status=status, priority=priority, assignee=assignee,
            limit=limit, offset=offset, user=actor,
        )
        return {"items": [_record(item) for item in records],
                "limit": limit, "offset": offset}

    async def get_case(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.READ)
        return {"case": _record(await self.store.get_case(org, case_id, user=actor))}

    async def patch_case(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        expected_version: int, payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.TRANSITION)
        current = await self.store.get_case(org, case_id, user=actor)
        changes: dict[str, Any] = {}
        events: list[tuple[str, dict[str, Any]]] = []
        if "title" in payload:
            changes["title"] = _text(payload["title"], TITLE_MAX, required=True, field="title")
        if "description" in payload:
            changes["description"] = _text(payload["description"], DESCRIPTION_MAX, field="description")
        if payload.get("priority") is not None:
            decision = lifecycle.decide(
                current_status=current.status, current_priority=current.priority,
                target_status=None, target_priority=str(payload["priority"]),
                disposition=None, justification=payload.get("justification"),
                evidence_ids=None, escalated_by=str(actor) if actor else None,
            )
            changes.update(decision.changes)
            events.extend(decision.events)
        if changes:
            events.append(("CASE_UPDATED", {"fields": sorted(changes.keys())}))
        record = await self.store.mutate_case(
            org=org, case_id=case_id, expected_version=int(expected_version),
            changes=changes, actor=actor, events=events,
        )
        return {"case": _record(record)}

    async def assign_case(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        expected_version: int, assignee_id: uuid.UUID | None,
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.ASSIGN)
        current = await self.store.get_case(org, case_id, user=actor)
        if assignee_id is not None:
            role = await self.store.assert_active_member(org, assignee_id)
            if role not in ("owner", "admin", "member"):
                raise CaseValidationError("assignee must be an active non-viewer member")
        record = await self.store.mutate_case(
            org=org, case_id=case_id, expected_version=int(expected_version),
            changes={"assignee_user_id": assignee_id}, actor=actor,
            events=[("ASSIGNEE_CHANGED", {
                "from": str(current.assignee_user_id) if current.assignee_user_id else None,
                "to": str(assignee_id) if assignee_id else None,
            })],
        )
        return {"case": _record(record)}

    async def transition_case(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        expected_version: int, payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.TRANSITION)
        if payload.get("disposition") is not None:
            await self._authorize(org, actor, CaseAction.DISPOSITION)
        current = await self.store.get_case(org, case_id, user=actor)
        justification = _text(payload.get("justification"), JUSTIFICATION_MAX,
                              field="justification") or None
        evidence_ids = [
            _text(value, EVIDENCE_REF_MAX, field="evidence_ids") or ""
            for value in list(payload.get("evidence_ids") or [])[:MAX_EVIDENCE]
        ]
        evidence_ids = [value for value in evidence_ids if value]
        links = await self.store.list_evidence(
            org, case_id, limit=MAX_EVIDENCE, user=actor
        )
        available = frozenset(
            link.evidence_ref for link in links if link.available
        ) | frozenset(str(link.id) for link in links if link.available)
        decision = lifecycle.decide(
            current_status=current.status, current_priority=current.priority,
            target_status=payload.get("to_status"),
            target_priority=payload.get("priority"),
            disposition=payload.get("disposition"),
            justification=justification, evidence_ids=evidence_ids,
            available_evidence_ids=available,
            escalated_by=str(actor) if actor else None,
        )
        changes = dict(decision.changes)
        if changes.get("closed_at") == "__now__":
            changes["closed_at"] = datetime.now(timezone.utc)
        record = await self.store.mutate_case(
            org=org, case_id=case_id, expected_version=int(expected_version),
            changes=changes, actor=actor, events=decision.events,
        )
        return {"case": _record(record)}

    async def add_comment(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        body: str,
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.COMMENT)
        current = await self.store.get_case(org, case_id, user=actor)
        if current.archived:
            raise CaseError("case is archived")
        comment = await self.store.add_comment(
            org, case_id, actor,
            _text(body, COMMENT_MAX, required=True, field="body"),
            max_comments=MAX_COMMENTS,
        )
        await self.store.mutate_case(
            org=org, case_id=case_id, expected_version=current.version,
            changes={}, actor=actor,
            events=[("COMMENT_ADDED", {"action": "comment_added"})],
        )
        return {"comment": _record(comment)}

    async def list_comments(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        limit: int = 20,
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.READ)
        return {"items": [_record(item) for item in await self.store.list_comments(
            org, case_id, limit=max(1, min(int(limit), MAX_PAGE)), user=actor
        )]}

    async def add_task(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.COMMENT)
        current = await self.store.get_case(org, case_id, user=actor)
        if current.archived:
            raise CaseError("case is archived")
        task = await self.store.add_task(
            org=org, case_id=case_id, actor=actor, task_id=uuid.uuid4(),
            title=_text(payload.get("title"), TASK_TITLE_MAX, required=True, field="title"),
            description=_text(payload.get("description"), TASK_DESCRIPTION_MAX, field="description"),
            assignee=_uuid(payload.get("assignee_id"), field="assignee_id"),
            max_tasks=MAX_TASKS,
        )
        return {"task": _record(task)}

    async def complete_task(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        task_id: uuid.UUID, payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.COMMENT)
        if payload.get("completed") is not True:
            raise CaseValidationError("only completion is supported")
        expected = payload.get("version")
        task = await self.store.complete_task(
            org=org, case_id=case_id, task_id=task_id, actor=actor,
            expected_version=int(expected) if expected is not None else None,
        )
        return {"task": _record(task)}

    async def list_tasks(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        limit: int = 20,
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.READ)
        return {"items": [_record(item) for item in await self.store.list_tasks(
            org, case_id, limit=max(1, min(int(limit), MAX_PAGE)), user=actor
        )]}

    async def add_evidence(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.LINK)
        current = await self.store.get_case(org, case_id, user=actor)
        if current.archived:
            raise CaseError("case is archived")
        kind = _text(payload.get("evidence_kind"), 32, required=True, field="evidence_kind")
        ref = _text(payload.get("evidence_ref"), EVIDENCE_REF_MAX,
                    required=True, field="evidence_ref")
        digest = _text(payload.get("digest"), 64, field="digest") or None
        link = await self.store.add_evidence(
            org=org, case_id=case_id, actor=actor, evidence_id=uuid.uuid4(),
            kind=kind, ref=ref, digest=digest, max_evidence=MAX_EVIDENCE,
        )
        return {"evidence": _record(link)}

    async def list_evidence(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        limit: int = 20,
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.READ)
        return {"items": [_record(item) for item in await self.store.list_evidence(
            org, case_id, limit=max(1, min(int(limit), MAX_EVIDENCE)), user=actor
        )]}

    async def remove_evidence(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        evidence_id: uuid.UUID,
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.LINK)
        await self.store.remove_evidence(org, case_id, evidence_id, actor)
        return {"removed": True}

    async def archive_case(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.ARCHIVE)
        current = await self.store.get_case(org, case_id, user=actor)
        if current.archived:
            return {"case": _record(current)}
        record = await self.store.mutate_case(
            org=org, case_id=case_id, expected_version=current.version,
            changes={"archived_at": datetime.now(timezone.utc)}, actor=actor,
            events=[("CASE_ARCHIVED", {"action": "archive"})],
        )
        return {"case": _record(record)}

    async def list_activity(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID,
        limit: int = 20,
    ) -> dict[str, Any]:
        await self._authorize(org, actor, CaseAction.READ)
        return {"items": [_record(item) for item in await self.store.list_activity(
            org, case_id, limit=max(1, min(int(limit), MAX_ACTIVITY)), user=actor
        )]}

    async def ai_sections(
        self, *, org: uuid.UUID, actor: uuid.UUID | None, case_id: uuid.UUID
    ) -> dict[str, list[dict[str, Any]]]:
        """Build section-shaped, permission-checked case context for AI.

        The AI context builder applies provenance/license gates, bounds and
        untrusted-content classification on top of this trusted loader output.
        """
        await self._authorize(org, actor, CaseAction.READ)
        record = await self.store.get_case(org, case_id, user=actor)
        cid = str(record.case_id)
        sections: dict[str, list[dict[str, Any]]] = {
            key: [] for key in (
                "case_metadata", "case_assignment", "case_task", "case_activity",
                "case_linked_investigation", "case_linked_alert",
                "case_linked_finding", "case_linked_entity",
                "case_linked_evidence", "case_comment",
                "case_investigation_note", "case_unavailable_evidence",
            )
        }

        def base(evidence_id: str) -> dict[str, Any]:
            return {
                "evidence_id": evidence_id, "case_id": cid,
                "tenant_id": str(org), "source": "case_store",
                "observed_at": record.created_at.isoformat(),
            }

        sections["case_metadata"].append({
            **base(f"case:{cid}"),
            "scope": record.title[:200], "outcome": record.status,
            "value": {
                "title": record.title, "description": record.description[:2000],
                "status": record.status, "priority": record.priority,
                "disposition": record.disposition or "UNDETERMINED",
                "created_at": record.created_at.isoformat(),
                "closed_at": record.closed_at.isoformat() if record.closed_at else None,
                "archived": record.archived,
            },
        })
        sections["case_assignment"].append({
            **base(f"case-assignment:{cid}"),
            "observed_at": record.updated_at.isoformat(),
            "outcome": "ASSIGNED" if record.assignee_user_id else "UNASSIGNED",
            "value": {
                "creator": str(record.creator_user_id) if record.creator_user_id else None,
                "assignee": str(record.assignee_user_id) if record.assignee_user_id else None,
            },
        })
        if record.justification:
            sections["case_investigation_note"].append({
                **base(f"case-note:{cid}"),
                "value": {"note": record.justification[:500]},
            })
        for comment in (await self.store.list_comments(
            org, case_id, limit=16, user=actor
        )):
            sections["case_comment"].append({
                **base(f"case-comment:{comment.id}"),
                "observed_at": comment.created_at.isoformat(),
                "value": {"note": comment.body[:1000]},
            })
        for task in (await self.store.list_tasks(org, case_id, limit=16, user=actor)):
            sections["case_task"].append({
                **base(f"case-task:{task.id}"),
                "observed_at": task.created_at.isoformat(),
                "outcome": "COMPLETED" if task.completed else "OPEN",
                "value": {"title": task.title[:200], "completed": task.completed},
            })
        for activity in (await self.store.list_activity(
            org, case_id, limit=16, user=actor
        )):
            sections["case_activity"].append({
                **base(f"case-activity:{activity.id}"),
                "observed_at": activity.created_at.isoformat(),
                "outcome": activity.event_type,
                "value": {
                    "event_type": activity.event_type,
                    "old_state": dict(activity.old_state),
                    "new_state": dict(activity.new_state),
                },
            })
        kind_to_section = {
            "investigation": "case_linked_investigation",
            "alert": "case_linked_alert", "finding": "case_linked_finding",
            "entity": "case_linked_entity",
        }
        for link in (await self.store.list_evidence(
            org, case_id, limit=MAX_EVIDENCE, user=actor
        )):
            item = {
                **base(f"case-evidence:{link.id}"),
                "outcome": link.evidence_kind,
                "value": {"kind": link.evidence_kind, "reference": link.evidence_ref[:320]},
            }
            if not link.available:
                item["availability"] = "unavailable"
                item["detail"] = link.unavailable_reason or "evidence_not_available"
                sections["case_unavailable_evidence"].append(item)
            elif link.evidence_kind in kind_to_section:
                sections[kind_to_section[link.evidence_kind]].append(item)
            else:
                sections["case_linked_evidence"].append(item)
        return sections


def build_service(sessions: Any = None) -> CaseService:
    return CaseService(CaseStore(sessions))
