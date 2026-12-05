"""Tenant-scoped storage for AI conversation history.

Every operation binds transaction-local organization *and* user context before
touching a table; FORCE RLS is the second line of defence. Only conversation
metadata is returned; conversation content is retrieved through the API layer
which applies its own authorization checks.
"""
from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Mapping

from sqlalchemy import text as sa_text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core.org_ai.config import OrgAiPermissionError


_TABLE = "public.ai_conversations"
_TURNS_TABLE = "public.ai_conversation_turns"


class AiConversationStoreError(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class AiConversationStore:
    """Tenant-scoped storage for AI conversation history."""

    def __init__(self, sessions: Any = None) -> None:
        self._sessions = sessions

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
        raise TypeError("unsupported conversation store session source")

    @staticmethod
    async def _bind(session: AsyncSession, org: uuid.UUID, user: uuid.UUID | None) -> None:
        await session.execute(
            sa_text("SELECT set_config('app.current_organization_id', :org, true)"),
            {"org": str(org)},
        )
        await session.execute(
            sa_text("SELECT set_config('app.current_user_id', :user, true)"),
            {"user": str(user) if user is not None else ""},
        )

    async def _require_member(self, session: AsyncSession, org: uuid.UUID, user: uuid.UUID | None) -> str:
        if user is None:
            raise OrgAiPermissionError("active_membership")
        row = (
            await session.execute(
                sa_text(
                    "SELECT role FROM public.organization_memberships "
                    "WHERE organization_id = :org AND user_id = :user "
                    "AND status = 'active' LIMIT 1"
                ),
                {"org": str(org), "user": str(user)},
            )
        ).first()
        if row is None:
            raise OrgAiPermissionError("active_membership")
        return str(row[0])

    async def create_conversation(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        investigation_id: uuid.UUID,
        title: str,
    ) -> dict[str, Any]:
        async with self._session() as session:
            await self._bind(session, org, actor)
            role = await self._require_member(session, org, actor)
            if role not in ("owner", "admin", "analyst"):
                raise OrgAiPermissionError("conversation_creation_permission")

            result = await session.execute(
                sa_text(
                    f"INSERT INTO {_TABLE} "
                    "(organization_id, actor_id, investigation_id, title, status, version) "
                    "VALUES (:org, :actor, :inv, :title, 'active', 1) "
                    "RETURNING conversation_id, created_at, version"
                ),
                {
                    "org": str(org),
                    "actor": str(actor),
                    "inv": str(investigation_id),
                    "title": title,
                },
            )
            row = result.mappings().first()
            await session.commit()
            return {
                "conversation_id": str(row["conversation_id"]),
                "organization_id": str(org),
                "investigation_id": str(investigation_id),
                "title": title,
                "status": "active",
                "version": row["version"],
                "created_at": row["created_at"].isoformat() if row["created_at"] else None,
                "updated_at": row["created_at"].isoformat() if row["created_at"] else None,
                "turn_count": 0,
            }

    async def list_conversations(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        investigation_id: uuid.UUID | None = None,
    ) -> list[dict[str, Any]]:
        async with self._session() as session:
            await self._bind(session, org, actor)
            await self._require_member(session, org, actor)

            if investigation_id is not None:
                result = await session.execute(
                    sa_text(
                        f"SELECT conversation_id, investigation_id, title, status, version, "
                        f"created_at, updated_at FROM {_TABLE} "
                        f"WHERE organization_id = :org AND investigation_id = :inv "
                        f"ORDER BY updated_at DESC"
                    ),
                    {"org": str(org), "inv": str(investigation_id)},
                )
            else:
                result = await session.execute(
                    sa_text(
                        f"SELECT conversation_id, investigation_id, title, status, version, "
                        f"created_at, updated_at FROM {_TABLE} "
                        f"WHERE organization_id = :org ORDER BY updated_at DESC"
                    ),
                    {"org": str(org)},
                )

            rows = result.mappings().all()
            return [
                {
                    "conversation_id": str(row["conversation_id"]),
                    "organization_id": str(org),
                    "investigation_id": str(row["investigation_id"]),
                    "title": row["title"],
                    "status": row["status"],
                    "version": row["version"],
                    "created_at": row["created_at"].isoformat() if row["created_at"] else None,
                    "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
                    "turn_count": 0,
                }
                for row in rows
            ]

    async def get_conversation(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        conversation_id: uuid.UUID,
    ) -> dict[str, Any] | None:
        async with self._session() as session:
            await self._bind(session, org, actor)
            await self._require_member(session, org, actor)

            result = await session.execute(
                sa_text(
                    f"SELECT conversation_id, investigation_id, title, status, version, "
                    f"created_at, updated_at FROM {_TABLE} "
                    f"WHERE organization_id = :org AND conversation_id = :cid"
                ),
                {"org": str(org), "cid": str(conversation_id)},
            )
            row = result.mappings().first()
            if row is None:
                return None

            # Load turns
            turns_result = await session.execute(
                sa_text(
                    f"SELECT turn_id, role, text, evidence_ids, validated, citations, "
                    f"created_at FROM {_TURNS_TABLE} "
                    f"WHERE conversation_id = :cid ORDER BY created_at ASC"
                ),
                {"cid": str(conversation_id)},
            )
            turns = []
            for trow in turns_result.mappings().all():
                turns.append({
                    "turn_id": str(trow["turn_id"]),
                    "role": trow["role"],
                    "text": trow["text"],
                    "timestamp": trow["created_at"].isoformat() if trow["created_at"] else None,
                    "evidence_ids": trow["evidence_ids"] or [],
                    "validated": trow["validated"],
                    "citations": trow["citations"] or [],
                })

            return {
                "conversation_id": str(row["conversation_id"]),
                "organization_id": str(org),
                "investigation_id": str(row["investigation_id"]),
                "title": row["title"],
                "status": row["status"],
                "version": row["version"],
                "created_at": row["created_at"].isoformat() if row["created_at"] else None,
                "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
                "turn_count": len(turns),
                "turns": turns,
            }

    async def add_turn(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        conversation_id: uuid.UUID,
        role: str,
        text: str,
        evidence_ids: list[str] | None = None,
        validated: bool = True,
        citations: list[str] | None = None,
    ) -> dict[str, Any]:
        async with self._session() as session:
            await self._bind(session, org, actor)
            await self._require_member(session, org, actor)

            # Verify conversation exists and belongs to this org
            result = await session.execute(
                sa_text(
                    f"SELECT conversation_id FROM {_TABLE} WHERE conversation_id = :cid AND organization_id = :org"
                ),
                {"cid": str(conversation_id), "org": str(org)},
            )
            if result.mappings().first() is None:
                raise AiConversationStoreError("conversation_not_found")

            result = await session.execute(
                sa_text(
                    f"INSERT INTO {_TURNS_TABLE} "
                    f"(conversation_id, organization_id, role, text, evidence_ids, validated, citations) "
                    f"VALUES (:cid, :org, :role, :text, :evidence_ids, :validated, :citations) "
                    f"RETURNING turn_id, created_at"
                ),
                {
                    "cid": str(conversation_id),
                    "org": str(org),
                    "role": role,
                    "text": text,
                    "evidence_ids": json.dumps(evidence_ids or []),
                    "validated": validated,
                    "citations": json.dumps(citations or []),
                },
            )
            row = result.mappings().first()
            await session.commit()
            return {
                "turn_id": str(row["turn_id"]),
                "role": role,
                "text": text,
                "timestamp": row["created_at"].isoformat() if row["created_at"] else None,
                "evidence_ids": evidence_ids or [],
                "validated": validated,
                "citations": citations or [],
            }

    async def delete_conversation(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        conversation_id: uuid.UUID,
    ) -> bool:
        async with self._session() as session:
            await self._bind(session, org, actor)
            await self._require_member(session, org, actor)

            result = await session.execute(
                sa_text(
                    f"DELETE FROM {_TABLE} "
                    f"WHERE conversation_id = :cid AND organization_id = :org "
                    f"RETURNING conversation_id"
                ),
                {"cid": str(conversation_id), "org": str(org)},
            )
            await session.commit()
            return result.rowcount > 0