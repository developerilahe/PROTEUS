"""DIE-14B tenant-scoped raw-SQL store.

Every operation binds transaction-local organization *and* user context before
touching a table; FORCE RLS is the second line of defence. Only safe metadata is
ever returned. Ciphertext/nonce/key id are read solely by the resolver path and
never appear in a response, log or audit row.
"""
from __future__ import annotations

import json
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Mapping

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core.org_ai.config import (
    OrgAiPermissionError,
    OrgAiRecord,
    OrgAiStaleVersion,
    record_from_row,
)

_TABLE = "public.organization_ai_config"
_AUDIT = "public.organization_ai_config_audit"
_COLUMNS = (
    "organization_id", "mode", "provider_id", "model_id", "credential_ref",
    "credential_status", "credential_key_id", "credential_nonce",
    "credential_ciphertext", "external_ai_authorized", "version",
    "created_by_user_id", "updated_by_user_id", "created_at", "updated_at",
    "credential_created_at", "credential_rotated_at", "credential_revoked_at",
)
_AUDIT_FIELDS = frozenset({
    "mode", "provider_id", "model_id", "credential_status", "config_version",
})


class OrgAiStoreError(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class OrgAiStore:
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
        if callable(self._sessions):
            async with self._sessions() as session:
                yield session
            return
        raise TypeError("unsupported org AI session source")

    @staticmethod
    async def _bind(
        session: AsyncSession, org: uuid.UUID, user: uuid.UUID | None = None
    ) -> None:
        await session.execute(
            text("SELECT set_config('app.current_organization_id', :org, true)"),
            {"org": str(org)},
        )
        await session.execute(
            text("SELECT set_config('app.current_user_id', :user, true)"),
            {"user": str(user) if user is not None else ""},
        )

    async def active_role(
        self, session: AsyncSession, org: uuid.UUID, actor: uuid.UUID | None
    ) -> str | None:
        if actor is None:
            return None
        row = (
            await session.execute(
                text(
                    "SELECT role FROM public.organization_memberships "
                    "WHERE organization_id = :org AND user_id = :actor "
                    "AND status = 'active' LIMIT 1"
                ),
                {"org": str(org), "actor": str(actor)},
            )
        ).first()
        return str(row[0]) if row is not None else None

    async def _require_member(
        self, session: AsyncSession, org: uuid.UUID, actor: uuid.UUID | None
    ) -> str:
        role = await self.active_role(session, org, actor)
        if role is None:
            raise OrgAiPermissionError("active_membership")
        return role

    async def read(
        self, org: uuid.UUID, *, actor: uuid.UUID | None = None
    ) -> OrgAiRecord | None:
        async with self._session() as session:
            await self._bind(session, org, actor)
            if await self.active_role(session, org, actor) is None:
                return None
            row = (
                await session.execute(
                    text(
                        f"SELECT {', '.join(_COLUMNS)} FROM {_TABLE} "
                        "WHERE organization_id = :org"
                    ),
                    {"org": str(org)},
                )
            ).mappings().first()
            return record_from_row(row) if row is not None else None

    async def resolve_snapshot(
        self, org: uuid.UUID, actor: uuid.UUID | None
    ) -> tuple[str | None, OrgAiRecord | None]:
        """Re-check live membership and configuration in one transaction."""
        async with self._session() as session:
            await self._bind(session, org, actor)
            role = await self.active_role(session, org, actor)
            if role is None:
                return None, None
            row = (
                await session.execute(
                    text(
                        f"SELECT {', '.join(_COLUMNS)} FROM {_TABLE} "
                        "WHERE organization_id = :org"
                    ),
                    {"org": str(org)},
                )
            ).mappings().first()
            return role, record_from_row(row) if row is not None else None

    async def upsert_settings(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        *,
        mode: str,
        provider_id: str | None,
        model_id: str | None,
        external_ai_authorized: bool,
        expected_version: int,
    ) -> int:
        async with self._session() as session:
            await self._bind(session, org, actor)
            role = await self._require_member(session, org, actor)
            if role not in ("owner", "admin"):
                raise OrgAiPermissionError("configuration_permission")
            authorization = (
                await session.execute(
                    text(f"SELECT external_ai_authorized FROM {_TABLE} "
                         "WHERE organization_id = :org"),
                    {"org": str(org)},
                )
            ).scalar_one_or_none()
            if bool(authorization) != external_ai_authorized and role != "owner":
                raise OrgAiPermissionError("external_authorization_permission")
            try:
                if expected_version == 0:
                    result = await session.execute(
                        text(
                            f"INSERT INTO {_TABLE} "
                            "(organization_id, mode, provider_id, model_id, "
                            "external_ai_authorized, created_by_user_id, "
                            "updated_by_user_id, version) "
                            "VALUES (:org, :mode, :provider, :model, :auth, "
                            ":actor, :actor, 1) RETURNING version"
                        ),
                        {
                            "org": str(org), "mode": mode, "provider": provider_id,
                            "model": model_id, "auth": bool(external_ai_authorized),
                            "actor": str(actor),
                        },
                    )
                    version = int(result.scalar_one())
                else:
                    result = await session.execute(
                        text(
                            f"UPDATE {_TABLE} SET mode = :mode, provider_id = :provider, "
                            "model_id = :model, external_ai_authorized = :auth, "
                            "updated_by_user_id = :actor, updated_at = now(), "
                            "version = version + 1 "
                            "WHERE organization_id = :org AND version = :expected"
                        ),
                        {
                            "org": str(org), "mode": mode, "provider": provider_id,
                            "model": model_id, "auth": bool(external_ai_authorized),
                            "actor": str(actor), "expected": int(expected_version),
                        },
                    )
                    version = int(expected_version) + 1 if result.rowcount == 1 else -1
                if version < 0:
                    raise OrgAiStaleVersion()
                await self._audit_in_session(
                    session, org, actor, "settings_updated",
                    {"mode": mode, "provider_id": provider_id, "model_id": model_id,
                     "config_version": version},
                )
                return version
            except IntegrityError as exc:
                await session.rollback()
                raise OrgAiStaleVersion() from exc

    async def set_credential(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        *,
        credential_ref: str,
        nonce: bytes,
        ciphertext: bytes,
        key_id: str,
        expected_version: int,
    ) -> int:
        async with self._session() as session:
            await self._bind(session, org, actor)
            if await self._require_member(session, org, actor) not in ("owner", "admin"):
                raise OrgAiPermissionError("credential_permission")
            result = await session.execute(
                text(
                    f"UPDATE {_TABLE} SET credential_ref = :ref, "
                    "credential_nonce = :nonce, credential_ciphertext = :cipher, "
                    "credential_key_id = :key, credential_status = 'ACTIVE', "
                    "credential_created_at = now(), credential_rotated_at = NULL, "
                    "credential_revoked_at = NULL, updated_by_user_id = :actor, "
                    "updated_at = now(), version = version + 1 "
                    "WHERE organization_id = :org AND version = :expected"
                ),
                {
                    "org": str(org), "ref": credential_ref, "nonce": bytes(nonce),
                    "cipher": bytes(ciphertext), "key": key_id,
                    "actor": str(actor), "expected": int(expected_version),
                },
            )
            if result.rowcount != 1:
                raise OrgAiStaleVersion()
            version = int(expected_version) + 1
            await self._audit_in_session(
                session, org, actor, "credential_configured",
                {"config_version": version},
            )
            return version

    async def rotate_credential(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        *,
        nonce: bytes,
        ciphertext: bytes,
        key_id: str,
        expected_version: int,
    ) -> int:
        async with self._session() as session:
            await self._bind(session, org, actor)
            if await self._require_member(session, org, actor) not in ("owner", "admin"):
                raise OrgAiPermissionError("credential_permission")
            result = await session.execute(
                text(
                    f"UPDATE {_TABLE} SET credential_nonce = :nonce, "
                    "credential_ciphertext = :cipher, credential_key_id = :key, "
                    "credential_status = 'ACTIVE', credential_rotated_at = now(), "
                    "updated_by_user_id = :actor, updated_at = now(), "
                    "version = version + 1 "
                    "WHERE organization_id = :org AND version = :expected "
                    "AND credential_status = 'ACTIVE'"
                ),
                {
                    "org": str(org), "nonce": bytes(nonce),
                    "cipher": bytes(ciphertext), "key": key_id,
                    "actor": str(actor), "expected": int(expected_version),
                },
            )
            if result.rowcount != 1:
                raise OrgAiStaleVersion()
            version = int(expected_version) + 1
            await self._audit_in_session(
                session, org, actor, "credential_rotated",
                {"config_version": version},
            )
            return version

    async def revoke_credential(
        self, org: uuid.UUID, actor: uuid.UUID, *, expected_version: int
    ) -> int:
        async with self._session() as session:
            await self._bind(session, org, actor)
            if await self._require_member(session, org, actor) not in ("owner", "admin"):
                raise OrgAiPermissionError("credential_permission")
            result = await session.execute(
                text(
                    f"UPDATE {_TABLE} SET credential_nonce = NULL, "
                    "credential_ciphertext = NULL, credential_key_id = NULL, "
                    "credential_status = 'REVOKED', credential_revoked_at = now(), "
                    "updated_by_user_id = :actor, updated_at = now(), "
                    "version = version + 1 "
                    "WHERE organization_id = :org AND version = :expected"
                ),
                {"org": str(org), "actor": str(actor), "expected": int(expected_version)},
            )
            if result.rowcount != 1:
                raise OrgAiStaleVersion()
            version = int(expected_version) + 1
            await self._audit_in_session(
                session, org, actor, "credential_revoked",
                {"config_version": version},
            )
            return version

    async def audit(
        self,
        org: uuid.UUID,
        actor: uuid.UUID,
        event: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        async with self._session() as session:
            await self._bind(session, org, actor)
            await self._audit_in_session(session, org, actor, event, metadata)

    async def _audit_in_session(
        self,
        session: AsyncSession,
        org: uuid.UUID,
        actor: uuid.UUID,
        event: str,
        metadata: Mapping[str, Any] | None,
    ) -> None:
        safe = {
            key: value for key, value in (metadata or {}).items()
            if key in _AUDIT_FIELDS and isinstance(key, str)
            and (value is None or isinstance(value, (str, int, bool)))
            and len(str(value)) <= 128
        }
        await session.execute(
            text(
                f"INSERT INTO {_AUDIT} "
                "(organization_id, config_id, actor_user_id, event, detail) "
                "SELECT :org, c.id, :actor, :event, CAST(:detail AS jsonb) "
                f"FROM {_TABLE} c WHERE c.organization_id = :org"
            ),
            {
                "org": str(org), "actor": str(actor), "event": str(event)[:48],
                "detail": json.dumps(safe, sort_keys=True),
            },
        )
        await session.commit()
