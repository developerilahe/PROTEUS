"""DIE-11 tenant-scoped relationship persistence.

PostgreSQL holds canonical edges, compact evidence *references* and immutable
cluster versions.  Provider bodies, credentials and filesystem paths are never
accepted or stored.  Identical observations are idempotent by deterministic
digests; repeated delivery only advances temporal metadata.  Cluster updates
are serialized with a row lock plus optimistic ``previous_version_id``, and a
changed membership creates a new immutable version instead of rewriting prior
history.  Evidence whose retention has elapsed is excluded from current
relationships.  Every call sets a transaction-local tenant context, and every
query is additionally scoped by ``organization_id`` -- no API can probe another
tenant's identifiers.

``sessions`` may be a ``DatabaseManager`` (with ``.session()``), an
``async_sessionmaker``, any zero-argument async session factory, or a single
``AsyncSession``.  The store owns commit/rollback; call methods with keywords.
"""
from __future__ import annotations

import base64
import hashlib
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Iterable, Mapping

import sqlalchemy as sa
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from . import durable_models as durable
from . import relationship_models as models

_HEX64 = frozenset("0123456789abcdef")
_FORBIDDEN_BODY_KEYS = frozenset({
    "payload", "body", "raw", "raw_body", "content", "screenshot",
    "screenshot_bytes", "provider_response", "response_body", "response",
})
_DEFAULT_SOURCE = "UNATTRIBUTED"


class RelationshipStoreError(RuntimeError):
    """Invalid or unsafe relationship input."""


class RelationshipConflict(RelationshipStoreError):
    """Optimistic cluster version conflict; retry with the current version."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _digest(value: Any) -> str:
    return hashlib.sha256(
        canonical_json(value).encode("utf-8") if not isinstance(value, str)
        else value.encode("utf-8")
    ).hexdigest()


def _stable_uuid(digest: str) -> uuid.UUID:
    return uuid.UUID(bytes=bytes.fromhex(digest)[:16], version=5)


def _as_uuid(value: Any, field: str) -> uuid.UUID:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"invalid {field}") from exc


def _as_digest(value: Any, field: str) -> str:
    digest = str(value).strip().lower()
    if len(digest) != 64 or any(character not in _HEX64 for character in digest):
        raise ValueError(f"invalid {field}")
    return digest


def _as_text(value: Any, field: str, maximum: int) -> str:
    raw = str(value).strip()
    if not raw or len(raw) > maximum:
        raise ValueError(f"invalid {field}")
    return raw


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


def _first(item: Any, names: Iterable[str]) -> Any:
    return _value(item, *names)


def _json_object(value: Any, field: str) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, Mapping):
        result = dict(value)
    elif isinstance(value, (list, tuple)):
        result = {"values": [str(entry) for entry in value]}
    else:
        result = {"value": str(value)}
    for key in _FORBIDDEN_BODY_KEYS:
        result.pop(key, None)
    return {str(key): entry for key, entry in result.items()
            if isinstance(entry, (str, int, float, bool)) or entry is None}


def _json_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set, frozenset)):
        return [str(entry) for entry in value]
    return [str(value)]


def _encode_cursor(payload: dict[str, Any]) -> str:
    raw = canonical_json(payload).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str | None, keys: tuple[str, ...]) -> dict[str, Any] | None:
    if cursor in (None, ""):
        return None
    if not isinstance(cursor, str):
        raise ValueError("invalid cursor")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        value = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid cursor") from exc
    if not isinstance(value, dict) or not set(keys).issubset(value):
        raise ValueError("invalid cursor")
    return value


def _limit(limit: int, maximum: int = 500) -> int:
    try:
        parsed = int(limit)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid limit") from exc
    if parsed < 1 or parsed > maximum:
        raise ValueError("invalid limit")
    return parsed


def _serialize(value: Any) -> Any:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, datetime):
        return _iso(value)
    return value


def _row(row: Any, fields: Iterable[str]) -> dict[str, Any]:
    mapping = row._mapping if hasattr(row, "_mapping") else row
    return {field: _serialize(mapping[field]) for field in fields}


_EDGE_FIELDS = (
    "edge_id", "edge_identity_digest", "investigation_id", "source_entity",
    "target_entity", "relationship_type", "relationship_level", "direction",
    "first_observed_at", "last_observed_at", "evidence_count",
    "retention_until", "lifecycle_status", "metadata", "restrictions",
)
_VERSION_FIELDS = (
    "version_id", "version", "previous_version_id", "status",
    "content_fingerprint", "member_count", "metadata", "restrictions",
    "created_at", "superseded_at",
)
_CLUSTER_FIELDS = (
    "cluster_id", "cluster_key", "label", "status", "current_version_id",
    "current_version", "metadata", "restrictions", "created_at", "updated_at",
)
_MEMBER_FIELDS = (
    "edge_id", "membership_status", "added_at", "removed_at", "version_id",
)


class RelationshipStore:
    def __init__(self, sessions: Any, *, now_fn: Any = None) -> None:
        self._sessions = sessions
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))

    def now(self) -> datetime:
        return _as_datetime(self._now_fn(), "now")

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
    async def _set_tenant(session: AsyncSession, tenant_id: uuid.UUID) -> None:
        await session.execute(
            text("SELECT set_config('app.current_organization_id', :org, true)"),
            {"org": str(tenant_id)},
        )

    @staticmethod
    async def _rollback(session: AsyncSession) -> None:
        try:
            await session.rollback()
        except Exception:
            pass

    # -- edge parsing ---------------------------------------------------------

    def _parse_edge(self, raw: Any, tenant: uuid.UUID,
                    investigation: uuid.UUID, now: datetime) -> dict[str, Any]:
        if isinstance(raw, Mapping):
            for key in _FORBIDDEN_BODY_KEYS:
                if key in raw and raw[key] not in (None, "", [], {}):
                    raise RelationshipStoreError("raw_provider_body_rejected")
        source_entity = _first(raw, ("source_entity", "source", "from_entity",
                                     "subject", "entity_a"))
        target_entity = _first(raw, ("target_entity", "target", "to_entity",
                                     "object", "entity_b"))
        if source_entity is None or target_entity is None:
            raise RelationshipStoreError("edge_requires_both_entities")
        source_entity = _as_text(source_entity, "source_entity", 512)
        target_entity = _as_text(target_entity, "target_entity", 512)
        if source_entity == target_entity:
            raise RelationshipStoreError("self_edge_rejected")
        direction = _as_text(
            _first(raw, ("direction", "edge_direction")) or "UNDIRECTED",
            "direction", 16,
        ).upper()
        if direction not in {"DIRECTED", "UNDIRECTED"}:
            raise RelationshipStoreError("invalid_direction")
        if direction == "UNDIRECTED" and source_entity > target_entity:
            source_entity, target_entity = target_entity, source_entity
        relationship_type = _as_text(
            _first(raw, ("relationship_type", "relation_type", "kind", "type"))
            or "ASSOCIATION", "relationship_type", 64,
        ).upper()
        level_raw = _first(raw, ("relationship_level", "level", "support_level"))
        relationship_level = _as_text(level_raw or "ASSOCIATION",
                                      "relationship_level", 64).lower()
        metadata = _json_object(_first(raw, ("metadata", "detail", "details")),
                                "metadata")
        if (relationship_level == models.FORBIDDEN_CONTROL_LEVEL
                and (relationship_type in models.INFRASTRUCTURE_RELATIONSHIPS
                     or metadata.get("shared_infrastructure") is True)):
            raise RelationshipStoreError("infrastructure_common_control_rejected")
        observed = _as_datetime(
            _first(raw, ("last_observed_at", "observed_at", "source_observed_at",
                         "captured_at")) or now, "last_observed_at",
        )
        first = _as_datetime(
            _first(raw, ("first_observed_at", "created_at")) or observed,
            "first_observed_at",
        )
        retention = _first(raw, ("retention_until", "expires_at"))
        supplied_id = _first(raw, ("edge_id", "id"))
        digest = _digest(canonical_json([
            str(tenant), source_entity, target_entity, relationship_type, direction,
        ]))
        return {
            "organization_id": tenant,
            "investigation_id": investigation,
            "edge_id": (_as_uuid(supplied_id, "edge_id")
                        if supplied_id is not None else _stable_uuid(digest)),
            "edge_identity_digest": digest,
            "source_entity": source_entity,
            "target_entity": target_entity,
            "relationship_type": relationship_type,
            "relationship_level": relationship_level,
            "direction": direction,
            "first_observed_at": first,
            "last_observed_at": observed,
            "evidence_count": 0,
            "retention_until": (_as_datetime(retention, "retention_until")
                                if retention is not None else None),
            "lifecycle_status": models.EDGE_ACTIVE,
            "metadata": metadata,
            "restrictions": _json_list(_first(raw, ("restrictions", "limits"))),
            "created_at": now,
            "updated_at": now,
            "deleted_at": None,
            "evidence": list(_first(raw, ("evidence", "evidence_refs",
                                          "artifact_refs", "observations")) or []),
        }

    def _parse_evidence(self, raw: Any, edge_digest: str,
                        tenant: uuid.UUID, now: datetime) -> dict[str, Any]:
        if isinstance(raw, Mapping):
            for key in _FORBIDDEN_BODY_KEYS:
                if key in raw and raw[key] not in (None, "", [], {}):
                    raise RelationshipStoreError("raw_provider_body_rejected")
        reference = _first(raw, ("evidence_ref", "observation_id",
                                 "identity_digest", "evidence_digest", "digest",
                                 "ref", "id"))
        if reference is None:
            if isinstance(raw, Mapping):
                raise RelationshipStoreError("evidence_requires_reference")
            reference = raw
        reference = _as_text(reference, "evidence_ref", 255)
        observation_digest = None
        if len(reference) == 64 and all(c in _HEX64 for c in reference.lower()):
            observation_digest = reference.lower()
        observed = _as_datetime(
            _first(raw, ("observed_at", "source_observed_at", "captured_at",
                         "created_at")) or now, "observed_at",
        )
        source = _as_text(
            _first(raw, ("source", "upstream_source", "provider_id"))
            or _DEFAULT_SOURCE, "source", 128,
        )
        retention = _first(raw, ("retention_until", "expires_at"))
        artifact = _first(raw, ("artifact_id", "artifact"))
        # Temporal fields are mutable metadata of one evidence reference, not
        # part of its identity; replay only advances observed_at/retention.
        digest = _digest(canonical_json([
            str(tenant), edge_digest, reference, source,
        ]))
        return {
            "organization_id": tenant,
            "edge_id": None,  # filled by caller
            "evidence_digest": digest,
            "observation_digest": observation_digest,
            "artifact_id": (_as_uuid(artifact, "artifact_id")
                            if artifact is not None else None),
            "evidence_ref": reference,
            "source": source,
            "observed_at": observed,
            "retention_until": (_as_datetime(retention, "retention_until")
                                if retention is not None else None),
            "lifecycle_status": models.EVIDENCE_ACTIVE,
            "restrictions": _json_list(_first(raw, ("restrictions", "limits"))),
            "metadata": _json_object(_first(raw, ("metadata", "detail")), "metadata"),
            "created_at": now,
            "updated_at": now,
        }

    # -- edges ----------------------------------------------------------------

    async def put_edges(self, tenant_id: Any, investigation_id: Any,
                        edges: Iterable[Any]) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        investigation = _as_uuid(investigation_id, "investigation_id")
        items = list(edges or [])
        if len(items) > 1000:
            raise RelationshipStoreError("too_many_edges")
        now = self.now()
        parsed = [self._parse_edge(item, tenant, investigation, now) for item in items]
        result: dict[str, Any] = {
            "inserted": 0, "updated": 0, "evidence_inserted": 0,
            "evidence_updated": 0, "evidence_excluded_expired": 0,
            "edge_ids": [], "edge_digests": [],
        }
        edges_table = models.relationship_edges
        evidence_table = models.relationship_evidence
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                touched: dict[str, uuid.UUID] = {}
                for edge in parsed:
                    existing = await session.scalar(
                        select(edges_table.c.edge_id).where(
                            edges_table.c.organization_id == tenant,
                            edges_table.c.edge_identity_digest
                            == edge["edge_identity_digest"],
                        )
                    )
                    result["inserted" if existing is None else "updated"] += 1
                    edge_id = existing or edge["edge_id"]
                    touched[edge["edge_identity_digest"]] = edge_id
                    values = dict(edge)
                    values.pop("evidence")
                    values["edge_id"] = edge_id
                    stmt = pg_insert(edges_table).values(**values)
                    stmt = stmt.on_conflict_do_update(
                        constraint="uq_die11_edges_identity",
                        set_={
                            "last_observed_at": func.greatest(
                                edges_table.c.last_observed_at,
                                stmt.excluded.last_observed_at,
                            ),
                            "lifecycle_status": models.EDGE_ACTIVE,
                            "updated_at": now,
                        },
                    )
                    await session.execute(stmt)

                    for raw_evidence in edge["evidence"]:
                        evidence = self._parse_evidence(
                            raw_evidence, edge["edge_identity_digest"], tenant, now,
                        )
                        evidence["edge_id"] = edge_id
                        if evidence["observation_digest"] is not None:
                            observations = durable.evidence_observations
                            state = (await session.execute(
                                select(observations.c.lifecycle_status,
                                       observations.c.retention_until).where(
                                    observations.c.organization_id == tenant,
                                    observations.c.identity_digest
                                    == evidence["observation_digest"],
                                )
                            )).first()
                            if state is not None and (
                                state[0] != durable.OBSERVATION_ACTIVE
                                or (state[1] is not None
                                    and _as_datetime(state[1], "retention_until") <= now)
                            ):
                                result["evidence_excluded_expired"] += 1
                                continue
                            # A 64-hex reference is always a tenant-local
                            # observation identity; the composite FK rejects a
                            # foreign or nonexistent digest instead of storing
                            # a misleading cross-tenant reference.
                        exists = await session.scalar(
                            select(evidence_table.c.id).where(
                                evidence_table.c.organization_id == tenant,
                                evidence_table.c.evidence_digest
                                == evidence["evidence_digest"],
                            )
                        )
                        result["evidence_inserted" if exists is None
                               else "evidence_updated"] += 1
                        evidence_stmt = pg_insert(evidence_table).values(**evidence)
                        await session.execute(
                            evidence_stmt.on_conflict_do_update(
                                constraint="uq_die11_evidence_identity",
                                set_={
                                    "observed_at": func.greatest(
                                        evidence_table.c.observed_at,
                                        evidence_stmt.excluded.observed_at,
                                    ),
                                    "retention_until": func.coalesce(
                                        evidence_stmt.excluded.retention_until,
                                        evidence_table.c.retention_until,
                                    ),
                                    "restrictions":
                                        evidence_stmt.excluded.restrictions,
                                    "lifecycle_status": models.EVIDENCE_ACTIVE,
                                    "updated_at": now,
                                },
                            )
                        )

                for digest, edge_id in touched.items():
                    active_count = await session.scalar(
                        select(func.count()).select_from(evidence_table).where(
                            evidence_table.c.organization_id == tenant,
                            evidence_table.c.edge_id == edge_id,
                            evidence_table.c.lifecycle_status
                            == models.EVIDENCE_ACTIVE,
                            sa.or_(
                                evidence_table.c.retention_until.is_(None),
                                evidence_table.c.retention_until > now,
                            ),
                        )
                    )
                    status = (models.EDGE_ACTIVE if active_count
                              else models.EDGE_EXPIRED)
                    await session.execute(
                        sa.update(edges_table).where(
                            edges_table.c.organization_id == tenant,
                            edges_table.c.edge_identity_digest == digest,
                        ).values(
                            evidence_count=active_count,
                            lifecycle_status=status,
                            updated_at=now,
                        )
                    )
                result["edge_ids"] = [str(value) for value in touched.values()]
                result["edge_digests"] = list(touched)
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise
        return result

    async def get_entity_relationships(self, tenant_id: Any, entity: Any, *,
                                       limit: int = 100,
                                       cursor: str | None = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        entity_key = _as_text(entity, "entity", 512)
        size = _limit(limit)
        decoded = _decode_cursor(cursor, ("last_observed_at", "edge_id"))
        edges = models.relationship_edges
        evidence = models.relationship_evidence
        observations = durable.evidence_observations
        moment = self.now()
        valid_observation = select(observations.c.id).where(
            observations.c.organization_id == tenant,
            observations.c.identity_digest == evidence.c.observation_digest,
            observations.c.lifecycle_status == durable.OBSERVATION_ACTIVE,
            sa.or_(observations.c.retention_until.is_(None),
                   observations.c.retention_until > moment),
        ).exists()
        active_evidence = select(evidence.c.id).where(
            evidence.c.organization_id == tenant,
            evidence.c.edge_id == edges.c.edge_id,
            evidence.c.lifecycle_status == models.EVIDENCE_ACTIVE,
            sa.or_(evidence.c.retention_until.is_(None),
                   evidence.c.retention_until > moment),
            sa.or_(evidence.c.observation_digest.is_(None), valid_observation),
        ).exists()
        statement = (
            select(edges)
            .where(
                edges.c.organization_id == tenant,
                edges.c.lifecycle_status == models.EDGE_ACTIVE,
                sa.or_(edges.c.source_entity == entity_key,
                       edges.c.target_entity == entity_key),
                active_evidence,
            )
            .order_by(edges.c.last_observed_at.desc(), edges.c.edge_id.desc())
            .limit(size + 1)
        )
        if decoded is not None:
            statement = statement.where(
                sa.tuple_(edges.c.last_observed_at, edges.c.edge_id)
                < sa.tuple_(
                    _as_datetime(decoded["last_observed_at"], "cursor timestamp"),
                    _as_uuid(decoded["edge_id"], "cursor edge"),
                )
            )
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                rows = (await session.execute(statement)).mappings().all()
            except Exception:
                await self._rollback(session)
                raise
        items = [_row(row, _EDGE_FIELDS) for row in rows[:size]]
        next_cursor = None
        if len(rows) > size:
            last = items[-1]
            next_cursor = _encode_cursor({
                "last_observed_at": last["last_observed_at"],
                "edge_id": last["edge_id"],
            })
        return {"items": items, "next_cursor": next_cursor, "entity": entity_key}

    # -- clusters -------------------------------------------------------------

    def _parse_cluster(self, raw: Any, tenant: uuid.UUID,
                       now: datetime) -> dict[str, Any]:
        supplied = _first(raw, ("cluster_id", "id"))
        key_value = _first(raw, ("cluster_key", "key"))
        if supplied is None and key_value is None:
            raise RelationshipStoreError("cluster_requires_identity")
        cluster_id = (_as_uuid(supplied, "cluster_id") if supplied is not None
                      else _stable_uuid(_digest(canonical_json(
                          [str(tenant), str(key_value)]))))
        cluster_key = (_as_digest(key_value, "cluster_key")
                       if key_value is not None
                       else _digest(canonical_json([str(tenant), str(cluster_id)])))
        label = _as_text(
            _first(raw, ("label", "name", "title", "kind")) or "cluster",
            "label", 255,
        )
        members = list(_first(raw, ("members", "edge_ids", "member_edge_ids",
                                    "edges")) or [])
        return {
            "organization_id": tenant,
            "cluster_id": cluster_id,
            "cluster_key": cluster_key,
            "label": label,
            "status": models.CLUSTER_ACTIVE,
            "current_version_id": None,
            "current_version": 0,
            "metadata": _json_object(_first(raw, ("metadata", "detail")), "metadata"),
            "restrictions": _json_list(_first(raw, ("restrictions", "limits"))),
            "created_at": now,
            "updated_at": now,
            "members": members,
        }

    async def _resolve_member_digests(self, session: AsyncSession,
                                      tenant: uuid.UUID,
                                      members: list[Any]) -> list[str]:
        edges = models.relationship_edges
        digests: set[str] = set()
        for member in members:
            supplied = _first(member, ("edge_digest", "digest", "edge_id", "id"))
            if supplied is None:
                supplied = member
            value = str(supplied).strip().lower()
            if len(value) == 64 and all(c in _HEX64 for c in value):
                digests.add(value)
                continue
            edge_id = _as_uuid(value, "member edge_id")
            digest = await session.scalar(
                select(edges.c.edge_identity_digest).where(
                    edges.c.organization_id == tenant, edges.c.edge_id == edge_id,
                )
            )
            if digest is None:
                raise RelationshipStoreError("unknown_cluster_member")
            digests.add(digest)
        return sorted(digests)

    async def _version_row(self, session: AsyncSession, tenant: uuid.UUID,
                           cluster_id: uuid.UUID, version: Any) -> dict[str, Any] | None:
        versions = models.cluster_versions
        statement = select(versions).where(
            versions.c.organization_id == tenant,
            versions.c.cluster_id == cluster_id,
        )
        if version is None:
            cluster = await session.scalar(
                select(models.relationship_clusters.c.current_version_id).where(
                    models.relationship_clusters.c.organization_id == tenant,
                    models.relationship_clusters.c.cluster_id == cluster_id,
                )
            )
            if cluster is None:
                return None
            statement = statement.where(versions.c.version_id == cluster)
        elif isinstance(version, int) and not isinstance(version, bool):
            statement = statement.where(versions.c.version == version)
        else:
            statement = statement.where(
                versions.c.version_id == _as_uuid(version, "version"))
        row = (await session.execute(statement)).mappings().first()
        return dict(row) if row is not None else None

    async def put_cluster(self, tenant_id: Any, cluster: Any, *,
                          previous_version_id: Any = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        now = self.now()
        parsed = self._parse_cluster(cluster, tenant, now)
        clusters = models.relationship_clusters
        versions = models.cluster_versions
        members = models.cluster_members
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                digests = await self._resolve_member_digests(
                    session, tenant, parsed["members"])
                fingerprint = _digest(canonical_json([
                    str(tenant), str(parsed["cluster_id"]), digests,
                ]))
                row = (
                    await session.execute(
                        select(clusters).where(
                            clusters.c.organization_id == tenant,
                            clusters.c.cluster_id == parsed["cluster_id"],
                        ).with_for_update()
                    )
                ).mappings().first()
                if row is None:
                    await session.execute(
                        pg_insert(clusters).values(**{
                            key: value for key, value in parsed.items()
                            if key != "members"
                        })
                    )
                    row = (
                        await session.execute(
                            select(clusters).where(
                                clusters.c.organization_id == tenant,
                                clusters.c.cluster_id == parsed["cluster_id"],
                            ).with_for_update()
                        )
                    ).mappings().first()
                current_version = int(row["current_version"])
                current_id = row["current_version_id"]
                if previous_version_id is not None:
                    previous = _as_uuid(previous_version_id, "previous_version_id")
                    if current_id is None or previous != current_id:
                        raise RelationshipConflict("stale_cluster_version")
                current_row = None
                if current_id is not None:
                    current_row = (
                        await session.execute(
                            select(versions).where(
                                versions.c.organization_id == tenant,
                                versions.c.version_id == current_id,
                            )
                        )
                    ).mappings().first()
                if (current_row is not None
                        and current_row["content_fingerprint"] == fingerprint):
                    await session.commit()
                    return {
                        "cluster_id": str(parsed["cluster_id"]),
                        "version_id": str(current_id),
                        "version": int(current_row["version"]),
                        "content_fingerprint": fingerprint,
                        "member_count": len(digests),
                        "created": False, "idempotent": True,
                        "members": digests,
                    }
                previous_uuid = _as_uuid(current_id, "current_version_id") \
                    if current_id is not None else None
                version = current_version + 1
                version_id = _stable_uuid(_digest(canonical_json([
                    str(tenant), str(parsed["cluster_id"]), version, fingerprint,
                ])))
                await session.execute(
                    pg_insert(versions).values(
                        organization_id=tenant,
                        cluster_id=parsed["cluster_id"],
                        version_id=version_id,
                        version=version,
                        previous_version_id=previous_uuid,
                        status=models.VERSION_IMMUTABLE,
                        content_fingerprint=fingerprint,
                        member_count=len(digests),
                        metadata=parsed["metadata"],
                        restrictions=parsed["restrictions"],
                        created_at=now,
                        superseded_at=None,
                    )
                )
                edge_by_digest: dict[str, uuid.UUID] = {}
                for digest in digests:
                    edge_id = await session.scalar(
                        select(models.relationship_edges.c.edge_id).where(
                            models.relationship_edges.c.organization_id == tenant,
                            models.relationship_edges.c.edge_identity_digest
                            == digest,
                        )
                    )
                    if edge_id is None:
                        raise RelationshipStoreError("unknown_cluster_member")
                    edge_by_digest[digest] = edge_id
                if previous_uuid is not None:
                    await session.execute(
                        sa.update(versions).where(
                            versions.c.organization_id == tenant,
                            versions.c.version_id == previous_uuid,
                            versions.c.status == models.VERSION_IMMUTABLE,
                        ).values(status=models.VERSION_SUPERSEDED,
                                 superseded_at=now)
                    )
                    previous_edge_ids = set((await session.scalars(
                        select(members.c.edge_id).where(
                            members.c.organization_id == tenant,
                            members.c.version_id == previous_uuid,
                            members.c.membership_status == models.MEMBER_ACTIVE,
                        )
                    )).all())
                    removed = previous_edge_ids - set(edge_by_digest.values())
                    if removed:
                        await session.execute(
                            sa.update(members).where(
                                members.c.organization_id == tenant,
                                members.c.version_id == previous_uuid,
                                members.c.edge_id.in_(removed),
                            ).values(membership_status=models.MEMBER_REMOVED,
                                     removed_at=now, updated_at=now)
                        )
                for digest, edge_id in edge_by_digest.items():
                    await session.execute(
                        pg_insert(members).values(
                            organization_id=tenant,
                            cluster_id=parsed["cluster_id"],
                            version_id=version_id,
                            edge_id=edge_id,
                            membership_status=models.MEMBER_ACTIVE,
                            added_at=now,
                            removed_at=None,
                            created_at=now,
                            updated_at=now,
                        ).on_conflict_do_nothing(
                            constraint="uq_die11_members_version_edge")
                    )
                updated = await session.execute(
                    sa.update(clusters).where(
                        clusters.c.organization_id == tenant,
                        clusters.c.cluster_id == parsed["cluster_id"],
                        clusters.c.current_version == current_version,
                    ).values(
                        current_version_id=version_id,
                        current_version=version,
                        status=models.CLUSTER_ACTIVE,
                        updated_at=now,
                    )
                )
                if updated.rowcount != 1:
                    raise RelationshipConflict("cluster_version_race")
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise
        return {
            "cluster_id": str(parsed["cluster_id"]),
            "cluster_key": parsed["cluster_key"],
            "version_id": str(version_id),
            "version": version,
            "previous_version_id": (str(previous_uuid)
                                    if previous_uuid is not None else None),
            "content_fingerprint": fingerprint,
            "member_count": len(digests),
            "created": True, "idempotent": False,
            "members": digests,
        }

    async def get_cluster(self, tenant_id: Any, cluster_id: Any,
                          version: Any = None) -> dict[str, Any] | None:
        tenant = _as_uuid(tenant_id, "tenant_id")
        cid = _as_uuid(cluster_id, "cluster_id")
        clusters = models.relationship_clusters
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                cluster = (
                    await session.execute(
                        select(clusters).where(
                            clusters.c.organization_id == tenant,
                            clusters.c.cluster_id == cid,
                        )
                    )
                ).mappings().first()
                if cluster is None:
                    return None
                version_row = await self._version_row(session, tenant, cid, version)
                if version_row is None:
                    return None
                members = (await session.execute(
                    select(models.cluster_members).where(
                        models.cluster_members.c.organization_id == tenant,
                        models.cluster_members.c.version_id == version_row["version_id"],
                        models.cluster_members.c.membership_status
                        == models.MEMBER_ACTIVE,
                    ).order_by(models.cluster_members.c.edge_id)
                )).mappings().all()
            except Exception:
                await self._rollback(session)
                raise
        result = _row(cluster, _CLUSTER_FIELDS)
        result["version"] = {
            key: _serialize(value) for key, value in version_row.items()
            if key in _VERSION_FIELDS
        }
        result["members"] = [str(member["edge_id"]) for member in members]
        return result

    async def list_cluster_versions(self, tenant_id: Any, cluster_id: Any, *,
                                    limit: int = 100,
                                    cursor: str | None = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        cid = _as_uuid(cluster_id, "cluster_id")
        size = _limit(limit)
        decoded = _decode_cursor(cursor, ("version",))
        versions = models.cluster_versions
        statement = (
            select(versions).where(
                versions.c.organization_id == tenant,
                versions.c.cluster_id == cid,
            ).order_by(versions.c.version.desc()).limit(size + 1)
        )
        if decoded is not None:
            statement = statement.where(versions.c.version < int(decoded["version"]))
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                rows = (await session.execute(statement)).mappings().all()
            except Exception:
                await self._rollback(session)
                raise
        items = [{key: _serialize(row[key]) for key in _VERSION_FIELDS}
                 for row in rows[:size]]
        next_cursor = (_encode_cursor({"version": items[-1]["version"]})
                       if len(rows) > size else None)
        return {"items": items, "next_cursor": next_cursor}

    async def get_cluster_members(self, tenant_id: Any, cluster_id: Any, *,
                                  version: Any = None, limit: int = 100,
                                  cursor: str | None = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        cid = _as_uuid(cluster_id, "cluster_id")
        size = _limit(limit)
        decoded = _decode_cursor(cursor, ("added_at", "edge_id"))
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                version_row = await self._version_row(session, tenant, cid, version)
                if version_row is None:
                    return {"items": [], "next_cursor": None}
                members = models.cluster_members
                statement = (
                    select(members).where(
                        members.c.organization_id == tenant,
                        members.c.version_id == version_row["version_id"],
                    )
                    .order_by(members.c.added_at.desc(), members.c.edge_id.desc())
                    .limit(size + 1)
                )
                if decoded is not None:
                    statement = statement.where(
                        sa.tuple_(members.c.added_at, members.c.edge_id) < sa.tuple_(
                            _as_datetime(decoded["added_at"], "cursor timestamp"),
                            _as_uuid(decoded["edge_id"], "cursor edge"),
                        )
                    )
                rows = (await session.execute(statement)).mappings().all()
            except Exception:
                await self._rollback(session)
                raise
        items = [_row(row, _MEMBER_FIELDS) for row in rows[:size]]
        next_cursor = None
        if len(rows) > size:
            next_cursor = _encode_cursor({
                "added_at": items[-1]["added_at"], "edge_id": items[-1]["edge_id"],
            })
        return {"items": items, "next_cursor": next_cursor,
                "version_id": str(version_row["version_id"])}

    async def cluster_changes(self, tenant_id: Any, cluster_id: Any, *,
                              since_version: Any = None,
                              to_version: Any = None) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        cid = _as_uuid(cluster_id, "cluster_id")
        members = models.cluster_members
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                target = await self._version_row(session, tenant, cid, to_version)
                if target is None:
                    return {"added": [], "removed": [], "from_version": None,
                            "to_version": None}
                source = None
                if since_version is not None:
                    source = await self._version_row(session, tenant, cid,
                                                     since_version)
                elif target["previous_version_id"] is not None:
                    source = await self._version_row(
                        session, tenant, cid, target["previous_version_id"])
                from_ids: set[str] = set()
                if source is not None:
                    from_ids = {
                        str(value) for value in (
                            await session.scalars(
                                select(members.c.edge_id).where(
                                    members.c.organization_id == tenant,
                                    members.c.version_id == source["version_id"],
                                    members.c.membership_status
                                    == models.MEMBER_ACTIVE,
                                )
                            )
                        ).all()
                    }
                to_ids = {
                    str(value) for value in (
                        await session.scalars(
                            select(members.c.edge_id).where(
                                members.c.organization_id == tenant,
                                members.c.version_id == target["version_id"],
                                members.c.membership_status == models.MEMBER_ACTIVE,
                            )
                        )
                    ).all()
                }
            except Exception:
                await self._rollback(session)
                raise
        return {
            "from_version": (source["version"] if source is not None else None),
            "to_version": target["version"],
            "added": sorted(to_ids - from_ids),
            "removed": sorted(from_ids - to_ids),
            "unchanged_count": len(from_ids & to_ids),
        }

    # -- recompute and retention ----------------------------------------------

    async def recompute(self, tenant_id: Any, *, investigation_id: Any = None,
                        dry_run: bool = True) -> dict[str, Any]:
        """Reconcile evidence and edge lifecycle with tenant-local retention."""
        tenant = _as_uuid(tenant_id, "tenant_id")
        investigation = (_as_uuid(investigation_id, "investigation_id")
                         if investigation_id is not None else None)
        now = self.now()
        edges = models.relationship_edges
        evidence = models.relationship_evidence
        observations = durable.evidence_observations
        statement = select(edges).where(edges.c.organization_id == tenant)
        if investigation is not None:
            statement = statement.where(
                edges.c.investigation_id == investigation)
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                rows = (await session.execute(statement)).mappings().all()
                result = {
                    "dry_run": bool(dry_run), "edges_examined": len(rows),
                    "edges_expired": 0, "edges_reactivated": 0,
                    "count_corrections": 0, "evidence_expired": 0,
                    "writes": 0,
                }
                evidence_rows = (await session.execute(
                    select(evidence).where(evidence.c.organization_id == tenant)
                )).mappings().all()
                digests = {row["observation_digest"] for row in evidence_rows
                           if row["observation_digest"] is not None}
                states: dict[str, tuple[str, Any]] = {}
                if digests:
                    states = {
                        row["identity_digest"]: (
                            row["lifecycle_status"], row["retention_until"])
                        for row in (await session.execute(
                            select(observations).where(
                                observations.c.organization_id == tenant,
                                observations.c.identity_digest.in_(digests),
                            )
                        )).mappings().all()
                    }
                active_counts: dict[uuid.UUID, int] = {}
                for item in evidence_rows:
                    state = states.get(item["observation_digest"]) \
                        if item["observation_digest"] is not None else None
                    expired = (
                        item["lifecycle_status"] != models.EVIDENCE_ACTIVE
                        or (item["retention_until"] is not None
                            and _as_datetime(item["retention_until"],
                                             "retention_until") <= now)
                        or (state is not None and (
                            state[0] != durable.OBSERVATION_ACTIVE
                            or (state[1] is not None
                                and _as_datetime(state[1], "retention_until")
                                <= now)))
                    )
                    if expired:
                        result["evidence_expired"] += 1
                    else:
                        active_counts[item["edge_id"]] = (
                            active_counts.get(item["edge_id"], 0) + 1)
                    if expired and item["lifecycle_status"] != models.EVIDENCE_EXPIRED:
                        if not dry_run:
                            await session.execute(
                                sa.update(evidence).where(
                                    evidence.c.organization_id == tenant,
                                    evidence.c.id == item["id"],
                                ).values(lifecycle_status=models.EVIDENCE_EXPIRED,
                                         updated_at=now)
                            )
                            result["writes"] += 1
                for edge in rows:
                    count = active_counts.get(edge["edge_id"], 0)
                    status = (models.EDGE_ACTIVE if count else models.EDGE_EXPIRED)
                    if status != edge["lifecycle_status"]:
                        result["edges_expired" if status == models.EDGE_EXPIRED
                               else "edges_reactivated"] += 1
                    if count != edge["evidence_count"]:
                        result["count_corrections"] += 1
                    if not dry_run and (status != edge["lifecycle_status"]
                                        or count != edge["evidence_count"]):
                        await session.execute(
                            sa.update(edges).where(
                                edges.c.organization_id == tenant,
                                edges.c.id == edge["id"],
                            ).values(lifecycle_status=status, evidence_count=count,
                                     updated_at=now)
                        )
                        result["writes"] += 1
                if not dry_run:
                    await session.commit()
            except Exception:
                await self._rollback(session)
                raise
        return result

    async def retention_dry_run(self, tenant_id: Any, *,
                                now: Any = None) -> dict[str, Any]:
        """Report evidence that must not support a current relationship."""
        tenant = _as_uuid(tenant_id, "tenant_id")
        moment = self.now() if now is None else _as_datetime(now, "now")
        evidence = models.relationship_evidence
        edges = models.relationship_edges
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            try:
                expired = (await session.execute(
                    select(evidence.c.edge_id, evidence.c.evidence_digest).where(
                        evidence.c.organization_id == tenant,
                        sa.or_(
                            evidence.c.lifecycle_status != models.EVIDENCE_ACTIVE,
                            evidence.c.retention_until <= moment,
                        ),
                    )
                )).all()
                affected_edges = sorted({str(row[0]) for row in expired})
                current = []
                if affected_edges:
                    current = (await session.execute(
                        select(edges.c.edge_id).where(
                            edges.c.organization_id == tenant,
                            edges.c.edge_id.in_(
                                [_as_uuid(value, "edge_id")
                                 for value in affected_edges]),
                            edges.c.lifecycle_status == models.EDGE_ACTIVE,
                        )
                    )).scalars().all()
                clusters = await session.scalar(
                    select(func.count()).select_from(models.cluster_members).where(
                        models.cluster_members.c.organization_id == tenant,
                        models.cluster_members.c.edge_id.in_(current),
                    )
                ) if current else 0
            except Exception:
                await self._rollback(session)
                raise
        return {
            "mode": "DRY_RUN", "dry_run": True, "writes": 0,
            "now": _iso(moment),
            "expired_evidence_count": len(expired),
            "affected_edge_ids": affected_edges,
            "misleading_current_edge_ids": [str(value) for value in current],
            "affected_cluster_memberships": int(clusters or 0),
        }

    # Explicit aliases for callers that prefer domain-specific names.
    recompute_edge_lifecycle = recompute
    recompute_clusters = recompute


__all__ = [
    "RelationshipConflict", "RelationshipStore", "RelationshipStoreError",
    "canonical_json",
]
