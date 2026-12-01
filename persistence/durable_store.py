"""DIE-09 durable evidence store.

PostgreSQL holds metadata, identities and lifecycle state; artifact bytes are
written first to a content-addressed local backend.  An observation can only
reference artifacts whose metadata row is committed in the same transaction and
whose bytes are readable and hash-correct at validation time.  Identical
observations are idempotent by a deterministic identity built from tenant,
investigation, source, source record, content fingerprint and source-observed
time -- never from content alone -- so the same bytes observed at different
times stay distinct.  Concurrent replay is resolved by unique constraints, not
by read-then-write races.

``sessions`` may be a ``DatabaseManager`` (with ``.session()``), an
``async_sessionmaker``, any zero-argument async session factory, or a single
``AsyncSession``.  The store commits and rolls back its own transactions; call
methods with keyword arguments only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Callable, Iterable, Mapping

import sqlalchemy as sa
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core.artifacts import (
    ArtifactDescriptor,
    ArtifactStorage,
    FilesystemArtifactStorage,
    sha256_hex,
)

from . import durable_models as models

_HEX64 = frozenset("0123456789abcdef")
_DEFAULT_VERSIONS = ("1", "1", "1", "1")


class DurableEvidenceStoreError(RuntimeError):
    pass


def _as_uuid(value: uuid.UUID | str, field: str) -> uuid.UUID:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"invalid {field}") from exc


def _as_digest(value: str, field: str) -> str:
    digest = str(value).strip().lower()
    if len(digest) != 64 or any(character not in _HEX64 for character in digest):
        raise ValueError(f"invalid {field}")
    return digest


def _as_text(value: Any, field: str, maximum: int) -> str:
    text_value = str(value).strip()
    if not text_value or len(text_value) > maximum:
        raise ValueError(f"invalid {field}")
    return text_value


def _as_datetime(value: datetime | str, field: str) -> datetime:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"invalid {field}") from exc
        value = parsed
    if not isinstance(value, datetime):
        raise ValueError(f"invalid {field}")
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return _as_datetime(value, "timestamp").isoformat()


def canonical_json(value: Any) -> str:
    """Stable representation for content fingerprints and identity digests."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def observation_identity(
    *, tenant_id: uuid.UUID | str, investigation_id: uuid.UUID | str,
    source: str, source_record_id: str, content_fingerprint: str,
    source_observed_at: datetime | str,
) -> str:
    """Hex SHA-256 identity of one observation (without its content bytes)."""
    parts = [
        str(_as_uuid(tenant_id, "tenant_id")),
        str(_as_uuid(investigation_id, "investigation_id")),
        _as_text(source, "source", 128),
        _as_text(source_record_id, "source_record_id", 255),
        _as_digest(content_fingerprint, "content_fingerprint"),
        _iso(_as_datetime(source_observed_at, "source_observed_at")),
    ]
    return hashlib.sha256(canonical_json(parts).encode("utf-8")).hexdigest()


def _observation_uuid(identity_digest: str) -> uuid.UUID:
    return uuid.UUID(bytes=bytes.fromhex(identity_digest)[:16], version=5)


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


def _value(item: Any) -> Any:
    if isinstance(item, uuid.UUID):
        return str(item)
    if isinstance(item, datetime):
        return _iso(item)
    return item


def _row_dict(row: Mapping[str, Any], fields: Iterable[str]) -> dict[str, Any]:
    data = row._mapping if hasattr(row, "_mapping") else row
    return {field: _value(data[field]) for field in fields}


_OBSERVATION_FIELDS = (
    "id", "organization_id", "investigation_id", "canonical_entity", "scope",
    "observation_type", "source", "source_record_id", "content_fingerprint",
    "source_observed_at", "collected_at", "ingested_at", "freshness", "outcome",
    "provenance", "restrictions", "artifact_refs", "uncertainty", "conflicts",
    "schema_version", "transformation_version", "algorithm_version",
    "reference_version", "payload", "lifecycle_status", "retention_until",
    "deleted_at", "created_at", "updated_at",
)
_VERSION_FIELDS = (
    "version_id", "profile_id", "brand", "version", "status", "source",
    "permission", "created_by", "created_at", "asset_metadata", "provenance",
    "restrictions", "content_fingerprint", "artifact_refs",
)


def _version_dict(row: Mapping[str, Any]) -> dict[str, Any]:
    value = _row_dict(row, _VERSION_FIELDS)
    value["reference_id"] = value["profile_id"]
    value["registered_at"] = value["created_at"]
    return value



class DurableEvidenceStore:
    def __init__(
        self,
        sessions: Any,
        *,
        storage: ArtifactStorage | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._sessions = sessions
        self.storage = storage or FilesystemArtifactStorage(
            os.environ.get("PROTEUS_ARTIFACT_ROOT", "artifacts")
        )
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
    async def _set_tenant(session: AsyncSession, tenant_id: uuid.UUID) -> uuid.UUID:
        tenant = _as_uuid(tenant_id, "tenant_id")
        await session.execute(
            text("SELECT set_config('app.current_organization_id', :org, true)"),
            {"org": str(tenant)},
        )
        return tenant

    async def _rollback(self, session: AsyncSession) -> None:
        try:
            await session.rollback()
        except Exception:
            pass

    # -- artifacts ------------------------------------------------------------

    async def _insert_artifact(
        self, session: AsyncSession, tenant: uuid.UUID, descriptor: ArtifactDescriptor,
        *, provenance: dict[str, Any] | None, restrictions: list[Any] | None,
        width: int | None, height: int | None, now: datetime,
        retention_until: datetime | str | None = None,
    ) -> None:
        values = dict(
            organization_id=tenant,
            artifact_id=descriptor.artifact_id,
            sha256=descriptor.sha256,
            media_type=descriptor.media_type,
            byte_length=descriptor.byte_length,
            width=width,
            height=height,
            purpose=descriptor.purpose,
            provenance=provenance or {},
            restrictions=restrictions or [],
            retention_status=models.ARTIFACT_ACTIVE,
            retention_until=(
                _as_datetime(retention_until, "retention_until")
                if retention_until is not None else None
            ),
            storage_key=f"tenants/{tenant.hex}/objects/{descriptor.artifact_id.hex}.bin",
            created_at=now,
            updated_at=now,
        )
        # Content-addressed artifacts are idempotent by both digest and opaque
        # artifact id. An untargeted conflict clause covers both unique keys and
        # removes a concurrent-insert race where the digest arbiter was not yet
        # visible and the artifact-id constraint raised instead.
        await session.execute(
            pg_insert(models.intel_artifacts).values(**values)
            .on_conflict_do_nothing()
        )

    async def put_artifact(
        self, *, tenant_id: uuid.UUID | str, data: bytes,
        media_type: str = "application/octet-stream", purpose: str = "evidence",
        width: int | None = None, height: int | None = None,
        provenance: dict[str, Any] | None = None,
        restrictions: list[Any] | None = None,
        retention_until: datetime | str | None = None,
    ) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        now = self.now()
        media_type = _as_text(media_type, "media_type", 128)
        purpose = _as_text(purpose, "purpose", 48)
        descriptor = self.storage.put(
            tenant, data, media_type=media_type, purpose=purpose
        )
        if descriptor.artifact_id == uuid.UUID(int=0):
            raise DurableEvidenceStoreError("artifact_id must be non-null")
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                await self._insert_artifact(
                    session, tenant, descriptor, provenance=provenance,
                    restrictions=restrictions, width=width, height=height, now=now,
                    retention_until=retention_until,
                )
                row = (
                    await session.execute(
                        sa.select(models.intel_artifacts).where(
                            models.intel_artifacts.c.organization_id == tenant,
                            models.intel_artifacts.c.sha256 == descriptor.sha256,
                        )
                    )
                ).mappings().one()
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise
            return {
                "artifact_id": str(row["artifact_id"]),
                "sha256": row["sha256"],
                "media_type": row["media_type"],
                "byte_length": row["byte_length"],
                "width": row["width"],
                "height": row["height"],
                "purpose": row["purpose"],
                "provenance": row["provenance"],
                "restrictions": row["restrictions"],
                "retention_status": row["retention_status"],
                "retention_until": _iso(row["retention_until"]),
                "created_at": _iso(row["created_at"]),
            }

    async def get_artifact(
        self, *, tenant_id: uuid.UUID | str, artifact_id: uuid.UUID | str,
    ) -> dict[str, Any] | None:
        """Return a verified, opaque artifact record or ``None``.

        The record carries the bytes under ``data`` (the downstream sink
        base64-encodes them) plus safe metadata.  It never contains the
        internal storage key or a filesystem path.
        """
        tenant = _as_uuid(tenant_id, "tenant_id")
        artifact = _as_uuid(artifact_id, "artifact_id")
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            row = (
                await session.execute(
                    sa.select(models.intel_artifacts).where(
                        models.intel_artifacts.c.organization_id == tenant,
                        models.intel_artifacts.c.artifact_id == artifact,
                        models.intel_artifacts.c.retention_status
                        == models.ARTIFACT_ACTIVE,
                    )
                )
            ).mappings().one_or_none()
        if row is None:
            return None
        data = self.storage.get(tenant, row["artifact_id"])
        if data is None or len(data) != row["byte_length"] or sha256_hex(data) != row["sha256"]:
            return None
        return {
            "artifact_id": str(row["artifact_id"]),
            "organization_id": str(row["organization_id"]),
            "tenant_id": str(row["organization_id"]),
            "content_type": row["media_type"],
            "media_type": row["media_type"],
            "byte_length": row["byte_length"],
            "sha256": row["sha256"],
            "purpose": row["purpose"],
            "provenance": row["provenance"],
            "restrictions": row["restrictions"],
            "data_use_restrictions": row["restrictions"],
            "retention_status": row["retention_status"],
            "data": data,
        }

    async def detect_orphans(
        self, *, tenant_id: uuid.UUID | str, limit: int = 100,
    ) -> dict[str, Any]:
        """Bounded, read-only cross-system reconciliation for one tenant.

        Identifies on-disk objects with no metadata row (an interrupted write)
        and metadata rows whose verified bytes are missing or corrupt. It never
        deletes and never exposes a filesystem location.
        """
        tenant = _as_uuid(tenant_id, "tenant_id")
        size = _limit(limit, 1000)
        inventory_fn = getattr(self.storage, "list_objects", None)
        objects = inventory_fn(tenant, limit=size) if callable(inventory_fn) else []
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            rows = (
                await session.execute(
                    sa.select(
                        models.intel_artifacts.c.artifact_id,
                        models.intel_artifacts.c.sha256,
                        models.intel_artifacts.c.byte_length,
                        models.intel_artifacts.c.retention_status,
                    ).where(
                        models.intel_artifacts.c.organization_id == tenant,
                    ).order_by(models.intel_artifacts.c.artifact_id)
                )
            ).mappings().all()
        known = {str(row["artifact_id"]) for row in rows}
        live = [
            row for row in rows
            if row["retention_status"] != models.ARTIFACT_DELETED
        ][:size]
        files_without_metadata = [
            item for item in objects if item["artifact_id"] not in known
        ]
        metadata_without_valid_bytes: list[dict[str, Any]] = []
        for row in live:
            data = self.storage.get(tenant, row["artifact_id"])
            if (
                data is None
                or len(data) != row["byte_length"]
                or sha256_hex(data) != row["sha256"]
            ):
                metadata_without_valid_bytes.append({
                    "artifact_id": str(row["artifact_id"]),
                    "sha256": row["sha256"],
                    "retention_status": row["retention_status"],
                    "state": "BYTES_MISSING_OR_CORRUPT",
                })
        return {
            "dry_run": True,
            "deletions_performed": 0,
            "tenant_id": str(tenant),
            "limit": size,
            "objects_scanned": len(objects),
            "metadata_rows": len(rows),
            "rows_byte_verified": len(live),
            "inventory_supported": callable(inventory_fn),
            "files_without_metadata": files_without_metadata[:size],
            "metadata_without_valid_bytes": metadata_without_valid_bytes[:size],
        }

    async def _validated_artifact_ids(
        self,
        session: AsyncSession,
        tenant: uuid.UUID,
        refs: list[Any],
        descriptors: list[ArtifactDescriptor],
    ) -> list[uuid.UUID]:
        ids: list[uuid.UUID] = []
        for ref in refs:
            candidate = ref.get("artifact_id") if isinstance(ref, Mapping) else ref
            artifact = _as_uuid(candidate, "artifact_ref")
            ids.append(artifact)
            data = self.storage.get(tenant, artifact)
            if data is None:
                raise DurableEvidenceStoreError("artifact_bytes_missing_or_corrupt")
        for descriptor in descriptors:
            ids.append(_as_uuid(descriptor.artifact_id, "artifact_ref"))
            data = self.storage.get(tenant, descriptor.artifact_id)
            if (
                data is None
                or len(data) != descriptor.byte_length
                or sha256_hex(data) != descriptor.sha256
            ):
                raise DurableEvidenceStoreError("artifact_bytes_missing_or_corrupt")
        return list(dict.fromkeys(ids))

    @staticmethod
    async def _assert_artifacts_active(
        session: AsyncSession, tenant: uuid.UUID, ids: list[uuid.UUID],
    ) -> None:
        if not ids:
            return
        rows = (
            await session.execute(
                sa.select(
                    models.intel_artifacts.c.artifact_id,
                    models.intel_artifacts.c.retention_status,
                ).where(
                    models.intel_artifacts.c.organization_id == tenant,
                    models.intel_artifacts.c.artifact_id.in_(ids),
                )
                # A reference must lock the artifact row for the rest of its
                # transaction. Retention candidate selection uses SKIP LOCKED on
                # the same rows, so a sweep cannot delete bytes while a new
                # observation is being attached. Deterministic order avoids
                # deadlocks when several artifacts are referenced at once.
                .order_by(models.intel_artifacts.c.artifact_id)
                .with_for_update()
            )
        ).mappings().all()
        if len(rows) != len(ids) or any(
            row["retention_status"] != models.ARTIFACT_ACTIVE for row in rows
        ):
            raise DurableEvidenceStoreError("artifact_unavailable")

    # -- observations ---------------------------------------------------------

    async def put_observation(
        self, *, tenant_id: uuid.UUID | str, investigation_id: uuid.UUID | str,
        canonical_entity: str, source: str, source_record_id: str,
        content_fingerprint: str, source_observed_at: datetime | str,
        scope: str = "entity", observation_type: str = "unknown",
        collected_at: datetime | str | None = None,
        ingested_at: datetime | str | None = None,
        payload: dict[str, Any] | None = None,
        freshness: dict[str, Any] | None = None,
        outcome: dict[str, Any] | None = None,
        provenance: dict[str, Any] | None = None,
        restrictions: list[Any] | None = None,
        artifact_refs: list[Any] | None = None,
        artifact_descriptors: list[ArtifactDescriptor] | None = None,
        uncertainty: dict[str, Any] | None = None,
        conflicts: list[Any] | None = None,
        schema_version: str = "1", transformation_version: str = "1",
        algorithm_version: str = "1", reference_version: str = "1",
    ) -> str:
        tenant = _as_uuid(tenant_id, "tenant_id")
        investigation = _as_uuid(investigation_id, "investigation_id")
        fingerprint = _as_digest(content_fingerprint, "content_fingerprint")
        observed = _as_datetime(source_observed_at, "source_observed_at")
        identity = observation_identity(
            tenant_id=tenant, investigation_id=investigation, source=source,
            source_record_id=source_record_id, content_fingerprint=fingerprint,
            source_observed_at=observed,
        )
        observation_uuid = _observation_uuid(identity)
        now = self.now()
        collected = _as_datetime(collected_at, "collected_at") if collected_at else now
        ingested = _as_datetime(ingested_at, "ingested_at") if ingested_at else now
        descriptors = list(artifact_descriptors or [])
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                existing = (
                    await session.execute(
                        sa.select(models.evidence_observations.c.id).where(
                            models.evidence_observations.c.organization_id == tenant,
                            models.evidence_observations.c.identity_digest == identity,
                        )
                    )
                ).scalar_one_or_none()
                if existing is not None:
                    await session.commit()
                    return str(existing)

                refs = await self._validated_artifact_ids(
                    session, tenant, list(artifact_refs or []), descriptors
                )
                for descriptor in descriptors:
                    await self._insert_artifact(
                        session, tenant, descriptor, provenance=None,
                        restrictions=None, width=None, height=None, now=now,
                    )
                await self._assert_artifacts_active(session, tenant, refs)
                await session.execute(
                    pg_insert(models.evidence_observations).values(
                        id=observation_uuid,
                        organization_id=tenant,
                        investigation_id=investigation,
                        canonical_entity=str(canonical_entity),
                        scope=str(scope)[:32],
                        observation_type=str(observation_type)[:64],
                        source=str(source),
                        source_record_id=str(source_record_id),
                        content_fingerprint=fingerprint,
                        source_observed_at=observed,
                        collected_at=collected,
                        ingested_at=ingested,
                        identity_digest=identity,
                        freshness=freshness or {},
                        outcome=outcome or {},
                        provenance=provenance or {},
                        restrictions=restrictions or [],
                        artifact_refs=[str(item) for item in refs],
                        uncertainty=uncertainty or {},
                        conflicts=conflicts or [],
                        schema_version=str(schema_version),
                        transformation_version=str(transformation_version),
                        algorithm_version=str(algorithm_version),
                        reference_version=str(reference_version),
                        payload=payload or {},
                        lifecycle_status=models.OBSERVATION_ACTIVE,
                        primary_artifact_id=refs[0] if refs else None,
                        created_at=now,
                        updated_at=now,
                    ).on_conflict_do_nothing(
                        index_elements=["organization_id", "identity_digest"]
                    )
                )
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise
        return str(observation_uuid)

    async def list_history(
        self, *, tenant_id: uuid.UUID | str, entity_key: str,
        limit: int = 100, cursor: str | None = None,
    ) -> list[dict[str, Any]]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        parsed = _decode_cursor(cursor, ("t", "id"))
        size = _limit(limit)
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            statement = (
                sa.select(models.evidence_observations)
                .where(
                    models.evidence_observations.c.organization_id == tenant,
                    models.evidence_observations.c.canonical_entity == str(entity_key),
                )
                .order_by(
                    models.evidence_observations.c.source_observed_at.desc(),
                    models.evidence_observations.c.id.desc(),
                )
                .limit(size)
            )
            if parsed is not None:
                statement = statement.where(
                    sa.tuple_(
                        models.evidence_observations.c.source_observed_at,
                        models.evidence_observations.c.id,
                    ) < sa.tuple_(_as_datetime(parsed["t"], "cursor"),
                                  _as_uuid(parsed["id"], "cursor"))
                )
            rows = (await session.execute(statement)).mappings().all()
        return [_row_dict(row, _OBSERVATION_FIELDS) for row in rows]

    async def list_investigation_observations(
        self, *, tenant_id: uuid.UUID | str, investigation_id: uuid.UUID | str,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Observations belonging to one investigation, tenant-scoped.

        History is normally queried by canonical entity; comparisons between
        investigations need the investigation id directly.
        """
        tenant = _as_uuid(tenant_id, "tenant_id")
        size = _limit(limit)
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            statement = (
                sa.select(models.evidence_observations)
                .where(
                    models.evidence_observations.c.organization_id == tenant,
                    models.evidence_observations.c.investigation_id
                    == str(investigation_id),
                )
                .order_by(
                    models.evidence_observations.c.source_observed_at.asc(),
                    models.evidence_observations.c.id.asc(),
                )
                .limit(size)
            )
            rows = (await session.execute(statement)).mappings().all()
        return [_row_dict(row, _OBSERVATION_FIELDS) for row in rows]

    # -- reference profiles and versions -------------------------------------

    async def put_reference_profile(
        self, *, tenant_id: uuid.UUID | str, brand: str, source: str,
        permission: str, created_by: uuid.UUID | str | None = None,
        asset_metadata: dict[str, Any] | None = None,
        restrictions: list[Any] | None = None, status: str = "ACTIVE",
        profile_id: uuid.UUID | str | None = None,
    ) -> str:
        tenant = _as_uuid(tenant_id, "tenant_id")
        now = self.now()
        requested = _as_uuid(profile_id, "profile_id") if profile_id else uuid.uuid4()
        actor = _as_uuid(created_by, "created_by") if created_by else None
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                await session.execute(
                    pg_insert(models.reference_profiles).values(
                        id=requested,
                        organization_id=tenant,
                        profile_id=requested,
                        brand=str(brand),
                        status=str(status),
                        source=str(source),
                        permission=str(permission),
                        created_by=actor,
                        created_at=now,
                        updated_at=now,
                        asset_metadata=asset_metadata or {},
                        restrictions=restrictions or [],
                    ).on_conflict_do_nothing(
                        index_elements=["organization_id", "brand", "source"]
                    )
                )
                row = (
                    await session.execute(
                        sa.select(models.reference_profiles.c.profile_id).where(
                            models.reference_profiles.c.organization_id == tenant,
                            models.reference_profiles.c.brand == str(brand),
                            models.reference_profiles.c.source == str(source),
                        )
                    )
                ).scalar_one()
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise
        return str(row)

    async def put_reference_version(
        self, *, tenant_id: uuid.UUID | str, profile_id: uuid.UUID | str,
        source: str, permission: str, asset_metadata: dict[str, Any],
        created_by: uuid.UUID | str | None = None, brand: str | None = None,
        provenance: dict[str, Any] | None = None,
        restrictions: list[Any] | None = None,
        artifact_refs: list[Any] | None = None,
        version: int | None = None,
    ) -> str:
        tenant = _as_uuid(tenant_id, "tenant_id")
        profile = _as_uuid(profile_id, "profile_id")
        actor = _as_uuid(created_by, "created_by") if created_by else None
        now = self.now()
        version_id = uuid.uuid4()
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                profile_row = (
                    await session.execute(
                        sa.select(
                            models.reference_profiles.c.brand,
                            models.reference_profiles.c.profile_id,
                        ).where(
                            models.reference_profiles.c.organization_id == tenant,
                            models.reference_profiles.c.profile_id == profile,
                        )
                    )
                ).mappings().one_or_none()
                if profile_row is None:
                    raise DurableEvidenceStoreError("reference_profile_not_found")
                refs = await self._validated_artifact_ids(
                    session, tenant, list(artifact_refs or []), []
                )
                await self._assert_artifacts_active(session, tenant, refs)
                if version is None:
                    version = (
                        await session.execute(
                            sa.select(
                                sa.func.coalesce(sa.func.max(
                                    models.reference_versions.c.version), 0) + 1
                            ).where(
                                models.reference_versions.c.organization_id == tenant,
                                models.reference_versions.c.profile_id == profile,
                            )
                        )
                    ).scalar_one()
                if int(version) < 1:
                    raise ValueError("invalid version")
                metadata = dict(asset_metadata or {})
                fingerprint = sha256_hex(canonical_json({
                    "asset_metadata": metadata,
                    "artifact_refs": [str(item) for item in refs],
                    "source": str(source),
                    "permission": str(permission),
                }).encode("utf-8"))
                await session.execute(
                    pg_insert(models.reference_versions).values(
                        id=version_id,
                        organization_id=tenant,
                        profile_id=profile,
                        version_id=version_id,
                        version=int(version),
                        brand=str(brand or profile_row["brand"]),
                        status="IMMUTABLE",
                        source=str(source),
                        permission=str(permission),
                        created_by=actor,
                        created_at=now,
                        asset_metadata=metadata,
                        provenance=provenance or {},
                        restrictions=restrictions or [],
                        content_fingerprint=fingerprint,
                        artifact_refs=[str(item) for item in refs],
                    ).on_conflict_do_nothing(
                        index_elements=["organization_id", "profile_id", "version"]
                    )
                )
                stored = (
                    await session.execute(
                        sa.select(models.reference_versions.c.version_id).where(
                            models.reference_versions.c.organization_id == tenant,
                            models.reference_versions.c.profile_id == profile,
                            models.reference_versions.c.version == int(version),
                        )
                    )
                ).scalar_one()
                await session.execute(
                    sa.update(models.reference_profiles)
                    .where(
                        models.reference_profiles.c.organization_id == tenant,
                        models.reference_profiles.c.profile_id == profile,
                    )
                    .values(current_version_id=stored, updated_at=now)
                )
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise
        return str(stored)

    async def get_reference_version(
        self, *, tenant_id: uuid.UUID | str, version_id: uuid.UUID | str,
    ) -> dict[str, Any] | None:
        tenant = _as_uuid(tenant_id, "tenant_id")
        version = _as_uuid(version_id, "version_id")
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            row = (
                await session.execute(
                    sa.select(models.reference_versions).where(
                        models.reference_versions.c.organization_id == tenant,
                        models.reference_versions.c.version_id == version,
                    )
                )
            ).mappings().one_or_none()
        return _version_dict(row) if row is not None else None

    async def list_reference_versions(
        self, *, tenant_id: uuid.UUID | str,
        profile_id: uuid.UUID | str | None = None,
        reference_id: uuid.UUID | str | None = None,
        brand: str | None = None,
        limit: int = 100, cursor: str | None = None,
    ) -> list[dict[str, Any]]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        if profile_id is None and reference_id is not None:
            profile_id = reference_id
        parsed = _decode_cursor(cursor, ("v", "id"))
        size = _limit(limit)
        async with self._session() as session:
            await self._set_tenant(session, tenant)
            statement = (
                sa.select(models.reference_versions)
                .where(models.reference_versions.c.organization_id == tenant)
                .order_by(
                    models.reference_versions.c.version.desc(),
                    models.reference_versions.c.id.desc(),
                )
                .limit(size)
            )
            if profile_id is not None:
                try:
                    profile = _as_uuid(profile_id, "profile_id")
                except ValueError:
                    return []
                statement = statement.where(
                    models.reference_versions.c.profile_id == profile
                )
            if brand is not None:
                statement = statement.where(
                    models.reference_versions.c.brand == str(brand)
                )
            if parsed is not None:
                statement = statement.where(
                    sa.tuple_(
                        models.reference_versions.c.version,
                        models.reference_versions.c.id,
                    ) < sa.tuple_(int(parsed["v"]), _as_uuid(parsed["id"], "cursor"))
                )
            rows = (await session.execute(statement)).mappings().all()
        return [_version_dict(row) for row in rows]

    # -- retention ------------------------------------------------------------

    @staticmethod
    def _artifact_candidates_sql(include_pending: bool, with_lock: bool) -> Any:
        statuses = (
            "('ACTIVE','PENDING_DELETE')" if include_pending else "('ACTIVE',)"
        )
        lock = " FOR UPDATE OF a SKIP LOCKED" if with_lock else ""
        return sa.text(
            "SELECT a.artifact_id, a.sha256, a.created_at "
            "FROM public.intel_artifacts a "
            "WHERE a.organization_id = :tenant "
            f"AND a.retention_status IN {statuses} "
            "AND a.created_at < :cutoff "
            "AND NOT EXISTS ("
            "  SELECT 1 FROM public.evidence_observations o "
            "  WHERE o.organization_id = a.organization_id "
            "    AND o.lifecycle_status = 'ACTIVE' "
            "    AND o.artifact_refs @> to_jsonb(a.artifact_id::text)"
            ") ORDER BY a.artifact_id LIMIT :size" + lock
        )

    @staticmethod
    def _artifact_candidates_count_sql(include_pending: bool) -> Any:
        statuses = (
            "('ACTIVE','PENDING_DELETE')" if include_pending else "('ACTIVE',)"
        )
        return sa.text(
            "SELECT count(*) FROM public.intel_artifacts a "
            "WHERE a.organization_id = :tenant "
            f"AND a.retention_status IN {statuses} "
            "AND a.created_at < :cutoff "
            "AND NOT EXISTS ("
            "  SELECT 1 FROM public.evidence_observations o "
            "  WHERE o.organization_id = a.organization_id "
            "    AND o.lifecycle_status = 'ACTIVE' "
            "    AND o.artifact_refs @> to_jsonb(a.artifact_id::text)"
            ")"
        )

    async def _insert_retention_event(
        self, session: AsyncSession, tenant: uuid.UUID, *,
        mode: str, reason_code: str, detail: dict[str, Any],
        affected_count: int, now: datetime,
        actor_user_id: uuid.UUID | None = None,
    ) -> uuid.UUID:
        event_id = uuid.uuid4()
        await session.execute(
            pg_insert(models.retention_events).values(
                id=event_id,
                organization_id=tenant,
                event_id=event_id,
                mode=mode,
                action="RETENTION_SWEEP",
                target_type="observation_and_artifact",
                reason_code=reason_code,
                detail=detail,
                dry_run=(mode == "DRY_RUN"),
                affected_count=affected_count,
                actor_user_id=actor_user_id,
                created_at=now,
            )
        )
        return event_id

    async def retention_dry_run(
        self, *, tenant_id: uuid.UUID | str,
        now: datetime | str | None = None,
        observation_retention_days: int = 180,
        artifact_retention_days: int = 180,
        limit: int = 100,
        actor_user_id: uuid.UUID | str | None = None,
    ) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        current = _as_datetime(now, "now") if now else self.now()
        obs_cutoff = current - timedelta(days=int(observation_retention_days))
        artifact_cutoff = current - timedelta(days=int(artifact_retention_days))
        size = _limit(limit, 1000)
        actor = _as_uuid(actor_user_id, "actor_user_id") if actor_user_id else None
        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                obs_count = (
                    await session.execute(
                        sa.select(sa.func.count()).select_from(
                            models.evidence_observations
                        ).where(
                            models.evidence_observations.c.organization_id == tenant,
                            models.evidence_observations.c.lifecycle_status
                            == models.OBSERVATION_ACTIVE,
                            models.evidence_observations.c.ingested_at < obs_cutoff,
                        )
                    )
                ).scalar_one()
                obs_ids = [
                    str(value) for value in (
                        await session.execute(
                            sa.select(models.evidence_observations.c.id).where(
                                models.evidence_observations.c.organization_id == tenant,
                                models.evidence_observations.c.lifecycle_status
                                == models.OBSERVATION_ACTIVE,
                                models.evidence_observations.c.ingested_at < obs_cutoff,
                            ).order_by(
                                models.evidence_observations.c.ingested_at.asc()
                            ).limit(size)
                        )
                    ).scalars().all()
                ]
                artifact_rows = (
                    await session.execute(
                        self._artifact_candidates_sql(True, False),
                        {"tenant": str(tenant), "cutoff": artifact_cutoff,
                         "size": size},
                    )
                ).mappings().all()
                artifact_count = (
                    await session.execute(
                        self._artifact_candidates_count_sql(True),
                        {"tenant": str(tenant), "cutoff": artifact_cutoff},
                    )
                ).scalar_one()
                artifact_ids = [str(row["artifact_id"]) for row in artifact_rows]
                detail = {
                    "observation_cutoff": _iso(obs_cutoff),
                    "artifact_cutoff": _iso(artifact_cutoff),
                    "observation_ids": obs_ids,
                    "artifact_ids": artifact_ids,
                }
                event_id = await self._insert_retention_event(
                    session, tenant, mode="DRY_RUN",
                    reason_code="scheduled_dry_run", detail=detail,
                    affected_count=int(obs_count) + int(artifact_count),
                    now=current, actor_user_id=actor,
                )
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise
        return {
            "dry_run": True,
            "event_id": str(event_id),
            "observation_cutoff": _iso(obs_cutoff),
            "artifact_cutoff": _iso(artifact_cutoff),
            "expired_observations": int(obs_count),
            "expired_artifacts": int(artifact_count),
            "observation_ids": obs_ids,
            "artifact_ids": artifact_ids,
        }

    async def retention_apply(
        self, *, tenant_id: uuid.UUID | str,
        now: datetime | str | None = None,
        observation_retention_days: int = 180,
        artifact_retention_days: int = 180,
        batch_limit: int = 100,
        actor_user_id: uuid.UUID | str | None = None,
    ) -> dict[str, Any]:
        tenant = _as_uuid(tenant_id, "tenant_id")
        current = _as_datetime(now, "now") if now else self.now()
        obs_cutoff = current - timedelta(days=int(observation_retention_days))
        artifact_cutoff = current - timedelta(days=int(artifact_retention_days))
        size = _limit(batch_limit, 1000)
        actor = _as_uuid(actor_user_id, "actor_user_id") if actor_user_id else None

        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                # Sample artifacts before retiring observations so that an
                # apply pass selects exactly what the preceding dry run saw;
                # retiring first would make still-referenced bytes look orphaned.
                artifact_ids = [
                    row["artifact_id"] for row in (
                        await session.execute(
                            self._artifact_candidates_sql(True, True),
                            {"tenant": str(tenant), "cutoff": artifact_cutoff,
                             "size": size},
                        )
                    ).mappings().all()
                ]
                if artifact_ids:
                    # The candidate predicate ran on the statement's snapshot.
                    # A writer that committed while row locks were acquired may
                    # have added a reference that snapshot never saw. Re-check
                    # with a fresh statement while the locks are still held: a
                    # now-referenced artifact must not lose its bytes.
                    referenced = set(
                        (
                            await session.execute(
                                sa.text(
                                    "SELECT a.artifact_id FROM public.intel_artifacts a "
                                    "WHERE a.organization_id = :tenant "
                                    "AND a.artifact_id IN :ids "
                                    "AND EXISTS ("
                                    "  SELECT 1 FROM public.evidence_observations o "
                                    "  WHERE o.organization_id = a.organization_id "
                                    "    AND o.lifecycle_status = 'ACTIVE' "
                                    "    AND o.artifact_refs @> to_jsonb(a.artifact_id::text)"
                                    ")"
                                ).bindparams(sa.bindparam("ids", expanding=True)),
                                {"tenant": str(tenant),
                                 "ids": [str(value) for value in artifact_ids]},
                            )
                        ).scalars().all()
                    )
                    artifact_ids = [
                        value for value in artifact_ids if value not in referenced
                    ]
                retired = [
                    str(value) for value in (
                        await session.execute(
                            sa.text(
                                "WITH eligible AS ("
                                " SELECT id FROM public.evidence_observations"
                                " WHERE organization_id = :tenant"
                                "   AND lifecycle_status = 'ACTIVE'"
                                "   AND ingested_at < :cutoff"
                                " ORDER BY ingested_at ASC LIMIT :size"
                                " FOR UPDATE SKIP LOCKED"
                                ") UPDATE public.evidence_observations o"
                                " SET lifecycle_status = 'RETIRED', deleted_at = :now,"
                                "     updated_at = :now"
                                " FROM eligible WHERE o.id = eligible.id"
                                " RETURNING o.id"
                            ),
                            {"tenant": str(tenant), "cutoff": obs_cutoff,
                             "size": size, "now": current},
                        )
                    ).scalars().all()
                ]
                if artifact_ids:
                    await session.execute(
                        sa.update(models.intel_artifacts)
                        .where(
                            models.intel_artifacts.c.organization_id == tenant,
                            models.intel_artifacts.c.artifact_id.in_(artifact_ids),
                        )
                        .values(
                            retention_status=models.ARTIFACT_PENDING_DELETE,
                            updated_at=current,
                        )
                    )
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise

        deleted: list[str] = []
        for artifact_id in artifact_ids:
            if self.storage.delete(tenant, artifact_id):
                deleted.append(str(artifact_id))

        async with self._session() as session:
            try:
                await self._set_tenant(session, tenant)
                if artifact_ids:
                    await session.execute(
                        sa.update(models.intel_artifacts)
                        .where(
                            models.intel_artifacts.c.organization_id == tenant,
                            models.intel_artifacts.c.artifact_id.in_(artifact_ids),
                        )
                        .values(
                            retention_status=models.ARTIFACT_DELETED,
                            deleted_at=current,
                            updated_at=current,
                        )
                    )
                event_id = await self._insert_retention_event(
                    session, tenant, mode="APPLY",
                    reason_code="retention_applied",
                    detail={
                        "retired_observation_ids": retired,
                        "deleted_artifact_ids": deleted,
                        "artifact_candidates": [str(value) for value in artifact_ids],
                    },
                    affected_count=len(retired) + len(deleted),
                    now=current, actor_user_id=actor,
                )
                await session.commit()
            except Exception:
                await self._rollback(session)
                raise
        return {
            "dry_run": False,
            "event_id": str(event_id),
            "retired_observations": len(retired),
            "deleted_artifacts": len(deleted),
            "retired_observation_ids": retired,
            "deleted_artifact_ids": deleted,
        }

    async def apply_retention(self, **kwargs: Any) -> dict[str, Any]:
        """Compatibility alias for the retention sweep used by service layers."""
        return await self.retention_apply(**kwargs)


__all__ = [
    "DurableEvidenceStore", "DurableEvidenceStoreError", "canonical_json",
    "observation_identity",
]
