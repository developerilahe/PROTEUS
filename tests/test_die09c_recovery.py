"""DIE-09C cross-system storage recovery and shared-reference retention.

Every storage-failure scenario below runs the real ``FilesystemArtifactStorage``
and the real ``DurableEvidenceStore`` against a verified disposable loopback
PostgreSQL (marker die07b-disposable-marker, database ``proteus``).  All writes
use uniquely named tenants/rows that are removed in teardown.  No Neon, no new
migration, no deployment and no recurring cleanup is involved.

Expected safety outcome is declared by each assertion: bytes are never presented
as available unless metadata AND hash verification both succeed; a failed
transaction never corrupts a valid reference; reconciliation is read-only and
bounded; and retention never removes bytes that a live observation references.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.artifacts.storage import (  # noqa: E402
    ArtifactStorageError, FilesystemArtifactStorage, sha256_hex,
)
from persistence import durable_store as ds  # noqa: E402
from persistence.durable_store import DurableEvidenceStore  # noqa: E402

DB_URL = os.environ.get(
    "DIE09C_DATABASE_URL",
    "postgresql+asyncpg://postgres:test_superuser_pw@127.0.0.1:55434/proteus",
).strip()
SYNC_URL = DB_URL.replace("postgresql+asyncpg://", "postgresql+psycopg://")
DATA = b"die09c-controlled-artifact-bytes-" * 4
OTHER = b"die09c-different-controlled-bytes-" * 4


# One loop for the whole module: the async engine pool keeps connections bound
# to the loop that created them, so asyncio.run() per call would fail closed.
_LOOP = asyncio.new_event_loop()
asyncio.set_event_loop(_LOOP)


def run(coro: Any) -> Any:
    return _LOOP.run_until_complete(coro)


def verify_disposable() -> dict[str, Any] | None:
    """Positive database-side identity check; fail closed to Mode A otherwise."""
    if not DB_URL:
        return None
    from sqlalchemy.engine import make_url

    parsed = make_url(DB_URL)
    if (parsed.host or "").lower() not in {"127.0.0.1", "localhost", "::1"}:
        return None
    if parsed.port != 55434 or (parsed.database or "") != "proteus":
        return None
    engine = create_engine(SYNC_URL, connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as connection:
            identity = connection.execute(text(
                "select current_database(), current_user, inet_server_addr()::text"
            )).one()
            marker = connection.execute(text(
                "select environment, marker from public.proteus_disposable_marker where id=1"
            )).one()
            version = connection.execute(text("select version_num from alembic_version")).one()
            if marker[0] != "disposable-test" or marker[1] != "die07b-disposable-marker":
                return None
            return {
                "database": identity[0], "role": identity[1], "server": identity[2],
                "marker": marker[1], "alembic": version[0], "neon": False,
            }
    except Exception:
        return None
    finally:
        engine.dispose()


IDENTITY = verify_disposable()
pytestmark = pytest.mark.skipif(IDENTITY is None, reason="verified disposable PostgreSQL required")


@dataclass
class Env:
    engine: Any
    sessions: Any
    root: Path
    storage: FilesystemArtifactStorage
    tenants: list[uuid.UUID] = field(default_factory=list)
    scans: list[uuid.UUID] = field(default_factory=list)
    users: list[uuid.UUID] = field(default_factory=list)

    def new_tenant(self, *, now_fn: Any = None) -> tuple[uuid.UUID, uuid.UUID, DurableEvidenceStore]:
        tenant, investigation, user = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        run(self._bootstrap(tenant, investigation, user))
        self.tenants.append(tenant)
        self.scans.append(investigation)
        self.users.append(user)
        store = DurableEvidenceStore(
            self.sessions, storage=self.storage,
            now_fn=now_fn or (lambda: datetime.now(timezone.utc)),
        )
        return tenant, investigation, store

    def add_investigation(self, tenant: uuid.UUID) -> uuid.UUID:
        investigation = uuid.uuid4()
        run(self._add_scan(tenant, investigation))
        self.scans.append(investigation)
        return investigation

    async def _add_scan(self, tenant: uuid.UUID, investigation: uuid.UUID) -> None:
        owner = self.users[self.tenants.index(tenant)]
        async with self.engine.begin() as connection:
            await connection.execute(text(
                "insert into scans(id,organization_id,created_by_user_id,brand,scan_pass,"
                "online_enrich,inspect_websites) values(:id,:org,:u,'die09c.example',1,false,false)"
            ), {"id": investigation, "org": tenant, "u": owner})

    async def _bootstrap(self, tenant: uuid.UUID, investigation: uuid.UUID, user: uuid.UUID) -> None:
        async with self.engine.begin() as connection:
            await connection.execute(text(
                "insert into users(id,email,email_normalized,password_hash) "
                "values(:id,:e,:e,'die09c-fixture')"
            ), {"id": user, "e": f"{user.hex}@die09c.example"})
            await connection.execute(text(
                "insert into organizations(id,name,slug,kind,owner_user_id,created_by_user_id) "
                "values(:id,:n,:s,'personal',:u,:u)"
            ), {"id": tenant, "n": "die09c", "s": f"die09c-{tenant.hex[:10]}", "u": user})
            await connection.execute(text(
                "insert into scans(id,organization_id,created_by_user_id,brand,scan_pass,"
                "online_enrich,inspect_websites) values(:id,:org,:u,'die09c.example',1,false,false)"
            ), {"id": investigation, "org": tenant, "u": user})

    async def cleanup(self) -> None:
        async with self.engine.begin() as connection:
            for tenant in self.tenants:
                for table in (
                    "evidence_observations", "retention_events", "reference_versions",
                    "reference_profiles", "intel_artifacts",
                ):
                    await connection.execute(
                        text(f"delete from public.{table} where organization_id=:t"),
                        {"t": tenant},
                    )
            for investigation in self.scans:
                await connection.execute(text("delete from scans where id=:i"),
                                         {"i": investigation})
            for user in self.users:
                await connection.execute(text(
                    "delete from organizations where owner_user_id=:u "
                    "or created_by_user_id=:u"
                ), {"u": user})
                await connection.execute(text("delete from users where id=:u"), {"u": user})
        await self.engine.dispose()

    def content(self, tenant: uuid.UUID, artifact_id: str) -> Path:
        content, _ = self.storage._object_paths(tenant, artifact_id)
        return content

    def sidecar(self, tenant: uuid.UUID, artifact_id: str) -> Path:
        _, sidecar = self.storage._object_paths(tenant, artifact_id)
        return sidecar


@pytest.fixture
def env() -> Env:
    engine = create_async_engine(DB_URL, connect_args={"ssl": False})
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    root = Path(tempfile.mkdtemp(
        prefix="die09c-", dir=r"C:\Users\hm\AppData\Local\Temp\opencode"
    ))
    fixture = Env(engine, sessions, root, FilesystemArtifactStorage(root))
    try:
        yield fixture
    finally:
        run(fixture.cleanup())
        shutil.rmtree(root, ignore_errors=True)


FIXED_OBSERVED = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def _obs(tenant: uuid.UUID, investigation: uuid.UUID, *, refs: list[str] | None = None,
         observed: datetime | None = None, ingested: datetime | None = None,
         record: str = "rec-1") -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return dict(
        tenant_id=tenant, investigation_id=investigation,
        canonical_entity="die09c.example", source="die09c-fixture",
        source_record_id=record, content_fingerprint="a" * 64,
        source_observed_at=observed or FIXED_OBSERVED,
        collected_at=now, ingested_at=ingested or now,
        artifact_refs=refs or [],
    )


async def _row_count(env: Env, table: str, tenant: uuid.UUID) -> int:
    async with env.sessions() as session:
        return int((await session.execute(
            text(f"select count(*) from public.{table} where organization_id=:t"),
            {"t": tenant},
        )).scalar_one())


# --- R1: eight cross-system failure scenarios --------------------------------

def test_write_failure_before_metadata_persistence(env: Env):
    tenant, _, store = env.new_tenant()

    class BrokenStorage:
        def put(self, *args: Any, **kwargs: Any) -> Any:
            raise ArtifactStorageError("simulated write failure")
        def get(self, *args: Any, **kwargs: Any) -> Any:
            return None
        def delete(self, *args: Any, **kwargs: Any) -> bool:
            return False

    store.storage = BrokenStorage()
    with pytest.raises(ArtifactStorageError):
        run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    assert run(_row_count(env, "intel_artifacts", tenant)) == 0


def test_successful_write_then_db_rollback_leaves_no_available_artifact(env: Env):
    tenant, _, store = env.new_tenant()
    original = store._insert_artifact

    async def failing(*args: Any, **kwargs: Any) -> None:
        await original(*args, **kwargs)
        raise RuntimeError("simulated DB failure after bytes were written")

    store._insert_artifact = failing  # type: ignore[assignment]
    with pytest.raises(RuntimeError, match="simulated DB failure"):
        run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    assert run(_row_count(env, "intel_artifacts", tenant)) == 0
    # New store instance: metadata absent, so bytes are not presented as available.
    fresh = DurableEvidenceStore(env.sessions, storage=env.storage)
    digest = sha256_hex(DATA)
    from core.artifacts.storage import artifact_id_for
    artifact = artifact_id_for(tenant, digest)
    assert run(fresh.get_artifact(tenant_id=tenant, artifact_id=artifact)) is None
    orphan = run(fresh.detect_orphans(tenant_id=tenant))
    assert any(item["sha256"] == digest for item in orphan["files_without_metadata"])
    assert orphan["deletions_performed"] == 0


def test_process_termination_after_write_before_metadata_commit(env: Env):
    tenant, _, store = env.new_tenant()
    descriptor = env.storage.put(tenant, DATA, media_type="image/png", purpose="screenshot")
    restarted = FilesystemArtifactStorage(env.root)  # brand-new process-equivalent instance
    assert restarted.get(tenant, descriptor.artifact_id) == DATA
    fresh = DurableEvidenceStore(env.sessions, storage=restarted)
    assert run(fresh.get_artifact(tenant_id=tenant, artifact_id=descriptor.artifact_id)) is None
    assert run(_row_count(env, "intel_artifacts", tenant)) == 0
    found = run(fresh.detect_orphans(tenant_id=tenant))
    assert [item["artifact_id"] for item in found["files_without_metadata"]] == [
        str(descriptor.artifact_id)
    ]


def test_committed_metadata_referencing_missing_content_is_unavailable(env: Env):
    tenant, investigation, store = env.new_tenant()
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    env.content(tenant, art["artifact_id"]).unlink()
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"])) is None
    with pytest.raises(ds.DurableEvidenceStoreError, match="artifact_bytes_missing_or_corrupt"):
        run(store.put_observation(**_obs(tenant, investigation, refs=[art["artifact_id"]])))
    found = run(store.detect_orphans(tenant_id=tenant))
    assert found["metadata_without_valid_bytes"][0]["artifact_id"] == art["artifact_id"]


def test_corrupted_bytes_fail_verification(env: Env):
    tenant, investigation, store = env.new_tenant()
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    env.content(tenant, art["artifact_id"]).write_bytes(b"tampered-not-the-original-bytes")
    assert env.storage.get(tenant, art["artifact_id"]) is None
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"])) is None
    with pytest.raises(ds.DurableEvidenceStoreError, match="artifact_bytes_missing_or_corrupt"):
        run(store.put_observation(**_obs(tenant, investigation, refs=[art["artifact_id"]])))


def test_concurrent_identical_artifact_writes_preserve_references(env: Env):
    tenant, investigation, store = env.new_tenant()

    async def scenario() -> Any:
        arts = await asyncio.gather(*[
            store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot")
            for _ in range(4)
        ])
        assert len({item["artifact_id"] for item in arts}) == 1
        refs = [art["artifact_id"] for art in arts]
        obs = await asyncio.gather(*[
            store.put_observation(**_obs(tenant, investigation, refs=[item], record="identical"))
            for item in refs
        ])
        return arts[0], obs

    art, obs = run(scenario())
    assert len(set(obs)) == 1
    assert run(_row_count(env, "evidence_observations", tenant)) == 1
    assert run(_row_count(env, "intel_artifacts", tenant)) == 1
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"])) is not None


def test_concurrent_different_artifact_writes_distinct(env: Env):
    tenant, _, store = env.new_tenant()

    async def scenario() -> Any:
        return await asyncio.gather(*[
            store.put_artifact(tenant_id=tenant, data=DATA + bytes([i]), purpose="screenshot")
            for i in range(4)
        ])

    arts = run(scenario())
    assert len({item["artifact_id"] for item in arts}) == 4
    assert run(_row_count(env, "intel_artifacts", tenant)) == 4


def test_repeated_recovery_execution_is_idempotent(env: Env):
    tenant, _, store = env.new_tenant()
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    env.content(tenant, art["artifact_id"]).write_bytes(b"lost-bytes")
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"])) is None
    # Recovery requires the matching bytes; repeating it is harmless.
    run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    recovered = run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"]))
    assert recovered is not None and recovered["data"] == DATA
    assert run(_row_count(env, "intel_artifacts", tenant)) == 1
    first = run(store.detect_orphans(tenant_id=tenant))
    second = run(store.detect_orphans(tenant_id=tenant))
    assert first == second
    assert first["files_without_metadata"] == []
    assert first["metadata_without_valid_bytes"] == []


# --- R2: safety invariants ---------------------------------------------------

def test_repair_requires_matching_content(env: Env):
    tenant, _, store = env.new_tenant()
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    original_id = art["artifact_id"]
    env.content(tenant, original_id).write_bytes(b"corrupt")
    wrong = run(store.put_artifact(tenant_id=tenant, data=OTHER, purpose="screenshot"))
    assert wrong["artifact_id"] != original_id
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=original_id)) is None
    # A forged sidecar digest cannot manufacture availability.
    import json
    sidecar = env.sidecar(tenant, original_id)
    payload = json.loads(sidecar.read_text(encoding="utf-8"))
    payload["sha256"] = sha256_hex(b"corrupt")
    sidecar.write_text(json.dumps(payload), encoding="utf-8")
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=original_id)) is None
    run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=original_id)) is not None


def test_failed_transaction_does_not_corrupt_valid_reference(env: Env):
    tenant, investigation, store = env.new_tenant()
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    good = run(store.put_observation(**_obs(tenant, investigation, refs=[art["artifact_id"]])))
    from core.artifacts.storage import artifact_id_for
    missing = str(artifact_id_for(tenant, sha256_hex(b"never-written")))
    with pytest.raises(ds.DurableEvidenceStoreError):
        run(store.put_observation(**_obs(tenant, investigation, refs=[missing], record="bad")))
    assert run(_row_count(env, "evidence_observations", tenant)) == 1
    async def refs() -> Any:
        async with env.sessions() as session:
            return (await session.execute(text(
                "select artifact_refs from public.evidence_observations where id=:i"
            ), {"i": uuid.UUID(good)})).scalar_one()
    assert run(refs()) == [art["artifact_id"]]
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"])) is not None


def test_orphan_detection_bounded_dry_run_and_opaque(env: Env):
    tenant, _, store = env.new_tenant()
    env.storage.put(tenant, DATA, media_type="image/png", purpose="screenshot")
    env.storage.put(tenant, OTHER, media_type="image/png", purpose="screenshot")
    result = run(store.detect_orphans(tenant_id=tenant, limit=1))
    assert result["dry_run"] is True and result["deletions_performed"] == 0
    assert result["objects_scanned"] == 1 and result["limit"] == 1
    assert len(result["files_without_metadata"]) == 1
    assert all("path" not in item and "data" not in item
               for item in result["files_without_metadata"])
    assert result == run(store.detect_orphans(tenant_id=tenant, limit=1))


# --- R3: shared-reference retention -----------------------------------------

def test_shared_reference_one_tenant_two_investigations(env: Env):
    old = datetime.now(timezone.utc) - timedelta(days=400)
    tenant, inv_a, store = env.new_tenant(now_fn=lambda: old)
    inv_b = env.add_investigation(tenant)
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    ref = art["artifact_id"]
    first = run(store.put_observation(**_obs(tenant, inv_a, refs=[ref], record="a")))
    second = run(store.put_observation(**_obs(tenant, inv_b, refs=[ref], record="b")))
    assert first != second

    async def retire(observation_id: str) -> None:
        async with env.engine.begin() as connection:
            await connection.execute(text(
                "update public.evidence_observations set lifecycle_status='RETIRED' "
                "where id=:i and organization_id=:t"
            ), {"i": uuid.UUID(observation_id), "t": tenant})

    run(retire(first))
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=ref)) is not None
    still_referenced = run(DurableEvidenceStore(env.sessions, storage=env.storage).retention_dry_run(
        tenant_id=tenant, artifact_retention_days=180, observation_retention_days=180,
    ))
    assert ref not in still_referenced["artifact_ids"]
    run(retire(second))
    eligible = run(DurableEvidenceStore(env.sessions, storage=env.storage).retention_dry_run(
        tenant_id=tenant, artifact_retention_days=180, observation_retention_days=180,
    ))
    assert ref in eligible["artifact_ids"]


def test_cross_tenant_identical_content_has_separate_identities(env: Env):
    tenant_a, inv_a, store_a = env.new_tenant()
    tenant_b, inv_b, store_b = env.new_tenant()
    art_a = run(store_a.put_artifact(tenant_id=tenant_a, data=DATA, purpose="screenshot"))
    art_b = run(store_b.put_artifact(tenant_id=tenant_b, data=DATA, purpose="screenshot"))
    assert art_a["artifact_id"] != art_b["artifact_id"]
    assert run(store_b.get_artifact(tenant_id=tenant_b, artifact_id=art_a["artifact_id"])) is None
    assert run(store_a.get_artifact(tenant_id=tenant_a, artifact_id=art_b["artifact_id"])) is None
    # Foreign delete cannot touch the other tenant's bytes.
    assert env.storage.delete(tenant_b, art_a["artifact_id"]) is False
    assert run(store_a.get_artifact(tenant_id=tenant_a, artifact_id=art_a["artifact_id"])) is not None
    # Cleanup in one tenant never affects the other.
    run(store_a.put_observation(**_obs(tenant_a, inv_a, refs=[art_a["artifact_id"]])))
    run(store_b.put_observation(**_obs(tenant_b, inv_b, refs=[art_b["artifact_id"]])))
    assert run(store_b.get_artifact(tenant_id=tenant_b, artifact_id=art_b["artifact_id"])) is not None


# --- R4: permission / lifecycle gates ---------------------------------------

def test_expired_and_deleted_content_denied_at_store(env: Env):
    tenant, investigation, store = env.new_tenant()
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot",
                                 restrictions=["CONTRACTUAL_DELETE"]))
    visible = run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"]))
    assert visible is not None and visible["restrictions"] == ["CONTRACTUAL_DELETE"]
    async def set_status(status: str) -> None:
        async with env.engine.begin() as connection:
            await connection.execute(text(
                "update public.intel_artifacts set retention_status=:s "
                "where organization_id=:t and artifact_id=:a"
            ), {"s": status, "t": tenant, "a": uuid.UUID(art["artifact_id"])})
    for status in ("PENDING_DELETE", "DELETED"):
        run(set_status(status))
        assert run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"])) is None
        with pytest.raises(ds.DurableEvidenceStoreError, match="artifact_unavailable"):
            run(store.put_observation(**_obs(tenant, investigation,
                                             refs=[art["artifact_id"]], record=status)))


def test_audit_events_contain_no_restricted_content(env: Env):
    old = datetime.now(timezone.utc) - timedelta(days=400)
    tenant, _, store = env.new_tenant(now_fn=lambda: old)
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    run(DurableEvidenceStore(env.sessions, storage=env.storage).retention_apply(
        tenant_id=tenant, artifact_retention_days=180, observation_retention_days=180,
    ))
    async def details() -> Any:
        async with env.sessions() as session:
            return (await session.execute(text(
                "select detail from public.retention_events where organization_id=:t"
            ), {"t": tenant})).scalars().all()
    for detail in run(details()):
        encoded = str(detail)
        assert sha256_hex(DATA) not in encoded
        assert DATA.decode("ascii", "ignore")[:12] not in encoded
        assert "raw" not in encoded and "path" not in encoded
        assert art["artifact_id"] in detail.get("deleted_artifact_ids", [])


# --- R5: cleanup correctness -------------------------------------------------

def test_dry_run_matches_apply_and_repeat_is_idempotent(env: Env):
    old = datetime.now(timezone.utc) - timedelta(days=400)
    tenant, _, store = env.new_tenant(now_fn=lambda: old)
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    current = DurableEvidenceStore(env.sessions, storage=env.storage)
    dry = run(current.retention_dry_run(tenant_id=tenant, artifact_retention_days=180,
                                        observation_retention_days=180))
    assert [art["artifact_id"]] == dry["artifact_ids"]
    applied = run(current.retention_apply(tenant_id=tenant, artifact_retention_days=180,
                                          observation_retention_days=180))
    assert applied["deleted_artifact_ids"] == dry["artifact_ids"]
    assert run(store.get_artifact(tenant_id=tenant, artifact_id=art["artifact_id"])) is None
    second = run(current.retention_apply(tenant_id=tenant, artifact_retention_days=180,
                                         observation_retention_days=180))
    assert second["deleted_artifact_ids"] == []


def test_concurrent_cleanup_keeps_newly_referenced_artifact(env: Env):
    old = datetime.now(timezone.utc) - timedelta(days=400)
    tenant, investigation, store = env.new_tenant(now_fn=lambda: old)
    art = run(store.put_artifact(tenant_id=tenant, data=DATA, purpose="screenshot"))
    original = ds.DurableEvidenceStore._artifact_candidates_sql

    def slow(include_pending: bool, with_lock: bool) -> Any:
        from sqlalchemy import text as sql_text
        statement = str(original(include_pending, with_lock))
        statement = statement.replace(
            "SELECT a.artifact_id, a.sha256, a.created_at ",
            "SELECT a.artifact_id, a.sha256, a.created_at, pg_sleep(0.4) ", 1,
        )
        return sql_text(statement)

    ds.DurableEvidenceStore._artifact_candidates_sql = staticmethod(slow)  # type: ignore[assignment]
    try:
        async def scenario() -> Any:
            current = DurableEvidenceStore(env.sessions, storage=env.storage)
            sweep = current.retention_apply(
                tenant_id=tenant, artifact_retention_days=180,
                observation_retention_days=180, batch_limit=10,
            )
            write = current.put_observation(**_obs(
                tenant, investigation, refs=[art["artifact_id"]], record="concurrent"
            ))
            return await asyncio.gather(sweep, write)

        cleanup, observation_id = run(scenario())
        # The reference created during the sweep must survive: no premature removal.
        assert cleanup["deleted_artifact_ids"] == []
        async def state() -> Any:
            async with env.sessions() as session:
                row = (await session.execute(text(
                    "select o.lifecycle_status, o.artifact_refs, a.retention_status "
                    "from public.evidence_observations o join public.intel_artifacts a "
                    "on o.artifact_refs ? a.artifact_id::text where o.id=:i"
                ), {"i": uuid.UUID(observation_id)})).mappings().one()
                return dict(row)
        final = run(state())
        assert final["lifecycle_status"] == "ACTIVE"
        assert final["retention_status"] == "ACTIVE"
        assert run(store.get_artifact(tenant_id=tenant,
                                      artifact_id=art["artifact_id"])) is not None
    finally:
        ds.DurableEvidenceStore._artifact_candidates_sql = staticmethod(original)  # type: ignore[assignment]


def test_foreign_tenant_cannot_trigger_deletion(env: Env):
    old = datetime.now(timezone.utc) - timedelta(days=400)
    tenant_a, _, store_a = env.new_tenant(now_fn=lambda: old)
    tenant_b, _, store_b = env.new_tenant()
    art = run(store_a.put_artifact(tenant_id=tenant_a, data=DATA, purpose="screenshot"))
    result = run(store_b.retention_apply(tenant_id=tenant_b, artifact_retention_days=180,
                                         observation_retention_days=180))
    assert result["deleted_artifact_ids"] == []
    assert run(store_a.get_artifact(tenant_id=tenant_a, artifact_id=art["artifact_id"])) is not None


def test_recurring_destructive_cleanup_disabled():
    source = (ROOT / "persistence" / "durable_store.py").read_text(encoding="utf-8")
    for token in ("cron", "APScheduler", "schedule_every", "recurring_cleanup("):
        assert token not in source
    assert "retention_apply" in source  # explicit, caller-invoked only
