"""DIE-09 migration, RLS, store and artifact backend validation.

Runs only against a disposable PostgreSQL database positively verified by
``db_safety.verify_test_database()`` (mode B, marker + database-side identity).
Upgrade and downgrade are exercised at module scope; no owner ``.env``, shared
Neon endpoint or deployed database is ever touched.
"""
from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from core.artifacts import ArtifactStorage, FilesystemArtifactStorage, sha256_hex
from persistence.durable_models import (
    ARTIFACT_ACTIVE, ARTIFACT_DELETED, OBSERVATION_ACTIVE, OBSERVATION_RETIRED,
)
from persistence.durable_store import (
    DurableEvidenceStore, DurableEvidenceStoreError, observation_identity,
)

try:
    import conftest as root_conftest
except ImportError:  # pragma: no cover
    root_conftest = None

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
SU_URL = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()
NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
TABLES = (
    "intel_artifacts", "evidence_observations", "reference_profiles",
    "reference_versions", "retention_events",
)
ORG_A = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
ORG_B = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
INVESTIGATION_A = uuid.UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")
USER_A = uuid.UUID("dddddddd-dddd-4ddd-8ddd-dddddddddddd")
USER_B = uuid.UUID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
PASSWORD_MARKER = "ci-app-password"


def _same_instance() -> bool:
    if not (APP_URL and MIGRATION_URL and SU_URL):
        return False
    try:
        urls = [make_url(url) for url in (APP_URL, MIGRATION_URL, SU_URL)]
    except Exception:
        return False
    return len({
        (url.host, url.port, url.database) for url in urls
    }) == 1


def _db_ready() -> bool:
    if not _same_instance():
        return False
    if not any(importlib.util.find_spec(name) for name in ("psycopg2", "psycopg")):
        return False
    if root_conftest is not None and getattr(
        root_conftest, "VALIDATION_MODE", "A"
    ) != "B":
        return False
    try:
        from db_safety import verify_test_database
        return verify_test_database() == "B"
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _db_ready(),
    reason="requires an independently verified disposable PostgreSQL (mode B)",
)


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


def _sync(url: str):
    return create_engine(url.replace("+asyncpg", "+psycopg"))


def _su(sql: str, params: dict | None = None) -> list:
    engine = _sync(SU_URL)
    try:
        with engine.begin() as connection:
            result = connection.execute(text(sql), params or {})
            return list(result) if result.returns_rows else []
    finally:
        engine.dispose()


def _su_scalar(sql: str, params: dict | None = None):
    rows = _su(sql, params)
    return rows[0][0] if rows else None


def _app_scalar(
    sql: str, params: dict | None = None, *, tenant: uuid.UUID | None = None
):
    engine = _sync(APP_URL)
    try:
        with engine.begin() as connection:
            if tenant is not None:
                connection.execute(
                    text("SELECT set_config('app.current_organization_id', :t, true)"),
                    {"t": str(tenant)},
                )
            row = connection.execute(text(sql), params or {}).first()
            return row[0] if row else None
    finally:
        engine.dispose()


def _table_exists(name: str) -> bool:
    return bool(_su_scalar(
        "SELECT to_regclass('public.' || :name) IS NOT NULL", {"name": name}
    ))


@pytest.fixture(scope="module", autouse=True)
def _migration_cycle():
    source = (ROOT / "migrations" / "versions" / "0013_durable_evidence.py").read_text(
        encoding="utf-8"
    )
    assert 'revision = "0013_durable_evidence"' in source
    assert 'down_revision = "0012_provider_accounting"' in source
    assert "def downgrade()" in source
    previous = os.environ.get("PROTEUS_MIGRATION_DATABASE_URL")
    os.environ["PROTEUS_MIGRATION_DATABASE_URL"] = MIGRATION_URL
    try:
        command.downgrade(_alembic_config(), "0012_provider_accounting")
        assert not any(_table_exists(name) for name in TABLES)
        command.upgrade(_alembic_config(), "head")
        assert all(_table_exists(name) for name in TABLES)
        yield
        assert all(_table_exists(name) for name in TABLES)
    finally:
        if previous is None:
            os.environ.pop("PROTEUS_MIGRATION_DATABASE_URL", None)
        else:
            os.environ["PROTEUS_MIGRATION_DATABASE_URL"] = previous


@pytest.fixture(scope="module")
def tenants():
    for user_id, email in (
        (USER_A, "die09-owner-a@example.com"),
        (USER_B, "die09-owner-b@example.com"),
    ):
        _su(
            "INSERT INTO public.users (id, email, email_normalized, password_hash) "
            "VALUES (:id, :email, :email, 'not-a-plaintext-secret') "
            "ON CONFLICT (id) DO NOTHING",
            {"id": str(user_id), "email": email},
        )
    for org_id, user_id, slug in (
        (ORG_A, USER_A, "die09-tenant-a"),
        (ORG_B, USER_B, "die09-tenant-b"),
    ):
        _su(
            "INSERT INTO public.organizations "
            "(id, name, slug, kind, owner_user_id, created_by_user_id) "
            "VALUES (:id, :name, :slug, 'personal', :user, :user) "
            "ON CONFLICT (id) DO NOTHING",
            {"id": str(org_id), "name": slug, "slug": slug, "user": str(user_id)},
        )
    _su(
        "INSERT INTO public.scans "
        "(id, organization_id, created_by_user_id, brand, scan_pass, "
        " online_enrich, inspect_websites) "
        "VALUES (:id, :org, :user, 'die09.example', 1, false, false) "
        "ON CONFLICT (id) DO NOTHING",
        {"id": str(INVESTIGATION_A), "org": str(ORG_A), "user": str(USER_A)},
    )
    yield SimpleNamespace(a=ORG_A, b=ORG_B, investigation=INVESTIGATION_A)
    _su(
        "DELETE FROM public.scans WHERE id = ANY(:ids)",
        {"ids": [str(INVESTIGATION_A)]},
    )
    for org_id, user_id in ((ORG_A, USER_A), (ORG_B, USER_B)):
        _su("DELETE FROM public.organizations WHERE id = :id", {"id": str(org_id)})
        _su("DELETE FROM public.users WHERE id = :id", {"id": str(user_id)})


@pytest.fixture(autouse=True)
def _clean_die09_rows():
    _su(
        "TRUNCATE TABLE public.retention_events, public.reference_versions, "
        "public.reference_profiles, public.evidence_observations, "
        "public.intel_artifacts CASCADE"
    )
    yield


@pytest.fixture
def env(tmp_path, tenants):
    engine = create_async_engine(APP_URL, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    storage = FilesystemArtifactStorage(tmp_path / "artifacts")
    store = DurableEvidenceStore(factory, storage=storage, now_fn=lambda: NOW)
    yield SimpleNamespace(
        store=store, factory=factory, engine=engine, storage=storage,
        root=tmp_path / "artifacts", tenants=tenants,
    )
    asyncio.run(engine.dispose())


def _observation(**overrides):
    values = dict(
        tenant_id=ORG_A, investigation_id=INVESTIGATION_A,
        canonical_entity="acmecorp-login.example.com", scope="domain",
        observation_type="dns_a", source="System DNS",
        source_record_id="dns-a-1", content_fingerprint=sha256_hex(b"8.8.8.8"),
        source_observed_at=NOW, collected_at=NOW,
        payload={"addresses": ["8.8.8.8"]},
    )
    values.update(overrides)
    return values


def _cursor(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# --- migration / RLS / roles -------------------------------------------------

def test_migration_rls_policies_composite_fks_and_narrow_grants():
    rows = _su(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
        "WHERE relname = ANY(:names)",
        {"names": list(TABLES)},
    )
    assert len(rows) == len(TABLES)
    assert all(row[1] is True and row[2] is True for row in rows)
    for table in TABLES:
        policies = _su_scalar(
            "SELECT count(*) FROM pg_policies WHERE schemaname='public' "
            "AND tablename=:table AND policyname LIKE 'die09_%'",
            {"table": table},
        )
        assert policies >= 3
    for name in (
        "fk_die09_observations_scan_org",
        "fk_die09_observations_artifact_org",
        "fk_die09_versions_profile_org",
        "uq_die09_observations_identity",
        "uq_die09_artifacts_org_sha256",
    ):
        assert _su_scalar(
            "SELECT count(*) FROM pg_constraint WHERE conname=:name",
            {"name": name},
        ) == 1
    assert _su_scalar(
        "SELECT has_table_privilege('proteus_app', "
        "'public.evidence_observations', 'DELETE')"
    ) is False
    assert _su_scalar(
        "SELECT has_table_privilege('proteus_app', "
        "'public.reference_versions', 'UPDATE')"
    ) is False
    assert _su_scalar(
        "SELECT has_column_privilege('proteus_app', "
        "'public.evidence_observations', 'payload', 'UPDATE')"
    ) is False
    assert _su_scalar(
        "SELECT has_column_privilege('proteus_app', "
        "'public.evidence_observations', 'lifecycle_status', 'UPDATE')"
    ) is True


def test_app_role_without_tenant_context_cannot_insert():
    engine = _sync(APP_URL)
    try:
        with pytest.raises(DBAPIError):
            with engine.begin() as connection:
                connection.execute(text(
                    "INSERT INTO public.intel_artifacts "
                    "(artifact_id, sha256, media_type, byte_length, purpose, "
                    " organization_id, restrictions, provenance, retention_status, "
                    " storage_key, created_at, updated_at) "
                    "VALUES (gen_random_uuid(), repeat('a',64), 'text/plain', 1, "
                    "'test', :org, '[]'::jsonb, '{}'::jsonb, 'ACTIVE', 'k', now(), now())"
                ), {"org": str(ORG_A)})
    finally:
        engine.dispose()


# --- artifacts / isolation ---------------------------------------------------

def test_artifact_dedup_opaque_ids_and_no_path_leakage(env):
    async def run():
        first = await env.store.put_artifact(
            tenant_id=ORG_A, data=b"same-bytes", media_type="image/png",
            purpose="screenshot",
        )
        replay = await env.store.put_artifact(
            tenant_id=ORG_A, data=b"same-bytes", media_type="image/png",
            purpose="screenshot",
        )
        foreign = await env.store.put_artifact(
            tenant_id=ORG_B, data=b"same-bytes", media_type="image/png",
            purpose="screenshot",
        )
        assert first["artifact_id"] == replay["artifact_id"]
        assert first["artifact_id"] != foreign["artifact_id"]
        record = await env.store.get_artifact(
            tenant_id=ORG_A, artifact_id=first["artifact_id"]
        )
        assert record is not None and record["data"] == b"same-bytes"
        safe_metadata = {key: value for key, value in record.items() if key != "data"}
        assert "storage_key" not in record
        assert str(env.root) not in json.dumps(safe_metadata)
        assert await env.store.get_artifact(
            tenant_id=ORG_B, artifact_id=first["artifact_id"]
        ) is None
        return first, replay, foreign

    first, replay, foreign = asyncio.run(run())
    rendered = json.dumps([first, replay, foreign])
    assert str(env.root) not in rendered
    assert ".bin" not in rendered and "tenants/" not in rendered
    assert PASSWORD_MARKER not in rendered
    assert _app_scalar(
        "SELECT count(*) FROM public.intel_artifacts WHERE organization_id=:org",
        {"org": str(ORG_A)}, tenant=ORG_A,
    ) == 1
    assert _app_scalar(
        "SELECT count(*) FROM public.intel_artifacts WHERE organization_id=:org",
        {"org": str(ORG_B)}, tenant=ORG_B,
    ) == 1


def test_corrupted_or_missing_artifact_is_unavailable_and_repairable(env):
    async def put():
        return await env.store.put_artifact(
            tenant_id=ORG_A, data=b"hash-me", media_type="text/plain",
            purpose="evidence",
        )

    artifact = asyncio.run(put())
    artifact_id = uuid.UUID(artifact["artifact_id"])
    content, sidecar = env.storage._object_paths(ORG_A, artifact_id)
    content.write_bytes(b"corrupted")
    assert asyncio.run(env.store.get_artifact(
        tenant_id=ORG_A, artifact_id=artifact_id
    )) is None
    sidecar.unlink()
    assert asyncio.run(env.store.get_artifact(
        tenant_id=ORG_A, artifact_id=artifact_id
    )) is None
    repaired = asyncio.run(put())
    assert repaired["artifact_id"] == artifact["artifact_id"]
    repaired_record = asyncio.run(env.store.get_artifact(
        tenant_id=ORG_A, artifact_id=artifact_id
    ))
    assert repaired_record is not None and repaired_record["data"] == b"hash-me"


def test_tenant_isolation_for_observations_and_references(env):
    async def run():
        observation_id = await env.store.put_observation(**_observation())
        profile_id = await env.store.put_reference_profile(
            tenant_id=ORG_A, brand="acmecorp.example", source="manual",
            permission="internal",
        )
        version_id = await env.store.put_reference_version(
            tenant_id=ORG_A, profile_id=profile_id, source="manual",
            permission="internal", asset_metadata={"logo": "acme"},
        )
        assert await env.store.get_reference_version(
            tenant_id=ORG_B, version_id=version_id
        ) is None
        assert await env.store.list_history(
            tenant_id=ORG_B, entity_key="acmecorp-login.example.com"
        ) == []
        return observation_id, version_id

    observation_id, version_id = asyncio.run(run())
    assert _app_scalar(
        "SELECT count(*) FROM public.evidence_observations WHERE organization_id=:org",
        {"org": str(ORG_B)}, tenant=ORG_B,
    ) == 0
    assert _app_scalar(
        "SELECT count(*) FROM public.reference_versions WHERE organization_id=:org",
        {"org": str(ORG_B)}, tenant=ORG_B,
    ) == 0
    foreign_view = json.dumps({"observation": observation_id, "version": version_id})
    assert str(env.root) not in foreign_view and ".bin" not in foreign_view


# --- observations ------------------------------------------------------------

def test_observation_identity_idempotency_distinct_times_and_paging(env):
    async def run():
        first = await env.store.put_observation(**_observation())
        replay = await env.store.put_observation(**_observation())
        later = await env.store.put_observation(**_observation(
            source_observed_at=NOW + timedelta(minutes=5),
        ))
        assert first == replay
        assert first != later
        expected = observation_identity(
            tenant_id=ORG_A, investigation_id=INVESTIGATION_A,
            source="System DNS", source_record_id="dns-a-1",
            content_fingerprint=sha256_hex(b"8.8.8.8"), source_observed_at=NOW,
        )
        assert first == str(uuid.UUID(bytes=bytes.fromhex(expected)[:16], version=5))
        history = await env.store.list_history(
            tenant_id=ORG_A, entity_key="acmecorp-login.example.com", limit=1
        )
        assert len(history) == 1
        cursor = _cursor({"t": history[0]["source_observed_at"], "id": history[0]["id"]})
        rest = await env.store.list_history(
            tenant_id=ORG_A, entity_key="acmecorp-login.example.com",
            limit=10, cursor=cursor,
        )
        assert {item["id"] for item in rest} == {first}
        all_rows = await env.store.list_history(
            tenant_id=ORG_A, entity_key="acmecorp-login.example.com", limit=10
        )
        assert {item["id"] for item in all_rows} == {first, later}
        return first, later

    asyncio.run(run())
    assert _app_scalar(
        "SELECT count(*) FROM public.evidence_observations WHERE organization_id=:org",
        {"org": str(ORG_A)}, tenant=ORG_A,
    ) == 2


def test_observation_requires_available_artifact_and_rolls_back(env):
    async def run():
        artifact = await env.store.put_artifact(
            tenant_id=ORG_A, data=b"proof", media_type="application/json",
            purpose="evidence",
        )
        artifact_id = artifact["artifact_id"]
        with pytest.raises(DurableEvidenceStoreError):
            await env.store.put_observation(**_observation(
                source_record_id="missing-artifact",
                artifact_refs=[str(uuid.uuid4())],
            ))
        assert _app_scalar(
            "SELECT count(*) FROM public.evidence_observations WHERE source_record_id="
            "'missing-artifact'",
            tenant=ORG_A,
        ) == 0
        content, sidecar = env.storage._object_paths(ORG_A, uuid.UUID(artifact_id))
        sidecar.unlink()
        with pytest.raises(DurableEvidenceStoreError):
            await env.store.put_observation(**_observation(
                source_record_id="corrupt-artifact",
                artifact_refs=[artifact_id],
            ))
        env.storage.put(ORG_A, b"proof", media_type="application/json",
                        purpose="evidence")
        observation_id = await env.store.put_observation(**_observation(
            source_record_id="valid-artifact", artifact_refs=[artifact_id],
        ))
        history = await env.store.list_history(
            tenant_id=ORG_A, entity_key="acmecorp-login.example.com"
        )
        assert history[0]["id"] == observation_id
        assert history[0]["artifact_refs"] == [artifact_id]
        record = await env.store.get_artifact(
            tenant_id=ORG_A, artifact_id=artifact_id
        )
        assert record is not None and record["data"] == b"proof"

    asyncio.run(run())


def test_failed_commit_leaves_no_observable_artifact(env):
    class FailingCommitSession(AsyncSession):
        async def commit(self):  # pragma: no cover - called exactly once
            await super().rollback()
            raise RuntimeError("forced commit failure")

    engine = create_async_engine(APP_URL, poolclass=NullPool)
    factory = async_sessionmaker(engine, class_=FailingCommitSession,
                                 expire_on_commit=False)
    store = DurableEvidenceStore(factory, storage=env.storage, now_fn=lambda: NOW)
    try:
        with pytest.raises(RuntimeError, match="forced commit failure"):
            asyncio.run(store.put_artifact(
                tenant_id=ORG_A, data=b"uncommitted",
                media_type="text/plain", purpose="evidence",
            ))
    finally:
        asyncio.run(engine.dispose())
    assert _su_scalar("SELECT count(*) FROM public.intel_artifacts") == 0
    assert asyncio.run(env.store.get_artifact(
        tenant_id=ORG_A,
        artifact_id=uuid.uuid5(
            uuid.UUID("6ba7b812-9dad-11d1-80b4-00c04fd430c8"),
            f"{ORG_A.hex}:{sha256_hex(b'uncommitted')}",
        ),
    )) is None


def test_concurrent_duplicate_writes_create_one_artifact_and_observation(tmp_path, tenants):
    storage = FilesystemArtifactStorage(tmp_path / "concurrent")
    payload = _observation(source_record_id="concurrent")

    def worker(_: int):
        async def run():
            engine = create_async_engine(APP_URL, poolclass=NullPool)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            store = DurableEvidenceStore(factory, storage=storage,
                                         now_fn=lambda: NOW)
            try:
                artifact = await store.put_artifact(
                    tenant_id=ORG_A, data=b"concurrent-bytes",
                    media_type="text/plain", purpose="evidence",
                )
                observation_id = await store.put_observation(
                    **payload, artifact_refs=[artifact["artifact_id"]],
                )
                return artifact["artifact_id"], observation_id
            finally:
                await engine.dispose()

        return asyncio.run(run())

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(8)))
    assert len({artifact_id for artifact_id, _ in results}) == 1
    assert len({observation_id for _, observation_id in results}) == 1
    assert _app_scalar(
        "SELECT count(*) FROM public.intel_artifacts WHERE organization_id=:org",
        {"org": str(ORG_A)}, tenant=ORG_A,
    ) == 1
    assert _app_scalar(
        "SELECT count(*) FROM public.evidence_observations WHERE organization_id=:org",
        {"org": str(ORG_A)}, tenant=ORG_A,
    ) == 1


# --- reference versions / retention -----------------------------------------

def test_reference_versions_are_immutable_and_tenant_scoped(env):
    async def run():
        profile_id = await env.store.put_reference_profile(
            tenant_id=ORG_A, brand="acmecorp.example", source="manual",
            permission="internal", created_by=USER_A,
        )
        replay_profile = await env.store.put_reference_profile(
            tenant_id=ORG_A, brand="acmecorp.example", source="manual",
            permission="internal",
        )
        assert replay_profile == profile_id
        first = await env.store.put_reference_version(
            tenant_id=ORG_A, profile_id=profile_id, source="manual",
            permission="internal", asset_metadata={"logo": "v1"},
        )
        duplicate = await env.store.put_reference_version(
            tenant_id=ORG_A, profile_id=profile_id, source="manual",
            permission="internal", asset_metadata={"logo": "v1"}, version=1,
        )
        assert duplicate == first
        second = await env.store.put_reference_version(
            tenant_id=ORG_A, profile_id=profile_id, source="manual",
            permission="internal", asset_metadata={"logo": "v2"},
        )
        assert first != second
        versions = await env.store.list_reference_versions(
            tenant_id=ORG_A, profile_id=profile_id
        )
        assert [item["version"] for item in versions] == [2, 1]
        detail = await env.store.get_reference_version(
            tenant_id=ORG_A, version_id=second
        )
        assert detail["asset_metadata"] == {"logo": "v2"}
        assert detail["content_fingerprint"] == sha256_hex(json.dumps({
            "artifact_refs": [], "asset_metadata": {"logo": "v2"},
            "permission": "internal", "source": "manual",
        }, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return profile_id, first, second

    profile_id, first, second = asyncio.run(run())
    assert _su_scalar(
        "SELECT count(*) FROM public.reference_versions WHERE organization_id=:org",
        {"org": str(ORG_A)},
    ) == 2
    assert _app_scalar(
        "SELECT current_version_id::text FROM public.reference_profiles "
        "WHERE profile_id=:id",
        {"id": str(uuid.UUID(profile_id))}, tenant=ORG_A,
    ) == second


def test_retention_dry_run_then_apply_does_not_delete_referenced_bytes(env):
    async def run():
        referenced = await env.store.put_artifact(
            tenant_id=ORG_A, data=b"referenced", media_type="text/plain",
            purpose="evidence",
        )
        orphan = await env.store.put_artifact(
            tenant_id=ORG_A, data=b"orphan", media_type="text/plain",
            purpose="cache",
        )
        await env.store.put_observation(**_observation(
            source_record_id="retention",
            artifact_refs=[referenced["artifact_id"]],
            ingested_at=NOW,
        ))
        future = NOW + timedelta(days=10)
        dry = await env.store.retention_dry_run(
            tenant_id=ORG_A, now=future, observation_retention_days=1,
            artifact_retention_days=1,
        )
        assert dry["dry_run"] is True
        assert dry["expired_observations"] == 1
        assert dry["expired_artifacts"] == 1
        assert dry["artifact_ids"] == [orphan["artifact_id"]]
        assert _su_scalar(
            "SELECT retention_status FROM public.intel_artifacts WHERE artifact_id=:id",
            {"id": str(uuid.UUID(orphan["artifact_id"]))},
        ) == ARTIFACT_ACTIVE
        assert _su_scalar(
            "SELECT lifecycle_status FROM public.evidence_observations LIMIT 1"
        ) == OBSERVATION_ACTIVE
        assert not any(
            str(env.root) in json.dumps(item) for item in (dry,)
        )

        applied = await env.store.retention_apply(
            tenant_id=ORG_A, now=future, observation_retention_days=1,
            artifact_retention_days=1,
        )
        assert applied["dry_run"] is False
        assert applied["retired_observations"] == 1
        assert applied["deleted_artifacts"] == 1
        assert applied["deleted_artifact_ids"] == [orphan["artifact_id"]]
        assert await env.store.get_artifact(
            tenant_id=ORG_A, artifact_id=orphan["artifact_id"]
        ) is None
        kept = await env.store.get_artifact(
            tenant_id=ORG_A, artifact_id=referenced["artifact_id"]
        )
        assert kept is not None and kept["data"] == b"referenced"
        return referenced["artifact_id"], orphan["artifact_id"]

    referenced_id, orphan_id = asyncio.run(run())
    assert _su_scalar(
        "SELECT retention_status FROM public.intel_artifacts WHERE artifact_id=:id",
        {"id": str(uuid.UUID(referenced_id))},
    ) == ARTIFACT_ACTIVE
    assert _su_scalar(
        "SELECT retention_status FROM public.intel_artifacts WHERE artifact_id=:id",
        {"id": str(uuid.UUID(orphan_id))},
    ) == ARTIFACT_DELETED
    assert _su_scalar(
        "SELECT lifecycle_status FROM public.evidence_observations LIMIT 1"
    ) == OBSERVATION_RETIRED
    modes = _su(
        "SELECT mode, affected_count FROM public.retention_events ORDER BY mode"
    )
    assert [row[0] for row in modes] == ["APPLY", "DRY_RUN"]
    assert all(row[1] > 0 for row in modes)


def test_storage_abstraction_contract_and_no_plaintext_secret(env):
    assert isinstance(env.storage, ArtifactStorage)
    descriptor = env.storage.put(
        ORG_A, b"contract", media_type="text/plain", purpose="evidence"
    )
    assert env.storage.get(ORG_A, descriptor.artifact_id) == b"contract"
    rendered = json.dumps(descriptor.to_dict())
    assert str(env.root) not in rendered
    assert PASSWORD_MARKER not in rendered
    assert env.storage.delete(ORG_A, descriptor.artifact_id) is True
    assert env.storage.get(ORG_A, descriptor.artifact_id) is None
