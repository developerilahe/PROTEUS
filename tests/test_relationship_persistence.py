"""DIE-11 relationship persistence on a verified disposable PostgreSQL only.

Mode A: no database configuration -> all database-backed tests skip cleanly.
Mode B: owner/app/superuser URLs must all be loopback port 55434, database
``proteus`` and carry the database-side marker ``die07b-disposable-marker``.
No Neon, staging/production migration, shared database or deployment is used.
All fixtures use unique tenants and are deleted in teardown.
"""
from __future__ import annotations

import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from persistence import relationship_models as models  # noqa: E402
from persistence.relationship_store import (  # noqa: E402
    RelationshipConflict, RelationshipStore, RelationshipStoreError,
)

OWNER_URL = os.environ.get(
    "DIE11_MIGRATION_DATABASE_URL",
    "postgresql+psycopg://proteus_owner:ci-owner-password@127.0.0.1:55434/proteus",
).strip()
APP_URL = os.environ.get(
    "DIE11_APP_DATABASE_URL",
    "postgresql+psycopg://proteus_app:ci-app-password@127.0.0.1:55434/proteus",
).strip()
SUPERUSER_URL = os.environ.get(
    "DIE11_SUPERUSER_DATABASE_URL",
    "postgresql+psycopg://postgres:ci-superuser-password@127.0.0.1:55434/proteus",
).strip()
ASYNC_OWNER = OWNER_URL.replace("postgresql+psycopg://", "postgresql+asyncpg://")
ASYNC_APP = APP_URL.replace("postgresql+psycopg://", "postgresql+asyncpg://")
ASYNC_SUPERUSER = SUPERUSER_URL.replace("postgresql+psycopg://",
                                       "postgresql+asyncpg://")
MARKER = "die07b-disposable-marker"
TABLES = (
    "cluster_members", "cluster_versions", "relationship_clusters",
    "relationship_evidence", "relationship_edges",
)

_LOOP = asyncio.new_event_loop()
asyncio.set_event_loop(_LOOP)


def run(coro: Any) -> Any:
    return _LOOP.run_until_complete(coro)


def verify_disposable() -> dict[str, Any] | None:
    """Positive DB-side identity check for both roles.

    The restricted app role cannot read the marker table, so its identity is
    proved by its connection facts plus owner-side marker and role facts on the
    same server address.
    """
    from sqlalchemy.engine import make_url
    from scripts.bench.die09_benchmark import verify_disposable as check

    owner = check(OWNER_URL, "proteus_owner")
    superuser = check(SUPERUSER_URL, "postgres")
    if owner is None or superuser is None:
        return None
    parsed = make_url(APP_URL)
    if ((parsed.host or "").lower() not in {"127.0.0.1", "localhost", "::1"}
            or parsed.port != 55434 or parsed.database != "proteus"):
        return None
    app_engine = create_engine(APP_URL, connect_args={"connect_timeout": 5})
    engine = create_engine(OWNER_URL, connect_args={"connect_timeout": 5})
    try:
        with app_engine.connect() as app, engine.connect() as connection:
            identity = app.execute(text(
                "select current_database(), current_user, inet_server_addr()::text"
            )).one()
            server = connection.execute(text(
                "select inet_server_addr()::text")).scalar()
            marker = connection.execute(text(
                "select environment, marker from public.proteus_disposable_marker "
                "where id=1")).one()
            role = connection.execute(text(
                "select rolname, rolcanlogin, rolsuper from pg_roles "
                "where rolname='proteus_app'")).one()
            if (identity[0] != "proteus" or identity[1] != "proteus_app"
                    or identity[2] != server or marker[0] != "disposable-test"
                    or marker[1] != MARKER or role[0] != "proteus_app"
                    or not role[1] or role[2]):
                return None
            ready = connection.execute(text(
                "select to_regclass('public.relationship_edges'), "
                "to_regclass('public.cluster_members')"
            )).one()
            if not ready[0] or not ready[1]:
                return None
            app_identity = {
                "classification": "DISPOSABLE_LOOPBACK_POSTGRESQL",
                "database": identity[0], "verified_role": identity[1],
                "server_address": identity[2], "marker": marker[1],
                "neon": False,
            }
    except Exception:
        return None
    finally:
        app_engine.dispose()
        engine.dispose()
    return {"owner": owner, "app": app_identity, "marker": MARKER}


IDENTITY = verify_disposable()
pytestmark = pytest.mark.skipif(
    IDENTITY is None, reason="verified disposable PostgreSQL with DIE-11 tables required"
)


class Env:
    def __init__(self) -> None:
        self.owner_engine = create_async_engine(ASYNC_OWNER, connect_args={"ssl": False})
        self.app_engine = create_async_engine(ASYNC_APP, connect_args={"ssl": False})
        self.super_engine = create_async_engine(ASYNC_SUPERUSER,
                                                connect_args={"ssl": False})
        self.owner = async_sessionmaker(self.owner_engine, expire_on_commit=False)
        self.app = async_sessionmaker(self.app_engine, expire_on_commit=False)
        self.tenants: list[uuid.UUID] = []
        self.scans: list[uuid.UUID] = []
        self.scan_by_tenant: dict[uuid.UUID, uuid.UUID] = {}
        self.users: list[uuid.UUID] = []
        self.user_by_tenant: dict[uuid.UUID, uuid.UUID] = {}
        self.observations: list[str] = []

    def store(self, *, app: bool = False) -> RelationshipStore:
        return RelationshipStore(self.app if app else self.owner)

    @staticmethod
    async def _context(connection: Any, tenant: uuid.UUID,
                       user: uuid.UUID) -> None:
        await connection.execute(text(
            "select set_config('app.current_user_id', :u, true)"), {"u": str(user)})
        await connection.execute(text(
            "select set_config('app.current_organization_id', :t, true)"),
            {"t": str(tenant)})

    def new_tenant(self) -> tuple[uuid.UUID, uuid.UUID, RelationshipStore]:
        tenant, scan, user = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        run(self._bootstrap(tenant, scan, user))
        self.tenants.append(tenant)
        self.scans.append(scan)
        self.scan_by_tenant[tenant] = scan
        self.users.append(user)
        self.user_by_tenant[tenant] = user
        return tenant, scan, self.store()

    def add_scan(self, tenant: uuid.UUID) -> uuid.UUID:
        scan = uuid.uuid4()
        owner_user = self.users[self.tenants.index(tenant)]
        run(self._insert_scan(tenant, scan, owner_user))
        self.scans.append(scan)
        self.scan_by_tenant[tenant] = scan
        return scan

    async def _insert_scan(self, tenant: uuid.UUID, scan: uuid.UUID,
                           user: uuid.UUID) -> None:
        async with self.owner_engine.begin() as connection:
            await self._context(connection, tenant, user)
            await connection.execute(text(
                "insert into scans(id,organization_id,created_by_user_id,brand,"
                "scan_pass,online_enrich,inspect_websites) "
                "values(:id,:org,:u,'die11.example',1,false,false)"
            ), {"id": scan, "org": tenant, "u": user})

    async def _bootstrap(self, tenant: uuid.UUID, scan: uuid.UUID,
                         user: uuid.UUID) -> None:
        async with self.owner_engine.begin() as connection:
            await self._context(connection, tenant, user)
            await connection.execute(text(
                "insert into users(id,email,email_normalized,password_hash) "
                "values(:id,:e,:e,'die11-fixture')"
            ), {"id": user, "e": f"{user.hex}@die11.example"})
            await connection.execute(text(
                "insert into organizations(id,name,slug,kind,owner_user_id,"
                "created_by_user_id) values(:id,:n,:s,'personal',:u,:u)"
            ), {"id": tenant, "n": "die11", "s": f"die11-{tenant.hex[:10]}",
                "u": user})
        await self._insert_scan(tenant, scan, user)

    async def add_observation(self, tenant: uuid.UUID, digest: str,
                              status: str = "ACTIVE") -> None:
        scan = self.scan_by_tenant[tenant]
        async with self.owner_engine.begin() as connection:
            await self._context(connection, tenant, self.user_by_tenant[tenant])
            await connection.execute(text(
                "insert into evidence_observations(organization_id,investigation_id,"
                "canonical_entity,scope,observation_type,source,source_record_id,"
                "content_fingerprint,source_observed_at,collected_at,ingested_at,"
                "identity_digest,schema_version,transformation_version,"
                "algorithm_version,reference_version,payload,lifecycle_status) "
                "values(:org,:scan,'die11.example','ENTITY','ASSOCIATION','TEST',"
                "'rec',:digest,now(),now(),now(),:digest,'1','1','1','1',"
                "'{}'::jsonb,:status)"
            ), {"org": tenant, "scan": scan, "digest": digest, "status": status})
        self.observations.append(digest)

    async def cleanup(self) -> None:
        # Superuser bypasses FORCE RLS for fixture teardown only.
        order = ("cluster_members", "relationship_clusters", "cluster_versions",
                 "relationship_evidence", "relationship_edges")
        async with self.super_engine.begin() as connection:
            for tenant in self.tenants:
                for table in order:
                    await connection.execute(
                        text(f"delete from public.{table} where organization_id=:t"),
                        {"t": tenant},
                    )
                await connection.execute(text(
                    "delete from evidence_observations where organization_id=:t"),
                    {"t": tenant})
                await connection.execute(text(
                    "delete from scans where organization_id=:t"), {"t": tenant})
                await connection.execute(text(
                    "delete from organizations where id=:t"), {"t": tenant})
                await connection.execute(text(
                    "delete from users where id=:u"),
                    {"u": self.user_by_tenant[tenant]})
        await self.owner_engine.dispose()
        await self.app_engine.dispose()
        await self.super_engine.dispose()


@pytest.fixture
def env() -> Env:
    fixture = Env()
    try:
        yield fixture
    finally:
        run(fixture.cleanup())


def edge(source: str, target: str, *, observed: str,
         evidence: list[Any] | None = None, **extra: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "source_entity": source, "target_entity": target,
        "relationship_type": "SHARED_CERT", "relationship_level": "WEAK_ASSOCIATION",
        "observed_at": observed, "evidence": evidence or [],
    }
    value.update(extra)
    return value


T0 = "2026-11-01T00:00:00+00:00"
T1 = "2026-11-02T00:00:00+00:00"


def test_upgrade_schema_security(env: Env) -> None:
    engine = create_engine(OWNER_URL)
    try:
        with engine.connect() as connection:
            for table in TABLES:
                assert connection.execute(text(
                    "select relrowsecurity, relforcerowsecurity from pg_class "
                    "where oid = to_regclass(:name)"
                ), {"name": f"public.{table}"}).one() == (True, True)
                policies = {row[0] for row in connection.execute(text(
                    "select policyname from pg_policies where schemaname='public' "
                    "and tablename=:t"
                ), {"t": table})}
                assert {"die11_owner_all", "die11_app_select",
                        "die11_app_insert", "die11_app_update"} <= policies
                privileges = connection.execute(text(
                    "select privilege_type from information_schema.role_table_grants "
                    "where table_schema='public' and table_name=:t "
                    "and grantee='proteus_app'"
                ), {"t": table}).scalars().all()
                assert "DELETE" not in privileges
                assert "TRUNCATE" not in privileges
            cols = connection.execute(text(
                "select column_name from information_schema.columns "
                "where table_schema='public' and table_name='relationship_evidence'"
            )).scalars().all()
            assert "payload" not in cols and "body" not in cols
            fks = connection.execute(text(
                "select conname, confrelid::regclass::text from pg_constraint "
                "where contype='f' and conrelid = to_regclass("
                "'public.relationship_evidence')"
            )).all()
            assert any(name == "fk_die11_evidence_observation_org"
                       for name, _ in fks)
            assert any(name == "fk_die11_evidence_artifact_org"
                       for name, _ in fks)
            indexes = connection.execute(text(
                "select indexname from pg_indexes where schemaname='public' "
                "and tablename in ('relationship_edges','cluster_members',"
                "'cluster_versions','relationship_evidence')"
            )).scalars().all()
            for expected in ("ix_die11_edges_entity", "ix_die11_edges_time",
                             "ix_die11_members_cluster",
                             "ix_die11_versions_cluster",
                             "ix_die11_evidence_retention"):
                assert expected in indexes
    finally:
        engine.dispose()


def test_put_edges_is_idempotent_and_temporal(env: Env) -> None:
    tenant, scan, store = env.new_tenant()
    first = run(store.put_edges(
        tenant_id=tenant, investigation_id=scan,
        edges=[edge("alpha.example", "beta.example", observed=T0,
                    relationship_type="SHARED_CERT", evidence=["obs-a"])],
    ))
    assert first["inserted"] == 1 and first["evidence_inserted"] == 1
    second = run(store.put_edges(
        tenant_id=tenant, investigation_id=scan,
        edges=[edge("beta.example", "alpha.example", observed=T1,
                    relationship_type="SHARED_CERT",
                    evidence=["obs-a", {"evidence_ref": "obs-2",
                                         "source": "TEST"}])],
    ))
    assert second["inserted"] == 0 and second["updated"] == 1
    assert second["evidence_inserted"] == 1
    assert first["edge_digests"] == second["edge_digests"]
    rows = run(store.get_entity_relationships(
        tenant_id=tenant, entity="alpha.example", limit=5))
    assert len(rows["items"]) == 1
    assert rows["items"][0]["last_observed_at"].startswith("2026-11-02")
    assert rows["items"][0]["evidence_count"] == 2
    reverse = run(store.get_entity_relationships(
        tenant_id=tenant, entity="beta.example", limit=5))
    assert len(reverse["items"]) == 1
    paged = run(store.get_entity_relationships(
        tenant_id=tenant, entity="alpha.example", limit=1))
    assert paged["next_cursor"] is None


def test_expired_evidence_cannot_support_current_edge(env: Env) -> None:
    tenant, scan, store = env.new_tenant()
    observation_ref = "b" * 64
    run(env.add_observation(tenant, observation_ref))
    result = run(store.put_edges(
        tenant_id=tenant, investigation_id=scan,
        edges=[edge("old.example", "stale.example", observed=T0,
                    evidence=[observation_ref])],
    ))
    assert result["evidence_inserted"] == 1
    current = run(store.get_entity_relationships(
        tenant_id=tenant, entity="old.example"))
    assert len(current["items"]) == 1

    async def retire() -> None:
        async with env.owner_engine.begin() as connection:
            await env._context(connection, tenant, env.user_by_tenant[tenant])
            await connection.execute(text(
                "update evidence_observations set lifecycle_status='RETIRED' "
                "where organization_id=:t and identity_digest=:d"),
                {"t": tenant, "d": observation_ref})

    run(retire())
    current = run(store.get_entity_relationships(
        tenant_id=tenant, entity="old.example"))
    assert current["items"] == []
    report = run(store.retention_dry_run(
        tenant_id=tenant, now="2026-11-30T00:00:00+00:00"))
    assert report["mode"] == "DRY_RUN" and report["writes"] == 0
    reconciled = run(store.recompute(tenant_id=tenant, dry_run=True))
    assert reconciled["edges_examined"] == 1
    assert reconciled["evidence_expired"] == 1
    assert reconciled["edges_expired"] == 1 and reconciled["writes"] == 0
    retired_ref = "c" * 64
    run(env.add_observation(tenant, retired_ref, status="RETIRED"))
    excluded = run(store.put_edges(
        tenant_id=tenant, investigation_id=scan, edges=[edge(
            "expired.example", "peer.example", observed=T0,
            evidence=[retired_ref])]))
    assert excluded["evidence_excluded_expired"] == 1


def test_cluster_versions_membership_and_changes(env: Env) -> None:
    tenant, scan, store = env.new_tenant()
    added = run(store.put_edges(
        tenant_id=tenant, investigation_id=scan, edges=[
            edge("c1.example", "c2.example", observed=T0,
                 evidence=["cluster-ev-1"]),
            edge("c3.example", "c4.example", observed=T0,
                 evidence=["cluster-ev-2"]),
        ],
    ))
    first, second = added["edge_digests"]
    cluster = {"cluster_id": str(uuid.uuid5(uuid.NAMESPACE_DNS, tenant.hex)),
               "label": "controlled-cluster", "members": [first]}
    v1 = run(store.put_cluster(tenant_id=tenant, cluster=cluster))
    assert v1["version"] == 1 and v1["created"]
    replay = run(store.put_cluster(tenant_id=tenant, cluster=cluster,
                                   previous_version_id=v1["version_id"]))
    assert replay["idempotent"] and replay["version"] == 1
    v2 = run(store.put_cluster(
        tenant_id=tenant, cluster={**cluster, "members": [first, second]},
        previous_version_id=v1["version_id"]))
    assert v2["version"] == 2
    versions = run(store.list_cluster_versions(
        tenant_id=tenant, cluster_id=cluster["cluster_id"]))
    assert [item["version"] for item in versions["items"]] == [2, 1]
    assert versions["items"][1]["status"] == "SUPERSEDED"
    members = run(store.get_cluster_members(
        tenant_id=tenant, cluster_id=cluster["cluster_id"], version=1))
    assert len(members["items"]) == 1
    changes = run(store.cluster_changes(
        tenant_id=tenant, cluster_id=cluster["cluster_id"], since_version=1))
    assert changes["added"] == [added["edge_ids"][1]]
    assert changes["removed"] == []
    assert changes["to_version"] == 2
    current = run(store.get_cluster(
        tenant_id=tenant, cluster_id=cluster["cluster_id"]))
    assert current["version"]["version_id"] == v2["version_id"]
    with pytest.raises(RelationshipConflict):
        run(store.put_cluster(tenant_id=tenant, cluster=cluster,
                              previous_version_id=v1["version_id"]))


def test_concurrent_cluster_updates_do_not_corrupt_state(env: Env) -> None:
    tenant, scan, store = env.new_tenant()
    added = run(store.put_edges(
        tenant_id=tenant, investigation_id=scan, edges=[
            edge("x1.example", "x2.example", observed=T0,
                 evidence=["concurrent-ev-1"]),
            edge("x3.example", "x4.example", observed=T0,
                 evidence=["concurrent-ev-2"]),
        ],
    ))
    first, second = added["edge_digests"]
    cluster_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{tenant.hex}-concurrent"))
    base = run(store.put_cluster(tenant_id=tenant, cluster={
        "cluster_id": cluster_id, "label": "concurrent", "members": [first]}))

    async def update(member: str) -> dict[str, Any]:
        return await store.put_cluster(
            tenant_id=tenant,
            cluster={"cluster_id": cluster_id, "label": "concurrent",
                     "members": [first, member]},
            previous_version_id=base["version_id"],
        )

    async def both() -> list[Any]:
        return await asyncio.gather(
            update(first), update(second), return_exceptions=True
        )

    outcomes = _LOOP.run_until_complete(both())
    successes = [item for item in outcomes
                 if isinstance(item, dict) and item.get("created")]
    assert len(successes) == 1
    versions = run(store.list_cluster_versions(
        tenant_id=tenant, cluster_id=cluster_id))
    assert len(versions["items"]) == 2


def test_app_role_rls_grants_and_restrictions(env: Env) -> None:
    tenant, scan, _ = env.new_tenant()
    other, other_scan, _ = env.new_tenant()
    owner_store = env.store()
    mine = run(owner_store.put_edges(
        tenant_id=tenant, investigation_id=scan,
        edges=[edge("mine.example", "peer.example", observed=T0,
                    evidence=["rls-1"])],
    ))
    run(owner_store.put_edges(
        tenant_id=other, investigation_id=other_scan,
        edges=[edge("foreign.example", "peer.example", observed=T0,
                    evidence=["rls-2"])],
    ))
    app_store = env.store(app=True)

    async def probe() -> None:
        async with env.app() as session:
            await app_store._set_tenant(session, tenant)
            visible = (await session.execute(
                select(models.relationship_edges.c.edge_identity_digest)
            )).scalars().all()
            assert mine["edge_digests"][0] in visible
            assert not any(
                digest not in mine["edge_digests"] for digest in visible)
            await session.commit()

    run(probe())
    app_edges = run(app_store.get_entity_relationships(
        tenant_id=tenant, entity="foreign.example"))
    assert app_edges["items"] == []
    with pytest.raises(RelationshipStoreError):
        run(app_store.put_edges(
            tenant_id=tenant, investigation_id=scan, edges=[edge(
                "a.example", "b.example", observed=T0,
                relationship_type="SHARED_IP",
                relationship_level="strong_evidence_of_common_control",
                evidence=["x"])]))
    with pytest.raises(RelationshipStoreError):
        run(app_store.put_edges(
            tenant_id=tenant, investigation_id=scan, edges=[edge(
                "a.example", "b.example", observed=T0,
                evidence=[{"evidence_ref": "r", "payload": {"secret": "x"}}])]))

    async def denied() -> None:
        async with env.app() as session:
            await app_store._set_tenant(session, tenant)
            with pytest.raises(Exception):
                await session.execute(text(
                    "delete from relationship_edges where organization_id=:t"),
                    {"t": tenant})
            await session.rollback()
            with pytest.raises(Exception):
                await session.execute(text(
                    "update relationship_edges set edge_identity_digest=:d "
                    "where organization_id=:t"), {"d": "c" * 64, "t": tenant})
            await session.rollback()
            with pytest.raises(Exception):
                await session.execute(text(
                    "update relationship_edges set source_entity='bad' "
                    "where organization_id=:t"), {"t": tenant})
            await session.rollback()

    run(denied())


def test_foreign_observation_fk_is_tenant_scoped(env: Env) -> None:
    tenant, scan, store = env.new_tenant()
    other, _, _ = env.new_tenant()
    foreign = "d" * 64
    run(env.add_observation(other, foreign))
    with pytest.raises(IntegrityError):
        run(store.put_edges(
            tenant_id=tenant, investigation_id=scan, edges=[edge(
                "fk-a.example", "fk-b.example", observed=T0,
                evidence=[foreign])]))
    assert run(store.get_entity_relationships(
        tenant_id=tenant, entity="fk-a.example"))["items"] == []


def test_compact_metadata_only(env: Env) -> None:
    tenant, scan, store = env.new_tenant()
    run(store.put_edges(
        tenant_id=tenant, investigation_id=scan, edges=[edge(
            "small-a.example", "small-b.example", observed=T0,
            evidence=[{"evidence_ref": "compact-1", "source": "TEST",
                       "metadata": {"note": "ok", "payload": "ignored"},
                       "restrictions": ["no-redistribution"]}])],
    ))
    async def check() -> None:
        async with env.owner() as session:
            row = (await session.execute(select(models.relationship_evidence).where(
                models.relationship_evidence.c.organization_id == tenant))).mappings().first()
            assert row["evidence_ref"] == "compact-1"
            assert row["metadata"] == {"note": "ok"}
            assert row["restrictions"] == ["no-redistribution"]
    run(check())
