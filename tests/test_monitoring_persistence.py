"""DIE-12 migration, RLS, concurrency and store validation.

Runs only against a disposable PostgreSQL database positively verified by
``db_safety.verify_test_database()`` (mode B: marker + database-side identity).
Upgrade/downgrade/re-upgrade are exercised at module scope.  No shared Neon
endpoint, staging database or production migration is ever touched.
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from persistence import monitoring_models as models
from persistence.monitoring_store import (
    MonitoringAuthorizationError, MonitoringStore, MonitoringStoreError,
)

try:
    import conftest as root_conftest
except ImportError:  # pragma: no cover
    root_conftest = None

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
SU_URL = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
# DIE-14 advanced the Alembic head with an additive migration; this suite
# upgrades to head and verifies the monitoring tables survive that upgrade.
REVISION = "0023_demo_pool_function_owner"
PREVIOUS = "0014_relationship_intelligence"
TABLES = tuple(table.name for table in models.TABLES)
ORG_A = uuid.UUID("aaaa1111-aaaa-4aaa-8aaa-aaaaaaaaaaa1")
ORG_B = uuid.UUID("bbbb1111-bbbb-4bbb-8bbb-bbbbbbbbbbb1")
USER_A = uuid.UUID("dddd1111-dddd-4ddd-8ddd-ddddddddddd1")
USER_B = uuid.UUID("eeee1111-eeee-4eee-8eee-eeeeeeeeeeb1")
AUTH_A = {"role": "die12_scheduler", "tenants": [str(ORG_A)]}
AUTH_B = {"role": "die12_scheduler", "tenants": [str(ORG_B)]}


def _same_instance() -> bool:
    if not (APP_URL and MIGRATION_URL and SU_URL):
        return False
    try:
        urls = [make_url(url) for url in (APP_URL, MIGRATION_URL, SU_URL)]
    except Exception:
        return False
    return len({(url.host, url.port, url.database) for url in urls}) == 1


def _db_ready() -> bool:
    if not _same_instance():
        return False
    if not any(importlib.util.find_spec(name) for name in ("psycopg2", "psycopg")):
        return False
    if root_conftest is not None and getattr(root_conftest, "VALIDATION_MODE", "A") != "B":
        return False
    try:
        from db_safety import verify_test_database
        return verify_test_database() == "B"
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _db_ready(), reason="requires an independently verified disposable PostgreSQL (mode B)"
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
    rows = _su(sql, params or {})
    return rows[0][0] if rows else None


def _app(sql: str, params: dict | None = None, *, tenant: uuid.UUID | None = None) -> list:
    engine = _sync(APP_URL)
    try:
        with engine.begin() as connection:
            if tenant is not None:
                connection.execute(
                    text("SELECT set_config('app.current_organization_id', :t, true)"),
                    {"t": str(tenant)},
                )
            result = connection.execute(text(sql), params or {})
            return list(result) if result.returns_rows else []
    finally:
        engine.dispose()


def _table_exists(name: str) -> bool:
    return bool(_su_scalar(
        "SELECT to_regclass('public.' || :name) IS NOT NULL", {"name": name}
    ))


@pytest.fixture(scope="module", autouse=True)
def _migration_cycle():
    source = (ROOT / "migrations" / "versions" / "0015_monitoring.py").read_text(
        encoding="utf-8"
    )
    assert 'revision = "0015_monitoring"' in source
    assert f'down_revision = "{PREVIOUS}"' in source
    assert "def downgrade()" in source
    previous = os.environ.get("PROTEUS_MIGRATION_DATABASE_URL")
    os.environ["PROTEUS_MIGRATION_DATABASE_URL"] = MIGRATION_URL
    try:
        command.downgrade(_alembic_config(), PREVIOUS)
        assert not any(_table_exists(name) for name in TABLES)
        command.upgrade(_alembic_config(), "head")
        assert _su_scalar("SELECT version_num FROM public.alembic_version") == REVISION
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
    for user_id, email in ((USER_A, "die12-owner-a@example.com"),
                           (USER_B, "die12-owner-b@example.com")):
        _su(
            "INSERT INTO public.users (id, email, email_normalized, password_hash) "
            "VALUES (:id, :email, :email, 'not-a-plaintext-secret') "
            "ON CONFLICT (id) DO NOTHING",
            {"id": str(user_id), "email": email},
        )
    for org_id, user_id, slug in ((ORG_A, USER_A, "die12-tenant-a"),
                                  (ORG_B, USER_B, "die12-tenant-b")):
        _su(
            "INSERT INTO public.organizations "
            "(id, name, slug, kind, owner_user_id, created_by_user_id) "
            "VALUES (:id, :name, :slug, 'personal', :user, :user) "
            "ON CONFLICT (id) DO NOTHING",
            {"id": str(org_id), "name": slug, "slug": slug, "user": str(user_id)},
        )
    yield SimpleNamespace(a=ORG_A, b=ORG_B, users=(USER_A, USER_B))
    for org_id, user_id in ((ORG_A, USER_A), (ORG_B, USER_B)):
        _su("DELETE FROM public.organizations WHERE id = :id", {"id": str(org_id)})
        _su("DELETE FROM public.users WHERE id = :id", {"id": str(user_id)})


@pytest.fixture(autouse=True)
def _clean_rows():
    _su("TRUNCATE TABLE " + ", ".join("public." + name for name in TABLES) + " CASCADE")


@pytest.fixture
def env(tenants):
    engine = create_async_engine(APP_URL, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    store = MonitoringStore(factory, now_fn=lambda: NOW)
    yield SimpleNamespace(store=store, factory=factory, engine=engine, tenants=tenants)
    asyncio.run(engine.dispose())


def _seed_watchlist_and_schedule(env, *, tenant=ORG_A, entities=("alpha.example",)):
    async def _run():
        watchlist = await env.store.create_watchlist(
            tenant_id=tenant, name="brand-watch", entity_type="DOMAIN",
            items=[{"entity": entity} for entity in entities],
        )
        schedule = await env.store.create_schedule(
            tenant_id=tenant, watchlist_id=watchlist["watchlist_id"],
            cadence_seconds=3600, next_run_at=NOW + timedelta(hours=1),
        )
        return watchlist, schedule
    return asyncio.run(_run())


def _seed_job(env, *, tenant=ORG_A):
    watchlist, schedule = _seed_watchlist_and_schedule(env, tenant=tenant)
    result = asyncio.run(env.store.materialize_due(
        schedules=[{
            "tenant_id": tenant, "schedule_id": schedule["schedule_id"],
            "watchlist_id": watchlist["watchlist_id"], "next_run_at": NOW,
        }],
        now=NOW,
        authorization={"role": "die12_scheduler", "tenants": [str(tenant)]},
    ))
    return watchlist, schedule, result


# --- migration / RLS / grants -------------------------------------------------

def test_migration_schema_rls_grants_and_state_backstop():
    rows = _su(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
        "WHERE relname = ANY(:names)",
        {"names": list(TABLES)},
    )
    assert len(rows) == len(TABLES)
    assert all(row[1] is True and row[2] is True for row in rows)
    for table in TABLES:
        assert _su_scalar(
            "SELECT count(*) FROM pg_policies WHERE schemaname='public' "
            "AND tablename=:table AND policyname LIKE 'die12_%'",
            {"table": table},
        ) >= 3
        assert not _su_scalar(
            "SELECT has_table_privilege('proteus_app', :table, 'DELETE')",
            {"table": "public." + table},
        )
    for name in (
        "fk_die12_jobs_schedule_org", "fk_die12_items_observation_org",
        "fk_die12_items_edge_org", "fk_die12_alerts_condition_org",
        "fk_die12_alerts_observation_org", "fk_die12_alerts_edge_org",
        "uq_die12_jobs_occurrence", "uq_die12_conditions_identity",
        "uq_die12_alerts_identity", "uq_die12_accounting_reservation",
        "ix_die12_jobs_due_claim", "ix_die12_jobs_history",
        "ix_die12_alerts_inbox", "ix_die12_accounting_quota",
        "ix_die12_audit_created", "ix_die12_schedules_due_global",
    ):
        assert _su_scalar(
            "SELECT count(*) FROM pg_constraint WHERE conname=:name", {"name": name}
        ) == 1 or _su_scalar(
            "SELECT count(*) FROM pg_indexes WHERE indexname=:name", {"name": name}
        ) == 1
    assert _su_scalar(
        "SELECT count(*) FROM pg_trigger WHERE tgrelid='public.monitoring_jobs'::regclass "
        "AND tgname='die12_guard_monitoring_job_state'"
    ) == 1
    assert _su_scalar(
        "SELECT prosecdef FROM pg_proc WHERE oid='public.die12_guard_monitoring_job_state()'::regprocedure"
    ) is False
    assert _su_scalar(
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
        "WHERE n.nspname='public' AND p.proname LIKE 'die12_%' AND p.prosecdef"
    ) == 0
    for table in ("monitoring_accounting", "monitoring_audit"):
        assert not _su_scalar(
            "SELECT has_table_privilege('proteus_app', :table, 'UPDATE')",
            {"table": "public." + table},
        )
    assert not _su_scalar(
        "SELECT has_column_privilege('proteus_app', 'public.monitoring_jobs', "
        "'organization_id', 'UPDATE')"
    )
    assert _su_scalar(
        "SELECT has_column_privilege('proteus_app', 'public.monitoring_jobs', "
        "'state', 'UPDATE')"
    )
    assert _su_scalar(
        "SELECT count(*) FROM information_schema.columns WHERE table_schema='public' "
        "AND table_name = ANY(:names) AND (column_name LIKE '%payload' "
        "OR column_name LIKE '%body' OR column_name LIKE '%secret' "
        "OR column_name LIKE '%password' OR column_name LIKE '%api_key')",
        {"names": list(TABLES)},
    ) == 0


def test_app_tenant_isolation_and_no_context_insert_denied(env):
    with pytest.raises(DBAPIError):
        _app(
            "INSERT INTO public.watchlists (watchlist_id, watchlist_key, name, "
            "entity_type, status, target_count, policy_version, metadata, "
            "restrictions, created_at, updated_at) VALUES (gen_random_uuid(), "
            "repeat('a',64), 'x', 'DOMAIN', 'ACTIVE', 0, 'v1', '{}'::jsonb, "
            "'[]'::jsonb, now(), now())"
        )
    asyncio.run(env.store.create_watchlist(
        tenant_id=ORG_A, name="isolated", items=[{"entity": "a.example"}]
    ))
    assert len(_app("SELECT * FROM public.watchlists", tenant=ORG_A)) == 1
    assert len(_app("SELECT * FROM public.watchlists", tenant=ORG_B)) == 0
    row = _app("SELECT name FROM public.watchlists", tenant=ORG_B)
    assert row == []


# -- watchlists / schedules / materialization ----------------------------------

def test_watchlist_and_schedule_idempotency(env):
    async def _run():
        first = await env.store.create_watchlist(
            tenant_id=ORG_A, name="brand", items=[{"entity": "a.example"},
                                                  {"entity": "b.example"}]
        )
        second = await env.store.create_watchlist(
            tenant_id=ORG_A, name="brand", items=[{"entity": "a.example"}]
        )
        assert first["created"] is True and first["items_added"] == 2
        assert second["created"] is False and second["items_added"] == 0
        assert first["watchlist_id"] == second["watchlist_id"]
        assert len(await env.store.list_watchlists(ORG_A)) == 1
        updated = await env.store.update_watchlist(
            ORG_A, first["watchlist_id"], status="PAUSED"
        )
        assert updated["status"] == "PAUSED"
        one = await env.store.create_schedule(
            ORG_A, watchlist_id=first["watchlist_id"],
            cadence_seconds=3600, next_run_at=NOW,
        )
        two = await env.store.create_schedule(
            ORG_A, watchlist_id=first["watchlist_id"],
            cadence_seconds=3600, next_run_at=NOW,
        )
        assert one["created"] is True and two["created"] is False
        assert one["schedule_id"] == two["schedule_id"]
        assert (await env.store.pause_schedule(ORG_A, one["schedule_id"]))["status"] == "PAUSED"
        assert (await env.store.resume_schedule(ORG_A, one["schedule_id"],
                                                next_run_at=NOW))["status"] == "ACTIVE"
    asyncio.run(_run())


def test_materialize_due_authorization_and_occurrence_identity(env):
    watchlist, schedule = _seed_watchlist_and_schedule(env)
    payload = [{
        "tenant_id": ORG_A, "schedule_id": schedule["schedule_id"],
        "watchlist_id": watchlist["watchlist_id"], "next_run_at": NOW,
    }]
    with pytest.raises(MonitoringAuthorizationError):
        asyncio.run(env.store.materialize_due(payload, now=NOW))
    with pytest.raises(MonitoringAuthorizationError):
        asyncio.run(env.store.materialize_due(payload, now=NOW, authorization=AUTH_B))
    with pytest.raises(MonitoringAuthorizationError):
        asyncio.run(env.store.materialize_due(
            payload, now=NOW, authorization={"role": "other", "tenants": [str(ORG_A)]}
        ))
    first = asyncio.run(env.store.materialize_due(
        payload, now=NOW, authorization=AUTH_A
    ))
    second = asyncio.run(env.store.materialize_due(
        payload, now=NOW, authorization=AUTH_A
    ))
    assert first["inserted"] == 1 and second["inserted"] == 0
    assert second["skipped"] == 1
    assert first["jobs"] == second["jobs"]
    assert _su_scalar("SELECT count(*) FROM public.monitoring_jobs") == 1
    latest = _app("SELECT last_occurrence_key, occurrence_count FROM public.monitoring_schedules",
                  tenant=ORG_A)
    assert latest[0][1] == 1 and len(latest[0][0]) == 64
    assert _app("SELECT count(*) FROM public.monitoring_audit", tenant=ORG_A)[0][0] == 2
    assert _app("SELECT count(*) FROM public.monitoring_audit", tenant=ORG_B)[0][0] == 0


# -- job lifecycle / concurrency -----------------------------------------------

def test_claim_job_skip_locked_and_fencing_tokens(env):
    _, schedule, seeded = _seed_job(env)
    job_id = uuid.UUID(seeded["jobs"][0])
    other_engine = create_async_engine(APP_URL, poolclass=NullPool)
    other = MonitoringStore(
        async_sessionmaker(other_engine, expire_on_commit=False),
        now_fn=lambda: NOW,
    )

    async def _race():
        return await asyncio.gather(
            env.store.claim_job(ORG_A, now=NOW, lease_seconds=60, worker_id="one"),
            other.claim_job(ORG_A, now=NOW, lease_seconds=60, worker_id="two"),
        )
    try:
        claims = asyncio.run(_race())
    finally:
        asyncio.run(other_engine.dispose())
    winners = [claim for claim in claims if claim is not None]
    assert len(winners) == 1
    claimed = winners[0]
    assert claimed["state"] == "QUEUED" and claimed["generation"] == 1
    assert claimed["schedule_id"] == str(schedule["schedule_id"])
    assert asyncio.run(env.store.heartbeat_job(
        job_id, 0, tenant_id=ORG_A, now=NOW
    )) is None
    running = asyncio.run(env.store.heartbeat_job(
        job_id, 1, tenant_id=ORG_A, now=NOW, worker_id=claimed["worker_id"]
    ))
    assert running["state"] == "RUNNING" and running["generation"] == 1
    assert asyncio.run(env.store.complete_job(
        job_id, 0, "result-ref", tenant_id=ORG_A, now=NOW
    )) is None
    completed = asyncio.run(env.store.complete_job(
        job_id, 1, "result-ref", tenant_id=ORG_A, now=NOW
    ))
    assert completed["state"] == "COMPLETED" and completed["result_ref"] == "result-ref"
    assert asyncio.run(env.store.complete_job(
        job_id, 1, "again", tenant_id=ORG_A, now=NOW
    )) is None
    with pytest.raises(DBAPIError) as exc:
        _su("UPDATE public.monitoring_jobs SET state='RUNNING' WHERE job_id=:id",
            {"id": str(job_id)})
    assert "invalid_job_transition" in str(exc.value)
    assert _su_scalar(
        "SELECT state FROM public.monitoring_jobs WHERE job_id=:id", {"id": str(job_id)}
    ) == "COMPLETED"


def test_recover_expired_and_fenced_retry(env):
    _, schedule, seeded = _seed_job(env)
    job_id = uuid.UUID(seeded["jobs"][0])
    claim = asyncio.run(env.store.claim_job(
        ORG_A, now=NOW, lease_seconds=60, worker_id="worker"
    ))
    assert claim is not None and claim["generation"] == 1
    asyncio.run(env.store.heartbeat_job(job_id, 1, tenant_id=ORG_A, now=NOW))
    with pytest.raises(MonitoringAuthorizationError):
        asyncio.run(env.store.recover_expired(now=NOW + timedelta(hours=2), tenants=[ORG_A]))
    _su("UPDATE public.monitoring_jobs SET lease_until=:past WHERE job_id=:id",
        {"past": NOW - timedelta(seconds=1), "id": str(job_id)})
    recovered = asyncio.run(env.store.recover_expired(
        now=NOW + timedelta(hours=2), authorization=AUTH_A
    ))
    assert recovered["expired"] == 1 and recovered["by_tenant"][str(ORG_A)] == 1
    expired = _app("SELECT state, generation FROM public.monitoring_jobs", tenant=ORG_A)
    assert expired[0][0] == "EXPIRED" and expired[0][1] == 2
    retried = asyncio.run(env.store.retry_job(
        job_id, 2, tenant_id=ORG_A, now=NOW + timedelta(hours=2)
    ))
    assert retried["state"] == "QUEUED" and retried["generation"] == 3
    assert asyncio.run(env.store.claim_job(
        ORG_A, now=NOW, generation=2, worker_id="stale"
    )) is None
    fresh = asyncio.run(env.store.claim_job(
        ORG_A, now=NOW + timedelta(hours=2), generation=3,
        worker_id="fresh", lease_seconds=0,
    ))
    assert fresh is not None and fresh["generation"] == 4
    cancelled = asyncio.run(env.store.cancel_job(
        job_id, 4, tenant_id=ORG_A, now=NOW, reason_code="operator_cancel"
    ))
    assert cancelled["state"] == "CANCELLED"
    assert asyncio.run(env.store.retry_job(job_id, 4, tenant_id=ORG_A, now=NOW)) is None


# -- quotas / alerts / audit ---------------------------------------------------

def test_quotas_conditions_alerts_and_audit(env):
    async def _run():
        quota = await env.store.reserve_quota(
            ORG_A, {"window": "day", "kind": "job_run"}, now=NOW
        )
        again = await env.store.reserve_quota(
            ORG_A, {"window": "day", "kind": "job_run"}, now=NOW
        )
        assert quota["allowed"] and again["allowed"] and again["idempotent"]
        assert quota["accounting_id"] == again["accounting_id"]
        denied = await env.store.reserve_quota(
            ORG_A, {"window": "day", "kind": "job_run"}, now=NOW,
            units=2, limit=1, job_id=uuid.uuid4(),
        )
        assert denied["allowed"] is False
        assert await env.store.reserve_quota(
            ORG_B, {"window": "day", "kind": "job_run"}, now=NOW, limit=1
        )
        rule = {"type": "new_evidence", "entity": "alpha.example"}
        condition = await env.store.upsert_alert_condition(
            ORG_A, name="new evidence", rule=rule, policy_version="v1"
        )
        duplicate = await env.store.upsert_alert_condition(
            ORG_A, name="new evidence", rule=rule, policy_version="v1"
        )
        other_policy = await env.store.upsert_alert_condition(
            ORG_A, name="new evidence", rule=rule, policy_version="v2"
        )
        assert condition["condition_id"] == duplicate["condition_id"]
        assert other_policy["condition_id"] != condition["condition_id"]
        with pytest.raises(MonitoringStoreError):
            await env.store.upsert_alert_condition(
                ORG_A, name="bad", rule={"payload": "raw-provider-body"}
            )
        occurrence = await env.store.record_alert_occurrence(
            ORG_A, condition_id=condition["condition_id"],
            entity="alpha.example", detail={"change": "dns_a"},
            first_seen_at=NOW, last_seen_at=NOW,
        )
        repeated = await env.store.record_alert_occurrence(
            ORG_A, condition_id=condition["condition_id"],
            entity="alpha.example", detail={"change": "dns_a"},
            first_seen_at=NOW, last_seen_at=NOW + timedelta(minutes=5),
        )
        assert repeated["occurrence_id"] == occurrence["occurrence_id"]
        assert repeated["status"] == "NEW"
        assert repeated["last_seen_at"] == (NOW + timedelta(minutes=5)).isoformat()
        oid = uuid.UUID(occurrence["occurrence_id"])
        assert (await env.store.acknowledge_alert(
            ORG_A, oid, user_id=USER_A, now=NOW
        ))["status"] == "ACKNOWLEDGED"
        assert (await env.store.acknowledge_alert(
            ORG_A, oid, user_id=USER_A, now=NOW
        ))["status"] == "ACKNOWLEDGED"
        resolved = await env.store.resolve_alert(
            ORG_A, oid, user_id=USER_A, resolution_code="benign_change", now=NOW
        )
        assert resolved["status"] == "RESOLVED"
        assert resolved["resolution_code"] == "benign_change"
        inbox = await env.store.list_alerts(ORG_A, status="RESOLVED")
        assert [item["occurrence_id"] for item in inbox] == [occurrence["occurrence_id"]]
        assert await env.store.list_alerts(ORG_B) == []
        history = await env.store.alert_history(
            ORG_A, occurrence_id=oid
        )
        assert history["occurrence"]["status"] == "RESOLVED"
        assert any(event["event_type"] == "monitoring.alert_resolved"
                   for event in history["audit"])
        tenant_history = await env.store.alert_history(ORG_A, limit=10)
        assert any(event["event_type"] == "monitoring.alert_resolved"
                   for event in tenant_history["audit"])
        assert len(tenant_history["occurrences"]) == 1
        inserted = await env.store.audit(
            ORG_A, "monitoring.custom_event", action="RECORD",
            detail={"reason": "test"}, now=NOW,
        )
        replay = await env.store.audit(
            ORG_A, "monitoring.custom_event", action="RECORD",
            detail={"reason": "test"}, now=NOW,
        )
        assert inserted["audit_id"] == replay["audit_id"]
        assert _su_scalar("SELECT count(*) FROM public.monitoring_audit") == 3
    asyncio.run(_run())


def test_no_duplicated_evidence_or_relationship_edges():
    names = _su(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema='public' AND (table_name LIKE 'relationship%' "
        "OR table_name LIKE '%evidence%')"
    )
    found = {row[0] for row in names}
    assert "relationship_edges" in found and "evidence_observations" in found
    assert not (found & set(TABLES))
    columns = {
        row[0] for row in _su(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema='public' AND table_name = ANY(:names)",
            {"names": list(TABLES)},
        )
    }
    assert "observation_digest" in columns and "edge_id" in columns
    assert not {"payload", "raw_body", "provider_response", "body"} & columns
