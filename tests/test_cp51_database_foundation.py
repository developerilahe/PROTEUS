"""CP5.1 database foundation tests (real PostgreSQL 16).

Covers Spec §30 CP5.1 gates: G1 (bootstrap/migration/ownership), G2 (backfill +
atomic org-creation quota init), G3 (RLS/FORCE RLS/privilege isolation), G4
(definer identity/grant boundaries), and core definer behavior.

Requires PROTEUS_TEST_DATABASE_URL (proteus_app) and
PROTEUS_TEST_MIGRATION_DATABASE_URL (proteus_owner). Optional role URLs enable
identity-bound definer tests:
  PROTEUS_TEST_MAINT_DATABASE_URL (proteus_maint)
  PROTEUS_TEST_OPERATOR_DATABASE_URL (proteus_operator)
"""
from __future__ import annotations

import asyncio
import os
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

import app as app_module
from auth.service import create_user
from tenancy.db_context import set_organization_context, set_user_context
from tenancy.service import create_shared_organization

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
MAINT_URL = os.environ.get("PROTEUS_TEST_MAINT_DATABASE_URL", "").strip()
OPERATOR_URL = os.environ.get("PROTEUS_TEST_OPERATOR_DATABASE_URL", "").strip()
SU_URL = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not (APP_URL and MIGRATION_URL),
    reason="set PROTEUS_TEST_DATABASE_URL and PROTEUS_TEST_MIGRATION_DATABASE_URL",
)

PASSWORD = "correct horse battery staple"
CP5_TABLES = [
    "ai_usage_recovery_audit",
    "ai_provider_attempts",
    "ai_idempotency_records",
    "ai_quota_audit_events",
    "user_usage_counters",
    "organization_usage_counters",
    "organization_ai_quotas",
    "ai_usage_events",
    "rate_limit_counters",
    "ai_model_prices",
    "ai_plan_templates",
]


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


async def _owner_execute(sql: str, params: dict | None = None):
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.begin() as conn:
            return await conn.execute(text(sql), params or {})
    finally:
        await engine.dispose()


async def _owner_scalar(sql: str, params: dict | None = None):
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.connect() as conn:
            return (await conn.execute(text(sql), params or {})).scalar()
    finally:
        await engine.dispose()


async def _owner_rows(sql: str, params: dict | None = None):
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.connect() as conn:
            res = await conn.execute(text(sql), params or {})
            return res.mappings().all()
    finally:
        await engine.dispose()


async def _su_execute(sql: str, params: dict | None = None):
    if not SU_URL:
        raise RuntimeError("PROTEUS_TEST_SUPERUSER_DATABASE_URL required for this test setup")
    engine = create_async_engine(SU_URL)
    try:
        async with engine.begin() as conn:
            return await conn.execute(text(sql), params or {})
    finally:
        await engine.dispose()


async def _su_scalar(sql: str, params: dict | None = None):
    if not SU_URL:
        raise RuntimeError("PROTEUS_TEST_SUPERUSER_DATABASE_URL required for this test setup")
    engine = create_async_engine(SU_URL)
    try:
        async with engine.connect() as conn:
            return (await conn.execute(text(sql), params or {})).scalar()
    finally:
        await engine.dispose()


async def _su_rows(sql: str, params: dict | None = None):
    if not SU_URL:
        raise RuntimeError("PROTEUS_TEST_SUPERUSER_DATABASE_URL required for this test setup")
    engine = create_async_engine(SU_URL)
    try:
        async with engine.connect() as conn:
            res = await conn.execute(text(sql), params or {})
            return res.mappings().all()
    finally:
        await engine.dispose()


async def _truncate_all() -> None:
    await _owner_execute(
        "TRUNCATE ai_usage_recovery_audit, ai_provider_attempts, ai_idempotency_records, "
        "ai_quota_audit_events, user_usage_counters, organization_usage_counters, "
        "organization_ai_quotas, ai_usage_events, rate_limit_counters, ai_model_prices, "
        "ai_plan_templates, url_inspections, scan_summaries, scan_clusters, scan_findings, "
        "scans, organization_invitations, organization_memberships, organizations, "
        "password_reset_tokens, invitations, user_sessions, users CASCADE"
    )
    await _owner_execute(
        """
        INSERT INTO public.ai_plan_templates (plan_code, display_name, limits, enabled)
        VALUES ('free','Free',jsonb_build_object(
            'daily_requests',100,'monthly_requests',1000,'user_daily_requests',25,
            'monthly_tokens',2000000,'monthly_cost_micros',10000000),true)
        ON CONFLICT (plan_code) DO NOTHING
        """
    )


async def _create_user(email: str) -> uuid.UUID:
    manager = app_module.app.state.db
    async with manager.session() as db:
        user = await create_user(db, email=email, password=PASSWORD)
        await db.commit()
        return user.id


async def _create_org(user_id: uuid.UUID, name: str) -> uuid.UUID:
    from db.models import User

    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, user_id)
        user = await db.get(User, user_id)
        assert user is not None
        org = await create_shared_organization(db, creator=user, name=name, slug=None)
        await db.commit()
        return org.id


async def _personal_org(user_id: uuid.UUID) -> uuid.UUID:
    return await _su_scalar(
        "SELECT id FROM organizations WHERE kind='personal' AND owner_user_id=:uid",
        {"uid": user_id},
    )


async def _insert_pending_event(org_id: uuid.UUID, user_id: uuid.UUID, request_id: uuid.UUID) -> uuid.UUID:
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, user_id)
        await set_organization_context(db, org_id)
        row = (
            await db.execute(
                text(
                    """
                    INSERT INTO ai_usage_events
                      (request_id, organization_id, user_id, operation, started_at,
                       outcome, provider_outcome, accounting_state)
                    VALUES (:rid, :org, :uid, 'assistant', now(),
                            'pending', 'not_called', 'admitted')
                    RETURNING id
                    """
                ),
                {"rid": request_id, "org": org_id, "uid": user_id},
            )
        ).scalar_one()
        await db.commit()
        return row


@pytest.fixture(scope="module", autouse=True)
def migrated():
    previous = os.environ.get("PROTEUS_MIGRATION_DATABASE_URL")
    os.environ["PROTEUS_MIGRATION_DATABASE_URL"] = MIGRATION_URL
    command.upgrade(_alembic_config(), "head")
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("PROTEUS_MIGRATION_DATABASE_URL", None)
        else:
            os.environ["PROTEUS_MIGRATION_DATABASE_URL"] = previous


@pytest.fixture(scope="module")
def client():
    mp = pytest.MonkeyPatch()
    mp.setenv("PROTEUS_ENV", "test")
    mp.setenv("PROTEUS_COOKIE_SECURE", "false")
    mp.setenv("PROTEUS_ALLOWED_ORIGINS", "http://testserver")
    mp.setenv("PROTEUS_DATABASE_URL", APP_URL)
    mp.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    # Local disposable PG containers run with ssl=off; .env may set verify-full for Neon.
    mp.setenv("PROTEUS_DB_SSLMODE", os.environ.get("PROTEUS_TEST_DB_SSLMODE", "disable"))
    with TestClient(app_module.app) as test_client:
        yield test_client
    mp.undo()


@pytest.fixture(autouse=True)
def clean_db(client):
    client.portal.call(_truncate_all)
    yield


# --------------------------------------------------------------------------- G1


def test_g1_upgrade_head_has_cp5_tables_rls_and_functions(client):
    async def _body():
        for table in CP5_TABLES:
            exists = await _owner_scalar(
                "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name=:t)",
                {"t": table},
            )
            assert exists is True, table
        for table in CP5_TABLES:
            if table in {"rate_limit_counters", "ai_plan_templates", "ai_model_prices"}:
                continue
            rows = await _owner_rows(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname=:t",
                {"t": table},
            )
            assert rows[0]["relrowsecurity"] is True
            assert rows[0]["relforcerowsecurity"] is True
        for fn in [
            "reserve_ai_request_quota",
            "consume_rate_limit",
            "cleanup_rate_limit_counters",
            "cleanup_ai_idempotency_records",
            "reconcile_stale_ai_usage_events",
            "recover_ai_usage_event",
        ]:
            exists = await _owner_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname=:f)",
                {"f": fn},
            )
            assert exists is True, fn

    client.portal.call(_body)


def test_g1_downgrade_0006_removes_only_cp5_objects(client):
    def _downgrade():
        cfg = _alembic_config()
        command.downgrade(cfg, "0007_cp52_ledger_rls_isolation")
        # 0007 downgrade is deliberately blocked (AR-001 security gate). Stamp past
        # it on the disposable database to verify 0006's CP5 object removal behavior.
        command.stamp(cfg, "0006_ai_usage_quotas_rate_limits")
        command.downgrade(cfg, "0005_persistent_intelligence")

    def _upgrade():
        command.upgrade(_alembic_config(), "head")

    async def _check_removed():
        for table in CP5_TABLES:
            exists = await _owner_scalar(
                "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name=:t)",
                {"t": table},
            )
            assert exists is False, table
        assert (
            await _owner_scalar(
                "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='scans')"
            )
            is True
        )

    _downgrade()
    try:
        client.portal.call(_check_removed)
    finally:
        _upgrade()


# --------------------------------------------------------------------------- G2


def test_g2_backfill_creates_exactly_one_free_quota_per_existing_org(client):
    async def _body():
        await _create_user("g2-backfill@example.com")
        rows = await _su_rows(
            "SELECT organization_id, plan_code, daily_requests, monthly_requests, user_daily_requests, monthly_tokens, monthly_cost_micros FROM organization_ai_quotas"
        )
        org_ids = [r["organization_id"] for r in rows]
        assert len(org_ids) == len(set(org_ids))
        missing = await _su_scalar(
            """
            SELECT count(*) FROM organizations o
            WHERE NOT EXISTS (SELECT 1 FROM organization_ai_quotas q WHERE q.organization_id=o.id)
            """
        )
        assert missing == 0
        for r in rows:
            assert r["plan_code"] == "free"
            assert r["daily_requests"] == 100
            assert r["monthly_requests"] == 1000
            assert r["user_daily_requests"] == 25

    client.portal.call(_body)


def test_g2_org_creation_initializes_quota_atomically(client):
    async def _body():
        user = await _create_user("g2-personal@example.com")
        personal = await _personal_org(user)
        quota = await _su_rows(
            "SELECT plan_code, daily_requests, monthly_requests, user_daily_requests FROM organization_ai_quotas WHERE organization_id=:org",
            {"org": personal},
        )
        assert len(quota) == 1
        assert quota[0]["plan_code"] == "free"

        shared = await _create_org(user, "G2 Shared")
        shared_quota = await _su_rows(
            "SELECT plan_code FROM organization_ai_quotas WHERE organization_id=:org",
            {"org": shared},
        )
        assert len(shared_quota) == 1
        assert shared_quota[0]["plan_code"] == "free"

    client.portal.call(_body)


# --------------------------------------------------------------------------- G3


def test_g3_proteus_app_cannot_bypass_cp5_rls_cross_tenant(client):
    async def _body():
        u1 = await _create_user("g3-a@example.com")
        u2 = await _create_user("g3-b@example.com")
        org1 = await _create_org(u1, "G3 Org 1")
        org2 = await _create_org(u2, "G3 Org 2")

        manager = app_module.app.state.db
        async with manager.session() as db:
            await set_user_context(db, u1)
            await set_organization_context(db, org1)
            await _insert_pending_event(org1, u1, uuid.uuid4())
            await db.commit()

        # cross-tenant select returns nothing
        async with manager.session() as db:
            await set_user_context(db, u2)
            await set_organization_context(db, org2)
            count = (await db.execute(text("SELECT count(*) FROM ai_usage_events"))).scalar_one()
            assert count == 0

        # direct cross-tenant insert denied
        async with manager.session() as db:
            await set_user_context(db, u2)
            await set_organization_context(db, org2)
            with pytest.raises(DBAPIError):
                await db.execute(
                    text(
                        """
                        INSERT INTO ai_usage_events(request_id,organization_id,user_id,operation,started_at,outcome,provider_outcome,accounting_state)
                        VALUES (:rid,:org,:uid,'assistant',now(),'pending','not_called','admitted')
                        """
                    ),
                    {"rid": uuid.uuid4(), "org": org1, "uid": u2},
                )

    client.portal.call(_body)


def test_g3_proteus_app_forbidden_direct_writes(client):
    async def _body():
        u1 = await _create_user("g3-writes@example.com")
        org1 = await _create_org(u1, "G3 Writes")
        manager = app_module.app.state.db

        async with manager.session() as db:
            await set_user_context(db, u1)
            await set_organization_context(db, org1)
            with pytest.raises(DBAPIError):
                await db.execute(
                    text(
                        "INSERT INTO organization_usage_counters(organization_id,period_kind,period_start,requests) VALUES (:o,'day',date_trunc('day',now()),1)"
                    ),
                    {"o": org1},
                )
            await db.rollback()

        async with manager.session() as db:
            await set_user_context(db, u1)
            await set_organization_context(db, org1)
            with pytest.raises(DBAPIError):
                await db.execute(
                    text(
                        "INSERT INTO rate_limit_counters(scope,key_hash,window_seconds,window_start,count,expires_at) VALUES ('ip','" + "a" * 64 + "',60,now(),1,now()+interval '5 min')"
                    )
                )
            await db.rollback()

        async with manager.session() as db:
            await set_user_context(db, u1)
            await set_organization_context(db, org1)
            with pytest.raises(DBAPIError):
                await db.execute(text("DELETE FROM ai_idempotency_records WHERE organization_id=:o"), {"o": org1})

    client.portal.call(_body)


def test_g3_force_rls_applies_to_table_owner(client):
    async def _body():
        visible = await _owner_scalar("SELECT count(*) FROM ai_usage_events")
        assert visible == 0

    client.portal.call(_body)


# --------------------------------------------------------------------------- G4 / definers


def test_g4_public_cannot_execute_definers(client):
    async def _body():
        for fn_sig in [
            "reserve_ai_request_quota(uuid,uuid,text,uuid)",
            "consume_rate_limit(text,char,integer,integer)",
            "cleanup_rate_limit_counters(integer)",
            "cleanup_ai_idempotency_records(uuid,integer)",
            "reconcile_stale_ai_usage_events(uuid,integer,integer,integer,integer)",
            "recover_ai_usage_event(uuid,text,text,text)",
        ]:
            has = await _owner_scalar(
                "SELECT has_function_privilege('public', :f, 'EXECUTE')",
                {"f": f"public.{fn_sig}"},
            )
            assert has is False, fn_sig

    client.portal.call(_body)


def test_g4_app_cannot_execute_maintenance_or_recovery(client):
    async def _body():
        manager = app_module.app.state.db
        async with manager.session() as db:
            with pytest.raises(DBAPIError):
                await db.execute(text("SELECT public.cleanup_rate_limit_counters(1)"))
            await db.rollback()
        async with manager.session() as db:
            with pytest.raises(DBAPIError):
                await db.execute(
                    text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ref')"),
                    {"e": uuid.uuid4()},
                )

    client.portal.call(_body)


def test_g4_maintenance_identity_checks(client):
    if not MAINT_URL:
        pytest.skip("set PROTEUS_TEST_MAINT_DATABASE_URL for identity-bound checks")

    async def _body():
        engine = create_async_engine(MAINT_URL)
        try:
            async with engine.begin() as conn:
                val = (await conn.execute(text("SELECT public.cleanup_rate_limit_counters(1)"))).scalar_one()
                assert val == 0
        finally:
            await engine.dispose()

        engine = create_async_engine(MAINT_URL)
        try:
            async with engine.connect() as conn:
                with pytest.raises(DBAPIError):
                    await conn.execute(
                        text("SELECT public.recover_ai_usage_event(:e,'succeeded','reason','ref')"),
                        {"e": uuid.uuid4()},
                    )
        finally:
            await engine.dispose()

    client.portal.call(_body)


# --------------------------------------------------------------------------- core behavior


def test_reserve_quota_basic_admit_idempotent_and_exhaust(client):
    async def _body():
        u1 = await _create_user("quota@example.com")
        org = await _create_org(u1, "Quota Org")
        await _su_execute(
            "UPDATE organization_ai_quotas SET daily_requests=2, monthly_requests=10, user_daily_requests=2 WHERE organization_id=:o",
            {"o": org},
        )

        manager = app_module.app.state.db
        req1, req2, req3 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        for rid in (req1, req2, req3):
            await _insert_pending_event(org, u1, rid)

        async with manager.session() as db:
            await set_user_context(db, u1)
            await set_organization_context(db, org)
            r = (await db.execute(text("SELECT * FROM reserve_ai_request_quota(:o,:u,'assistant',:r)"), {"o": org, "u": u1, "r": req1})).mappings().one()
            assert r["status"] == "admitted"
            await db.commit()

        async with manager.session() as db:
            await set_user_context(db, u1)
            await set_organization_context(db, org)
            r = (await db.execute(text("SELECT * FROM reserve_ai_request_quota(:o,:u,'assistant',:r)"), {"o": org, "u": u1, "r": req1})).mappings().one()
            assert r["status"] == "already_reserved"
            await db.commit()

        async with manager.session() as db:
            await set_user_context(db, u1)
            await set_organization_context(db, org)
            r = (await db.execute(text("SELECT * FROM reserve_ai_request_quota(:o,:u,'assistant',:r)"), {"o": org, "u": u1, "r": req2})).mappings().one()
            assert r["status"] == "admitted"
            await db.commit()

        async with manager.session() as db:
            await set_user_context(db, u1)
            await set_organization_context(db, org)
            r = (await db.execute(text("SELECT * FROM reserve_ai_request_quota(:o,:u,'assistant',:r)"), {"o": org, "u": u1, "r": req3})).mappings().one()
            assert r["status"] in {"organization_daily_exhausted", "user_daily_exhausted"}
            assert r["remaining"] == 0
            await db.rollback()

        day = await _su_scalar(
            "SELECT requests FROM organization_usage_counters WHERE organization_id=:o AND period_kind='day'",
            {"o": org},
        )
        assert day == 2

    client.portal.call(_body)


def test_consume_rate_limit_basic_and_invalid(client):
    async def _body():
        manager = app_module.app.state.db
        h = "b" * 64
        async with manager.session() as db:
            r = (await db.execute(text("SELECT * FROM consume_rate_limit('ip',:h,60,2)"), {"h": h})).mappings().one()
            assert r["admitted"] is True
            assert r["remaining"] == 1
            await db.commit()
        async with manager.session() as db:
            r = (await db.execute(text("SELECT * FROM consume_rate_limit('ip',:h,60,2)"), {"h": h})).mappings().one()
            assert r["admitted"] is True
            assert r["remaining"] == 0
            await db.commit()
        async with manager.session() as db:
            r = (await db.execute(text("SELECT * FROM consume_rate_limit('ip',:h,60,2)"), {"h": h})).mappings().one()
            assert r["admitted"] is False
            await db.rollback()
        async with manager.session() as db:
            r = (await db.execute(text("SELECT * FROM consume_rate_limit('bad','nothex',60,2)"))).mappings().one()
            assert r["admitted"] is False
            assert r["valid_window"] is False

    client.portal.call(_body)


def test_recovery_function_identity_and_evidence(client):
    if not OPERATOR_URL:
        pytest.skip("set PROTEUS_TEST_OPERATOR_DATABASE_URL for recovery checks")

    async def _body():
        user_id = await _create_user("op-recovery@example.com")
        org_id = await _create_org(user_id, "Recovery Org")
        event_id = uuid.uuid4()
        req_id = uuid.uuid4()

        manager = app_module.app.state.db
        async with manager.session() as db:
            await set_user_context(db, user_id)
            await set_organization_context(db, org_id)
            await db.execute(
                text(
                    """
                    INSERT INTO ai_usage_events(id,request_id,organization_id,user_id,operation,started_at,provider_started_at,completed_at,
                      outcome,provider_outcome,accounting_state,failure_category,finalized_at)
                    VALUES (:id,:rid,:o,:u,'assistant',now(),now(),now(),
                            'accounting_incomplete','succeeded','finalization_failed','persistence_error',now())
                    """
                ),
                {"id": event_id, "rid": req_id, "o": org_id, "u": user_id},
            )
            await db.execute(
                text(
                    """
                    INSERT INTO ai_provider_attempts(organization_id,usage_event_id,attempt_number,provider,model,fallback_used,status,
                      started_at,completed_at,prompt_tokens,candidate_tokens,total_tokens,token_source,cost_source,estimated_cost_micros)
                    VALUES (:o,:e,1,'mock','m',false,'succeeded',now(),now(),1,1,2,'provider','computed',0)
                    """
                ),
                {"o": org_id, "e": event_id},
            )
            await db.commit()

        engine = create_async_engine(OPERATOR_URL)
        try:
            async with engine.begin() as conn:
                result = (
                    await conn.execute(
                        text("SELECT public.recover_ai_usage_event(:e,'succeeded','manual evidence','ticket:1')"),
                        {"e": event_id},
                    )
                ).scalar_one()
                assert result == "recovered"
        finally:
            await engine.dispose()

        row = await _su_rows(
            "SELECT outcome, accounting_state, failure_category FROM ai_usage_events WHERE id=:e",
            {"e": event_id},
        )
        assert row[0]["outcome"] == "succeeded"
        assert row[0]["accounting_state"] == "finalized"
        assert row[0]["failure_category"] is None
        audit = await _su_scalar(
            "SELECT count(*) FROM ai_usage_recovery_audit WHERE event_id=:e",
            {"e": event_id},
        )
        assert audit == 1

    client.portal.call(_body)



# --------------------------------------------------------------------------- F-001 recovery remediation

async def _insert_recovery_event(org_id, user_id, *, outcome="accounting_incomplete", provider_outcome="succeeded", accounting_state="finalization_failed", failure_category="persistence_error", attempt_status="succeeded", attempt_failure=None):
    event_id = uuid.uuid4()
    req_id = uuid.uuid4()
    await _su_execute(
        """
        INSERT INTO ai_usage_events(id,request_id,organization_id,user_id,operation,started_at,provider_started_at,completed_at,
          outcome,provider_outcome,accounting_state,failure_category,finalized_at)
        VALUES (:id,:rid,:o,:u,'assistant',now(),now(),now(),:out,:pout,:ast,:fc,now())
        """,
        {"id": event_id, "rid": req_id, "o": org_id, "u": user_id, "out": outcome, "pout": provider_outcome, "ast": accounting_state, "fc": failure_category},
    )
    await _su_execute(
        """
        INSERT INTO ai_provider_attempts(organization_id,usage_event_id,attempt_number,provider,model,fallback_used,status,
          started_at,completed_at,prompt_tokens,candidate_tokens,total_tokens,token_source,cost_source,estimated_cost_micros,failure_category)
        VALUES (:o,:e,1,'mock','m',false,:st,now(),now(),1,1,2,'provider','computed',0,:afc)
        """,
        {"o": org_id, "e": event_id, "st": attempt_status, "afc": attempt_failure},
    )
    return event_id


def test_f001_recovery_valid_transitions_and_audit_atomicity(client):
    if not OPERATOR_URL:
        pytest.skip("set PROTEUS_TEST_OPERATOR_DATABASE_URL for recovery checks")

    async def _body():
        user_id = await _create_user("f001-valid@example.com")
        org_id = await _create_org(user_id, "F001 Valid")
        # 4 -> 3
        e43 = await _insert_recovery_event(org_id, user_id)
        # 6 -> 3
        e63 = await _insert_recovery_event(org_id, user_id, outcome="provider_outcome_unknown", provider_outcome="unknown", accounting_state="finalized", failure_category="interrupted", attempt_status="succeeded")
        # 6 -> 5
        e65 = await _insert_recovery_event(org_id, user_id, outcome="provider_outcome_unknown", provider_outcome="unknown", accounting_state="finalized", failure_category="interrupted", attempt_status="failed", attempt_failure="timeout")

        engine = create_async_engine(OPERATOR_URL)
        try:
            async with engine.begin() as conn:
                assert (await conn.execute(text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ev43')"), {"e": e43})).scalar_one() == "recovered"
                assert (await conn.execute(text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ev63')"), {"e": e63})).scalar_one() == "recovered"
                assert (await conn.execute(text("SELECT public.recover_ai_usage_event(:e,'failed','r','ev65')"), {"e": e65})).scalar_one() == "recovered"
        finally:
            await engine.dispose()

        rows = await _su_rows("SELECT id,outcome,provider_outcome,accounting_state,failure_category FROM ai_usage_events WHERE id = ANY(:ids)", {"ids": [e43, e63, e65]})
        by = {r["id"]: r for r in rows}
        assert by[e43]["outcome"] == "succeeded" and by[e43]["accounting_state"] == "finalized" and by[e43]["failure_category"] is None
        assert by[e63]["outcome"] == "succeeded" and by[e63]["provider_outcome"] == "succeeded"
        assert by[e65]["outcome"] == "failed" and by[e65]["provider_outcome"] == "failed" and by[e65]["failure_category"] == "timeout"
        audits = await _su_scalar("SELECT count(*) FROM ai_usage_recovery_audit WHERE event_id = ANY(:ids)", {"ids": [e43, e63, e65]})
        assert audits == 3

    client.portal.call(_body)


def test_f001_recovery_rejects_invalid_transition_missing_evidence_and_unauthorized(client):
    if not OPERATOR_URL:
        pytest.skip("set PROTEUS_TEST_OPERATOR_DATABASE_URL for recovery checks")

    async def _body():
        user_id = await _create_user("f001-reject@example.com")
        org_id = await _create_org(user_id, "F001 Reject")
        # missing evidence for succeeded
        no_evidence = await _insert_recovery_event(org_id, user_id, attempt_status="failed", attempt_failure="timeout")
        # invalid transition (already terminal succeeded)
        terminal = uuid.uuid4(); rid = uuid.uuid4()
        await _su_execute(
            """INSERT INTO ai_usage_events(id,request_id,organization_id,user_id,operation,started_at,provider_started_at,completed_at,outcome,provider_outcome,accounting_state,failure_category,finalized_at)
               VALUES (:id,:rid,:o,:u,'assistant',now(),now(),now(),'succeeded','succeeded','finalized',NULL,now())""",
            {"id": terminal, "rid": rid, "o": org_id, "u": user_id},
        )

        op_engine = create_async_engine(OPERATOR_URL)
        try:
            async with op_engine.begin() as conn:
                assert (await conn.execute(text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ev')"), {"e": no_evidence})).scalar_one() == "rejected_no_evidence"
                assert (await conn.execute(text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ev')"), {"e": terminal})).scalar_one() == "rejected_transition"
        finally:
            await op_engine.dispose()

        # unauthorized identity as app
        manager = app_module.app.state.db
        async with manager.session() as db:
            with pytest.raises(DBAPIError):
                await db.execute(text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ev')"), {"e": terminal})

    client.portal.call(_body)


def test_recovery_rejects_state_four_to_failed_with_durable_failure_evidence(client):
    if not OPERATOR_URL:
        pytest.skip("set PROTEUS_TEST_OPERATOR_DATABASE_URL for recovery checks")

    async def _body():
        user_id = await _create_user("recovery-forbidden@example.com")
        org_id = await _create_org(user_id, "Forbidden recovery")
        event_id = await _insert_recovery_event(org_id, user_id)
        await _su_execute(
            """
            INSERT INTO ai_provider_attempts
                (organization_id,usage_event_id,attempt_number,provider,model,
                 fallback_used,status,started_at,completed_at,failure_category)
            VALUES (:o,:e,2,'mock','m',true,'failed',now(),now(),'timeout')
            """,
            {"o": org_id, "e": event_id},
        )
        before = await _su_rows("SELECT * FROM ai_usage_events WHERE id=:e", {"e": event_id})
        engine = create_async_engine(OPERATOR_URL)
        try:
            async with engine.begin() as conn:
                result = (await conn.execute(
                    text("SELECT public.recover_ai_usage_event(:e,'failed','reason','evidence')"),
                    {"e": event_id},
                )).scalar_one()
            assert result == "rejected_transition"
        finally:
            await engine.dispose()
        assert await _su_rows("SELECT * FROM ai_usage_events WHERE id=:e", {"e": event_id}) == before
        assert await _su_scalar(
            "SELECT count(*) FROM ai_usage_recovery_audit WHERE event_id=:e",
            {"e": event_id},
        ) == 0

    client.portal.call(_body)


def test_f001_recovery_privileges_and_guc_scoping(client):
    if not OPERATOR_URL:
        pytest.skip("set PROTEUS_TEST_OPERATOR_DATABASE_URL for recovery checks")

    async def _body():
        # PUBLIC/app/maint execute denied
        for fn in ["recover_ai_usage_event(uuid,text,text,text)"]:
            has_pub = await _owner_scalar("SELECT has_function_privilege('public', :f, 'EXECUTE')", {"f": f"public.{fn}"})
            assert has_pub is False
        manager = app_module.app.state.db
        async with manager.session() as db:
            with pytest.raises(DBAPIError):
                await db.execute(text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ref')"), {"e": uuid.uuid4()})

        user_id = await _create_user("f001-guc@example.com")
        org_id = await _create_org(user_id, "F001 GUC")
        e1 = await _insert_recovery_event(org_id, user_id)
        # unrelated finalized succeeded event - must not be exposed by GUC
        other = uuid.uuid4(); rid2 = uuid.uuid4()
        await _su_execute(
            """INSERT INTO ai_usage_events(id,request_id,organization_id,user_id,operation,started_at,provider_started_at,completed_at,outcome,provider_outcome,accounting_state,failure_category,finalized_at)
               VALUES (:id,:rid,:o,:u,'assistant',now(),now(),now(),'succeeded','succeeded','finalized',NULL,now())""",
            {"id": other, "rid": rid2, "o": org_id, "u": user_id},
        )

        # manual GUC set in its own tx should not persist beyond that tx
        await _su_execute("SELECT set_config('app.cp5_recovery_event_id', :e, true)", {"e": str(other)})
        guc_after = await _su_scalar("SELECT current_setting('app.cp5_recovery_event_id', true)")
        assert guc_after in (None, "")

        engine = create_async_engine(OPERATOR_URL)
        try:
            async with engine.begin() as conn:
                # setting GUC manually as operator should not allow direct access to unrelated finalized row via table SELECT
                await conn.execute(text("SELECT set_config('app.cp5_recovery_event_id', :e, true)"), {"e": str(other)})
                # operator has no direct table privileges on ai_usage_events; attempt should fail with privilege error
                with pytest.raises(DBAPIError):
                    await conn.execute(text("SELECT id FROM public.ai_usage_events WHERE id=:e"), {"e": other})
        finally:
            await engine.dispose()

        # GUC does not persist across transactions for operator
        engine = create_async_engine(OPERATOR_URL)
        try:
            async with engine.connect() as conn:
                val = (await conn.execute(text("SELECT current_setting('app.cp5_recovery_event_id', true)"))).scalar_one()
                assert val in ("", None)
        finally:
            await engine.dispose()

        # recovery still works
        engine = create_async_engine(OPERATOR_URL)
        try:
            async with engine.begin() as conn:
                assert (await conn.execute(text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ev')"), {"e": e1})).scalar_one() == "recovered"
        finally:
            await engine.dispose()

    client.portal.call(_body)


def test_f001_concurrent_recovery_same_event_is_consistent(client):
    if not OPERATOR_URL:
        pytest.skip("set PROTEUS_TEST_OPERATOR_DATABASE_URL for recovery checks")

    async def _body():
        user_id = await _create_user("f001-conc@example.com")
        org_id = await _create_org(user_id, "F001 Conc")
        event_id = await _insert_recovery_event(org_id, user_id)

        async def _recover():
            eng = create_async_engine(OPERATOR_URL)
            try:
                async with eng.begin() as conn:
                    return (await conn.execute(text("SELECT public.recover_ai_usage_event(:e,'succeeded','r','ev')"), {"e": event_id})).scalar_one()
            finally:
                await eng.dispose()

        r1, r2 = await asyncio.gather(_recover(), _recover())
        assert sorted([r1, r2]) == ["recovered", "rejected_transition"]
        audits = await _su_scalar("SELECT count(*) FROM ai_usage_recovery_audit WHERE event_id=:e", {"e": event_id})
        final = await _su_rows("SELECT outcome, accounting_state FROM ai_usage_events WHERE id=:e", {"e": event_id})
        assert final[0]["outcome"] == "succeeded"
        assert final[0]["accounting_state"] == "finalized"
        assert audits == 1

    client.portal.call(_body)


# --------------------------------------------------------------------------- F-002 reference table privileges

def test_f002_reference_tables_app_read_only(client):
    async def _body():
        manager = app_module.app.state.db
        async with manager.session() as db:
            val = (await db.execute(text("SELECT count(*) FROM ai_plan_templates"))).scalar_one()
            assert val >= 1
        for stmt, params in [
            ("INSERT INTO ai_plan_templates(plan_code,display_name,limits,enabled) VALUES ('x','X','{}'::jsonb,true)", {}),
            ("UPDATE ai_plan_templates SET display_name='Y' WHERE plan_code='free'", {}),
            ("DELETE FROM ai_plan_templates WHERE plan_code='free'", {}),
        ]:
            async with manager.session() as db:
                with pytest.raises(DBAPIError):
                    await db.execute(text(stmt), params)
                await db.rollback()
        for stmt in [
            "INSERT INTO ai_model_prices(provider,model,currency,input_micros_per_million,output_micros_per_million,effective_from,pricing_version) VALUES ('p','m','USD',1,1,now(),'v1')",
            "UPDATE ai_model_prices SET model='m2' WHERE provider='p'",
            "DELETE FROM ai_model_prices WHERE provider='p'",
        ]:
            async with manager.session() as db:
                with pytest.raises(DBAPIError):
                    await db.execute(text(stmt))
                await db.rollback()
        # owner/migration can still write (seed/backfill path)
        await _owner_execute("INSERT INTO ai_plan_templates(plan_code,display_name,limits,enabled) VALUES ('ownerok','O','{}'::jsonb,true) ON CONFLICT (plan_code) DO NOTHING")
        assert await _owner_scalar("SELECT count(*) FROM ai_plan_templates WHERE plan_code='ownerok'") == 1
    client.portal.call(_body)


# --------------------------------------------------------------------------- F-003 concurrency (CP5.1 DB primitives)

def test_f003_concurrent_last_unit_quota_reservation(client):
    async def _body():
        user = await _create_user("f003-race@example.com")
        org = await _create_org(user, "F003 Race")
        await _su_execute("UPDATE organization_ai_quotas SET daily_requests=1, monthly_requests=10, user_daily_requests=10 WHERE organization_id=:o", {"o": org})
        r1, r2 = uuid.uuid4(), uuid.uuid4()
        await _insert_pending_event(org, user, r1)
        await _insert_pending_event(org, user, r2)
        manager = app_module.app.state.db

        async def _reserve(rid):
            async with manager.session() as db:
                await set_user_context(db, user)
                await set_organization_context(db, org)
                res = (await db.execute(text("SELECT * FROM reserve_ai_request_quota(:o,:u,'assistant',:r)"), {"o": org, "u": user, "r": rid})).mappings().one()
                if res["status"] == "admitted":
                    await db.commit()
                else:
                    await db.rollback()
                return res["status"]

        s1, s2 = await asyncio.gather(_reserve(r1), _reserve(r2))
        assert sorted([s1, s2]) == ["admitted", "organization_daily_exhausted"]
        day = await _su_scalar("SELECT requests FROM organization_usage_counters WHERE organization_id=:o AND period_kind='day'", {"o": org})
        assert day == 1
    client.portal.call(_body)


def test_f003_quota_rejection_rolls_back_counter_increment(client):
    async def _body():
        user = await _create_user("f003-rb@example.com")
        org = await _create_org(user, "F003 RB")
        await _su_execute("UPDATE organization_ai_quotas SET daily_requests=1, monthly_requests=10, user_daily_requests=10 WHERE organization_id=:o", {"o": org})
        r1, r2 = uuid.uuid4(), uuid.uuid4()
        await _insert_pending_event(org, user, r1)
        await _insert_pending_event(org, user, r2)
        manager = app_module.app.state.db
        async with manager.session() as db:
            await set_user_context(db, user)
            await set_organization_context(db, org)
            res = (await db.execute(text("SELECT * FROM reserve_ai_request_quota(:o,:u,'assistant',:r)"), {"o": org, "u": user, "r": r1})).mappings().one()
            assert res["status"] == "admitted"
            await db.commit()
        async with manager.session() as db:
            await set_user_context(db, user)
            await set_organization_context(db, org)
            res = (await db.execute(text("SELECT * FROM reserve_ai_request_quota(:o,:u,'assistant',:r)"), {"o": org, "u": user, "r": r2})).mappings().one()
            assert res["status"] == "organization_daily_exhausted"
            await db.rollback()
        day = await _su_scalar("SELECT requests FROM organization_usage_counters WHERE organization_id=:o AND period_kind='day'", {"o": org})
        assert day == 1
    client.portal.call(_body)


def test_f003_concurrent_rate_limit_last_unit(client):
    async def _body():
        h = "c" * 64
        manager = app_module.app.state.db
        async def _consume():
            async with manager.session() as db:
                r = (await db.execute(text("SELECT * FROM consume_rate_limit('ip',:h,60,1)"), {"h": h})).mappings().one()
                if r["admitted"]:
                    await db.commit()
                else:
                    await db.rollback()
                return bool(r["admitted"])
        a1, a2 = await asyncio.gather(_consume(), _consume())
        assert sorted([a1, a2]) == [False, True]
        count = await _su_scalar("SELECT count FROM rate_limit_counters WHERE scope='ip' AND key_hash=:h AND window_seconds=60", {"h": h})
        assert count == 1
    client.portal.call(_body)
