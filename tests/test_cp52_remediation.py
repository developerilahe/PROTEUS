"""Targeted CP5.2 remediation regressions (AR-001, AR-002).

Uses disposable PostgreSQL 16 with actual roles. Do not weaken assertions.
"""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone

import pytest
from alembic import command
from alembic.config import Config
from pathlib import Path
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

import core.ai_analyst as ai
from tests import test_cp51_database_foundation as foundation
from core.ai_provider import ProviderReply, ProviderUsage
from persistence.ai_usage import AccountingError, UsageLedger
from tests.test_cp51_database_foundation import client, clean_db, migrated  # noqa: F401
from tests.test_cp52_ai_usage import ledger, rows

ROOT = Path(__file__).resolve().parents[1]
pytestmark = foundation.pytestmark


def _alembic() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    return config


async def _visible(db, organization_id) -> tuple[int, int]:
    return (
        await db.scalar(
            text("SELECT count(*) FROM ai_usage_events WHERE organization_id=:o"),
            {"o": organization_id},
        ),
        await db.scalar(
            text("SELECT count(*) FROM ai_provider_attempts WHERE organization_id=:o"),
            {"o": organization_id},
        ),
    )


async def _seed_other_org(usage: UsageLedger) -> tuple[uuid.UUID, UsageLedger]:
    other_org = await foundation._create_org(usage.user_id, f"Other {uuid.uuid4().hex[:8]}")
    other = UsageLedger(usage.manager, other_org, usage.user_id, "assistant")
    await other.admit()
    await other.start_attempt("Google Gemini", "test")
    return other_org, other


# --------------------------------------------------------------------------- AR-001


def test_ar001_same_user_active_memberships_are_org_scoped(client):
    async def body():
        current = await ledger()
        other_org, other = await _seed_other_org(current)
        async with other.transaction() as db:
            assert await _visible(db, other_org) == (1, 1)
        async with current.transaction() as db:
            assert await db.scalar(text("SELECT session_user")) == "proteus_app"
            assert await db.scalar(text("SELECT public.current_organization_id()")) == current.organization_id
            assert await _visible(db, other_org) == (0, 0)
    client.portal.call(body)


def test_ar001_revoked_membership_denies_event_and_attempt_reads(client):
    async def body():
        current = await ledger()
        other_org, other = await _seed_other_org(current)
        await foundation._su_execute(
            "UPDATE organization_memberships SET status='revoked' "
            "WHERE organization_id=:o AND user_id=:u",
            {"o": other_org, "u": current.user_id},
        )
        for ctx in (current, other):
            async with ctx.transaction() as db:
                assert await db.scalar(text("SELECT session_user")) == "proteus_app"
                assert await _visible(db, other_org) == (0, 0)
    client.portal.call(body)


def test_ar001_revoked_current_org_denies_reads(client):
    async def body():
        usage = await ledger()
        await usage.admit()
        await usage.start_attempt("Google Gemini", "test")
        await foundation._su_execute(
            "UPDATE organization_memberships SET status='revoked' WHERE organization_id=:o AND user_id=:u",
            {"o": usage.organization_id, "u": usage.user_id},
        )
        async with usage.transaction() as db:
            assert await _visible(db, usage.organization_id) == (0, 0)
    client.portal.call(body)


@pytest.mark.parametrize("role,expected", [
    ("owner", (1, 1)),
    ("admin", (1, 1)),
    ("member", (0, 0)),
    ("viewer", (0, 0)),
])
def test_ar001_other_user_visibility_follows_role_matrix(client, role, expected):
    async def body():
        actor = await ledger()
        target = await ledger()
        await target.admit()
        await target.start_attempt("Google Gemini", "test")
        if role == "owner":
            # Actor is owner in their personal org; create another user's event there.
            member = await ledger()
            await foundation._su_execute(
                """
                INSERT INTO organization_memberships(organization_id,user_id,role,status)
                VALUES (:o,:u,'member','active')
                ON CONFLICT (organization_id, user_id) DO UPDATE SET role='member', status='active'
                """,
                {"o": actor.organization_id, "u": member.user_id},
            )
            member_in_actor_org = UsageLedger(actor.manager, actor.organization_id, member.user_id, "assistant")
            await member_in_actor_org.admit()
            await member_in_actor_org.start_attempt("Google Gemini", "test")
            async with actor.transaction() as db:
                assert await _visible(db, actor.organization_id) == (1, 1)
            return
        await foundation._su_execute(
            """
            INSERT INTO organization_memberships(organization_id,user_id,role,status)
            VALUES (:o,:u,:r,'active')
            ON CONFLICT (organization_id, user_id)
            DO UPDATE SET role=EXCLUDED.role, status='active'
            """,
            {"o": target.organization_id, "u": actor.user_id, "r": role},
        )
        actor.organization_id = target.organization_id
        async with actor.transaction() as db:
            assert await db.scalar(text("SELECT public.current_organization_id()")) == target.organization_id
            assert await _visible(db, target.organization_id) == expected
    client.portal.call(body)


def test_ar001_viewer_own_rows_and_context_failures(client):
    async def body():
        usage = await ledger()
        await usage.admit()
        await usage.start_attempt("Google Gemini", "test")
        await foundation._su_execute(
            "UPDATE organization_memberships SET role='viewer' WHERE organization_id=:o AND user_id=:u",
            {"o": usage.organization_id, "u": usage.user_id},
        )
        async with usage.transaction() as db:
            assert await _visible(db, usage.organization_id) == (1, 1)
            await db.execute(text("SELECT set_config('app.current_organization_id','',true)"))
            assert await _visible(db, usage.organization_id) == (0, 0)
            await db.execute(text("SELECT set_config('app.current_organization_id',:o,true)"), {"o": str(uuid.uuid4())})
            assert await _visible(db, usage.organization_id) == (0, 0)
            await db.execute(text("SELECT set_config('app.current_organization_id','not-a-uuid',true)"))
            with pytest.raises(DBAPIError):
                await _visible(db, usage.organization_id)
            await db.rollback()
    client.portal.call(body)


def test_ar001_reused_connection_no_stale_visibility(client):
    async def body():
        a = await ledger()
        b_org, _ = await _seed_other_org(a)
        async with a.manager.session() as db:
            from tenancy.db_context import set_organization_context, set_user_context
            await set_user_context(db, a.user_id)
            await set_organization_context(db, a.organization_id)
            assert await _visible(db, b_org) == (0, 0)
            await set_organization_context(db, b_org)
            assert await _visible(db, b_org) == (1, 1)
            await set_organization_context(db, a.organization_id)
            assert await _visible(db, b_org) == (0, 0)
            await db.rollback()
    client.portal.call(body)


def test_ar001_attempt_with_cross_org_parent_is_denied(client):
    async def body():
        owner = await ledger()
        other = await ledger()
        await other.admit()
        await other.start_attempt("Google Gemini", "test")
        event_id = await foundation._su_scalar(
            "SELECT id FROM ai_usage_events WHERE organization_id=:o", {"o": other.organization_id}
        )
        # The composite FK prevents inconsistent parent/tenant pairs even for superuser.
        with pytest.raises(DBAPIError) as mismatch:
            await foundation._su_execute(
                "UPDATE ai_provider_attempts SET organization_id=:o WHERE usage_event_id=:e",
                {"e": event_id, "o": owner.organization_id},
            )
        assert mismatch.value.orig.sqlstate == "23503"
        assert "fk_ai_provider_attempts_event_org" in str(mismatch.value)
        assert await foundation._su_scalar(
            "SELECT count(*) FROM ai_provider_attempts WHERE usage_event_id=:e AND organization_id=:o",
            {"e": event_id, "o": owner.organization_id},
        ) == 0
        async with owner.transaction() as db:
            count = await db.scalar(
                text("SELECT count(*) FROM ai_provider_attempts WHERE usage_event_id=:e"),
                {"e": event_id},
            )
            assert count == 0
            with pytest.raises(DBAPIError) as denied:
                await db.execute(text("""
                    INSERT INTO ai_provider_attempts
                    (organization_id,usage_event_id,attempt_number,provider,model,fallback_used,status,started_at)
                    VALUES (:o,:e,2,'Google Gemini','test',true,'started',clock_timestamp())
                """), {"o": owner.organization_id, "e": event_id})
            assert denied.value.orig.sqlstate == "42501"
            await db.rollback()
    client.portal.call(body)


def test_ar001_insert_update_restrictions_and_force_rls_preserved(client):
    async def body():
        usage = await ledger()
        await usage.admit()
        await usage.start_attempt("Google Gemini", "test")
        async with usage.transaction() as db:
            with pytest.raises(DBAPIError):
                await db.execute(text("UPDATE ai_usage_events SET outcome='failed' WHERE organization_id=:o"), {"o": usage.organization_id})
            await db.rollback()
        async with usage.transaction() as db:
            with pytest.raises(DBAPIError):
                await db.execute(text("DELETE FROM ai_usage_events WHERE organization_id=:o"), {"o": usage.organization_id})
            await db.rollback()
        forced = await foundation._owner_rows(
            """
            SELECT relname, relrowsecurity, relforcerowsecurity
            FROM pg_class WHERE relname IN ('ai_usage_events','ai_provider_attempts')
            ORDER BY relname
            """
        )
        assert len(forced) == 2
        assert all(row["relrowsecurity"] and row["relforcerowsecurity"] for row in forced)
    client.portal.call(body)


def test_ar001_finalization_recovery_reconciliation_and_grants_preserved(client, monkeypatch):
    async def body():
        usage = await ledger()
        await usage.admit()
        attempt = await usage.start_attempt("Google Gemini", "test")
        attempt.status = "succeeded"
        attempt.completed_at = datetime.now(timezone.utc)
        attempt.usage = ProviderUsage(prompt_tokens=1, candidate_tokens=1, total_tokens=2)
        await usage.finalize(True)

        stale = await ledger()
        await stale.admit()
        await stale.start_attempt("Google Gemini", "test")
        await foundation._su_execute(
            "UPDATE ai_usage_events SET started_at=clock_timestamp()-interval '200 seconds', provider_started_at=clock_timestamp()-interval '147 seconds' WHERE id=:id",
            {"id": stale.event_id},
        )
        from persistence.ai_maintenance import reconcile
        from core.ai_config import AiSettings
        engine = create_async_engine(foundation.MAINT_URL)
        try:
            assert await reconcile(engine, stale.organization_id, AiSettings()) == 1
        finally:
            await engine.dispose()

        engine = create_async_engine(foundation.APP_URL, pool_size=1, max_overflow=0)
        try:
            async with engine.connect() as conn:
                with pytest.raises(DBAPIError) as denied:
                    await conn.execute(text("SELECT public.reconcile_stale_ai_usage_events(:o,60,26,120,1)"), {"o": usage.organization_id})
                assert denied.value.orig.sqlstate == "42501"
                await conn.rollback()
                with pytest.raises(DBAPIError) as denied:
                    await conn.execute(
                        text("SELECT recover_ai_usage_event(:e,'failed','reviewed','test')"),
                        {"e": stale.event_id},
                    )
                assert denied.value.orig.sqlstate == "42501"
                await conn.rollback()
        finally:
            await engine.dispose()
    client.portal.call(body)


def test_ar001_upgrade_0006_to_0007_blocks_downgrade(client):
    cfg = _alembic()
    from sqlalchemy.engine import make_url
    url = make_url(foundation.MIGRATION_URL)
    # Disposable-only reset: never target the persistent source DB (55432).
    assert (url.host, url.database) == ("127.0.0.1", "proteus")
    assert url.port not in {5432, 55432}
    # Disposable-only reset: recreate actual 0006 objects, not just its version stamp.
    command.downgrade(cfg, "0007_cp52_ledger_rls_isolation")
    command.stamp(cfg, "0006_ai_usage_quotas_rate_limits")
    try:
        command.downgrade(cfg, "0005_persistent_intelligence")
        command.upgrade(cfg, "0006_ai_usage_quotas_rate_limits")
        async def seed():
            current = await ledger()
            other_org, _ = await _seed_other_org(current)
            return current, other_org
        current, other_org = client.portal.call(seed)
        async def read_other():
            async with current.transaction() as db:
                return await _visible(db, other_org)
        assert client.portal.call(read_other) == (1, 1)
        security_sql = """
            SELECT 'table' AS kind, relname AS name,
                jsonb_build_object('owner',relowner,'acl',relacl::text,
                    'rls',relrowsecurity,'force',relforcerowsecurity) AS properties
            FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind='r'
            UNION ALL
            SELECT 'function', oid::regprocedure::text,
                jsonb_build_object('owner',proowner,'acl',proacl::text,
                    'definer',prosecdef,'config',proconfig,'source',prosrc)
            FROM pg_proc WHERE pronamespace='public'::regnamespace
            ORDER BY kind,name
        """
        before = client.portal.call(foundation._su_rows, security_sql)
        command.upgrade(cfg, "0007_cp52_ledger_rls_isolation")
        assert client.portal.call(read_other) == (0, 0)
        assert client.portal.call(foundation._su_rows, security_sql) == before
        with pytest.raises(RuntimeError, match="AR-001 security downgrade blocked"):
            command.downgrade(cfg, "0006_ai_usage_quotas_rate_limits")
        assert client.portal.call(foundation._su_scalar, "SELECT version_num FROM alembic_version") == "0007_cp52_ledger_rls_isolation"
        assert client.portal.call(read_other) == (0, 0)
        assert client.portal.call(foundation._su_rows, security_sql) == before
    finally:
        command.upgrade(cfg, "head")


# --------------------------------------------------------------------------- AR-002


@pytest.mark.parametrize("fallback,known_failure", [
    (False, False),
    (True, False),
    (True, True),
])
def test_ar002_observed_completion_times_are_persisted(client, monkeypatch, fallback, known_failure):
    async def body():
        usage = await ledger()
        monkeypatch.setenv("GEMINI_API_KEY", "test")
        calls = []

        async def finalize(succeeded, category=None):
            for attempt in usage.attempts:
                assert attempt.completed_at is not None
                assert attempt.completed_at.tzinfo is not None
            captured = [a.completed_at for a in usage.attempts]
            await asyncio.sleep(0.05)
            await original(succeeded, category)
            persisted = await foundation._su_rows(
                "SELECT * FROM ai_provider_attempts ORDER BY attempt_number"
            )
            assert [a["completed_at"] for a in persisted] == captured
            for a in persisted:
                assert a["duration_ms"] == max(
                    0, int((a["completed_at"] - a["started_at"]).total_seconds() * 1000)
                )
            if fallback:
                assert persisted[0]["completed_at"] <= persisted[1]["started_at"]
            before = [dict(a) for a in persisted]
            await original(succeeded, category)
            assert await foundation._su_rows(
                "SELECT * FROM ai_provider_attempts ORDER BY attempt_number"
            ) == before

        original = usage.finalize
        monkeypatch.setattr(usage, "finalize", finalize)

        def provider(model, *args, **kwargs):
            calls.append(model)
            if fallback and len(calls) == 1:
                raise ai.AiUpstreamError(404, "model unavailable")
            if known_failure:
                raise ai.AiUpstreamError(429, "known failure")
            return ProviderReply("ok", ProviderUsage(1, 1, 2))

        monkeypatch.setattr(ai, "_generate_once", provider)
        if known_failure:
            with pytest.raises(ai.AiUpstreamError):
                await ai.ask_assistant(client_key=str(uuid.uuid4()), message="hello", history=[], route=None, ledger=usage)
        else:
            await ai.ask_assistant(client_key=str(uuid.uuid4()), message="hello", history=[], route=None, ledger=usage)

    client.portal.call(body)


def test_ar002_unknown_timeout_keeps_attempt_running(client, monkeypatch):
    async def body():
        usage = await ledger()
        monkeypatch.setenv("GEMINI_API_KEY", "test")
        monkeypatch.setattr(ai, "_generate_once", lambda *_a, **_k: (_ for _ in ()).throw(ai.AiUpstreamError(504, "timeout", uncertain=True)))
        with pytest.raises(ai.AiUpstreamError):
            await ai.ask_assistant(client_key=str(uuid.uuid4()), message="hello", history=[], route=None, ledger=usage)
        attempt_rows = await foundation._su_rows("SELECT * FROM ai_provider_attempts ORDER BY attempt_number")
        assert len(attempt_rows) == 1
        assert attempt_rows[0]["status"] == "started"
        assert attempt_rows[0]["completed_at"] is None
    client.portal.call(body)


def test_ar002_cancelled_request_does_not_fabricate_completion(client, monkeypatch):
    async def body():
        usage = await ledger()
        monkeypatch.setenv("GEMINI_API_KEY", "test")
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()

        def blocked(*_a, **_k):
            started.set()
            assert release.wait(timeout=10)
            finished.set()
            return ProviderReply("late")

        monkeypatch.setattr(ai, "_generate_once", blocked)
        task = asyncio.create_task(
            ai.ask_assistant(client_key=str(uuid.uuid4()), message="hello", history=[], route=None, ledger=usage)
        )
        try:
            assert await asyncio.to_thread(started.wait, 5)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            before = await foundation._su_rows("SELECT * FROM ai_provider_attempts")
            assert len(before) == 1
            assert before[0]["status"] == "started"
            assert before[0]["completed_at"] is None
            assert before[0]["duration_ms"] is None
        finally:
            release.set()
        assert await asyncio.to_thread(finished.wait, 5)
        assert await foundation._su_rows("SELECT * FROM ai_provider_attempts") == before
    client.portal.call(body)


def test_ar002_db_finalization_failure_preserves_observed_completion(client, monkeypatch):
    async def body():
        usage = await ledger()
        await usage.admit()
        attempt = await usage.start_attempt("Google Gemini", "test")
        attempt.status = "succeeded"
        attempt.completed_at = datetime.now(timezone.utc)
        attempt.usage = ProviderUsage(prompt_tokens=1, candidate_tokens=1, total_tokens=2)
        await foundation._su_execute("DROP TRIGGER IF EXISTS ar002_finalize_fail ON ai_provider_attempts")
        await foundation._su_execute("DROP FUNCTION IF EXISTS ar002_finalize_fail()")
        await foundation._su_execute(
            """
            CREATE FUNCTION ar002_finalize_fail() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              RAISE EXCEPTION 'ar002 finalization failure';
            END $$;
            """
        )
        await foundation._su_execute(
            """
            CREATE CONSTRAINT TRIGGER ar002_finalize_fail
            AFTER UPDATE ON ai_provider_attempts
            DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW EXECUTE FUNCTION ar002_finalize_fail()
            """
        )
        try:
            with pytest.raises(AccountingError):
                await usage.finalize(True)
            rows_after = await foundation._su_rows("SELECT * FROM ai_provider_attempts ORDER BY attempt_number")
            # Atomic finalization rolled back; attempt remains started with no fabricated completion.
            assert rows_after[0]["status"] == "started"
            assert rows_after[0]["completed_at"] is None
            event = (await rows())[0]
            assert event["accounting_state"] == "finalization_failed"
            assert event["outcome"] == "accounting_incomplete"
        finally:
            await foundation._su_execute("DROP TRIGGER IF EXISTS ar002_finalize_fail ON ai_provider_attempts")
            await foundation._su_execute("DROP FUNCTION IF EXISTS ar002_finalize_fail()")
    client.portal.call(body)


def test_ar002_reconciliation_unknown_attempt_has_no_fabricated_completion(client, monkeypatch):
    async def body():
        usage = await ledger()
        await usage.admit()
        await usage.start_attempt("Google Gemini", "test")
        await foundation._su_execute(
            """
            UPDATE ai_usage_events
            SET started_at=clock_timestamp()-interval '200 seconds',
                provider_started_at=clock_timestamp()-interval '147 seconds'
            WHERE id=:id
            """,
            {"id": usage.event_id},
        )
        from persistence.ai_maintenance import reconcile
        from core.ai_config import AiSettings
        engine = create_async_engine(foundation.MAINT_URL)
        try:
            assert await reconcile(engine, usage.organization_id, AiSettings()) == 1
        finally:
            await engine.dispose()
        event = (await rows())[0]
        attempt_rows = await foundation._su_rows("SELECT * FROM ai_provider_attempts ORDER BY attempt_number")
        assert event["outcome"] == "provider_outcome_unknown"
        assert attempt_rows[0]["status"] == "started"
        assert attempt_rows[0]["completed_at"] is None
        assert attempt_rows[0]["duration_ms"] is None
    client.portal.call(body)


def test_ar003_cli_maintenance_identity_org_batch_and_exit(client):
    async def body():
        target = await ledger()
        other = await ledger()
        for usage in (target, other):
            await usage.admit()
        second = UsageLedger(target.manager, target.organization_id, target.user_id, "assistant")
        await second.admit()
        await foundation._su_execute(
            "UPDATE ai_usage_events SET started_at=clock_timestamp()-interval '61 seconds'"
        )
        engine = create_async_engine(foundation.MAINT_URL)
        try:
            async with engine.connect() as conn:
                assert await conn.scalar(text("SELECT session_user")) == "proteus_maint"
        finally:
            await engine.dispose()
        env = os.environ.copy()
        env["PROTEUS_MAINT_DATABASE_URL"] = foundation.MAINT_URL
        args = [sys.executable, "-m", "persistence.ai_maintenance",
                str(target.organization_id), "--batch", "1"]
        result = await asyncio.to_thread(
            subprocess.run, args, cwd=ROOT, env=env, capture_output=True, text=True, timeout=20,
        )
        assert result.returncode == 0, result.stderr
        assert f"org={target.organization_id} batch=1 count=1" in result.stderr
        assert await foundation._su_scalar(
            "SELECT count(*) FROM ai_usage_events WHERE organization_id=:o AND outcome='abandoned_pre_provider'",
            {"o": target.organization_id},
        ) == 1
        assert await foundation._su_scalar(
            "SELECT outcome FROM ai_usage_events WHERE id=:e", {"e": other.event_id},
        ) == "pending"
        before = await rows()
        env["PROTEUS_MAINT_DATABASE_URL"] = foundation.APP_URL
        denied = await asyncio.to_thread(
            subprocess.run, args, cwd=ROOT, env=env, capture_output=True, text=True, timeout=20,
        )
        assert denied.returncode != 0
        assert "permission denied for function reconcile_stale_ai_usage_events" in denied.stderr
        assert await rows() == before
    client.portal.call(body)
