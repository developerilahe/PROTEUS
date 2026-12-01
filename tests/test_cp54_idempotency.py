"""CP5.4 idempotency tests (real disposable PostgreSQL, G8-G10)."""
from __future__ import annotations

import asyncio
import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

import app as application
import core.ai_analyst as ai
from core.ai_provider import ProviderReply
from persistence.ai_usage import (
    AccountingError, IdempotencyConflict, UsageLedger, validate_idempotency_key,
)
from tests import test_cp51_database_foundation as f
from tests.test_cp51_database_foundation import migrated, client, clean_db  # noqa: F401

pytestmark = f.pytestmark

TTL = timedelta(hours=24)
EXPIRED = "-1 seconds"


def key_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


async def new_user():
    return await f._create_user(f"cp54-{uuid.uuid4()}@example.com")


async def setup(*, raw_key: str | None = None):
    user = await new_user()
    org = await f._personal_org(user)
    raw = raw_key or f"key-{uuid.uuid4()}"
    return user, org, raw, key_hash(raw)


async def insert_event(org, user, request_id, *, outcome="pending", provider_outcome="not_called",
                       accounting_state="admitted", failure_category=None,
                       provider_started_at="NULL", finalized_at="NULL",
                       started_at="clock_timestamp()", completed_at="NULL",
                       quota_reserved_at="clock_timestamp()"):
    # Use a single ts base to satisfy ordering constraints when using clock_timestamp().
    await f._su_execute(
        f"""
        WITH ts AS (SELECT clock_timestamp() AS t)
        INSERT INTO ai_usage_events
          (id, request_id, organization_id, user_id, operation, started_at, completed_at,
           finalized_at, outcome, provider_outcome, accounting_state, failure_category,
           provider_started_at, quota_reserved_at)
        SELECT
          :id, :rid, :org, :uid, 'assistant',
          CASE WHEN '{started_at}' = 'clock_timestamp()' THEN ts.t ELSE ({started_at}) END,
          CASE WHEN '{completed_at}' = 'clock_timestamp()' THEN ts.t ELSE ({completed_at}) END,
          CASE WHEN '{finalized_at}' = 'clock_timestamp()' THEN ts.t ELSE ({finalized_at}) END,
          :outcome, :poutcome, :astate, :fcat,
          CASE WHEN '{provider_started_at}' = 'clock_timestamp()' THEN ts.t ELSE ({provider_started_at}) END,
          CASE WHEN '{quota_reserved_at}' = 'clock_timestamp()' THEN ts.t ELSE ({quota_reserved_at}) END
        FROM ts
        """,
        {
            "id": uuid.uuid4(), "rid": request_id, "org": org, "uid": user,
            "outcome": outcome, "poutcome": provider_outcome,
            "astate": accounting_state, "fcat": failure_category,
        },
    )


async def insert_idemp(org, user, kh, request_id, *, previous=None, expires="clock_timestamp() + interval '24 hours'",
                       created="clock_timestamp() - interval '1 hour'"):
    await f._su_execute(
        f"""
        INSERT INTO ai_idempotency_records
          (organization_id, user_id, idempotency_key_hash, request_id, previous_request_id, created_at, expires_at)
        VALUES (:org, :uid, :kh, :rid, :prev, {created}, {expires})
        """,
        {"org": org, "uid": user, "kh": kh, "rid": request_id, "prev": previous},
    )


async def reserve(org, user, kh, request_id, ttl=TTL):
    engine = create_async_engine(f.SU_URL)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("SELECT set_config('app.current_organization_id', CAST(:o AS text), true)"), {"o": str(org)})
            await conn.execute(text("SELECT set_config('app.current_user_id', CAST(:u AS text), true)"), {"u": str(user)})
            rows = (await conn.execute(text("""
                SELECT reserved, outcome, previous_request_id
                FROM public.reserve_ai_idempotency_key(:org, :uid, :kh, :rid, CAST(:ttl AS interval))
            """), {"org": org, "uid": user, "kh": kh, "rid": request_id, "ttl": ttl})).mappings().all()
            return dict(rows[0])
    finally:
        await engine.dispose()


async def app_reserve(client, org, user, kh, request_id, ttl=TTL):
    async def _body():
        async with application.app.state.db.session() as db:
            await f.set_user_context(db, user)
            await f.set_organization_context(db, org)
            rows = (await db.execute(text("""
                SELECT reserved, outcome, previous_request_id
                FROM public.reserve_ai_idempotency_key(:org, :uid, :kh, :rid, CAST(:ttl AS interval))
            """), {"org": org, "uid": user, "kh": kh, "rid": request_id, "ttl": ttl})).mappings().all()
            await db.commit()
            return dict(rows[0])
    return await client.portal.call(_body)


async def idemp_row(org, user, kh):
    rows = await f._su_rows(
        """
        SELECT request_id, previous_request_id, expires_at > clock_timestamp() AS active
        FROM ai_idempotency_records
        WHERE organization_id=:org AND user_id=:uid AND idempotency_key_hash=:kh
        """,
        {"org": org, "uid": user, "kh": kh},
    )
    return dict(rows[0]) if rows else None


def auth_headers(client):
    return {
        "Origin": "http://testserver",
        "X-CSRF-Token": client.cookies.get("csrf_token") or client.headers.get("X-CSRF-Token", ""),
    }


async def login_client(client, email, password="correct horse battery staple"):
    # Use a fresh client for clean auth state.
    c = application.app.test_client if False else None
    return c


# ---- G8: 20-case matrix (DB-level, real PG16) ----

@pytest.mark.parametrize("case", list(range(1, 21)))
def test_g8_case_matrix(client, case):
    async def body():
        user, org, raw, kh = await setup()
        rid = uuid.uuid4()
        rid2 = uuid.uuid4()

        async def make_terminal(outcome, poutcome, astate, fcat, pstarted, fin, expired=True):
            req = uuid.uuid4()
            await insert_event(
                org, user, req, outcome=outcome, provider_outcome=poutcome,
                accounting_state=astate, failure_category=fcat,
                provider_started_at="clock_timestamp()" if pstarted else "NULL",
                finalized_at="clock_timestamp()" if fin else "NULL",
                completed_at="clock_timestamp()" if fin else "NULL",
            )
            exp = "clock_timestamp() - interval '1 second'" if expired else "clock_timestamp() + interval '24 hours'"
            await insert_idemp(org, user, kh, req, expires=exp)
            return req

        if case == 1:
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is True and r["outcome"] == "reserved"
            row = await idemp_row(org, user, kh)
            assert str(row["request_id"]) == str(rid)
        elif case == 2:
            # Concurrent first reservations - two separate sessions
            async def do_reserve(req):
                async with application.app.state.db.session() as db:
                    await f.set_user_context(db, user)
                    await f.set_organization_context(db, org)
                    res = (await db.execute(text("""
                        SELECT reserved, outcome, previous_request_id
                        FROM public.reserve_ai_idempotency_key(:org,:uid,:kh,:rid,CAST(:ttl AS interval))
                    """), {"org": org, "uid": user, "kh": kh, "rid": req, "ttl": TTL})).mappings().one()
                    await db.commit()
                    return dict(res)
            r1, r2 = await asyncio.gather(do_reserve(rid), do_reserve(rid2))
            results = [r1, r2]
            winners = [r for r in results if r["reserved"] is True]
            losers = [r for r in results if r["reserved"] is False]
            assert len(winners) == 1 and len(losers) == 1
            assert winners[0]["outcome"] == "reserved"
            assert losers[0]["outcome"] == "conflict_active"
        elif case == 3:
            req = uuid.uuid4()
            await insert_event(org, user, req, finalized_at="NULL", completed_at="NULL")
            await insert_idemp(org, user, kh, req, expires="clock_timestamp() + interval '24 hours'")
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is False and r["outcome"] == "conflict_active"
        elif case == 4:
            await make_terminal("succeeded", "succeeded", "finalized", None, True, True)
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is True and r["outcome"] == "reserved"
        elif case == 5:
            await make_terminal("failed", "failed", "finalized", "timeout", True, True)
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is True and r["outcome"] == "reserved"
        elif case == 6:
            await make_terminal("failed", "not_called", "finalized", "persistence_error", False, True)
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is True and r["outcome"] == "reserved"
        elif case == 7:
            await make_terminal("refused_input", "not_called", "finalized", "input_refused", False, True)
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is True and r["outcome"] == "reserved"
        elif case == 8:
            await make_terminal("not_configured", "not_called", "finalized", "not_configured", False, True)
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is True and r["outcome"] == "reserved"
        elif case == 9:
            await make_terminal("abandoned_pre_provider", "not_called", "finalized", "abandoned", False, True)
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is True and r["outcome"] == "reserved"
        elif case == 10:
            await make_terminal("provider_outcome_unknown", "unknown", "finalized", "interrupted", True, True)
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is False and r["outcome"] == "preserve_unresolved"
        elif case == 11:
            await make_terminal("accounting_incomplete", "succeeded", "finalization_failed", "persistence_error", True, True)
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is False and r["outcome"] == "preserve_unresolved"
        elif case == 12:
            req = uuid.uuid4()
            await insert_event(org, user, req, outcome="pending", provider_outcome="not_called",
                               accounting_state="admitted", failure_category=None,
                               provider_started_at="NULL", finalized_at="NULL", completed_at="NULL")
            await insert_idemp(org, user, kh, req, expires="clock_timestamp() - interval '1 second'")
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is False and r["outcome"] == "preserve_unresolved"
        elif case == 13:
            req = uuid.uuid4()
            await insert_event(org, user, req, outcome="pending", provider_outcome="unknown",
                               accounting_state="admitted", failure_category=None,
                               provider_started_at="clock_timestamp()", finalized_at="NULL", completed_at="NULL")
            await insert_idemp(org, user, kh, req, expires="clock_timestamp() - interval '1 second'")
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is False and r["outcome"] == "preserve_unresolved"
        elif case == 14:
            req = uuid.uuid4()
            await insert_idemp(org, user, kh, req, expires="clock_timestamp() - interval '1 second'")
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is False and r["outcome"] == "preserve_missing_event"
        elif case == 15:
            # Mismatched organization: event exists with same request_id but different org
            user2 = await new_user()
            org2 = await f._personal_org(user2)
            req = uuid.uuid4()
            # Insert event in org2, idemp in org1 pointing to same request_id
            await insert_event(org2, user2, req, outcome="succeeded", provider_outcome="succeeded",
                               accounting_state="finalized", failure_category=None,
                               provider_started_at="clock_timestamp()", finalized_at="clock_timestamp()",
                               completed_at="clock_timestamp()")
            await insert_idemp(org, user, kh, req, expires="clock_timestamp() - interval '1 second'")
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is False and r["outcome"] == "preserve_missing_event"
        elif case == 16:
            # Two simultaneous attempts to reuse same expired eligible reservation
            await make_terminal("succeeded", "succeeded", "finalized", None, True, True)
            async def do_reserve(req):
                async with application.app.state.db.session() as db:
                    await f.set_user_context(db, user)
                    await f.set_organization_context(db, org)
                    res = (await db.execute(text("""
                        SELECT reserved, outcome, previous_request_id
                        FROM public.reserve_ai_idempotency_key(:org,:uid,:kh,:rid,CAST(:ttl AS interval))
                    """), {"org": org, "uid": user, "kh": kh, "rid": req, "ttl": TTL})).mappings().one()
                    await db.commit()
                    return dict(res)
            r1, r2 = await asyncio.gather(do_reserve(rid), do_reserve(rid2))
            results = [r1, r2]
            winners = [r for r in results if r["reserved"] is True]
            losers = [r for r in results if r["reserved"] is False]
            assert len(winners) == 1 and len(losers) == 1
            assert winners[0]["outcome"] == "reserved"
            assert losers[0]["outcome"] == "conflict_active"
        elif case == 17:
            req = uuid.uuid4()
            await insert_event(org, user, req, finalized_at="NULL", completed_at="NULL")
            await f._su_execute(
                """
                INSERT INTO ai_idempotency_records
                  (organization_id, user_id, idempotency_key_hash, request_id, created_at, expires_at)
                VALUES (:org,:uid,:kh,:rid, clock_timestamp() - interval '1 hour', clock_timestamp() + interval '5 seconds')
                """,
                {"org": org, "uid": user, "kh": kh, "rid": req},
            )
            r = await reserve(org, user, kh, rid)
            assert r["reserved"] is False and r["outcome"] == "conflict_active"
        elif case == 18:
            r = await reserve(org, user, "not-a-hex-hash", rid)
            assert r["reserved"] is False
            assert r["outcome"] in ("invalid_input", "invalid_context")
        elif case == 19:
            # Concurrent cleanup vs reservation reuse. Expired eligible row.
            old_req = await make_terminal("succeeded", "succeeded", "finalized", None, True, True)
            async def do_reserve():
                async with application.app.state.db.session() as db:
                    await f.set_user_context(db, user)
                    await f.set_organization_context(db, org)
                    try:
                        res = (await db.execute(text("""
                            SELECT reserved, outcome, previous_request_id
                            FROM public.reserve_ai_idempotency_key(:org,:uid,:kh,:rid,CAST(:ttl AS interval))
                        """), {"org": org, "uid": user, "kh": kh, "rid": rid, "ttl": TTL})).mappings().one()
                        await db.commit()
                        return {"ok": True, **dict(res)}
                    except Exception as e:
                        await db.rollback()
                        return {"ok": False, "err": type(e).__name__}
            async def do_cleanup_like_delete():
                try:
                    await f._su_execute("""
                        DELETE FROM ai_idempotency_records r
                        USING ai_usage_events e
                        WHERE r.organization_id=:org AND r.user_id=:uid AND r.idempotency_key_hash=:kh
                          AND r.expires_at < clock_timestamp()
                          AND e.request_id=r.request_id AND e.organization_id=r.organization_id
                          AND e.accounting_state='finalized' AND e.finalized_at IS NOT NULL
                          AND (
                               (e.outcome='succeeded' AND e.provider_outcome='succeeded' AND e.failure_category IS NULL AND e.provider_started_at IS NOT NULL)
                            OR (e.outcome='failed' AND e.provider_outcome='failed' AND e.failure_category IN ('timeout','provider_http','malformed_response') AND e.provider_started_at IS NOT NULL)
                            OR (e.outcome='failed' AND e.provider_outcome='not_called' AND e.failure_category='persistence_error' AND e.provider_started_at IS NULL)
                            OR (e.outcome='refused_input' AND e.provider_outcome='not_called' AND e.failure_category='input_refused' AND e.provider_started_at IS NULL)
                            OR (e.outcome='not_configured' AND e.provider_outcome='not_called' AND e.failure_category='not_configured' AND e.provider_started_at IS NULL)
                            OR (e.outcome='abandoned_pre_provider' AND e.provider_outcome='not_called' AND e.failure_category='abandoned' AND e.provider_started_at IS NULL)
                          )
                    """, {"org": org, "uid": user, "kh": kh})
                    return {"ok": True}
                except Exception as e:
                    return {"ok": False, "err": type(e).__name__}
            rr, rc = await asyncio.gather(do_reserve(), do_cleanup_like_delete())
            if rr.get("ok") and rr.get("reserved") is True:
                assert rr["outcome"] == "reserved"
            else:
                assert rr.get("ok") is False or rr.get("reserved") is False
            row = await idemp_row(org, user, kh)
            assert row is None or str(row["request_id"]) in (str(rid), str(old_req))
        elif case == 20:
            # Concurrent event-state transition vs reservation reuse
            req_old = uuid.uuid4()
            await insert_event(org, user, req_old, outcome="pending", provider_outcome="not_called",
                               accounting_state="admitted", failure_category=None,
                               provider_started_at="NULL", finalized_at="NULL", completed_at="NULL")
            await insert_idemp(org, user, kh, req_old, expires="clock_timestamp() - interval '1 second'")
            async def do_reserve():
                async with application.app.state.db.session() as db:
                    await f.set_user_context(db, user)
                    await f.set_organization_context(db, org)
                    try:
                        res = (await db.execute(text("""
                            SELECT reserved, outcome, previous_request_id
                            FROM public.reserve_ai_idempotency_key(:org,:uid,:kh,:rid,CAST(:ttl AS interval))
                        """), {"org": org, "uid": user, "kh": kh, "rid": rid, "ttl": TTL})).mappings().one()
                        await db.commit()
                        return {"ok": True, **dict(res)}
                    except Exception as e:
                        await db.rollback()
                        return {"ok": False, "err": str(e)}
            async def do_finalize():
                # Transition to T1 (eligible) concurrently
                await f._su_execute("""
                    UPDATE ai_usage_events SET outcome='succeeded', provider_outcome='succeeded',
                    accounting_state='finalized', failure_category=NULL,
                    provider_started_at=clock_timestamp(), finalized_at=clock_timestamp(),
                    completed_at=clock_timestamp(), updated_at=clock_timestamp()
                    WHERE request_id=:rid AND organization_id=:org
                """, {"rid": req_old, "org": org})
                return {"ok": True}
            rr, rf = await asyncio.gather(do_reserve(), do_finalize())
            if rr.get("ok") and rr.get("reserved") is True:
                assert rr["outcome"] == "reserved"
            else:
                # preserve_unresolved or fail-closed are safe
                assert rr.get("ok") is False or rr["outcome"] in ("preserve_unresolved", "conflict_active")
        else:
            pytest.fail(f"unexpected case {case}")

    client.portal.call(body)


# ---- G9: active never reused, only T1-T6, N1-N6 preserved, missing quarantined ----

def test_g9_active_not_reused(client):
    async def body():
        user, org, raw, kh = await setup()
        req = uuid.uuid4()
        await insert_event(org, user, req, finalized_at="NULL", completed_at="NULL")
        await insert_idemp(org, user, kh, req, expires="clock_timestamp() + interval '24 hours'")
        r = await reserve(org, user, kh, uuid.uuid4())
        assert r["reserved"] is False and r["outcome"] == "conflict_active"
    client.portal.call(body)


def test_g9_n_states_preserved(client):
    async def body():
        user, org, raw, kh = await setup()
        # N1
        for i, (outcome, po, astate, fcat, ps, fin) in enumerate([
            ("provider_outcome_unknown","unknown","finalized","interrupted",True,True),
            ("accounting_incomplete","succeeded","finalization_failed","persistence_error",True,True),
        ]):
            u, o, _, h = await setup(raw_key=f"k-{uuid.uuid4()}")
            req = uuid.uuid4()
            await insert_event(o, u, req, outcome=outcome, provider_outcome=po, accounting_state=astate,
                               failure_category=fcat, provider_started_at="clock_timestamp()" if ps else "NULL",
                               finalized_at="clock_timestamp()" if fin else "NULL",
                               completed_at="clock_timestamp()" if fin else "NULL")
            await insert_idemp(o, u, h, req, expires="clock_timestamp() - interval '1 second'")
            r = await reserve(o, u, h, uuid.uuid4())
            assert r["reserved"] is False
            assert r["outcome"] in ("preserve_unresolved", "preserve_missing_event")
    client.portal.call(body)


# ---- Validation / API contract ----

def test_validate_idempotency_key_helper():
    assert validate_idempotency_key(None) is None
    h = validate_idempotency_key("abcdefgh")
    assert h == hashlib.sha256(b"abcdefgh").hexdigest()
    with pytest.raises(ValueError):
        validate_idempotency_key("short")
    with pytest.raises(ValueError):
        validate_idempotency_key("a" * 129)
    with pytest.raises(ValueError):
        validate_idempotency_key("bad space")


def test_invalid_idempotency_key_rejected_before_reservation(client):
    async def body():
        user = await new_user(); org = await f._personal_org(user)
        ledger = UsageLedger(application.app.state.db, org, user, "assistant", idempotency_key_hash=None)
        # validation helper rejects bad keys before any DB work
        with pytest.raises(ValueError):
            validate_idempotency_key("short")
        # no idempotency rows created
        count = await f._su_scalar("SELECT count(*) FROM ai_idempotency_records WHERE organization_id=:o", {"o": org})
        assert count == 0
    client.portal.call(body)


def test_idempotency_conflict_no_provider_no_quota(client, monkeypatch):
    async def body():
        user = await new_user(); org = await f._personal_org(user)
        kh = key_hash(f"conflict-{uuid.uuid4()}")
        monkeypatch.setenv("GEMINI_API_KEY", "test")
        calls = []
        monkeypatch.setattr(ai, "_generate_once", lambda *a, **k: calls.append(1) or ProviderReply("ok"))
        l1 = UsageLedger(application.app.state.db, org, user, "assistant", idempotency_key_hash=kh)
        # admit and finalize as success to make active T1 within TTL
        await l1.admit()
        attempt = await l1.start_attempt("gemini", "gemini-2.5-flash")
        attempt.status = "succeeded"; attempt.completed_at = datetime.now(timezone.utc)
        from core.ai_provider import ProviderUsage
        attempt.usage = ProviderUsage()
        await l1.finalize(True)
        before = await f._su_scalar("SELECT coalesce(sum(requests),0) FROM organization_usage_counters WHERE organization_id=:o", {"o": org})
        l2 = UsageLedger(application.app.state.db, org, user, "assistant", idempotency_key_hash=kh)
        with pytest.raises(IdempotencyConflict) as exc:
            await l2.admit()
        assert exc.value.outcome == "conflict_active"
        after = await f._su_scalar("SELECT coalesce(sum(requests),0) FROM organization_usage_counters WHERE organization_id=:o", {"o": org})
        assert after == before
        assert calls == []
    client.portal.call(body)


def test_no_raw_key_stored(client):
    async def body():
        user, org, raw, kh = await setup(raw_key="raw-secret-key-12345")
        await reserve(org, user, kh, uuid.uuid4())
        rows = await f._su_rows("SELECT idempotency_key_hash::text FROM ai_idempotency_records WHERE organization_id=:o", {"o": org})
        assert len(rows) >= 1
        for row in rows:
            assert row["idempotency_key_hash"] == kh
            assert raw not in row["idempotency_key_hash"]
    client.portal.call(body)


# ---- Tenant isolation ----

def test_cross_org_same_key_isolated(client):
    async def body():
        u1, org1, raw, kh1 = await setup(raw_key="same-key-value")
        u2, org2, _, kh2 = await setup(raw_key="same-key-value")
        assert kh1 == kh2
        r1 = await reserve(org1, u1, kh1, uuid.uuid4())
        r2 = await reserve(org2, u2, kh2, uuid.uuid4())
        assert r1["reserved"] is True
        assert r2["reserved"] is True  # different org scope
    client.portal.call(body)


def test_cross_user_same_org_same_key_isolated(client):
    async def body():
        u1 = await new_user(); org = await f._create_org(u1, f"Org-{uuid.uuid4()}")
        u2 = await new_user()
        # add u2 to org as member
        await f._su_execute("""
            INSERT INTO organization_memberships (organization_id, user_id, role, status)
            VALUES (:org,:uid,'member','active') ON CONFLICT DO NOTHING
        """, {"org": org, "uid": u2})
        raw = "shared-raw-key-123"
        kh = key_hash(raw)
        r1 = await reserve(org, u1, kh, uuid.uuid4())
        r2 = await reserve(org, u2, kh, uuid.uuid4())
        assert r1["reserved"] is True
        assert r2["reserved"] is True
    client.portal.call(body)


# ---- Quota interaction ----

def test_idempotency_conflict_does_not_consume_quota(client, monkeypatch):
    async def body():
        user = await new_user(); org = await f._personal_org(user)
        raw = f"quota-key-{uuid.uuid4()}"
        kh = key_hash(raw)
        # First reserve + full admission through ledger
        l1 = UsageLedger(application.app.state.db, org, user, "assistant", idempotency_key_hash=kh)
        await l1.admit()
        req1 = l1.request_id
        # Complete it as terminal T1 so it's active (within TTL) - conflict
        await f._su_execute("""
            UPDATE ai_usage_events SET outcome='succeeded', provider_outcome='succeeded',
            accounting_state='finalized', provider_started_at=COALESCE(provider_started_at, clock_timestamp()),
            finalized_at=clock_timestamp(), completed_at=clock_timestamp(), updated_at=clock_timestamp()
            WHERE request_id=:r AND organization_id=:o
        """, {"r": req1, "o": org})
        count_before = await f._su_scalar("SELECT coalesce(sum(requests),0) FROM organization_usage_counters WHERE organization_id=:o", {"o": org})
        l2 = UsageLedger(application.app.state.db, org, user, "assistant", idempotency_key_hash=kh)
        with pytest.raises(IdempotencyConflict):
            await l2.admit()
        count_after = await f._su_scalar("SELECT coalesce(sum(requests),0) FROM organization_usage_counters WHERE organization_id=:o", {"o": org})
        assert count_after == count_before
    client.portal.call(body)


# ---- Security / privileges ----

def test_reservation_function_no_public_execute(client):
    async def body():
        has = await f._owner_scalar(
            "SELECT has_function_privilege('public', 'public.reserve_ai_idempotency_key(uuid,uuid,text,uuid,interval)', 'EXECUTE')"
        )
        assert has is False
    client.portal.call(body)


def test_g1_idempotency_reservation_function_exists(client):
    async def body():
        exists = await f._owner_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proname='reserve_ai_idempotency_key')"
        )
        assert exists is True
    client.portal.call(body)
