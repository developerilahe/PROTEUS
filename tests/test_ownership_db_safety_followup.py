"""DIE-05B ownership DB-safety follow-up (DISPOSABLE PostgreSQL only).

Every test in this module is DB-backed: it reads through the restricted
``proteus_app`` role with a transaction-local organization context against the
verified disposable database. It never touches Neon or a developer .env. Seed
and teardown use the explicitly supplied superuser URL of that same disposable
instance.

Gate: all ``PROTEUS_TEST_*`` URLs plus operator authorization and the
database-side disposable marker must pass ``db_safety.verify_test_database()``
(mode B). Otherwise the whole module is skipped and the documentation records
BLOCKED; helper/mocked coverage lives in ``test_ownership_integration.py``.
"""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from db_safety import verify_test_database
from domain_ownership.integration import (
    LOOKUP_FAILED, EvidenceState, load_ownership_context, ownership_adjustment,
)
from tenancy.db_context import set_organization_context

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
SU_URL = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def _db_ready() -> bool:
    if not (APP_URL and MIGRATION_URL and SU_URL):
        return False
    try:
        return verify_test_database() == "B"
    except Exception:
        return False


pytestmark = pytest.mark.skipif(
    not _db_ready(),
    reason="mode B requires verified disposable PostgreSQL URLs + marker",
)


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


async def _su(sql: str, params: dict[str, Any] | None = None):
    engine = create_async_engine(SU_URL)
    try:
        async with engine.begin() as conn:
            return await conn.execute(text(sql), params or {})
    finally:
        await engine.dispose()


async def _app_context_load(
    org_id: uuid.UUID, domains: list[str], **kwargs: Any
):
    """Load ownership strictly as the restricted app role under tenant RLS."""
    engine = create_async_engine(APP_URL)
    session = AsyncSession(engine)
    try:
        actor = (await session.execute(text("SELECT current_user, session_user"))).one()
        assert actor[0] == "proteus_app" and actor[1] == "proteus_app"
        await set_organization_context(session, org_id)
        return await load_ownership_context(session, org_id, domains, now=NOW, **kwargs)
    finally:
        await session.close()
        await engine.dispose()


def _row_params(org: uuid.UUID, user: uuid.UUID, domain: str, *, status: str = "VERIFIED_OWNED",
                scope: str = "apex", expires_days: int = 30, revoked: bool = False):
    return {
        "id": str(uuid.uuid4()), "org": str(org), "user": str(user),
        "domain": domain, "scope": scope, "status": status,
        "expires": NOW + timedelta(days=expires_days),
        "revoked": NOW - timedelta(minutes=1) if revoked else None,
    }


_INSERT_USER = (
    "INSERT INTO public.users(id,email,email_normalized,password_hash,display_name,status) "
    "VALUES (:id,:email,:email,'test-only-hash','DIE05B','active')"
)
_INSERT_ORG = (
    "INSERT INTO public.organizations(id,name,slug,kind,status,owner_user_id,created_by_user_id) "
    "VALUES (:id,:name,:slug,'personal','active',:user,:user)"
)
_INSERT_DOMAIN = (
    "INSERT INTO public.organization_domains("
    "id,organization_id,normalized_domain,display_domain,scope,verification_status,"
    "verification_expires_at,revoked_at,created_by,created_at,updated_at) "
    "VALUES (:id,:org,:domain,:domain,:scope,:status,:expires,:revoked,:user,now(),now())"
)


@pytest.fixture(scope="module")
def seeded() -> dict[str, Any]:
    command.upgrade(_alembic_config(), "head")
    org_a, org_b = uuid.uuid4(), uuid.uuid4()
    user_a, user_b = uuid.uuid4(), uuid.uuid4()
    domains = {
        "owned": "owned-die05b.example.com",
        "foreign": "foreign-die05b.example.com",
        "conflict": "conflict-die05b.example.com",
        "expiring": "expiring-die05b.example.com",
        "revoking": "revoking-die05b.example.com",
        "changing": "changing-die05b.example.com",
        "stale": "stale-die05b.example.com",
    }
    rows = {name: _row_params(org_a, user_a, domain) for name, domain in domains.items()}
    rows["foreign"] = _row_params(org_b, user_b, domains["foreign"])
    rows["conflict"]["domain"] = domains["conflict"]
    rows["revoking"]["revoked"] = NOW - timedelta(minutes=1)
    rows["expiring"]["expires"] = NOW - timedelta(days=1)

    async def setup() -> None:
        await _su(_INSERT_USER, {"id": str(user_a), "email": f"die05b-a-{uuid.uuid4().hex}@example.test"})
        await _su(_INSERT_USER, {"id": str(user_b), "email": f"die05b-b-{uuid.uuid4().hex}@example.test"})
        for org, user, suffix in ((org_a, user_a, "a"), (org_b, user_b, "b")):
            await _su(_INSERT_ORG, {
                "id": str(org), "name": f"DIE05B {suffix}",
                "slug": f"die05b-{uuid.uuid4().hex[:20]}", "user": str(user),
            })
        for row in rows.values():
            await _su(_INSERT_DOMAIN, row)

    async def teardown() -> None:
        await _su("DELETE FROM public.domain_claim_index WHERE normalized_domain = ANY(:domains)",
                  {"domains": list(domains.values())})
        await _su("DELETE FROM public.organization_domains WHERE organization_id = ANY(:orgs)",
                  {"orgs": [str(org_a), str(org_b)]})
        for org in (org_a, org_b):
            await _su("DELETE FROM public.organizations WHERE id = :id", {"id": str(org)})
        for user in (user_a, user_b):
            await _su("DELETE FROM public.users WHERE id = :id", {"id": str(user)})

    asyncio.run(setup())
    try:
        yield {"org_a": org_a, "org_b": org_b, "user_a": user_a, "domains": domains, "rows": rows,
               "setup": setup, "teardown": teardown}
    finally:
        asyncio.run(teardown())


@pytest.mark.asyncio
async def test_restricted_role_context_load(seeded) -> None:
    domain = seeded["domains"]["owned"]
    context = await _app_context_load(seeded["org_a"], [domain])
    assert context.available is True
    decision = context.decision_for(domain)
    assert decision.relationship == "VERIFIED_OWNED"
    assert decision.in_scope is True and decision.basis_domain == domain
    assert ownership_adjustment(
        decision, EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
    ).suppress_self_impersonation is True


@pytest.mark.asyncio
async def test_cross_tenant_denial_under_force_rls(seeded) -> None:
    foreign = seeded["domains"]["foreign"]
    context = await _app_context_load(seeded["org_a"], [foreign])
    decision = context.decision_for(foreign)
    assert context.available is True
    assert decision.relationship == "UNKNOWN"
    assert decision.in_scope is False and decision.basis_domain is None
    assert ownership_adjustment(
        decision, EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
    ).suppress_self_impersonation is False
    # The foreign row genuinely exists at the owner/superuser boundary.
    count = (await _su(
        "SELECT count(*) FROM public.organization_domains WHERE normalized_domain = :d",
        {"d": foreign},
    )).scalar()
    assert count == 1


@pytest.mark.asyncio
async def test_conflict_definer_is_reflected_as_conflict(seeded) -> None:
    domain = seeded["domains"]["conflict"]
    try:
        await _su(
            "SELECT public.register_domain_claim(:domain, :org, 'VERIFIED_OWNED')",
            {"domain": domain, "org": str(seeded["org_b"])},
        )
        context = await _app_context_load(seeded["org_a"], [domain])
        decision = context.decision_for(domain)
        assert decision.conflicted is True
        assert decision.relationship == "CONFLICTED"
        adjustment = ownership_adjustment(
            decision, EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
        )
        assert adjustment.abstain_ownership is True
        assert adjustment.suppress_self_impersonation is False
    finally:
        await _su(
            "DELETE FROM public.domain_claim_index WHERE normalized_domain = :d",
            {"d": domain},
        )


@pytest.mark.asyncio
async def test_revocation_removes_protection(seeded) -> None:
    domain = seeded["domains"]["revoking"]
    context = await _app_context_load(seeded["org_a"], [domain])
    decision = context.decision_for(domain)
    assert decision.revoked is True and decision.in_scope is False
    assert decision.relationship == "UNKNOWN"
    assert ownership_adjustment(
        decision, EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
    ).suppress_self_impersonation is False


@pytest.mark.asyncio
async def test_expiry_removes_protection(seeded) -> None:
    domain = seeded["domains"]["expiring"]
    decision = (await _app_context_load(seeded["org_a"], [domain])).decision_for(domain)
    assert decision.expired is True and decision.in_scope is False
    assert ownership_adjustment(
        decision, EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
    ).suppress_self_impersonation is False


@pytest.mark.asyncio
async def test_ownership_change_during_scan_does_not_mutate_snapshot(seeded) -> None:
    domain = seeded["domains"]["changing"]
    before = await _app_context_load(seeded["org_a"], [domain])
    decision = before.decision_for(domain)
    assert decision.relationship == "VERIFIED_OWNED" and decision.in_scope is True
    await _su(
        "UPDATE public.organization_domains SET verification_status = 'UNKNOWN', "
        "revoked_at = :revoked WHERE normalized_domain = :d AND organization_id = :org",
        {"revoked": NOW - timedelta(seconds=1), "d": domain,
         "org": str(seeded["org_a"])},
    )
    assert before.decision_for(domain) == decision  # immutable snapshot
    assert ownership_adjustment(
        decision, EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
    ).suppress_self_impersonation is True


@pytest.mark.asyncio
async def test_stale_snapshot_vs_fresh_lookup(seeded) -> None:
    domain = seeded["domains"]["stale"]
    stale = await _app_context_load(seeded["org_a"], [domain])
    assert stale.decision_for(domain).relationship == "VERIFIED_OWNED"
    await _su(
        "UPDATE public.organization_domains SET verification_status = 'UNKNOWN', "
        "revoked_at = :revoked WHERE normalized_domain = :d AND organization_id = :org",
        {"revoked": NOW - timedelta(seconds=1), "d": domain,
         "org": str(seeded["org_a"])},
    )
    fresh = await _app_context_load(seeded["org_a"], [domain])
    assert stale.decision_for(domain).relationship == "VERIFIED_OWNED"  # stale snapshot retained
    assert fresh.decision_for(domain).relationship == "UNKNOWN"
    assert fresh.decision_for(domain).revoked is True
    assert ownership_adjustment(
        fresh.decision_for(domain), EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
    ).suppress_self_impersonation is False


@pytest.mark.asyncio
async def test_lookup_failure_is_explicit_unavailable(seeded) -> None:
    domain = seeded["domains"]["owned"]
    # Inject a genuine privilege failure against the verified DB, then restore.
    await _su("REVOKE SELECT ON public.organization_domains FROM proteus_app")
    try:
        context = await _app_context_load(seeded["org_a"], [domain])
    finally:
        await _su("GRANT SELECT, INSERT, UPDATE ON public.organization_domains TO proteus_app")
    assert context.available is False
    assert context.unavailable_reason == LOOKUP_FAILED
    assert context.decisions == {}
    decision = context.decision_for(domain)
    assert decision.relationship == "UNKNOWN"
    assert ownership_adjustment(
        decision, EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION
    ).suppress_self_impersonation is False
    assert ownership_adjustment(
        decision, EvidenceState.INDEPENDENT_COMPROMISE
    ).preserve_compromise is True
