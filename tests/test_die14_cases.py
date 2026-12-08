"""DIE-14 analyst cases: migration, RLS, permissions, lifecycle and history.

Runs only against a disposable PostgreSQL positively verified by
``db_safety.verify_test_database()`` (mode B). No provider, no Neon, no live
network. Migration upgrade/downgrade/re-upgrade happens once at module scope.
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, make_url, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from core.cases import lifecycle, permissions
from core.cases.models import (
    CaseAction, CaseNotFoundError, CasePermissionError, CaseTransitionError,
    CaseVersionConflict,
)
from core.cases.service import CaseService
from persistence.case_store import CaseStore

try:
    import conftest as root_conftest
except ImportError:  # pragma: no cover
    root_conftest = None

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
SU_URL = os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "").strip()
REVISION = "0016_analyst_cases"
PREVIOUS = "0015_monitoring"
TABLES = (
    "analyst_cases", "analyst_case_comments", "analyst_case_tasks",
    "analyst_case_evidence", "analyst_case_activity",
)
ORG_A = uuid.UUID("a14e1111-a14e-4a14-8a14-a14e00000001")
ORG_B = uuid.UUID("b14e2222-b14e-4b14-8b14-b14e00000002")
OWNER_A = uuid.UUID("a14e0000-0000-4000-8000-000000000001")
MEMBER_A = uuid.UUID("a14e0000-0000-4000-8000-000000000002")
VIEWER_A = uuid.UUID("a14e0000-0000-4000-8000-000000000003")
OWNER_B = uuid.UUID("b14e0000-0000-4000-8000-000000000001")


def _db_ready() -> bool:
    if not (APP_URL and MIGRATION_URL and SU_URL):
        return False
    try:
        urls = [make_url(url) for url in (APP_URL, MIGRATION_URL, SU_URL)]
    except Exception:
        return False
    if len({(url.host, url.port, url.database) for url in urls}) != 1:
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


def _owner(sql: str, params: dict | None = None, *, tenant: uuid.UUID | None = None) -> list:
    engine = _sync(MIGRATION_URL)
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
    source = (ROOT / "migrations" / "versions" / "0016_analyst_cases.py").read_text(
        encoding="utf-8"
    )
    assert 'revision = "0016_analyst_cases"' in source
    assert f'down_revision = "{PREVIOUS}"' in source
    previous = os.environ.get("PROTEUS_MIGRATION_DATABASE_URL")
    os.environ["PROTEUS_MIGRATION_DATABASE_URL"] = MIGRATION_URL
    try:
        command.downgrade(_alembic_config(), PREVIOUS)
        assert not any(_table_exists(name) for name in TABLES)
        command.upgrade(_alembic_config(), "head")
        assert _su_scalar("SELECT version_num FROM public.alembic_version") == "0023_demo_pool_function_owner"
        assert all(_table_exists(name) for name in TABLES)
        relkind = _su_scalar(
            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
            "WHERE oid = to_regclass('public.analyst_cases')"
        )
        assert relkind is True
        grants = _su_scalar(
            "SELECT count(*) FROM information_schema.role_table_grants "
            "WHERE table_name = 'analyst_case_activity' AND grantee = 'proteus_app' "
            "AND privilege_type IN ('UPDATE','DELETE')"
        )
        assert int(grants) == 0
        # A second cycle proves downgrade is repeatable and re-upgrade is clean.
        command.downgrade(_alembic_config(), PREVIOUS)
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
    users = (
        (OWNER_A, "die14-owner-a@example.com"),
        (MEMBER_A, "die14-member-a@example.com"),
        (VIEWER_A, "die14-viewer-a@example.com"),
        (OWNER_B, "die14-owner-b@example.com"),
    )
    for user_id, email in users:
        _su(
            "INSERT INTO public.users (id, email, email_normalized, password_hash) "
            "VALUES (:id, :email, :email, 'not-a-plaintext-secret') "
            "ON CONFLICT (id) DO NOTHING",
            {"id": str(user_id), "email": email},
        )
    for org_id, user_id, slug in ((ORG_A, OWNER_A, "die14-tenant-a"),
                                  (ORG_B, OWNER_B, "die14-tenant-b")):
        _su(
            "INSERT INTO public.organizations "
            "(id, name, slug, kind, owner_user_id, created_by_user_id) "
            "VALUES (:id, :name, :slug, 'personal', :user, :user) "
            "ON CONFLICT (id) DO NOTHING",
            {"id": str(org_id), "name": slug, "slug": slug, "user": str(user_id)},
        )
    for user_id, role in ((OWNER_A, "owner"), (MEMBER_A, "member"), (VIEWER_A, "viewer")):
        _su(
            "INSERT INTO public.organization_memberships (organization_id, user_id, role) "
            "VALUES (:org, :user, :role) ON CONFLICT (organization_id, user_id) "
            "DO UPDATE SET role = EXCLUDED.role, status = 'active'",
            {"org": str(ORG_A), "user": str(user_id), "role": role},
        )
    _su(
        "INSERT INTO public.organization_memberships (organization_id, user_id, role) "
        "VALUES (:org, :user, 'owner') ON CONFLICT (organization_id, user_id) "
        "DO UPDATE SET role = 'owner', status = 'active'",
        {"org": str(ORG_B), "user": str(OWNER_B)},
    )
    yield SimpleNamespace(a=ORG_A, b=ORG_B, owner=OWNER_A, member=MEMBER_A,
                          viewer=VIEWER_A, owner_b=OWNER_B)
    _su("DELETE FROM public.organization_memberships WHERE organization_id IN (:a, :b)",
        {"a": str(ORG_A), "b": str(ORG_B)})
    for org_id in (ORG_A, ORG_B):
        _su("DELETE FROM public.organizations WHERE id = :id", {"id": str(org_id)})
    for user_id, _ in users:
        _su("DELETE FROM public.users WHERE id = :id", {"id": str(user_id)})


@pytest.fixture(autouse=True)
def _clean_rows():
    _su("TRUNCATE TABLE " + ", ".join("public." + name for name in TABLES) + " CASCADE")
    _su("DELETE FROM public.intel_artifacts WHERE organization_id IN (:a, :b)",
        {"a": str(ORG_A), "b": str(ORG_B)})


@pytest.fixture
def env(tenants):
    engine = create_async_engine(APP_URL, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    service = CaseService(CaseStore(factory))
    yield SimpleNamespace(store=CaseStore(factory), service=service,
                          factory=factory, engine=engine, tenants=tenants)
    asyncio.run(engine.dispose())


def _create(env, *, actor=None, key="k1", alert=None, **overrides):
    payload = {"title": "Suspicious lookalike", "description": "Analyst intake",
               "priority": "MEDIUM", "idempotency_key": key}
    payload.update(overrides)
    if alert is not None:
        payload["alert_id"] = alert
    return asyncio.run(env.service.create_case(
        org=ORG_A, actor=actor or OWNER_A, payload=payload,
    ))


def test_creation_idempotency_and_stable_listing(env):
    first = _create(env, key="same-key")
    again = _create(env, key="same-key")
    assert first["created"] is True and again["created"] is False
    assert first["case"]["case_id"] == again["case"]["case_id"]
    assert int(_su_scalar("SELECT count(*) FROM public.analyst_cases")) == 1
    _create(env, key="other", priority="HIGH", alert="alert-42")
    listed = asyncio.run(env.service.list_cases(
        org=ORG_A, actor=OWNER_A, priority="HIGH", limit=10, offset=0
    ))
    assert len(listed["items"]) == 1
    assert listed["items"][0]["status"] == "OPEN"
    assert listed["items"][0]["priority"] == "HIGH"
    all_cases = asyncio.run(env.service.list_cases(
        org=ORG_A, actor=OWNER_A, limit=10, offset=0
    ))
    again = asyncio.run(env.service.list_cases(
        org=ORG_A, actor=OWNER_A, limit=10, offset=0
    ))
    assert len(all_cases["items"]) == 2
    assert [item["case_id"] for item in all_cases["items"]] == [
        item["case_id"] for item in again["items"]
    ]


def test_alert_to_case_deduplication_and_concurrency(env):
    async def _run():
        calls = [env.service.create_case(
            org=ORG_A, actor=OWNER_A,
            payload={"title": "Alert case", "alert_id": "alert-dedupe"},
        ) for _ in range(3)]
        return await asyncio.gather(*calls)

    results = asyncio.run(_run())
    assert sum(1 for item in results if item["created"]) == 1
    assert len({item["case"]["case_id"] for item in results}) == 1
    assert int(_su_scalar("SELECT count(*) FROM public.analyst_cases")) == 1


def test_role_permissions_and_membership_revocation(env):
    with pytest.raises(CasePermissionError):
        asyncio.run(env.service.create_case(
            org=ORG_A, actor=VIEWER_A, payload={"title": "viewer case"}
        ))
    assert permissions.can("member", CaseAction.COMMENT)
    assert not permissions.can("viewer", CaseAction.COMMENT)
    assert not permissions.can("member", CaseAction.ARCHIVE)
    with pytest.raises(CasePermissionError):
        asyncio.run(env.service.archive_case(
            org=ORG_A, actor=MEMBER_A,
            case_id=uuid.UUID(_create(env)["case"]["case_id"]),
        ))
    archived = asyncio.run(env.service.archive_case(
        org=ORG_A, actor=OWNER_A,
        case_id=uuid.UUID(_create(env, key="arch")["case"]["case_id"]),
    ))
    assert archived["case"]["archived_at"]
    _su(
        "UPDATE public.organization_memberships SET status = 'revoked' "
        "WHERE organization_id = :org AND user_id = :user",
        {"org": str(ORG_A), "user": str(MEMBER_A)},
    )
    with pytest.raises(CasePermissionError):
        asyncio.run(env.service.list_cases(org=ORG_A, actor=MEMBER_A))
    _su(
        "UPDATE public.organization_memberships SET status = 'active' "
        "WHERE organization_id = :org AND user_id = :user",
        {"org": str(ORG_A), "user": str(MEMBER_A)},
    )


def test_lifecycle_transitions_reopen_and_version(env):
    case_id = uuid.UUID(_create(env)["case"]["case_id"])
    version = 1
    for status in ("TRIAGING", "INVESTIGATING", "AWAITING_EVIDENCE", "RESOLVED", "CLOSED"):
        result = asyncio.run(env.service.transition_case(
            org=ORG_A, actor=OWNER_A, case_id=case_id, expected_version=version,
            payload={"to_status": status},
        ))
        version = result["case"]["version"]
        assert result["case"]["status"] == status
    with pytest.raises(CaseTransitionError):
        asyncio.run(env.service.transition_case(
            org=ORG_A, actor=OWNER_A, case_id=case_id, expected_version=version,
            payload={"to_status": "OPEN"},
        ))
    reopened = asyncio.run(env.service.transition_case(
        org=ORG_A, actor=OWNER_A, case_id=case_id, expected_version=version,
        payload={"to_status": "INVESTIGATING", "justification": "new evidence received"},
    ))
    assert reopened["case"]["status"] == "INVESTIGATING"
    assert reopened["case"]["disposition"] is None
    with pytest.raises(CaseVersionConflict):
        asyncio.run(env.service.transition_case(
            org=ORG_A, actor=OWNER_A, case_id=case_id, expected_version=version,
            payload={"to_status": "TRIAGING", "justification": "stale writer"},
        ))
    current = asyncio.run(env.service.get_case(org=ORG_A, actor=OWNER_A, case_id=case_id))
    assert current["case"]["status"] == "INVESTIGATING"


def test_disposition_evidence_requirements_and_authoritative_isolation(env):
    case_id = uuid.UUID(_create(env)["case"]["case_id"])
    for status in ("TRIAGING", "INVESTIGATING", "AWAITING_EVIDENCE", "RESOLVED"):
        version = asyncio.run(env.service.get_case(
            org=ORG_A, actor=OWNER_A, case_id=case_id
        ))["case"]["version"]
        asyncio.run(env.service.transition_case(
            org=ORG_A, actor=OWNER_A, case_id=case_id, expected_version=version,
            payload={"to_status": status},
        ))
    version = asyncio.run(env.service.get_case(
        org=ORG_A, actor=OWNER_A, case_id=case_id
    ))["case"]["version"]
    with pytest.raises(CaseTransitionError):
        asyncio.run(env.service.transition_case(
            org=ORG_A, actor=OWNER_A, case_id=case_id, expected_version=version,
            payload={"to_status": "CLOSED", "disposition": "suspected_impersonation",
                     "justification": "strong call without proof"},
        ))
    before = _su_scalar("SELECT count(*) FROM public.scan_findings")
    artifact_id = uuid.uuid4()
    _su(
        "INSERT INTO public.intel_artifacts (organization_id, artifact_id, sha256, "
        "media_type, byte_length, purpose, storage_key) "
        "VALUES (:org, :id, :digest, 'image/png', 10, 'EVIDENCE', :key)",
        {"org": str(ORG_A), "id": str(artifact_id),
         "digest": uuid.uuid4().hex + uuid.uuid4().hex,
         "key": "die14/test.png"},
    )
    asyncio.run(env.service.add_evidence(
        org=ORG_A, actor=OWNER_A, case_id=case_id,
        payload={"evidence_kind": "artifact", "evidence_ref": str(artifact_id)},
    ))
    result = asyncio.run(env.service.transition_case(
        org=ORG_A, actor=OWNER_A, case_id=case_id, expected_version=version,
        payload={"to_status": "CLOSED", "disposition": "suspected_impersonation",
                 "justification": "corroborated artifact", "evidence_ids": [str(artifact_id)]},
    ))
    assert result["case"]["disposition"] == "suspected_impersonation"
    assert _su_scalar("SELECT count(*) FROM public.scan_findings") == before
    assert "verdict" not in result["case"] and "authoritative" not in result["case"]


def test_comments_tasks_activity_and_no_sensitive_log_text(env):
    case_id = uuid.UUID(_create(env)["case"]["case_id"])
    asyncio.run(env.service.add_comment(
        org=ORG_A, actor=OWNER_A, case_id=case_id, body="Analyst note")
    )
    task = asyncio.run(env.service.add_task(
        org=ORG_A, actor=MEMBER_A, case_id=case_id,
        payload={"title": "Verify registrar"},
    ))["task"]
    done = asyncio.run(env.service.complete_task(
        org=ORG_A, actor=MEMBER_A, case_id=case_id,
        task_id=uuid.UUID(task["task_id"]), payload={"completed": True},
    ))
    assert done["task"]["completed"] is True
    repeated = asyncio.run(env.service.complete_task(
        org=ORG_A, actor=MEMBER_A, case_id=case_id,
        task_id=uuid.UUID(task["task_id"]), payload={"completed": True},
    ))
    assert repeated["task"]["task_id"] == done["task"]["task_id"]
    activity = asyncio.run(env.service.list_activity(
        org=ORG_A, actor=OWNER_A, case_id=case_id, limit=100
    ))["items"]
    events = [item["event_type"] for item in activity]
    assert {"CASE_CREATED", "COMMENT_ADDED", "TASK_ADDED", "TASK_COMPLETED"} <= set(events)
    assert all(item["actor_user_id"] for item in activity)
    assert all("Analyst note" not in str(item["detail"]) for item in activity)
    with pytest.raises(DBAPIError):
        _app("DELETE FROM public.analyst_case_activity", tenant=ORG_A)
    with pytest.raises(DBAPIError):
        _app("UPDATE public.analyst_case_activity SET event_type = 'X'", tenant=ORG_A)


def test_evidence_availability_recheck_does_not_fabricate(env):
    case_id = uuid.UUID(_create(env)["case"]["case_id"])
    expired_id = uuid.uuid4()
    valid_id = uuid.uuid4()
    for artifact_id, retention in ((expired_id, "-1 day"), (valid_id, "1 day")):
        _su(
            "INSERT INTO public.intel_artifacts (organization_id, artifact_id, sha256, "
            "media_type, byte_length, purpose, storage_key, retention_until) "
            "VALUES (:org, :id, :digest, 'image/png', 10, 'EVIDENCE', :key, now() + CAST(:delta AS interval))",
            {"org": str(ORG_A), "id": str(artifact_id),
             "digest": uuid.uuid4().hex + uuid.uuid4().hex,
             "key": f"die14/{artifact_id}.png", "delta": retention},
        )
        asyncio.run(env.service.add_evidence(
            org=ORG_A, actor=OWNER_A, case_id=case_id,
            payload={"evidence_kind": "artifact", "evidence_ref": str(artifact_id)},
        ))
    links = asyncio.run(env.service.list_evidence(
        org=ORG_A, actor=OWNER_A, case_id=case_id, limit=20
    ))["items"]
    by_ref = {item["evidence_ref"]: item for item in links}
    assert by_ref[str(expired_id)]["available"] is False
    assert by_ref[str(expired_id)]["unavailable_reason"] == "evidence_not_available"
    assert by_ref[str(valid_id)]["available"] is True
    sections = asyncio.run(env.service.ai_sections(
        org=ORG_A, actor=OWNER_A, case_id=case_id
    ))
    assert any(item["availability"] == "unavailable"
               for item in sections["case_unavailable_evidence"])


def test_rls_cross_tenant_and_tenant_aware_fk(env):
    case_id = uuid.UUID(_create(env)["case"]["case_id"])
    visible = _app(
        "SELECT case_id FROM public.analyst_cases WHERE organization_id = :org",
        {"org": str(ORG_B)}, tenant=ORG_B,
    )
    assert visible == []
    with pytest.raises(DBAPIError):
        _app(
            "INSERT INTO public.analyst_cases (organization_id, case_id, title) "
            "VALUES (:org, :cid, 'cross-tenant')",
            {"org": str(ORG_A), "cid": str(uuid.uuid4())}, tenant=ORG_B,
        )
    with pytest.raises(DBAPIError):
        _app(
            "INSERT INTO public.analyst_case_comments (organization_id, case_id, body) "
            "VALUES (:org, :cid, 'cross-tenant')",
            {"org": str(ORG_B), "cid": str(case_id), "body": "x"}, tenant=ORG_B,
        )
    with pytest.raises(CaseNotFoundError):
        asyncio.run(env.service.get_case(org=ORG_B, actor=OWNER_B, case_id=case_id))


def test_api_contract_is_exact_and_ai_handlers_resolve():
    import app as app_module
    import core.ai_analyst as analyst
    from core.schemas import AiOperation, AiOperationRequest, CaseCreateRequest

    routes = {
        (route.path, method)
        for route in app_module.app.routes
        if hasattr(route, "path")
        for method in (getattr(route, "methods", None) or ())
    }
    required = {
        ("/api/cases", "POST"), ("/api/cases", "GET"),
        ("/api/cases/{case_id}", "GET"), ("/api/cases/{case_id}", "PATCH"),
        ("/api/cases/{case_id}/assign", "POST"),
        ("/api/cases/{case_id}/transitions", "POST"),
        ("/api/cases/{case_id}/comments", "POST"),
        ("/api/cases/{case_id}/comments", "GET"),
        ("/api/cases/{case_id}/tasks", "POST"),
        ("/api/cases/{case_id}/tasks/{task_id}", "PATCH"),
        ("/api/cases/{case_id}/evidence", "POST"),
        ("/api/cases/{case_id}/evidence/{evidence_id}", "DELETE"),
        ("/api/cases/{case_id}/activity", "GET"),
    }
    assert required <= routes
    assert {op.value for op in AiOperation if op.value.startswith("case_")} == set(
        analyst.CASE_OPERATIONS
    )
    assert all(callable(getattr(analyst, name, None)) for name in analyst.CASE_OPERATIONS)
    assert AiOperationRequest.model_fields["case_id"].annotation in (str | None,)
    with pytest.raises(Exception):
        CaseCreateRequest(title="x", assessment="authoritative")
    assert lifecycle.can_transition(lifecycle.CaseStatus.OPEN, lifecycle.CaseStatus.TRIAGING)
    assert not lifecycle.requires_justification(
        lifecycle.CaseStatus.OPEN, lifecycle.CaseStatus.TRIAGING
    )
    assert lifecycle.can_transition(lifecycle.CaseStatus.OPEN, lifecycle.CaseStatus.CLOSED)
    assert lifecycle.requires_justification(
        lifecycle.CaseStatus.OPEN, lifecycle.CaseStatus.CLOSED
    )
    assert lifecycle.can_transition(lifecycle.CaseStatus.CLOSED, lifecycle.CaseStatus.TRIAGING)
