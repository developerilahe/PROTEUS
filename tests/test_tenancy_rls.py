"""CP3 RLS, privilege, and connection-pool isolation tests (real PostgreSQL)."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import make_url, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import create_async_engine

import app as app_module
from auth.service import create_user
from auth.tokens import generate_token, hash_token
from db.models import OrganizationInvitation
from tenancy.db_context import set_organization_context, set_user_context
from tenancy.service import create_shared_organization

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
APP_URL = __import__("os").environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = __import__("os").environ.get(
    "PROTEUS_TEST_MIGRATION_DATABASE_URL", ""
).strip()

pytestmark = pytest.mark.skipif(
    not (APP_URL and MIGRATION_URL),
    reason="set PROTEUS_TEST_DATABASE_URL and PROTEUS_TEST_MIGRATION_DATABASE_URL",
)

PASSWORD = "correct horse battery staple"


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


async def _owner_execute(sql: str, params: dict | None = None):
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(text(sql), params or {})
    finally:
        await engine.dispose()


async def _owner_scalar(sql: str, params: dict | None = None):
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.connect() as connection:
            return (await connection.execute(text(sql), params or {})).scalar()
    finally:
        await engine.dispose()


async def _truncate_all() -> None:
    await _owner_execute(
        "TRUNCATE organization_invitations, organization_memberships, "
        "organizations, password_reset_tokens, invitations, user_sessions, "
        "users CASCADE"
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
        org = await create_shared_organization(
            db, creator=user, name=name, slug=None
        )
        await db.commit()
        return org.id


async def _personal_org(user_id: uuid.UUID) -> uuid.UUID:
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, user_id)
        return (
            await db.execute(
                text(
                    "SELECT id FROM organizations "
                    "WHERE kind='personal' AND owner_user_id=:user"
                ),
                {"user": user_id},
            )
        ).scalar_one()


async def _add_invitation(
    org_id: uuid.UUID, inviter_id: uuid.UUID, email: str
) -> uuid.UUID:
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, inviter_id)
        await set_organization_context(db, org_id)
        invitation = OrganizationInvitation(
            organization_id=org_id,
            email=email,
            email_normalized=email,
            role="member",
            token_hash=hash_token(generate_token()),
            invited_by_user_id=inviter_id,
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        db.add(invitation)
        await db.commit()
        return invitation.id


async def _scoped_scalar(
    user_id: uuid.UUID | None,
    org_id: uuid.UUID | None,
    sql: str,
    params: dict | None = None,
):
    manager = app_module.app.state.db
    async with manager.session() as db:
        if user_id is not None:
            await set_user_context(db, user_id)
        if org_id is not None:
            await set_organization_context(db, org_id)
        try:
            return (await db.execute(text(sql), params or {})).scalar()
        except DBAPIError:
            await db.rollback()
            raise


async def _scoped_rowcount(
    user_id: uuid.UUID | None,
    org_id: uuid.UUID | None,
    sql: str,
    params: dict | None = None,
) -> int:
    manager = app_module.app.state.db
    async with manager.session() as db:
        if user_id is not None:
            await set_user_context(db, user_id)
        if org_id is not None:
            await set_organization_context(db, org_id)
        result = await db.execute(text(sql), params or {})
        await db.commit()
        return result.rowcount


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("PROTEUS_ENV", "test")
    monkeypatch.setenv("PROTEUS_COOKIE_SECURE", "false")
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://testserver")
    monkeypatch.setenv("PROTEUS_DATABASE_URL", APP_URL)
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    command.upgrade(_alembic_config(), "head")
    with TestClient(app_module.app) as test_client:
        test_client.portal.call(_truncate_all)
        yield test_client


def _two_tenants(client: TestClient) -> dict[str, uuid.UUID]:
    a = client.portal.call(_create_user, "a@example.com")
    b = client.portal.call(_create_user, "b@example.com")
    a_personal = client.portal.call(_personal_org, a)
    b_personal = client.portal.call(_personal_org, b)
    a_shared = client.portal.call(_create_org, a, "A Shared")
    b_shared = client.portal.call(_create_org, b, "B Shared")
    a_invite = client.portal.call(_add_invitation, a_shared, a, "invitee@example.com")
    b_invite = client.portal.call(_add_invitation, b_shared, b, "other@example.com")
    return {
        "a": a,
        "b": b,
        "a_personal": a_personal,
        "b_personal": b_personal,
        "a_shared": a_shared,
        "b_shared": b_shared,
        "a_invite": a_invite,
        "b_invite": b_invite,
    }


def test_no_context_sees_no_tenant_rows(client: TestClient) -> None:
    ids = _two_tenants(client)
    for table in (
        "organizations",
        "organization_memberships",
        "organization_invitations",
    ):
        count = client.portal.call(
            _scoped_scalar, None, None, f"SELECT count(*) FROM {table}"
        )
        assert count == 0, table
    # Identity data remains global by design.
    assert (
        client.portal.call(_scoped_scalar, None, None, "SELECT count(*) FROM users")
        == 2
    )
    assert ids["a"] != ids["b"]


def test_user_and_organization_context_scoping(client: TestClient) -> None:
    ids = _two_tenants(client)

    a_org_ids = client.portal.call(
        _scoped_scalar,
        ids["a"],
        None,
        "SELECT array_agg(id ORDER BY id) FROM organizations",
    )
    assert ids["a_shared"] in a_org_ids
    assert ids["a_personal"] in a_org_ids
    assert ids["b_shared"] not in a_org_ids
    assert ids["b_personal"] not in a_org_ids

    a_members = client.portal.call(
        _scoped_scalar,
        ids["a"],
        ids["a_shared"],
        "SELECT count(*) FROM organization_memberships "
        "WHERE organization_id = :org",
        {"org": ids["a_shared"]},
    )
    assert a_members == 1

    a_invites = client.portal.call(
        _scoped_scalar,
        ids["a"],
        ids["a_shared"],
        "SELECT count(*) FROM organization_invitations",
    )
    assert a_invites == 1

    b_rows = client.portal.call(
        _scoped_scalar,
        ids["b"],
        ids["b_shared"],
        "SELECT count(*) FROM organizations WHERE id = :org",
        {"org": ids["a_shared"]},
    )
    assert b_rows == 0


def test_incorrect_context_cannot_expose_other_tenant(client: TestClient) -> None:
    ids = _two_tenants(client)

    # A knows B's organization id and forces it as context.
    assert (
        client.portal.call(
            _scoped_scalar,
            ids["a"],
            ids["b_shared"],
            "SELECT count(*) FROM organizations WHERE id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )
    assert (
        client.portal.call(
            _scoped_scalar,
            ids["a"],
            ids["b_shared"],
            "SELECT count(*) FROM organization_memberships "
            "WHERE organization_id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )
    assert (
        client.portal.call(
            _scoped_scalar,
            ids["a"],
            ids["b_shared"],
            "SELECT count(*) FROM organization_invitations "
            "WHERE organization_id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )

    assert (
        client.portal.call(
            _scoped_rowcount,
            ids["a"],
            ids["b_shared"],
            "UPDATE organizations SET name = 'hijacked' WHERE id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )
    assert (
        client.portal.call(
            _scoped_rowcount,
            ids["a"],
            ids["b_shared"],
            "UPDATE organization_memberships SET role = 'owner' "
            "WHERE organization_id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )

    with pytest.raises(ProgrammingError):
        client.portal.call(
            _scoped_rowcount,
            ids["a"],
            ids["b_shared"],
            "INSERT INTO organization_memberships "
            "(organization_id, user_id, role, status) "
            "VALUES (:org, :user, 'owner', 'active')",
            {"org": ids["b_shared"], "user": ids["a"]},
        )


def test_missing_organization_context_has_no_tenant_rows(client: TestClient) -> None:
    ids = _two_tenants(client)
    assert (
        client.portal.call(
            _scoped_scalar,
            ids["a"],
            None,
            "SELECT count(*) FROM organization_memberships "
            "WHERE organization_id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )
    assert (
        client.portal.call(
            _scoped_scalar,
            ids["a"],
            None,
            "SELECT count(*) FROM organization_invitations "
            "WHERE organization_id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )
    # Only the caller's own membership is visible before org context.
    own = client.portal.call(
        _scoped_scalar,
        ids["a"],
        None,
        "SELECT count(*) FROM organization_memberships WHERE user_id = :user",
        {"user": ids["a"]},
    )
    assert own == 2  # personal + shared owner


def test_rls_flags_and_application_privileges(client: TestClient) -> None:
    ids = _two_tenants(client)
    flags = client.portal.call(
        _owner_scalar,
        "SELECT string_agg(relname || ':' || relrowsecurity || ':' || "
        "relforcerowsecurity, ',' ORDER BY relname) FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname='public' AND c.relkind='r' "
        "AND c.relname IN ('organizations','organization_memberships',"
        "'organization_invitations')",
    )
    assert "organizations:true:true" in flags
    assert "organization_invitations:true:true" in flags
    # Memberships is ENABLEd but not FORCEd so the narrow SECURITY DEFINER
    # membership predicate can read it as its owner.
    assert "organization_memberships:true:false" in flags

    role = client.portal.call(
        _owner_scalar,
        "SELECT rolsuper || ':' || rolbypassrls FROM pg_roles "
        "WHERE rolname = :role",
        {"role": make_url(APP_URL).username},
    )
    assert role == "false:false"
    assert (
        client.portal.call(
            _owner_scalar,
            "SELECT has_schema_privilege(:role, 'public', 'CREATE')",
            {"role": make_url(APP_URL).username},
        )
        is False
    )

    # The application role cannot disable RLS (not the table owner).
    with pytest.raises(DBAPIError):
        client.portal.call(
            _scoped_scalar,
            ids["a"],
            ids["a_shared"],
            "ALTER TABLE organizations DISABLE ROW LEVEL SECURITY",
        )

    # FORCE RLS restricts the migration owner on forced tables.
    assert (
        client.portal.call(
            _owner_scalar, "SELECT count(*) FROM organizations"
        )
        == 0
    )
    assert (
        client.portal.call(
            _owner_scalar, "SELECT count(*) FROM organization_memberships"
        )
        > 0
    )


def test_pool_reuse_and_rollback_context_isolation(client: TestClient) -> None:
    ids = _two_tenants(client)

    async def scenario():
        manager = app_module.app.state.db
        results = {}

        async with manager.engine.connect() as connection:
            transaction = await connection.begin()
            await connection.execute(
                text("SELECT set_config('app.current_user_id', :v, true)"),
                {"v": str(ids["a"])},
            )
            await connection.execute(
                text("SELECT set_config('app.current_organization_id', :v, true)"),
                {"v": str(ids["a_shared"])},
            )
            results["pid_a"] = (
                await connection.execute(text("SELECT pg_backend_pid()"))
            ).scalar_one()
            results["a_rows"] = (
                await connection.execute(
                    text("SELECT count(*) FROM organization_invitations")
                )
            ).scalar_one()
            await transaction.rollback()

        async with manager.engine.connect() as connection:
            transaction = await connection.begin()
            results["pid_none"] = (
                await connection.execute(text("SELECT pg_backend_pid()"))
            ).scalar_one()
            results["none_orgs"] = (
                await connection.execute(
                    text("SELECT count(*) FROM organizations")
                )
            ).scalar_one()
            results["none_members"] = (
                await connection.execute(
                    text("SELECT count(*) FROM organization_memberships")
                )
            ).scalar_one()
            await transaction.rollback()

        async with manager.engine.connect() as connection:
            transaction = await connection.begin()
            await connection.execute(
                text("SELECT set_config('app.current_user_id', :v, true)"),
                {"v": str(ids["b"])},
            )
            await connection.execute(
                text("SELECT set_config('app.current_organization_id', :v, true)"),
                {"v": str(ids["b_shared"])},
            )
            results["b_rows"] = (
                await connection.execute(
                    text("SELECT count(*) FROM organization_invitations")
                )
            ).scalar_one()
            results["b_sees_a"] = (
                await connection.execute(
                    text(
                        "SELECT count(*) FROM organizations WHERE id = :org"
                    ),
                    {"org": ids["a_shared"]},
                )
            ).scalar_one()
            await transaction.commit()

        async with manager.engine.connect() as connection:
            transaction = await connection.begin()
            results["after_commit_orgs"] = (
                await connection.execute(
                    text("SELECT count(*) FROM organizations")
                )
            ).scalar_one()
            await transaction.rollback()

        return results

    results = client.portal.call(scenario)
    assert results["pid_a"] == results["pid_none"]
    assert results["a_rows"] == 1
    assert results["none_orgs"] == 0
    assert results["none_members"] == 0
    assert results["b_rows"] == 1
    assert results["b_sees_a"] == 0
    assert results["after_commit_orgs"] == 0


def test_cross_tenant_delete_is_blocked(client: TestClient) -> None:
    ids = _two_tenants(client)
    assert (
        client.portal.call(
            _scoped_rowcount,
            ids["a"],
            ids["a_shared"],
            "DELETE FROM organization_memberships WHERE organization_id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )
    assert (
        client.portal.call(
            _scoped_rowcount,
            ids["a"],
            ids["a_shared"],
            "DELETE FROM organization_invitations WHERE organization_id = :org",
            {"org": ids["b_shared"]},
        )
        == 0
    )
    # The other tenant's rows are untouched.
    assert (
        client.portal.call(
            _scoped_scalar,
            ids["b"],
            ids["b_shared"],
            "SELECT count(*) FROM organization_memberships WHERE organization_id = :org",
            {"org": ids["b_shared"]},
        )
        == 1
    )
