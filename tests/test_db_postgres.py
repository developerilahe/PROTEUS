"""PostgreSQL-specific CP1 tests.

Requires a real PostgreSQL instance and two URLs:
- PROTEUS_TEST_MIGRATION_DATABASE_URL (owner role)
- PROTEUS_TEST_DATABASE_URL (application role)

Tests skip when the URLs are absent. They never use a developer's personal
database or production credentials.
"""
from __future__ import annotations

import asyncio
import os
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import make_url, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from db.config import DatabaseSettings
from db.engine import DatabaseManager, DatabaseUnavailableError

ROOT = Path(__file__).resolve().parents[1]
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not (MIGRATION_URL and APP_URL),
    reason="set PROTEUS_TEST_MIGRATION_DATABASE_URL and PROTEUS_TEST_DATABASE_URL",
)


def _run(coro):
    return asyncio.run(coro)


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


@pytest.fixture(autouse=True)
def migrated(monkeypatch):
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    command.upgrade(_alembic_config(), "head")
    yield


def test_migrations_upgrade_and_downgrade(monkeypatch) -> None:
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    config = _alembic_config()

    async def function_exists() -> bool:
        engine = create_async_engine(MIGRATION_URL)
        try:
            async with engine.connect() as connection:
                value = (
                    await connection.execute(
                        text(
                            "SELECT EXISTS (SELECT 1 FROM pg_proc "
                            "WHERE proname = 'current_organization_id')"
                        )
                    )
                ).scalar_one()
                return bool(value)
        finally:
            await engine.dispose()

    assert _run(function_exists()) is True
    with pytest.raises(RuntimeError, match="AR-001|security|tenant-isolation"):
        command.downgrade(config, "base")
    # 0007 downgrade is deliberately blocked to prevent restoring the vulnerable
    # cross-organization SELECT policy. Complete downgrade evidence is verified by
    # stamping past the security gate and continuing on the disposable database.
    command.downgrade(config, "0007_cp52_ledger_rls_isolation")
    command.stamp(config, "0006_ai_usage_quotas_rate_limits")
    command.downgrade(config, "base")
    assert _run(function_exists()) is False
    command.upgrade(config, "head")
    assert _run(function_exists()) is True


def test_async_session_roundtrip_and_disposal() -> None:
    async def scenario() -> None:
        manager = DatabaseManager(DatabaseSettings.from_url(APP_URL))
        await manager.startup()
        assert manager.available is True
        assert manager.engine is not None
        async with manager.session() as session:
            assert (
                await session.execute(text("SELECT 1"))
            ).scalar_one() == 1
        await manager.shutdown()
        assert manager.engine is None
        assert manager.available is False
        with pytest.raises(DatabaseUnavailableError):
            async with manager.session():
                pass

    _run(scenario())


def test_engine_reports_unavailable_without_crashing() -> None:
    async def scenario() -> None:
        settings = DatabaseSettings.from_url(
            "postgresql+asyncpg://proteus_app:not-used@127.0.0.1:59999/proteus",
            connect_timeout=1.0,
        )
        manager = DatabaseManager(settings)
        await manager.startup()
        assert manager.available is False
        with pytest.raises(DatabaseUnavailableError):
            async with manager.session():
                pass
        await manager.shutdown()

    _run(scenario())


def test_application_role_cannot_create_tables_but_has_dml() -> None:
    app_role = make_url(APP_URL).username
    owner_role = make_url(MIGRATION_URL).username
    assert app_role and owner_role and app_role != owner_role

    async def scenario() -> None:
        app_engine = create_async_engine(APP_URL)
        owner_engine = create_async_engine(MIGRATION_URL)
        try:
            async with app_engine.connect() as connection:
                current = (
                    await connection.execute(text("SELECT current_user"))
                ).scalar_one()
                assert current == app_role
                with pytest.raises(DBAPIError):
                    await connection.execute(
                        text("CREATE TABLE public.cp1_privilege_probe (id int)")
                    )
                await connection.rollback()

            async with owner_engine.begin() as connection:
                await connection.execute(
                    text("DROP TABLE IF EXISTS public.cp1_privilege_probe")
                )
                await connection.execute(
                    text("CREATE TABLE public.cp1_privilege_probe (id int)")
                )

            async with app_engine.connect() as connection:
                privileges = (
                    await connection.execute(
                        text(
                            "SELECT has_table_privilege(current_user, "
                            "'public.cp1_privilege_probe', 'SELECT'), "
                            "has_table_privilege(current_user, "
                            "'public.cp1_privilege_probe', 'INSERT')"
                        )
                    )
                ).one()
                assert privileges[0] is True
                assert privileges[1] is True
                owner = (
                    await connection.execute(
                        text(
                            "SELECT pg_get_userbyid(relowner) FROM pg_class "
                            "WHERE oid = 'public.cp1_privilege_probe'::regclass"
                        )
                    )
                ).scalar_one()
                assert owner != app_role
        finally:
            async with owner_engine.begin() as connection:
                await connection.execute(
                    text("DROP TABLE IF EXISTS public.cp1_privilege_probe")
                )
            await app_engine.dispose()
            await owner_engine.dispose()

    _run(scenario())


def test_tenant_context_function_and_forced_rls_probe() -> None:
    org_one = uuid.uuid4()
    org_two = uuid.uuid4()

    async def scenario() -> None:
        app_engine = create_async_engine(APP_URL)
        owner_engine = create_async_engine(MIGRATION_URL)
        try:
            async with app_engine.begin() as connection:
                current = (
                    await connection.execute(
                        text("SELECT public.current_organization_id()")
                    )
                ).scalar_one()
                assert current is None
                await connection.execute(
                    text(
                        "SELECT set_config('app.current_organization_id', :org, true)"
                    ),
                    {"org": str(org_one)},
                )
                configured = (
                    await connection.execute(
                        text("SELECT public.current_organization_id()")
                    )
                ).scalar_one()
                assert str(configured) == str(org_one)

            async with owner_engine.begin() as connection:
                await connection.execute(
                    text("DROP TABLE IF EXISTS public.cp1_rls_probe")
                )
                await connection.execute(
                    text(
                        "CREATE TABLE public.cp1_rls_probe ("
                        "id int PRIMARY KEY, organization_id uuid NOT NULL)"
                    )
                )
                await connection.execute(
                    text("ALTER TABLE public.cp1_rls_probe ENABLE ROW LEVEL SECURITY")
                )
                await connection.execute(
                    text("ALTER TABLE public.cp1_rls_probe FORCE ROW LEVEL SECURITY")
                )
                await connection.execute(
                    text(
                        "CREATE POLICY cp1_probe_policy ON public.cp1_rls_probe "
                        "USING (organization_id = public.current_organization_id()) "
                        "WITH CHECK (organization_id = public.current_organization_id())"
                    )
                )
                await connection.execute(
                    text(
                        "GRANT SELECT, INSERT, UPDATE, DELETE "
                        "ON public.cp1_rls_probe TO " + make_url(APP_URL).username
                    )
                )

            async with app_engine.begin() as connection:
                await connection.execute(
                    text(
                        "SELECT set_config('app.current_organization_id', :org, true)"
                    ),
                    {"org": str(org_one)},
                )
                await connection.execute(
                    text(
                        "INSERT INTO public.cp1_rls_probe (id, organization_id) "
                        "VALUES (1, :org)"
                    ),
                    {"org": org_one},
                )
            async with app_engine.begin() as connection:
                await connection.execute(
                    text(
                        "SELECT set_config('app.current_organization_id', :org, true)"
                    ),
                    {"org": str(org_two)},
                )
                await connection.execute(
                    text(
                        "INSERT INTO public.cp1_rls_probe (id, organization_id) "
                        "VALUES (2, :org)"
                    ),
                    {"org": org_two},
                )

            async with app_engine.begin() as connection:
                await connection.execute(
                    text(
                        "SELECT set_config('app.current_organization_id', :org, true)"
                    ),
                    {"org": str(org_one)},
                )
                count_org_one = (
                    await connection.execute(
                        text("SELECT count(*) FROM public.cp1_rls_probe")
                    )
                ).scalar_one()
            async with app_engine.begin() as connection:
                await connection.execute(
                    text(
                        "SELECT set_config('app.current_organization_id', :org, true)"
                    ),
                    {"org": str(org_two)},
                )
                count_org_two = (
                    await connection.execute(
                        text("SELECT count(*) FROM public.cp1_rls_probe")
                    )
                ).scalar_one()
            async with app_engine.begin() as connection:
                count_without_context = (
                    await connection.execute(
                        text("SELECT count(*) FROM public.cp1_rls_probe")
                    )
                ).scalar_one()
            async with owner_engine.begin() as connection:
                count_owner_without_context = (
                    await connection.execute(
                        text("SELECT count(*) FROM public.cp1_rls_probe")
                    )
                ).scalar_one()

            assert count_org_one == 1
            assert count_org_two == 1
            assert count_without_context == 0
            assert count_owner_without_context == 0
        finally:
            async with owner_engine.begin() as connection:
                await connection.execute(
                    text("DROP TABLE IF EXISTS public.cp1_rls_probe")
                )
            await app_engine.dispose()
            await owner_engine.dispose()

    _run(scenario())
