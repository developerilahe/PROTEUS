"""Read-only preflight for the shared Neon development database.

Usage:
    python scripts/check_neon.py

Prints configuration/connection metadata only. Never prints passwords or full
connection strings, and never writes to the database.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from db.config import DatabaseConfigurationError, DatabaseSettings  # noqa: E402


async def _inspect(settings: DatabaseSettings) -> int:
    engine = create_async_engine(
        settings.url,
        pool_pre_ping=True,
        connect_args=settings.sqlalchemy_connect_args(),
    )
    try:
        async with engine.connect() as connection:
            version = (await connection.execute(text("select version()"))).scalar_one()
            role, superuser, bypassrls = (
                await connection.execute(text(
                    "select current_user, rolsuper, rolbypassrls "
                    "from pg_roles where rolname = current_user"
                ))
            ).one()
            revision = (await connection.execute(
                text("select version_num from alembic_version limit 1")
            )).scalar()
            tables = (await connection.execute(text(
                "select count(*) from information_schema.tables "
                "where table_schema = 'public'"
            ))).scalar_one()
    finally:
        await engine.dispose()

    print(f"endpoint={settings.masked_url}")
    print(f"server={str(version).split(',')[0]}")
    print(f"role={role} superuser={superuser} bypassrls={bypassrls}")
    print(f"tls={settings.sslmode}")
    print(f"alembic_revision={revision}")
    print(f"public_tables={tables}")
    if superuser or bypassrls:
        print("ERROR: runtime role is privileged; use the restricted proteus_app role")
        return 2
    return 0


def main() -> int:
    try:
        settings = DatabaseSettings.from_env(required=True)
    except DatabaseConfigurationError as exc:
        print(f"DATABASE_URL configuration error: {exc}")
        print("Set DATABASE_URL to the shared Neon development URL before starting FastAPI.")
        return 2
    if not (settings.url.split("@")[-1].split("/")[0].lower().endswith(".neon.tech")):
        print("ERROR: DATABASE_URL does not target Neon; no local fallback is supported")
        return 2
    if settings.sslmode not in {"require", "verify-ca", "verify-full"}:
        print("ERROR: Neon connections require TLS (PROTEUS_DB_SSLMODE=verify-full)")
        return 2
    return asyncio.run(_inspect(settings))


if __name__ == "__main__":
    raise SystemExit(main())
