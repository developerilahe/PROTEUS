"""Read-only staging readiness checks. Prints no URLs, tokens or secrets.

Usage:
  python scripts/verify_staging.py --base-url https://backend.example.com
  python scripts/verify_staging.py --base-url ... --database-url "$DATABASE_URL"
  python scripts/verify_staging.py --browser-gate   # run inside the backend image
"""
from __future__ import annotations

import argparse
import asyncio
import ssl
import urllib.error
import urllib.request

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine


def check_http(base: str) -> int:
    endpoints = (
        ("/health/live", 200),
        ("/health/ready", 200),
        ("/api/auth/me", 401),
        ("/api/preferences", 401),
    )
    failures = []
    for path, expected in endpoints:
        try:
            with urllib.request.urlopen(base.rstrip("/") + path, timeout=10) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        except Exception as exc:  # noqa: BLE001 - report sanitized status only
            print(f"HTTP {path}: unreachable ({type(exc).__name__})")
            failures.append(path)
            continue
        print(f"HTTP {path}: {status} (expected {expected})")
        if status != expected:
            failures.append(path)
    return 0 if not failures else 2


async def check_database(raw_url: str) -> int:
    url = make_url(raw_url)
    if url.drivername == "postgresql":
        url = url.set(drivername="postgresql+asyncpg")
    query = dict(url.query)
    for key in ("channel_binding", "gssencmode", "ssl", "sslmode"):
        query.pop(key, None)
    url = url.set(query=query)
    engine = create_async_engine(
        url.render_as_string(hide_password=False),
        connect_args={"timeout": 10, "ssl": ssl.create_default_context()},
    )
    try:
        async with engine.connect() as conn:
            role, superuser, bypassrls = (
                await conn.execute(text(
                    "select current_user, rolsuper, rolbypassrls "
                    "from pg_roles where rolname = current_user"
                ))
            ).one()
            revision = (await conn.execute(text(
                "select version_num from alembic_version limit 1"
            ))).scalar()
            rls = (await conn.execute(text(
                "select relname, relrowsecurity, relforcerowsecurity "
                "from pg_class where relname in "
                "('user_preferences', 'organization_domains', "
                "'domain_verification_challenges', 'ownership_evidence', "
                "'domain_verification_audit') order by relname"
            ))).all()
        print(f"DB role={role} superuser={superuser} bypassrls={bypassrls}")
        print(f"DB revision={revision}")
        for name, row_security, force_security in rls:
            print(f"DB {name} rls={row_security}/{force_security}")
        required = {
            "user_preferences", "organization_domains",
            "domain_verification_challenges", "ownership_evidence",
            "domain_verification_audit",
        }
        if (superuser or bypassrls or revision != "0011_domain_ownership"
                or {row[0] for row in rls} != required
                or any(not row[1] or not row[2] for row in rls)):
            return 2
    finally:
        await engine.dispose()
    return 0


def check_browser_gate() -> int:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(chromium_sandbox=True, headless=True)
        try:
            page = browser.new_page()
            page.goto("about:blank")
            print("Browser sandbox launch: PASS")
        finally:
            browser.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="")
    parser.add_argument("--database-url", default="")
    parser.add_argument("--browser-gate", action="store_true")
    args = parser.parse_args()
    result = 0
    if args.base_url:
        result |= check_http(args.base_url)
    if args.database_url:
        result |= asyncio.run(check_database(args.database_url))
    if args.browser_gate:
        try:
            result |= check_browser_gate()
        except Exception as exc:  # noqa: BLE001 - provider sandbox gate result only
            print(f"Browser sandbox launch: FAIL ({type(exc).__name__})")
            result |= 2
    if not (args.base_url or args.database_url or args.browser_gate):
        parser.error("provide --base-url, --database-url or --browser-gate")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
