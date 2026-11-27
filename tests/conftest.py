"""Shared test setup for legacy scan API modules (CP4 auth/persistence).

The pre-CP4 scan tests were written against a public in-memory API. CP4 requires
authentication and organization context, and persists scans in PostgreSQL. For
those legacy modules this fixture provides one authenticated, organization-scoped
TestClient and injects default headers, preserving the original request shapes.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi import testclient as fastapi_testclient
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

os.environ.setdefault("PROTEUS_RATE_LIMIT_SECRET", "test-rate-limit-secret")
os.environ.setdefault(
    "PROTEUS_DOMAIN_VERIFICATION_KEY", "phase-b-test-key-not-for-production"
)

# Fail closed before app.py can load a developer's application .env.
from db_safety import static_preflight, verify_test_database

static_preflight()

import app as app_module
from auth.service import create_user

# Re-check after load_dotenv: an application .env may have injected URLs.
static_preflight()
VALIDATION_MODE = verify_test_database()
class AllowAllRateLimiter:
    """Test-only async limiter stub matching the CP5.5 interface."""

    def __init__(self, limit: int = 10_000, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window_seconds = window_seconds

    async def allow(self, db, key: str) -> bool:
        return True

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()


@pytest.fixture(scope="session", autouse=True)
def _neon_test_isolation_guard():
    """Fail before any fixture writes unless the test target is an authorized Neon CI branch.

    Enabled explicitly with PROTEUS_REQUIRE_NEON_TEST_DB=1. Local disposable
    databases used for development diagnostics do not set this flag.
    """
    flag = os.environ.get("PROTEUS_REQUIRE_NEON_TEST_DB", "").strip().lower()
    if flag not in {"1", "true", "yes", "on"}:
        # A developer with shared Neon configured must never point test URLs at
        # that database by accident. CI uses a disposable local endpoint and is
        # unaffected by this check.
        unsafe = []
        for name in (
            "PROTEUS_TEST_DATABASE_URL",
            "PROTEUS_TEST_MIGRATION_DATABASE_URL",
            "PROTEUS_TEST_MAINT_DATABASE_URL",
            "PROTEUS_TEST_OPERATOR_DATABASE_URL",
            "PROTEUS_TEST_SUPERUSER_DATABASE_URL",
        ):
            raw = os.environ.get(name, "").strip()
            if raw and (make_url(raw).host or "").lower().endswith(".neon.tech"):
                unsafe.append(name)
        if unsafe:
            pytest.exit(
                "Refusing to run tests against Neon test URLs without "
                "PROTEUS_REQUIRE_NEON_TEST_DB=1 and a verified isolated branch: "
                + ", ".join(unsafe),
                returncode=2,
            )
        return

    expected_host = os.environ.get("PROTEUS_TEST_NEON_HOST", "").strip().lower()
    branch_id = os.environ.get("PROTEUS_TEST_NEON_BRANCH_ID", "").strip()
    branch_name = os.environ.get("PROTEUS_TEST_NEON_BRANCH_NAME", "").strip()
    protected = {
        item.strip().lower()
        for item in os.environ.get(
            "PROTEUS_NEON_PROTECTED_BRANCHES", "main,production,staging,development,dev"
        ).split(",")
        if item.strip()
    }
    problems = []
    if not branch_id:
        problems.append("missing PROTEUS_TEST_NEON_BRANCH_ID")
    if not branch_name:
        problems.append("missing PROTEUS_TEST_NEON_BRANCH_NAME")
    elif branch_name.lower() in protected or not branch_name.lower().startswith("ci-"):
        problems.append("test branch is not an ephemeral ci-* branch")

    checked = (
        ("PROTEUS_TEST_DATABASE_URL", APP_URL),
        ("PROTEUS_TEST_MIGRATION_DATABASE_URL", MIGRATION_URL),
        ("PROTEUS_TEST_MAINT_DATABASE_URL", os.environ.get("PROTEUS_TEST_MAINT_DATABASE_URL", "")),
        ("PROTEUS_TEST_OPERATOR_DATABASE_URL", os.environ.get("PROTEUS_TEST_OPERATOR_DATABASE_URL", "")),
        ("PROTEUS_TEST_SUPERUSER_DATABASE_URL", os.environ.get("PROTEUS_TEST_SUPERUSER_DATABASE_URL", "")),
    )
    for name, raw in checked:
        if not raw.strip():
            problems.append(f"{name} is not set")
            continue
        url = make_url(raw.strip())
        host = (url.host or "").lower()
        if not host.endswith(".neon.tech"):
            problems.append(f"{name} is not a Neon endpoint")
        elif expected_host and host != expected_host:
            problems.append(f"{name} host does not match PROTEUS_TEST_NEON_HOST")
        mode = str(url.query.get("sslmode") or url.query.get("ssl") or "").lower()
        if mode not in {"require", "verify-ca", "verify-full"}:
            problems.append(f"{name} does not require TLS")

    if problems:
        pytest.exit("Neon test isolation guard failed: " + "; ".join(problems), returncode=2)


LEGACY_SCAN_MODULES = {
    "test_api",
    "test_inspection_pipeline",
    "test_screenshot_api",
    "test_stage4_remediation",
    "test_url_risk_api",
}

EMAIL = "legacy-scan@example.com"
PASSWORD = "correct horse battery staple"
ORIGIN = "http://127.0.0.1:3000"


def _alembic_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


async def _owner_execute(sql: str) -> None:
    engine = create_async_engine(MIGRATION_URL)
    try:
        async with engine.begin() as connection:
            await connection.execute(text(sql))
    finally:
        await engine.dispose()


async def _bootstrap_user(manager) -> str:
    async with manager.session() as db:
        user = await create_user(db, email=EMAIL, password=PASSWORD)
        await db.commit()
        return str(user.id)


@pytest.fixture(scope="module", autouse=True)
def _legacy_scan_tenant(request):
    module_name = request.module.__name__.rsplit(".", 1)[-1]
    if module_name not in LEGACY_SCAN_MODULES:
        yield
        return
    if not (APP_URL and MIGRATION_URL):
        pytest.skip("legacy scan tests require PostgreSQL test URLs")

    previous_db_url = os.environ.get("PROTEUS_DATABASE_URL")
    previous_migration_url = os.environ.get("PROTEUS_MIGRATION_DATABASE_URL")
    previous_mailer = os.environ.get("PROTEUS_MAILER")
    previous_sslmode = os.environ.get("PROTEUS_DB_SSLMODE")
    os.environ["PROTEUS_DATABASE_URL"] = APP_URL
    os.environ["PROTEUS_MIGRATION_DATABASE_URL"] = MIGRATION_URL
    os.environ.setdefault("PROTEUS_MAILER", "unconfigured")
    # Local disposable PG containers run with ssl=off; .env may set verify-full for Neon.
    os.environ["PROTEUS_DB_SSLMODE"] = os.environ.get("PROTEUS_TEST_DB_SSLMODE", "disable")
    command.upgrade(_alembic_config(), "head")
    app_module.SCAN_CREATE_LIMITER = AllowAllRateLimiter(100_000, 3600)
    app_module.URL_RISK_LIMITER = AllowAllRateLimiter(100_000, 60)
    asyncio.run(
        _owner_execute(
            "TRUNCATE url_inspections, scan_summaries, scan_clusters, "
            "scan_findings, scans, organization_invitations, "
            "organization_memberships, organizations, password_reset_tokens, "
            "invitations, user_sessions, users CASCADE"
        )
    )

    shared = TestClient(app_module.app, raise_server_exceptions=False)
    shared.__enter__()
    try:
        manager = app_module.app.state.db
        user_id = shared.portal.call(_bootstrap_user, manager)
        login = shared.post(
            "/api/auth/login",
            json={"email": EMAIL, "password": PASSWORD},
            headers={"Origin": ORIGIN},
        )
        assert login.status_code == 200, login.text
        csrf = login.json()["csrf_token"]
        organizations = shared.get("/api/organizations").json()
        organization = next(o for o in organizations if o["kind"] == "personal")
        shared.headers.update(
            {
                "Origin": ORIGIN,
                "X-CSRF-Token": csrf,
                "X-Organization-Id": organization["id"],
            }
        )
        app_module.app.state.cp4_shared_client = shared
        app_module.app.state.cp4_identity = (user_id, organization["id"])

        original = request.module.TestClient
        original_global = fastapi_testclient.TestClient
        request.module.TestClient = lambda *args, **kwargs: shared
        fastapi_testclient.TestClient = lambda *args, **kwargs: shared
        if hasattr(request.module, "client"):
            request.module.client = shared
        yield
        request.module.TestClient = original
        fastapi_testclient.TestClient = original_global
    finally:
        shared.__exit__(None, None, None)
        for name, value in (
            ("PROTEUS_DATABASE_URL", previous_db_url),
            ("PROTEUS_MIGRATION_DATABASE_URL", previous_migration_url),
            ("PROTEUS_MAILER", previous_mailer),
            ("PROTEUS_DB_SSLMODE", previous_sslmode),
        ):
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
