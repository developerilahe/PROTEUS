"""CP6.3: scan status exposes its owning organization for frontend alignment."""
from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

import app as app_module
from auth.service import create_user

ROOT = Path(__file__).resolve().parents[1]
APP_URL = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not (APP_URL and MIGRATION_URL),
    reason="set PROTEUS_TEST_DATABASE_URL and PROTEUS_TEST_MIGRATION_DATABASE_URL",
)

ORIGIN = {"Origin": "http://testserver"}
PASSWORD = "correct horse battery staple"


def _config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    return config


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("PROTEUS_ENV", "test")
    monkeypatch.setenv("PROTEUS_COOKIE_SECURE", "false")
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://testserver")
    monkeypatch.setenv("PROTEUS_PUBLIC_BASE_URL", "http://testserver")
    monkeypatch.setenv("PROTEUS_DATABASE_URL", APP_URL)
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", MIGRATION_URL)
    command.upgrade(_config(), "head")
    with TestClient(app_module.app) as test_client:
        yield test_client


def test_scan_status_reports_owning_organization(client):
    email = f"cp63-ctx-{uuid.uuid4()}@example.com"

    async def create() -> None:
        async with app_module.app.state.db.session() as db:
            await create_user(db, email=email, password=PASSWORD)
            await db.commit()

    client.portal.call(create)
    login = client.post(
        "/api/auth/login", json={"email": email, "password": PASSWORD}, headers=ORIGIN
    )
    assert login.status_code == 200, login.text
    csrf = login.json()["csrf_token"]
    headers = {**ORIGIN, "X-CSRF-Token": csrf}
    orgs = client.get("/api/organizations", headers=ORIGIN).json()
    org_id = next(org["id"] for org in orgs if org["kind"] == "personal")

    started = client.post(
        "/api/scan", json={"brand": "example.com"}, headers={**headers, "X-Organization-Id": org_id}
    )
    assert started.status_code == 200, started.text
    scan_id = started.json()["scan_id"]

    status = client.get(f"/api/scan/{scan_id}/status", headers={**headers, "X-Organization-Id": org_id})
    assert status.status_code == 200, status.text
    assert status.json()["organization_id"] == org_id
