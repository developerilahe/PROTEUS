"""CP6.2 preferences API: authentication, validation, isolation, compatibility."""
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


def _alembic_config() -> Config:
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
    command.upgrade(_alembic_config(), "head")
    with TestClient(app_module.app) as test_client:
        yield test_client


def _make_user(client: TestClient, email: str) -> None:
    async def create() -> None:
        async with app_module.app.state.db.session() as db:
            await create_user(db, email=email, password=PASSWORD)
            await db.commit()

    client.portal.call(create)


def _login(client: TestClient, email: str) -> str:
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": PASSWORD},
        headers=ORIGIN,
    )
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def _auth_headers(csrf: str) -> dict[str, str]:
    return {**ORIGIN, "X-CSRF-Token": csrf}


def test_authenticated_preferences_round_trip(client):
    email = f"cp62-round-{uuid.uuid4()}@example.com"
    _make_user(client, email)
    csrf = _login(client, email)

    initial = client.get("/api/preferences", headers=ORIGIN)
    assert initial.status_code == 200, initial.text
    assert initial.json()["storage_available"] is True
    assert initial.json()["preferences"]["preferred_view"] == "view-triage"

    payload = {
        "preferred_view": "view-osint",
        "preferred_filter": "ELEVATED",
        "launch_brand": "example.com",
        "launch_pass": 2,
        "launch_online": True,
        "launch_inspect": False,
    }
    saved = client.put("/api/preferences", json=payload, headers=_auth_headers(csrf))
    assert saved.status_code == 200, saved.text
    assert saved.json()["preferences"]["preferred_view"] == "view-osint"
    assert saved.json()["version"] == 1

    again = client.get("/api/preferences", headers=ORIGIN)
    assert again.json()["preferences"] == saved.json()["preferences"]


def test_preferences_validation_and_csrf(client):
    email = f"cp62-invalid-{uuid.uuid4()}@example.com"
    _make_user(client, email)
    csrf = _login(client, email)

    bad = client.put(
        "/api/preferences",
        json={"preferred_view": "map", "preferred_filter": "HIGH"},
        headers=_auth_headers(csrf),
    )
    assert bad.status_code == 422

    no_csrf = client.put(
        "/api/preferences",
        json={"preferred_view": "view-triage"},
        headers=ORIGIN,
    )
    assert no_csrf.status_code == 403

    with TestClient(app_module.app) as anonymous:
        assert anonymous.get("/api/preferences", headers=ORIGIN).status_code == 401


def test_preferences_are_user_scoped(client):
    first_email = f"cp62-first-{uuid.uuid4()}@example.com"
    second_email = f"cp62-second-{uuid.uuid4()}@example.com"
    _make_user(client, first_email)
    _make_user(client, second_email)
    first_csrf = _login(client, first_email)
    client.put(
        "/api/preferences",
        json={"preferred_view": "view-history", "preferred_filter": "DRIFT"},
        headers=_auth_headers(first_csrf),
    )

    # Reuse one TestClient: nested lifespans would replace app.state.db.
    logout = client.post(
        "/api/auth/logout", headers=_auth_headers(first_csrf)
    )
    assert logout.status_code in (200, 204)
    second_csrf = _login(client, second_email)
    other = client.get("/api/preferences", headers=ORIGIN)
    assert other.json()["preferences"]["preferred_view"] == "view-triage"
    client.put(
        "/api/preferences",
        json={"preferred_view": "view-url-risk"},
        headers=_auth_headers(second_csrf),
    )

    client.post("/api/auth/logout", headers=_auth_headers(second_csrf))
    _login(client, first_email)
    first = client.get("/api/preferences", headers=ORIGIN)
    assert first.json()["preferences"]["preferred_view"] == "view-history"


def test_missing_preferences_table_fails_closed(client, monkeypatch):
    import persistence.preferences_routes as routes

    email = f"cp62-missing-{uuid.uuid4()}@example.com"
    _make_user(client, email)
    csrf = _login(client, email)

    async def missing(db, *, user_id, preferences=None):
        raise RuntimeError('relation "user_preferences" does not exist')

    monkeypatch.setattr(routes.preferences, "get_preferences", missing)
    monkeypatch.setattr(routes.preferences, "save_preferences", missing)

    read = client.get("/api/preferences", headers=ORIGIN)
    assert read.status_code == 200
    assert read.json()["storage_available"] is False
    write = client.put(
        "/api/preferences",
        json={"preferred_view": "view-osint"},
        headers=_auth_headers(csrf),
    )
    assert write.status_code == 503
