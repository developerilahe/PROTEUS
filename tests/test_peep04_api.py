"""Real authenticated disposable-DB acceptance for the archived detector."""
import os
import uuid

from fastapi.testclient import TestClient

import app as app_module
from auth.service import create_user
from tests.test_peep04_integration import bundle


def test_archived_detection_tenancy_csrf_retention_and_quota(tmp_path, monkeypatch):
    assert os.environ.get("PROTEUS_TEST_DATABASE_URL"), "verified disposable database required"
    monkeypatch.setenv("PROTEUS_DATABASE_URL", os.environ["PROTEUS_TEST_DATABASE_URL"])
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", os.environ["PROTEUS_TEST_MIGRATION_DATABASE_URL"])
    monkeypatch.setenv("PROTEUS_ENV", "development")
    monkeypatch.setenv("PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY", "1")
    monkeypatch.setenv("PROTEUS_ENABLE_EXPERIMENTAL_DETECTION", "1")
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_MODEL_DIR", str(tmp_path))
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_MODEL_SHA256", bundle(tmp_path))
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://127.0.0.1:3000")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    email = f"peep04-{uuid.uuid4().hex}@example.test"
    other_email = f"peep04-other-{uuid.uuid4().hex}@example.test"
    password = "Peep04-Controlled-Only-Password-42!"

    async def bootstrap():
        async with app_module.app.state.db.session() as db:
            await create_user(db, email=email, password=password)
            await create_user(db, email=other_email, password=password)
            await db.commit()

    endpoint = "/api/experimental/discovery/detect"
    body = {"url": "https://verify.test", "html": "<p>verify account</p>"}
    origin = {"Origin": "http://127.0.0.1:3000"}
    with TestClient(app_module.app) as client:
        assert client.post(endpoint, json=body, headers=origin).status_code == 401
        client.portal.call(bootstrap)
        other_login = client.post("/api/auth/login", json={"email": other_email, "password": password}, headers=origin)
        assert other_login.status_code == 200
        other_org = next(o for o in client.get("/api/organizations").json() if o["kind"] == "personal")
        login = client.post("/api/auth/login", json={"email": email, "password": password}, headers=origin)
        assert login.status_code == 200
        org = next(o for o in client.get("/api/organizations").json() if o["kind"] == "personal")
        headers = {**origin, "X-CSRF-Token": login.json()["csrf_token"], "X-Organization-Id": org["id"]}
        assert client.post(endpoint, json=body, headers={**headers, "X-CSRF-Token": "wrong"}).status_code == 403
        assert client.post(endpoint, json=body, headers={**headers, "Origin": "https://untrusted.test"}).status_code == 403
        assert client.post(endpoint, json=body, headers={**headers, "X-Organization-Id": other_org["id"]}).status_code == 404
        for _ in range(5):
            response = client.post(endpoint, json=body, headers=headers)
            assert response.status_code == 200, response.text
            assert response.json()["organization_id"] == org["id"]
            assert response.json()["authorization"] == "UNKNOWN"
        assert client.post(endpoint, json=body, headers=headers).status_code == 429
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_capture_screenshot_access_is_tenant_scoped(tmp_path, monkeypatch):
    from core.experimental.inspection_evidence import EvidenceStore
    monkeypatch.setenv("PROTEUS_DATABASE_URL", os.environ["PROTEUS_TEST_DATABASE_URL"])
    monkeypatch.setenv("PROTEUS_MIGRATION_DATABASE_URL", os.environ["PROTEUS_TEST_MIGRATION_DATABASE_URL"])
    monkeypatch.setenv("PROTEUS_ENV", "development")
    monkeypatch.setenv("PROTEUS_ENABLE_EXPERIMENTAL_DISCOVERY", "1")
    monkeypatch.setenv("PROTEUS_EXPERIMENTAL_INSPECTION_ROOT", str(tmp_path))
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://127.0.0.1:3000")
    email = f"capture-{uuid.uuid4().hex}@example.test"
    password = "Capture-Controlled-Fixture-42!"
    async def bootstrap():
        async with app_module.app.state.db.session() as db:
            await create_user(db, email=email, password=password)
            await db.commit()
    origin = {"Origin": "http://127.0.0.1:3000"}
    store = EvidenceStore(tmp_path/"evidence")
    with TestClient(app_module.app) as client:
        assert client.get("/api/experimental/discovery/inspections").status_code == 401
        client.portal.call(bootstrap)
        assert client.post("/api/auth/login", json={"email": email, "password": password}, headers=origin).status_code == 200
        org = next(o for o in client.get("/api/organizations").json() if o["kind"] == "personal")
        own = store.put(org["id"], {}, screenshot=b"\x89PNG\r\n\x1a\ncontrol")
        other = store.put(str(uuid.uuid4()), {}, screenshot=b"\x89PNG\r\n\x1a\nother")
        headers = {"X-Organization-Id": org["id"]}
        base = "/api/experimental/discovery/inspections/"
        response = client.get(base+own["id"]+"/screenshot", headers=headers)
        assert response.status_code == 200
        assert response.headers["content-type"] == "image/png"
        assert response.headers["cache-control"] == "no-store"
        assert client.get(base+other["id"]+"/screenshot", headers=headers).status_code == 404
        assert client.post("/api/experimental/discovery/inspection-configuration",
                           json={"enabled": True}, headers={**headers, **origin}).status_code == 403
