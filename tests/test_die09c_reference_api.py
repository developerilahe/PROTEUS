"""DIE-09C: authenticated reference API and durable screenshot identity.

Mode A exercises the real FastAPI routes (via TestClient) and real service
functions with a controlled, duck-typed DurableEvidenceStore: no live network,
no Neon, no filesystem path in any response. A verified disposable database is
required only for the optional Mode B test, which skips cleanly otherwise.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from io import BytesIO
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from PIL import Image

import app as app_module
import persistence.service as service
from auth.deps import AuthContext, get_auth_settings, get_current_session
from auth.tokens import hash_token
from core.artifacts.storage import artifact_id_for
from core.schemas import ScreenshotRefSchema
from core.temporal.engine import ChangeEngine
from persistence.deps import get_header_tenant_context, get_scan_context
from tenancy.context import TenantContext

ORG_A = "11111111-1111-1111-1111-111111111111"
ORG_B = "22222222-2222-2222-2222-222222222222"
VIEWER_ORG = "33333333-3333-3333-3333-333333333333"
ORIGIN = "http://127.0.0.1:3000"
CSRF = "die09c-csrf-token"
PASSWORD = "correct horse battery staple"


def run(coro):
    return asyncio.run(coro)


def png_bytes() -> bytes:
    image = Image.new("RGB", (16, 16))
    pixels = image.load()
    for x in range(16):
        for y in range(16):
            pixels[x, y] = (x * 16, y * 16, (x + y) * 8)
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


class ControlledStore:
    """Tenant-scoped store with deterministic artifact identity, no I/O."""

    def __init__(self):
        self.observations: dict[tuple[str, str], list[dict]] = {}
        self.artifacts: dict[tuple[str, str], dict] = {}
        self.profiles: dict[tuple[str, str, str], dict] = {}
        self.versions: list[dict] = []

    async def put_reference_profile(self, *, tenant_id, brand, source, permission,
                                    created_by=None, asset_metadata=None,
                                    restrictions=None, status="ACTIVE",
                                    profile_id=None, **kwargs):
        key = (str(tenant_id), str(brand), str(source))
        if key not in self.profiles:
            self.profiles[key] = {
                "profile_id": str(profile_id or uuid.uuid4()),
                "organization_id": str(tenant_id), "tenant_id": str(tenant_id),
                "brand": str(brand), "source": str(source),
                "permission": str(permission), "created_by": created_by,
                "asset_metadata": asset_metadata or {},
                "restrictions": restrictions or [], "status": str(status),
                "created_at": "2026-11-30T00:00:00+00:00",
            }
        return self.profiles[key]["profile_id"]

    async def put_reference_version(self, *, tenant_id, profile_id, source,
                                    permission, asset_metadata=None,
                                    artifact_refs=None, version=None,
                                    created_by=None, brand=None, **kwargs):
        number = int(version or 1)
        existing = next((row for row in self.versions
                         if row["organization_id"] == str(tenant_id)
                         and row["profile_id"] == str(profile_id)
                         and int(row["version"]) == number), None)
        if existing is not None:
            return existing["version_id"]
        row = {
            "version_id": str(uuid.uuid4()), "profile_id": str(profile_id),
            "organization_id": str(tenant_id), "tenant_id": str(tenant_id),
            "brand": str(brand or ""), "version": number, "status": "IMMUTABLE",
            "source": str(source), "permission": str(permission),
            "created_by": created_by, "asset_metadata": asset_metadata or {},
            "artifact_refs": [str(value) for value in artifact_refs or []],
            "content_fingerprint": str(
                (asset_metadata or {}).get("content_fingerprint") or ""
            ),
            "restrictions": kwargs.get("restrictions") or [],
            "created_at": "2026-11-30T00:00:00+00:00",
        }
        self.versions.append(row)
        return row["version_id"]

    async def get_reference_version(self, *, tenant_id, version_id, **kwargs):
        return next((dict(row) for row in self.versions
                     if row["organization_id"] == str(tenant_id)
                     and row["version_id"] == str(version_id)), None)

    async def list_reference_versions(self, *, tenant_id, profile_id=None,
                                      reference_id=None, brand=None,
                                      limit=100, **kwargs):
        rows = [dict(row) for row in self.versions
                if row["organization_id"] == str(tenant_id)]
        wanted = str(profile_id or reference_id or "")
        if wanted:
            rows = [row for row in rows if row["profile_id"] == wanted]
        if brand:
            rows = [row for row in rows if row["brand"] == str(brand)]
        return rows[:limit]

    async def put_artifact(self, *, tenant_id, data, media_type="application/octet-stream",
                           purpose="evidence", provenance=None, restrictions=None, **kwargs):
        digest = hashlib.sha256(bytes(data)).hexdigest()
        identifier = str(artifact_id_for(tenant_id, digest))
        key = (str(tenant_id), identifier)
        if key not in self.artifacts:
            self.artifacts[key] = {
                "artifact_id": identifier, "organization_id": str(tenant_id),
                "tenant_id": str(tenant_id), "sha256": digest,
                "content_fingerprint": digest, "content_type": str(media_type),
                "media_type": str(media_type), "byte_length": len(data),
                "purpose": str(purpose), "data": bytes(data),
                "provenance": provenance or {}, "restrictions": restrictions or [],
                "data_use_restrictions": restrictions or [],
            }
        return {"artifact_id": identifier, "sha256": digest}

    async def get_artifact(self, *, tenant_id, artifact_id, **kwargs):
        row = self.artifacts.get((str(tenant_id), str(artifact_id)))
        return dict(row) if row else None

    async def put_observation(self, *, tenant_id, investigation_id, canonical_entity,
                              source, source_record_id, content_fingerprint,
                              source_observed_at, payload=None, reference_version=None,
                              **kwargs):
        identity = (str(tenant_id), str(investigation_id), str(source),
                    str(source_record_id), str(content_fingerprint),
                    str(source_observed_at))
        for rows in self.observations.values():
            existing = next((row for row in rows if row["identity"] == identity), None)
            if existing is not None:
                return existing["id"]
        row = {
            "id": f"obs-{sum(len(v) for v in self.observations.values()) + 1}",
            "identity": identity, "organization_id": str(tenant_id),
            "tenant_id": str(tenant_id), "investigation_id": str(investigation_id),
            "canonical_entity": canonical_entity, "source": source,
            "source_record_id": source_record_id,
            "content_fingerprint": content_fingerprint,
            "source_observed_at": source_observed_at,
            "reference_version": reference_version,
            "observation_type": kwargs.get("observation_type", "unknown"),
            "payload": payload or {}, "provenance": kwargs.get("provenance") or {},
            "restrictions": kwargs.get("restrictions") or [],
            "lifecycle_status": "ACTIVE",
        }
        self.observations.setdefault((str(tenant_id), canonical_entity), []).append(row)
        return row["id"]

    async def list_history(self, *, tenant_id, entity_key, limit=100, **kwargs):
        return self.observations.get((str(tenant_id), entity_key), [])[:limit]

    async def retention_apply(self, *, tenant_id, **kwargs):
        return {"removed": 0}


@pytest.fixture
def api(monkeypatch):
    """Real routes with controlled auth/tenant/store; no database required."""
    store = ControlledStore()
    manager = SimpleNamespace(_die09_components=(store, None, ChangeEngine()))
    original_db = getattr(app_module.app.state, "db", None)
    settings = SimpleNamespace(
        csrf_cookie="proteus_csrf", session_cookie="proteus_session",
        allowed_origins=[ORIGIN],
    )
    auth = AuthContext(
        user=SimpleNamespace(id=uuid.uuid4()),
        session=SimpleNamespace(csrf_token_hash=hash_token(CSRF)),
        settings=settings,
    )
    holder = {"org": ORG_A}

    async def fake_session():
        return auth

    async def fake_settings():
        return settings

    async def fake_tenant(request: Request):
        organization_id = (request.headers.get("x-organization-id") or "").strip()
        if organization_id not in (ORG_A, ORG_B, VIEWER_ORG):
            raise HTTPException(404, "Organization not found")
        role = "viewer" if organization_id == VIEWER_ORG else "owner"
        return TenantContext(
            auth=auth, db=None,
            organization=SimpleNamespace(id=uuid.UUID(organization_id)),
            membership=SimpleNamespace(role=role),
        )

    async def fake_scan_context():
        return SimpleNamespace(
            scan=SimpleNamespace(id=uuid.uuid4(), status="completed",
                                 organization_id=uuid.UUID(holder["org"])),
            db=None,
        )

    overrides = {
        get_current_session: fake_session,
        get_auth_settings: fake_settings,
        get_header_tenant_context: fake_tenant,
        get_scan_context: fake_scan_context,
    }
    app_module.app.dependency_overrides.update(overrides)
    with TestClient(app_module.app, raise_server_exceptions=False) as client:
        # Lifespan startup recreates app.state.db; inject after it has run.
        app_module.app.state.db = manager
        client.cookies.set("proteus_csrf", CSRF)
        client.headers.update({
            "Origin": ORIGIN, "X-CSRF-Token": CSRF, "X-Organization-Id": ORG_A,
        })
        yield client, store, manager, holder, auth
    app_module.app.dependency_overrides.clear()
    if original_db is None:
        del app_module.app.state.db
    else:
        app_module.app.state.db = original_db


def _headers(org: str = ORG_A, csrf: str = CSRF, origin: str = ORIGIN) -> dict[str, str]:
    return {"X-Organization-Id": org, "X-CSRF-Token": csrf, "Origin": origin}


# --- service: bounded assets, tenant isolation, immutable versions -------------

def test_asset_validation_digest_and_tenant_isolation():
    store = ControlledStore()
    manager = SimpleNamespace()
    data = png_bytes()
    first = run(service.register_reference_asset(
        manager, organization_id=uuid.UUID(ORG_A), data=data, store=store,
    ))
    assert first["available"] is True
    assert first["sha256"] == hashlib.sha256(data).hexdigest()
    assert first["asset_id"] == str(artifact_id_for(ORG_A, first["sha256"]))
    stored = run(service.get_historical_artifact(
        manager, organization_id=uuid.UUID(ORG_A),
        artifact_id=first["asset_id"], store=store,
    ))
    assert stored["available"] is True
    assert base64.b64decode(stored["content_base64"]) == data
    assert "path" not in json.dumps(stored)

    other = run(service.get_historical_artifact(
        manager, organization_id=uuid.UUID(ORG_B),
        artifact_id=first["asset_id"], store=store,
    ))
    assert other["available"] is False
    second = run(service.register_reference_asset(
        manager, organization_id=uuid.UUID(ORG_B), data=data, store=store,
    ))
    assert second["asset_id"] != first["asset_id"]

    for payload, media, error in (
        (data[:64], "image/png", service.ReferenceValidationError),
        (b"<svg onload=alert(1)>", "image/png", service.ReferenceValidationError),
        (data, "application/pdf", service.ReferenceValidationError),
        (data, "image/jpeg", service.ReferenceValidationError),
        (b"x" * (service.MAX_DURABLE_BYTES + 1), "image/png", service.PayloadTooLarge),
    ):
        with pytest.raises(error):
            run(service.register_reference_asset(
                manager, organization_id=uuid.UUID(ORG_A), data=payload,
                media_type=media, store=store,
            ))
    with pytest.raises(service.ReferencePermissionDenied):
        run(service.register_reference_asset(
            manager, organization_id=uuid.UUID(ORG_A), data=data,
            source="whoisds", store=store,
        ))
    with pytest.raises(service.ReferencePermissionDenied):
        run(service.register_reference_asset(
            manager, organization_id=uuid.UUID(ORG_A), data=data,
            permission="UNAUTHORIZED", store=store,
        ))


def test_profile_versions_are_immutable_and_exact():
    store = ControlledStore()
    manager = SimpleNamespace()
    profile = run(service.create_reference_profile(
        manager, organization_id=uuid.UUID(ORG_A), brand="Example",
        official_domains=["https://www.example.com/login"], aliases=["Example Brand"],
        store=store,
    ))
    assert profile["official_domains"] == ["example.com"]
    assert profile["aliases"] == ["example brand"]
    assert profile["available"] is True
    asset_one = run(service.register_reference_asset(
        manager, organization_id=uuid.UUID(ORG_A), data=png_bytes(), store=store,
    ))
    other_image = Image.new("RGB", (8, 8), (12, 34, 56))
    other_buffer = BytesIO()
    other_image.save(other_buffer, format="PNG")
    asset_two = run(service.register_reference_asset(
        manager, organization_id=uuid.UUID(ORG_A),
        data=other_buffer.getvalue(), store=store,
    ))
    first = run(service.create_reference_version(
        manager, organization_id=uuid.UUID(ORG_A),
        reference_id=profile["reference_id"], version="V1",
        asset_ids=[asset_one["asset_id"]], store=store,
    ))
    assert first["version"] == "V1"
    assert first["asset_hashes"][asset_one["asset_id"]] == "sha256:" + asset_one["sha256"]
    assert first["status"] == "IMMUTABLE"
    with pytest.raises(service.PersistenceConflict):
        run(service.create_reference_version(
            manager, organization_id=uuid.UUID(ORG_A),
            reference_id=profile["reference_id"], version="V1",
            asset_ids=[asset_two["asset_id"]], store=store,
        ))
    with pytest.raises(service.ReferenceValidationError):
        run(service.create_reference_version(
            manager, organization_id=uuid.UUID(ORG_A),
            reference_id=profile["reference_id"], version="V3",
            asset_ids=[asset_one["asset_id"]], store=store,
        ))
    second = run(service.create_reference_version(
        manager, organization_id=uuid.UUID(ORG_A),
        reference_id=profile["reference_id"], version="V2",
        asset_ids=[asset_two["asset_id"]], store=store,
    ))
    assert second["version"] == "V2"
    detail = run(service.get_reference_version(
        manager, organization_id=uuid.UUID(ORG_A),
        version_id=first["version_id"], store=store,
    ))
    assert detail["available"] is True
    assert detail["asset_ids"] == [asset_one["asset_id"]]
    assert "path" not in json.dumps(detail)
    assert run(service.get_reference_version(
        manager, organization_id=uuid.UUID(ORG_B),
        version_id=first["version_id"], store=store,
    ))["available"] is False
    listed = run(service.reference_profile_versions(
        manager, organization_id=uuid.UUID(ORG_A),
        reference_id=profile["reference_id"], store=store,
    ))
    assert {item["version"] for item in listed["versions"]} == {"V1", "V2"}
    current = run(service.get_reference_profile(
        manager, organization_id=uuid.UUID(ORG_A),
        reference_id=profile["reference_id"], store=store,
    ))
    assert current["version"] == "V2"
    assert run(service.get_reference_profile(
        manager, organization_id=uuid.UUID(ORG_B),
        reference_id=profile["reference_id"], store=store,
    ))["available"] is False


def test_restricted_content_denied_at_every_sink():
    store = ControlledStore()
    manager = SimpleNamespace()
    row = {
        "artifact_id": "restricted-asset", "tenant_id": ORG_A,
        "organization_id": ORG_A, "sha256": "c" * 64, "content_type": "image/png",
        "data": png_bytes(), "provenance": {"provider_id": "whoisds"},
        "data_use_restrictions": ["ATTRIBUTION_REQUIRED"],
    }
    store.artifacts[(ORG_A, "restricted-asset")] = row
    assert run(service.get_historical_artifact(
        manager, organization_id=uuid.UUID(ORG_A), artifact_id="restricted-asset",
        store=store,
    ))["available"] is False
    assert run(service.get_historical_artifact(
        manager, organization_id=uuid.UUID(ORG_A), artifact_id="restricted-asset",
        store=store, runtime_mode="commercial_production",
    ))["reason"].startswith("provider_blocked")

    restricted_version = {
        "version_id": "restricted-version", "profile_id": "profile-a",
        "organization_id": ORG_A, "tenant_id": ORG_A, "brand": "Example",
        "version": 1, "status": "IMMUTABLE", "permission": "UNAUTHORIZED",
        "asset_metadata": {"version": "V1", "asset_hashes": {}},
        "artifact_refs": [], "content_fingerprint": "a" * 64,
        "created_at": "2026-11-30T00:00:00+00:00",
    }
    store.versions.append(restricted_version)
    assert run(service.get_reference_version(
        manager, organization_id=uuid.UUID(ORG_A), version_id="restricted-version",
        store=store,
    ))["reason"] == "permission_denied"
    assert run(service.get_reference_profile(
        manager, organization_id=uuid.UUID(ORG_A), reference_id="profile-a",
        store=store,
    ))["available"] is False
    with pytest.raises(service.ReferencePermissionDenied):
        run(service.create_reference_version(
            manager, organization_id=uuid.UUID(ORG_A), reference_id="profile-a",
            version="V1", asset_ids=["restricted-asset"], store=store,
        ))
    record = {"observation_id": "obs-1", "provider_id": "whoisds",
              "collected_at": "2026-11-30T00:00:00+00:00", "evidence_type": "DNS_A"}
    from core.providers.enforcement import DownstreamOperation

    assert service.permitted_durable_context(
        [record], operation=DownstreamOperation.EXPORT, tenant_id=ORG_A,
    ) == []
    assert service.external_ai_safe_finding(record, tenant_id=ORG_A) is None


def test_visual_comparison_records_exact_version_and_history_is_immutable():
    from core.visual.config import VisualConfig
    from core.visual.reference import ReferenceProfile, ReferenceRegistry

    registry = ReferenceRegistry()
    registry.add(ReferenceProfile(
        brand="Example", tenant_id=ORG_A, version="V1",
        official_domains=["example.com"], permission="LOCAL_REGISTERED",
        asset_hashes={"dhash-1": "abcd"},
    ))
    reference = app_module._durable_reference(registry, "Example", uuid.UUID(ORG_A))
    assert reference["version"] == "V1"
    assert reference["fingerprint"] == hashlib.sha256(json.dumps({
        "brand": "Example", "reference_id": reference["reference_id"],
        "version": "V1", "asset_hashes": {"dhash-1": "abcd"},
    }, separators=(",", ":"), sort_keys=True).encode()).hexdigest()

    store = ControlledStore()
    manager = SimpleNamespace(_die09_components=(store, None, ChangeEngine()))
    record = {
        "observation_id": "obs-visual-1", "domain": "example.com",
        "evidence_type": "VISUAL_ANALYSIS", "fingerprint": "d" * 64,
        "collected_at": "2026-11-30T00:00:00+00:00",
        "comparison_kind": "visual", "comparison_fields": {"layout": "stable"},
    }
    outcome = run(service.prepare_durable_evidence(
        manager, organization_id=uuid.UUID(ORG_A), investigation_id=str(uuid.uuid4()),
        entity="example.com", records=[record], reference=reference, store=store,
    ))
    assert outcome.reference["version"] == "V1"
    assert outcome.comparison["reference"] == outcome.reference
    observations = store.observations[(ORG_A, "example.com")]
    assert observations[0]["reference_version"] == "V1"
    assert observations[0]["payload"]["normalized"]["reference"] == outcome.reference

    # A new version in the registry cannot rewrite a stored historical result.
    registry.add(ReferenceProfile(
        brand="Example", tenant_id=ORG_A, version="V2",
        official_domains=["example.com"], permission="LOCAL_REGISTERED",
        created_at="2026-12-01T00:00:00+00:00", asset_hashes={"dhash-1": "efgh"},
    ))
    assert app_module._durable_reference(registry, "Example", uuid.UUID(ORG_A))["version"] == "V2"
    assert observations[0]["reference_version"] == "V1"
    assert store.observations[(ORG_A, "example.com")][0]["payload"] == observations[0]["payload"]
    assert app_module._visual_evidence(
        "Example", VisualConfig(), registry, None, tenant_id=ORG_B
    ).reference is None


# --- real HTTP endpoints ------------------------------------------------------

def test_reference_endpoints_auth_csrf_role_and_tenant(api):
    client, store, _manager, _holder, _auth = api
    data = png_bytes()
    profile = client.post("/api/durable/references/profiles", json={
        "brand": "Example", "official_domains": ["example.com"],
        "aliases": ["ex"], "source": "local reference fixture",
        "permission": "LOCAL_REGISTERED",
    }, headers=_headers())
    assert profile.status_code == 200, profile.text
    ref_id = profile.json()["reference_id"]

    asset = client.post("/api/durable/references/assets", json={
        "content_base64": base64.b64encode(data).decode("ascii"),
        "media_type": "image/png",
    }, headers=_headers())
    assert asset.status_code == 200, asset.text
    asset_id = asset.json()["asset_id"]

    uploaded = client.post(
        "/api/durable/references/assets/upload",
        files={"file": ("reference.png", data, "image/png")},
        data={"source": "local reference fixture", "permission": "LOCAL_REGISTERED"},
        headers={"X-Organization-Id": ORG_A, "X-CSRF-Token": CSRF, "Origin": ORIGIN},
    )
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json()["asset_id"] == asset_id

    version = client.post("/api/durable/references/versions", json={
        "reference_id": ref_id, "version": "V1", "asset_ids": [asset_id],
    }, headers=_headers())
    assert version.status_code == 200, version.text
    version_id = version.json()["version_id"]
    assert version.json()["asset_hashes"][asset_id].startswith("sha256:")

    assert client.get(f"/api/durable/references/profiles/{ref_id}").json()["version"] == "V1"
    assert client.get(f"/api/durable/references/{ref_id}/versions").json()["versions"][0]["version"] == "V1"
    detail = client.get(f"/api/durable/references/versions/{version_id}").json()
    assert detail["available"] is True
    assert "path" not in json.dumps(detail)

    duplicate = client.post("/api/durable/references/versions", json={
        "reference_id": ref_id, "version": "V1", "asset_ids": [asset_id],
    }, headers=_headers())
    assert duplicate.status_code == 200  # identical replay is idempotent
    other = Image.new("RGB", (8, 8), (7, 8, 9))
    other_buffer = BytesIO()
    other.save(other_buffer, format="PNG")
    other_asset = client.post("/api/durable/references/assets", json={
        "content_base64": base64.b64encode(other_buffer.getvalue()).decode(),
    }, headers=_headers())
    assert other_asset.status_code == 200
    changed = client.post("/api/durable/references/versions", json={
        "reference_id": ref_id, "version": "V1",
        "asset_ids": [other_asset.json()["asset_id"]],
    }, headers=_headers())
    assert changed.status_code == 409

    oversized = client.post("/api/durable/references/assets", json={
        "content_base64": base64.b64encode(b"x" * (service.MAX_DURABLE_BYTES + 1)).decode(),
    }, headers=_headers())
    assert oversized.status_code == 413
    invalid = client.post("/api/durable/references/assets", json={
        "content_base64": base64.b64encode(b"not an image").decode(),
    }, headers=_headers())
    assert invalid.status_code == 400
    unauthorized = client.post("/api/durable/references/assets", json={
        "content_base64": base64.b64encode(data).decode(), "permission": "UNAUTHORIZED",
    }, headers=_headers())
    assert unauthorized.status_code == 403

    assert client.post("/api/durable/references/profiles", json={"brand": "No CSRF"},
                       headers=_headers(csrf="")).status_code == 403
    assert client.post("/api/durable/references/profiles", json={"brand": "Bad origin"},
                       headers=_headers(origin="http://evil.example")).status_code == 403
    assert client.post("/api/durable/references/profiles", json={
        "brand": "Viewer", "permission": "LOCAL_REGISTERED",
    }, headers=_headers(org=VIEWER_ORG)).status_code == 403
    assert client.post("/api/durable/references/profiles", json={
        "brand": "No auth", "permission": "LOCAL_REGISTERED",
    }, headers={"X-Organization-Id": "", "X-CSRF-Token": CSRF,
                "Origin": ORIGIN}).status_code == 404
    assert client.post("/api/durable/references/profiles", json={
        "brand": "Other", "permission": "LOCAL_REGISTERED",
    }, headers={"X-Organization-Id": "not-a-uuid",
                                "X-CSRF-Token": CSRF, "Origin": ORIGIN}).status_code == 404

    assert client.get(f"/api/durable/references/profiles/{ref_id}",
                      headers=_headers(org=ORG_B)).json()["available"] is False
    assert client.get(f"/api/durable/references/versions/{version_id}",
                      headers=_headers(org=ORG_B)).json()["available"] is False


# --- durable screenshot identity from real BrowserService bytes --------------

def test_screenshot_resolves_durable_content_identity(api, monkeypatch, tmp_path):
    from core.inspection.browser import BrowserService
    from core.inspection.models import InspectionConfig

    client, store, manager, holder, _auth = api
    png = png_bytes()
    browser = BrowserService(InspectionConfig(screenshot_dir=str(tmp_path / "shots")))
    original_browser = app_module.browser_service
    app_module.browser_service = browser
    try:
        ref = run(browser._store_screenshot("example.test", "viewport", png))
        identifier = ref["reference_id"]
        digest = ref["sha256"]
        assert digest == hashlib.sha256(png).hexdigest()
        screenshot_ref = ScreenshotRefSchema(
            kind="viewport", path=identifier, sha256=digest,
            timestamp=datetime.fromtimestamp(ref["timestamp"], tz=timezone.utc),
            width=16, height=16,
        )
        finding = SimpleNamespace(
            inspection=SimpleNamespace(screenshots={"viewport": screenshot_ref}),
            evidence_observations=[],
        )
        _records, artifacts = app_module._durable_records_from_findings(
            [finding], organization_id=uuid.UUID(ORG_A),
        )
        assert artifacts[0]["data"] == png
        assert artifacts[0]["sha256"] == digest
        outcome = run(service.prepare_durable_evidence(
            manager, organization_id=uuid.UUID(ORG_A), investigation_id=str(uuid.uuid4()),
            entity="example.com", artifacts=artifacts, store=store,
        ))
        assert str(artifact_id_for(ORG_A, digest)) in outcome.artifact_ids

        async def completed(_ctx):
            return SimpleNamespace(findings=[finding])

        monkeypatch.setattr(app_module, "_completed_results", completed)
        url = f"/api/screenshot/{uuid.uuid4()}/{identifier}"
        first = client.get(url, headers=_headers())
        assert first.status_code == 200, first.text
        assert first.content == png
        assert any(
            value == "private, no-store"
            for key, value in first.headers.items() if key.lower() == "cache-control"
        )

        # Simulate a restarted process: no local path, durable identity still wins.
        monkeypatch.setattr(browser, "get_screenshot_path", lambda _ref: None)
        restarted = client.get(url, headers=_headers())
        assert restarted.status_code == 200, restarted.text
        assert restarted.content == png

        holder["org"] = ORG_B
        foreign = client.get(url, headers=_headers(org=ORG_B))
        assert foreign.status_code == 404
    finally:
        app_module.browser_service = original_browser
        monkeypatch.setattr(app_module, "_completed_results", app_module._completed_results)


# --- optional Mode B: verified disposable PostgreSQL only --------------------

def test_db_backed_reference_api_when_disposable_db_verified(monkeypatch, tmp_path):
    """Real store behind the endpoints; skipped unless Mode B was verified."""
    validation_mode = getattr(sys.modules.get("conftest"), "VALIDATION_MODE", "A")
    if validation_mode != "B":
        pytest.skip("requires a db_safety-verified disposable PostgreSQL")

    import os
    from alembic import command
    from alembic.config import Config
    from auth.service import create_user
    from pathlib import Path
    from persistence.durable_store import DurableEvidenceStore
    from core.artifacts import FilesystemArtifactStorage

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "migrations"))
    config.set_main_option("prepend_sys_path", str(root))
    command.upgrade(config, "head")
    previous = {name: os.environ.get(name) for name in (
        "PROTEUS_DATABASE_URL", "PROTEUS_MIGRATION_DATABASE_URL",
        "PROTEUS_MAILER", "PROTEUS_DB_SSLMODE",
    )}
    for name, env_name in (
        ("PROTEUS_DATABASE_URL", "PROTEUS_TEST_DATABASE_URL"),
        ("PROTEUS_MIGRATION_DATABASE_URL", "PROTEUS_TEST_MIGRATION_DATABASE_URL"),
    ):
        monkeypatch.setenv(name, os.environ[env_name])
    monkeypatch.setenv("PROTEUS_MAILER", "unconfigured")
    monkeypatch.setenv("PROTEUS_DB_SSLMODE",
                       os.environ.get("PROTEUS_TEST_DB_SSLMODE", "disable"))

    with TestClient(app_module.app, raise_server_exceptions=False) as client:
        manager = app_module.app.state.db
        previous_components = getattr(manager, "_die09_components", None)
        store = DurableEvidenceStore(
            manager, storage=FilesystemArtifactStorage(tmp_path / "artifacts")
        )
        manager._die09_components = (store, None, ChangeEngine())
        try:
            email = f"die09c-{uuid.uuid4().hex[:8]}@example.com"

            async def bootstrap():
                async with manager.session() as db:
                    user = await create_user(db, email=email, password=PASSWORD)
                    await db.commit()
                    return str(user.id)

            user_id = client.portal.call(bootstrap)
            login = client.post("/api/auth/login", json={
                "email": email, "password": PASSWORD,
            }, headers={"Origin": ORIGIN})
            assert login.status_code == 200, login.text
            organizations = client.get("/api/organizations").json()
            org = next(item for item in organizations if item["kind"] == "personal")
            headers = _headers(org["id"], login.json()["csrf_token"], ORIGIN)
            profile = client.post("/api/durable/references/profiles", json={
                "brand": "Mode B Reference", "official_domains": ["example.com"],
                "permission": "LOCAL_REGISTERED",
            }, headers=headers)
            assert profile.status_code == 200, profile.text
            asset = client.post("/api/durable/references/assets", json={
                "content_base64": base64.b64encode(png_bytes()).decode(),
            }, headers=headers)
            assert asset.status_code == 200, asset.text
            version = client.post("/api/durable/references/versions", json={
                "reference_id": profile.json()["reference_id"], "version": "V1",
                "asset_ids": [asset.json()["asset_id"]],
            }, headers=headers)
            assert version.status_code == 200, version.text
            assert client.get(
                f"/api/durable/references/versions/{version.json()['version_id']}",
                headers=headers,
            ).json()["available"] is True
            assert user_id
        finally:
            manager._die09_components = previous_components
    for name, value in previous.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
