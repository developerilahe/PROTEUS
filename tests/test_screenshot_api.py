"""Stage 3 remediation: screenshot retrieval API (DEFECT-3-003)."""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app as app_module
from core.inspection.browser import BrowserService
from core.inspection.models import InspectionConfig
from core.schemas import (
    CandidateSchema, FindingSchema, InspectionResultSchema, ScanRequest,
    ScanResults, ScreenshotRefSchema, Status, Tier,
)
from persistence import service as persistence_service
from tenancy.db_context import set_organization_context, set_user_context

PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
)


@pytest.fixture(scope="module")
def client(_legacy_scan_tenant):
    return app_module.app.state.cp4_shared_client


async def _persist_scan(results: ScanResults) -> None:
    user_id, org_id = app_module.app.state.cp4_identity
    import uuid as _uuid

    user_uuid = _uuid.UUID(user_id)
    org_uuid = _uuid.UUID(org_id)
    manager = app_module.app.state.db
    async with manager.session() as db:
        await set_user_context(db, user_uuid)
        await set_organization_context(db, org_uuid)
        scan = await persistence_service.create_scan(
            db,
            organization_id=org_uuid,
            created_by_user_id=user_uuid,
            request=ScanRequest(brand="acme.test", inspect_websites=True),
        )
        await db.commit()
        scan_id = scan.id
    results.scan_id = scan_id
    async with manager.session() as db:
        await set_organization_context(db, org_uuid)
        claimed = await persistence_service.claim_scan(
            db,
            scan_id=scan_id,
            organization_id=org_uuid,
            worker_id="screenshot-test",
            lease_seconds=120,
        )
        await db.commit()
        assert claimed is not None
    await persistence_service.persist_results(
        manager,
        scan_id=scan_id,
        organization_id=org_uuid,
        worker_id="screenshot-test",
        results=results,
    )


@pytest.fixture
def shot_env(tmp_path):
    service = BrowserService(
        InspectionConfig(screenshot_dir=str(tmp_path / "shots")))
    original = app_module.browser_service
    app_module.browser_service = service
    png_path = Path(tmp_path) / "shots" / "authorized.png"
    png_path.parent.mkdir(parents=True, exist_ok=True)
    png_path.write_bytes(PNG)
    try:
        yield service, png_path
    finally:
        app_module.browser_service = original


def _make_scan(reference_id: str) -> uuid.UUID:
    now = datetime.now(timezone.utc)
    inspection = InspectionResultSchema(
        domain="example.test",
        url="http://example.test/",
        final_url="http://example.test/",
        screenshots={
            "viewport": ScreenshotRefSchema(
                kind="viewport", path=reference_id,
                sha256=hashlib.sha256(PNG).hexdigest(),
                timestamp=now, width=1, height=1,
            )
        },
        timestamp=now,
        inspection_duration_ms=1,
    )
    finding = FindingSchema(
        brand="acme.test",
        candidate=CandidateSchema(
            domain="example.test", ascii_form="example.test",
            registrable="example.test", family="homoglyph", rule="test",
            technique="homoglyph", importance="High", weight=80, provenance={},
        ),
        tier=Tier.HIGH,
        score=80,
        similarity_pct=90,
        mutation_type="test",
        status=Status.UNRESOLVED,
        inspection=inspection,
    )
    scan_id = uuid.uuid4()
    results = ScanResults(
        scan_id=scan_id, brand="acme.test", scan_pass=1,
        online_enrich=False, inspect_websites=True, generated=1,
        tiers={"HIGH": 1}, impact={}, findings=[finding], geo=[], clusters=[],
        completed_at=now,
    )
    app_module.app.state.cp4_shared_client.portal.call(_persist_scan, results)
    return results.scan_id


def test_authorized_reference_returns_screenshot(client, shot_env):
    service, png_path = shot_env
    ref = "authorized-ref-001"
    service._screenshot_refs[ref] = png_path  # noqa: SLF001 - test registration
    scan_id = _make_scan(ref)

    response = client.get(f"/api/screenshot/{scan_id}/{ref}")

    assert response.status_code == 200
    assert response.content == PNG
    assert response.headers["content-type"].startswith("image/png")
    serialized_headers = str(response.headers).lower()
    assert str(png_path.parent).lower() not in serialized_headers
    # Match drive-qualified paths, not the :// in a legitimate CORS origin.
    assert not _contains_drive_path(serialized_headers)


def _contains_drive_path(value: str) -> bool:
    return bool(re.search(r"(?<![a-zA-Z0-9])[a-zA-Z]:[\\/]", value))


@pytest.mark.parametrize("value", [
    r"attachment; filename=C:\private\shot.png",
    "attachment; filename=C:/private/shot.png",
    "file:///C:/private/shot.png",
])
def test_screenshot_header_guard_detects_drive_paths(value):
    assert _contains_drive_path(value)


def test_screenshot_header_guard_allows_http_origin():
    assert not _contains_drive_path("http://127.0.0.1:3000")


def test_unknown_scan_returns_404(client, shot_env):
    service, png_path = shot_env
    ref = "authorized-ref-002"
    service._screenshot_refs[ref] = png_path  # noqa: SLF001
    response = client.get(f"/api/screenshot/{uuid.uuid4()}/{ref}")
    assert response.status_code == 404


def test_unknown_reference_returns_404(client, shot_env):
    scan_id = _make_scan("authorized-ref-003")
    response = client.get(f"/api/screenshot/{scan_id}/not-a-real-reference")
    assert response.status_code == 404


def test_cross_scan_reference_returns_404(client, shot_env):
    service, png_path = shot_env
    ref = "authorized-ref-004"
    service._screenshot_refs[ref] = png_path  # noqa: SLF001
    owner_scan = _make_scan(ref)
    other_scan = _make_scan("different-ref-004")
    response = client.get(f"/api/screenshot/{other_scan}/{ref}")
    assert response.status_code == 404
    # The owner can still retrieve it.
    assert client.get(f"/api/screenshot/{owner_scan}/{ref}").status_code == 200


def test_traversal_attempts_are_rejected(client, shot_env):
    scan_id = _make_scan("authorized-ref-005")
    for attempt in ("..%2F..%2Fsecret.png", "..\\..\\secret.png", "%2Fetc%2Fpasswd"):
        response = client.get(f"/api/screenshot/{scan_id}/{attempt}")
        assert response.status_code in (403, 404)
        assert b"root:" not in response.content


def test_reference_lost_after_restart_returns_404(client, shot_env):
    service, png_path = shot_env
    ref = "authorized-ref-006"
    service._screenshot_refs[ref] = png_path  # noqa: SLF001
    scan_id = _make_scan(ref)
    assert client.get(f"/api/screenshot/{scan_id}/{ref}").status_code == 200

    del service._screenshot_refs[ref]  # simulate in-memory map lost on restart
    assert client.get(f"/api/screenshot/{scan_id}/{ref}").status_code == 404
