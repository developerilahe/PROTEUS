"""Disposable PostgreSQL acceptance for immutable report snapshots."""
import hashlib
import io
import json
import os
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from pypdf import PdfReader

from test_peep05c_pdf import client, _clean_db, _create_user_and_org, _headers, _pdf_text

pytestmark = pytest.mark.skipif(not os.environ.get("PROTEUS_TEST_DATABASE_URL"),
                                reason="Disposable PostgreSQL required")


def sql(client, query, **params):
    async def execute():
        engine = create_async_engine(os.environ["PROTEUS_TEST_MIGRATION_DATABASE_URL"])
        try:
            async with engine.begin() as db:
                return await db.execute(text(query), params)
        finally:
            await engine.dispose()
    return client.portal.call(execute)


def observation(client, org, scan, marker):
    digest = hashlib.sha256(f"{scan}:{marker}".encode()).hexdigest()
    sql(client, """
        INSERT INTO evidence_observations
        (organization_id,investigation_id,canonical_entity,scope,observation_type,source,
        source_record_id,content_fingerprint,source_observed_at,collected_at,identity_digest,
        provenance,payload,schema_version,transformation_version,algorithm_version,reference_version)
        VALUES (:org,:scan,'example.test','domain','network','first_party',
        :marker,:digest,now(),now(),:digest,'{"permission":"FIRST_PARTY"}',
        CAST(:payload AS jsonb),'1','1','1','1')
    """, org=uuid.UUID(org), scan=scan, marker=marker, digest=digest,
        payload=json.dumps({"observation": marker}))
    return digest


def seed_report(client, org, user, title="Synthetic report", narrative=None):
    scan = uuid.uuid4()
    sql(client, """INSERT INTO scans(id,organization_id,created_by_user_id,brand,status,
        scan_pass,online_enrich,inspect_websites) VALUES (:id,:org,:user,'example.test',
        'completed',1,false,false)""", id=scan, org=uuid.UUID(org), user=uuid.UUID(user))
    observation(client, org, scan, "ORIGINAL-EVIDENCE-A")
    async def save():
        import app
        from db.models import AiReport
        from core.reporting.snapshots import capture, append_version
        from tenancy.db_context import set_user_context, set_organization_context
        from datetime import datetime, timezone
        async with app.app.state.db.session() as db:
            await set_user_context(db, uuid.UUID(user))
            await set_organization_context(db, uuid.UUID(org))
            r = AiReport(organization_id=uuid.UUID(org), investigation_id=scan,
                         created_by_user_id=uuid.UUID(user), title=title, version=1,
                         status="draft", generated_at=datetime.now(timezone.utc),
                         narrative=narrative or {"executive_summary": "ORIGINAL-NARRATIVE-A",
                                                "recommended_actions": ["Verify ownership."]})
            db.add(r)
            await db.flush()
            from core.ai_investigation import build_package
            package = build_package(
                tenant_id=org, investigation_id=str(scan),
                domain=(narrative or {}).get("domain", "example.test"),
                monitored_brand=(narrative or {}).get("brand", "Əla Şirkət"),
                evidence=[],
            )
            await capture(db, r, package=package)
            r.snapshot = {**r.snapshot, "synthetic": True,
                          "domain": (narrative or {}).get("domain", "example.test"),
                          "brand": (narrative or {}).get("brand", "Əla Şirkət"),
                          "title": title, "status": "draft"}
            append_version(db, r, uuid.UUID(user))
            await db.commit()
            return str(r.id)
    return scan, client.portal.call(save)


def test_real_postgres_snapshot_versions(client, _clean_db):
    csrf, user, org = _create_user_and_org(client, "final-history@example.com", "PDF Final")
    headers = _headers(csrf, org)
    scan, report = seed_report(client, org, user)
    opened = client.get(f"/api/reports/{report}", headers=headers)
    assert opened.status_code == 200, opened.text
    assert opened.json()["stale"] is False
    observation(client, org, scan, "UPDATED-EVIDENCE-B")
    assert client.get(f"/api/reports/{report}?version=1", headers=headers).json()["stale"]
    saved = client.patch(f"/api/reports/{report}", headers=headers, json={
        "expected_version": 1, "refresh_snapshot": True,
        "narrative": {"executive_summary": "UPDATED-NARRATIVE-B"},
    })
    assert saved.status_code == 200, saved.text
    original = sql(client, "SELECT snapshot->'original_narrative' FROM ai_report_versions "
                           "WHERE report_id=:id AND version=2", id=uuid.UUID(report)).scalar_one()
    assert original["executive_summary"] == "ORIGINAL-NARRATIVE-A"
    for mode in ("executive", "detailed"):
        for version in (1, 2):
            response = client.get(f"/api/reports/{report}/pdf?mode={mode}&version={version}", headers=headers)
            assert response.status_code == 200, response.text
            rendered = _pdf_text(response.content)
            if version == 1:
                assert "ORIGINAL-NARRATIVE-A" in rendered
                assert "UPDATED-NARRATIVE-B" not in rendered
                assert "UPDATED-EVIDENCE-B" not in rendered
                if mode == "detailed":
                    assert "ORIGINAL-EVIDENCE-A" in rendered
            else:
                assert "UPDATED-NARRATIVE-B" in rendered
                if mode == "detailed":
                    assert "UPDATED-EVIDENCE-B" in rendered
    finalized = client.patch(f"/api/reports/{report}", headers=headers,
                             json={"expected_version": 2, "finalize": True})
    assert finalized.status_code == 200, finalized.text
    assert client.patch(f"/api/reports/{report}", headers=headers,
                        json={"expected_version": 3, "title": "mutation"}).status_code == 409
    with pytest.raises(Exception, match="immutable_report_version"):
        sql(client, "UPDATE ai_report_versions SET narrative='{}' WHERE report_id=:id",
            id=uuid.UUID(report))
    with pytest.raises(Exception, match="immutable_finalized_report"):
        sql(client, "UPDATE ai_reports SET title='mutation' WHERE id=:id", id=uuid.UUID(report))
    csrf_b, _, org_b = _create_user_and_org(client, "final-foreign@example.com", "Foreign")
    for path in (f"/api/reports/{report}", f"/api/reports/{report}?version=1",
                 f"/api/reports/{report}/pdf?version=1"):
        assert client.get(path, headers=_headers(csrf_b, org_b)).status_code == 404


def test_portable_unicode_and_bounds():
    from core.reporting.threat_report import build_report_data, render_report
    from core.reporting.snapshots import bounded
    from fastapi import HTTPException
    chars = "Ə ə Ğ ğ İ ı Ö ö Ş ş Ü ü Ç ç"
    data = build_report_data(title="Unicode", domain="şirkət.example", monitored_brand="Əla",
                             investigation_id="test", report_id="test", version=1, status="draft",
                             generated_at=None, narrative={"executive_summary": chars})
    assert chars in _pdf_text(render_report(data))
    data["executive_summary"] = "中 ع"
    unsupported = _pdf_text(render_report(data))
    assert "[U+4E2D]" in unsupported and "[U+0639]" in unsupported
    assert "Font/script limitation" in unsupported
    assert bounded({"api_key": "secret", "nested": {"password": "secret"}}) == {"nested": {}}
    with pytest.raises(HTTPException):
        bounded({"text": "x" * 250_001})


def test_edit_authorization_and_integrity(client, _clean_db):
    csrf, user, org = _create_user_and_org(client, "report-permissions@example.com", "Permissions")
    headers = _headers(csrf, org)
    _, report = seed_report(client, org, user)
    assert client.get(f"/api/reports/{report}?version=0", headers=headers).status_code == 422
    assert client.get("/api/reports/not-a-uuid/pdf", headers=headers).status_code == 422
    assert client.patch(f"/api/reports/{report}", headers=headers,
                        json={"expected_version": 0}).status_code == 409
    assert client.patch(f"/api/reports/{report}", headers=headers, json={
        "expected_version": 1, "narrative": {"executive_summary": "x" * 250_001},
    }).status_code == 422
    sql(client, "UPDATE organization_memberships SET role='viewer' "
                "WHERE organization_id=:org AND user_id=:user",
        org=uuid.UUID(org), user=uuid.UUID(user))
    for body in ({"expected_version": 1, "title": "Unauthorized"},
                 {"expected_version": 1, "finalize": True}):
        assert client.patch(f"/api/reports/{report}", headers=headers, json=body).status_code == 403
    from core.reporting.snapshots import verify_snapshot
    from fastapi import HTTPException
    with pytest.raises(HTTPException, match="integrity"):
        verify_snapshot({"narrative": {"text": "modified"}}, "0" * 64, {"text": "original"})


def stored_screenshot(client, org, scan, digest):
    from PIL import Image, ImageDraw, ImageFont
    image = Image.new("RGB", (1200, 640), "#f1f5f9")
    draw = ImageDraw.Draw(image)
    font = ImageFont.truetype("core/reporting/assets/DejaVuSans.ttf", 30)
    draw.rectangle((0, 0, 1200, 84), fill="#101318")
    draw.text((32, 24), "ACME · SYNTHETIC WEBSITE EVIDENCE", font=font, fill="white")
    draw.text((80, 160), "Account verification — controlled fixture", font=font, fill="#101318")
    draw.rectangle((80, 260, 920, 340), outline="#2b3547", width=2)
    draw.text((100, 280), "Example login form — no credentials collected", font=font, fill="#101318")
    draw.text((80, 500), "No live website access. Evidence is synthetic.", font=font, fill="#0369a1")
    draw.text((80, 560), f"Investigation {scan}", font=font, fill="#0369a1")
    output = io.BytesIO()
    image.save(output, format="PNG")
    async def put():
        import app
        from persistence.service import durable_components
        store, _, _ = durable_components(app.app.state.db)
        return await store.put_artifact(tenant_id=org, data=output.getvalue(),
                                        media_type="image/png", purpose="screenshot",
                                        provenance={"source": "first_party", "permission": "FIRST_PARTY"})
    artifact = client.portal.call(put)
    sql(client, "UPDATE evidence_observations SET artifact_refs=CAST(:refs AS jsonb) "
                "WHERE organization_id=:org AND investigation_id=:scan AND identity_digest=:digest",
        refs=json.dumps([artifact["artifact_id"]]), org=uuid.UUID(org), scan=scan, digest=digest)
    return artifact


def test_screenshot_retention_and_final_portfolio(client, _clean_db, monkeypatch, tmp_path):
    from generate_demo_pdfs import SCENARIOS
    monkeypatch.setenv("PROTEUS_ARTIFACT_ROOT", str(tmp_path))
    csrf, user, org = _create_user_and_org(client, "final-portfolio@example.com", "PDF Portfolio")
    headers = _headers(csrf, org)
    out = Path("docs/peep/artifacts/peep05c_pdf/final")
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    scenarios = list(SCENARIOS.items())
    stress = json.loads(json.dumps(scenarios[0][1]))
    stress["narrative"]["executive_summary"] *= 4
    stress["evidence"] *= 4
    stress["narrative"]["executive_summary"] += "\nƏ ə Ğ ğ İ ı Ö ö Ş ş Ü ü Ç ç — Əla Şirkət — şirkət.example"
    stress["evidence"].append({
        "section": "website", "state": "AVAILABLE",
        "facts": {"url": "https://şirkət.example/" + "long-path-segment-" * 24,
                  "identifier": "unicode-layout-" + "abcdef0123456789" * 30},
    })
    scenarios.append(("D_long_content_stress", stress))
    for key, scenario in scenarios:
        scan, report = seed_report(client, org, user, scenario["title"], scenario["narrative"])
        sql(client, "UPDATE evidence_observations SET lifecycle_status='RETIRED' "
                    "WHERE organization_id=:org AND investigation_id=:scan",
            org=uuid.UUID(org), scan=scan)
        for index, entry in enumerate(scenario["evidence"]):
            marker = f"{key}-{index}"
            digest = observation(client, org, scan, marker)
            sql(client, "UPDATE evidence_observations SET payload=CAST(:facts AS jsonb), "
                        "source=:source,observation_type=:section,freshness=CAST(:fresh AS jsonb) "
                        "WHERE organization_id=:org AND identity_digest=:digest",
                facts=json.dumps(entry["facts"]), source="first_party", section=entry["section"],
                fresh=json.dumps({"state": entry["state"]}), org=uuid.UUID(org), digest=digest)
        if key.startswith(("A_", "D_")):
            artifact = stored_screenshot(client, org, scan, digest)
        updated = client.patch(f"/api/reports/{report}", headers=headers,
                               json={"expected_version": 1, "refresh_snapshot": True})
        assert updated.status_code == 200, updated.text
        for mode in (("detailed",) if key.startswith("D_") else ("executive", "detailed")):
            response = client.get(f"/api/reports/{report}/pdf?version=2&mode={mode}", headers=headers)
            assert response.status_code == 200, response.text
            pdf = PdfReader(io.BytesIO(response.content))
            if mode == "detailed" and key.startswith(("A_", "D_")):
                assert sum(len(page.images) for page in pdf.pages) >= 1, (key, _pdf_text(response.content))
            path = out / f"{key}_{mode}.pdf"
            path.write_bytes(response.content)
            manifest.append({"file": path.name, "pages": len(pdf.pages),
                             "sha256": hashlib.sha256(response.content).hexdigest(),
                             "report_id": report, "version": 2, "mode": mode})
        if key.startswith("A_"):
            sql(client, "UPDATE intel_artifacts SET sha256=:digest WHERE artifact_id=:id",
                digest="f" * 64, id=uuid.UUID(artifact["artifact_id"]))
            corrupt = client.get(f"/api/reports/{report}/pdf?version=2&mode=detailed", headers=headers)
            assert corrupt.status_code == 200
            assert "Screenshot unavailable" in _pdf_text(corrupt.content)
            assert not any(page.images for page in PdfReader(io.BytesIO(corrupt.content)).pages)
            sql(client, "UPDATE intel_artifacts SET retention_status='DELETED' WHERE artifact_id=:id",
                id=uuid.UUID(artifact["artifact_id"]))
            missing = client.get(f"/api/reports/{report}/pdf?version=2&mode=detailed", headers=headers)
            assert missing.status_code == 200
            assert "Screenshot unavailable" in _pdf_text(missing.content)
            assert not any(page.images for page in PdfReader(io.BytesIO(missing.content)).pages)
    (out / "manifest.json").write_text(json.dumps({
        "export_path": "authenticated application API", "pdfs": manifest,
        "ai_calls": 0, "synthetic": True,
    }, indent=2))


def test_image_bytes_bounds_and_no_remote_paths():
    from core.reporting.pdf_design import DocumentRenderer
    renderer = DocumentRenderer(title="Image limits")
    renderer.screenshot("https://example.invalid/private.png", "Remote denied")
    renderer.screenshot(b"not an image", "Malformed image")
    renderer.screenshot(b"x" * 8_000_001, "Oversized image")
    content = renderer.save()
    assert not any(page.images for page in PdfReader(io.BytesIO(content)).pages)
    text = _pdf_text(content)
    assert "Remote denied" in text and "Malformed image" in text and "Oversized image" in text


@pytest.mark.skipif(not os.environ.get("PEEP_PLAYWRIGHT_PACKAGE"), reason="Playwright runtime and Vite required")
def test_real_browser_workflow(client, _clean_db, monkeypatch, tmp_path):
    import socket
    import subprocess
    import uvicorn
    import app
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "http://testserver,http://127.0.0.1:3000")
    csrf, user, org = _create_user_and_org(client, "browser-report@example.com", "Browser Reports")
    scan, report = seed_report(client, org, user)
    out = Path("docs/peep/artifacts/peep05c_pdf/final/browser").resolve()
    out.mkdir(parents=True, exist_ok=True)
    cookies = [{"name": c.name, "value": c.value, "url": "http://127.0.0.1:3000",
                "httpOnly": c.name != "proteus_csrf", "sameSite": "Lax"}
               for c in client.cookies.jar]
    config = tmp_path / "browser.json"
    listener = socket.socket()
    listener.bind(("127.0.0.1", 8000))
    server = uvicorn.Server(uvicorn.Config(app.app, lifespan="off", log_level="error"))
    async def serve():
        await server.serve(sockets=[listener])
    server_task = client.portal.start_task_soon(serve)
    try:
        for phase in ("edit", "refresh", "error"):
            if phase == "refresh":
                observation(client, org, scan, "BROWSER-NEW-EVIDENCE")
            if phase == "error":
                sql(client, "UPDATE evidence_observations SET lifecycle_status='RETIRED' "
                            "WHERE investigation_id=:scan AND organization_id=:org",
                    scan=scan, org=uuid.UUID(org))
            config.write_text(json.dumps({"cookies": cookies, "scan": str(scan),
                                          "out": str(out), "phase": phase}))
            result = subprocess.run(["node", "tests/peep05c_browser.mjs", str(config)],
                                    capture_output=True, text=True, encoding="utf-8", timeout=120)
            assert result.returncode == 0, result.stdout + result.stderr
        for path in out.glob("*.pdf"):
            content = path.read_bytes()
            assert content.startswith(b"%PDF")
            extracted = _pdf_text(content)
            if "-v1-" in path.name:
                assert "ORIGINAL-NARRATIVE-A" in extracted
                assert "BROWSER-EDITED-NARRATIVE" not in extracted
                assert "BROWSER-NEW-EVIDENCE" not in extracted
            else:
                assert "BROWSER-EDITED-NARRATIVE" in extracted
            if "v3-detailed" in path.name:
                assert "BROWSER-NEW-EVIDENCE" in extracted
        (out / "acceptance.json").write_text(json.dumps({
            "real_frontend_backend_postgresql": True, "downloaded_pdfs": 8,
            "historical_isolation": True, "staleness": True, "finalization": True,
            "export_error_display": True,
            "ai_requests": 0,
        }, indent=2))
    finally:
        server.should_exit = True
        server_task.result(timeout=10)
        listener.close()
