"""PEEP-05C-PDF regression tests (renderer + real export endpoint).

The PDF renderer is deterministic and makes no AI or network calls. DB-backed
tests use the same disposable PostgreSQL fixture as the PEEP-05C reporting
suite and are skipped when test database URLs are not configured.
"""
from __future__ import annotations

import io
import socket
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from core.reporting.pdf_design import status_label
from core.reporting.threat_report import build_report_data, render_report

APP_URL = __import__("os").environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
MIGRATION_URL = __import__("os").environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
db_test = pytest.mark.skipif(
    not (APP_URL and MIGRATION_URL),
    reason="set PROTEUS_TEST_DATABASE_URL and PROTEUS_TEST_MIGRATION_DATABASE_URL",
)


def _narrative(**overrides):
    base = {
        "domain": "example.test", "brand": "ACME",
        "primary_threat_tier": "WATCH", "investigation_priority": "HIGH",
        "evidence_confidence_level": "LOW",
        "executive_summary": "Synthetic summary. No confirmed malicious activity.",
        "threat_assessment": "A single observation is an indicator only.",
        "potential_business_impact": "No business impact is established.",
        "evidence_limitations": "Ownership unverified; no authoritative verdict.",
        "recommended_actions": ["Verify ownership.", "Preserve observations."],
        "evidence_references": ["ev-1"],
    }
    base.update(overrides)
    return base


def _data(**overrides):
    params = dict(
        title="Synthetic Threat Report", domain="example.test", monitored_brand="ACME",
        investigation_id="INV-1", report_id="RPT-1", version=1, status="draft",
        generated_at="2026-12-05T09:00:00Z", narrative=_narrative(),
        evidence=[{
            "evidence_id": "ev-1", "section": "network", "state": "AVAILABLE",
            "source": "synthetic-dns", "observed_at": "2026-12-04T08:00:00Z",
            "facts": {"a_record": "192.0.2.10"},
        }],
        model_id="requested/model:free", returned_model="returned/model:free",
        prompt_version="test-v1", evidence_snapshot_id="snap-test",
        confidentiality="SYNTHETIC DEMONSTRATION",
    )
    params.update(overrides)
    return build_report_data(**params)


def _pdf_text(content: bytes) -> str:
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(content))
    return "\n".join(page.extract_text() or "" for page in reader.pages)


# ---------------------------------------------------------------------------
# Renderer unit tests (no database)
# ---------------------------------------------------------------------------

def test_render_report_both_modes_are_valid_a4_pdfs():
    from pypdf import PdfReader
    for mode in ("executive", "detailed"):
        content = render_report(_data(), mode=mode)
        assert content.startswith(b"%PDF")
        reader = PdfReader(io.BytesIO(content))
        assert reader.pages
        for page in reader.pages:
            assert 590 <= float(page.mediabox.width) <= 596
            assert 838 <= float(page.mediabox.height) <= 843


def test_modes_use_one_report_data_and_differ_in_sections():
    data = _data()
    exec_text = _pdf_text(render_report(data, mode="executive"))
    detail_text = _pdf_text(render_report(data, mode="detailed"))
    assert "1. Executive summary" in exec_text
    assert "Threat assessment" in exec_text
    assert "Priority actions" in exec_text
    assert "Technical intelligence" not in exec_text
    assert "3. Technical intelligence" in detail_text
    assert "17. Evidence appendix and provenance" in detail_text


def test_provenance_reports_requested_and_returned_model_separately():
    text = _pdf_text(render_report(_data(), mode="detailed"))
    assert "requested/model:free" in text
    assert "returned/model:free" in text
    assert "Requested:" in text and "Returned:" in text


def test_markup_is_literal_text_and_pdf_has_no_external_actions():
    from pypdf import PdfReader
    data = _data(narrative=_narrative(
        executive_summary="<script>alert('x')</script> & <b>bold</b> café"))
    content = render_report(data, mode="detailed")
    text = _pdf_text(content)
    assert "<script>alert('x')</script>" in text
    assert "café" in text
    root = PdfReader(io.BytesIO(content)).trailer["/Root"]
    assert "/OpenAction" not in root
    assert "/Names" not in root or "/JavaScript" not in str(root.get("/Names"))


def test_structured_facts_use_human_labels_not_backend_keys():
    text = _pdf_text(render_report(_data(), mode="detailed"))
    assert "A record: 192.0.2.10" in text
    assert "a_record:" not in text
    assert status_label("NEGATIVE") == "Negative / no match"


def test_long_content_paginates_and_repeats_table_header():
    from pypdf import PdfReader
    facts = [{
        "evidence_id": f"ev-{i}", "section": "network", "state": "AVAILABLE",
        "source": "synthetic", "observed_at": "2026-12-04T08:00:00Z",
        "facts": {"a_record": f"192.0.2.{i}"},
    } for i in range(80)]
    content = render_report(_data(evidence=facts), mode="detailed")
    reader = PdfReader(io.BytesIO(content))
    assert len(reader.pages) >= 3
    pages_with_header = sum(
        "Evidence" in (page.extract_text() or "") for page in reader.pages
    )
    assert pages_with_header >= 2
    assert all("Page " in (page.extract_text() or "") for page in reader.pages)


def test_render_requires_no_network(monkeypatch):
    def denied(*args, **kwargs):
        raise AssertionError("network access attempted during PDF rendering")
    monkeypatch.setattr(socket.socket, "connect", denied)
    assert render_report(_data(), mode="executive").startswith(b"%PDF")


def test_invalid_mode_rejected():
    with pytest.raises(ValueError):
        render_report(_data(), mode="summary")


# ---------------------------------------------------------------------------
# Real export endpoint (disposable PostgreSQL)
# ---------------------------------------------------------------------------

from test_peep05c_reporting import client, _create_user_and_org, _headers  # noqa: E402


@pytest.fixture
def _clean_db(client):
    import test_cp51_database_foundation as foundation
    client.portal.call(foundation._truncate_all)
    yield
    client.portal.call(foundation._truncate_all)


def _insert_report(client, user_id, org_id, narrative):
    from sqlalchemy import text
    import app as app_module
    manager = app_module.app.state.db

    async def _run():
        async with manager.session() as db:
            from tenancy.db_context import set_user_context, set_organization_context
            await set_user_context(db, uuid.UUID(user_id))
            await set_organization_context(db, uuid.UUID(org_id))
            row = (await db.execute(text(
                "INSERT INTO ai_reports "
                "(organization_id, investigation_id, created_by_user_id, title, status, "
                " version, narrative, model_id, model_label, prompt_version, "
                " evidence_snapshot_id, generated_at) "
                "VALUES (:org, :inv, :user, 'Synthetic PDF report', 'draft', 1, "
                " CAST(:narrative AS jsonb), 'requested/model', 'returned/model', "
                " 'test-prompt', 'snap-1', now()) RETURNING id"),
                {"org": org_id, "inv": uuid.uuid4(), "user": user_id,
                 "narrative": __import__("json").dumps(narrative)},
            )).mappings().first()
            await db.commit()
            return str(row["id"])
    return client.portal.call(_run)


def _insert_version(client, report_id, org_id, user_id, narrative):
    from sqlalchemy import text
    import app as app_module
    manager = app_module.app.state.db

    async def _run():
        async with manager.session() as db:
            from tenancy.db_context import set_user_context, set_organization_context
            await set_user_context(db, uuid.UUID(user_id))
            await set_organization_context(db, uuid.UUID(org_id))
            await db.execute(text(
                "INSERT INTO ai_report_versions "
                "(report_id, organization_id, version, narrative, created_by_user_id, "
                " model_id, model_label, prompt_version, evidence_snapshot_id) "
                "VALUES (:rid, :org, 1, CAST(:narrative AS jsonb), :user, "
                " 'requested/model', 'returned/model', 'test-prompt', 'snap-v1')"),
                {"rid": uuid.UUID(report_id), "org": org_id, "user": user_id,
                 "narrative": __import__("json").dumps(narrative)},
            )
            await db.commit()
    client.portal.call(_run)


@db_test
def test_pdf_endpoint_modes_and_historical_version(client, _clean_db):
    client._transport.raise_server_exceptions = True
    csrf, user_id, org_id = _create_user_and_org(client, "pdf-modes@example.com", "PDF Modes Org")
    headers = _headers(csrf, org_id)
    rid = _insert_report(client, user_id, org_id, _narrative(
        executive_summary="CURRENT NARRATIVE MARKER"))
    _insert_version(client, rid, org_id, user_id, _narrative(
        executive_summary="HISTORICAL NARRATIVE MARKER"))

    for mode in ("executive", "detailed"):
        resp = client.get(f"/api/reports/{rid}/pdf?mode={mode}", headers=headers)
        assert resp.status_code == 200
        assert resp.content.startswith(b"%PDF")
        assert mode in resp.headers["content-disposition"]
        assert "CURRENT NARRATIVE MARKER" in _pdf_text(resp.content)

    resp = client.get(f"/api/reports/{rid}/pdf?mode=detailed&version=1", headers=headers)
    assert resp.status_code == 200
    text = _pdf_text(resp.content)
    assert "HISTORICAL NARRATIVE MARKER" in text
    assert "CURRENT NARRATIVE MARKER" not in text
    assert "v1" in resp.headers["content-disposition"]


@db_test
def test_pdf_endpoint_rejects_cross_tenant_invalid_mode_and_missing_version(client, _clean_db):
    csrf_a, user_a, org_a = _create_user_and_org(client, "pdf-tenant-a@example.com", "PDF Tenant A")
    rid = _insert_report(client, user_a, org_a, _narrative())

    assert client.get(f"/api/reports/{rid}/pdf?mode=summary",
                      headers=_headers(csrf_a, org_a)).status_code == 422
    assert client.get(f"/api/reports/{rid}/pdf?version=99",
                      headers=_headers(csrf_a, org_a)).status_code == 404
    csrf_b, _, org_b = _create_user_and_org(client, "pdf-tenant-b@example.com", "PDF Tenant B")
    cross = client.get(f"/api/reports/{rid}/pdf", headers=_headers(csrf_b, org_b))
    assert cross.status_code == 404
