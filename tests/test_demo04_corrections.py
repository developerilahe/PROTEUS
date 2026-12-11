"""DEMO-04 targeted correction regression tests."""
from __future__ import annotations

import asyncio
import io
from types import SimpleNamespace

from core.ai_investigation import _replace_forbidden_sentences, build_package, repair_report_narrative
from core.reporting.snapshots import capture
from core.reporting.threat_report import build_report_data, render_report


class _EmptyResult:
    def mappings(self):
        return self

    def __iter__(self):
        return iter(())


class _FakeDB:
    async def execute(self, *args, **kwargs):
        return _EmptyResult()


def test_forbidden_sentence_repair_produces_grammatical_text():
    text = "No confirmed phishing indicators are present in the available evidence. DNS resolves normally."
    repaired = _replace_forbidden_sentences(text)
    assert "No The available" not in repaired
    assert "indicators are present" not in repaired
    assert repaired.count("does not support that conclusion") == 1
    assert "DNS resolves normally" in repaired


def test_repair_report_narrative_uses_sentence_level_repair():
    package = build_package(
        tenant_id="org-1", investigation_id="inv-1", domain="acmec0rp.example.test",
        monitored_brand="acmecorp.example.test",
        evidence=[{"evidence_id": "obs:1", "section": "network", "state": "AVAILABLE",
                   "source": "synthetic", "tenant_id": "org-1", "investigation_id": "inv-1",
                   "facts": {"a_record": "203.0.113.21"}}],
    )
    report = SimpleNamespace(forbidden_claims=["x"], fabricated_references=[],
                             unsupported_references=[], injection_violations=[])
    analysis = {
        "executive_summary": "No confirmed phishing indicators are present. Evidence is limited.",
        "threat_assessment": "Visual similarity confirms impersonation. DNS resolves.",
        "evidence_references": ["obs:1"],
    }
    repaired = repair_report_narrative(analysis, package, report)
    assert "No The available" not in repaired["executive_summary"]
    assert "DNS resolves" in repaired["threat_assessment"]
    assert "Visual similarity confirms" not in repaired["threat_assessment"]


def test_appendix_resolves_metadata_for_known_refs():
    from pypdf import PdfReader

    evidence = [{
        "evidence_id": "obs:acmec0rp.example.test:demo02-imp-dns", "section": "network",
        "state": "AVAILABLE", "source": "synthetic", "observed_at": "2026-12-01T10:00:00Z",
        "facts": {"a_record": "203.0.113.21"},
    }]
    data = build_report_data(
        title="t", domain="acmec0rp.example.test", monitored_brand="acmecorp.example.test",
        investigation_id="inv-1", report_id="r-1", version=1, status="draft", generated_at=None,
        narrative={"executive_summary": "Review required.",
                   "evidence_references": ["obs:acmec0rp.example.test:demo02-imp-dns"]},
        evidence=evidence,
    )
    pdf = render_report(data, mode="executive")
    text = "".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(pdf)).pages)
    assert "obs:acmec0rp.example.test:demo02-imp-dns" in text
    assert "unknown · unknown" not in text
    assert "synthetic" in text.lower()


def test_recommendation_refs_are_relevant_per_action():
    evidence = [
        {"evidence_id": "obs:dns", "section": "network", "state": "AVAILABLE",
         "source": "synthetic", "observed_at": "2026-12-01T10:00:00Z",
         "facts": {"a_record": "203.0.113.21"}},
        {"evidence_id": "obs:reg", "section": "identity", "state": "AVAILABLE",
         "source": "synthetic", "observed_at": "2026-12-01T10:00:00Z",
         "facts": {"registrar": "Synthetic Registrar Inc."}},
    ]
    data = build_report_data(
        title="t", domain="acmec0rp.example.test", monitored_brand="acmecorp.example.test",
        investigation_id="inv-1", report_id="r-1", version=1, status="draft", generated_at=None,
        narrative={
            "executive_summary": "Review required.",
            "recommended_actions": ["Verify the registrar records for this domain.",
                                    "Confirm the DNS a_record resolution."],
            "evidence_references": ["obs:dns", "obs:reg"],
        },
        evidence=evidence,
    )
    rows = data["recommendation_rows"]
    assert rows[0][5] != rows[1][5], "recommendations must not all cite identical refs"
    joined = " ".join(r[5] for r in rows)
    assert "E1" in joined and "E2" in joined


def test_context_truncation_disclosed_separately_from_missing_evidence():
    data = build_report_data(
        title="t", domain="acmec0rp.example.test", monitored_brand="acmecorp.example.test",
        investigation_id="inv-1", report_id="r-1", version=1, status="draft", generated_at=None,
        narrative={"executive_summary": "Review required."},
        evidence=[], context_truncation={"dropped": {"network": 3}, "truncated": True},
    )
    assert "excluded in section network" in data["limitations"]
    assert "distinct from not collected" in data["limitations"]


def test_capture_stores_context_truncation():
    package = build_package(
        tenant_id="org-1", investigation_id="inv-1", domain="acmec0rp.example.test",
        monitored_brand="acmecorp.example.test",
        evidence=[{"evidence_id": "obs:1", "section": "network", "state": "AVAILABLE",
                   "source": "synthetic", "tenant_id": "org-1", "investigation_id": "inv-1",
                   "facts": {"a_record": "203.0.113.21"}}],
        context_truncation={"truncated": True, "dropped": {"network": 2}},
    )
    report = SimpleNamespace(organization_id="org-1", investigation_id="inv-1", narrative={},
                             snapshot=None, model_id="kilo:test", evidence_snapshot_id=None)
    asyncio.run(capture(_FakeDB(), report, package=package, provider="kilo"))
    assert report.snapshot["context_truncation"] == {"truncated": True, "dropped": {"network": 2}}


def test_execution_kind_distinguishes_stub_and_fixture(monkeypatch):
    from app import _execution_kind_for
    from core.ai_analyst import _execution_kind

    assert _execution_kind_for("controlled", "controlled-provider") == "fixture"
    assert _execution_kind_for("kilo", "nvidia/nemotron-3.5-super-vl:free") == "provider"
    monkeypatch.setenv("KILO_BASE_URL", "http://127.0.0.1:5599/chat/completions")
    assert _execution_kind() == "stub"
    monkeypatch.setenv("KILO_BASE_URL", "https://ai-gateway.kilo.ai/api/v1/chat/completions")
    assert _execution_kind() == "provider"
