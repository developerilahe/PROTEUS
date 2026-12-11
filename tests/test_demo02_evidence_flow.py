"""DEMO-02 regression tests: evidence flow, snapshot fallback, PDF data,
alert enrichment, and scan identity propagation."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from core.ai_investigation import build_package
from core.reporting.snapshots import capture, check_export
from core.reporting.threat_report import build_report_data
from core.integrations.protocol import DeliveryPolicyError
from persistence.monitoring_store import _enrich_alert_occurrence


class _EmptyResult:
    def mappings(self):
        return self

    def __iter__(self):
        return iter(())

    def all(self):
        return []

    def first(self):
        return None


class _FakeDB:
    async def execute(self, *args, **kwargs):
        return _EmptyResult()


def _package():
    return build_package(
        tenant_id="org-1", investigation_id="inv-1",
        domain="acmec0rp.example.test", monitored_brand="acmecorp.example.test",
        evidence=[
            {"evidence_id": "obs:acmec0rp.example.test:demo02-imp-dns", "section": "network",
             "state": "AVAILABLE", "source": "synthetic", "observed_at": "2026-12-01T10:00:00Z",
             "data_provenance": "synthetic_fixture",
             "facts": {"evidence_type": "network", "value": {"a_record": "203.0.113.21"}},
             "tenant_id": "org-1", "investigation_id": "inv-1"},
            {"evidence_id": "investigation:inv-1", "section": "identity",
             "state": "AVAILABLE", "source": "persisted_investigation",
             "data_provenance": "synthetic_fixture",
             "facts": {"brand": "acmecorp.example.test"}, "tenant_id": "org-1",
             "investigation_id": "inv-1"},
        ],
    )


def test_capture_falls_back_to_package_evidence_when_no_durable_rows():
    report = SimpleNamespace(
        organization_id="org-1", investigation_id="inv-1", narrative={},
        snapshot=None, model_id="kilo:test", evidence_snapshot_id=None,
    )
    asyncio.run(capture(_FakeDB(), report, package=_package(), provider="kilo"))
    snap = report.snapshot
    assert snap["domain"] == "acmec0rp.example.test"
    assert snap["brand"] == "acmecorp.example.test"
    assert snap["synthetic"] is True
    ids = {row["evidence_id"] for row in snap["evidence"]}
    assert "obs:acmec0rp.example.test:demo02-imp-dns" in ids
    assert snap["evidence"]


def test_check_export_accepts_package_sourced_refs_and_rejects_unknown():
    snapshot = {"ai_evidence": [{"evidence_id": "obs:x:1", "data_provenance": "synthetic_fixture"}]}
    asyncio.run(check_export(_FakeDB(), "org-1", "inv-1",
                             [{"evidence_id": "obs:x:1"}], snapshot))
    with pytest.raises(DeliveryPolicyError):
        asyncio.run(check_export(_FakeDB(), "org-1", "inv-1",
                                 [{"evidence_id": "obs:missing:9"}], snapshot))


def test_report_data_normalizes_sections_and_derives_key_findings():
    narrative = {
        "executive_summary": "Review required.",
        "infrastructure_findings": ["A record resolves to 203.0.113.21."],
        "website_inspection_findings": ["External login form present."],
        "recommended_actions": ["Verify registrant."],
        "evidence_references": ["obs:acmec0rp.example.test:demo02-imp-dns"],
    }
    evidence = [
        {"evidence_id": "obs:acmec0rp.example.test:demo02-imp-dns", "section": "dns_a",
         "state": "AVAILABLE", "source": "synthetic", "observed_at": "2026-12-01T10:00:00Z",
         "facts": {"value": {"a_record": "203.0.113.21", "ttl": 300}, "tenant_id": "org-1"}},
        {"evidence_id": "legacy:1", "section": "legacy_assessment", "state": "AVAILABLE",
         "source": "server", "observed_at": "2026-12-01T10:00:00Z",
         "facts": {"value": "Threat Risk Tier: WATCH"}},
    ]
    data = build_report_data(
        title="t", domain="acmec0rp.example.test", monitored_brand="acmecorp.example.test",
        investigation_id="inv-1", report_id="r-1", version=1, status="draft",
        generated_at=None, narrative=narrative, evidence=evidence,
    )
    assert data["classification"] == "WATCH"
    assert data["key_findings"] and "203.0.113.21" in data["key_findings"][0]
    assert data["category_evidence"].get("network") == ["E2"]
    descriptions = " ".join(f["description"] for f in data["facts"])
    assert "203.0.113.21" in descriptions and "org-1" not in descriptions and "Tenant" not in descriptions


def test_alert_enrichment_uses_condition_fields_without_inventing():
    occurrence = {"entity": "acmec0rp.example.test", "detail": {"evidence_explanation": "DNS changed."}}
    condition = {"name": "SECURITY_DNS_CHANGE synthetic demo", "severity": "WARNING",
                 "rule": {"kind": "SECURITY", "event_type": "SECURITY_DNS_CHANGE"}, "metadata": {}}
    enriched = _enrich_alert_occurrence(occurrence, condition)
    assert enriched["kind"] == "SECURITY"
    assert enriched["event_type"] == "SECURITY_DNS_CHANGE"
    assert enriched["severity_category"] == "WARNING"
    assert enriched["evidence_explanation"] == "DNS changed."
    bare = _enrich_alert_occurrence({"entity": "x.example.test", "detail": {}}, None)
    assert "kind" not in bare and "event_type" not in bare


def test_scan_identity_reads_brand_and_unique_domains_in_order():
    from app import _scan_identity

    class _ScalarResult:
        def __init__(self, value):
            self._value = value

        def scalar_one_or_none(self):
            return self._value

        def scalars(self):
            return self

        def all(self):
            return ["acmec0rp.example.test", "acmec0rp.example.test", "acmecorp.example.test"]

    class _DB:
        def __init__(self):
            self.calls = 0

        async def execute(self, *args, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return _ScalarResult(SimpleNamespace(brand="acmecorp.example.test"))
            return _ScalarResult(None)

    tenant = SimpleNamespace(
        db=_DB(), organization=SimpleNamespace(id="org-1"),
    )
    brand, domains = asyncio.run(_scan_identity(tenant, "inv-1"))
    assert brand == "acmecorp.example.test"
    assert domains == ["acmec0rp.example.test", "acmecorp.example.test"]
