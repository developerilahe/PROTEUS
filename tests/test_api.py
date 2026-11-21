"""API contract and integration tests for PROTEUS."""
from __future__ import annotations

import asyncio
from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from app import app
from core.schemas import (
    ScanRequest,
    ScanResponse,
    ScanProgress,
    ScanResults,
    ScanStatus,
    Tier,
    Status,
    FindingSchema,
    SignalSchema,
    CandidateSchema,
    DnsFactsSchema,
    GeoPointSchema,
    ClusterSchema,
    ImpactSchema,
)


client = TestClient(app)


def test_schema_scan_request_defaults():
    req = ScanRequest(brand="example.com")
    assert req.brand == "example.com"
    assert req.scan_pass == 1
    assert req.online_enrich is False
    assert req.inspect_websites is False
    assert req.allowlist == []


def test_schema_scan_response():
    resp = ScanResponse(scan_id="00000000-0000-0000-0000-000000000000", status=ScanStatus.PENDING, message="ok")
    assert isinstance(resp.scan_id, UUID)


def test_schema_signal():
    s = SignalSchema(key="test", label="Test Signal", points=10, evidence="evidence")
    assert s.key == "test"
    assert s.points == 10


def test_schema_candidate():
    c = CandidateSchema(
        domain="test.com",
        ascii_form="test.com",
        registrable="test.com",
        family="test",
        rule="test_rule",
        technique="test_technique",
        importance="High",
        weight=70,
        provenance={"index": "0"},
    )
    assert c.technique == "test_technique"
    assert c.provenance["index"] == "0"


def test_schema_dns_facts():
    f = DnsFactsSchema(
        a_records=["1.2.3.4"],
        mx_records=["10 mail.test.com"],
        created_days_ago=30,
        registrar="test registrar",
        source="OFFLINE FIXTURE",
    )
    assert f.is_live is True
    assert f.is_mail_enabled is True
    assert f.a_records == ["1.2.3.4"]


def test_schema_finding():
    c = CandidateSchema(
        domain="test.com",
        ascii_form="test.com",
        registrable="test.com",
        family="combosquat",
        rule="brand_lure",
        technique="combosquatting",
        importance="High",
        weight=75,
    )
    f = FindingSchema(
        brand="example.com",
        candidate=c,
        facts=DnsFactsSchema(a_records=["1.2.3.4"], is_live=True, is_mail_enabled=False),
        signals=[SignalSchema(key="a_record", label="Live DNS", points=5)],
        tier=Tier.CRITICAL,
        score=80,
        similarity_pct=95,
        mutation_type="Combosquatting",
        status=Status.LIVE_INFRA,
    )
    assert f.tier == Tier.CRITICAL
    assert f.status == Status.LIVE_INFRA
    assert f.candidate.technique == "combosquatting"


def test_schema_geo_point():
    g = GeoPointSchema(
        code="US",
        name="United States",
        coords=[0.5, 0.5],
        count=10,
        threats=3,
        asns=["AS123"],
        domains=["test.com"],
    )
    assert g.code == "US"
    assert g.threats == 3


def test_schema_cluster():
    c = ClusterSchema(
        ip="1.2.3.4",
        asn="AS123",
        org="Test Org",
        country="US",
        role="Hosting",
        members=[{"domain": "test.com", "tier": "CRITICAL", "score": 80}],
        threats=2,
        confidence=85,
        caveat="Shared hosting",
    )
    assert c.confidence == 85


def test_schema_impact():
    i = ImpactSchema(
        harm_category="Phishing",
        triage_hours=10.5,
        exposure_low="$10,000",
        exposure_high="$30,000",
        defensive_cost="$3,333",
        note="Modeled",
    )
    assert i.triage_hours == 10.5


def test_api_start_scan_returns_scan_id():
    resp = client.post("/api/scan", json={"brand": "acmecorp.com"})
    assert resp.status_code == 200
    data = resp.json()
    assert "scan_id" in data
    assert data["status"] == "pending"
    assert "message" in data
    UUID(data["scan_id"])  # validates UUID format


def test_api_scan_status_pending():
    start = client.post("/api/scan", json={"brand": "acmecorp.com"})
    scan_id = start.json()["scan_id"]
    resp = client.get(f"/api/scan/{scan_id}/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["scan_id"] == scan_id
    assert data["status"] in ("pending", "running", "complete", "failed")
    assert 0 <= data["progress_pct"] <= 100


def test_api_scan_results_not_found():
    fake_id = "00000000-0000-0000-0000-000000000000"
    resp = client.get(f"/api/scan/{fake_id}/results")
    assert resp.status_code == 404


def test_api_scan_results_not_complete():
    """Test that requesting results before complete returns 409 (or 200 if already complete)."""
    start = client.post("/api/scan", json={"brand": "acmecorp.com"})
    scan_id = start.json()["scan_id"]
    resp = client.get(f"/api/scan/{scan_id}/results")
    # Scan may complete very fast in tests; accept either 200 or 409
    assert resp.status_code in (200, 409)


def test_api_export_csv_requires_scan_id():
    resp = client.get("/api/export/csv")
    assert resp.status_code == 422  # missing required query param

    fake_id = "00000000-0000-0000-0000-000000000000"
    resp = client.get(f"/api/export/csv?scan_id={fake_id}")
    assert resp.status_code == 404


def test_api_export_json_requires_scan_id():
    resp = client.get("/api/export/json")
    assert resp.status_code == 422

    fake_id = "00000000-0000-0000-0000-000000000000"
    resp = client.get(f"/api/export/json?scan_id={fake_id}")
    assert resp.status_code == 404


def test_api_takedown_requires_scan_id():
    resp = client.get("/api/takedown/test.com")
    assert resp.status_code == 422

    fake_id = "00000000-0000-0000-0000-000000000000"
    resp = client.get(f"/api/takedown/test.com?scan_id={fake_id}")
    assert resp.status_code == 404


def test_frontend_index_served():
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")


def test_static_assets_served():
    resp = client.get("/static/app.js")
    assert resp.status_code == 200
    assert "javascript" in resp.headers.get("content-type", "")


@pytest.mark.asyncio
async def test_full_scan_completes():
    """Integration test: start scan, poll to completion, verify results structure."""
    start = client.post("/api/scan", json={"brand": "acmecorp.com"})
    assert start.status_code == 200
    scan_id = start.json()["scan_id"]

    # Poll until complete
    for _ in range(30):  # max 30 seconds
        await asyncio.sleep(0.5)
        status_resp = client.get(f"/api/scan/{scan_id}/status")
        assert status_resp.status_code == 200
        status = status_resp.json()
        if status["status"] == "complete":
            break
        if status["status"] == "failed":
            pytest.fail(f"Scan failed: {status.get('error')}")
    else:
        pytest.fail("Scan did not complete in time")

    # Get results
    results_resp = client.get(f"/api/scan/{scan_id}/results")
    assert results_resp.status_code == 200
    results = results_resp.json()

    # Validate structure
    assert results["scan_id"] == scan_id
    assert results["brand"] == "acmecorp.com"
    assert isinstance(results["generated"], int)
    assert isinstance(results["tiers"], dict)
    assert all(t in results["tiers"] for t in ("CRITICAL", "HIGH", "WATCH", "LOW"))
    assert "impact" in results
    assert isinstance(results["findings"], list)
    assert isinstance(results["geo"], list)
    assert isinstance(results["clusters"], list)
    assert "completed_at" in results

    # Validate finding structure if any
    if results["findings"]:
        f = results["findings"][0]
        assert "candidate" in f
        assert "domain" in f["candidate"]
        assert "tier" in f
        assert "score" in f
        assert "signals" in f
        assert f["tier"] in ("CRITICAL", "HIGH", "WATCH", "LOW")
        assert 0 <= f["score"] <= 100


@pytest.mark.asyncio
async def test_scan_with_online_enrich_flag(monkeypatch):
    """Test that online_enrich flag is accepted without public DNS."""
    import app as app_module
    from core.enrichment.models import DomainEnrichment

    class FakeResolver:
        def __init__(self, *args, **kwargs):
            pass

        def resolve(self, domain, registrable):
            return None, DomainEnrichment(domain, registrable,
                                          collection_note="deterministic test")

        def lookup(self, registrable):
            return None

    monkeypatch.setattr(app_module, "DynamicResolver", FakeResolver)
    start = client.post("/api/scan", json={"brand": "acmecorp.com", "online_enrich": True})
    assert start.status_code == 200
    scan_id = start.json()["scan_id"]

    for _ in range(30):
        await asyncio.sleep(0.5)
        status_resp = client.get(f"/api/scan/{scan_id}/status")
        if status_resp.json()["status"] == "complete":
            break

    results_resp = client.get(f"/api/scan/{scan_id}/results")
    assert results_resp.status_code == 200


@pytest.mark.asyncio
async def test_scan_with_inspect_flag():
    """Test that inspect_websites flag is accepted (simulated for now)."""
    start = client.post("/api/scan", json={"brand": "acmecorp.com", "inspect_websites": True})
    assert start.status_code == 200
    scan_id = start.json()["scan_id"]

    for _ in range(30):
        await asyncio.sleep(0.5)
        status_resp = client.get(f"/api/scan/{scan_id}/status")
        if status_resp.json()["status"] == "complete":
            break

    results_resp = client.get(f"/api/scan/{scan_id}/results")
    assert results_resp.status_code == 200


@pytest.mark.asyncio
async def test_scan_pass_2_drift_check():
    """Test scan_pass=2 triggers drift check logic."""
    start = client.post("/api/scan", json={"brand": "acmecorp.com", "scan_pass": 2})
    assert start.status_code == 200
    scan_id = start.json()["scan_id"]

    for _ in range(30):
        await asyncio.sleep(0.5)
        status_resp = client.get(f"/api/scan/{scan_id}/status")
        if status_resp.json()["status"] == "complete":
            break

    results_resp = client.get(f"/api/scan/{scan_id}/results")
    assert results_resp.status_code == 200
    results = results_resp.json()
    assert results["scan_pass"] == 2


@pytest.mark.asyncio
async def test_exports_work_after_scan():
    """Test CSV/JSON export endpoints work with scan_id."""
    start = client.post("/api/scan", json={"brand": "acmecorp.com"})
    scan_id = start.json()["scan_id"]

    for _ in range(30):
        await asyncio.sleep(0.5)
        status_resp = client.get(f"/api/scan/{scan_id}/status")
        if status_resp.json()["status"] == "complete":
            break

    csv_resp = client.get(f"/api/export/csv?scan_id={scan_id}")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers.get("content-type", "")
    assert "domain,ascii_form" in csv_resp.text

    json_resp = client.get(f"/api/export/json?scan_id={scan_id}")
    assert json_resp.status_code == 200
    assert "application/json" in json_resp.headers.get("content-type", "")
    assert "findings" in json_resp.text