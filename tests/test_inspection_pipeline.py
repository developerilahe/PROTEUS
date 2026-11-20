"""End-to-end tests for the complete scan pipeline with website inspection.

Tests cover:
- Orchestrator inspecting prioritized findings with mocked browser
- Full scan pipeline via TestClient with inspect_websites=True
- Inspection failures don't terminate the scan
- Screenshot retrieval authorization (allowlisted mechanism)

Uses mocked browser and local FastAPI TestClient. Never contacts external
or malicious domains.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from core.inspection.browser import BrowserService, navigation_result_to_schema
from core.inspection.models import EvidenceItem, EvidenceStatus, InspectionConfig
from core.inspection.orchestrator import InspectionOrchestrator
from core.models import Candidate, DnsFacts, Finding, Signal
from core.schemas import InspectionResultSchema


# ============================================================================
# Helpers
# ============================================================================


def _make_finding(domain: str, live: bool = True, score: int = 70) -> Finding:
    """Create a Finding with optional live DNS facts."""
    facts = None
    if live:
        facts = DnsFacts(a_records=("1.2.3.4",), mx_records=("10 mail.example.com",))
    candidate = Candidate(
        domain=domain,
        ascii_form=domain,
        registrable=domain,
        family=domain.split(".")[0],
        rule="typo_plus_keyword",
        technique="brand_typo_keyword",
        importance="High",
        weight=70,
        provenance=(("rule", "typo_plus_keyword"),),
    )
    signal = Signal(key="test_signal", label="Test signal", points=score)
    return Finding(
        brand="example.com",
        candidate=candidate,
        facts=facts,
        signals=(signal,),
    )


def _make_inspection_schema(domain: str) -> InspectionResultSchema:
    """Create a minimal InspectionResultSchema for testing."""
    return InspectionResultSchema(
        domain=domain,
        url=f"http://{domain}/",
        final_url=f"http://{domain}/",
        title="Test Page",
        visible_text="Welcome to test page",
        metadata={"generator": "test"},
        brand_mentions=["example.com"],
        images=[],
        forms=[
            {
                "form_index": 0,
                "action": "/login",
                "method": "POST",
                "external_destination": False,
                "destination_domain": None,
                "form_type": "login",
                "fields": [
                    {"name": "username", "type": "text"},
                    {"name": "password", "type": "password"},
                ],
            },
        ],
        redirects=[],
        screenshots={},
        errors=[],
        timestamp=datetime.now(timezone.utc),
        inspection_duration_ms=150,
    )


# ============================================================================
# Orchestrator tests (mocked browser)
# ============================================================================


@pytest.mark.asyncio
async def test_orchestrator_inspects_eligible_findings() -> None:
    """Only live-DNS findings are inspected, up to max_inspections."""
    browser = BrowserService()
    orch = InspectionOrchestrator(browser_service=browser, max_inspections=5)

    findings = [
        _make_finding("live1.example.com", live=True),
        _make_finding("live2.example.com", live=True),
        _make_finding("dead.example.com", live=False),  # skipped
    ]

    async def fake_inspect(url: str, brand: str | None = None):
        from core.inspection.models import NavigationResult

        return NavigationResult(
            url=url,
            final_url=url,
            title=EvidenceItem("DOM", 1.0, EvidenceStatus.OBSERVED, "Page"),
            visible_text=EvidenceItem("DOM", 1.0, EvidenceStatus.OBSERVED, "Text"),
            metadata=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, {}),
            brand_mentions=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
            forms=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
            redirects=EvidenceItem("browser event", 1.0, EvidenceStatus.NOT_FOUND, []),
            screenshots=EvidenceItem("browser event", 1.0, EvidenceStatus.NOT_FOUND, {}),
            images=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
            errors=EvidenceItem("browser event", 1.0, EvidenceStatus.NOT_FOUND, []),
            duration_ms=100,
            inspection_started_at=1.0,
        )

    browser.inspect = fake_inspect  # type: ignore[method-assign]

    results = await orch.inspect_findings(findings=findings, brand="example.com")

    assert "live1.example.com" in results
    assert "live2.example.com" in results
    assert "dead.example.com" not in results  # not live, skipped


@pytest.mark.asyncio
async def test_orchestrator_respects_max_inspections() -> None:
    """max_inspections caps the number of inspections performed."""
    browser = BrowserService()
    orch = InspectionOrchestrator(browser_service=browser, max_inspections=1)

    findings = [
        _make_finding("live1.example.com", live=True),
        _make_finding("live2.example.com", live=True),
    ]

    async def fake_inspect(url: str, brand: str | None = None):
        from core.inspection.models import NavigationResult

        return NavigationResult(
            url=url,
            final_url=url,
            title=EvidenceItem("DOM", 1.0, EvidenceStatus.OBSERVED, "Page"),
            visible_text=EvidenceItem("DOM", 1.0, EvidenceStatus.OBSERVED, "Text"),
            metadata=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, {}),
            brand_mentions=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
            forms=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
            redirects=EvidenceItem("browser event", 1.0, EvidenceStatus.NOT_FOUND, []),
            screenshots=EvidenceItem("browser event", 1.0, EvidenceStatus.NOT_FOUND, {}),
            images=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
            errors=EvidenceItem("browser event", 1.0, EvidenceStatus.NOT_FOUND, []),
            duration_ms=100,
            inspection_started_at=1.0,
        )

    browser.inspect = fake_inspect  # type: ignore[method-assign]

    results = await orch.inspect_findings(findings=findings, brand="example.com")

    assert len(results) == 1  # capped at 1


@pytest.mark.asyncio
async def test_orchestrator_inspection_failure_does_not_kill_scan() -> None:
    """A failed inspection is recorded as error evidence, not treated as safe."""
    browser = BrowserService()
    orch = InspectionOrchestrator(browser_service=browser, max_inspections=5)

    findings = [_make_finding("fail.example.com", live=True)]

    async def failing_inspect(url: str, brand: str | None = None):
        raise RuntimeError("browser crashed")

    browser.inspect = failing_inspect  # type: ignore[method-assign]

    results = await orch.inspect_findings(findings=findings, brand="example.com")

    assert "fail.example.com" in results
    result = results["fail.example.com"]
    assert result.errors  # failure recorded as evidence
    assert "browser crashed" in result.errors[0]
    assert result.title is None  # schema still valid


# ============================================================================
# Full pipeline tests via TestClient (async)
# ============================================================================


@pytest.mark.asyncio
async def test_scan_with_inspect_websites_true_includes_inspection() -> None:
    """POST /api/scan with inspect_websites=True returns findings with inspection data."""
    from app import app

    client = TestClient(app)

    # Mock core.permutations.generate to return a known domain
    from core import permutations as perm_module

    original_generate = perm_module.generate

    def mock_generate(brand: str, max_candidates: int = 2000):
        from core.models import Candidate

        return [
            Candidate(
                domain="login.example.com",
                ascii_form="login.example.com",
                registrable="login.example.com",
                family="example",
                rule="brand_plus_keyword",
                technique="brand_plus_service",
                importance="High",
                weight=80,
                provenance=(("rule", "brand_plus_service"),),
            )
        ]

    perm_module.generate = mock_generate

    import app as app_module

    app_module.generate = mock_generate

    # Mock the orchestrator's inspect_findings to return inspection data
    mock_orch = MagicMock()
    mock_orch.inspect_findings = AsyncMock(
        return_value={
            "login.example.com": _make_inspection_schema("login.example.com"),
        }
    )
    mock_orch.max_inspections = 20

    # Override module-level globals before making the request
    app_module.inspection_orchestrator = mock_orch
    app_module.browser_service = MagicMock()

    try:
        resp = client.post(
            "/api/scan",
            json={"brand": "example.com", "inspect_websites": True},
        )
        assert resp.status_code == 200
        scan_id = resp.json()["scan_id"]

        # Wait for scan to complete (async background task)
        await asyncio.sleep(0.2)
        for _ in range(100):
            status_resp = client.get(f"/api/scan/{scan_id}/status")
            status = status_resp.json()
            if status["status"] == "complete":
                break
            await asyncio.sleep(0.1)

        results_resp = client.get(f"/api/scan/{scan_id}/results")
        assert results_resp.status_code == 200
        results = results_resp.json()

        # Find the finding with inspection data
        login_finding = None
        for f in results["findings"]:
            if f["candidate"]["domain"] == "login.example.com":
                login_finding = f
                break

        assert login_finding is not None, "login.example.com finding not found"
        assert login_finding["inspection"] is not None
        assert login_finding["inspection"]["title"] == "Test Page"
        assert login_finding["inspection"]["brand_mentions"] == ["example.com"]
        assert len(login_finding["inspection"]["forms"]) == 1
        assert login_finding["inspection"]["forms"][0]["form_type"] == "login"
    finally:
        perm_module.generate = original_generate


@pytest.mark.asyncio
async def test_scan_with_inspect_websites_false_no_inspection() -> None:
    """POST /api/scan with inspect_websites=False returns findings without inspection data."""
    from app import app

    client = TestClient(app)

    resp = client.post(
        "/api/scan",
        json={"brand": "example.com", "inspect_websites": False},
    )
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    await asyncio.sleep(0.2)
    for _ in range(100):
        status_resp = client.get(f"/api/scan/{scan_id}/status")
        status = status_resp.json()
        if status["status"] == "complete":
            break
        await asyncio.sleep(0.1)

    results_resp = client.get(f"/api/scan/{scan_id}/results")
    assert results_resp.status_code == 200
    results = results_resp.json()

    for f in results["findings"]:
        assert f["inspection"] is None


@pytest.mark.asyncio
async def test_screenshot_retrieval_requires_authorization() -> None:
    """Screenshot endpoint rejects requests without a matching scan finding."""
    from app import app

    client = TestClient(app)

    # Try to access a screenshot without it belonging to any scan finding
    resp = client.get("/api/screenshot/00000000-0000-0000-0000-000000000000/fake-ref-id")
    assert resp.status_code in (403, 404)


@pytest.mark.asyncio
async def test_scan_job_includes_inspection_flag() -> None:
    """Scan results include the inspect_websites flag."""
    from app import app

    client = TestClient(app)

    resp = client.post(
        "/api/scan",
        json={"brand": "example.com", "inspect_websites": True},
    )
    assert resp.status_code == 200
    scan_id = resp.json()["scan_id"]

    await asyncio.sleep(0.2)
    for _ in range(100):
        status_resp = client.get(f"/api/scan/{scan_id}/status")
        status = status_resp.json()
        if status["status"] == "complete":
            break
        await asyncio.sleep(0.1)

    results_resp = client.get(f"/api/scan/{scan_id}/results")
    assert results_resp.status_code == 200
    results = results_resp.json()
    assert results["inspect_websites"] is True
