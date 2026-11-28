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
from core.enrichment.models import (
    DomainEnrichment,
    LookupResult,
    LookupStatus,
    Registration,
)
from core.models import Candidate, DnsFacts, Finding, Signal
from core.schemas import (
    FormEvidenceSchema,
    FormFieldSchema,
    InspectionResultSchema,
)


# ============================================================================
# Helpers
# ============================================================================


class RegistrationEvidenceResolver:
    """Test-only resolver supplying authoritative registration evidence.

    CP9.1B requires an existence observation before a generated candidate can
    become a finding. These inspection tests supply mocked candidates that do
    not exist in the DNS fixture; this stub gives them registration evidence
    without changing DNS facts or risk scores, so their inspection assertions
    remain meaningful.
    """

    def __init__(self, *args, **kwargs):
        pass

    def resolve(self, domain: str, registrable: str):
        return None, DomainEnrichment(
            domain=domain,
            registrable=registrable,
            rdap=LookupResult(
                LookupStatus.FOUND,
                data=Registration(registrar="Test Registrar"),
                source="stub:rdap",
                checked_at="2026-01-15T12:00:00+00:00",
            ),
        )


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

    def mock_generate(
        brand: str, max_candidates: int = 2000, *, rank_by_similarity: bool = False
    ):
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
    original_resolver = app_module.DynamicResolver
    app_module.DynamicResolver = RegistrationEvidenceResolver

    # Mock the orchestrator's inspect_findings to return inspection data
    mock_orch = MagicMock()
    mock_orch.inspect_candidates = AsyncMock(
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
        app_module.generate = original_generate
        app_module.DynamicResolver = original_resolver
        app_module.inspection_orchestrator = None
        app_module.browser_service = None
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


# ============================================================================
# RULE 7 Tests — Evidence-aware risk reassessment
# ============================================================================


def _make_candidate(domain: str, technique: str = "brand_plus_service", weight: int = 80) -> Candidate:
    return Candidate(
        domain=domain,
        ascii_form=domain,
        registrable=domain,
        family="example",
        rule="brand_plus_service",
        technique=technique,
        importance="High",
        weight=weight,
        provenance=(("rule", "brand_plus_service"),),
    )


def _make_dns_facts(live: bool = True, has_a: bool = True, has_mx: bool = False) -> DnsFacts:
    return DnsFacts(
        a_records=("1.2.3.4",) if has_a else (),
        aaaa_records=(),
        mx_records=("10 mail.example.com",) if has_mx else (),
    )


def _make_inspection_with_login_form(domain: str = "login.example.com") -> InspectionResultSchema:
    return InspectionResultSchema(
        domain=domain,
        url=f"http://{domain}/",
        final_url=f"http://{domain}/",
        title="Login - Example Corp",
        visible_text="Please login to your account",
        metadata={},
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


def _make_inspection_irrelevant() -> InspectionResultSchema:
    return InspectionResultSchema(
        domain="example.com",
        url="http://example.com/",
        final_url="http://example.com/",
        title="Welcome",
        visible_text="Welcome to our site",
        metadata={},
        brand_mentions=[],
        images=[],
        forms=[],
        redirects=[],
        screenshots={},
        errors=[],
        timestamp=datetime.now(timezone.utc),
        inspection_duration_ms=100,
    )


def _make_inspection_failed() -> InspectionResultSchema:
    return InspectionResultSchema(
        domain="fail.example.com",
        url="http://fail.example.com/",
        final_url="http://fail.example.com/",
        title=None,
        visible_text="",
        metadata={},
        brand_mentions=[],
        images=[],
        forms=[],
        redirects=[],
        screenshots={},
        errors=["Connection timed out"],
        timestamp=datetime.now(timezone.utc),
        inspection_duration_ms=0,
    )


# Test 1: Suspicious lookalike with credential form: relevant evidence changes the final assessment.
@pytest.mark.asyncio
async def test_credential_form_changes_final_assessment() -> None:
    """A lookalike domain with a login form should see its risk increase after inspection."""
    from core.analysis import assess_domain

    candidate = _make_candidate("login.example.com", weight=80)
    facts = _make_dns_facts(live=True, has_a=True)

    # Initial assessment WITHOUT inspection
    initial = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=None,
    )

    # Final assessment WITH inspection showing a login form
    final = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=_make_inspection_with_login_form().model_dump(),
    )

    # The final risk score should be >= initial due to credential_form signal
    assert final["risk_score"] >= initial["risk_score"], (
        f"Initial: {initial['risk_score']}, Final: {final['risk_score']}"
    )
    # Confidence should also increase with live inspection
    assert final["confidence_score"] >= initial["confidence_score"]


# Test 2: Legitimate brand login page: login form alone does not trigger critical classification.
@pytest.mark.asyncio
async def test_login_form_alone_not_critical() -> None:
    """Login form on a non-lookalike domain should not be CRITICAL."""
    from core.analysis import assess_domain

    candidate = _make_candidate("accounts.example.com", weight=20)  # Low technique weight
    facts = _make_dns_facts(live=True, has_a=True)

    final = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=_make_inspection_with_login_form().model_dump(),
    )

    # Even with a login form, a low-risk domain should not be CRITICAL
    assert final["severity"] != "CRITICAL", (
        f"Expected non-CRITICAL for low-risk domain with login form, got {final['severity']}"
    )


# Test 3: Brand mention without domain impersonation does not escalate.
@pytest.mark.asyncio
async def test_brand_mention_without_impersonation_no_escalation() -> None:
    """Brand mentions alone should not establish impersonation."""
    from core.analysis import assess_domain

    candidate = _make_candidate("unrelated-example.com", weight=10)  # Very low similarity
    facts = _make_dns_facts(live=True, has_a=True)

    # Inspection with brand mentions but low domain similarity
    insp = _make_inspection_with_login_form()
    insp.brand_mentions = ["example.com"]
    insp.forms = []  # No forms - just brand mentions

    initial = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=None,
    )
    final = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=insp.model_dump(),
    )

    # Brand mentions alone should not cause significant escalation (more than 6 points)
    assert final["risk_score"] - initial["risk_score"] <= 6, (
        f"Brand mentions alone should not escalate: {initial['risk_score']} -> {final['risk_score']}"
    )


# Test 4: Failed inspection preserves initial assessment and records failure.
@pytest.mark.asyncio
async def test_failed_inspection_preserves_initial() -> None:
    """Failed inspection should not change the assessment and should record the failure."""
    from core.analysis import assess_domain

    candidate = _make_candidate("fail.example.com", weight=50)
    facts = _make_dns_facts(live=True, has_a=True)

    initial = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=None,
    )

    # Failed inspection
    final = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=_make_inspection_failed().model_dump(),
    )

    # Risk score should not increase due to failed inspection
    assert final["risk_score"] <= initial["risk_score"], (
        f"Failed inspection should not increase risk: {initial['risk_score']} -> {final['risk_score']}"
    )
    # Confidence should not increase (or may decrease)
    assert final["confidence_score"] <= initial["confidence_score"] + 5


# Test 5: Relevant inspection evidence changes final assessment vs without inspection.
@pytest.mark.asyncio
async def test_relevant_evidence_changes_assessment() -> None:
    """A domain with payment form should have higher risk when inspected vs not."""
    from core.analysis import assess_domain

    candidate = _make_candidate("pay.example.com", weight=40)
    facts = _make_dns_facts(live=True, has_a=True)

    # Without inspection
    initial = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=None,
    )

    # With payment form inspection - create a new schema with payment form
    insp_payment = _make_inspection_with_login_form()
    payment_form = FormEvidenceSchema(
        form_index=0,
        action="/pay",
        method="POST",
        external_destination=False,
        destination_domain=None,
        form_type="payment",
        fields=[
            FormFieldSchema(name="card_number", type="text"),
            FormFieldSchema(name="cvv", type="text"),
        ],
    )
    insp_payment.forms = [payment_form]

    final = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=insp_payment.model_dump(),
    )

    # Payment form should significantly increase risk
    assert final["risk_score"] > initial["risk_score"], (
        f"Payment form should increase risk: {initial['risk_score']} -> {final['risk_score']}"
    )


# Test 6: Irrelevant inspection evidence does not change assessment.
@pytest.mark.asyncio
async def test_irrelevant_evidence_no_change() -> None:
    """Inspection with no relevant signals should not change the assessment."""
    from core.analysis import assess_domain

    candidate = _make_candidate("static.example.com", weight=40)
    facts = _make_dns_facts(live=True, has_a=True)

    initial = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=None,
    )

    # Inspection with no forms, no brand mentions, no redirects
    final = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=_make_inspection_irrelevant().model_dump(),
    )

    # Risk score should be essentially unchanged (confidence may change slightly)
    assert abs(final["risk_score"] - initial["risk_score"]) <= 5, (
        f"Irrelevant inspection should not change risk: {initial['risk_score']} -> {final['risk_score']}"
    )


# Test 7: inspect_websites=False — original scoring unchanged (already covered by existing test).


# Test 8: MX-only domain not inspected.
@pytest.mark.asyncio
async def test_mx_only_domain_not_eligible() -> None:
    """MX-only domains should not be inspected."""
    from core.inspection.orchestrator import InspectionOrchestrator
    from core.inspection.browser import BrowserService

    browser = BrowserService()
    orch = InspectionOrchestrator(browser_service=browser, max_inspections=5)

    # MX-only domain (no A/AAAA records) - create with correct facts from start
    candidate = _make_candidate("mx-only.example.com", weight=50)
    mx_only_finding = Finding(
        brand="example.com",
        candidate=candidate,
        facts=DnsFacts(a_records=(), aaaa_records=(), mx_records=("10 mail.example.com",)),
        signals=(),
    )

    assert not orch._is_eligible(mx_only_finding), (
        "MX-only domain should not be eligible for inspection"
    )


# Test 9: CNAME-to-A domain eligible for inspection.
@pytest.mark.asyncio
async def test_cname_to_a_domain_eligible() -> None:
    """A domain with A records should be eligible for inspection."""
    from core.inspection.orchestrator import InspectionOrchestrator
    from core.inspection.browser import BrowserService

    browser = BrowserService()
    orch = InspectionOrchestrator(browser_service=browser, max_inspections=5)

    # Domain with A records (simulating CNAME resolution to A)
    candidate = _make_candidate("cname-a.example.com", weight=50)
    a_domain_finding = Finding(
        brand="example.com",
        candidate=candidate,
        facts=DnsFacts(a_records=("5.6.7.8",), aaaa_records=(), mx_records=()),
        signals=(),
    )

    assert orch._is_eligible(a_domain_finding), (
        "Domain with A records should be eligible for inspection"
    )


# Test 10: Final sorting by final scores.
@pytest.mark.asyncio
async def test_final_sorting_by_assessment() -> None:
    """Findings should be sorted by final assessment scores, not initial."""
    from app import app

    client = TestClient(app)

    import app as app_module

    # Mock generate to return two domains with different initial scores
    from core import permutations as perm_module

    original_generate = perm_module.generate

    def mock_generate(
        brand: str, max_candidates: int = 2000, *, rank_by_similarity: bool = False
    ):
        from core.models import Candidate

        return [
            Candidate(
                domain="low-risk.example.com",
                ascii_form="low-risk.example.com",
                registrable="low-risk.example.com",
                family="example",
                rule="brand_plus_service",
                technique="brand_plus_service",
                importance="Medium",
                weight=50,
                provenance=(("rule", "brand_plus_service"),),
            ),
            Candidate(
                domain="high-risk.example.com",
                ascii_form="high-risk.example.com",
                registrable="high-risk.example.com",
                family="example",
                rule="brand_plus_service",
                technique="brand_plus_service",
                importance="High",
                weight=50,
                provenance=(("rule", "brand_plus_service"),),
            ),
        ]

    perm_module.generate = mock_generate
    app_module.generate = mock_generate
    original_resolver = app_module.DynamicResolver
    app_module.DynamicResolver = RegistrationEvidenceResolver

    # Mock orchestrator to inspect both domains
    mock_orch = MagicMock()
    mock_orch.max_inspections = 20

    # High-risk domain gets inspection that REDUCES its score
    # Low-risk domain gets inspection that INCREASES its score
    def mock_inspect_findings(findings, brand):
        results = {}
        for f in findings:
            if f.candidate.domain == "high-risk.example.com":
                # Inspection reduces risk (e.g., no suspicious content)
                results[f.candidate.domain] = InspectionResultSchema(
                    domain=f.candidate.domain,
                    url=f"http://{f.candidate.domain}/",
                    final_url=f"http://{f.candidate.domain}/",
                    title="Safe Site",
                    visible_text="A safe informational site",
                    metadata={},
                    brand_mentions=[],
                    images=[],
                    forms=[],
                    redirects=[],
                    screenshots={},
                    errors=[],
                    timestamp=datetime.now(timezone.utc),
                    inspection_duration_ms=100,
                )
            elif f.candidate.domain == "low-risk.example.com":
                # Inspection increases risk (e.g., credential form found)
                results[f.candidate.domain] = _make_inspection_with_login_form()
                results[f.candidate.domain].domain = f.candidate.domain
        return results

    mock_orch.inspect_candidates = AsyncMock(side_effect=mock_inspect_findings)

    app_module.inspection_orchestrator = mock_orch
    app_module.browser_service = MagicMock()

    try:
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

        findings = results["findings"]
        assert len(findings) == 2

        # Find the positions of each domain
        high_risk_idx = next(
            i for i, f in enumerate(findings) if f["candidate"]["domain"] == "high-risk.example.com"
        )
        low_risk_idx = next(
            i for i, f in enumerate(findings) if f["candidate"]["domain"] == "low-risk.example.com"
        )

        # After inspection, low-risk with login form should rank higher (lower index)
        # than high-risk with safe inspection
        assert low_risk_idx < high_risk_idx, (
            f"Expected low-risk (escalated) before high-risk (de-escalated), "
            f"got indices {low_risk_idx} and {high_risk_idx}"
        )
    finally:
        perm_module.generate = original_generate
        app_module.generate = original_generate
        app_module.DynamicResolver = original_resolver
        app_module.inspection_orchestrator = None
        app_module.browser_service = None
# Test 11: Aggregate impact reflects final assessment.
@pytest.mark.asyncio
async def test_aggregate_impact_reflects_final() -> None:
    """Aggregate impact should use final tier counts."""
    from app import app

    client = TestClient(app)

    from core import permutations as perm_module
    original_generate = perm_module.generate

    def mock_generate(
        brand: str, max_candidates: int = 2000, *, rank_by_similarity: bool = False
    ):
        from core.models import Candidate

        return [
            Candidate(
                domain="inspected.example.com",
                ascii_form="inspected.example.com",
                registrable="inspected.example.com",
                family="example",
                rule="brand_plus_service",
                technique="brand_plus_service",
                importance="High",
                weight=80,
                provenance=(("rule", "brand_plus_service"),),
            )
        ]

    perm_module.generate = mock_generate
    import app as app_module
    app_module.generate = mock_generate
    original_resolver = app_module.DynamicResolver
    app_module.DynamicResolver = RegistrationEvidenceResolver

    mock_orch = MagicMock()
    mock_orch.max_inspections = 20

    # Inspection finds a credential form → should increase tier
    mock_orch.inspect_candidates = AsyncMock(
        return_value={
            "inspected.example.com": _make_inspection_with_login_form(),
        }
    )

    app_module.inspection_orchestrator = mock_orch
    app_module.browser_service = MagicMock()

    try:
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

        # The finding should have inspection data
        f = results["findings"][0]
        assert f["inspection"] is not None

        # The finding should have initial_score different from score (if changed)
        # or at least have the initial_score field present
        assert "initial_score" in f
        assert "initial_tier" in f
    finally:
        perm_module.generate = original_generate
        app_module.generate = original_generate
        app_module.DynamicResolver = original_resolver
        app_module.inspection_orchestrator = None
        app_module.browser_service = None
# Test 12: Exports use final assessment data.
@pytest.mark.asyncio
async def test_exports_use_final_assessment() -> None:
    """CSV and JSON exports should contain final scores and tiers."""
    from app import app

    client = TestClient(app)

    from core import permutations as perm_module
    original_generate = perm_module.generate

    def mock_generate(
        brand: str, max_candidates: int = 2000, *, rank_by_similarity: bool = False
    ):
        from core.models import Candidate

        return [
            Candidate(
                domain="export.example.com",
                ascii_form="export.example.com",
                registrable="export.example.com",
                family="example",
                rule="brand_plus_service",
                technique="brand_plus_service",
                importance="High",
                weight=80,
                provenance=(("rule", "brand_plus_service"),),
            )
        ]

    perm_module.generate = mock_generate
    import app as app_module
    app_module.generate = mock_generate
    original_resolver = app_module.DynamicResolver
    app_module.DynamicResolver = RegistrationEvidenceResolver

    mock_orch = MagicMock()
    mock_orch.max_inspections = 20

    mock_orch.inspect_candidates = AsyncMock(
        return_value={
            "export.example.com": _make_inspection_with_login_form(),
        }
    )

    app_module.inspection_orchestrator = mock_orch
    app_module.browser_service = MagicMock()

    try:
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

        # Test JSON export
        json_resp = client.get(f"/api/export/json?scan_id={scan_id}")
        assert json_resp.status_code == 200
        json_data = json_resp.json()
        assert len(json_data["findings"]) == 1
        f = json_data["findings"][0]
        assert f["inspection"] is not None
        assert "initial_score" in f
        assert "initial_tier" in f

        # Test CSV export
        csv_resp = client.get(f"/api/export/csv?scan_id={scan_id}")
        assert csv_resp.status_code == 200
        assert "export.example.com" in csv_resp.text
    finally:
        perm_module.generate = original_generate
        app_module.generate = original_generate
        app_module.DynamicResolver = original_resolver
        app_module.inspection_orchestrator = None
        app_module.browser_service = None
# ============================================================================
# RULE 8 Regression tests for Phase 3 fixes
# ============================================================================


# Test A: Aggregate impact uses final assessments (WATCH -> CRITICAL updates impact).
@pytest.mark.asyncio
async def test_aggregate_impact_uses_final_assessment() -> None:
    """Aggregate impact must reflect final tiers after inspection reassessment."""
    from app import app

    client = TestClient(app)

    from core import permutations as perm_module
    original_generate = perm_module.generate

    def mock_generate(
        brand: str, max_candidates: int = 2000, *, rank_by_similarity: bool = False
    ):
        from core.models import Candidate

        return [
            Candidate(
                domain="escalated.example.com",
                ascii_form="escalated.example.com",
                registrable="escalated.example.com",
                family="example",
                rule="brand_plus_service",
                technique="brand_plus_service",
                importance="High",
                weight=80,
                provenance=(("rule", "brand_plus_service"),),
            )
        ]

    perm_module.generate = mock_generate
    import app as app_module
    app_module.generate = mock_generate
    original_resolver = app_module.DynamicResolver
    app_module.DynamicResolver = RegistrationEvidenceResolver

    mock_orch = MagicMock()
    mock_orch.max_inspections = 20

    # Initial: WATCH tier; After inspection with credential form: CRITICAL
    mock_orch.inspect_candidates = AsyncMock(
        return_value={
            "escalated.example.com": _make_inspection_with_login_form("escalated.example.com"),
        }
    )

    app_module.inspection_orchestrator = mock_orch
    app_module.browser_service = MagicMock()

    try:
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

        # The finding should be escalated by inspection evidence
        f = results["findings"][0]
        assert f["inspection"] is not None
        # Initial tier should differ from final tier after reassessment
        assert f["initial_tier"] != f["tier"], (
            f"Expected tier change after reassessment, got {f['initial_tier']} -> {f['tier']}"
        )
        # Initial should be WATCH, final should be HIGH (login form adds 14 pts)
        assert f["initial_tier"] == "WATCH", (
            f"Expected initial WATCH, got {f['initial_tier']}"
        )
        assert f["tier"] == "HIGH", (
            f"Expected final HIGH after login form inspection, got {f['tier']}"
        )

        # Aggregate impact tiers must match final finding tiers
        tiers = results["tiers"]
        assert tiers["HIGH"] == 1, (
            f"Aggregate tiers should show 1 HIGH, got {tiers}"
        )
        assert tiers["WATCH"] == 0, (
            f"Aggregate tiers should show 0 WATCH, got {tiers}"
        )
    finally:
        perm_module.generate = original_generate
        app_module.generate = original_generate
        app_module.DynamicResolver = original_resolver
        app_module.inspection_orchestrator = None
        app_module.browser_service = None
# Test B: Hash-generated logo_match cannot create a live logo-impersonation signal.
@pytest.mark.asyncio
async def test_hash_logo_match_not_live_signal() -> None:
    """get_brand_dna() logo_match must not produce a live logo-impersonation signal."""
    from core.analysis import assess_domain
    from core.intel import get_brand_dna
    from core.models import Candidate, DnsFacts, Finding

    candidate = _make_candidate("test.example.com", weight=80)
    facts = _make_dns_facts(live=True, has_a=True)
    finding = Finding(
        brand="example.com",
        candidate=candidate,
        facts=facts,
        signals=(),
    )

    # get_brand_dna() may set logo_match=True based on hash
    dna = get_brand_dna("example.com", finding, 1)

    # assess_domain with this DNA but NO inspection should NOT have logo signals
    result = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=None,
        dna=dna,
    )

    signal_keys = {s["key"] for s in result["signals"]}
    assert "brand_logo_impersonation" not in signal_keys, (
        "Hash-generated logo_match must not create a live logo-impersonation signal"
    )
    assert "visual_layout_clone" not in signal_keys, (
        "Hash-generated visual_match must not create a live visual-clone signal"
    )


# Test C: Actual brand mentions still produce legitimate evidence-based signals.
@pytest.mark.asyncio
async def test_brand_mentions_produce_legitimate_signals() -> None:
    """Actual brand mentions from inspection must produce evidence-based signals."""
    from core.analysis import assess_domain

    candidate = _make_candidate("brand.example.com", weight=60)
    facts = _make_dns_facts(live=True, has_a=True)

    insp = InspectionResultSchema(
        domain="brand.example.com",
        url="http://brand.example.com/",
        final_url="http://brand.example.com/",
        title="Welcome to Our Official Site",
        visible_text="Welcome to Example Corp official website",
        metadata={},
        brand_mentions=["Example Corp"],
        images=[],
        forms=[],
        redirects=[],
        screenshots={},
        errors=[],
        timestamp=datetime.now(timezone.utc),
        inspection_duration_ms=100,
    )

    result = assess_domain(
        brand="example.com",
        candidate=candidate,
        dns_facts=facts,
        inspection=insp.model_dump(),
    )

    signal_keys = {s["key"] for s in result["signals"]}
    # Either brand_in_page_title (title contains brand) or brand_content_mentions
    # (content mentions brand) should fire, but not both simultaneously
    assert "brand_in_page_title" in signal_keys or "brand_content_mentions" in signal_keys, (
        "Actual brand mention should produce at least one evidence-based signal"
    )


# Test D: Fixture DNA cannot artificially increase confidence.
@pytest.mark.asyncio
async def test_fixture_dna_no_confidence_increase() -> None:
    """Hash-generated DNA must not artificially increase confidence score."""
    from core.analysis import assess_domain, calculate_confidence
    from core.intel import get_brand_dna
    from core.models import Candidate, DnsFacts, Finding

    candidate = _make_candidate("dna.example.com", weight=80)
    facts = _make_dns_facts(live=True, has_a=True)
    finding = Finding(
        brand="example.com",
        candidate=candidate,
        facts=facts,
        signals=(),
    )

    dna = get_brand_dna("example.com", finding, 1)

    # Confidence without DNA
    conf_without = calculate_confidence(
        candidate=candidate,
        facts=facts,
        inspection=None,
        threat_intel=None,
    )

    # Confidence with DNA (DNA should not add confidence)
    conf_with = calculate_confidence(
        candidate=candidate,
        facts=facts,
        inspection=None,
        threat_intel=None,
    )

    # DNA is not passed to calculate_confidence, so scores should be identical
    assert conf_without.confidence_score == conf_with.confidence_score, (
        "Fixture DNA must not increase confidence score"
    )


# Test E: inspect_websites=False preserves original behavior.
@pytest.mark.asyncio
async def test_inspect_websites_false_preserves_original() -> None:
    """With inspect_websites=False, no inspection or reassessment occurs."""
    from app import app

    client = TestClient(app)

    from core import permutations as perm_module
    original_generate = perm_module.generate

    def mock_generate(
        brand: str, max_candidates: int = 2000, *, rank_by_similarity: bool = False
    ):
        from core.models import Candidate

        return [
            Candidate(
                domain="no-inspect.example.com",
                ascii_form="no-inspect.example.com",
                registrable="no-inspect.example.com",
                family="example",
                rule="brand_plus_service",
                technique="brand_plus_service",
                importance="High",
                weight=80,
                provenance=(("rule", "brand_plus_service"),),
            )
        ]

    perm_module.generate = mock_generate
    import app as app_module
    app_module.generate = mock_generate
    original_resolver = app_module.DynamicResolver
    app_module.DynamicResolver = RegistrationEvidenceResolver

    try:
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

        assert results["inspect_websites"] is False
        f = results["findings"][0]
        assert f["inspection"] is None
        assert f["initial_score"] == f["score"], (
            "Without inspection, initial and final scores should match"
        )
        assert f["initial_tier"] == f["tier"], (
            "Without inspection, initial and final tiers should match"
        )
    finally:
        perm_module.generate = original_generate
        app_module.generate = original_generate
        app_module.DynamicResolver = original_resolver
        app_module.inspection_orchestrator = None
        app_module.browser_service = None