"""DIE-08: controlled local-fixture tests for visual/behavioral inspection.

No live network, no Neon, no scoring and no new browser service. All pages
come from a loopback fixture server or from in-memory mocks.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import socket
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

import core.inspection.browser as browser_module
from core.inspection.browser import BrowserService, NavigationBlocked, _annotate_form_destinations, _classify_form_semantics
from core.inspection.models import (
    EvidenceItem,
    EvidenceStatus,
    InspectionConfig,
    VisualMethodResult,
    VisualObservationSet,
)
from core.inspection.orchestrator import InspectionCandidate, InspectionOrchestrator
from core.intelligence.adapters import observations_from_visual
from core.intelligence.evidence import (
    CollectionOutcome,
    EntityScope,
    EvidenceType,
    ObservationPolarity,
    SourceIndependence,
    correlate,
)
from core.models import Candidate, DnsFacts
from core.visual import MethodResult, ReferenceProfile, ReferenceRegistry

PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


PAGES: dict[str, bytes] = {
    "/plain": b"<html><head><title>Plain</title></head><body><p>hello</p></body></html>",
    "/events": (
        b"<html><head><title>Events</title></head><body><script>"
        b"console.error('fixture-console-error'); throw new Error('fixture-page-error');"
        b"</script></body></html>"
    ),
    "/declared-icon": (
        b"<html><head><title>Icons</title>"
        b'<link rel="icon" type="image/png" href="/icon.png">'
        b"</head><body>ok</body></html>"
    ),
    "/bad-icon": (
        b"<html><head><title>Bad Icon</title>"
        b'<link rel="icon" href="/bad.ico">'
        b"</head><body>ok</body></html>"
    ),
    "/fallback-icon": b"<html><head><title>Fallback</title></head><body>ok</body></html>",
}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/icon.png":
            body, ctype = PNG, "image/png"
        elif self.path == "/bad.ico":
            body, ctype = b"not-an-image", "image/x-icon"
        elif self.path == "/favicon.ico":
            body, ctype = PNG, "image/x-icon"
        else:
            body, ctype = PAGES.get(self.path, b"not found"), "text/html; charset=utf-8"
        self.send_response(200 if self.path in PAGES or self.path in {"/icon.png", "/bad.ico", "/favicon.ico"} else 404)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def local_server(monkeypatch: pytest.MonkeyPatch) -> Any:
    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    Thread(target=server.serve_forever, daemon=True).start()

    real_allowed = browser_module.is_destination_allowed

    def policy(url: str) -> bool:
        host = urlsplit_host(url)
        if host in {"127.0.0.1", "localhost"}:
            return True
        return real_allowed(url)

    monkeypatch.setattr(browser_module, "is_destination_allowed", policy)
    monkeypatch.setattr(browser_module, "is_redirect_destination_allowed", policy)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def urlsplit_host(url: str) -> str:
    from urllib.parse import urlsplit

    return (urlsplit(url).hostname or "").lower()


def _service(tmp_path: Path, **overrides: Any) -> BrowserService:
    config = InspectionConfig(
        navigation_timeout=4.0,
        extraction_timeout=4.0,
        screenshot_timeout=2.0,
        max_concurrent_inspections=1,
        capture_viewport_screenshot=False,
        capture_fullpage_screenshot=False,
        screenshot_dir=str(tmp_path / "shots"),
        **overrides,
    )
    return BrowserService(config)


@pytest.mark.asyncio
async def test_page_and_console_errors_are_observed(local_server: str, tmp_path: Path) -> None:
    from playwright.async_api import async_playwright  # noqa: F401

    service = _service(tmp_path)
    try:
        await service.start()
        result = await service.inspect(f"{local_server}/events")
    finally:
        await service.stop()

    assert result.page_errors.status is EvidenceStatus.OBSERVED
    assert any("fixture-page-error" in item["message"] for item in result.page_errors.value)
    assert result.console_errors.status is EvidenceStatus.OBSERVED
    assert any("fixture-console-error" in item["message"] for item in result.console_errors.value)
    assert result.main_document.status is EvidenceStatus.OBSERVED
    assert result.main_document.value["http_status"] == 200
    assert result.navigation_outcome.value["outcome"] == "navigated"
    assert result.final_url == f"{local_server}/events"


@pytest.mark.asyncio
async def test_render_stability_is_time_bounded(local_server: str, tmp_path: Path) -> None:
    from playwright.async_api import async_playwright  # noqa: F401

    service = _service(
        tmp_path, render_stability_budget_ms=80, render_stability_samples=3,
        render_stability_interval_ms=1000,
    )
    try:
        await service.start()
        result = await service.inspect(f"{local_server}/plain")
    finally:
        await service.stop()

    evidence = result.render_completeness
    assert evidence.status is EvidenceStatus.OBSERVED
    assert evidence.value["policy"] == "time_bounded_dom_signature"
    assert evidence.value["budget_ms"] == 80
    assert 1 <= evidence.value["samples"] <= 3
    assert result.duration_ms < 4000


def test_form_semantics_taxonomy_is_controlled() -> None:
    cases = [
        ({"fields": [{"name": "email", "type": "email"}, {"name": "password", "type": "password"}]}, "login"),
        ({"fields": [{"name": "password", "type": "password"}]}, "password"),
        ({"fields": [{"name": "username", "type": "text"}]}, "username_email"),
        ({"fields": [{"name": "card_number", "type": "text"}]}, "payment"),
        ({"fields": [{"name": "otp_code", "type": "text"}]}, "auth_code"),
        ({"fields": [{"name": "email"}, {"name": "reset_token"}]}, "recovery"),
        ({"fields": [{"name": "password"}, {"name": "confirm_password"}]}, "registration"),
        ({"fields": [{"name": "q", "type": "search"}]}, "search"),
        ({"fields": [{"name": "subscribe_email", "type": "email"}]}, "newsletter"),
        ({"fields": [{"name": "favourite_colour", "type": "text"}]}, "other"),
        ({"fields": []}, "unknown"),
    ]
    for form, expected in cases:
        legacy, semantic, basis = _classify_form_semantics(form)
        assert semantic == expected, (form, semantic)
        assert basis in {"fields", "none"}
        assert legacy in {"login", "registration", "payment", "otp", "verification", "unknown"}


def test_form_destination_relationships_without_submission() -> None:
    forms: list[dict[str, Any]] = [
        {"action": "/local", "method": "post", "fields": [{"name": "q", "type": "search"}]},
        {"action": "https://accounts.google.com/oauth", "method": "get", "fields": []},
        {"action": "https://checkout.stripe.com/pay", "method": "post", "fields": []},
        {"action": "https://brand.example/login", "method": "post", "fields": []},
        {"action": "javascript:void(0)", "method": "post", "fields": []},
    ]
    _annotate_form_destinations(forms, "http://observed.example.com/page", ["brand.example"])
    first, idp, payment, approved, dynamic = [form["destination"] for form in forms]
    assert first["origin_relationship"] == "same_origin"
    assert first["canonical_domain"] == "observed.example.com"
    assert first["outcome"] == "observed"
    assert idp["recognized_role"] == "identity_provider"
    assert idp["origin_relationship"] == "cross_origin"
    assert payment["recognized_role"] == "payment"
    assert approved["reference_relationship"] == "approved"
    assert dynamic["outcome"] == "unavailable"
    assert dynamic["resolved_url"] is None
    # No network calls are made by destination analysis.
    assert all("submit" not in form["destination"]["method"] for form in forms)


@pytest.mark.asyncio
async def test_favicon_outcomes_are_bounded_and_local(local_server: str, tmp_path: Path) -> None:
    from playwright.async_api import async_playwright  # noqa: F401

    service = _service(tmp_path, observe_favicons=True)
    try:
        await service.start()
        declared = await service.inspect(f"{local_server}/declared-icon")
        invalid = await service.inspect(f"{local_server}/bad-icon")
        fallback = await service.inspect(f"{local_server}/fallback-icon")
    finally:
        await service.stop()

    icon = declared.favicons.value[0]
    assert icon["source"] == "declared"
    assert icon["outcome"] == "observed"
    assert icon["format"] == "png"
    assert (icon["width"], icon["height"]) == (1, 1)
    assert icon["sha256"] == hashlib.sha256(PNG).hexdigest()
    assert icon["comparison_outcome"] == "unavailable"
    assert invalid.favicons.value[0]["outcome"] == "invalid"
    assert fallback.favicons.value[0]["source"] == "fallback"


@pytest.mark.asyncio
async def test_favicon_never_fetches_external_assets() -> None:
    page = MagicMock()
    page.evaluate = AsyncMock(
        return_value=[{"href": "http://10.255.255.1/x.ico", "sizes": None, "type": None, "rel": "icon"}]
    )
    context = MagicMock()
    service = BrowserService(InspectionConfig(observe_favicons=True))
    result = await service._extract_favicons(
        page, context, "http://observed.example.com/page",
        authorized=True, fixture_origin=None,
    )
    assert result.status is EvidenceStatus.OBSERVED
    assert result.value[0]["outcome"] == "blocked"
    context.request.get.assert_not_called()


def test_favicon_comparison_outcomes_and_framework_guard() -> None:
    sha = hashlib.sha256(PNG).hexdigest()
    reference = SimpleNamespace(asset_hashes={
        "favicon_sha256": f"sha256:{sha}",
        "favicon_dhash": "dhash-1:" + "00" * 256,
    })
    observed = {
        "source": "declared", "outcome": "observed", "sha256": sha,
        "dhash": "dhash-1:" + "00" * 256, "format": "png", "width": 1, "height": 1,
    }
    exact = InspectionOrchestrator._compare_favicons([observed], reference)[0]
    assert exact["comparison_outcome"] == "exact"

    different = dict(observed, sha256="0" * 64, dhash="dhash-1:" + "01" * 256)
    result = InspectionOrchestrator._compare_favicons([different], reference)[0]
    assert result["comparison_outcome"] == "different"

    approximate = dict(different, dhash="dhash-1:" + "00" * 255 + "01")
    result = InspectionOrchestrator._compare_favicons([approximate], reference)[0]
    assert result["comparison_outcome"] == "approximate"

    fallback = dict(observed, source="fallback")
    guarded_reference = SimpleNamespace(asset_hashes={
        **reference.asset_hashes, "favicon_explicitly_declared": False,
    })
    result = InspectionOrchestrator._compare_favicons([fallback], guarded_reference)[0]
    assert result["comparison_outcome"] == "unavailable"

    blocked = dict(observed, outcome="blocked", sha256=None)
    assert InspectionOrchestrator._compare_favicons([blocked], reference)[0]["comparison_outcome"] == "unavailable"
    no_reference = InspectionOrchestrator._compare_favicons([observed], None)[0]
    assert no_reference["comparison_outcome"] == "unavailable"

    visual_set = VisualObservationSet(
        canonical_url="https://observed.example.com/",
        source_group="favicon-group", methods=(), enabled=True,
        favicon_refs=(exact,), tenant_id="tenant-a",
    )
    observations = observations_from_visual(visual_set, domain="observed.example.com")
    assert len(observations) == 1
    assert observations[0].transform_id == "VISUAL_FAVICON"
    assert observations[0].collection_outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert "NO_THREAT_VERDICT" in observations[0].data_use_restrictions
    assert "impersonat" not in json.dumps(observations[0].to_dict()).lower()


def test_visual_evidence_lineage_and_correlation() -> None:
    group = "screenshot-group-1"
    visual_set = VisualObservationSet(
        canonical_url="https://observed.example.com/login",
        source_group=group,
        methods=(
            VisualMethodResult(
                method="screenshot_hash", status="OBSERVED", outcome="OBSERVED",
                value={"exact_match": False}, algorithm_version="1",
                comparison_parameters={"algorithm": "sha256", "threshold": 1.0},
            ),
            VisualMethodResult(
                method="structural", status="OBSERVED", outcome="OBSERVED",
                value={"similarity": 0.75}, algorithm_version="1",
                comparison_parameters={"algorithm": "dhash", "bits": 256},
            ),
        ),
        reference_version="ref-7",
        algorithm_version="die08-visual-1",
        observed_at="2026-01-01T00:00:00+00:00",
        collected_at="2026-01-01T00:00:01+00:00",
        screenshot_ref={"reference_id": "abc123", "sha256": "deadbeef"},
        tenant_id="tenant-a",
        enabled=True,
        uncertainty=("no reference logo asset",),
    )
    observations = observations_from_visual(visual_set, domain="observed.example.com")
    assert len(observations) == 3  # screenshot + two derived methods
    screenshot, first, second = observations
    assert screenshot.evidence_type is EvidenceType.VISUAL_ANALYSIS
    assert screenshot.entity_scope is EntityScope.URL
    assert screenshot.scope_key == "https://observed.example.com/login"
    assert screenshot.raw_ref == "abc123"
    assert first.provenance.value == "DERIVED"
    assert first.derived_from == (screenshot.observation_id,)
    assert first.reference_version == "ref-7"
    assert first.algorithm_version == "1"
    assert first.comparison_parameters["algorithm"] == "sha256"
    assert first.data_use_restrictions == (
        "NO_THREAT_VERDICT", "PASSIVE_OBSERVATION_ONLY", "NO_CREDENTIAL_ENTRY",
        "NO_EXTERNAL_ASSET_FETCH", "NO_SCORING_CREDIT",
    )
    assert first.current_observation_credit is False
    assert first.evidence_polarity is ObservationPolarity.INCONCLUSIVE
    assert first.collection_outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert screenshot.observation_id in first.correlated_with
    assert first.observation_id in second.correlated_with
    assert all(obs.observation_source_group == group for obs in observations)
    assert all("malicious" not in json.dumps(obs.to_dict()).lower() for obs in observations)

    result = correlate(observations)
    assert result.independence_counts.get("SHARED_UPSTREAM") == 3
    assert result.independence_counts.get("INDEPENDENT", 0) == 0


def test_missing_reference_is_unavailable_not_failed() -> None:
    visual_set = VisualObservationSet(
        canonical_url="https://observed.example.com/",
        source_group="no-reference",
        methods=(VisualMethodResult(
            method="structural", status="UNAVAILABLE", outcome="UNAVAILABLE",
            value={}, comparison_parameters={"reason": "No reference perceptual hash"},
        ),),
        tenant_id="tenant-a", enabled=True, reason="Reference profile missing",
    )
    observations = observations_from_visual(visual_set, domain="observed.example.com")
    assert len(observations) == 1
    assert observations[0].collection_outcome is CollectionOutcome.UNAVAILABLE
    assert observations[0].current_observation_credit is False
    assert observations[0].value is not None
    assert "No reference" in (observations[0].error_class or "")


def test_tenant_isolation_for_reference_selection() -> None:
    registry = ReferenceRegistry()
    profile = ReferenceProfile(
        brand_id="ExampleCorp", tenant_id="tenant-a", version="3",
        official_domains=("example.com",),
    )
    registry.register(profile)
    orchestrator = InspectionOrchestrator(
        MagicMock(), visual_reference_registry=registry
    )
    assert orchestrator._select_visual_reference({}, "ExampleCorp", "tenant-b") is None
    assert orchestrator._select_visual_reference({}, "ExampleCorp", "tenant-a") is profile
    assert orchestrator._select_visual_reference({}, "ExampleCorp", None) is None


def test_ssrf_regression_with_visual_flags(tmp_path: Path) -> None:
    service = BrowserService(InspectionConfig(observe_favicons=True, screenshot_dir=str(tmp_path)))
    for url in (
        "http://127.0.0.1:8080/", "http://localhost/", "http://169.254.169.254/",
        "http://10.0.0.1/", "file:///etc/passwd",
    ):
        with pytest.raises(NavigationBlocked):
            asyncio.run(service.inspect(url, approved_domains=("127.0.0.1",), observe_favicons=True))


def _nav(tmp_path: Path, screenshot_id: str) -> SimpleNamespace:
    return SimpleNamespace(
        url="https://observed.example.com/login",
        final_url="https://observed.example.com/login",
        title=EvidenceItem("DOM", 1.0, EvidenceStatus.OBSERVED, "Observed Login"),
        visible_text=EvidenceItem("DOM", 1.0, EvidenceStatus.OBSERVED, "Welcome"),
        metadata=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, {}),
        brand_mentions=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
        forms=EvidenceItem(
            "DOM", 1.0, EvidenceStatus.OBSERVED,
            [{"semantic_type": "login", "fields": [{"name": "password", "type": "password"}]}],
        ),
        redirects=EvidenceItem("browser event", 1.0, EvidenceStatus.NOT_FOUND, []),
        screenshots=EvidenceItem(
            "browser event", 1.0, EvidenceStatus.OBSERVED,
            {"viewport": {"reference_id": screenshot_id, "sha256": hashlib.sha256(PNG).hexdigest()}},
        ),
        images=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
        errors=EvidenceItem("browser event", 1.0, EvidenceStatus.NOT_FOUND, []),
        html=EvidenceItem("DOM", 1.0, EvidenceStatus.OBSERVED, "<html><body>ok</body></html>"),
        favicons=EvidenceItem("network request", 1.0, EvidenceStatus.NOT_FOUND, []),
        duration_ms=50,
        inspection_started_at=1.0,
        http_status=200,
        main_response_url="https://observed.example.com/login",
    )


class _FakeAnalyzer:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def analyze(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        return SimpleNamespace(
            methods={
                "screenshot_hash": MethodResult(
                    method="screenshot_hash", enabled=True, status="OBSERVED",
                    algorithm="screenshot-sha256", version="1", similarity=1.0,
                    details={"exact_match": True},
                ),
                "structural": MethodResult(
                    method="structural", enabled=True, status="UNAVAILABLE",
                    algorithm="perceptual-hash-comparison", version="1",
                    details={}, reason="No comparable reference perceptual hash",
                ),
            },
            screenshot_sha256=hashlib.sha256(PNG).hexdigest(),
            screenshot_status="OBSERVED",
            screenshot_source="caller-supplied bytes",
            reference_identity=None,
            reference_lineage=None,
            canonical_domain="observed.example.com",
            canonical_status="UNAVAILABLE",
            form_features=None,
            destination_features=None,
            uncertainty=("no reference perceptual hash",),
            generated_at=datetime.now(timezone.utc),
            config_fingerprint="fake-config",
            engine_version="die08-visual-test-1",
        )


@pytest.mark.asyncio
async def test_orchestrator_wires_visual_for_domain_and_url(tmp_path: Path) -> None:
    screenshot_path = tmp_path / "shot.png"
    screenshot_path.write_bytes(PNG)
    screenshot_id = "test-shot"
    nav = _nav(tmp_path, screenshot_id)
    browser = MagicMock()
    browser.inspect = AsyncMock(return_value=nav)
    browser.get_screenshot_path = MagicMock(return_value=screenshot_path)
    analyzer = _FakeAnalyzer()
    registry = ReferenceRegistry()
    registry.register(
        ReferenceProfile(
            brand_id="ExampleCorp", tenant_id="tenant-a", version="2",
            official_domains=("observed.example.com",),
        )
    )
    orchestrator = InspectionOrchestrator(
        browser, visual_enabled=True, visual_analyzer=analyzer,
        visual_reference_registry=registry,
    )
    item = InspectionCandidate(
        candidate=Candidate(
            domain="observed.example.com", ascii_form="observed.example.com",
            registrable="example.com", family="example", rule="fixture",
            technique="brand", importance="High", weight=70,
            provenance=(("rule", "fixture"),),
        ),
        facts=DnsFacts(a_records=("203.0.113.10",)),
        context={
            "inspection_enabled": True, "tenant_id": "tenant-a",
            "visual_flags": {"screenshot_hash": True, "structural": True, "behavioral": True},
        },
    )
    results = await orchestrator.inspect_candidates([item], "ExampleCorp")
    assert results["observed.example.com"].title == "Observed Login"
    domain_observations = orchestrator.visual_observations["observed.example.com"]
    assert len(domain_observations) == 3
    assert all(obs.tenant_id == "tenant-a" for obs in domain_observations)
    assert all(obs.evidence_polarity is ObservationPolarity.INCONCLUSIVE for obs in domain_observations)
    assert analyzer.calls[0]["canonical_url"] == "https://observed.example.com/login"
    assert analyzer.calls[0]["screenshot_bytes"] == PNG
    inspect_kwargs = browser.inspect.call_args.kwargs
    assert inspect_kwargs["approved_domains"] == ("observed.example.com",)
    assert inspect_kwargs["capture_html"] is True

    url_schema = await orchestrator.inspect_url(
        "https://observed.example.com/login", "ExampleCorp", tenant_id="tenant-a",
        context={"visual_flags": {"screenshot_hash": True}},
    )
    assert url_schema.final_url == "https://observed.example.com/login"
    assert len(orchestrator.visual_observations["https://observed.example.com/login"]) == 3


@pytest.mark.asyncio
async def test_visual_disabled_by_default_in_orchestrator(tmp_path: Path) -> None:
    nav = _nav(tmp_path, "unused")
    browser = MagicMock()
    browser.inspect = AsyncMock(return_value=nav)
    analyzer = _FakeAnalyzer()
    orchestrator = InspectionOrchestrator(browser, visual_analyzer=analyzer)
    schema = await orchestrator.inspect_url("https://observed.example.com/login", "ExampleCorp")
    assert schema.title == "Observed Login"
    assert analyzer.calls == []
    assert orchestrator.visual_observations == {}
    assert "approved_domains" not in browser.inspect.call_args.kwargs
