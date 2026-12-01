"""Controlled scheduling tests for inspection before finding eligibility.

All navigation is performed by a real Playwright browser against a local
HTTP fixture server on 127.0.0.1. A strictly non-production fixture mapping
allows exact candidate domains to reach that server; production SSRF policy
is unchanged for every other destination. No live scanning or external
network access is used.
"""

from __future__ import annotations

import json
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace
from typing import Any

import pytest

from core.inspection.browser import (
    BrowserService,
    FixturePolicyError,
    InspectionConfig,
    load_inspection_fixture,
)
from core.inspection.models import EvidenceItem, EvidenceStatus
from core.inspection.network import NavigationBlocked
from core.inspection.orchestrator import (
    InspectionCandidate,
    InspectionOutcome,
    InspectionOrchestrator,
    create_inspection_orchestrator,
)
from core.models import Candidate, DnsFacts
from core.verification import ObservationClass, WebsiteState, assess_verification


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_server(counters: dict[str, int]) -> tuple[ThreadingHTTPServer, int]:
    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            counters[self.path] = counters.get(self.path, 0) + 1
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/brand")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/blocked":
                self.send_response(302)
                self.send_header("Location", "http://10.255.255.1/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/cross-port":
                # Different loopback port: outside the fixture's exact origin.
                other = _free_port()
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{other}/landing")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/slow":
                time.sleep(1.5)
            if self.path == "/error-page":
                body = b"<html><head><title>Missing</title></head><body>Not found</body></html>"
                self.send_response(404)
            elif self.path == "/login":
                body = (
                    b"<html><head><title>Sign in</title></head><body>"
                    b"<form action='/login' method='post'>"
                    b"<input name='username' type='text'>"
                    b"<input name='password' type='password'>"
                    b"</form></body></html>"
                )
                self.send_response(200)
            elif self.path == "/brand":
                body = (
                    b"<html><head><title>ExampleCorp Official</title></head>"
                    b"<body><h1>Welcome to ExampleCorp</h1></body></html>"
                )
                self.send_response(200)
            else:
                body = (
                    b"<html><head><title>Controlled Success</title></head>"
                    b"<body><h1>Welcome ExampleCorp</h1></body></html>"
                )
                self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    return server, port


@pytest.fixture
def controlled(monkeypatch: pytest.MonkeyPatch, tmp_path: Any):
    counters: dict[str, int] = {}
    server, port = _start_server(counters)
    dead_port = _free_port()
    base = f"http://127.0.0.1:{port}"
    mapping = {
        "success.example.com": f"{base}/ok",
        "login.example.com": f"{base}/login",
        "brand.example.com": f"{base}/brand",
        "redirect.example.com": f"{base}/redirect",
        "timeout.example.com": f"{base}/slow",
        "blocked.example.com": f"{base}/blocked",
        "crossport.example.com": f"{base}/cross-port",
        "status.example.com": f"{base}/error-page",
        "failed.example.com": f"http://127.0.0.1:{dead_port}/unreachable",
        "shared.example.com": f"{base}/ok",
        "budget1.example.com": f"{base}/ok",
        "budget2.example.com": f"{base}/ok",
        "dup.example.com": f"{base}/ok",
    }
    fixture_path = tmp_path / "inspection_fixture.json"
    fixture_path.write_text(json.dumps(mapping), encoding="utf-8")
    monkeypatch.setenv("PROTEUS_INSPECTION_FIXTURE", str(fixture_path))
    monkeypatch.setenv("PROTEUS_INSPECTION_FIXTURE_ENABLED", "1")
    monkeypatch.setenv("PROTEUS_ENV", "development")
    try:
        yield SimpleNamespace(
            base=base, port=port, counters=counters, mapping=mapping,
            fixture_path=fixture_path, tmp_path=tmp_path,
        )
    finally:
        server.shutdown()
        server.server_close()


def _item(domain: str, *, live: bool = True, **context: Any) -> InspectionCandidate:
    return InspectionCandidate(
        candidate=Candidate(
            domain=domain,
            ascii_form=domain,
            registrable="example.com",
            family="example",
            rule="controlled_fixture",
            technique="brand_plus_service",
            importance="High",
            weight=70,
            provenance=(("rule", "controlled_fixture"),),
        ),
        facts=DnsFacts(a_records=("203.0.113.10",)) if live else None,
        context=context,
    )


def _service(
    tmp_path: Any,
    *,
    timeout: float = 3.0,
    screenshots: bool = False,
) -> BrowserService:
    return BrowserService(
        InspectionConfig(
            navigation_timeout=timeout,
            extraction_timeout=3.0,
            screenshot_timeout=3.0,
            max_concurrent_inspections=1,
            capture_viewport_screenshot=screenshots,
            capture_fullpage_screenshot=False,
            screenshot_dir=str(tmp_path / "screenshots"),
        )
    )


def _require_playwright() -> None:
    try:
        from playwright.async_api import async_playwright  # noqa: F401
    except ImportError:  # pragma: no cover - environment without browser
        pytest.skip("Playwright not installed")


@pytest.mark.asyncio
async def test_successful_page_and_generic_login(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates(
            [_item("success.example.com"), _item("login.example.com")],
            brand="ExampleCorp",
        )
        ok = results["success.example.com"]
        assert results.attempts["success.example.com"].outcome is InspectionOutcome.OBSERVED_PAGE
        assert ok.title == "Controlled Success"
        assert "ExampleCorp" in ok.visible_text
        assert ok.errors == []
        assert ok.metadata["http_status"] == "200"
        assert results.attempts["success.example.com"].http_status == 200

        login = results["login.example.com"]
        assert login.forms and login.forms[0].form_type == "login"
        assert {f.name for f in login.forms[0].fields} == {"username", "password"}
        assert results.attempts["login.example.com"].outcome is InspectionOutcome.OBSERVED_PAGE
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_controlled_brand_page(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates(
            [_item("brand.example.com")], brand="ExampleCorp"
        )
        result = results["brand.example.com"]
        assert "ExampleCorp" in result.brand_mentions
        assert "ExampleCorp" in (result.title or "")
        assert results.attempts["brand.example.com"].outcome is InspectionOutcome.OBSERVED_PAGE
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_redirect_is_distinct_outcome(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([_item("redirect.example.com")], "ExampleCorp")
        attempt = results.attempts["redirect.example.com"]
        assert attempt.outcome is InspectionOutcome.REDIRECT
        hop = results["redirect.example.com"].redirects[0]
        assert hop.redirect_type == "http"
        assert hop.status_code == 302
        assert hop.to_url.endswith("/brand")
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_explicit_http_status_preserved(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([_item("status.example.com")], "ExampleCorp")
        attempt = results.attempts["status.example.com"]
        assert attempt.outcome is InspectionOutcome.HTTP_RESPONSE
        assert attempt.http_status == 404
        assert results["status.example.com"].metadata["http_status"] == "404"
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_navigation_timeout_is_inconclusive(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path, timeout=0.4)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([_item("timeout.example.com")], "ExampleCorp")
        attempt = results.attempts["timeout.example.com"]
        assert attempt.outcome is InspectionOutcome.NAVIGATION_TIMEOUT
        schema = results["timeout.example.com"]
        assert schema.final_url == ""
        assert schema.title is None
        assert schema.errors and "timed out" in schema.errors[0]
        assert "unknown" in schema.errors[0]
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_connection_failure_is_inconclusive(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([_item("failed.example.com")], "ExampleCorp")
        attempt = results.attempts["failed.example.com"]
        assert attempt.outcome is InspectionOutcome.CONNECTION_FAILURE
        schema = results["failed.example.com"]
        assert schema.final_url == ""
        assert schema.errors and "unknown" in schema.errors[0]
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_policy_blocked_redirect_preserved(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([_item("blocked.example.com")], "ExampleCorp")
        attempt = results.attempts["blocked.example.com"]
        assert attempt.outcome is InspectionOutcome.POLICY_BLOCKED
        blocked = [
            hop for hop in results["blocked.example.com"].redirects
            if hop.to_url == "http://10.255.255.1/"
        ]
        assert blocked and blocked[0].status_code == 302
        assert results["blocked.example.com"].final_url == ""
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_partial_extraction_distinguished(controlled, monkeypatch) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)

    async def failing_metadata(page: Any) -> EvidenceItem:
        return EvidenceItem("DOM", time.time(), EvidenceStatus.FAILED, None, "synthetic failure")

    monkeypatch.setattr(service, "_extract_metadata", failing_metadata)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([_item("success.example.com")], "ExampleCorp")
        assert results.attempts["success.example.com"].outcome is InspectionOutcome.PARTIAL_EXTRACTION
        assert any("Partial extraction" in error for error in results["success.example.com"].errors)
        assert results["success.example.com"].title == "Controlled Success"
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_screenshot_shared_registry(controlled) -> None:
    _require_playwright()
    shared = _service(controlled.tmp_path, screenshots=True)
    await shared.start()
    try:
        orch = create_inspection_orchestrator(browser_service=shared)
        results = await orch.inspect_candidates([_item("shared.example.com")], "ExampleCorp")
        ref = results["shared.example.com"].screenshots["viewport"].path
        path = shared.get_screenshot_path(ref)
        assert path is not None and path.exists() and path.stat().st_size > 0

        await orch.stop()
        assert shared.is_started, "shared lifespan-owned service must not be stopped"
        assert shared.get_screenshot_path(ref) == path
    finally:
        await shared.stop()


@pytest.mark.asyncio
async def test_disabled_inspection(controlled) -> None:
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates(
            [_item("success.example.com", inspection_enabled=False)], "ExampleCorp"
        )
        assert results == {}
        assert results.attempts["success.example.com"].outcome is InspectionOutcome.DISABLED
        orch.enabled = False
        second = await orch.inspect_candidates([_item("login.example.com")], "ExampleCorp")
        assert second == {}
        assert second.attempts["login.example.com"].outcome is InspectionOutcome.DISABLED
        assert controlled.counters == {}
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_budget_exhaustion(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=1)
        results = await orch.inspect_candidates(
            [_item("budget1.example.com"), _item("budget2.example.com")], "ExampleCorp"
        )
        assert set(results) == {"budget1.example.com"}
        assert results.attempts["budget1.example.com"].outcome is InspectionOutcome.OBSERVED_PAGE
        assert results.attempts["budget2.example.com"].outcome is InspectionOutcome.BUDGET_EXHAUSTED
        assert sum(controlled.counters.values()) == 1
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_generated_only_and_invalid_identity_untouched(controlled) -> None:
    generated = _item(
        "success.example.com",
        verification={"observation": "GENERATED_ONLY", "polarity": "GENERATED_ONLY"},
    )
    invalid = _item("localhost")
    no_address = _item("login.example.com", live=False)
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([generated, invalid, no_address], "ExampleCorp")
        assert results == {}
        assert results.attempts["success.example.com"].outcome is InspectionOutcome.NOT_ATTEMPTED
        assert results.attempts["localhost"].outcome is InspectionOutcome.NOT_ATTEMPTED
        assert results.attempts["login.example.com"].outcome is InspectionOutcome.NOT_ATTEMPTED
        assert controlled.counters == {}
    finally:
        await service.stop()


def test_fixture_requires_explicit_authorization_and_rejects_staging(controlled, monkeypatch) -> None:
    monkeypatch.delenv("PROTEUS_INSPECTION_FIXTURE_ENABLED", raising=False)
    with pytest.raises(FixturePolicyError):
        load_inspection_fixture()
    monkeypatch.setenv("PROTEUS_INSPECTION_FIXTURE_ENABLED", "1")
    monkeypatch.setenv("PROTEUS_ENV", "staging")
    with pytest.raises(FixturePolicyError):
        load_inspection_fixture()
    # Dependency injection is the preferred controlled-test path.
    monkeypatch.setenv("PROTEUS_ENV", "development")
    assert load_inspection_fixture(path=controlled.fixture_path)


@pytest.mark.asyncio
async def test_fixture_rejected_in_production(controlled, monkeypatch) -> None:
    monkeypatch.setenv("PROTEUS_ENV", "production")
    with pytest.raises(FixturePolicyError):
        load_inspection_fixture()

    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([_item("success.example.com")], "ExampleCorp")
        assert results.attempts["success.example.com"].outcome is InspectionOutcome.POLICY_BLOCKED
        assert results["success.example.com"].final_url == ""
        assert "production" in results["success.example.com"].errors[0]
        assert controlled.counters == {}
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_unmapped_domain_cannot_reach_local_fixture(controlled) -> None:
    spoofed = _item("unmapped.example.com", url=controlled.base + "/ok")
    unmapped = _item("unmapped2.example.com")
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([spoofed, unmapped], "ExampleCorp")
        assert results.attempts["unmapped.example.com"].outcome is InspectionOutcome.NOT_ATTEMPTED
        assert results.attempts["unmapped2.example.com"].outcome is InspectionOutcome.POLICY_BLOCKED
        assert controlled.counters == {}
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_scan_completes_after_browser_failure(controlled, monkeypatch) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    real_inspect = service.inspect
    calls = 0

    async def flaky(url: str, brand: str | None = None, **kwargs: Any):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("browser crashed")
        return await real_inspect(url, brand, **kwargs)

    monkeypatch.setattr(service, "inspect", flaky)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates(
            [_item("failed.example.com"), _item("success.example.com")], "ExampleCorp"
        )
        assert results.attempts["failed.example.com"].outcome is InspectionOutcome.BROWSER_FAILURE
        assert "browser crashed" in results["failed.example.com"].errors[0]
        assert results.attempts["success.example.com"].outcome is InspectionOutcome.OBSERVED_PAGE
        assert results["success.example.com"].title == "Controlled Success"
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_no_duplicate_evidence_counting(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates(
            [_item("dup.example.com"), _item("dup.example.com")], "ExampleCorp"
        )
        assert list(results) == ["dup.example.com"]
        assert sum(controlled.counters.values()) == 1
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_inspection_precedes_eligibility(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        candidate = _item("success.example.com")
        results = await orch.inspect_candidates([candidate], "ExampleCorp")
        inspection = results["success.example.com"].model_dump()

        assessment = assess_verification(
            brand="ExampleCorp",
            candidate=candidate.candidate,
            facts=candidate.facts,
            inspection=inspection,
        )
        assert results.attempts["success.example.com"].outcome is InspectionOutcome.OBSERVED_PAGE
        assert assessment.website is WebsiteState.ACTIVE
        assert assessment.observation is ObservationClass.CURRENT_OBSERVATION
        assert assessment.eligible is True

        generated = _item("brand.example.com", live=False)
        before_gate = assess_verification(
            brand="ExampleCorp",
            candidate=generated.candidate,
            facts=generated.facts,
        )
        assert before_gate.observation is ObservationClass.GENERATED_ONLY
        assert before_gate.eligible is False
        generated_results = await orch.inspect_candidates([generated], "ExampleCorp")
        assert generated_results == {}
        assert controlled.counters.get("/brand") is None
    finally:
        await service.stop()


# ---------------------------------------------------------------------------
# DIE-05B: browser fixture isolation revalidation.
# ---------------------------------------------------------------------------


def test_fixture_enable_flag_values_and_dependency_injection(controlled, monkeypatch) -> None:
    monkeypatch.delenv("PROTEUS_INSPECTION_FIXTURE_ENABLED", raising=False)
    with pytest.raises(FixturePolicyError):
        load_inspection_fixture()
    for flag in ("0", "false", "no", "off", ""):
        monkeypatch.setenv("PROTEUS_INSPECTION_FIXTURE_ENABLED", flag)
        with pytest.raises(FixturePolicyError):
            load_inspection_fixture()
    # DI is the preferred controlled-test path: no process-wide flag required.
    monkeypatch.delenv("PROTEUS_INSPECTION_FIXTURE_ENABLED", raising=False)
    assert load_inspection_fixture(path=controlled.fixture_path)["success.example.com"]

    # An explicit disable wins even for DI, and non-dev environments are
    # rejected for the DI path too.
    assert load_inspection_fixture(path=controlled.fixture_path, enabled=False) == {}
    for environment in ("staging", "production", "PRODUCTION"):
        monkeypatch.setenv("PROTEUS_ENV", environment)
        with pytest.raises(FixturePolicyError):
            load_inspection_fixture(path=controlled.fixture_path)
    monkeypatch.setenv("PROTEUS_ENV", "development")


def test_fixture_mapping_only_accepts_canonical_hosts_and_loopback(
    controlled, tmp_path: Any
) -> None:
    bad_mappings = [
        {"success.example.com": "http://example.test/landing"},
        {"success.example.com": "http://user:pass@127.0.0.1:8080/landing"},
        {"b\u00fccher.de": controlled.base + "/ok"},  # U-label is not a canonical key
        {"success.example.com": "file:///etc/passwd"},
        {"127.0.0.1": controlled.base + "/ok"},
    ]
    for mapping in bad_mappings:
        path = tmp_path / "bad_fixture.json"
        path.write_text(json.dumps(mapping), encoding="utf-8")
        with pytest.raises(FixturePolicyError):
            load_inspection_fixture(path=path)
    # Accepted: exact canonical key and a loopback http(s) URL.
    good = tmp_path / "good_fixture.json"
    good.write_text(
        json.dumps({"xn--bcher-kva.de": controlled.base + "/ok"}), encoding="utf-8"
    )
    assert load_inspection_fixture(path=good)["xn--bcher-kva.de"] == controlled.base + "/ok"


@pytest.mark.asyncio
async def test_api_caller_cannot_activate_fixture(controlled, monkeypatch) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        # A caller-supplied URL pointing at the loopback server cannot activate
        # a domain that is not in the authoritative env mapping.
        spoofed = _item("unmapped.example.com", url=controlled.base + "/ok")
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates([spoofed], "ExampleCorp")
        assert results.attempts["unmapped.example.com"].outcome is not InspectionOutcome.OBSERVED_PAGE
        assert controlled.counters == {}

        # Direct caller-supplied fixture_domain values are authorization
        # selectors, not activation: an unmapped domain and a URL that differs
        # from the mapped loopback URL are both rejected before navigation.
        with pytest.raises(NavigationBlocked):
            await service.inspect(controlled.base + "/ok", fixture_domain="unmapped.example.com")
        with pytest.raises(NavigationBlocked):
            await service.inspect(controlled.base + "/brand", fixture_domain="success.example.com")
        assert controlled.counters == {}

        # Disabling the flag at runtime cannot be overridden by a caller.
        monkeypatch.setenv("PROTEUS_INSPECTION_FIXTURE_ENABLED", "0")
        with pytest.raises(FixturePolicyError):
            load_inspection_fixture()
        with pytest.raises(NavigationBlocked):
            await service.inspect(controlled.base + "/ok", fixture_domain="success.example.com")
    finally:
        await service.stop()


@pytest.mark.asyncio
async def test_fixture_redirect_outside_mapped_origin_is_blocked(controlled) -> None:
    _require_playwright()
    service = _service(controlled.tmp_path)
    try:
        orch = InspectionOrchestrator(service, max_inspections=5)
        results = await orch.inspect_candidates(
            [_item("crossport.example.com")], "ExampleCorp"
        )
        attempt = results.attempts["crossport.example.com"]
        assert attempt.outcome is InspectionOutcome.POLICY_BLOCKED
        assert results["crossport.example.com"].final_url == ""
        blocked = [
            hop for hop in results["crossport.example.com"].redirects
            if hop.to_url.startswith("http://127.0.0.1:")
            and f":{controlled.port}/" not in hop.to_url
        ]
        assert blocked, "redirect to a different loopback origin must be recorded as blocked"
    finally:
        await service.stop()
