"""Regression tests for Playwright request interception (Stage 2B remediation).

DEFECT-2B-001: the route handler read ``route.url``, which does not exist on a
Playwright ``Route`` (the URL lives on ``route.request.url``).
DEFECT-2B-002: permitted requests were never continued, so every navigation
hung until the navigation timeout.

The fakes below expose only the attributes real Playwright objects expose, so
a regression back to a nonexistent attribute fails loudly instead of being
silently satisfied by ``MagicMock``.

The real-browser test binds an HTTP server to ``127.0.0.1`` only and uses an
explicit test-only policy exception for that exact loopback origin; production
SSRF policy is unchanged and is still exercised by
``tests/test_inspection_network.py`` and the pre-flight tests.
"""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import Any
from urllib.parse import urlsplit

import pytest

from core.inspection import browser as browser_module
from core.inspection.browser import (
    BrowserService,
    InspectionError,
    _cancel_download,
    _intercept_request,
)
from core.inspection.models import EvidenceStatus, InspectionConfig

_ORIGIN = "https://origin.example/"


# ---------------------------------------------------------------------------
# Minimal fakes (deliberately not MagicMock)
# ---------------------------------------------------------------------------


class _FakeRequest:
    """Stand-in for ``playwright.async_api.Request`` (only ``url`` is used)."""

    def __init__(self, url: str) -> None:
        self._url = url

    @property
    def url(self) -> str:
        return self._url


class _FakeRoute:
    """Stand-in for ``playwright.async_api.Route``.

    Like the real class it exposes ``request`` but no ``url`` attribute.
    """

    def __init__(self, url: str) -> None:
        self.request = _FakeRequest(url)
        self.continued = 0
        self.aborted = 0

    async def continue_(self) -> None:
        self.continued += 1

    async def abort(self, error_code: str | None = None) -> None:
        self.aborted += 1


class _TrapUrlRoute(_FakeRoute):
    """Route that records any read of the nonexistent ``route.url``."""

    def __init__(self, url: str) -> None:
        super().__init__(url)
        self.url_accessed = False

    @property
    def url(self) -> str:  # type: ignore[override]
        self.url_accessed = True
        return "http://10.0.0.1/"


class _BrokenRequest:
    @property
    def url(self) -> str:
        raise RuntimeError("request URL unavailable")


class _BrokenRoute:
    def __init__(self) -> None:
        self.request = _BrokenRequest()
        self.continued = 0
        self.aborted = 0

    async def continue_(self) -> None:
        self.continued += 1

    async def abort(self, error_code: str | None = None) -> None:
        self.aborted += 1


def _run(
    route: Any,
    blocked: list[dict[str, Any]] | None = None,
    history: list[str] | None = None,
) -> list[dict[str, Any]]:
    blocked = [] if blocked is None else blocked
    asyncio.run(
        _intercept_request(
            route,
            blocked_redirects=blocked,
            navigation_history=[_ORIGIN] if history is None else history,
        )
    )
    return blocked


# ---------------------------------------------------------------------------
# A. Route handler unit tests
# ---------------------------------------------------------------------------


def test_handler_reads_url_from_route_request_not_route_url() -> None:
    route = _TrapUrlRoute("https://8.8.8.8/")
    blocked = _run(route)

    assert route.url_accessed is False
    assert route.continued == 1
    assert route.aborted == 0
    assert blocked == []


def test_route_fake_has_no_url_attribute_matching_real_api() -> None:
    route = _FakeRoute("https://8.8.8.8/")
    assert not hasattr(route, "url")


def test_permitted_https_request_is_continued_exactly_once() -> None:
    route = _FakeRoute("https://8.8.8.8/page")
    blocked = _run(route)

    assert route.continued == 1
    assert route.aborted == 0
    assert blocked == []


def test_permitted_http_request_is_continued_exactly_once() -> None:
    route = _FakeRoute("http://8.8.8.8/page")
    blocked = _run(route)

    assert route.continued == 1
    assert route.aborted == 0
    assert blocked == []


def test_prohibited_request_is_aborted_exactly_once() -> None:
    route = _FakeRoute("http://127.0.0.1/")
    blocked = _run(route)

    assert route.aborted == 1
    assert route.continued == 0
    assert len(blocked) == 1


def test_prohibited_request_is_never_continued() -> None:
    route = _FakeRoute("http://169.254.169.254/latest/meta-data/")
    _run(route)

    assert route.continued == 0
    assert route.aborted == 1


def test_blocked_evidence_records_origin_and_destination() -> None:
    route = _FakeRoute("http://10.0.0.1/internal")
    blocked = _run(route, history=["https://origin.example/start"])

    assert blocked == [
        {
            "from_url": "https://origin.example/start",
            "to_url": "http://10.0.0.1/internal",
            "redirect_type": "http",
            "reason": "ssrf_blocked",
        }
    ]


def test_blocked_evidence_tolerates_empty_navigation_history() -> None:
    route = _FakeRoute("http://127.0.0.1/")
    blocked = _run(route, history=[])

    assert blocked[0]["from_url"] == ""
    assert blocked[0]["to_url"] == "http://127.0.0.1/"


def test_unexpected_validation_error_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(_url: str) -> bool:
        raise RuntimeError("validator crashed")

    monkeypatch.setattr(browser_module, "is_redirect_destination_allowed", _boom)
    route = _FakeRoute("https://8.8.8.8/")
    blocked = _run(route)

    assert route.aborted == 1
    assert route.continued == 0
    assert blocked == []  # no evidence claim for an unclassifiable failure


def test_unreadable_request_url_fails_closed() -> None:
    route = _BrokenRoute()
    _run(route)

    assert route.aborted == 1
    assert route.continued == 0


# ---------------------------------------------------------------------------
# C. Security regression tests (handler-level)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,hello",
    ],
)
def test_unsupported_schemes_are_aborted(url: str) -> None:
    route = _FakeRoute(url)
    blocked = _run(route)

    assert route.aborted == 1
    assert route.continued == 0
    assert blocked[0]["reason"] == "ssrf_blocked"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://169.254.169.254/",
        "http://[::1]/",
    ],
)
def test_prohibited_destinations_are_aborted(url: str) -> None:
    route = _FakeRoute(url)
    _run(route)

    assert route.aborted == 1
    assert route.continued == 0


def test_redirect_destination_is_validated_per_request() -> None:
    """A redirect hop (any intercepted request) is validated independently."""
    route = _FakeRoute("http://192.168.1.1/target")
    blocked = _run(route)

    assert route.aborted == 1
    assert blocked[0]["to_url"] == "http://192.168.1.1/target"
    assert blocked[0]["redirect_type"] == "http"


def test_subresource_requests_are_validated_individually() -> None:
    permitted_script = _FakeRoute("https://8.8.8.8/app.js")
    blocked_tracker = _FakeRoute("http://192.168.1.50/track.js")
    permitted_image = _FakeRoute("https://8.8.8.8/logo.png")
    blocked: list[dict[str, Any]] = []

    for route in (permitted_script, blocked_tracker, permitted_image):
        _run(route, blocked=blocked)

    assert permitted_script.continued == 1 and permitted_script.aborted == 0
    assert blocked_tracker.continued == 0 and blocked_tracker.aborted == 1
    assert permitted_image.continued == 1 and permitted_image.aborted == 0
    assert [entry["to_url"] for entry in blocked] == ["http://192.168.1.50/track.js"]


def test_continue_and_abort_are_mutually_exclusive() -> None:
    for url in ("https://8.8.8.8/", "http://192.168.1.1/"):
        route = _FakeRoute(url)
        _run(route)
        assert route.continued + route.aborted == 1


def test_download_callback_cancels_download() -> None:
    class _FakeDownload:
        def __init__(self) -> None:
            self.cancelled = 0

        async def cancel(self) -> None:
            self.cancelled += 1

    download = _FakeDownload()

    async def scenario() -> None:
        _cancel_download(download)
        await asyncio.sleep(0)
        assert download.cancelled == 1

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# B. Real-browser integration test
# ---------------------------------------------------------------------------


# 1x1 transparent PNG.
_PNG_1X1 = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)

_PAGE = (
    b"<!doctype html><html><head>"
    b"<title>Interception Test Page</title>"
    b"<link rel='stylesheet' href='http://10.255.255.1/x.css'>"
    b"</head><body>"
    b"<h1>Interception Test</h1>"
    b"<img src='/ok.png' alt='permitted subresource'>"
    b"<script>window.__ok = true;</script>"
    b"</body></html>"
)


class _PageHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        if self.path == "/ok.png":
            body = _PNG_1X1
            content_type = "image/png"
        elif self.path == "/":
            body = _PAGE
            content_type = "text/html"
        else:
            body = b"not found"
            content_type = "text/plain"
            self.send_response(404)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


def _find_free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.asyncio
async def test_real_browser_request_interception_permits_and_blocks(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Launch Chromium and exercise the real route handler end to end.

    A local server on 127.0.0.1 serves a page whose permitted subresource must
    load and whose prohibited subresource must be aborted. The SSRF policy is
    patched only for the loopback test origin; every other destination still
    uses the production validator.
    """
    try:
        from playwright.async_api import async_playwright  # noqa: F401
    except ImportError:
        pytest.skip("Playwright not installed")

    real_is_destination_allowed = browser_module.is_destination_allowed

    def _test_only_policy(url: str) -> bool:
        host = urlsplit(url).hostname or ""
        if host in ("127.0.0.1", "localhost"):
            return True
        return real_is_destination_allowed(url)

    monkeypatch.setattr(browser_module, "is_destination_allowed", _test_only_policy)
    monkeypatch.setattr(
        browser_module, "is_redirect_destination_allowed", _test_only_policy
    )

    port = _find_free_port()
    server = HTTPServer(("127.0.0.1", port), _PageHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    service = BrowserService(
        InspectionConfig(
            navigation_timeout=10.0,
            max_concurrent_inspections=1,
            capture_viewport_screenshot=False,
            capture_fullpage_screenshot=False,
            screenshot_dir=str(tmp_path / "screenshots"),
        )
    )
    try:
        await service.start()
        result = await service.inspect(f"http://127.0.0.1:{port}/")

        assert result.blocked is False
        assert result.title.status == EvidenceStatus.OBSERVED
        assert result.title.value == "Interception Test Page"

        blocked = [
            entry
            for entry in (result.redirects.value or [])
            if entry.get("reason") == "ssrf_blocked"
        ]
        assert any(
            entry.get("to_url") == "http://10.255.255.1/x.css" for entry in blocked
        ), f"blocked subresource evidence missing: {result.redirects.value!r}"
    finally:
        await service.stop()
        server.shutdown()
        server.server_close()

    # Resources are released.
    assert service.is_started is False
    assert service._browser is None  # noqa: SLF001
    assert service._playwright is None  # noqa: SLF001


@pytest.mark.asyncio
async def test_real_browser_cleanup_after_failed_interception(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """A blocked navigation must still clean up context and browser state."""
    try:
        from playwright.async_api import async_playwright  # noqa: F401
    except ImportError:
        pytest.skip("Playwright not installed")

    real_is_destination_allowed = browser_module.is_destination_allowed

    def _test_only_policy(url: str) -> bool:
        host = urlsplit(url).hostname or ""
        if host in ("127.0.0.1", "localhost"):
            return True
        return real_is_destination_allowed(url)

    monkeypatch.setattr(browser_module, "is_destination_allowed", _test_only_policy)
    monkeypatch.setattr(
        browser_module, "is_redirect_destination_allowed", _test_only_policy
    )

    port = _find_free_port()
    server = HTTPServer(("127.0.0.1", port), _PageHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    service = BrowserService(
        InspectionConfig(
            navigation_timeout=10.0,
            max_concurrent_inspections=1,
            capture_viewport_screenshot=False,
            capture_fullpage_screenshot=False,
            screenshot_dir=str(tmp_path / "screenshots"),
        )
    )
    try:
        await service.start()
        # Unreachable port on loopback: permitted by the test-only policy but
        # the connection fails, so inspect must raise InspectionError.
        dead_port = _find_free_port()
        with pytest.raises(InspectionError):
            await service.inspect(f"http://127.0.0.1:{dead_port}/")
    finally:
        await service.stop()
        server.shutdown()
        server.server_close()

    assert service.is_started is False
    assert service._browser is None  # noqa: SLF001
    assert service._playwright is None  # noqa: SLF001
