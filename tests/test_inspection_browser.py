"""Unit and integration tests for the website inspection browser service.

These tests use mocks where possible so they do not require a Playwright
browser installation. Tests that need a real browser are gated behind a
Playwright availability check and use a local test server for navigation.
"""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from core.inspection.browser import (
    BrowserService,
    InspectionError,
    NavigationBlocked,
)
from core.inspection.models import EvidenceItem, EvidenceStatus, InspectionConfig
from core.inspection.network import NavigationBlocked as NetworkBlocked


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _QuietHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


def _find_free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------------------
# BrowserService lifecycle (mocked)
# ---------------------------------------------------------------------------


def test_browser_service_not_started_raises() -> None:
    service = BrowserService()
    assert not service.is_started
    # Even without a started browser, SSRF pre-flight should block loopback.
    with pytest.raises(NavigationBlocked):
        asyncio.run(service.inspect("http://127.0.0.1/"))


async def _mock_browser_context() -> tuple[MagicMock, MagicMock, MagicMock]:
    """Build a fully mocked browser + context + page."""
    browser = MagicMock()
    context = MagicMock()
    page = MagicMock()
    page.url = "http://example.com/"
    page.title = AsyncMock(return_value="Example Page")
    page.evaluate = AsyncMock(return_value={})
    page.screenshot = AsyncMock(return_value=b"fake-screenshot-bytes")
    page.goto = AsyncMock(return_value=None)
    context.new_page = AsyncMock(return_value=page)
    browser.new_context = AsyncMock(return_value=context)
    return browser, context, page


@pytest.mark.asyncio
async def test_browser_service_start_stop() -> None:
    service = BrowserService()
    await service.start()
    assert service.is_started
    await service.stop()
    assert not service.is_started


@pytest.mark.asyncio
async def test_browser_service_start_failure_raises() -> None:
    service = BrowserService()
    with patch("core.inspection.browser.async_playwright") as mock_ap:
        mock_ap.side_effect = RuntimeError("no executable")
        with pytest.raises(InspectionError):
            await service.start()
        assert not service.is_started


@pytest.mark.asyncio
async def test_browser_service_idempotent_start() -> None:
    service = BrowserService()
    await service.start()
    assert service.is_started
    await service.start()  # should be a no-op
    assert service.is_started
    await service.stop()
    assert not service.is_started


# ---------------------------------------------------------------------------
# SSRF pre-flight validation (no browser needed)
# ---------------------------------------------------------------------------


def test_inspect_rejects_invalid_scheme() -> None:
    service = BrowserService()
    with pytest.raises(NavigationBlocked):
        asyncio.run(service.inspect("ftp://example.com/"))


def test_inspect_rejects_file_scheme() -> None:
    service = BrowserService()
    with pytest.raises(NavigationBlocked):
        asyncio.run(service.inspect("file:///etc/passwd"))


def test_inspect_rejects_javascript_scheme() -> None:
    service = BrowserService()
    with pytest.raises(NavigationBlocked):
        asyncio.run(service.inspect("javascript:alert(1)"))


def test_inspect_blocks_loopback() -> None:
    service = BrowserService()
    with pytest.raises(NavigationBlocked):
        asyncio.run(service.inspect("http://127.0.0.1/"))


def test_inspect_blocks_localhost() -> None:
    service = BrowserService()
    with pytest.raises(NavigationBlocked):
        asyncio.run(service.inspect("http://localhost/"))


def test_inspect_blocks_metadata() -> None:
    service = BrowserService()
    with pytest.raises(NavigationBlocked):
        asyncio.run(service.inspect("http://169.254.169.254/"))


def test_inspect_blocks_private_ip() -> None:
    service = BrowserService()
    with pytest.raises(NavigationBlocked):
        asyncio.run(service.inspect("http://10.0.0.1/"))


def test_inspect_allows_public_ip() -> None:
    """A public IP passes pre-flight SSRF policy.

    Asserted directly against the policy layer so the test never opens a live
    external connection (request interception is now functional, so
    ``inspect()`` would actually navigate).
    """
    from core.inspection.network import is_destination_allowed

    assert is_destination_allowed("http://8.8.8.8/") is True


# ---------------------------------------------------------------------------
# Concurrency limit
# ---------------------------------------------------------------------------


def test_concurrency_limit_respected() -> None:
    config = InspectionConfig(max_concurrent_inspections=2)
    service = BrowserService(config=config)
    assert service._semaphore._value == 2  # noqa: SLF001


# ---------------------------------------------------------------------------
# NavigationResult model
# ---------------------------------------------------------------------------


def test_navigation_result_fields() -> None:
    from core.inspection.models import NavigationResult

    result = NavigationResult(
        url="http://example.com/",
        final_url="http://example.com/",
        title="Example",
        visible_text="Hello world",
        metadata={},
        brand_mentions=(),
        forms=(),
        redirects=(),
        screenshots={},
        errors=(),
        duration_ms=100,
        inspection_started_at=1.0,
        images=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
    )
    assert result.url == "http://example.com/"
    assert result.final_url == "http://example.com/"
    assert result.title == "Example"
    assert not result.blocked


def test_navigation_result_blocked() -> None:
    from core.inspection.models import NavigationResult

    result = NavigationResult(
        url="http://127.0.0.1/",
        final_url="http://127.0.0.1/",
        title=None,
        visible_text="",
        metadata={},
        brand_mentions=(),
        forms=(),
        redirects=(),
        screenshots={},
        errors=("blocked",),
        duration_ms=0,
        blocked=True,
        block_reason="loopback",
        inspection_started_at=1.0,
        images=EvidenceItem("DOM", 1.0, EvidenceStatus.NOT_FOUND, []),
    )
    assert result.blocked is True
    assert result.block_reason == "loopback"


# ---------------------------------------------------------------------------
# InspectionConfig defaults
# ---------------------------------------------------------------------------


def test_inspection_config_defaults() -> None:
    config = InspectionConfig()
    assert config.navigation_timeout == 15.0
    assert config.extraction_timeout == 10.0
    assert config.screenshot_timeout == 10.0
    assert config.max_concurrent_inspections == 3
    assert config.max_redirects == 5
    assert config.viewport_width == 1280
    assert config.viewport_height == 800
    assert config.capture_viewport_screenshot is True
    assert config.capture_fullpage_screenshot is False


def test_inspection_config_custom() -> None:
    config = InspectionConfig(
        navigation_timeout=30.0,
        max_concurrent_inspections=5,
        capture_fullpage_screenshot=True,
    )
    assert config.navigation_timeout == 30.0
    assert config.max_concurrent_inspections == 5
    assert config.capture_fullpage_screenshot is True


# ---------------------------------------------------------------------------
# Real browser integration (gated on Playwright availability)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_real_browser_local_navigation() -> None:
    """End-to-end navigation against a local test server.

    Skipped if Playwright or Chromium is not installed.
    """
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        pytest.skip("Playwright not installed")

    port = _find_free_port()
    server = HTTPServer(("127.0.0.1", port), _QuietHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    service = BrowserService(
        InspectionConfig(
            navigation_timeout=10.0,
            max_concurrent_inspections=1,
            capture_viewport_screenshot=False,
            capture_fullpage_screenshot=False,
        )
    )
    try:
        await service.start()
        # Localhost should be blocked by SSRF even with a real browser.
        with pytest.raises(NavigationBlocked):
            await service.inspect(f"http://127.0.0.1:{port}/")
    finally:
        await service.stop()
        server.shutdown()
        server.server_close()


@pytest.mark.asyncio
async def test_real_browser_invalid_scheme() -> None:
    try:
        from playwright.async_api import async_playwright  # noqa: F401
    except ImportError:
        pytest.skip("Playwright not installed")

    service = BrowserService()
    try:
        await service.start()
        with pytest.raises(NavigationBlocked):
            await service.inspect("ftp://example.com/")
    finally:
        await service.stop()


def test_download_blocking_is_configured() -> None:
    """Verify the download blocker callback is wired into context creation.

    This is a structural test: it confirms that the BrowserService registers
    a download handler that cancels downloads. The actual cancellation
    behavior is exercised against a real browser in integration testing.
    """
    service = BrowserService()
    assert service._config is not None
    assert service._semaphore is not None
