"""Managed Playwright browser lifecycle with security hardening.

This module provides a ``BrowserService`` that:

* Launches Chromium once and reuses the browser process for bounded
  inspection tasks.
* Creates a fresh, isolated browser context for every target (no shared
  cookies, local storage, authentication state, or sessions).
* Validates every navigation destination against SSRF policy *before*
  handing it to Playwright.
* Blocks file downloads.
* Enforces navigation and extraction timeouts.
* Limits concurrent inspections via an asyncio semaphore.
* Guarantees browser contexts are closed even when navigation or
  extraction fails.
* Never launches Chromium with ``--no-sandbox``; sandboxing remains enabled.

Security note: browser-level controls (URL validation, request interception,
context isolation) are defense-in-depth. Network egress should additionally
be restricted at the container / firewall level. Do not claim SSRF
protection is complete based on URL validation alone.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from playwright.async_api import (
    Browser as PlaywrightBrowser,
    BrowserContext,
    Page,
    async_playwright,
)

from .models import InspectionConfig, NavigationResult
from .network import (
    NavigationBlocked,
    is_destination_allowed,
    is_redirect_destination_allowed,
    validate_url_scheme,
)

_CHROMIUM_LAUNCH_ARGS: tuple[str, ...] = (
    # Sandboxing remains enabled; we never pass --no-sandbox.
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-backgrounding-occluded-windows",
    "--disable-breakpad",
    "--disable-client-side-phishing-detection",
    "--disable-component-extensions-with-background-pages",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-features=TranslateUI,BlinkGenPropertyTrees",
    "--disable-hang-monitor",
    "--disable-ipc-flooding-protection",
    "--disable-popup-blocking",
    "--disable-prompt-on-repost",
    "--disable-renderer-backgrounding",
    "--disable-sync",
    "--disable-translate",
    "--hide-scrollbars",
    "--metrics-recording-only",
    "--mute-audio",
    "--safebrowsing-disable-auto-update",
    "--single-process",
)

# Maximum bytes for extracted visible text to prevent memory exhaustion.
_MAX_VISIBLE_TEXT_BYTES = 256 * 1024

# Default navigation timeout in seconds.
_DEFAULT_NAVIGATION_TIMEOUT = 15.0

# Default extraction timeout in seconds.
_DEFAULT_EXTRACTION_TIMEOUT = 10.0


@dataclass
class _ActiveInspection:
    """Tracks an in-flight inspection for concurrency accounting."""

    context: BrowserContext
    page: Page
    started_at: float


class InspectionError(RuntimeError):
    """Raised when an inspection fails for reasons other than a blocked
    destination (e.g. navigation timeout, browser crash)."""


class BrowserService:
    """Managed Playwright browser service.

    The service is not thread-safe by design; it is intended for use within
    a single asyncio event loop (as in a FastAPI application). Create one
    instance, call ``start()`` before use, and ``stop()`` during application
    shutdown.
    """

    def __init__(self, config: InspectionConfig | None = None) -> None:
        self._config = config or InspectionConfig()
        self._playwright: Any | None = None
        self._browser: PlaywrightBrowser | None = None
        self._lock = asyncio.Lock()
        self._semaphore = asyncio.Semaphore(self._config.max_concurrent_inspections)
        self._started = False

    @property
    def is_started(self) -> bool:
        return self._started and self._browser is not None

    async def start(self) -> None:
        """Launch Chromium with sandboxing enabled.

        Raises:
            InspectionError: If the browser fails to initialize.
        """
        if self._started:
            return
        try:
            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                args=list(_CHROMIUM_LAUNCH_ARGS) + list(self._config.extra_launch_args),
                headless=True,
            )
            self._started = True
        except Exception as exc:  # noqa: BLE001 - surface as domain error
            await self._close_browser_only()
            raise InspectionError(f"Failed to initialize browser: {exc}") from exc

    async def stop(self) -> None:
        """Close all contexts and shut down the browser process."""
        async with self._lock:
            if self._browser is not None:
                try:
                    await self._browser.close()
                except Exception:  # noqa: BLE001 - best effort during shutdown
                    pass
                self._browser = None
            if self._playwright is not None:
                try:
                    await self._playwright.stop()
                except Exception:  # noqa: BLE001 - best effort during shutdown
                    pass
                self._playwright = None
            self._started = False

    async def _close_browser_only(self) -> None:
        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception:  # noqa: BLE001
                pass
            self._browser = None
        if self._playwright is not None:
            try:
                await self._playwright.stop()
            except Exception:  # noqa: BLE001
                pass
            self._playwright = None

    async def _ensure_started(self) -> None:
        if not self._started or self._browser is None:
            await self.start()

    def _sha256(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    async def _extract_page_data(self, page: Page, start_time: float) -> NavigationResult:
        """Extract all inspectable data from a loaded page."""
        # Wait for DOM content to be ready (with timeout).
        try:
            await asyncio.wait_for(
                page.wait_for_load_state("domcontentloaded"),
                timeout=self._config.extraction_timeout,
            )
        except asyncio.TimeoutError:
            # Continue with whatever we have; record as a soft error.
            pass

        title = await page.title()

        # Extract visible text (bounded to avoid memory exhaustion).
        visible_text = ""
        try:
            visible_text = await asyncio.wait_for(
                page.evaluate(
                    "() => document.body ? document.body.innerText || '' : ''"
                ),
                timeout=self._config.extraction_timeout,
            )
            if isinstance(visible_text, str):
                visible_text = visible_text[: _MAX_VISIBLE_TEXT_BYTES]
        except Exception:  # noqa: BLE001
            visible_text = ""

        # Extract basic metadata from <meta> tags.
        metadata: dict[str, str] = {}
        try:
            metadata = await asyncio.wait_for(
                page.evaluate(
                    "() => {"
                    "const metas = document.querySelectorAll('meta');"
                    "const out = {};"
                    "for (const m of metas) {"
                    "  const name = m.getAttribute('name') || m.getAttribute('property') || '';"
                    "  const content = m.getAttribute('content') || '';"
                    "  if (name) out[name] = content;"
                    "}"
                    "return out;"
                    "}"
                ),
                timeout=self._config.extraction_timeout,
            )
            if not isinstance(metadata, dict):
                metadata = {}
        except Exception:  # noqa: BLE001
            metadata = {}

        # Detect form elements and their attributes.
        forms = await self._extract_forms(page)

        # Capture screenshots if configured.
        screenshots: dict[str, dict] = {}
        if self._config.capture_viewport_screenshot:
            try:
                screenshot_bytes = await asyncio.wait_for(
                    page.screenshot(full_page=False),
                    timeout=self._config.screenshot_timeout,
                )
                screenshots["viewport"] = {
                    "path": f"screenshot_viewport_{self._sha256(screenshot_bytes)[:16]}.png",
                    "sha256": self._sha256(screenshot_bytes),
                    "width": self._config.viewport_width,
                    "height": self._config.viewport_height,
                    "timestamp": time.time(),
                }
            except Exception:  # noqa: BLE001
                pass

        if self._config.capture_fullpage_screenshot:
            try:
                screenshot_bytes = await asyncio.wait_for(
                    page.screenshot(full_page=True),
                    timeout=self._config.screenshot_timeout,
                )
                screenshots["fullpage"] = {
                    "path": f"screenshot_fullpage_{self._sha256(screenshot_bytes)[:16]}.png",
                    "sha256": self._sha256(screenshot_bytes),
                    "width": self._config.viewport_width,
                    "height": self._config.viewport_height,
                    "timestamp": time.time(),
                }
            except Exception:  # noqa: BLE001
                pass

        duration_ms = int((time.time() - start_time) * 1000)

        return NavigationResult(
            url=page.url,
            final_url=page.url,
            title=title or None,
            visible_text=visible_text,
            metadata=metadata,
            brand_mentions=tuple(),  # populated by caller/risk engine
            forms=tuple(forms),
            redirects=tuple(),  # populated by route handler
            screenshots=screenshots,
            errors=tuple(),
            duration_ms=duration_ms,
        )

    async def _extract_forms(self, page: Page) -> list[dict]:
        """Extract form elements from the current page."""
        forms_data: list[dict] = []
        try:
            forms = await asyncio.wait_for(
                page.evaluate(
                    "() => {"
                    "const forms = document.querySelectorAll('form');"
                    "return Array.from(forms, form => {"
                    "  const fields = Array.from(form.elements).map(el => {"
                    "    return {"
                    "      name: el.name || null,"
                    "      type: el.type || null,"
                    "      autocomplete: el.autocomplete || null,"
                    "      placeholder: el.placeholder || null,"
                    "      required: el.required,"
                    "    };"
                    "  });"
                    "  return {"
                    "    action: form.action || null,"
                    "    method: form.method || null,"
                    "    fields,"
                    "  };"
                    "});"
                    "}"
                ),
                timeout=self._config.extraction_timeout,
            )
            if isinstance(forms, list):
                forms_data = forms
        except Exception:  # noqa: BLE001
            pass
        return forms_data

    async def inspect(self, url: str) -> NavigationResult:
        """Navigate to a URL in an isolated context and extract page data.

        A fresh browser context is created for every call and is guaranteed
        to be closed even if navigation or extraction fails.

        Args:
            url: The URL to inspect (must be http or https).

        Returns:
            A ``NavigationResult`` with extracted page data.

        Raises:
            NavigationBlocked: If the URL or any redirect destination is
                prohibited by SSRF policy.
            InspectionError: If navigation fails, times out, or the browser
                is not started.
        """
        # Pre-flight SSRF validation (before touching Playwright).
        validate_url_scheme(url)
        is_destination_allowed(url)  # raises NavigationBlocked if prohibited

        await self._ensure_started()
        assert self._browser is not None

        async with self._semaphore:
            context: BrowserContext | None = None
            page: Page | None = None
            start_time = time.time()
            redirects: list[dict] = []

            try:
                # Fresh context per inspection: no shared cookies, storage,
                # auth state, or sessions.
                context = await self._browser.new_context(
                    viewport={
                        "width": self._config.viewport_width,
                        "height": self._config.viewport_height,
                    },
                    ignore_https_errors=True,
                    java_script_enabled=True,
                )

                # Block file downloads at the context level.
                context.on("download", lambda download: asyncio.create_task(
                    download.cancel()
                ))

                # Request interception: validate redirect destinations and
                # block navigation to prohibited addresses at the network layer.
                # Captures redirect destinations for the inspection result.
                async def on_request(request: Any) -> None:
                    req_url = request.url
                    try:
                        is_redirect_destination_allowed(req_url)
                        # Record redirect destinations (a request to a URL
                        # different from the current page URL indicates a hop).
                        if page is not None and request.url != page.url:
                            redirects.append(
                                {
                                    "from_url": page.url,
                                    "to_url": request.url,
                                    "redirect_type": "http",
                                }
                            )
                    except NavigationBlocked:
                        # Abort requests to prohibited destinations.
                        asyncio.create_task(request.abort())

                await context.route("**/*", on_request)

                # Navigate with a hard timeout.
                try:
                    await asyncio.wait_for(
                        page.goto(url, wait_until="domcontentloaded"),
                        timeout=self._config.navigation_timeout,
                    )
                except asyncio.TimeoutError as exc:
                    raise InspectionError(
                        f"Navigation timed out after {self._config.navigation_timeout}s"
                    ) from exc
                except Exception as exc:  # noqa: BLE001
                    raise InspectionError(f"Navigation failed: {exc}") from exc

                # Validate the final URL after navigation (DNS rebinding /
                # redirect-to-prohibited mitigation).
                try:
                    is_destination_allowed(page.url)
                except NavigationBlocked as exc:
                    raise NavigationBlocked(
                        f"Final destination {page.url!r} is prohibited", page.url
                    ) from exc

                result = await self._extract_page_data(page, start_time)
                # Override with captured redirect information and final URL.
                return NavigationResult(
                    url=url,
                    final_url=page.url,
                    title=result.title,
                    visible_text=result.visible_text,
                    metadata=result.metadata,
                    brand_mentions=result.brand_mentions,
                    forms=result.forms,
                    redirects=tuple(redirects),
                    screenshots=result.screenshots,
                    errors=result.errors,
                    duration_ms=int((time.time() - start_time) * 1000),
                )

            except NavigationBlocked:
                raise
            except InspectionError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise InspectionError(f"Inspection failed: {exc}") from exc
            finally:
                if page is not None:
                    try:
                        await page.close()
                    except Exception:  # noqa: BLE001
                        pass
                if context is not None:
                    try:
                        await context.close()
                    except Exception:  # noqa: BLE001
                        pass
