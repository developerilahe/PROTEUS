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

Evidence integrity: every extracted observation carries an
``EvidenceItem`` with source, timestamp, status
(``observed`` / ``not_found`` / ``unavailable`` / ``failed``), and the
original value where appropriate.

Security note: browser-level controls (URL validation, request interception,
context isolation) are defense-in-depth. Network egress should additionally
be restricted at the container / firewall level. Do not claim SSRF
protection is complete based on URL validation alone.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import signal
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import urljoin, urlsplit

from playwright.async_api import (
    Browser as PlaywrightBrowser,
    BrowserContext,
    Page,
    async_playwright,
)

from .models import (
    EvidenceItem,
    EvidenceStatus,
    InspectionConfig,
    NavigationResult,
)
from .network import (
    NavigationBlocked,
    is_destination_allowed,
    is_redirect_destination_allowed,
    validate_url_scheme,
)

from core.identity import ValidationStatus, parse_domain_identity
from core.schemas import (
    FormEvidenceSchema,
    FormFieldSchema,
    ImageSchema,
    InspectionResultSchema,
    RedirectHopSchema,
    ScreenshotRefSchema,
)

def _proc_state(pid: int) -> str | None:
    try:
        stat = (Path("/proc") / str(pid) / "stat").read_text(encoding="utf-8")
        return stat.rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return None


def _chrome_descendants(root_pid: int) -> set[int]:
    """Return Chrome process PIDs descended from root_pid (Linux only)."""
    if not sys.platform.startswith("linux"):
        return set()
    parents: dict[int, int] = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat = (entry / "stat").read_text(encoding="utf-8")
            parents[pid] = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            continue
    children: dict[int, list[int]] = defaultdict(list)
    for pid, parent in parents.items():
        children[parent].append(pid)
    descendants: set[int] = set()
    stack = [root_pid]
    while stack:
        for child in children.get(stack.pop(), []):
            descendants.add(child)
            stack.append(child)
    found: set[int] = set()
    for pid in descendants:
        try:
            cmd = (Path("/proc") / str(pid) / "cmdline").read_bytes()
        except OSError:
            continue
        if b"chrome" in cmd.lower():
            found.add(pid)
    return found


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
    "--disable-prompt-on-repost",
    "--disable-renderer-backgrounding",
    "--disable-sync",
    "--disable-translate",
    "--hide-scrollbars",
    "--metrics-recording-only",
    "--mute-audio",
    "--safebrowsing-disable-auto-update",
)

# Maximum bytes for extracted visible text to prevent memory exhaustion.
_MAX_VISIBLE_TEXT_BYTES = 256 * 1024

# Default navigation timeout in seconds.
_DEFAULT_NAVIGATION_TIMEOUT = 15.0

# Default extraction timeout in seconds.
_DEFAULT_EXTRACTION_TIMEOUT = 10.0


def _cancel_download(download: Any) -> None:
    """Cancel a download that a navigation attempted to trigger.

    Registered as the context-level ``download`` handler so that a page
    cannot persist files to disk during an inspection.
    """
    asyncio.create_task(download.cancel())


async def _intercept_request(
    route: Any,
    *,
    blocked_redirects: list[dict[str, Any]],
    navigation_history: list[str],
    fixture_origin: tuple[str, str] | None = None,
) -> None:
    """Validate one intercepted request and resolve it explicitly.

    Playwright route handlers receive a ``Route`` object; the request URL
    lives on ``route.request.url`` (``Route`` itself has no ``url``).
    Every intercepted request must be resolved exactly once:

    * permitted destinations are continued;
    * prohibited destinations are aborted and recorded as blocked evidence;
    * unexpected validation failures are aborted (fail closed), so a request
      is never released merely because validation raised.

    Args:
        route: Playwright ``Route`` for the intercepted request.
        blocked_redirects: Shared evidence list for blocked requests.
        navigation_history: Main-frame URL history used to attribute the
            origin URL of a blocked request.
    """
    to_url = ""
    try:
        to_url = route.request.url
        if getattr(route.request, "method", "GET") not in {"GET", "HEAD"}:
            await route.abort()
            return
        if fixture_origin is None or not _same_origin(to_url, fixture_origin):
            is_redirect_destination_allowed(to_url)
    except NavigationBlocked:
        if not any(
            entry.get("to_url") == to_url and entry.get("reason") == "ssrf_blocked"
            for entry in blocked_redirects
        ):
            blocked_redirects.append(
                {
                    "from_url": navigation_history[-1] if navigation_history else "",
                    "to_url": to_url,
                    "redirect_type": "http",
                    "reason": "ssrf_blocked",
                }
            )
        await route.abort()
    except Exception:  # noqa: BLE001 - fail closed on unexpected errors
        # Unknown failure (including an unreadable request URL): never
        # release the request.
        await route.abort()
    else:
        await route.continue_()


def _meta_refresh_target(html: bytes, base_url: str) -> str | None:
    """Return the absolute target of a meta refresh, if present.

    Meta refresh is client-side behaviour and must not be reported as an
    HTTP redirect or given a fabricated status code.
    """
    for tag in re.findall(rb"<meta\b[^>]*>", html, re.I):
        if not re.search(rb"http-equiv\s*=\s*['\"]?\s*refresh", tag, re.I):
            continue
        match = re.search(rb"content\s*=\s*([\"'])(.*?)\1", tag, re.I | re.S)
        if not match:
            continue
        content = match.group(2).decode("latin-1", "replace")
        target_match = re.search(r"url\s*=\s*(.+)$", content, re.I)
        if not target_match:
            continue
        target = target_match.group(1).strip().strip("'\"").strip()
        if target:
            return urljoin(base_url, target)
    return None


async def _meta_refresh_target_from_response(
    response: Any, context: BrowserContext
) -> str | None:
    """Return a meta-refresh target from the inspected document.

    A zero-delay meta refresh can navigate the page before Playwright releases
    the original response body, making ``Response.body()`` fail with
    ``No resource with given identifier found``. In that case re-read the same
    already-validated document with a non-following API request. Never invent a
    target and never follow redirects in the fallback request.
    """
    try:
        body = await asyncio.wait_for(response.body(), timeout=2.0)
    except Exception:  # noqa: BLE001 - body may be released after navigation
        try:
            is_destination_allowed(response.url)
            fallback = await asyncio.wait_for(
                context.request.get(
                    response.url, max_redirects=0, timeout=2000
                ),
                timeout=2.0,
            )
            if fallback.status >= 400:
                return None
            body = await asyncio.wait_for(fallback.body(), timeout=2.0)
        except Exception:  # noqa: BLE001 - absent evidence is not fabricated
            return None
    return _meta_refresh_target(body, response.url)


class InspectionError(RuntimeError):
    """Raised when an inspection fails for reasons other than a blocked
    destination (e.g. navigation timeout, browser crash)."""


class NavigationTimeout(InspectionError):
    """Navigation exceeded the configured timeout. Inconclusive, not inactive."""


class ConnectionFailure(InspectionError):
    """The browser could not connect. Inconclusive, not nonexistent."""


class BrowserFailure(InspectionError):
    """The browser service itself failed to initialize or execute an inspection."""


class FixturePolicyError(NavigationBlocked):
    """A controlled inspection fixture was requested in a forbidden context."""


@dataclass(frozen=True)
class InspectionObservation(NavigationResult):
    """Navigation result with the main-document HTTP response preserved.

    The extra fields are additive: existing ``navigation_result_to_schema``
    consumers continue to see an ordinary ``NavigationResult``.
    """

    http_status: int | None = None
    main_response_url: str | None = None


_INSPECTION_FIXTURE_ENV = "PROTEUS_INSPECTION_FIXTURE"


def _fixture_origin(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return parts.scheme.lower(), parts.netloc.lower()


def _same_origin(url: str, origin: tuple[str, str]) -> bool:
    return _fixture_origin(url) == origin


def _append_bounded(items: list[Any], value: Any, cap: int) -> None:
    """Record one passive observation without letting a page fill memory."""
    if len(items) < cap:
        items.append(value)


def _host_matches(host: str, domain: str) -> bool:
    host = host.lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    return bool(host and domain and (host == domain or host.endswith("." + domain)))


# Recognized third-party roles are names only: recognition never implies
# legitimacy, safety, ownership or a maliciousness verdict.
_IDP_DOMAINS: tuple[str, ...] = (
    "accounts.google.com", "login.microsoftonline.com", "sts.windows.net",
    "login.live.com", "auth0.com", "okta.com", "idp.apple.net",
    "appleid.apple.com", "github.com", "gitlab.com",
)
_PAYMENT_DOMAINS: tuple[str, ...] = (
    "stripe.com", "checkout.stripe.com", "paypal.com", "braintreegateway.com",
    "adyen.com", "squareup.com", "klarna.com", "worldpay.com",
)
_SSO_ACTION_MARKERS: tuple[str, ...] = (
    "sso", "oauth", "saml", "openid", "signin", "sign-in", "login",
)


def _classify_form_semantics(form: dict[str, Any]) -> tuple[str, str, str]:
    """Controlled, local-only form classification.

    Returns ``(legacy_form_type, semantic_type, basis)``. Inputs are field
    names/types/autocomplete hints and the action URL; field *values* are
    never read. Ambiguous forms stay ``unknown`` rather than being promoted
    to login or payment evidence.
    """
    fields = form.get("fields") if isinstance(form.get("fields"), list) else []
    names: list[str] = []
    types: list[str] = []
    hints: list[str] = []
    for field in fields:
        if not isinstance(field, dict):
            continue
        names.append(str(field.get("name") or "").lower())
        types.append(str(field.get("type") or "").lower())
        hints.append(str(field.get("autocomplete") or "").lower())
        hints.append(str(field.get("placeholder") or "").lower())

    joined_names = " ".join(names)
    joined_hints = " ".join(hints)
    action = str(form.get("action") or "").lower()

    has_password = "password" in types or any(
        "pass" in name or "secret" in name for name in names
    ) or "current-password" in joined_hints or "new-password" in joined_hints
    has_email = "email" in types or any("email" in name for name in names) or "email" in joined_hints
    has_username = any(
        "user" in name or "login" in name or name == "uname" for name in names
    ) or "username" in joined_hints
    has_card = any(
        marker in joined_names or marker in joined_hints
        for marker in ("card", "cc_", "cvv", "cvc", "expir", "pan", "iban", "cardnumber")
    )
    has_auth_code = any(
        marker in joined_names or marker in joined_hints
        for marker in ("otp", "verification_code", "verify_code", "auth_code", "confirm_code", "two_factor", "2fa")
    )
    has_recovery = any(
        marker in joined_names or marker in action
        for marker in ("reset", "recover", "forgot", "password-reset", "reset-password")
    )
    has_confirm_password = any(
        marker in joined_names
        for marker in ("confirm", "repeat", "password2", "password_2")
    )
    has_terms = "terms" in joined_names or "consent" in joined_names
    has_name_fields = any(
        marker in joined_names
        for marker in ("firstname", "lastname", "fullname", "first_name", "last_name", "full_name")
    ) or "name" in names
    registration_action = any(
        marker in action for marker in ("register", "signup", "sign_up", "create-account")
    )
    looks_like_registration = (
        has_confirm_password or has_terms
        or (has_name_fields and (has_password or has_email))
        or registration_action
    )
    has_search = "search" in types or any(
        name in {"q", "query", "search", "searchterm", "search_term"} or "search" in name
        for name in names
    )
    has_newsletter = any(
        marker in joined_names or marker in action
        for marker in ("newsletter", "subscribe", "mailing_list", "mailing-list")
    )
    has_verify = any(marker in joined_names for marker in ("verify", "confirm"))

    if has_card:
        return "payment", "payment", "fields"
    if has_auth_code:
        return "otp", "auth_code", "fields"
    if has_recovery:
        return "unknown", "recovery", "fields"
    if has_password and looks_like_registration:
        return "registration", "registration", "fields"
    if has_password and (has_email or has_username):
        return "login", "login", "fields"
    if has_password:
        return "unknown", "password", "fields"
    if has_email or has_username:
        if has_newsletter:
            return "unknown", "newsletter", "fields"
        return "unknown", "username_email", "fields"
    if has_search:
        return "unknown", "search", "fields"
    if has_newsletter:
        return "unknown", "newsletter", "fields"
    if has_verify:
        return "verification", "auth_code", "fields"
    if fields:
        return "unknown", "other", "fields"
    return "unknown", "unknown", "none"


def _annotate_form_destinations(
    forms: list[dict[str, Any]],
    page_url: str,
    approved_domains: Iterable[str] = (),
) -> None:
    """Describe a form destination without submitting it or entering data."""
    try:
        page_parts = urlsplit(page_url)
        page_origin = (page_parts.scheme.lower(), page_parts.netloc.lower())
    except ValueError:
        page_origin = ("", "")
    approved = tuple(
        str(domain).lower().rstrip(".") for domain in approved_domains if domain
    )
    for form in forms:
        if not isinstance(form, dict):
            continue
        legacy_type, semantic_type, basis = _classify_form_semantics(form)
        form["form_type"] = legacy_type
        form["semantic_type"] = semantic_type
        form["classification_basis"] = basis

        action = form.get("action")
        resolved: str | None = None
        destination_host = ""
        relationship = "unknown"
        origin_relationship = "unknown"
        reference_relationship = "unknown"
        recognized_role = "unknown"
        outcome = "unavailable"
        if isinstance(action, str) and action.strip() and not action.lower().startswith("javascript:"):
            try:
                resolved = urljoin(page_url, action)
                parts = urlsplit(resolved)
                destination_host = (parts.hostname or "").lower()
                if parts.scheme.lower() in {"http", "https"} and destination_host:
                    outcome = "observed"
                    origin_relationship = (
                        "same_origin"
                        if (parts.scheme.lower(), parts.netloc.lower()) == page_origin
                        else "cross_origin"
                    )
                    relationship = origin_relationship
                    if any(_host_matches(destination_host, domain) for domain in approved):
                        reference_relationship = "approved"
                    elif origin_relationship == "same_origin":
                        reference_relationship = "same_origin"
                    elif any(_host_matches(destination_host, domain) for domain in _IDP_DOMAINS):
                        recognized_role = "identity_provider"
                        reference_relationship = "recognized_third_party"
                    elif any(_host_matches(destination_host, domain) for domain in _PAYMENT_DOMAINS):
                        recognized_role = "payment"
                        reference_relationship = "recognized_third_party"
                    elif any(marker in action.lower() for marker in _SSO_ACTION_MARKERS):
                        recognized_role = "sso"
            except ValueError:
                resolved = None
                destination_host = ""
        form["destination_domain"] = destination_host or None
        form["external_destination"] = origin_relationship == "cross_origin"
        form["destination"] = {
            "action": action if isinstance(action, str) else None,
            "method": str(form.get("method") or "get").lower(),
            "resolved_url": resolved,
            "destination_domain": destination_host or None,
            "canonical_domain": destination_host or None,
            "origin_relationship": origin_relationship,
            "reference_relationship": reference_relationship,
            "relationship": relationship,
            "recognized_role": recognized_role,
            "outcome": outcome,
        }


def _image_format_and_dimensions(data: bytes) -> tuple[str, int | None, int | None]:
    """Bounded local sniffing of a favicon's format and dimensions."""
    if data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 24:
        return "png", int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
    if data.startswith((b"GIF87a", b"GIF89a")) and len(data) >= 10:
        return "gif", int.from_bytes(data[6:8], "little"), int.from_bytes(data[8:10], "little")
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg", None, None
    if len(data) >= 8 and data[:4] == b"\x00\x00\x01\x00":
        width = data[6] or 256
        height = data[7] or 256
        return "ico", width, height
    stripped = data[:512].lstrip().lower()
    if stripped.startswith(b"<svg") or stripped.startswith(b"<?xml"):
        return "svg", None, None
    return "unknown", None, None


def _production_environment() -> bool:
    return os.environ.get("PROTEUS_ENV", "development").strip().lower() == "production"


def load_inspection_fixture(
    *, enabled: bool | None = None, path: str | os.PathLike[str] | None = None
) -> dict[str, str]:
    """Load a strictly test-only domain -> local-URL fixture mapping.

    Environment-based loading requires BOTH ``PROTEUS_INSPECTION_FIXTURE``
    and ``PROTEUS_INSPECTION_FIXTURE_ENABLED=1``, and is rejected when
    ``PROTEUS_ENV`` is production or staging. Controlled tests may instead
    inject ``path=...`` directly (dependency injection) without relying on a
    process-wide environment exemption. Only exact canonical domains and
    loopback URLs are accepted; arbitrary SSRF access remains blocked.
    """
    raw = str(path).strip() if path is not None else os.environ.get(_INSPECTION_FIXTURE_ENV, "").strip()
    if not raw:
        return {}
    if enabled is False:
        return {}
    if path is None:
        flag = os.environ.get("PROTEUS_INSPECTION_FIXTURE_ENABLED", "").strip().lower()
        if flag not in {"1", "true", "yes", "on"}:
            raise FixturePolicyError(
                "Inspection fixtures require explicit test-run authorization", raw
            )
    environment = os.environ.get("PROTEUS_ENV", "development").strip().lower()
    if environment in {"production", "staging"}:
        raise FixturePolicyError(
            f"Inspection fixtures are not allowed in {environment}", raw
        )
    try:
        data = json.loads(Path(raw).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FixturePolicyError(f"Unreadable inspection fixture mapping: {exc}", raw) from exc
    if not isinstance(data, dict):
        raise FixturePolicyError("Inspection fixture mapping must be a JSON object", raw)

    mapping: dict[str, str] = {}
    for domain, url in data.items():
        if not isinstance(domain, str) or not isinstance(url, str):
            raise FixturePolicyError(
                "Inspection fixture mapping must contain string domain/URL pairs", raw
            )
        identity = parse_domain_identity(domain)
        if (
            identity.validation is not ValidationStatus.VALID
            or not identity.registrable_domain
            or identity.canonical_hostname != domain.lower().rstrip(".")
        ):
            raise FixturePolicyError(
                f"Inspection fixture domain {domain!r} is not a canonical domain", raw
            )
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if (
            parts.scheme.lower() not in {"http", "https"}
            or host not in {"localhost", "127.0.0.1", "::1"}
            or parts.username is not None
            or parts.password is not None
        ):
            raise FixturePolicyError(
                f"Inspection fixture URL for {domain!r} must be a local http(s) URL", raw
            )
        mapping[identity.canonical_hostname] = url
    return mapping


def _looks_like_connection_failure(exc: Exception) -> bool:
    message = str(exc).lower()
    return any(
        marker in message
        for marker in ("net::err_", "econnrefused", "connection refused", "connection reset")
    )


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
        self._browser_pids: set[int] = set()
        self._screenshot_refs: dict[str, Path] = {}

    @property
    def is_started(self) -> bool:
        return self._started and self._browser is not None

    async def _terminate_browser_processes(self) -> None:
        """Reap Chromium children that Playwright did not stop.

        Only PIDs captured at launch and still identifiable as Chrome
        descendants are signalled. SIGTERM is given a bounded grace period,
        then SIGKILL. This is a cleanup guarantee, not a silent fallback.
        """
        if not self._browser_pids or not sys.platform.startswith("linux"):
            self._browser_pids.clear()
            return

        def live() -> list[int]:
            still_chrome = _chrome_descendants(os.getpid())
            return [
                pid for pid in self._browser_pids
                if pid in still_chrome
                and Path(f"/proc/{pid}").exists()
                and _proc_state(pid) not in {"Z", "X", "x"}
            ]

        for _ in range(20):
            if not live():
                break
            await asyncio.sleep(0.25)
        for sig in (signal.SIGTERM, signal.SIGKILL):
            remaining = live()
            if not remaining:
                break
            for pid in remaining:
                try:
                    os.kill(pid, sig)
                except (ProcessLookupError, PermissionError):
                    pass
            await asyncio.sleep(0.5)
        self._browser_pids.clear()

    async def start(self) -> None:
        """Launch Chromium with sandboxing enabled.

        Raises:
            InspectionError: If the browser fails to initialize.
        """
        if self._started:
            return
        disable_sandbox = os.environ.get('PROTEUS_DISABLE_BROWSER_SANDBOX', '').strip().lower() in ('1', 'true', 'yes', 'on')
        launch_args = list(_CHROMIUM_LAUNCH_ARGS) + list(self._config.extra_launch_args)
        if disable_sandbox:
            launch_args = ['--no-sandbox'] + launch_args
        try:
            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                args=launch_args,
                headless=True,
                # Playwright adds --no-sandbox by default; enable the renderer
                # sandbox explicitly so hostile pages stay contained.
                chromium_sandbox=not disable_sandbox,
            )
            self._browser_pids = _chrome_descendants(os.getpid())
            self._started = True
        except Exception as exc:  # noqa: BLE001 - surface as domain error
            await self._close_browser_only()
            raise BrowserFailure(f"Failed to initialize browser: {exc}") from exc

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
            await self._terminate_browser_processes()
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
        await self._terminate_browser_processes()

    async def _ensure_started(self) -> None:
        if not self._started or self._browser is None:
            await self.start()

    def _sha256(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def _domain_dir(self, domain: str) -> Path:
        """Get the screenshot directory for a domain, outside static dirs.

        Screenshots are stored under ``data/screenshots/`` which is outside
        the publicly served ``static/`` directory.
        """
        domain_hash = self._sha256(domain.encode())[:16]
        return Path(self._config.screenshot_dir) / domain_hash

    async def _store_screenshot(
        self, domain: str, kind: str, data: bytes
    ) -> dict[str, Any]:
        """Store a screenshot outside publicly served static directories.

        Returns a reference dict (never the filesystem path):

        {
            "kind": str,
            "sha256": str,
            "width": int,
            "height": int,
            "timestamp": float,
            "reference_id": str,
        }

        The filesystem path is intentionally never included in the return
        value, preventing arbitrary local filesystem path exposure.
        """
        sha = self._sha256(data)
        timestamp = time.time()
        domain_hash = self._sha256(domain.encode())[:16]
        reference_id = f"{domain_hash}_{int(timestamp * 1000)}_{kind}"

        domain_dir = self._domain_dir(domain)
        domain_dir.mkdir(parents=True, exist_ok=True)

        file_path = domain_dir / f"{reference_id}.png"
        file_path.write_bytes(data)

        # Track mapping for authorized retrieval (never exposed in API responses)
        self._screenshot_refs[reference_id] = file_path

        return {
            "kind": kind,
            "sha256": sha,
            "width": self._config.viewport_width,
            "height": self._config.viewport_height,
            "timestamp": timestamp,
            "reference_id": reference_id,
            # Note: intentionally NOT including filesystem path.
        }

    def get_screenshot_path(self, reference_id: str) -> Path | None:
        """Look up the stored filesystem path for a screenshot reference_id.

        Returns None if the reference_id is unknown. This is the only
        mechanism for resolving a reference to a file, ensuring that
        arbitrary filesystem paths cannot be requested through the API.
        """
        return self._screenshot_refs.get(reference_id)

    # ------------------------------------------------------------------
    # Evidence extractors — each returns an EvidenceItem
    # ------------------------------------------------------------------

    async def _extract_title(self, page: Page) -> EvidenceItem:
        start = time.time()
        try:
            title = await asyncio.wait_for(
                page.title(), timeout=self._config.extraction_timeout
            )
            if title and title.strip():
                return EvidenceItem(
                    source="DOM",
                    timestamp=start,
                    status=EvidenceStatus.OBSERVED,
                    value=title.strip(),
                )
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.NOT_FOUND,
                value=None,
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value=None,
                error=str(exc),
            )

    async def _extract_visible_text(self, page: Page) -> EvidenceItem:
        start = time.time()
        try:
            text = await asyncio.wait_for(
                page.evaluate(
                    "() => document.body ? document.body.innerText || '' : ''"
                ),
                timeout=self._config.extraction_timeout,
            )
            if isinstance(text, str):
                text = text[:_MAX_VISIBLE_TEXT_BYTES]
                if text and text.strip():
                    return EvidenceItem(
                        source="DOM",
                        timestamp=start,
                        status=EvidenceStatus.OBSERVED,
                        value=text,
                    )
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.NOT_FOUND,
                value="",
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value=None,
                error=str(exc),
            )

    async def _extract_metadata(self, page: Page) -> EvidenceItem:
        start = time.time()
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
            if isinstance(metadata, dict) and metadata:
                return EvidenceItem(
                    source="DOM",
                    timestamp=start,
                    status=EvidenceStatus.OBSERVED,
                    value=metadata,
                )
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.NOT_FOUND,
                value={},
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value=None,
                error=str(exc),
            )

    async def _extract_brand_mentions(
        self, page: Page, brand: str | None
    ) -> EvidenceItem:
        start = time.time()
        try:
            mentions = await asyncio.wait_for(
                page.evaluate(
                    f"""(() => {{
                        const brand = {json.dumps(brand)};
                        if (!brand) return [];
                        const text = document.body ? document.body.innerText : '';
                        const title = document.title || '';
                        const combined = (title + ' ' + text).toLowerCase();
                        const b = brand.toLowerCase();
                        const found = combined.includes(b) ? [brand] : [];
                        return found;
                    }})()"""
                ),
                timeout=self._config.extraction_timeout,
            )
            if isinstance(mentions, list) and mentions:
                return EvidenceItem(
                    source="DOM",
                    timestamp=start,
                    status=EvidenceStatus.OBSERVED,
                    value=mentions,
                )
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.NOT_FOUND,
                value=[],
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value=None,
                error=str(exc),
            )

    async def _extract_forms(
        self, page: Page, approved_domains: Sequence[str] = ()
    ) -> EvidenceItem:
        """Detect forms in the actual DOM, including dynamically rendered ones.

        Inspects live DOM elements (not HTML source), records field types and
        relevant attributes, never submits forms or enters credentials, and
        describes action destinations without interacting with them. Semantic
        classification is applied locally in Python from field metadata only.
        """
        start = time.time()
        try:
            forms = await asyncio.wait_for(
                page.evaluate(
                    """
                    () => {
                        const forms = document.querySelectorAll('form');
                        return Array.from(forms, form => {
                            const fields = Array.from(form.elements).map(el => {
                                return {
                                    name: el.name || null,
                                    type: el.type || null,
                                    tagName: el.tagName,
                                    autocomplete: el.autocomplete || null,
                                    placeholder: el.placeholder || null,
                                    required: el.required,
                                    disabled: el.disabled,
                                };
                            });
                            const action = form.action || null;
                            let destination_domain = null;
                            let external_destination = false;
                            if (action) {
                                try {
                                    const url = new URL(action, window.location.href);
                                    destination_domain = url.hostname;
                                    external_destination = url.hostname !== window.location.hostname;
                                } catch (e) {
                                    // Malformed action URL — treat as external for safety
                                    external_destination = true;
                                }
                            }

                            // Classify form type from field semantics. A password
                            // field alone is not proof of a login form.
                            const fieldNames = fields.map(f => (f.name || '').toLowerCase());
                            const fieldTypes = fields.map(f => (f.type || '').toLowerCase());
                            const hasPassword = fieldTypes.includes('password') ||
                                fieldNames.some(n => n.includes('pass') || n.includes('secret'));
                            const hasEmail = fieldTypes.includes('email') ||
                                fieldNames.some(n => n.includes('email'));
                            const hasUsername = fieldNames.some(n =>
                                n.includes('user') || n.includes('login')
                            );
                            const hasCard = fieldNames.some(n =>
                                n.includes('card') || n.includes('cc_') || n.includes('cvv') ||
                                n.includes('cvc') || n.includes('expir') || n.includes('pan') ||
                                n.includes('iban')
                            );
                            const hasOtp = fieldNames.some(n =>
                                n.includes('otp') || n.includes('verification_code') ||
                                n.includes('auth_code') || n.includes('confirm_code')
                            );
                            const hasVerify = fieldNames.some(n =>
                                n.includes('verify') || n.includes('confirm')
                            );
                            const hasConfirmPassword = fieldNames.some(n =>
                                n.includes('confirm') || n.includes('repeat') ||
                                n.includes('password2') || n.includes('password_2')
                            );
                            const hasNameFields = fieldNames.some(n =>
                                n.includes('firstname') || n.includes('lastname') ||
                                n.includes('fullname') || n.includes('first_name') ||
                                n.includes('last_name') || n.includes('full_name') || n === 'name'
                            );
                            const hasTerms = fieldNames.some(n =>
                                n.includes('terms') || n.includes('consent')
                            );
                            const actionLower = (action || '').toLowerCase();
                            const registrationAction = actionLower.includes('register') ||
                                actionLower.includes('signup') || actionLower.includes('sign_up') ||
                                actionLower.includes('create-account');
                            const looksLikeRegistration = hasConfirmPassword || hasTerms ||
                                (hasNameFields && (hasPassword || hasEmail)) || registrationAction;

                            let form_type = 'unknown';
                            if (hasCard) {
                                form_type = 'payment';
                            } else if (hasOtp) {
                                form_type = 'otp';
                            } else if (hasPassword) {
                                if (looksLikeRegistration) {
                                    form_type = 'registration';
                                } else if (hasEmail || hasUsername) {
                                    form_type = 'login';
                                }
                            } else if (hasVerify) {
                                form_type = 'verification';
                            }

                            return {
                                action,
                                method: form.method || null,
                                external_destination,
                                destination_domain,
                                form_type,
                                fields,
                            };
                        });
                    }
                    """
                ),
                timeout=self._config.extraction_timeout,
            )
            if isinstance(forms, list):
                _annotate_form_destinations(forms, page.url, approved_domains)
                if forms:
                    return EvidenceItem(
                        source="DOM",
                        timestamp=start,
                        status=EvidenceStatus.OBSERVED,
                        value=forms,
                    )
                return EvidenceItem(
                    source="DOM",
                    timestamp=start,
                    status=EvidenceStatus.NOT_FOUND,
                    value=[],
                )
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value=None,
                error="Unexpected form data structure",
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value=None,
                error=str(exc),
            )

    async def _extract_images(self, page: Page) -> EvidenceItem:
        """Extract image URLs from the DOM, including logo candidates.

        Inspects `` tags and `` tags in the live DOM, resolves relative
        URLs against the page URL, and flags likely logo images (small
        dimensions, "logo" in alt/src, or common logo file names).
        Never downloads or inspects image content.
        """
        start = time.time()
        try:
            images = await asyncio.wait_for(
                page.evaluate(
                    """
                    () => {
                        const images = [];
                        const seen = new Set();

                        const addImg = (el) => {
                            const src = el.src || el.currentSrc || null;
                            if (!src || seen.has(src)) return;
                            seen.add(src);

                            const alt = el.alt || null;
                            const width = el.naturalWidth || el.width || null;
                            const height = el.naturalHeight || el.height || null;
                            const loaded = el.complete && el.naturalWidth > 0;

                            // Heuristic: likely a logo candidate, but only for
                            // images that actually loaded.
                            let isLogoCandidate = false;
                            const srcLower = (src || '').toLowerCase();
                            const altLower = (alt || '').toLowerCase();
                            if (
                                loaded && (
                                    altLower.includes('logo') ||
                                    srcLower.includes('logo') ||
                                    srcLower.includes('brand') ||
                                    (width && width <= 200 && height && height <= 200)
                                )
                            ) {
                                isLogoCandidate = true;
                            }

                            images.push({
                                src,
                                alt,
                                width,
                                height,
                                is_logo_candidate: isLogoCandidate,
                                loaded,
                            });
                        };

                        // Image tags
                        document.querySelectorAll('img').forEach(addImg);

                        // Picture source tags
                        document.querySelectorAll('picture source').forEach(el => {
                            const srcset = el.srcset || null;
                            if (srcset && !seen.has(srcset)) {
                                seen.add(srcset);
                                images.push({
                                    src: srcset,
                                    alt: null,
                                    width: null,
                                    height: null,
                                    is_logo_candidate: false,
                                });
                            }
                        });

                        return images;
                    }
                    """
                ),
                timeout=self._config.extraction_timeout,
            )
            if isinstance(images, list):
                return EvidenceItem(
                    source="DOM",
                    timestamp=start,
                    status=(
                        EvidenceStatus.OBSERVED if images else EvidenceStatus.NOT_FOUND
                    ),
                    value=images,
                )
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value=None,
                error="Unexpected image data structure",
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="DOM",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value=None,
                error=str(exc),
            )

    async def _extract_links(self, page: Page) -> EvidenceItem:
        """Record passive link observations; never navigates to a link."""
        start = time.time()
        try:
            links = await asyncio.wait_for(
                page.evaluate(
                    """
                    () => Array.from(document.querySelectorAll('a[href]'), a => {
                        const href = a.getAttribute('href') || '';
                        let resolved = null;
                        try { resolved = new URL(href, window.location.href).href; }
                        catch (e) { resolved = null; }
                        return {
                            href,
                            resolved_url: resolved,
                            text: (a.innerText || a.textContent || '').trim().slice(0, 256),
                            rel: a.getAttribute('rel') || null,
                        };
                    })
                    """
                ),
                timeout=self._config.extraction_timeout,
            )
            if isinstance(links, list):
                bounded = [
                    link for link in links[: self._config.max_link_observations]
                    if isinstance(link, dict)
                ]
                return EvidenceItem(
                    source="DOM",
                    timestamp=start,
                    status=(
                        EvidenceStatus.OBSERVED if bounded else EvidenceStatus.NOT_FOUND
                    ),
                    value=bounded,
                )
            return EvidenceItem(
                source="DOM", timestamp=start, status=EvidenceStatus.FAILED,
                value=None, error="Unexpected link data structure",
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="DOM", timestamp=start, status=EvidenceStatus.FAILED,
                value=None, error=str(exc),
            )

    async def _extract_html(self, page: Page) -> EvidenceItem:
        """Capture a bounded HTML view for local visual feature extraction."""
        start = time.time()
        try:
            html = await asyncio.wait_for(
                page.evaluate("() => document.documentElement ? document.documentElement.outerHTML : ''"),
                timeout=self._config.extraction_timeout,
            )
            if isinstance(html, str) and html:
                encoded = html.encode("utf-8")[: self._config.html_capture_bytes]
                return EvidenceItem(
                    source="DOM", timestamp=start, status=EvidenceStatus.OBSERVED,
                    value=encoded.decode("utf-8", "ignore"),
                )
            return EvidenceItem(
                source="DOM", timestamp=start, status=EvidenceStatus.NOT_FOUND, value=""
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="DOM", timestamp=start, status=EvidenceStatus.FAILED,
                value=None, error=str(exc),
            )

    async def _wait_for_render_stability(self, page: Page) -> EvidenceItem:
        """Bounded render-completeness policy; never waits for network idle.

        A short, fixed budget waits for the load event, then samples a cheap
        DOM signature until two consecutive samples agree or the budget is
        spent. Timeout is recorded as ``partial``: it never claims that a
        page failed to load or that a site is inactive.
        """
        start = time.time()

        try:
            budget = max(0.0, self._config.render_stability_budget_ms / 1000.0)
            deadline = start + budget
            try:
                await asyncio.wait_for(
                    page.wait_for_load_state("load"),
                    timeout=max(0.001, min(budget, self._config.navigation_timeout)),
                )
                load_state = "load"
            except Exception:  # noqa: BLE001 - bounded, inconclusive
                load_state = "bounded_wait"

            samples: list[str] = []
            required = max(1, self._config.render_stability_samples)
            for _ in range(required):
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                try:
                    snapshot = await asyncio.wait_for(
                        page.evaluate(
                            """() => ({
                                readyState: document.readyState,
                                title: document.title || '',
                                textLength: document.body ? document.body.innerText.length : 0,
                                forms: document.querySelectorAll('form').length
                            })"""
                        ),
                        timeout=min(remaining, 1.0),
                    )
                    samples.append(json.dumps(snapshot, sort_keys=True, default=str))
                except Exception:  # noqa: BLE001
                    samples.append("unavailable")
                if len(samples) < required:
                    await asyncio.sleep(
                        min(
                            self._config.render_stability_interval_ms / 1000.0,
                            max(0.0, deadline - time.time()),
                        )
                    )
            stable = len(samples) >= required and len(set(samples)) == 1
            value = {
                "load_state": load_state,
                "samples": len(samples),
                "stable": stable,
                "policy": "time_bounded_dom_signature",
                "budget_ms": self._config.render_stability_budget_ms,
            }
            return EvidenceItem(
                source="browser event", timestamp=start,
                status=EvidenceStatus.OBSERVED, value=value,
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="browser event", timestamp=start, status=EvidenceStatus.FAILED,
                value=None, error=str(exc),
            )

    async def _extract_favicons(
        self,
        page: Page,
        context: BrowserContext,
        page_url: str,
        *,
        authorized: bool,
        fixture_origin: tuple[str, str] | None = None,
    ) -> EvidenceItem:
        """Bounded favicon observation within the existing destination policy.

        Only declared favicons on the inspected origin are read; a same-origin
        ``/favicon.ico`` fallback is requested only when explicitly authorized.
        No arbitrary assets are downloaded and no favicon similarity is
        asserted here — comparison belongs to the visual adapter, which keeps
        it inconclusive unless an approved reference exists.
        """
        start = time.time()
        if not authorized:
            return EvidenceItem(
                source="network request", timestamp=start,
                status=EvidenceStatus.UNAVAILABLE, value=[],
                error="favicon observation disabled",
            )
        try:
            declared = await asyncio.wait_for(
                page.evaluate(
                    """
                    () => Array.from(document.querySelectorAll('link[rel]'), l => {
                        const rel = (l.getAttribute('rel') || '').toLowerCase();
                        return rel.split(/\\s+/).includes('icon')
                            ? { href: l.getAttribute('href'), sizes: l.getAttribute('sizes'),
                                type: l.getAttribute('type'), rel }
                            : null;
                    }).filter(Boolean)
                    """
                ),
                timeout=self._config.extraction_timeout,
            )
        except Exception as exc:  # noqa: BLE001
            return EvidenceItem(
                source="network request", timestamp=start,
                status=EvidenceStatus.FAILED, value=[], error=str(exc),
            )
        if not isinstance(declared, list):
            return EvidenceItem(
                source="network request", timestamp=start,
                status=EvidenceStatus.FAILED, value=[],
                error="Unexpected favicon declaration structure",
            )

        page_origin = _fixture_origin(page_url)
        candidates: list[dict[str, Any]] = []
        blocked: list[dict[str, Any]] = []
        seen: set[str] = set()
        for entry in declared[: self._config.favicon_max_count]:
            if not isinstance(entry, dict):
                continue
            href = entry.get("href")
            if not isinstance(href, str) or not href.strip():
                continue
            try:
                url = urljoin(page_url, href)
            except ValueError:
                continue
            if _fixture_origin(url) != page_origin:
                # Record the declaration as blocked; never request it.
                _append_bounded(
                    blocked,
                    {
                        "source": "declared", "url": url, "outcome": "blocked",
                        "comparison_outcome": "unavailable", "sha256": None,
                        "dhash": None, "format": None, "width": None, "height": None,
                        "content_type": None, "status_code": None, "bytes": 0,
                    },
                    self._config.favicon_max_count,
                )
                continue
            if url in seen:
                continue
            seen.add(url)
            candidates.append({"url": url, "source": "declared", "declared": entry})
        if not declared and not candidates:
            fallback = urljoin(page_url, "/favicon.ico")
            if _fixture_origin(fallback) == page_origin:
                candidates.append(
                    {"url": fallback, "source": "fallback", "declared": {}}
                )

        observations: list[dict[str, Any]] = []
        for candidate in candidates:
            url = candidate["url"]
            base = {
                "source": candidate["source"],
                "url": url,
                "outcome": "unavailable",
                "comparison_outcome": "unavailable",
                "sha256": None,
                "dhash": None,
                "format": None,
                "width": None,
                "height": None,
                "content_type": None,
                "status_code": None,
                "bytes": 0,
            }
            try:
                allowed = fixture_origin is not None and _same_origin(url, fixture_origin)
                if not allowed:
                    allowed = _fixture_origin(url) == page_origin
                if not allowed:
                    base["outcome"] = "blocked"
                    observations.append(base)
                    continue
                response = await asyncio.wait_for(
                    context.request.get(
                        url, max_redirects=0,
                        timeout=int(self._config.favicon_timeout * 1000),
                    ),
                    timeout=self._config.favicon_timeout + 0.5,
                )
                base["status_code"] = response.status
                base["content_type"] = response.headers.get("content-type")
                if response.status >= 400:
                    base["outcome"] = "unavailable"
                    observations.append(base)
                    continue
                body = await asyncio.wait_for(
                    response.body(), timeout=self._config.favicon_timeout
                )
                if not isinstance(body, bytes) or not body:
                    base["outcome"] = "invalid"
                    observations.append(base)
                    continue
                if len(body) > self._config.favicon_max_bytes:
                    base["outcome"] = "invalid"
                    observations.append(base)
                    continue
                fmt, width, height = _image_format_and_dimensions(body)
                if fmt == "unknown":
                    base["outcome"] = "invalid"
                else:
                    base["outcome"] = "observed"
                base.update(
                    sha256=self._sha256(body), format=fmt, width=width,
                    height=height, bytes=len(body),
                )
                # Local perceptual hash only when the visual favicon method is
                # explicitly authorized. No remote asset or file is read.
                if fmt in {"png", "gif", "ico", "jpeg"}:
                    try:
                        from io import BytesIO

                        from PIL import Image
                        from core.visual.hashing import dhash, format_hash

                        with Image.open(BytesIO(body)) as icon:
                            base["dhash"] = format_hash(dhash(icon, 16), "dhash")
                    except Exception:  # noqa: BLE001 - no hash, no comparison
                        base["dhash"] = None
            except Exception:  # noqa: BLE001 - unreadable asset is not evidence
                base["outcome"] = "unavailable"
            observations.append(base)

        observations.extend(blocked)
        return EvidenceItem(
            source="network request", timestamp=start,
            status=EvidenceStatus.OBSERVED if observations else EvidenceStatus.NOT_FOUND,
            value=observations,
        )

    async def _capture_screenshots(
        self, page: Page, domain: str
    ) -> EvidenceItem:
        start = time.time()
        screenshots: dict[str, Any] = {}
        errors: list[str] = []

        if self._config.capture_viewport_screenshot:
            try:
                data = await asyncio.wait_for(
                    page.screenshot(full_page=False),
                    timeout=self._config.screenshot_timeout,
                )
                ref = await self._store_screenshot(domain, "viewport", data)
                screenshots["viewport"] = ref
            except Exception as exc:  # noqa: BLE001
                errors.append(f"viewport screenshot failed: {exc}")

        if self._config.capture_fullpage_screenshot:
            try:
                data = await asyncio.wait_for(
                    page.screenshot(full_page=True),
                    timeout=self._config.screenshot_timeout,
                )
                ref = await self._store_screenshot(domain, "fullpage", data)
                screenshots["fullpage"] = ref
            except Exception as exc:  # noqa: BLE001
                errors.append(f"fullpage screenshot failed: {exc}")

        if screenshots:
            return EvidenceItem(
                source="browser event",
                timestamp=start,
                status=EvidenceStatus.OBSERVED,
                value=screenshots,
            )
        if errors:
            return EvidenceItem(
                source="browser event",
                timestamp=start,
                status=EvidenceStatus.FAILED,
                value={},
                error="; ".join(errors),
            )
        return EvidenceItem(
            source="browser event",
            timestamp=start,
            status=EvidenceStatus.NOT_FOUND,
            value={},
        )

    def _failure_result(
        self,
        url: str,
        page: Page | None,
        blocked_redirects: list[dict[str, Any]],
        message: str,
        start_time: float,
        http_status: int | None = None,
        main_response_url: str | None = None,
    ) -> InspectionObservation:
        """Preserve blocked-redirect evidence when navigation cannot finish."""
        # No document was observed: an attempted URL is not proof of a site.
        final_url = ""
        return InspectionObservation(
            url=url,
            final_url=final_url,
            title=EvidenceItem("DOM", start_time, EvidenceStatus.NOT_FOUND, None),
            visible_text=EvidenceItem("DOM", start_time, EvidenceStatus.NOT_FOUND, ""),
            metadata=EvidenceItem("DOM", start_time, EvidenceStatus.NOT_FOUND, {}),
            brand_mentions=EvidenceItem("DOM", start_time, EvidenceStatus.NOT_FOUND, []),
            forms=EvidenceItem("DOM", start_time, EvidenceStatus.NOT_FOUND, []),
            redirects=EvidenceItem(
                "browser event",
                start_time,
                EvidenceStatus.OBSERVED,
                list(blocked_redirects),
            ),
            screenshots=EvidenceItem(
                "browser event", start_time, EvidenceStatus.NOT_FOUND, {}
            ),
            images=EvidenceItem("DOM", start_time, EvidenceStatus.NOT_FOUND, []),
            errors=EvidenceItem(
                "browser event", start_time, EvidenceStatus.OBSERVED, [message]
            ),
            duration_ms=int((time.time() - start_time) * 1000),
            inspection_started_at=start_time,
            http_status=http_status,
            main_response_url=main_response_url,
            main_document=EvidenceItem(
                "HTTP response", start_time, EvidenceStatus.NOT_FOUND, None
            ),
            navigation_outcome=EvidenceItem(
                "browser event", start_time, EvidenceStatus.OBSERVED,
                {"outcome": "incomplete", "reason": message},
            ),
            render_completeness=EvidenceItem(
                "browser event", start_time, EvidenceStatus.UNAVAILABLE, None,
                "navigation did not complete",
            ),
            page_errors=EvidenceItem("browser event", start_time, EvidenceStatus.NOT_FOUND, []),
            console_errors=EvidenceItem("browser event", start_time, EvidenceStatus.NOT_FOUND, []),
            failed_resources=EvidenceItem("browser event", start_time, EvidenceStatus.NOT_FOUND, []),
        )

    # ------------------------------------------------------------------
    # Main inspection entry point
    # ------------------------------------------------------------------

    async def inspect(
        self,
        url: str,
        brand: str | None = None,
        *,
        fixture_domain: str | None = None,
        approved_domains: Sequence[str] = (),
        observe_favicons: bool | None = None,
        capture_html: bool = False,
    ) -> NavigationResult:
        """Navigate to a URL in an isolated context and extract page data.

        A fresh browser context is created for every call and is guaranteed
        to be closed even if navigation or extraction fails.

        Args:
            url: The URL to inspect (must be http or https).
            brand: Optional brand name for brand mention detection.
            fixture_domain: Controlled-test only. When supplied, the URL must
                exactly match the mapping for this domain in
                ``PROTEUS_INSPECTION_FIXTURE``; no other destination is exempted
                from SSRF policy.
            approved_domains: Reference domains used only to describe form
                destination relationships; never authorizes navigation.
            observe_favicons: Favicon observation is disabled by default; an
                explicit True still allows only same-origin declared icons or
                the same-origin fallback.
            capture_html: Capture bounded HTML for local visual analysis only.

        Returns:
            A ``NavigationResult`` with all observations wrapped in
            ``EvidenceItem`` instances.

        Raises:
            NavigationBlocked: If the URL or any redirect destination is
                prohibited by SSRF policy.
            InspectionError: If navigation fails, times out, or the browser
                is not started.
        """
        # Pre-flight SSRF validation (before touching Playwright).
        target_url = url
        fixture_url: str | None = None
        fixture_origin: tuple[str, str] | None = None
        if fixture_domain is not None:
            fixture_url = load_inspection_fixture().get(fixture_domain)
            if fixture_url is None or fixture_url != url:
                raise NavigationBlocked(
                    "Inspection fixture mapping does not authorize this URL", url
                )
            target_url = fixture_url
            fixture_origin = _fixture_origin(fixture_url)
        validate_url_scheme(target_url)
        if fixture_url is None:
            is_destination_allowed(target_url)

        await self._ensure_started()
        assert self._browser is not None

        async with self._semaphore:
            context: BrowserContext | None = None
            page: Page | None = None
            start_time = time.time()
            main_status: int | None = None
            main_response_url: str | None = None
            redirect_hops: list[dict[str, Any]] = []
            blocked_redirects: list[dict[str, Any]] = []
            navigation_errors: list[str] = []
            page_errors: list[dict[str, Any]] = []
            console_errors: list[dict[str, Any]] = []
            failed_resources: list[dict[str, Any]] = []

            try:
                # Fresh context per inspection: no shared cookies, storage,
                # auth state, or sessions.
                context = await self._browser.new_context(
                    viewport={
                        "width": self._config.viewport_width,
                        "height": self._config.viewport_height,
                    },
                    ignore_https_errors=False,
                    java_script_enabled=self._config.javascript_enabled,
                    accept_downloads=False,
                    service_workers="block",
                    permissions=[],
                )

                # Block file downloads at the context level.
                context.on("download", _cancel_download)

                # Track navigation history for redirect detection.
                navigation_history: list[str] = [url]

                def on_framenavigated(frame: Any) -> None:
                    # Track main-frame navigations only; a main frame has no
                    # parent frame (BrowserContext has no ``main_frame``).
                    if frame.parent_frame is not None:
                        return
                    new_url = frame.url
                    if new_url != navigation_history[-1]:
                        navigation_history.append(new_url)

                context.on("framenavigated", on_framenavigated)

                # Request interception: validate and explicitly resolve every
                # request at the network layer (defense-in-depth alongside URL
                # validation). Permitted requests are continued; prohibited or
                # unclassifiable ones are aborted.
                request_count = 0
                async def on_request(route: Any) -> None:
                    nonlocal request_count
                    request_count += 1
                    if request_count > self._config.max_requests:
                        await route.abort()
                        return
                    await _intercept_request(
                        route,
                        blocked_redirects=blocked_redirects,
                        navigation_history=navigation_history,
                        fixture_origin=fixture_origin,
                    )

                await context.route("**/*", on_request)

                # Capture HTTP redirect responses (3xx) with Location headers.
                def on_response(response: Any) -> None:
                    try:
                        status = response.status
                        if 300 <= status < 400:
                            location = response.headers.get("location", "")
                            if location:
                                # Resolve relative Location headers against the
                                # response URL before validation and evidence.
                                resolved = urljoin(response.url, location)
                                redirect_hops.append(
                                    {
                                        "from_url": response.url,
                                        "to_url": resolved,
                                        "redirect_type": "http",
                                        "status_code": status,
                                    }
                                )
                                # Revalidate the resolved redirect destination.
                                try:
                                    if fixture_origin is None or not _same_origin(
                                        resolved, fixture_origin
                                    ):
                                        is_redirect_destination_allowed(resolved)
                                except NavigationBlocked:
                                    if not any(
                                        entry.get("to_url") == resolved
                                        and entry.get("reason") == "ssrf_blocked"
                                        for entry in blocked_redirects
                                    ):
                                        blocked_redirects.append(
                                            {
                                                "from_url": response.url,
                                                "to_url": resolved,
                                                "redirect_type": "http",
                                                "status_code": status,
                                                "reason": "ssrf_blocked",
                                            }
                                        )
                    except Exception:  # noqa: BLE001
                        pass

                context.on("response", on_response)

                page = await context.new_page()
                page.on("download", _cancel_download)
                page.on("popup", lambda popup: asyncio.create_task(popup.close()))

                # Passive event capture: JavaScript errors, console errors and
                # failed resources are observations only. They never alter the
                # navigation decision and are bounded per inspection.
                def on_page_error(error: Any) -> None:
                    _append_bounded(
                        page_errors,
                        {"message": str(error)[:512], "kind": "javascript_error"},
                        self._config.max_event_observations,
                    )

                def on_console(message: Any) -> None:
                    try:
                        kind = message.type
                    except Exception:  # noqa: BLE001
                        kind = "unknown"
                    if str(kind).lower() == "error":
                        _append_bounded(
                            console_errors,
                            {"message": str(message.text)[:512], "kind": "console_error"},
                            self._config.max_event_observations,
                        )

                def on_request_failed(request: Any) -> None:
                    try:
                        failure = request.failure
                        reason = failure if isinstance(failure, str) else str(getattr(failure, "error_text", ""))
                        resource_url = request.url
                        resource_type = request.resource_type
                    except Exception:  # noqa: BLE001
                        reason, resource_url, resource_type = "", "", ""
                    _append_bounded(
                        failed_resources,
                        {
                            "url": str(resource_url)[:512],
                            "reason": str(reason)[:256],
                            "resource_type": str(resource_type),
                        },
                        self._config.max_event_observations,
                    )

                page.on("pageerror", on_page_error)
                page.on("console", on_console)
                page.on("requestfailed", on_request_failed)

                # Navigate with a hard timeout.
                main_response = None
                try:
                    main_response = await asyncio.wait_for(
                        page.goto(target_url, wait_until="domcontentloaded"),
                        timeout=self._config.navigation_timeout,
                    )
                    if main_response is not None:
                        main_status = main_response.status
                        main_response_url = main_response.url
                except asyncio.TimeoutError as exc:
                    message = (
                        f"Navigation timed out after {self._config.navigation_timeout}s"
                    )
                    if blocked_redirects:
                        return self._failure_result(
                            url, page, blocked_redirects, message, start_time,
                            main_status, main_response_url,
                        )
                    raise NavigationTimeout(message) from exc
                except Exception as exc:  # noqa: BLE001
                    message = f"Navigation failed: {exc}"
                    if blocked_redirects:
                        return self._failure_result(
                            url, page, blocked_redirects, message, start_time,
                            main_status, main_response_url,
                        )
                    if _looks_like_connection_failure(exc):
                        raise ConnectionFailure(message) from exc
                    raise BrowserFailure(message) from exc

                # Validate the final URL after navigation (DNS rebinding /
                # redirect-to-prohibited mitigation). Controlled fixtures are
                # exempt only for their exact local origin.
                try:
                    if fixture_url is not None:
                        if not _same_origin(page.url, _fixture_origin(fixture_url)):
                            raise NavigationBlocked(
                                f"Final fixture destination {page.url!r} is outside the mapped origin",
                                page.url,
                            )
                    else:
                        is_destination_allowed(page.url)
                except NavigationBlocked as exc:
                    raise NavigationBlocked(
                        f"Final destination {page.url!r} is prohibited", page.url
                    ) from exc

                # Meta refresh is client-side navigation: record it separately
                # from HTTP redirects and JavaScript navigation.
                if main_response is not None:
                    try:
                        content_length = main_response.headers.get("content-length", "")
                        small_enough = (
                            not content_length or int(content_length) <= 512 * 1024
                        )
                    except (TypeError, ValueError):
                        small_enough = True
                    if small_enough:
                        meta_target = await _meta_refresh_target_from_response(
                            main_response, context
                        )
                        if meta_target and meta_target != main_response.url:
                            redirect_hops.append(
                                {
                                    "from_url": main_response.url,
                                    "to_url": meta_target,
                                    "redirect_type": "meta_refresh",
                                    "status_code": None,
                                }
                            )
                            try:
                                if page.url != meta_target:
                                    await asyncio.wait_for(
                                        page.wait_for_url(meta_target), timeout=2.0
                                    )
                                await asyncio.wait_for(
                                    page.wait_for_load_state("load"), timeout=2.0
                                )
                            except Exception:  # noqa: BLE001
                                pass

                # If the final URL differs from the initial URL and it's not
                # already captured as a redirect hop, record it.
                if page.url != url and page.url not in navigation_history:
                    navigation_history.append(page.url)

                # Add client-side hops only when they are not already explained
                # by HTTP or meta-refresh evidence.
                hop_targets = {
                    hop.get("to_url") for hop in redirect_hops if hop.get("to_url")
                }
                hop_pairs = {
                    (hop.get("from_url"), hop.get("to_url")) for hop in redirect_hops
                }
                for i in range(1, len(navigation_history)):
                    from_url = navigation_history[i - 1]
                    to_url = navigation_history[i]
                    if (from_url, to_url) in hop_pairs or to_url in hop_targets:
                        continue
                    redirect_hops.append(
                        {
                            "from_url": from_url,
                            "to_url": to_url,
                            "redirect_type": "client_side",
                            "status_code": None,
                        }
                    )

                # Extract all evidence observations. Each extractor is bounded
                # and reports its own collection outcome.
                render_evidence = await self._wait_for_render_stability(page)
                title_evidence = await self._extract_title(page)
                visible_text_evidence = await self._extract_visible_text(page)
                metadata_evidence = await self._extract_metadata(page)
                brand_mentions_evidence = await self._extract_brand_mentions(
                    page, brand
                )
                forms_evidence = await self._extract_forms(page, approved_domains)
                screenshots_evidence = await self._capture_screenshots(page, url)
                images_evidence = await self._extract_images(page)
                links_evidence = await self._extract_links(page)
                html_evidence = (
                    await self._extract_html(page) if capture_html
                    else EvidenceItem("DOM", start_time, EvidenceStatus.UNAVAILABLE, "", "HTML capture disabled")
                )
                favicon_enabled = (
                    self._config.observe_favicons
                    if observe_favicons is None else bool(observe_favicons)
                )
                favicons_evidence = await self._extract_favicons(
                    page, context, page.url, authorized=favicon_enabled,
                    fixture_origin=fixture_origin,
                )

                # Build redirect evidence.
                all_redirects = redirect_hops + blocked_redirects
                if all_redirects:
                    redirects_evidence = EvidenceItem(
                        source="browser event",
                        timestamp=start_time,
                        status=EvidenceStatus.OBSERVED,
                        value=all_redirects,
                    )
                else:
                    redirects_evidence = EvidenceItem(
                        source="browser event",
                        timestamp=start_time,
                        status=EvidenceStatus.NOT_FOUND,
                        value=[],
                    )

                errors_evidence = EvidenceItem(
                    source="browser event",
                    timestamp=start_time,
                    status=(
                        EvidenceStatus.OBSERVED
                        if navigation_errors
                        else EvidenceStatus.NOT_FOUND
                    ),
                    value=navigation_errors,
                )
                if main_status is None:
                    main_document_evidence = EvidenceItem(
                        source="HTTP response", timestamp=start_time,
                        status=EvidenceStatus.UNAVAILABLE, value=None,
                        error="Main-document response was not observable",
                    )
                else:
                    main_document_evidence = EvidenceItem(
                        source="HTTP response", timestamp=start_time,
                        status=EvidenceStatus.OBSERVED,
                        value={
                            "http_status": main_status,
                            "response_url": main_response_url or page.url,
                        },
                    )
                navigation_outcome_evidence = EvidenceItem(
                    source="browser event", timestamp=start_time,
                    status=EvidenceStatus.OBSERVED,
                    value={
                        "outcome": "navigated",
                        "final_url": page.url,
                        "requested_url": url,
                        "http_status": main_status,
                    },
                )

                def event_evidence(events: list[dict[str, Any]]) -> EvidenceItem:
                    return EvidenceItem(
                        source="browser event", timestamp=start_time,
                        status=(
                            EvidenceStatus.OBSERVED if events else EvidenceStatus.NOT_FOUND
                        ),
                        value=list(events),
                    )

                duration_ms = int((time.time() - start_time) * 1000)

                return InspectionObservation(
                    url=url,
                    final_url=page.url,
                    title=title_evidence,
                    visible_text=visible_text_evidence,
                    metadata=metadata_evidence,
                    brand_mentions=brand_mentions_evidence,
                    forms=forms_evidence,
                    redirects=redirects_evidence,
                    screenshots=screenshots_evidence,
                    images=images_evidence,
                    errors=errors_evidence,
                    duration_ms=duration_ms,
                    inspection_started_at=start_time,
                    http_status=main_status,
                    main_response_url=main_response_url,
                    main_document=main_document_evidence,
                    navigation_outcome=navigation_outcome_evidence,
                    render_completeness=render_evidence,
                    page_errors=event_evidence(page_errors),
                    console_errors=event_evidence(console_errors),
                    failed_resources=event_evidence(failed_resources),
                    links=links_evidence,
                    favicons=favicons_evidence,
                    html=html_evidence,
                )

            except NavigationBlocked:
                raise
            except InspectionError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise BrowserFailure(f"Inspection failed: {exc}") from exc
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


def navigation_result_to_schema(
    result: NavigationResult, brand: str | None = None
) -> InspectionResultSchema:
    """Convert an internal ``NavigationResult`` to the public
    ``InspectionResultSchema`` API contract.

    Every ``EvidenceItem`` observation is mapped to its flat value when the
    status is ``observed``; otherwise a safe default is used (None, "", [],
    {}). Screenshot references expose only the ``reference_id`` as the
    ``path`` field — never an actual filesystem path.
    """

    def _evidence_value(evidence: EvidenceItem, default: Any) -> Any:
        if evidence.status == EvidenceStatus.OBSERVED:
            return evidence.value if evidence.value is not None else default
        return default

    domain = urlsplit(result.url).hostname or ""
    final_domain = urlsplit(result.final_url).hostname or domain

    # Title
    title_value = _evidence_value(result.title, None)
    title_str: str | None = title_value if isinstance(title_value, str) else None

    # Visible text
    visible_text_value = _evidence_value(result.visible_text, "")
    visible_text_str: str = (
        visible_text_value if isinstance(visible_text_value, str) else ""
    )

    # Metadata
    metadata_value = _evidence_value(result.metadata, {})
    metadata_dict: dict[str, str] = (
        metadata_value if isinstance(metadata_value, dict) else {}
    )

    # Brand mentions
    mentions_value = _evidence_value(result.brand_mentions, [])
    brand_mentions_list: list[str] = (
        mentions_value if isinstance(mentions_value, list) else []
    )

    # Forms
    forms_value = _evidence_value(result.forms, [])
    forms_list: list[FormEvidenceSchema] = []
    if isinstance(forms_value, list):
        for idx, form in enumerate(forms_value):
            if not isinstance(form, dict):
                continue
            fields_value = form.get("fields", [])
            fields_list: list[FormFieldSchema] = []
            if isinstance(fields_value, list):
                for f in fields_value:
                    if not isinstance(f, dict):
                        continue
                    fields_list.append(
                        FormFieldSchema(
                            name=f.get("name"),
                            type=f.get("type"),
                            autocomplete=f.get("autocomplete"),
                            placeholder=f.get("placeholder"),
                            required=bool(f.get("required", False)),
                        )
                    )
            forms_list.append(
                FormEvidenceSchema(
                    form_index=idx,
                    action=form.get("action"),
                    method=form.get("method"),
                    fields=fields_list,
                    external_destination=bool(form.get("external_destination", False)),
                    destination_domain=form.get("destination_domain"),
                    form_type=form.get("form_type"),
                )
            )

    # Redirects
    redirects_value = _evidence_value(result.redirects, [])
    redirects_list: list[RedirectHopSchema] = []
    if isinstance(redirects_value, list):
        for r in redirects_value:
            if not isinstance(r, dict):
                continue
            redirects_list.append(
                RedirectHopSchema(
                    from_url=r.get("from_url", ""),
                    to_url=r.get("to_url", ""),
                    status_code=r.get("status_code"),
                    redirect_type=r.get("redirect_type", "client_side"),
                )
            )

    # Screenshots — reference_id is used as path (never a filesystem path)
    screenshots_value = _evidence_value(result.screenshots, {})
    screenshots_dict: dict[str, ScreenshotRefSchema] = {}
    if isinstance(screenshots_value, dict):
        for kind, ref in screenshots_value.items():
            if not isinstance(ref, dict):
                continue
            screenshots_dict[kind] = ScreenshotRefSchema(
                kind=ref.get("kind", kind),
                path=ref.get("reference_id", ""),
                sha256=ref.get("sha256", ""),
                timestamp=datetime.fromtimestamp(
                    ref.get("timestamp", 0), tz=timezone.utc
                ),
                width=int(ref.get("width", 0)),
                height=int(ref.get("height", 0)),
            )

    # Images — extracted from img tags and picture sources
    images_value = _evidence_value(result.images, [])
    images_list: list[ImageSchema] = []
    if isinstance(images_value, list):
        for img in images_value:
            if not isinstance(img, dict):
                continue
            images_list.append(
                ImageSchema(
                    src=img.get("src", ""),
                    alt=img.get("alt"),
                    width=img.get("width"),
                    height=img.get("height"),
                    is_logo_candidate=bool(img.get("is_logo_candidate", False)),
                )
            )

    # Errors
    errors_value = _evidence_value(result.errors, [])
    errors_list: list[str] = (
        errors_value if isinstance(errors_value, list) else []
    )

    return InspectionResultSchema(
        domain=domain,
        url=result.url,
        final_url=result.final_url,
        title=title_str,
        visible_text=visible_text_str,
        metadata=metadata_dict,
        brand_mentions=brand_mentions_list,
        images=images_list,
        forms=forms_list,
        redirects=redirects_list,
        screenshots=screenshots_dict,
        errors=errors_list,
        timestamp=datetime.fromtimestamp(
            result.inspection_started_at, tz=timezone.utc
        ),
        inspection_duration_ms=result.duration_ms,
    )
