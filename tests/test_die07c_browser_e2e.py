"""DIE-07C: real-browser authenticated end-to-end validation.

This module drives the actual React frontend in a real Chromium session over
HTTP against the real FastAPI application. PostgreSQL is a db_safety-verified
loopback-only disposable instance; DNS/RDAP/TLS/PTR and the provider HTTP
transport are deterministic controlled stand-ins, so no live provider request,
Neon endpoint or deployment is involved.

The module collects cleanly and skips (writing an explicit artifact) when no
verified disposable database, Vite runtime or Playwright browser is available.
Only the files listed in the DIE-07C ownership scope are created by this work.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

import app as app_module
import auth.rate_limit as auth_rate_limit
import core.progressive as progressive_mod
import core.resolver as resolver_mod
import tenancy.rate_limit as tenancy_rate_limit
import tests.conftest as root_conftest
from auth.service import create_user
from core.enrichment.infrastructure import (
    IPINFO_LITE_ATTRIBUTION,
    IPINFO_LITE_LICENSE_REF,
)
from core.enrichment.models import (
    DnsEnrichment,
    IpInfrastructure,
    LookupResult,
    LookupStatus,
    NetworkRegistration,
    Registration,
)
from core.intelligence.adapters import observations_from_enrichment
from core.providers import ipinfo as ipinfo_mod
from core.providers.orchestration import IpinfoProviderEnricher
from core.schemas import EvidenceObservationSchema
from playwright.sync_api import sync_playwright
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

try:
    import core.provider_accounting as accounting_mod
except ImportError:  # pragma: no cover - collection must survive a missing module
    accounting_mod = None

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_PATH = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts" / "die07c_browser_e2e.json"
SCREENSHOT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
RUN_ID = uuid.uuid4().hex[:16]
PASSWORD = "correct horse battery staple"
OWNER_AUTHORIZATION = "owner-approved-controlled-die07c-browser-e2e"
NOW = "2026-11-29T00:00:00+00:00"
DB_PORT = int(os.environ.get("DIE07B_DISPOSABLE_DB_PORT", "55434"))
NODE_BIN = Path(r"C:\Program Files\nodejs\node.exe")
VITE_BIN = ROOT / "node_modules" / "vite" / "bin" / "vite.js"
BRAND = "acmecorp.example"
LITE = {
    "ip": "8.8.8.8",
    "asn": "AS15169",
    "as_name": "Google LLC",
    "as_domain": "google.com",
    "country_code": "US",
    "country": "United States",
    "continent_code": "NA",
    "continent": "North America",
}
ADDRESSES = ("8.8.8.8",)

IMPLEMENTATION_FILES = (
    "app.py",
    "auth/service.py",
    "auth/routes.py",
    "auth/config.py",
    "auth/deps.py",
    "core/progressive.py",
    "core/resolver.py",
    "core/providers/ipinfo.py",
    "core/providers/orchestration.py",
    "core/providers/enforcement.py",
    "core/intelligence/adapters.py",
    "core/intelligence/evidence.py",
    "frontend/src/lib/presentation.ts",
    "frontend/src/components/DomainAiPanel.tsx",
    "frontend/src/components/workbench/DossierPane.tsx",
    "frontend/src/app/pages/ScanPage.tsx",
    "frontend/src/components/ProteusWorkbench.tsx",
    "tests/test_die07c_browser_e2e.py",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class AllowAllRateLimiter:
    async def allow(self, db, key: str) -> bool:
        return True

    async def check(self, db, key: str):
        return SimpleNamespace(admitted=True, remaining=9999, retry_after_seconds=None)


class ControlledDNS:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, hostname, *args, **kwargs) -> DnsEnrichment:
        self.calls.append(str(hostname))
        return DnsEnrichment(
            a=LookupResult(LookupStatus.FOUND, data=list(ADDRESSES), source="System DNS", checked_at=NOW),
            mx=LookupResult(LookupStatus.NO_RECORDS, source="System DNS", checked_at=NOW),
        )


class ControlledInfrastructure:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.ptr_calls: list[str] = []

    def lookup_ip(self, ip, *args, **kwargs) -> IpInfrastructure:
        self.calls.append(str(ip))
        return IpInfrastructure(
            ip,
            registration=LookupResult(
                LookupStatus.FOUND,
                data=NetworkRegistration(name="GOGL", handle="NET-8-8-8-0", country_code="US"),
                source="RDAP:arin",
                checked_at=NOW,
            ),
            ptr=LookupResult(LookupStatus.FOUND, data=("dns.google",), source="PTR", checked_at=NOW),
        )

    def lookup_ptr(self, ip, *args, **kwargs) -> LookupResult:
        self.ptr_calls.append(str(ip))
        return LookupResult(LookupStatus.FOUND, data=("dns.google",), source="PTR", checked_at=NOW)


class ControlledTransport:
    """Deterministic provider HTTP stand-in; records only safe request metadata."""

    def __init__(self, payload: dict) -> None:
        self.payload = payload
        self.calls: list[dict] = []

    def request(self, request):
        self.calls.append(request.safe_dict())
        return ipinfo_mod.TransportResponse(
            200, json.dumps(self.payload, sort_keys=True).encode("utf-8")
        )


class RecordingEnricher:
    """Keeps the real provider seam while recording safe attribution labels."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.labels: dict[str, dict[str, Any]] = {}

    def __call__(self, addresses):
        labels = self._inner(addresses)
        self.labels.update(labels)
        return labels

    def safe_report(self) -> dict[str, Any]:
        return self._inner.safe_report()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_sha(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _implementation_shas() -> dict[str, str]:
    return {
        path: _sha256_file(ROOT / path)
        for path in IMPLEMENTATION_FILES
        if (ROOT / path).is_file()
    }


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_http(url: str, timeout: float = 40.0) -> None:
    parts = urlsplit(url)
    deadline = time.monotonic() + timeout
    last: str | None = None
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection(parts.hostname or "127.0.0.1", parts.port or 80, timeout=2)
            conn.request("GET", parts.path or "/")
            response = conn.getresponse()
            response.read()
            conn.close()
            if response.status < 500:
                return
            last = f"HTTP {response.status}"
        except Exception as exc:  # noqa: BLE001 - readiness polling
            last = type(exc).__name__
        time.sleep(0.2)
    raise RuntimeError(f"server {parts.path or '/'} did not become ready: {last}")


def _new_state() -> dict[str, Any]:
    return {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "steps": [],
        "checks": [],
        "api_events": [],
        "api_summaries": {},
        "browser_events": [],
        "failures": [],
        "timings_ms": {},
        "blocked_external_browser_requests": [],
        "blocked_external_socket_attempts": [],
        "screenshots": [],
    }


def _record(state: dict[str, Any], kind: str, name: str, **fields: Any) -> None:
    state["steps"].append(
        {
            "seq": len(state["steps"]) + 1,
            "at_ms": round((time.monotonic() - state["_t0"]) * 1000, 1),
            "kind": kind,
            "name": name,
            **fields,
        }
    )


def _check(state: dict[str, Any], name: str, passed: bool, evidence: str) -> None:
    state["checks"].append(
        {
            "name": name,
            "result": "PASS" if passed else "FAIL",
            "evidence": evidence[:1200],
        }
    )
    if not passed:
        state["failures"].append(f"{name}: {evidence[:400]}")


def _write_artifact(state: dict[str, Any], status: str, not_run: list[str] | None = None) -> Path:
    execution_payload = {
        "run_id": RUN_ID,
        "started_at": state.get("started_at"),
        "steps": state.get("steps", []),
        "checks": state.get("checks", []),
        "api_events": state.get("api_events", []),
        "api_summaries": state.get("api_summaries", {}),
        "browser_events": state.get("browser_events", []),
        "browser_error_assessment": state.get("browser_error_assessment", {}),
        "timings_ms": state.get("timings_ms", {}),
        "blocked_external_browser_requests": state.get("blocked_external_browser_requests", []),
        "blocked_external_socket_attempts": state.get("blocked_external_socket_attempts", []),
        "provider_label_metadata": state.get("provider_label_metadata", {}),
    }
    payload = {
        "artifact": "die07c_browser_e2e",
        "schema_version": "die07c-browser-e2e-v1",
        "status": status,
        "run_id": RUN_ID,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "implementation_sha256": _implementation_shas(),
        "execution_sha256": _canonical_sha(execution_payload),
        "git_head_sha": _git_head(),
        "db_identity": state.get(
            "db_identity",
            {
                "classification": "DISPOSABLE_LOOPBACK_POSTGRESQL"
                if getattr(root_conftest, "VALIDATION_MODE", "A") == "B"
                else "NOT_VERIFIED",
                "validation_mode": getattr(root_conftest, "VALIDATION_MODE", "A"),
                "host": "127.0.0.1",
                "port": DB_PORT,
                "database": "proteus",
                "migration_role": "proteus_owner",
                "marker": "die07b-disposable-marker",
                "marker_environment": "disposable-test",
                "neon": False,
                "external_network_allowed": False,
                "identity_check": "db_safety.verify_test_database() at pytest collection",
            },
        ),
        "network_policy": {
            "live_provider_requests": 0,
            "controlled_dns_calls": state.get("controlled_dns_calls", 0),
            "controlled_infrastructure_calls": state.get("controlled_infrastructure_calls", 0),
            "controlled_provider_transport_calls": state.get("controlled_provider_transport_calls", 0),
            "browser_external_requests_blocked": len(state.get("blocked_external_browser_requests", [])),
            "python_external_socket_attempts_blocked": len(state.get("blocked_external_socket_attempts", [])),
            "note": "DNS/RDAP/TLS/PTR and provider HTTP are deterministic in-process stand-ins; no Neon and no deployment.",
        },
        "browser": {
            "engine": "Playwright sync_api / Chromium (headless)",
            "frontend": "Vite dev server, real React bundle over HTTP",
            "backend": "uvicorn serving the real FastAPI app over HTTP",
            "fetch_mock_used": False,
            "presentation_helper_used_as_evidence": False,
        },
        "steps": state.get("steps", []),
        "checks": state.get("checks", []),
        "api_events": state.get("api_events", []),
        "api_summaries": state.get("api_summaries", {}),
        "browser_events": state.get("browser_events", []),
        "browser_error_assessment": state.get("browser_error_assessment", {}),
        "timings_ms": state.get("timings_ms", {}),
        "blocked_external_browser_requests": state.get("blocked_external_browser_requests", []),
        "blocked_external_socket_attempts": state.get("blocked_external_socket_attempts", []),
        "provider_label_metadata": state.get("provider_label_metadata", {}),
        "failures": state.get("failures", []),
        "not_run": not_run or [],
        "screenshots": state.get("screenshots", []),
    }
    ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return ARTIFACT_PATH


def _git_head() -> str:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip() if result.returncode == 0 else "unavailable"
    except Exception:  # noqa: BLE001 - artifact must still be written
        return "unavailable"


def _browser_available() -> tuple[bool, str]:
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            browser.close()
        return True, "chromium launch succeeded"
    except Exception as exc:  # noqa: BLE001 - clean skip
        return False, f"Playwright Chromium unavailable: {type(exc).__name__}: {str(exc)[:300]}"


def _safe_api_path(url: str) -> str:
    parts = urlsplit(url)
    return parts.path or "/"


def _attach_events(page: Any, state: dict[str, Any], label: str) -> None:
    def on_response(response: Any) -> None:
        path = _safe_api_path(response.url)
        if not path.startswith("/api/"):
            return
        event = {
            "context": label,
            "at_ms": round((time.monotonic() - state["_t0"]) * 1000, 1),
            "method": response.request.method,
            "path": path,
            "status": response.status,
        }
        state["api_events"].append(event)
        try:
            if path.endswith("/status") and response.status == 200:
                body = response.json()
                state["api_summaries"].setdefault(label + "_status", []).append(
                    {
                        "status": body.get("status"),
                        "organization_id": body.get("organization_id"),
                        "progress_pct": body.get("progress_pct"),
                        "error": body.get("error"),
                    }
                )
            if path.endswith("/results") and response.status == 200:
                body = response.json()
                findings = body.get("findings") or []
                first = findings[0] if findings else {}
                facts = first.get("facts") or {}
                observations = first.get("evidence_observations") or []
                state["api_summaries"].setdefault(label + "_results", []).append(
                    {
                        "scan_id": body.get("scan_id"),
                        "findings_count": len(findings),
                        "asn": facts.get("asn"),
                        "asn_org": facts.get("asn_org"),
                        "country": facts.get("country"),
                        "a_records": facts.get("a_records"),
                        "provider_source": facts.get("provider_source"),
                        "asn_basis": facts.get("asn_basis"),
                        "country_basis": facts.get("country_basis"),
                        "license_ref": facts.get("license_ref"),
                        "attribution": facts.get("attribution"),
                        "observation_count": len(observations),
                        "providers": sorted(
                            {
                                str(item.get("provider_id") or "")
                                for item in observations
                            }
                        ),
                        "upstream_sources": sorted(
                            {
                                str(item.get("upstream_source") or "")
                                for item in observations
                            }
                        ),
                        "license_refs": sorted(
                            {
                                str(item.get("license_ref") or "")
                                for item in observations
                            }
                        ),
                        "statuses": sorted(
                            {
                                str(item.get("status") or "")
                                for item in observations
                            }
                        ),
                    }
                )
        except Exception as exc:  # noqa: BLE001 - summaries never break the flow
            state["browser_events"].append(
                {"context": label, "type": "api_summary_unavailable", "detail": type(exc).__name__}
            )

    def on_console(message: Any) -> None:
        if message.type in {"error", "warning"}:
            state["browser_events"].append(
                {"context": label, "type": "console", "level": message.type, "text": message.text[:400]}
            )

    def on_page_error(error: Any) -> None:
        state["browser_events"].append(
            {"context": label, "type": "pageerror", "text": str(error)[:400]}
        )

    page.on("response", on_response)
    page.on("console", on_console)
    page.on("pageerror", on_page_error)


def _unexpected_browser_errors(state: dict[str, Any]) -> list[dict[str, Any]]:
    """Separate real JavaScript failures from intentionally provoked responses.

    Allowed: pre-session 401s, loopback-routing aborts (net::ERR_FAILED) and a
    foreign tenant's denied scan request. A pageerror is never expected: an
    uncaught exception is a defect even if the surrounding workflow still
    completes (see the DIE-07C loopGate TDZ regression).
    """
    foreign_denied = any(
        event["context"] == "foreign"
        and f"/scan/" in event["path"]
        and event["status"] in (403, 404)
        for event in state["api_events"]
    )
    unexpected: list[dict[str, Any]] = []
    for event in state["browser_events"]:
        if event.get("type") == "pageerror":
            unexpected.append(event)
            continue
        if event.get("type") != "console" or event.get("level") != "error":
            continue
        text = str(event.get("text", "")).lower()
        if "401 (unauthorized)" in text or "net::err_failed" in text:
            continue
        if (
            "404 (not found)" in text
            and event.get("context") == "foreign"
            and foreign_denied
        ):
            continue
        unexpected.append(event)
    return unexpected


def _block_external(route: Any, state: dict[str, Any], label: str) -> None:
    url = route.request.url
    parts = urlsplit(url)
    host = parts.hostname or ""
    loopback = host in {"127.0.0.1", "localhost", "::1"}
    if url.startswith(("data:", "blob:", "about:")) or loopback:
        route.continue_()
        return
    state["blocked_external_browser_requests"].append(
        {"context": label, "host": host, "scheme": parts.scheme, "aborted": True}
    )
    route.abort()


async def _bootstrap_user(app_url: str, email: str) -> str:
    engine = create_async_engine(app_url)
    try:
        async with AsyncSession(engine) as db:
            user = await create_user(db, email=email, password=PASSWORD)
            user_id = str(user.id)
            await db.commit()
            return user_id
    finally:
        await engine.dispose()


def _login_via_ui(page: Any, email: str, frontend_url: str, state: dict[str, Any], label: str) -> None:
    page.goto(frontend_url + "/login", wait_until="domcontentloaded", timeout=60000)
    page.locator('input[name="email"]').fill(email)
    page.locator('input[name="password"]').fill(PASSWORD)
    page.locator('button[type="submit"]').click()
    page.wait_for_function("window.location.pathname === '/'", timeout=60000)
    _record(state, "browser", f"{label}_login", email_domain=email.split("@")[-1])


# ---------------------------------------------------------------------------
# Harness: real backend + real Vite frontend + controlled transports
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def harness():
    state = _new_state()
    state["_t0"] = time.monotonic()
    app_url = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
    migration_url = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
    mode = getattr(root_conftest, "VALIDATION_MODE", "A")

    blockers: list[str] = []
    if mode != "B":
        blockers.append("no db_safety-verified disposable PostgreSQL (validation mode A)")
    if not app_url or not migration_url:
        blockers.append("PROTEUS_TEST_DATABASE_URL / PROTEUS_TEST_MIGRATION_DATABASE_URL not configured")
    if not NODE_BIN.is_file() or not VITE_BIN.is_file():
        blockers.append("Node or Vite runtime unavailable")
    browser_ok, browser_detail = _browser_available()
    if not browser_ok:
        blockers.append(browser_detail)
    if blockers:
        state["browser_detail"] = browser_detail
        _write_artifact(
            state,
            "SKIPPED",
            not_run=[
                "login", "create investigation", "complete investigation",
                "display native/provider intelligence", "ASN/country semantics",
                "attribution text", "refresh persistence", "foreign-tenant denial",
            ],
        )
        pytest.skip("DIE-07C browser E2E skipped: " + "; ".join(blockers))

    state["browser_detail"] = browser_detail
    backend_port = _free_port()
    frontend_port = _free_port()
    backend_url = f"http://127.0.0.1:{backend_port}"
    frontend_url = f"http://127.0.0.1:{frontend_port}"
    owner_email = f"die07c-owner-{RUN_ID}@example.com"
    foreign_email = f"die07c-foreign-{RUN_ID}@example.com"

    state["db_identity"] = {
        "classification": "DISPOSABLE_LOOPBACK_POSTGRESQL",
        "validation_mode": mode,
        "host": "127.0.0.1",
        "port": DB_PORT,
        "database": "proteus",
        "migration_role": "proteus_owner",
        "marker": "die07b-disposable-marker",
        "marker_environment": "disposable-test",
        "neon": False,
        "external_network_allowed": False,
        "identity_check": "db_safety.verify_test_database() at pytest collection (mode B)",
    }

    server: Any = None
    vite: Any = None
    server_thread: Any = None
    pw: Any = None
    browser: Any = None
    contexts: list[Any] = []

    with pytest.MonkeyPatch.context() as mp:
        for key, value in {
            "PROTEUS_ENV": "test",
            "PROTEUS_DATABASE_URL": app_url,
            "PROTEUS_MIGRATION_DATABASE_URL": migration_url,
            "PROTEUS_TEST_DB_SSLMODE": "disable",
            "PROTEUS_DB_SSLMODE": "disable",
            "PROTEUS_MAILER": "unconfigured",
            "PROTEUS_ALLOWED_ORIGINS": frontend_url,
            "PROTEUS_PUBLIC_BASE_URL": frontend_url,
            "PROTEUS_RATE_LIMIT_SECRET": "die07c-browser-e2e-rate-secret",
            "PROTEUS_DOMAIN_VERIFICATION_KEY": "die07c-browser-e2e-verify-key",
            "PROTEUS_PROVIDER_ACCOUNTING_SECRET": "die07c-browser-e2e-accounting-secret",
            "PROTEUS_PROVIDER_OWNER_AUTHORIZATION": OWNER_AUTHORIZATION,
            "PROTEUS_ENABLE_IPINFO": "1",
            "PROTEUS_COOKIE_SECURE": "false",
            "GEMINI_API_KEY": "test-key",
        }.items():
            mp.setenv(key, value)

        # Loopback-only Python sockets: browser and Vite are local; every
        # external connection attempt is recorded and denied.
        original_connect = socket.socket.connect
        original_connect_ex = socket.socket.connect_ex

        def _loopback(host: str) -> bool:
            if host in {"localhost", "127.0.0.1", "::1"}:
                return True
            try:
                return ipaddress.ip_address(host).is_loopback
            except ValueError:
                return False

        def guarded_connect(self, address, *args, **kwargs):
            host = address[0] if isinstance(address, tuple) else address
            if _loopback(str(host)):
                return original_connect(self, address, *args, **kwargs)
            state["blocked_external_socket_attempts"].append({"host": str(host)})
            raise OSError("DIE-07C: external network disabled")

        def guarded_connect_ex(self, address, *args, **kwargs):
            host = address[0] if isinstance(address, tuple) else address
            if _loopback(str(host)):
                return original_connect_ex(self, address, *args, **kwargs)
            state["blocked_external_socket_attempts"].append({"host": str(host)})
            return 111

        mp.setattr(socket.socket, "connect", guarded_connect)
        mp.setattr(socket.socket, "connect_ex", guarded_connect_ex)

        mp.setattr(app_module, "SCAN_CREATE_LIMITER", AllowAllRateLimiter())
        mp.setattr(app_module, "URL_RISK_LIMITER", AllowAllRateLimiter())
        for name in ("LOGIN_ACCOUNT", "LOGIN_IP", "RESET_REQUEST", "RESET_CONFIRM"):
            if hasattr(auth_rate_limit, name):
                mp.setattr(auth_rate_limit, name, AllowAllRateLimiter())
        for name in ("ORGANIZATION_CREATE", "INVITATION_CREATE", "INVITATION_ACCEPT"):
            if hasattr(tenancy_rate_limit, name):
                mp.setattr(tenancy_rate_limit, name, AllowAllRateLimiter())

        dns = ControlledDNS()
        infra = ControlledInfrastructure()
        transport = ControlledTransport(LITE)
        mp.setattr(resolver_mod, "lookup_dns", dns)
        mp.setattr(resolver_mod, "lookup_rdap", lambda *a, **k: LookupResult(
            LookupStatus.FOUND,
            data=Registration(registrar="Controlled Registrar", registration_date=NOW),
            source="RDAP:controlled",
            checked_at=NOW,
        ))
        mp.setattr(resolver_mod, "lookup_certificates", lambda *a, **k: LookupResult(
            LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW, detail="NODATA"
        ))
        mp.setattr(resolver_mod, "lookup_reputation", lambda *a, **k: LookupResult(
            LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW
        ))
        mp.setattr(resolver_mod, "lookup_ip", infra.lookup_ip)

        config = progressive_mod.ProgressiveConfig(
            ipinfo=True,
            owner_authorization=OWNER_AUTHORIZATION,
            environment="experimental",
            quota_available=lambda: True,
        )
        mp.setattr(
            progressive_mod.ProgressiveConfig,
            "from_env",
            classmethod(lambda cls, *args, **kwargs: config),
        )

        adapter = ipinfo_mod.IpinfoLiteAdapter(
            enabled=True,
            owner_authorization=OWNER_AUTHORIZATION,
            transport=transport,
            accountant=None,
            account_request_ceiling=4,
            environment="experimental",
        )
        inner_enricher = IpinfoProviderEnricher(enabled=False)
        inner_enricher.enabled = True
        inner_enricher._adapter = adapter
        enricher = RecordingEnricher(inner_enricher)
        mp.setattr(app_module, "_build_provider_enricher", lambda cfg: enricher)

        owner_id = asyncio.run(_bootstrap_user(app_url, owner_email))
        foreign_id = asyncio.run(_bootstrap_user(app_url, foreign_email))
        _record(state, "db", "bootstrap_two_authenticated_principals", owner_id_prefix=owner_id[:8])

        try:
            import uvicorn

            uv_config = uvicorn.Config(
                app_module.app,
                host="127.0.0.1",
                port=backend_port,
                log_level="warning",
                access_log=False,
            )
            server = uvicorn.Server(uv_config)
            server_thread = threading.Thread(target=server.run, daemon=True)
            server_thread.start()
            _wait_http(backend_url + "/health/live")
            _record(state, "server", "backend_http_ready", port=backend_port)

            vite_env = os.environ.copy()
            vite_env["PROTEUS_API_TARGET"] = backend_url
            vite_env["DISABLE_HMR"] = "true"
            vite = subprocess.Popen(
                [str(NODE_BIN), str(VITE_BIN), "--host", "127.0.0.1", "--port", str(frontend_port), "--strictPort", "--bypass-lock"],
                cwd=str(ROOT / "frontend"),
                env=vite_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
            )
            _wait_http(frontend_url + "/")
            _record(state, "server", "frontend_http_ready", port=frontend_port)

            pw = sync_playwright().start()
            browser = pw.chromium.launch(headless=True)
            owner_context = browser.new_context(viewport={"width": 1440, "height": 1000})
            foreign_context = browser.new_context(viewport={"width": 1440, "height": 1000})
            contexts = [owner_context, foreign_context]
            for ctx, label in ((owner_context, "owner"), (foreign_context, "foreign")):
                ctx.route(
                    "**/*",
                    lambda route, request, s=state, l=label: _block_external(route, s, l),
                )
            _record(state, "browser", "contexts_created", contexts=2, external_routing="denied")

            yield SimpleNamespace(
                state=state,
                frontend_url=frontend_url,
                backend_url=backend_url,
                owner_email=owner_email,
                foreign_email=foreign_email,
                owner_context=owner_context,
                foreign_context=foreign_context,
                dns=dns,
                infra=infra,
                transport=transport,
                enricher=enricher,
            )
        finally:
            for ctx in contexts:
                try:
                    ctx.close()
                except Exception:  # noqa: BLE001
                    pass
            if browser is not None:
                try:
                    browser.close()
                except Exception:  # noqa: BLE001
                    pass
            if pw is not None:
                try:
                    pw.stop()
                except Exception:  # noqa: BLE001
                    pass
            if vite is not None:
                try:
                    vite.terminate()
                    vite.wait(timeout=10)
                except Exception:  # noqa: BLE001
                    try:
                        vite.kill()
                    except Exception:  # noqa: BLE001
                        pass
            if server is not None:
                server.should_exit = True
                if server_thread is not None:
                    server_thread.join(timeout=15)


# ---------------------------------------------------------------------------
# Real-browser workflow
# ---------------------------------------------------------------------------


def test_die07c_browser_e2e(harness: Any) -> None:
    state: dict[str, Any] = harness.state
    scan_id = ""
    try:
        owner_page = harness.owner_context.new_page()
        _attach_events(owner_page, state, "owner")

        # 1. Login with existing auth (real UI form, real cookies/CSRF).
        t0 = time.monotonic()
        _login_via_ui(owner_page, harness.owner_email, harness.frontend_url, state, "owner")
        state["timings_ms"]["login"] = round((time.monotonic() - t0) * 1000, 1)
        # 2. Create an investigation through the React workbench.
        t0 = time.monotonic()
        owner_page.locator("#brand-input").fill(BRAND)
        owner_page.locator("#online-toggle").check()
        submit = owner_page.locator("#scan-btn")
        submit.wait_for(state="visible", timeout=60000)
        assert submit.is_enabled(), "Start Scan button is disabled after login"
        login_ok = [
            event for event in state["api_events"]
            if event["context"] == "owner" and event["path"] == "/api/auth/login"
            and event["method"] == "POST" and event["status"] == 200
        ]
        org_ok = [
            event for event in state["api_events"]
            if event["context"] == "owner" and event["path"] == "/api/organizations"
            and event["status"] == 200
        ]
        _check(
            state,
            "authenticated_session_via_browser",
            bool(login_ok) and bool(org_ok),
            f"POST /api/auth/login 200 count={len(login_ok)}, "
            f"GET /api/organizations 200 count={len(org_ok)}; Start Scan enabled",
        )
        submit.click()
        owner_page.wait_for_function(
            "window.location.pathname.startsWith('/scan/')", timeout=60000
        )
        scan_id = owner_page.url.rstrip("/").rsplit("/", 1)[-1]
        state["timings_ms"]["create_investigation"] = round((time.monotonic() - t0) * 1000, 1)
        _record(state, "browser", "investigation_created", scan_id=scan_id, brand=BRAND)
        _check(
            state,
            "investigation_created_in_browser",
            bool(re.fullmatch(r"[0-9a-f-]{36}", scan_id)),
            f"addressable /scan/{scan_id}",
        )

        # 3. Complete the investigation: the UI polls the real backend.
        t0 = time.monotonic()
        ai_tab = owner_page.get_by_role("tab", name="AI Analyst")
        ai_tab.wait_for(state="visible", timeout=120000)
        state["timings_ms"]["investigation_completion"] = round((time.monotonic() - t0) * 1000, 1)
        statuses = state["api_summaries"].get("owner_status", [])
        terminal = [item for item in statuses if item["status"] == "complete"]
        _check(
            state,
            "investigation_completed",
            bool(terminal),
            f"terminal status events={statuses[-3:]}",
        )
        _record(state, "browser", "investigation_completed", scan_id=scan_id)

        # 4-6. Display intelligence and verify semantics + attribution in the DOM.
        ai_tab.click()
        # The AI panel renders several .ai-result-card groups (visual,
        # historical, shadow assessment). Scope to the collected-intelligence
        # group by its own heading instead of relying on a bare class selector,
        # which is an ambiguous strict-mode locator.
        heading = owner_page.locator(
            ".ai-block-title", has_text="Collected Intelligence (by source)"
        )
        card = owner_page.locator(".ai-result-card", has=heading)
        card.wait_for(state="visible", timeout=30000)
        result_summaries = state["api_summaries"].get("owner_results", [])
        assert result_summaries, "no successful /results response observed from the browser"
        summary = result_summaries[-1]
        _record(
            state,
            "api",
            "persisted_evidence_summary",
            scan_id=summary.get("scan_id"),
            findings_count=summary.get("findings_count"),
            observation_count=summary.get("observation_count"),
            providers=summary.get("providers"),
            upstream_sources=summary.get("upstream_sources"),
            license_refs=summary.get("license_refs"),
            statuses=summary.get("statuses"),
        )

        def block(title: str):
            return owner_page.locator(".ai-block", has=owner_page.locator(".ai-block-title", has_text=title))

        card_text = card.inner_text()
        card_lower = card_text.lower()
        _check(
            state,
            "intelligence_displayed_from_persisted_results",
            "collected intelligence (by source)" in card_lower
            and summary.get("findings_count", 0) > 0
            and summary.get("observation_count", 0) > 0,
            f"collected-intelligence heading and findings={summary.get('findings_count')} "
            f"observations={summary.get('observation_count')} rendered in DOM",
        )
        provenance_text = block("Source provenance").inner_text()
        def label_value(value: Any, name: str) -> Any:
            if isinstance(value, Mapping):
                return value.get(name)
            return getattr(value, name, None)

        provider_labels = {}
        for key, value in harness.enricher.labels.items():
            provenance = label_value(value, "provenance")
            provider_labels[key] = {
                name: label_value(value, name)
                or label_value(provenance, name)
                for name in ("source_id", "provider_id", "license_ref", "attribution")
            }
            provider_labels[key]["provenance_status"] = label_value(provenance, "provenance")
        state["provider_label_metadata"] = provider_labels
        provider_facts_present = bool(
            harness.transport.calls
            and summary.get("asn") == LITE["asn"]
            and summary.get("asn_org") == LITE["as_name"]
            and summary.get("country") == LITE["country_code"]
        )
        native_present = bool(re.search(r"system dns|rdap", provenance_text, re.I))
        _check(
            state,
            "native_and_permitted_provider_intelligence",
            native_present
            and provider_facts_present
            and str(summary.get("asn")) in card_text
            and str(summary.get("asn_org")) in card_text,
            f"native sources in DOM={native_present}, controlled provider calls="
            f"{len(harness.transport.calls)}, ASN={summary.get('asn')}, "
            f"asn_org={summary.get('asn_org')}, country={summary.get('country')} "
            f"(provider fixture values; RDAP name GOGL is not promoted to asn_org)",
        )
        _check(
            state,
            "provider_observation_lineage",
            "ipinfo" in provenance_text.lower() or any(
                "ipinfo" in str(item).lower() for item in summary.get("license_refs", [])
            ),
            f"provider label metadata from controlled adapter={provider_labels}; "
            f"browser /results DTO exposes no license_ref/attribution fields and observation "
            f"license_refs={summary.get('license_refs')}; provenance={provenance_text[:300]}",
        )

        _check(
            state,
            "asn_operator_not_website_owner",
            "asn organizations identify network operators, not website owners." in card_lower
            and "asn organization (network operator, not website owner):" in card_lower,
            "scope note and ASN organization label rendered in real DOM",
        )
        infra_text = block("IP infrastructure").inner_text()
        registration_text = block("Registration").inner_text()
        asn_org = str(summary.get("asn_org") or "")
        country = str(summary.get("country") or "")
        _check(
            state,
            "asn_value_separate_from_registration",
            bool(asn_org) and asn_org in infra_text and asn_org not in registration_text,
            f"asn_org={asn_org!r} appears only in IP infrastructure",
        )
        _check(
            state,
            "provider_country_not_hosting_location",
            "country / region (provider-reported, not a hosting location):" in registration_text.lower()
            and bool(country) and country in registration_text,
            f"country={country!r} labelled provider-reported, not a hosting location",
        )
        attribution = card.get_by_text("IPinfo Lite data: CC BY-SA 4.0", exact=False)
        attribution_text = attribution.first.inner_text() if attribution.count() else ""
        _check(
            state,
            "provider_attribution_displayed",
            "cc by-sa 4.0" in attribution_text.lower(),
            f"DOM attribution={attribution_text or 'ABSENT'}; controlled adapter labels="
            f"{provider_labels}; browser /results DTO attribution field={summary.get('attribution')!r}, "
            f"observation license_refs={summary.get('license_refs')}",
        )
        card.screenshot(path=str(SCREENSHOT_DIR / "die07c_browser_intelligence.png"))
        state["screenshots"].append("die07c_browser_intelligence.png (AI result card; sanitized)")
        _record(state, "browser", "intelligence_checked", screenshot="die07c_browser_intelligence.png")

        # 7. Refresh: evidence is re-read from the backend, not local state.
        t0 = time.monotonic()
        owner_page.reload(wait_until="domcontentloaded", timeout=60000)
        ai_tab = owner_page.get_by_role("tab", name="AI Analyst")
        ai_tab.wait_for(state="visible", timeout=120000)
        ai_tab.click()
        refreshed_heading = owner_page.locator(
            ".ai-block-title", has_text="Collected Intelligence (by source)"
        )
        refreshed = owner_page.locator(".ai-result-card", has=refreshed_heading)
        refreshed.wait_for(state="visible", timeout=30000)
        refreshed_text = refreshed.inner_text()
        state["timings_ms"]["refresh_persistence"] = round((time.monotonic() - t0) * 1000, 1)
        refreshed_results = state["api_summaries"].get("owner_results", [])
        _check(
            state,
            "refresh_preserves_persisted_evidence",
            len(refreshed_results) >= 2
            and asn_org in refreshed_text
            and "asn organizations identify network operators" in refreshed_text.lower(),
            f"/results 200 count={len(refreshed_results)}, asn_org={asn_org!r}, "
            f"scope note present after reload",
        )
        _record(state, "browser", "refresh_confirmed", scan_id=scan_id)
        refreshed.screenshot(path=str(SCREENSHOT_DIR / "die07c_browser_refresh.png"))
        state["screenshots"].append("die07c_browser_refresh.png (post-refresh AI result card; sanitized)")

        # 8. A foreign authenticated tenant cannot read the investigation.
        t0 = time.monotonic()
        foreign_page = harness.foreign_context.new_page()
        _attach_events(foreign_page, state, "foreign")
        _login_via_ui(foreign_page, harness.foreign_email, harness.frontend_url, state, "foreign")
        foreign_page.goto(f"{harness.frontend_url}/scan/{scan_id}", wait_until="domcontentloaded", timeout=60000)
        denied_text = foreign_page.get_by_text(
            "This scan is not available in the selected workspace.", exact=True
        )
        denied_text.wait_for(state="visible", timeout=60000)
        denied_events = [
            event for event in state["api_events"]
            if event["context"] == "foreign"
            and f"/scan/{scan_id}" in event["path"]
            and event["status"] in (403, 404)
        ]
        foreign_me = [
            event for event in state["api_events"]
            if event["context"] == "foreign"
            and event["path"] == "/api/auth/me"
            and event["status"] == 200
        ]
        _check(
            state,
            "foreign_tenant_denied_in_real_browser",
            bool(denied_events) and foreign_page.locator(".ai-result-card").count() == 0,
            f"denied API events={denied_events}, workbench rendered={foreign_page.locator('.ai-result-card').count()}",
        )
        _check(
            state,
            "foreign_session_not_expired",
            bool(foreign_me),
            f"foreign /api/auth/me 200 count={len(foreign_me)}",
        )
        state["timings_ms"]["foreign_tenant_denial"] = round((time.monotonic() - t0) * 1000, 1)
        denied_text.screenshot(path=str(SCREENSHOT_DIR / "die07c_browser_foreign_denied.png"))
        state["screenshots"].append("die07c_browser_foreign_denied.png (denial status; sanitized)")
        _record(state, "browser", "foreign_tenant_denial_confirmed", scan_id=scan_id)

        unexpected_errors = _unexpected_browser_errors(state)
        state["browser_error_assessment"] = {
            "pageerror_count": sum(
                1 for item in state["browser_events"] if item.get("type") == "pageerror"
            ),
            "console_error_count": sum(
                1 for item in state["browser_events"]
                if item.get("type") == "console" and item.get("level") == "error"
            ),
            "unexpected": unexpected_errors,
        }
        _check(
            state,
            "no_unexpected_browser_javascript_errors",
            not unexpected_errors,
            f"browser_events={len(state['browser_events'])}, unexpected={unexpected_errors}",
        )

        blocked = state["blocked_external_browser_requests"]
        _check(
            state,
            "external_requests_contained_no_live_provider",
            all(item.get("aborted") is True for item in blocked)
            and not state["blocked_external_socket_attempts"],
            f"browser attempted {len(blocked)} external requests, all aborted by Playwright routing; "
            f"python external socket attempts={len(state['blocked_external_socket_attempts'])}, "
            f"controlled provider calls={len(harness.transport.calls)} (no live provider transport)",
        )
        state["controlled_dns_calls"] = len(harness.dns.calls)
        state["controlled_infrastructure_calls"] = len(harness.infra.calls)
        state["controlled_provider_transport_calls"] = len(harness.transport.calls)
        _check(
            state,
            "controlled_transports_exercised",
            bool(harness.dns.calls) and bool(harness.infra.calls) and bool(harness.transport.calls),
            f"dns={len(harness.dns.calls)} infra={len(harness.infra.calls)} provider={len(harness.transport.calls)}",
        )
    except Exception as exc:  # noqa: BLE001 - record and re-raise with evidence
        state["failures"].append(f"workflow exception: {type(exc).__name__}: {str(exc)[:800]}")
        _record(state, "failure", "workflow_exception", type=type(exc).__name__, detail=str(exc)[:800])
        _write_artifact(state, "FAILED")
        raise
    else:
        failed_checks = [item["name"] for item in state["checks"] if item["result"] == "FAIL"]
        _write_artifact(state, "FAILED" if failed_checks else "PASSED")
        assert not failed_checks, (
            "DIE-07C browser E2E found unresolved gaps: " + ", ".join(failed_checks)
        )


def test_observation_lineage_via_controlled_resolver(monkeypatch) -> None:
    """Resolver -> normalized evidence -> API DTO, with controlled transports only.

    This is the non-browser half of the DIE-07C provenance gap: provider labels
    must appear as normalized observations, not only in flat display facts.
    """
    transport = ControlledTransport(LITE)
    dns = ControlledDNS()
    infra = ControlledInfrastructure()
    adapter = ipinfo_mod.IpinfoLiteAdapter(
        enabled=True,
        owner_authorization=OWNER_AUTHORIZATION,
        transport=transport,
        accountant=None,
        account_request_ceiling=4,
        environment="experimental",
    )
    inner = IpinfoProviderEnricher(enabled=True)
    inner.enabled = True
    inner._adapter = adapter
    enricher = RecordingEnricher(inner)

    monkeypatch.setattr(resolver_mod, "lookup_dns", dns)
    monkeypatch.setattr(resolver_mod, "lookup_rdap", lambda *a, **k: LookupResult(
        LookupStatus.FOUND,
        data=Registration(registrar="Controlled Registrar", registration_date=NOW),
        source="RDAP:controlled", checked_at=NOW,
    ))
    monkeypatch.setattr(resolver_mod, "lookup_certificates", lambda *a, **k: LookupResult(
        LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW
    ))
    monkeypatch.setattr(resolver_mod, "lookup_reputation", lambda *a, **k: LookupResult(
        LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW
    ))
    monkeypatch.setattr(resolver_mod, "lookup_ip", infra.lookup_ip)

    resolver = resolver_mod.DynamicResolver(
        "unused-fixtures.json", online=True, provider_enricher=enricher
    )
    facts, enrichment = resolver.resolve("example.com", "example.com")
    assert facts is not None and transport.calls and dns.calls and infra.calls

    observations = observations_from_enrichment(
        "example.com", enrichment=enrichment, facts=facts, collected_at=NOW
    )
    provider_observations = [
        obs for obs in observations if obs.provider_id == "ipinfo"
    ]
    assert len(provider_observations) == 1
    obs = provider_observations[0]
    assert obs.license_ref == IPINFO_LITE_LICENSE_REF
    assert IPINFO_LITE_ATTRIBUTION in (obs.attribution or "")
    assert obs.data_use_restrictions == ("ATTRIBUTION_REQUIRED", "SHARE_ALIKE_SA_4.0")
    assert obs.observed_at is None  # Lite never supplies an observation time
    assert obs.provenance.value == "PROVIDER_REPORTED"
    assert obs.current_observation_credit is False
    assert obs.evidence_type.value == "IP_INFRASTRUCTURE"
    assert not any("NO_THREAT_VERDICT" in str(item.value) for item in observations)

    payload = obs.to_dict()
    dto = EvidenceObservationSchema.from_observation(obs).model_dump(mode="json")
    for key in ("license_ref", "attribution", "data_use_restrictions"):
        assert dto[key] == payload[key]
    # Serialization round trip through the API schema is lossless.
    assert EvidenceObservationSchema.model_validate(dto).model_dump(mode="json") == dto
    # Legacy observations keep empty lineage rather than invented attribution.
    native = next(item for item in observations if item.provider_id != "ipinfo")
    assert native.to_dict()["license_ref"] is None
    assert native.to_dict()["data_use_restrictions"] == []
    # Flat display facts remain unchanged and still carry the explicit lineage.
    facts_dto = app_module._to_dns_facts_schema(facts)
    assert facts_dto.license_ref == IPINFO_LITE_LICENSE_REF
    assert IPINFO_LITE_ATTRIBUTION in (facts_dto.attribution or "")
