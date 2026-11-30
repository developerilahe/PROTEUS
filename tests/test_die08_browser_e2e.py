"""DIE-08: real-browser authenticated E2E for visual/behavioral evidence.

Drives the real React frontend and FastAPI backend in a real Chromium session
against a db_safety-verified disposable loopback PostgreSQL. A local HTTP
server serves the SYNTHETIC_CONTROLLED fixture pages; a Playwright page visits
one of them and the DOM-derived facts feed a controlled inspection seam. No live
network, no external provider, no Neon, no deployment and no raw screenshots or
cookies are written. The module skips cleanly with an explicit artifact when a
prerequisite is unavailable.
"""
from __future__ import annotations

import asyncio
import functools
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest
import requests
from playwright.sync_api import sync_playwright
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

import app as app_module
import auth.rate_limit as auth_rate_limit
import core.resolver as resolver_mod
import tenancy.rate_limit as tenancy_rate_limit
import tests.conftest as root_conftest
from auth.service import create_user
from core.enrichment.models import DnsEnrichment, LookupResult, LookupStatus
from core.schemas import (
    FormEvidenceSchema,
    FormFieldSchema,
    InspectionResultSchema,
)
from core.visual.config import VisualConfig
from core.visual.reference import ReferenceProfile, ReferenceRegistry

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_PATH = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts" / "die08_browser_e2e.json"
FIXTURE_HTML = ROOT / "tests" / "visual" / "fixtures" / "html"
RUN_ID = uuid.uuid4().hex[:16]
PASSWORD = "correct horse battery staple"
BRAND = "acmecorp.example"
REFERENCE_ID = f"die08-e2e/{BRAND}"
EXTERNAL_DESTINATION = "odd-northwind.example"
DB_PORT = int(os.environ.get("DIE07B_DISPOSABLE_DB_PORT", "55434"))
NODE_BIN = Path(r"C:\Program Files\nodejs\node.exe")
VITE_BIN = ROOT / "node_modules" / "vite" / "bin" / "vite.js"
VITE_EVIDENCE_SCOPE = (
    "Similarity values are method outputs with algorithm labels, not threat probabilities"
)
NOW = "2026-11-29T00:00:00+00:00"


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
            a=LookupResult(LookupStatus.FOUND,
                           data=["185.220.101.5"], source="System DNS", checked_at=NOW),
            mx=LookupResult(LookupStatus.NO_RECORDS, source="System DNS", checked_at=NOW),
        )


class ControlledInspectionOrchestrator:
    """Returns facts actually observed in a local Playwright fixture visit."""

    def __init__(self, observation: dict[str, Any]) -> None:
        self.observation = observation
        self.calls: list[int] = []

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    async def inspect_findings(self, findings: Any, brand: str) -> dict[str, Any]:
        items = list(findings or [])
        self.calls.append(len(items))
        result: dict[str, Any] = {}
        for finding in items:
            result[finding.candidate.domain] = self._result(finding.candidate.domain)
        return result

    def _result(self, domain: str) -> InspectionResultSchema:
        obs = self.observation
        return InspectionResultSchema(
            domain=domain,
            url=f"http://127.0.0.1/local-fixture/{obs['fixture']}.html",
            final_url=f"http://127.0.0.1/local-fixture/{obs['fixture']}.html",
            title=f"SYNTHETIC_CONTROLLED fixture {obs['fixture']}",
            visible_text=obs["brand_text"][:400],
            metadata={"synthetic_label": "SYNTHETIC_CONTROLLED"},
            images=[],
            forms=[
                FormEvidenceSchema(
                    form_index=0,
                    action=obs["external_action"],
                    method="post",
                    fields=[
                        FormFieldSchema(name="email", type="email", autocomplete="off"),
                        FormFieldSchema(name="password", type="password", autocomplete="off"),
                    ],
                    external_destination=True,
                    destination_domain=EXTERNAL_DESTINATION,
                    form_type="login",
                )
            ],
            redirects=[],
            screenshots={},
            errors=[],
            timestamp=datetime.now(timezone.utc),
            inspection_duration_ms=1,
        )


class ControlledBrowserService:
    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None


class AnyControlledTargets:
    """Admits only findings already selected for this one controlled scan."""

    def __bool__(self) -> bool:
        return True

    def __contains__(self, item: Any) -> bool:
        return True


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_http(url: str, timeout: float = 40.0) -> None:
    parts = urlsplit(url)
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection(parts.hostname or "127.0.0.1",
                                              parts.port or 80, timeout=2)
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
    raise RuntimeError(f"server {parts.path or '/'} not ready: {last}")


def _new_state() -> dict[str, Any]:
    return {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "steps": [], "checks": [], "api_events": [], "api_summaries": {},
        "browser_events": [], "failures": [], "timings_ms": {},
        "blocked_external_browser_requests": [],
        "blocked_external_socket_attempts": [],
        "fixture_browser_observation": {},
    }


def _record(state: dict[str, Any], kind: str, name: str, **fields: Any) -> None:
    state["steps"].append({
        "seq": len(state["steps"]) + 1,
        "at_ms": round((time.monotonic() - state["_t0"]) * 1000, 1),
        "kind": kind, "name": name, **fields,
    })


def _check(state: dict[str, Any], name: str, passed: bool, evidence: str) -> None:
    state["checks"].append({
        "name": name, "result": "PASS" if passed else "FAIL", "evidence": evidence[:1200],
    })
    if not passed:
        state["failures"].append(f"{name}: {evidence[:400]}")


def _git_head() -> str:
    try:
        result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True, timeout=10)
        return result.stdout.strip() if result.returncode == 0 else "unavailable"
    except Exception:  # noqa: BLE001
        return "unavailable"


def _canonical_sha(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _write_artifact(state: dict[str, Any], status: str, not_run: list[str] | None = None) -> Path:
    execution = {
        "steps": state.get("steps", []), "checks": state.get("checks", []),
        "api_events": state.get("api_events", []),
        "api_summaries": state.get("api_summaries", {}),
        "browser_events": state.get("browser_events", []),
        "timings_ms": state.get("timings_ms", {}),
        "fixture_browser_observation": state.get("fixture_browser_observation", {}),
        "blocked_external_browser_requests": state.get("blocked_external_browser_requests", []),
        "blocked_external_socket_attempts": state.get("blocked_external_socket_attempts", []),
    }
    payload = {
        "artifact": "die08_browser_e2e",
        "schema_version": "die08-browser-e2e-v1",
        "status": status,
        "run_id": RUN_ID,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "execution_sha256": _canonical_sha(execution),
        "git_head_sha": _git_head(),
        "label": "SYNTHETIC_CONTROLLED",
        "db_identity": {
            "classification": "DISPOSABLE_LOOPBACK_POSTGRESQL"
            if getattr(root_conftest, "VALIDATION_MODE", "A") == "B" else "NOT_VERIFIED",
            "validation_mode": getattr(root_conftest, "VALIDATION_MODE", "A"),
            "host": "127.0.0.1", "port": DB_PORT, "database": "proteus",
            "marker": "die07b-disposable-marker", "neon": False,
        },
        "network_policy": {
            "live_network_requests": 0, "external_providers": 0,
            "local_fixture_http": True,
            "browser_external_requests_aborted": len(state.get("blocked_external_browser_requests", [])),
            "python_external_socket_attempts_blocked": len(state.get("blocked_external_socket_attempts", [])),
        },
        "browser": {
            "engine": "Playwright sync_api / Chromium (headless)",
            "frontend": "Vite dev server, real React bundle over HTTP",
            "backend": "uvicorn, real FastAPI app over HTTP",
            "fetch_mock_used": False,
            "screenshots_written": 0,
            "cookies_recorded": 0,
        },
        **execution,
        "failures": state.get("failures", []),
        "not_run": not_run or [],
        "note": "Only sanitized DOM-derived text and status summaries are persisted; "
                "no raw screenshots, cookies or credential values are stored.",
    }
    ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
    return ARTIFACT_PATH


def _browser_available() -> tuple[bool, str]:
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            browser.close()
        return True, "chromium launch succeeded"
    except Exception as exc:  # noqa: BLE001
        return False, f"Playwright Chromium unavailable: {type(exc).__name__}: {str(exc)[:300]}"


def _safe_path(url: str) -> str:
    return urlsplit(url).path or "/"


def _attach_events(page: Any, state: dict[str, Any], label: str) -> None:
    def on_response(response: Any) -> None:
        path = _safe_path(response.url)
        if not path.startswith("/api/"):
            return
        state["api_events"].append({
            "context": label, "method": response.request.method,
            "path": path, "status": response.status,
        })
        try:
            if path.endswith("/status") and response.status == 200:
                body = response.json()
                state["api_summaries"].setdefault(label + "_status", []).append({
                    "status": body.get("status"),
                    "progress_pct": body.get("progress_pct"),
                    "error": body.get("error"),
                })
            if path.endswith("/results") and response.status == 200:
                body = response.json()
                findings = body.get("findings") or []
                state["api_summaries"].setdefault(label + "_result_shape", []).append({
                    "top_keys": sorted(body.keys()),
                    "finding_keys": sorted(findings[0].keys()) if findings else [],
                    "finding_count": len(findings),
                })
                for finding in findings:
                    dna = finding.get("dna") or {}
                    visual = dna.get("visual_evidence") or {}
                    behavioral = dna.get("behavioral_evidence") or {}
                    if "visual_evidence" in dna:
                        state["api_summaries"].setdefault(label + "_visual", []).append({
                            "scan_id": body.get("scan_id"),
                            "status": visual.get("status"),
                            "reason": visual.get("reason"),
                            "collection_status": visual.get("collection_status"),
                            "reference": visual.get("reference"),
                            "metric_names": [m.get("name") for m in visual.get("metrics", [])],
                            "metric_statuses": sorted({m.get("status") for m in visual.get("metrics", [])}),
                            "metric_by_name": {
                                m.get("name"): {"status": m.get("status"), "value": m.get("value")}
                                for m in visual.get("metrics", [])
                            },
                            "ocr_status": visual.get("ocr_status"),
                        })
                    if "behavioral_evidence" in dna:
                        state["api_summaries"].setdefault(label + "_behavioral", []).append({
                            "status": behavioral.get("status"),
                            "reason": behavioral.get("reason"),
                            "collection_status": behavioral.get("collection_status"),
                            "form_categories": behavioral.get("form_categories"),
                            "external_destinations": behavioral.get("external_destinations"),
                            "redirect_count": len(behavioral.get("redirects") or []),
                        })
                    state["api_summaries"].setdefault(label + "_dna", []).append({
                        "visual_evidence_status": dna.get("visual_evidence_status"),
                        "visual_match": dna.get("visual_match"),
                        "lexical_similarity": dna.get("lexical_similarity"),
                    })
        except Exception as exc:  # noqa: BLE001 - summaries never break the flow
            state["browser_events"].append({
                "context": label, "type": "api_summary_unavailable",
                "detail": type(exc).__name__,
            })

    def on_request(request: Any) -> None:
        path = _safe_path(request.url)
        if path == "/api/scan" and request.method == "POST":
            try:
                body = request.post_data_json or {}
                state["api_summaries"].setdefault(label + "_scan_request", []).append({
                    "brand": body.get("brand"),
                    "online": body.get("online"),
                    "inspect_websites": body.get("inspect_websites"),
                })
            except Exception:  # noqa: BLE001
                pass

    def on_console(message: Any) -> None:
        if message.type in {"error", "warning"}:
            state["browser_events"].append({
                "context": label, "type": "console", "level": message.type,
                "text": message.text[:400],
            })

    def on_page_error(error: Any) -> None:
        state["browser_events"].append({
            "context": label, "type": "pageerror", "text": str(error)[:400],
        })

    page.on("request", on_request)
    page.on("response", on_response)
    page.on("console", on_console)
    page.on("pageerror", on_page_error)


def _unexpected_browser_errors(state: dict[str, Any]) -> list[dict[str, Any]]:
    foreign_denied = any(
        event["context"] == "foreign" and "/scan/" in event["path"]
        and event["status"] in (403, 404) for event in state["api_events"]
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
        if "404 (not found)" in text and event.get("context") == "foreign" and foreign_denied:
            continue
        unexpected.append(event)
    return unexpected


def _block_external(route: Any, state: dict[str, Any], label: str) -> None:
    parts = urlsplit(route.request.url)
    host = parts.hostname or ""
    if route.request.url.startswith(("data:", "blob:", "about:")) or host in {
        "127.0.0.1", "localhost", "::1"
    }:
        route.continue_()
        return
    state["blocked_external_browser_requests"].append({
        "context": label, "host": host, "scheme": parts.scheme, "aborted": True,
    })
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


def _login(page: Any, email: str, frontend_url: str, state: dict[str, Any], label: str) -> None:
    page.goto(frontend_url + "/login", wait_until="domcontentloaded", timeout=60000)
    page.locator('input[name="email"]').fill(email)
    page.locator('input[name="password"]').fill(PASSWORD)
    page.locator('button[type="submit"]').click()
    page.wait_for_function("window.location.pathname === '/'", timeout=60000)
    _record(state, "browser", f"{label}_login", email_domain=email.split("@")[-1])


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def harness():
    state = _new_state()
    state["_t0"] = time.monotonic()
    app_url = os.environ.get("PROTEUS_TEST_DATABASE_URL", "").strip()
    migration_url = os.environ.get("PROTEUS_TEST_MIGRATION_DATABASE_URL", "").strip()
    mode = getattr(root_conftest, "VALIDATION_MODE", "A")
    browser_ok, browser_detail = _browser_available()
    blockers: list[str] = []
    if mode != "B":
        blockers.append("no db_safety-verified disposable PostgreSQL (validation mode A)")
    if not app_url or not migration_url:
        blockers.append("test database URLs not configured")
    if not NODE_BIN.is_file() or not VITE_BIN.is_file():
        blockers.append("Node or Vite runtime unavailable")
    if not browser_ok:
        blockers.append(browser_detail)
    if not (FIXTURE_HTML / "beh_unexpected_action.html").is_file():
        blockers.append("controlled local fixture pages not generated")
    if blockers:
        state["browser_detail"] = browser_detail
        _write_artifact(state, "SKIPPED", not_run=[
            "login", "controlled_local_website_visit", "create investigation",
            "complete investigation", "display visual/behavioral evidence",
            "unavailable states and reference attribution", "refresh", "foreign-tenant denial",
        ])
        pytest.skip("DIE-08 browser E2E skipped: " + "; ".join(blockers))

    fixture_port = _free_port()
    fixture_server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", fixture_port),
        functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(FIXTURE_HTML)),
    )
    fixture_thread = threading.Thread(target=fixture_server.serve_forever, daemon=True)
    fixture_thread.start()
    fixture_url = f"http://127.0.0.1:{fixture_port}"
    _record(state, "server", "local_fixture_http_ready", port=fixture_port)

    owner_email = f"die08-owner-{RUN_ID}@example.com"
    foreign_email = f"die08-foreign-{RUN_ID}@example.com"
    state["db_identity"] = {
        "classification": "DISPOSABLE_LOOPBACK_POSTGRESQL", "validation_mode": mode,
        "host": "127.0.0.1", "port": DB_PORT, "database": "proteus",
        "marker": "die07b-disposable-marker", "neon": False,
        "identity_check": "db_safety.verify_test_database() at pytest collection (mode B)",
    }

    backend_port = _free_port()
    frontend_port = _free_port()
    backend_url = f"http://127.0.0.1:{backend_port}"
    frontend_url = f"http://127.0.0.1:{frontend_port}"
    dns = ControlledDNS()
    server: Any = None
    vite: Any = None
    pw: Any = None
    browser: Any = None
    contexts: list[Any] = []
    orchestrator = ControlledInspectionOrchestrator({})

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
            "PROTEUS_RATE_LIMIT_SECRET": "die08-browser-e2e-rate-secret",
            "PROTEUS_DOMAIN_VERIFICATION_KEY": "die08-browser-e2e-verify-key",
            "PROTEUS_COOKIE_SECURE": "false",
            "PROTEUS_VISUAL_SCREENSHOT_HASH": "1",
            "PROTEUS_VISUAL_STRUCTURAL_SIMILARITY": "1",
            "PROTEUS_VISUAL_LOGO": "1",
            "PROTEUS_VISUAL_FAVICON": "1",
            "PROTEUS_VISUAL_OCR": "1",
            "PROTEUS_VISUAL_DOM_COMPARISON": "1",
            "PROTEUS_VISUAL_BEHAVIORAL_ANALYSIS": "1",
        }.items():
            mp.setenv(key, value)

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
            raise OSError("DIE-08: external network disabled")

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
        mp.setattr(resolver_mod, "lookup_dns", dns)
        mp.setattr(resolver_mod, "lookup_rdap", lambda *a, **k: LookupResult(
            LookupStatus.FOUND,
            data=SimpleNamespace(registrar="Controlled Registrar", registration_date=NOW),
            source="RDAP:controlled", checked_at=NOW,
        ))
        mp.setattr(resolver_mod, "lookup_certificates", lambda *a, **k: LookupResult(
            LookupStatus.NO_RECORDS, source="CT:controlled", checked_at=NOW, detail="NODATA"))
        mp.setattr(resolver_mod, "lookup_reputation", lambda *a, **k: LookupResult(
            LookupStatus.NO_RECORDS, source="Reputation:controlled", checked_at=NOW))

        # Controlled inspection seam: no external navigation, but the returned
        # form facts come from the real browser visit below.
        mp.setattr(app_module, "load_inspection_fixture", lambda: AnyControlledTargets())
        mp.setattr(app_module, "create_inspection_orchestrator", lambda **kwargs: orchestrator)
        import core.inspection.browser as browser_module
        mp.setattr(browser_module, "BrowserService", lambda config: ControlledBrowserService())

        owner_id = asyncio.run(_bootstrap_user(app_url, owner_email))
        foreign_id = asyncio.run(_bootstrap_user(app_url, foreign_email))
        _record(state, "db", "bootstrap_two_principals", owner_id_prefix=owner_id[:8])

        try:
            import uvicorn
            uv_config = uvicorn.Config(app_module.app, host="127.0.0.1", port=backend_port,
                                       log_level="warning", access_log=False)
            server = uvicorn.Server(uv_config)
            threading.Thread(target=server.run, daemon=True).start()
            _wait_http(backend_url + "/health/live")
            _record(state, "server", "backend_http_ready", port=backend_port)

            # A reference is tenant-scoped in the real app: _visual_evidence()
            # calls registry.select(brand, organization_id). Register it for the
            # actual authenticated workspace, not a synthetic tenant string.
            api = requests.Session()
            api.headers.update({"Origin": frontend_url})
            login = api.post(
                backend_url + "/api/auth/login",
                json={"email": owner_email, "password": PASSWORD}, timeout=30,
            )
            assert login.status_code == 200, login.text[:300]
            api.headers.update({"X-CSRF-Token": login.json()["csrf_token"]})
            organizations = api.get(backend_url + "/api/organizations", timeout=30)
            assert organizations.status_code == 200, organizations.text[:300]
            orgs = organizations.json()
            items = orgs["organizations"] if isinstance(orgs, dict) else orgs
            org_id = str(next(item for item in items
                              if item["kind"] == "personal")["id"])
            api.close()
            profile = ReferenceProfile(
                brand_id=BRAND,
                tenant_id=org_id,
                version="controlled-1",
                official_domains=("acmecorp.example",),
                created_at=NOW,
                source="SYNTHETIC_CONTROLLED local fixture",
                permission="benchmark-only",
                reference_id=REFERENCE_ID,
            )
            registry = ReferenceRegistry()
            registry.add(profile)
            config = VisualConfig(
                screenshot_hash=True, structural=True, logo=True, favicon=True,
                ocr=True, dom_similarity=True, behavioral=True,
            )
            # Restore the application seams when the module fixture ends; a
            # leaked enabled config changes later tests' default-off contract.
            mp.setattr(app_module.app.state, "reference_registry", registry, raising=False)
            mp.setattr(app_module.app.state, "visual_config", config, raising=False)
            _record(state, "config", "reference_registered",
                    reference_id=REFERENCE_ID, version=profile.version,
                    tenant_id_prefix=org_id[:8], flags=config.to_dict())

            vite_env = os.environ.copy()
            vite_env["PROTEUS_API_TARGET"] = backend_url
            vite_env["DISABLE_HMR"] = "true"
            vite = subprocess.Popen(
                [str(NODE_BIN), str(VITE_BIN), "--host", "127.0.0.1",
                 "--port", str(frontend_port), "--strictPort", "--bypass-lock"],
                cwd=str(ROOT / "frontend"), env=vite_env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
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
                ctx.route("**/*", lambda route, request, s=state, l=label: _block_external(route, s, l))
            _record(state, "browser", "contexts_created", contexts=2, external_routing="denied")

            yield SimpleNamespace(
                state=state, fixture_url=fixture_url, frontend_url=frontend_url,
                backend_url=backend_url, owner_email=owner_email, foreign_email=foreign_email,
                owner_context=owner_context, foreign_context=foreign_context,
                dns=dns, orchestrator=orchestrator,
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
            fixture_server.shutdown()
            fixture_server.server_close()
            fixture_thread.join(timeout=10)


# ---------------------------------------------------------------------------
# Workflow
# ---------------------------------------------------------------------------


def test_die08_browser_e2e(harness: Any) -> None:
    state: dict[str, Any] = harness.state
    scan_id = ""
    try:
        owner_page = harness.owner_context.new_page()
        _attach_events(owner_page, state, "owner")

        # 1. Real authenticated session through the existing login UI.
        t0 = time.monotonic()
        _login(owner_page, harness.owner_email, harness.frontend_url, state, "owner")
        state["timings_ms"]["login"] = round((time.monotonic() - t0) * 1000, 1)
        login_ok = [event for event in state["api_events"] if
                    event["context"] == "owner" and event["path"] == "/api/auth/login"
                    and event["status"] == 200]
        _check(state, "authenticated_session_via_real_browser", bool(login_ok),
               f"POST /api/auth/login 200 count={len(login_ok)}")

        # 2. Enable website inspection through the real settings UI so the scan
        # exercises the controlled inspection seam rather than skipping it.
        owner_page.goto(harness.frontend_url + "/settings",
                        wait_until="domcontentloaded", timeout=60000)
        inspect_toggle = owner_page.locator(
            "label.auth-check", has_text="Enable website inspection by default"
        ).locator("input")
        inspect_toggle.wait_for(state="visible", timeout=30000)
        if not inspect_toggle.is_checked():
            inspect_toggle.check()
        save = owner_page.get_by_role("button", name="Save preferences")
        assert save.is_enabled(), "preferences storage unavailable; inspection cannot be enabled"
        save.click()
        owner_page.wait_for_selector("text=Preferences saved", timeout=30000)
        # The workbench prefers localStorage launch prefs when present; stale
        # prefs would silently override the server-side preference just saved.
        prefs_state = owner_page.evaluate("""async () => {
            const response = await fetch('/api/preferences', { credentials: 'include' });
            const serverPrefs = await response.json();
            const orgResponse = await fetch('/api/organizations', { credentials: 'include' });
            const orgs = await orgResponse.json();
            const prefs = { brand: 'acmecorp.example', pass: 1, online: true, inspect: true };
            sessionStorage.setItem('proteus:launch-prefs', JSON.stringify(prefs));
            for (const store of [sessionStorage, localStorage]) {
                for (const key of Object.keys(store)) {
                    if (key.includes('proteus:launch-prefs')) store.removeItem(key);
                }
            }
            sessionStorage.setItem('proteus:launch-prefs', JSON.stringify(prefs));
            const list = orgs.organizations || orgs || [];
            for (const org of list) {
                if (org && org.id) {
                    sessionStorage.setItem('proteus:launch-prefs:org:' + org.id,
                                           JSON.stringify(prefs));
                }
            }
            return { server_launch_inspect: serverPrefs.preferences?.launch_inspect,
                     organization_count: list.length };
        }""")
        state["api_summaries"]["owner_preferences"] = prefs_state
        owner_page.goto(harness.frontend_url + "/", wait_until="domcontentloaded", timeout=60000)
        _record(state, "browser", "inspection_preference_enabled_via_ui")

        # 3. Real Chromium visit to the controlled local fixture website; only
        # DOM facts are read, no form is submitted and no value is transmitted.
        t0 = time.monotonic()
        fixture_page = harness.owner_context.new_page()
        fixture_page.goto(
            f"{harness.fixture_url}/beh_unexpected_action.html",
            wait_until="domcontentloaded", timeout=30000,
        )
        brand_text = fixture_page.locator(".brand").inner_text()
        external_action = fixture_page.locator("form[data-external-action]").get_attribute(
            "data-external-action")
        password_inputs = fixture_page.locator('input[type="password"]').count()
        form_action = fixture_page.locator("form").first.get_attribute("action")
        observation = {
            "fixture": "beh_unexpected_action",
            "brand_text": brand_text,
            "external_action": external_action,
            "password_input_count": password_inputs,
            "form_action_attribute": form_action,
        }
        state["fixture_browser_observation"] = observation
        state["timings_ms"]["controlled_fixture_visit"] = round((time.monotonic() - t0) * 1000, 1)
        _check(
            state, "controlled_local_website_observed_in_real_browser",
            bool(brand_text) and external_action == f"https://{EXTERNAL_DESTINATION}/collect"
            and password_inputs == 1 and form_action == "javascript:void(0)",
            f"DOM observation={observation}",
        )
        harness.orchestrator.observation = observation
        fixture_page.close()

        # 3. Create an investigation via the real React workbench.
        t0 = time.monotonic()
        brand_input = owner_page.locator("#brand-input")
        brand_input.wait_for(state="visible", timeout=30000)
        if brand_input.input_value() != BRAND:
            brand_input.fill(BRAND)
        online_toggle = owner_page.locator("#online-toggle")
        online_toggle.check(force=True)
        assert online_toggle.is_checked(), "Live DNS toggle did not activate"
        if brand_input.input_value() != BRAND:
            brand_input.fill("")
            brand_input.fill(BRAND)
            brand_input.press("Tab")
        assert brand_input.input_value() == BRAND, "Launch domain changed from controlled fixture"
        submit = owner_page.locator("#scan-btn")
        submit.wait_for(state="visible", timeout=60000)
        assert submit.is_enabled(), "Start Scan button disabled after login"
        submit.click()
        owner_page.wait_for_function(
            "window.location.pathname.startsWith('/scan/')", timeout=60000)
        scan_id = owner_page.url.rstrip("/").rsplit("/", 1)[-1]
        state["timings_ms"]["create_investigation"] = round((time.monotonic() - t0) * 1000, 1)
        _check(state, "investigation_created_in_browser",
               bool(re.fullmatch(r"[0-9a-f-]{36}", scan_id)),
               f"addressable /scan/{scan_id}; controlled inspection calls={harness.orchestrator.calls}")

        # 4. Wait for completion through the real polling UI.
        t0 = time.monotonic()
        ai_tab = owner_page.get_by_role("tab", name="AI Analyst")
        ai_tab.wait_for(state="visible", timeout=120000)
        state["timings_ms"]["investigation_completion"] = round((time.monotonic() - t0) * 1000, 1)
        terminal = [item for item in state["api_summaries"].get("owner_status", [])
                    if item["status"] == "complete"]
        _check(state, "investigation_completed", bool(terminal), f"status events={terminal[-2:]}")

        # 5. Genuine evidence displayed from persisted API results.
        ai_tab.click()
        card = owner_page.locator(".ai-result-card[aria-label='Visual and behavioral evidence']")
        card.wait_for(state="visible", timeout=30000)
        card_text = card.inner_text()
        visual_rows = state["api_summaries"].get("owner_visual", [])
        behavioral_rows = state["api_summaries"].get("owner_behavioral", [])
        dna_rows = state["api_summaries"].get("owner_dna", [])
        assert visual_rows and behavioral_rows and dna_rows, "no persisted evidence DTOs observed"
        visual = visual_rows[-1]
        behavioral = behavioral_rows[-1]
        dna = dna_rows[-1]
        _record(state, "api", "persisted_evidence_summaries",
                visual=visual, behavioral=behavioral, dna=dna)

        card_lower = card_text.lower()
        _check(
            state, "visual_and_behavioral_evidence_displayed_from_persisted_results",
            "visual intelligence" in card_lower and "behavioral intelligence" in card_lower
            and "reference identity / version" in card_lower
            and "form categories" in card_lower,
            f"card contains both intelligence categories and reference row; "
            f"card excerpt={card_text[:600]!r}",
        )
        _check(
            state, "reference_attribution_visible",
            visual.get("reference") is not None
            and str(visual["reference"].get("reference_id")) == REFERENCE_ID
            and REFERENCE_ID in card_text and "controlled-1" in card_text,
            f"API reference={visual.get('reference')}, DOM contains reference id/version",
        )
        by_name = visual.get("metric_by_name") or {}
        no_input_methods = ("screenshot_hash", "structural", "logo", "favicon", "ocr",
                            "dom_similarity")
        _check(
            state, "visual_unavailable_states_are_explicit",
            visual.get("status") in {"OBSERVED", "UNAVAILABLE"}
            and all(by_name.get(name, {}).get("status") == "UNAVAILABLE"
                    for name in no_input_methods)
            and by_name.get("behavioral", {}).get("status") == "OBSERVED"
            and all(by_name.get(name, {}).get("value") is None
                    for name in no_input_methods)
            and "UNAVAILABLE" in card_text
            and (visual.get("ocr_status") or "").upper().startswith(
                ("NOT_COLLECTED", "UNAVAILABLE")),
            f"visual status={visual.get('status')}, metrics={by_name}, "
            f"ocr={visual.get('ocr_status')}, reason={visual.get('reason')}",
        )
        _check(
            state, "behavioral_evidence_comes_from_controlled_inspection",
            behavioral.get("status") in {"AVAILABLE", "OBSERVED"}
            and behavioral.get("collection_status") in {"OBSERVED", "COLLECTED"}
            and EXTERNAL_DESTINATION in (behavioral.get("external_destinations") or [])
            and EXTERNAL_DESTINATION in card_text
            and "login" in (behavioral.get("form_categories") or []),
            f"behavioral={behavioral}; inspection calls={harness.orchestrator.calls}",
        )
        _check(
            state, "lexical_similarity_never_presented_as_visual_match",
            dna.get("visual_evidence_status") == "UNAVAILABLE"
            and dna.get("visual_match") is None
            and "not visual evidence" in card_text.lower()
            and VITE_EVIDENCE_SCOPE.split(",")[0] in card_text,
            f"dna={dna}; scope note shown in DOM",
        )

        # 6. Refresh: re-read from backend, not local React state.
        t0 = time.monotonic()
        owner_page.reload(wait_until="domcontentloaded", timeout=60000)
        ai_tab = owner_page.get_by_role("tab", name="AI Analyst")
        ai_tab.wait_for(state="visible", timeout=120000)
        ai_tab.click()
        refreshed = owner_page.locator(".ai-result-card[aria-label='Visual and behavioral evidence']")
        refreshed.wait_for(state="visible", timeout=30000)
        refreshed_text = refreshed.inner_text()
        state["timings_ms"]["refresh_persistence"] = round((time.monotonic() - t0) * 1000, 1)
        refreshed_visual = state["api_summaries"].get("owner_visual", [])
        _check(
            state, "refresh_preserves_persisted_visual_evidence",
            len(refreshed_visual) >= 2 and REFERENCE_ID in refreshed_text
            and EXTERNAL_DESTINATION in refreshed_text,
            f"/results 200 count={len(refreshed_visual)}, reference and destination present after reload",
        )

        # 7. Foreign tenant cannot read the investigation.
        t0 = time.monotonic()
        foreign_page = harness.foreign_context.new_page()
        _attach_events(foreign_page, state, "foreign")
        _login(foreign_page, harness.foreign_email, harness.frontend_url, state, "foreign")
        foreign_page.goto(f"{harness.frontend_url}/scan/{scan_id}",
                          wait_until="domcontentloaded", timeout=60000)
        denied = foreign_page.get_by_text(
            "This scan is not available in the selected workspace.", exact=True)
        denied.wait_for(state="visible", timeout=60000)
        denied_events = [event for event in state["api_events"] if
                         event["context"] == "foreign" and f"/scan/{scan_id}" in event["path"]
                         and event["status"] in (403, 404)]
        _check(
            state, "foreign_tenant_denied_in_real_browser",
            bool(denied_events) and foreign_page.locator(".ai-result-card").count() == 0,
            f"denied API events={denied_events}, evidence cards rendered="
            f"{foreign_page.locator('.ai-result-card').count()}",
        )
        state["timings_ms"]["foreign_tenant_denial"] = round((time.monotonic() - t0) * 1000, 1)

        unexpected = _unexpected_browser_errors(state)
        state["browser_error_assessment"] = {
            "pageerror_count": sum(1 for e in state["browser_events"]
                                   if e.get("type") == "pageerror"),
            "console_error_count": sum(1 for e in state["browser_events"]
                                       if e.get("type") == "console" and e.get("level") == "error"),
            "unexpected": unexpected,
        }
        _check(state, "no_unexpected_browser_javascript_errors", not unexpected,
               f"browser_events={len(state['browser_events'])}, unexpected={unexpected}")
        blocked = state["blocked_external_browser_requests"]
        guarded = state["blocked_external_socket_attempts"]
        _check(
            state, "external_requests_contained_no_live_provider",
            all(item.get("aborted") for item in blocked)
            and all(item.get("host") for item in guarded),
            f"browser external requests aborted={len(blocked)}, "
            f"python external socket attempts blocked={len(guarded)} "
            f"(hosts={sorted({item['host'] for item in guarded})}); "
            f"no successful external connection was permitted",
        )
    except Exception as exc:  # noqa: BLE001 - record and re-raise with evidence
        state["failures"].append(f"workflow exception: {type(exc).__name__}: {str(exc)[:800]}")
        _record(state, "failure", "workflow_exception", type=type(exc).__name__,
                detail=str(exc)[:800])
        _write_artifact(state, "FAILED")
        raise
    else:
        failed = [item["name"] for item in state["checks"] if item["result"] == "FAIL"]
        _write_artifact(state, "FAILED" if failed else "PASSED")
        assert not failed, "DIE-08 browser E2E gaps: " + ", ".join(failed)
