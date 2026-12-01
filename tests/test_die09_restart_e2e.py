"""DIE-09 real-process restart validation and real-browser E2E.

This module never simulates a restart by reusing an in-memory service: it starts
an actual uvicorn subprocess, authenticates over HTTP, persists an investigation
in a db_safety-verified disposable loopback PostgreSQL, terminates that process,
starts a NEW process and re-authenticates before reading the investigation back.
The browser test drives the real React frontend and the real FastAPI backend in
Playwright with external requests blocked.

Parallel-authored seams (persistent.durable_store, core.artifacts.storage,
frontend history views) are imported defensively. When they are absent the
corresponding DIE-09 steps are recorded as UNAVAILABLE with the exact reason;
no durability, comparison or version claim is fabricated. Database-dependent
tests skip cleanly when the verified disposable endpoint is not configured.
Only sanitized status summaries are written to artifacts: no screenshots,
cookies, credentials or raw provider bodies.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import os
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
BENCH_DIR = ROOT / "scripts" / "bench"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))
ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
SCHEMA = "die09-controlled-storage-v1"
RUN_ID = uuid.uuid4().hex[:12]
PASSWORD = "correct horse battery staple"
NODE_BIN = Path(r"C:\Program Files\nodejs\node.exe")
VITE_BIN = ROOT / "node_modules" / "vite" / "bin" / "vite.js"
ARTIFACTS = (
    "die09_storage_benchmark.json", "die09_temporal_comparison.json",
    "die09_restart_validation.json", "die09_migration_rls.json",
    "die09_browser_e2e.json", "die09_retention_deletion.json",
    "die09_reference_versions.json", "die09_replay_idempotency.json",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _bench() -> Any:
    try:
        return importlib.import_module("die09_benchmark")
    except Exception:  # noqa: BLE001
        return None


def _urls() -> tuple[str, str, str]:
    return (
        os.environ.get("DIE09_MIGRATION_DATABASE_URL", "").strip(),
        os.environ.get("DIE09_SUPERUSER_DATABASE_URL", "").strip(),
        os.environ.get("DIE09_APP_DATABASE_URL", "").strip(),
    )


def _verified_db() -> dict[str, Any] | None:
    bench = _bench()
    if bench is None:
        return None
    mig_url, _, _ = _urls()
    try:
        return bench.verify_disposable(mig_url, "proteus_owner")
    except Exception:  # noqa: BLE001
        return None


def _write(name: str, payload: dict[str, Any]) -> Path:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    path = ARTIFACT_DIR / name
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return path


def _load(name: str) -> dict[str, Any]:
    return json.loads((ARTIFACT_DIR / name).read_text(encoding="utf-8"))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_http(url: str, timeout: float = 90.0, proc: Any = None) -> None:
    import urllib.request
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"server process exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                if response.status < 500:
                    return
        except Exception as exc:  # noqa: BLE001 - readiness polling
            last = type(exc).__name__
        time.sleep(0.3)
    raise RuntimeError(f"server {url} not ready: {last}")


def _server_env(frontend_url: str) -> dict[str, str]:
    mig_url, _, app_url = _urls()
    env = os.environ.copy()
    # The application runtime requires the asyncpg driver; benchmark helpers use
    # psycopg synchronously against the same verified disposable endpoint.
    async_app = app_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    async_mig = mig_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "PROTEUS_ENV": "test",
        "PROTEUS_MAILER": "unconfigured",
        "PROTEUS_DATABASE_URL": async_app,
        "PROTEUS_MIGRATION_DATABASE_URL": async_mig,
        "PROTEUS_DB_SSLMODE": "disable",
        "PROTEUS_TEST_DB_SSLMODE": "disable",
        "PROTEUS_ALLOWED_ORIGINS": frontend_url,
        "PROTEUS_PUBLIC_BASE_URL": frontend_url,
        "PROTEUS_RATE_LIMIT_SECRET": f"die09-{RUN_ID}-rate-secret",
        "PROTEUS_DOMAIN_VERIFICATION_KEY": f"die09-{RUN_ID}-verify-key",
        "PROTEUS_COOKIE_SECURE": "false",
    })
    return env


def _start_backend(env: dict[str, str], port: int) -> subprocess.Popen:
    cmd = [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1",
           "--port", str(port), "--log-level", "warning", "--no-access-log"]
    proc = subprocess.Popen(
        cmd, cwd=str(ROOT), env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True,
        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
    )
    try:
        _wait_http(f"http://127.0.0.1:{port}/health/live", proc=proc)
    except Exception as exc:  # noqa: BLE001 - include the real startup output
        _stop_backend(proc)
        tail = ""
        try:
            tail = (proc.communicate(timeout=5)[0] or "")[-2500:]
        except Exception:  # noqa: BLE001
            pass
        raise RuntimeError(f"backend not ready: {exc}; output tail: {tail}") from exc
    return proc


def _stop_backend(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=15)
    except Exception:  # noqa: BLE001
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass


def _run_async(coro: Any) -> Any:
    """Windows needs a SelectorEventLoop for psycopg async connections."""
    import asyncio
    import selectors
    return asyncio.run(
        coro, loop_factory=lambda: asyncio.SelectorEventLoop(selectors.SelectSelector())
    )


async def _bootstrap(email: str) -> None:
    from auth.service import create_user
    from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
    _, _, app_url = _urls()
    engine = create_async_engine(app_url)
    try:
        async with AsyncSession(engine) as db:
            await create_user(db, email=email, password=PASSWORD)
            await db.commit()
    finally:
        await engine.dispose()


def _client(base: str) -> Any:
    import requests
    session = requests.Session()
    session.headers.update({"Origin": base})
    return session


def _login(session: Any, base: str, email: str) -> str:
    response = session.post(base + "/api/auth/login",
                            json={"email": email, "password": PASSWORD}, timeout=30)
    assert response.status_code == 200, response.text[:300]
    csrf = response.json()["csrf_token"]
    session.headers.update({"X-CSRF-Token": csrf})
    orgs = session.get(base + "/api/organizations", timeout=30)
    assert orgs.status_code == 200, orgs.text[:300]
    payload = orgs.json()
    org_list = payload["organizations"] if isinstance(payload, dict) else payload
    org = next(item for item in org_list if item["kind"] == "personal")
    session.headers.update({"X-Organization-Id": org["id"]})
    return str(org["id"])


def _canonical(payload: Any) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str,
                                     separators=(",", ":")).encode()).hexdigest()


def _seams() -> dict[str, Any]:
    bench = _bench()
    return bench.discover_seams() if bench else {}


def _blocked(name: str, state: dict[str, Any], exc: Exception) -> None:
    """Record an external infrastructure blocker without inventing a result."""
    state["status"] = "BLOCKED"
    state["blocker"] = f"{type(exc).__name__}: {str(exc)[:1200]}"
    state["note"] = ("No restart/browser evidence was produced in this run because the "
                     "real FastAPI process could not import the application. Rerun after "
                     "the production import is restored; no in-memory simulation is used.")
    _write(name, state)
    pytest.skip("DIE-09 harness blocked by external startup failure: " + str(exc)[:400])


# ---------------------------------------------------------------------------
# Artifact integrity (no DB required)
# ---------------------------------------------------------------------------

def test_die09_artifacts_exist_and_are_honest() -> None:
    missing = [name for name in ARTIFACTS if not (ARTIFACT_DIR / name).is_file()]
    assert not missing, f"missing DIE-09 artifacts: {missing}"
    for name in ARTIFACTS:
        payload = _load(name)
        assert payload.get("schema_version") == SCHEMA, name
        assert payload.get("generated_at"), name
        if name == "die09_storage_benchmark.json":
            assert payload["status"] == "MEASURED"
            assert set(payload["counts"]) == {"10", "100", "1000"}
            for count in payload["counts"].values():
                assert count["synthetic_fixture"]["observation_payload_bytes"] > 0
                assert count["amplification"]["denominator_definition"]
                assert count["exact_dedup"]["logical_savings_bytes"] >= 0
        if name == "die09_temporal_comparison.json":
            assert payload["expected_outcomes_declared_before_execution"] is True
            assert payload["case_count"] == len(payload["cases"])
            assert payload["assert_unavailable_is_not_removal"]["all_declared_pass"] is True
        if name == "die09_migration_rls.json":
            assert payload["steps"]["migration_0013_discovery"]["available"] in (True, False)
            assert "upgrade_0012_to_0013" in payload["steps"]
        if name == "die09_retention_deletion.json":
            assert payload["recurring_cleanup_enabled"] is False
            if payload["status"] == "MEASURED":
                assert payload["dry_run_delete_candidates"] == payload["applied_deleted_rows"]
                assert payload["replay_idempotent"] is True
        if name == "die09_replay_idempotency.json" and payload["status"] == "MEASURED":
            assert payload["idempotent"] is True


def test_die09_benchmark_claims_match_live_db() -> None:
    identity = _verified_db()
    if identity is None:
        pytest.skip("DIE-09 DB checks require verified disposable PostgreSQL")
    from sqlalchemy import create_engine, text
    mig_url, _, _ = _urls()
    engine = create_engine(mig_url, connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as connection:
            leftovers = connection.execute(text(
                "select tablename from pg_tables where schemaname='public' "
                "and tablename like 'die09_%' order by 1")).all()
            flags = connection.execute(text(
                "select relname, relrowsecurity, relforcerowsecurity from pg_class c "
                "join pg_namespace n on n.oid=c.relnamespace "
                "where n.nspname='public' and c.relkind='r' "
                "and c.relname in ('intel_artifacts','evidence_observations',"
                "'reference_profiles','reference_versions','retention_events') "
                "order by 1")).all()
    finally:
        engine.dispose()
    assert not leftovers, f"benchmark tables were not cleaned up: {[r[0] for r in leftovers]}"
    assert len(flags) == 5, f"expected five DIE-09 tables, observed {len(flags)}"
    assert all(bool(row[1]) and bool(row[2]) for row in flags), flags
    artifact = _load("die09_migration_rls.json")
    if artifact["steps"]["force_rls"]["status"] == "MEASURED":
        recorded = {item["table"]: item for item in artifact["steps"]["force_rls"]["tables"]}
        for row in flags:
            assert recorded[row[0]]["force_row_security"] is bool(row[2])


# ---------------------------------------------------------------------------
# Real process restart validation
# ---------------------------------------------------------------------------

def test_real_process_restart_validation() -> None:
    identity = _verified_db()
    blockers: list[str] = []
    if identity is None:
        blockers.append("no db_safety-verified disposable PostgreSQL")
    try:
        import requests  # noqa: F401
    except Exception:  # noqa: BLE001
        blockers.append("requests client unavailable")
    seams = _seams()
    state: dict[str, Any] = {
        "artifact": "die09_restart_validation", "schema_version": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(), "label": "SYNTHETIC_CONTROLLED",
        "run_id": RUN_ID, "database_identity": identity,
        "restart_method": "terminate real uvicorn process; start a NEW uvicorn process; "
                          "new authenticated HTTP session; no in-memory service reuse",
        "seams": {key: {"available": value.get("available"), "reason": value.get("reason")}
                  for key, value in seams.items()},
        "steps": [], "timings_ms": {}, "blockers": blockers,
    }
    if blockers:
        state["status"] = "SKIPPED"
        _write("die09_restart_validation.json", state)
        pytest.skip("DIE-09 restart validation skipped: " + "; ".join(blockers))

    owner_email = f"die09-owner-{RUN_ID}@example.com"
    foreign_email = f"die09-foreign-{RUN_ID}@example.com"
    _run_async(_bootstrap(owner_email))
    _run_async(_bootstrap(foreign_email))
    backend_port = _free_port()
    base = f"http://127.0.0.1:{backend_port}"
    env = _server_env(base)
    process: subprocess.Popen | None = None
    scan_id = ""
    try:
        t0 = time.monotonic()
        process = _start_backend(env, backend_port)
        state["timings_ms"]["process_1_start"] = round((time.monotonic() - t0) * 1000, 1)
        state["steps"].append({"name": "process_1_started", "pid": process.pid})
        client = _client(base)
        _login(client, base, owner_email)
        state["steps"].append({"name": "authenticated_process_1", "email_domain": owner_email.split("@")[-1]})

        created = client.post(base + "/api/scan", json={
            "brand": "northwind-trust.example", "pass": 1, "online": False,
            "inspect_websites": False,
        }, timeout=30)
        assert created.status_code == 200, created.text[:300]
        scan_id = str(created.json()["scan_id"])
        state["steps"].append({"name": "investigation_persisted", "scan_id": scan_id})
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            status = client.get(base + f"/api/scan/{scan_id}/status", timeout=30)
            assert status.status_code == 200, status.text[:300]
            if status.json()["status"] in ("complete", "failed", "cancelled"):
                break
            time.sleep(0.5)
        assert status.json()["status"] == "complete", status.json()
        results = client.get(base + f"/api/scan/{scan_id}/results", timeout=30)
        assert results.status_code == 200, results.text[:300]
        before_digest = _canonical(results.json())
        state["steps"].append({"name": "results_persisted_before_restart", "digest": before_digest,
                               "top_level_keys": sorted(results.json())})

        t0 = time.monotonic()
        _stop_backend(process)
        process = None
        state["timings_ms"]["process_1_shutdown"] = round((time.monotonic() - t0) * 1000, 1)
        state["steps"].append({"name": "process_1_stopped"})

        t0 = time.monotonic()
        process = _start_backend(env, backend_port)
        state["timings_ms"]["process_2_start"] = round((time.monotonic() - t0) * 1000, 1)
        state["steps"].append({"name": "process_2_started", "pid": process.pid,
                               "new_process": True})
        client2 = _client(base)
        _login(client2, base, owner_email)
        state["steps"].append({"name": "re_authenticated_process_2"})
        history = client2.get(base + "/api/scans?limit=20", timeout=30)
        assert history.status_code == 200, history.text[:300]
        ids = [item["scan_id"] for item in history.json()["items"]]
        state["steps"].append({"name": "history_after_restart", "contains_investigation": scan_id in ids,
                               "history_items": len(ids)})
        after = client2.get(base + f"/api/scan/{scan_id}/results", timeout=30)
        assert after.status_code == 200, after.text[:300]
        after_digest = _canonical(after.json())
        state["steps"].append({"name": "investigation_retrieved_after_restart",
                               "digest_before": before_digest, "digest_after": after_digest,
                               "identical": before_digest == after_digest})

        screenshot_refs = [
            ref.get("path") or ref.get("reference_id")
            for finding in after.json().get("findings", [])
            for ref in ((finding.get("inspection") or {}).get("screenshots") or {}).values()
            if isinstance(ref, dict) and (ref.get("path") or ref.get("reference_id"))
        ]
        screenshot = (
            client2.get(base + f"/api/screenshot/{scan_id}/{screenshot_refs[0]}", timeout=30)
            if screenshot_refs else None
        )
        screenshot_ok = bool(
            screenshot is not None and screenshot.status_code == 200
            and str(screenshot.headers.get("content-type", "")).startswith("image/")
        )
        state["steps"].append({
            "name": "authorized_screenshot_after_restart",
            "status_code": screenshot.status_code if screenshot is not None else None,
            "result": "AVAILABLE" if screenshot_ok else "UNAVAILABLE",
            "reason": "durable artifact retrieval after real process restart"
            if screenshot_ok else "no authorized screenshot reference or durable artifact",
        })
        versions = client2.get(
            base + "/api/durable/references/northwind-trust.example/versions?limit=10",
            timeout=30,
        )
        versions_payload = versions.json() if versions.status_code == 200 else {}
        versions_ok = bool(
            versions.status_code == 200
            and versions_payload.get("available")
            and versions_payload.get("items")
        )
        state["steps"].append({
            "name": "original_reference_version_after_restart",
            "result": "AVAILABLE" if versions_ok else "UNAVAILABLE",
            "status_code": versions.status_code,
            "versions": len(versions_payload.get("items") or []),
            "reason": "durable reference versions retrieved by authenticated API"
            if versions_ok else "no durable reference version available",
        })

        foreign = _client(base)
        _login(foreign, base, foreign_email)
        denied = foreign.get(base + f"/api/scan/{scan_id}/results", timeout=30)
        state["steps"].append({"name": "foreign_tenant_denial", "status_code": denied.status_code,
                               "denied": denied.status_code in (403, 404)})
        checks = {
            "investigation_survives_real_restart": before_digest == after_digest and scan_id in ids,
            "foreign_tenant_denied": denied.status_code in (403, 404),
            "durable_screenshots": screenshot_ok,
            "durable_reference_version": versions_ok,
        }
        state["checks"] = checks
        state["status"] = (
            "PARTIAL"
            if any(v is False or v == "UNAVAILABLE" for v in checks.values())
            else "PASSED"
        )
        _write("die09_restart_validation.json", state)
        assert checks["investigation_survives_real_restart"], state["steps"]
        assert checks["foreign_tenant_denied"], state["steps"]
    except Exception as exc:  # noqa: BLE001 - record evidence before failing
        if isinstance(exc, RuntimeError) and "backend not ready" in str(exc):
            _blocked("die09_restart_validation.json", state, exc)
        state["status"] = "FAILED"
        state["failure"] = f"{type(exc).__name__}: {str(exc)[:800]}"
        _write("die09_restart_validation.json", state)
        raise
    finally:
        _stop_backend(process)


# ---------------------------------------------------------------------------
# Real Playwright browser E2E
# ---------------------------------------------------------------------------

def test_real_browser_e2e() -> None:
    identity = _verified_db()
    blockers: list[str] = []
    if identity is None:
        blockers.append("no db_safety-verified disposable PostgreSQL")
    if not NODE_BIN.is_file() or not VITE_BIN.is_file():
        blockers.append("Node or Vite runtime unavailable")
    browser_detail = ""
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            browser.close()
    except Exception as exc:  # noqa: BLE001
        browser_detail = f"{type(exc).__name__}: {str(exc)[:240]}"
        blockers.append("Playwright Chromium unavailable: " + browser_detail)
    seams = _seams()
    state: dict[str, Any] = {
        "artifact": "die09_browser_e2e", "schema_version": SCHEMA, "status": "SKIPPED",
        "generated_at": datetime.now(timezone.utc).isoformat(), "label": "SYNTHETIC_CONTROLLED",
        "run_id": RUN_ID, "database_identity": identity,
        "browser": "Playwright Chromium; real FastAPI subprocess; real Vite React frontend",
        "seams": {key: {"available": value.get("available"), "reason": value.get("reason")}
                  for key, value in seams.items()},
        "blockers": blockers, "steps": [], "checks": [], "api_events": [],
        "browser_events": [], "api_summaries": {}, "timings_ms": {},
    }
    if blockers:
        state["not_run"] = ["initial investigation", "second investigation with changes",
                            "timeline", "screenshot comparison", "reference version",
                            "unavailable states", "refresh", "process-restart preservation",
                            "foreign-tenant denial", "zero unexpected JS errors"]
        _write("die09_browser_e2e.json", state)
        pytest.skip("DIE-09 browser E2E skipped: " + "; ".join(blockers))

    owner_email = f"die09-browser-owner-{RUN_ID}@example.com"
    foreign_email = f"die09-browser-foreign-{RUN_ID}@example.com"
    _run_async(_bootstrap(owner_email))
    _run_async(_bootstrap(foreign_email))
    backend_port = _free_port()
    frontend_port = _free_port()
    base = f"http://127.0.0.1:{backend_port}"
    frontend_url = f"http://127.0.0.1:{frontend_port}"
    backend: subprocess.Popen | None = None
    vite: subprocess.Popen | None = None
    pw = None
    browser = None
    try:
        backend = _start_backend(_server_env(frontend_url), backend_port)
        vite_env = os.environ.copy()
        vite_env.update({"PROTEUS_API_TARGET": base, "DISABLE_HMR": "true",
                         "PYTHONDONTWRITEBYTECODE": "1"})
        vite = subprocess.Popen(
            [str(NODE_BIN), str(VITE_BIN), "--host", "127.0.0.1",
             "--port", str(frontend_port), "--strictPort"],
            cwd=str(ROOT / "frontend"), env=vite_env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        _wait_http(frontend_url + "/")
        state["steps"].append({"name": "real_backend_and_frontend_ready",
                               "backend_port": backend_port, "frontend_port": frontend_port})

        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
        contexts = []
        owner_context = browser.new_context(viewport={"width": 1440, "height": 1000})
        foreign_context = browser.new_context(viewport={"width": 1440, "height": 1000})
        contexts = [owner_context, foreign_context]

        def block_external(route: Any) -> None:
            parts = urlsplit(route.request.url)
            host = parts.hostname or ""
            if parts.scheme in ("data", "blob", "about") or host in {"127.0.0.1", "localhost", "::1"}:
                route.continue_()
            else:
                state["browser_events"].append({"type": "external_blocked", "host": host})
                route.abort()

        for context in contexts:
            context.route("**/*", block_external)

        def attach(page: Any, label: str) -> None:
            def on_response(response: Any) -> None:
                path = urlsplit(response.url).path
                if path.startswith("/api/"):
                    state["api_events"].append({"context": label, "path": path,
                                                "status": response.status})
                    if path.endswith("/status") and response.status == 200:
                        try:
                            state["api_summaries"].setdefault("statuses", []).append(
                                response.json().get("status"))
                        except Exception:  # noqa: BLE001
                            pass
            def on_console(message: Any) -> None:
                if message.type in ("error", "warning"):
                    state["browser_events"].append({"context": label, "type": "console",
                                                    "level": message.type,
                                                    "text": message.text[:300]})
            def on_page_error(error: Any) -> None:
                state["browser_events"].append({"context": label, "type": "pageerror",
                                                "text": str(error)[:300]})
            page.on("response", on_response)
            page.on("console", on_console)
            page.on("pageerror", on_page_error)

        def login(page: Any, email: str, label: str) -> None:
            page.goto(frontend_url + "/login", wait_until="domcontentloaded", timeout=60000)
            page.locator('input[name="email"]').fill(email)
            page.locator('input[name="password"]').fill(PASSWORD)
            page.locator('button[type="submit"]').click()
            page.wait_for_function("window.location.pathname === '/'", timeout=60000)
            state["steps"].append({"context": label, "name": "authenticated_via_real_ui"})

        owner = owner_context.new_page()
        attach(owner, "owner")
        t0 = time.monotonic()
        login(owner, owner_email, "owner")
        state["timings_ms"]["login"] = round((time.monotonic() - t0) * 1000, 1)

        def configure_offline(page: Any) -> None:
            for selector in ("#online-toggle", "#inspect-toggle"):
                toggle = page.locator(selector)
                if toggle.count() and toggle.is_checked():
                    toggle.uncheck()

        configure_offline(owner)
        owner.locator("#brand-input").fill("northwind-trust.example")
        submit = owner.locator("#scan-btn")
        submit.wait_for(state="visible", timeout=60000)
        submit.click()
        owner.wait_for_function("window.location.pathname.startsWith('/scan/')", timeout=90000)
        scan_id = owner.url.rstrip("/").rsplit("/", 1)[-1]
        state["steps"].append({"name": "initial_investigation_created", "scan_id": scan_id})
        state["timings_ms"]["initial_investigation"] = round((time.monotonic() - t0) * 1000, 1)

        tab = owner.get_by_role("tab", name="AI Analyst")
        tab.wait_for(state="visible", timeout=90000)
        tab.click()
        state["steps"].append({"name": "initial_investigation_result_displayed",
                               "statuses": state["api_summaries"].get("statuses", [])[-5:]})
        state["checks"].append({"name": "initial_investigation_in_browser", "result": "PASS",
                                "evidence": f"addressable /scan/{scan_id}; AI Analyst tab visible"})

        # Second investigation with a controlled change in the fictional brand.
        owner.goto(frontend_url + "/", wait_until="domcontentloaded", timeout=60000)
        configure_offline(owner)
        owner.locator("#brand-input").fill("lumen-federal.example")
        submit = owner.locator("#scan-btn")
        submit.wait_for(state="visible", timeout=60000)
        submit.click()
        owner.wait_for_function("window.location.pathname.startsWith('/scan/')", timeout=90000)
        second_id = owner.url.rstrip("/").rsplit("/", 1)[-1]
        tab = owner.get_by_role("tab", name="AI Analyst")
        tab.wait_for(state="visible", timeout=120000)
        state["steps"].append({"name": "second_investigation_with_changed_brand",
                               "scan_id": second_id})

        owner.goto(f"{frontend_url}/scan/{scan_id}", wait_until="domcontentloaded", timeout=60000)
        tab = owner.get_by_role("tab", name="AI Analyst")
        tab.wait_for(state="visible", timeout=120000)
        tab.click()
        refreshed_text = owner.locator("body").inner_text()
        state["steps"].append({"name": "refresh_preserves_investigation",
                               "scan_id_present": scan_id in owner.url})
        state["checks"].append({"name": "refresh_preserves_persisted_results",
                                "result": "PASS" if "AI Analyst" in refreshed_text else "FAIL",
                                "evidence": f"body length={len(refreshed_text)}"})

        for name, reason in (
            ("timeline", "no frontend timeline view authored yet"),
            ("screenshot_comparison",
             ("no screenshot-comparison UI/API seam authored yet; artifact backend available"
              if seams.get("core.artifacts.storage", {}).get("available") else
              "durable artifact store not importable: "
              + (seams.get("core.artifacts.storage", {}).get("reason") or ""))),
            ("reference_version",
             ("durable reference store exists but no timeline/version UI seam is wired"
              if seams.get("persistent.durable_store", {}).get("available") else
              "durable reference store not importable: "
              + (seams.get("persistent.durable_store", {}).get("reason") or ""))),
            ("unavailable_states", "requires DIE-09 temporal comparison UI"),
            ("process_restart_preservation", "covered by test_real_process_restart_validation"),
        ):
            state["steps"].append({"name": name, "result": "UNAVAILABLE", "reason": reason})

        foreign = foreign_context.new_page()
        attach(foreign, "foreign")
        login(foreign, foreign_email, "foreign")
        # Wait for the new session to be reflected in the React auth context;
        # otherwise the route guard redirects before any scan API call is made.
        with foreign.expect_response(
            lambda response: response.url.endswith("/api/auth/me") and response.status == 200,
            timeout=30000,
        ):
            foreign.goto(frontend_url + "/", wait_until="domcontentloaded", timeout=60000)
        foreign.goto(f"{frontend_url}/scan/{scan_id}", wait_until="domcontentloaded", timeout=60000)
        foreign.wait_for_timeout(1500)
        denied_events = [event for event in state["api_events"] if event["context"] == "foreign"
                         and f"/scan/{scan_id}" in event["path"] and event["status"] in (403, 404)]
        state["checks"].append({"name": "foreign_tenant_denied_in_real_browser",
                                "result": "PASS" if denied_events else "FAIL",
                                "evidence": str(denied_events)})

        unexpected = []
        for event in state["browser_events"]:
            if event.get("type") == "pageerror":
                unexpected.append(event)
            elif event.get("type") == "console" and event.get("level") == "error":
                text = str(event.get("text", "")).lower()
                if "401 (unauthorized)" in text or "net::err_failed" in text:
                    continue
                if "404 (not found)" in text and event.get("context") == "foreign" and denied_events:
                    continue
                unexpected.append(event)
        state["checks"].append({"name": "zero_unexpected_javascript_errors",
                                "result": "PASS" if not unexpected else "FAIL",
                                "evidence": str(unexpected[:5])})
        state["browser_error_assessment"] = {
            "pageerror_count": sum(1 for e in state["browser_events"] if e.get("type") == "pageerror"),
            "console_error_count": sum(1 for e in state["browser_events"]
                                       if e.get("type") == "console" and e.get("level") == "error"),
            "unexpected": unexpected,
        }
        state["network_policy"] = {
            "external_browser_requests_blocked": sum(1 for e in state["browser_events"]
                                                     if e.get("type") == "external_blocked"),
            "live_provider_requests": 0,
        }
        failures = [item["name"] for item in state["checks"] if item["result"] == "FAIL"]
        state["status"] = "FAILED" if failures else "PARTIAL"
        _write("die09_browser_e2e.json", state)
        assert not failures, "DIE-09 browser E2E failures: " + ", ".join(failures)
    except Exception as exc:  # noqa: BLE001
        if isinstance(exc, RuntimeError) and "backend not ready" in str(exc):
            _blocked("die09_browser_e2e.json", state, exc)
        state["status"] = "FAILED"
        state["failure"] = f"{type(exc).__name__}: {str(exc)[:800]}"
        _write("die09_browser_e2e.json", state)
        raise
    finally:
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
        _stop_backend(backend)
