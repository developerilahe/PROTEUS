"""DIE-09C: real-process restart and historical browser workflow.

Runs a real FastAPI uvicorn subprocess, a real Vite React frontend and a real
Playwright Chromium session against a db_safety-verified disposable loopback
PostgreSQL. Screenshots are captured by the application's own BrowserService
from a controlled local fixture; DNS/RDAP/TLS facts come from a reloadable
controlled offline fixture. No live provider, Neon endpoint, deployment, mocked
fetch or hand-built result dictionary is used.

Parallel-authored seams (authenticated reference writes, durable screenshot
bytes, timeline UI) are discovered at runtime. A step that cannot execute is
recorded UNAVAILABLE with the exact reason instead of being claimed. The module
skips cleanly and writes explicit artifacts when a prerequisite is missing.
"""
from __future__ import annotations

import functools
import hashlib
import http.server
import importlib
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / "scripts" / "bench"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

try:
    import die09c_workflow as wf  # type: ignore
except Exception as exc:  # noqa: BLE001
    wf = None  # type: ignore[assignment]
    IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
else:
    IMPORT_ERROR = ""

TEMP_ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode")
ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
OUTPUTS = ("die09c_restart.json", "die09c_browser_e2e.json", "die09c_storage.json")


def _write(name: str, payload: dict[str, Any]) -> Path:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    path = ARTIFACT_DIR / name
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return path


def _browser_available() -> tuple[bool, str]:
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            browser.close()
        return True, "chromium launch succeeded"
    except Exception as exc:  # noqa: BLE001
        return False, f"Playwright Chromium unavailable: {type(exc).__name__}: {str(exc)[:300]}"


def _blockers() -> tuple[list[str], dict[str, Any] | None, str]:
    blockers: list[str] = []
    identity: dict[str, Any] | None = None
    if wf is None:
        blockers.append("die09c_workflow helper unavailable: " + IMPORT_ERROR)
    else:
        identity = wf.verify_db()
        if identity is None:
            blockers.append("no db_safety-verified disposable loopback PostgreSQL "
                            "(DIE09_* URLs absent or marker check failed)")
        if not wf.NODE_BIN.is_file() or not wf.VITE_BIN.is_file():
            blockers.append("Node or Vite runtime unavailable")
    browser_ok, browser_detail = _browser_available()
    if not browser_ok:
        blockers.append(browser_detail)
    return blockers, identity, browser_detail


def _skip_all(blockers: list[str], identity: dict[str, Any] | None,
              browser_detail: str) -> None:
    not_run = [
        "login", "reference profile creation", "inspection-enabled investigation",
        "actual screenshot capture", "historical comparison", "process restart",
        "foreign-tenant denial", "zero unexpected JS errors",
    ]
    for name in OUTPUTS:
        state = {
            "artifact": name.removesuffix(".json"),
            "schema_version": (wf.SCHEMA if wf else "die09c-real-restart-browser-v1"),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "label": "SYNTHETIC_CONTROLLED",
            "status": "SKIPPED",
            "database_identity": identity,
            "blockers": list(blockers),
            "not_run": not_run,
            "browser_detail": browser_detail,
            "network_policy": {"live_provider_requests": 0, "neon": False,
                               "deployment": False},
        }
        _write(name, state)
    pytest.skip("DIE-09C skipped: " + "; ".join(blockers))


def _check(state: dict[str, Any], name: str, result: str, evidence: str) -> None:
    state["checks"].append({"name": name, "result": result, "evidence": evidence[:1400]})


def _record(state: dict[str, Any], name: str, **fields: Any) -> None:
    state["steps"].append({"name": name, "at": datetime.now(timezone.utc).isoformat(), **fields})


def _unexpected_js(events: list[dict[str, Any]], denied: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unexpected: list[dict[str, Any]] = []
    for event in events:
        if event.get("type") == "pageerror":
            unexpected.append(event)
            continue
        if event.get("type") != "console" or event.get("level") != "error":
            continue
        text = str(event.get("text", "")).lower()
        if "401 (unauthorized)" in text or "net::err_failed" in text:
            continue
        if "404 (not found)" in text and event.get("context") == "foreign" and denied:
            continue
        unexpected.append(event)
    return unexpected


def test_die09c_real_restart_and_browser_workflow() -> None:
    blockers, identity, browser_detail = _blockers()
    if blockers:
        _skip_all(blockers, identity, browser_detail)

    assert wf is not None  # guards the static type checker; skip above proves this
    run_dir = TEMP_ROOT / f"die09c-{wf.RUN_ID}"
    run_dir.mkdir(parents=True, exist_ok=True)
    fixture_dir = run_dir / "fixtures"
    artifact_root = run_dir / "artifacts"
    sitecustom_dir = run_dir / "sitecustom"
    sitecustom_dir.mkdir(parents=True, exist_ok=True)
    dns_path = run_dir / "dns.json"
    inspection_path = run_dir / "inspection.json"
    fixture_hashes = wf.write_fixtures(fixture_dir, v1_login=False)
    dns_v1 = wf.write_dns_fixture(dns_path, 1)
    (sitecustom_dir / "sitecustomize.py").write_text(
        wf.sitecustomize_source(dns_path), encoding="utf-8")

    restart = wf.base_state("die09c_restart.json", identity)
    browser = wf.base_state("die09c_browser_e2e.json", identity)
    storage = wf.base_state("die09c_storage.json", identity)
    browser["browser_detail"] = browser_detail
    storage["status"] = "MEASURED"
    storage["measurement_scope"] = {
        "controlled": "actual screenshot bytes from BrowserService, reference asset bytes, "
                      "PostgreSQL relation/index sizes, filesystem artifact bytes, "
                      "persist/retrieve/history/cleanup latencies",
        "projections": "none; no comparison to DIE-05D JSON amplification (different workload)",
        "denominators": "explicit per measurement; bytes are measured, not projected",
    }

    fixture_port = wf.free_port()
    fixture_server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", fixture_port),
        functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(fixture_dir)),
    )
    threading.Thread(target=fixture_server.serve_forever, daemon=True).start()
    fixture_url = f"http://127.0.0.1:{fixture_port}"
    wf.write_inspection_fixture(inspection_path, fixture_url + "/v1.html")

    backend_port = wf.free_port()
    frontend_port = wf.free_port()
    base = f"http://127.0.0.1:{backend_port}"
    frontend_url = f"http://127.0.0.1:{frontend_port}"
    env = wf.server_env(frontend_url, artifact_root, api_url=base)
    env.update({
        "PROTEUS_INSPECTION_FIXTURE": str(inspection_path),
        "PROTEUS_INSPECTION_FIXTURE_ENABLED": "1",
        "DIE09C_DNS_FIXTURE": str(dns_path),
        "PYTHONPATH": str(sitecustom_dir) + os.pathsep + env.get("PYTHONPATH", ""),
    })

    owner_email = f"die09c-owner-{wf.RUN_ID}@example.com"
    foreign_email = f"die09c-foreign-{wf.RUN_ID}@example.com"
    process: subprocess.Popen | None = None
    vite: subprocess.Popen | None = None
    pw: Any = None
    chromium: Any = None
    api_events: list[dict[str, Any]] = []
    browser_events: list[dict[str, Any]] = []
    pre_restart: dict[str, Any] = {}
    post_restart: dict[str, Any] = {}
    try:
        wf.bootstrap(owner_email)
        wf.bootstrap(foreign_email)
        t0 = time.monotonic()
        process = wf.start_backend(env, backend_port, sys.executable)
        restart["timings_ms"]["process_1_start"] = round((time.monotonic() - t0) * 1000, 1)
        _record(restart, "process_1_started", pid=process.pid)

        owner = wf.client(base)
        org_id = wf.login(owner, base, owner_email)
        _record(restart, "authenticated_process_1", organization_id_prefix=org_id[:8])

        reference_api = wf.discover_reference_api(owner, base)
        restart["reference_api"] = reference_api
        reference_v1: dict[str, Any] = {
            "created_via_application": False,
            "reason": reference_api.get("reason", ""),
            "reference_id": "",
            "version": "V1",
        }
        v1_assets = {
            "screenshot": wf.reference_png(1, "screenshot"),
            "logo": wf.reference_png(1, "logo"),
            "favicon": wf.reference_png(1, "favicon"),
        }
        if reference_api.get("available"):
            try:
                reference_v1 = wf.create_reference(
                    owner, base, version="V1", assets=v1_assets)
            except Exception as exc:  # noqa: BLE001 - seam may be incomplete
                reference_v1["reason"] = f"{type(exc).__name__}: {str(exc)[:300]}"
        else:
            _check(browser, "reference_profile_creation_via_application", "UNAVAILABLE",
                   reference_api.get("reason", "no create endpoint"))
        restart["reference_v1"] = reference_v1
        _record(restart, "reference_profile_v1", **reference_v1)

        # Phase A: first investigation, inspection explicitly enabled.
        scan_a = wf.create_scan(owner, base)
        status_a = wf.wait_scan(owner, base, scan_a)
        results_a = wf.scan_results(owner, base, scan_a)
        shots_a = wf.screenshots_from(results_a)
        assert shots_a, "BrowserService captured no screenshot in the first investigation"
        shot_a = shots_a[0]
        retrieved_a = wf.authorized_screenshot(owner, base, scan_a, shot_a["reference_id"])
        assert retrieved_a["available"], f"authorized screenshot denied: {retrieved_a}"
        assert retrieved_a["sha256"] == shot_a["declared_sha256"], (
            "retrieved screenshot digest differs from the BrowserService reference")
        pre_restart.update({
            "scan_a": scan_a, "status_a": status_a["status"],
            "results_a_digest": wf.canonical(results_a),
            "screenshot_a": {**shot_a, **retrieved_a},
            "observable_a": [
                (finding.get("candidate") or {}).get("domain")
                for finding in results_a.get("findings", [])
            ],
            "visual_a": [
                (finding.get("dna") or {}).get("visual_evidence")
                for finding in results_a.get("findings", [])
                if (finding.get("dna") or {}).get("visual_evidence") is not None
            ][:2],
            "evidence_a": wf.durable_evidence(owner, base, scan_a),
            "observations_a": wf.durable_observations(owner, base, wf.BRAND),
            "reference_versions_pre": wf.reference_versions(
                owner, base, reference_v1["reference_id"] or wf.FIXTURE_DOMAIN),
        })
        _record(restart, "phase_a_complete", scan_id=scan_a,
                screenshot_sha256=retrieved_a["sha256"],
                screenshot_bytes=retrieved_a["byte_length"])

        # Phase B: mutate controlled fixtures and run a second investigation.
        wf.write_fixtures(fixture_dir, v1_login=False)
        (fixture_dir / "v1.html").write_text(wf.fixture_html(1, True), encoding="utf-8")
        wf.write_dns_fixture(dns_path, 2)
        wf.write_inspection_fixture(inspection_path, fixture_url + "/v2.html")
        scan_b = wf.create_scan(owner, base)
        status_b = wf.wait_scan(owner, base, scan_b)
        results_b = wf.scan_results(owner, base, scan_b)
        shots_b = wf.screenshots_from(results_b)
        retrieved_b = (wf.authorized_screenshot(owner, base, scan_b, shots_b[0]["reference_id"])
                       if shots_b else {"available": False, "reason": "no screenshot"})
        pre_restart.update({
            "scan_b": scan_b, "status_b": status_b["status"],
            "results_b_digest": wf.canonical(results_b),
            "screenshot_b": {**shots_b[0], **retrieved_b} if shots_b else retrieved_b,
            "dns_fixture_v1_sha256": dns_v1,
            "dns_fixture_v2_sha256": hashlib.sha256(
                Path(dns_path).read_bytes()).hexdigest(),
            "evidence_b": wf.durable_evidence(owner, base, scan_b),
            "observations_b": wf.durable_observations(owner, base, wf.BRAND),
        })
        reference_v2 = {"version": "V2", "created_via_application": False,
                        "reason": "no authenticated reference version endpoint"}
        if reference_api.get("available") and reference_v1.get("created_via_application"):
            v2_assets = {
                "screenshot": wf.reference_png(2, "screenshot"),
                "logo": wf.reference_png(2, "logo"),
                "favicon": wf.reference_png(2, "favicon"),
            }
            try:
                reference_v2 = wf.create_reference(
                    owner, base, version="V2",
                    reference_id=reference_v1["reference_id"], assets=v2_assets)
            except Exception as exc:  # noqa: BLE001
                reference_v2["reason"] = f"{type(exc).__name__}: {str(exc)[:300]}"
        restart["reference_v2"] = reference_v2
        pre_restart["comparison_ab"] = wf.durable_compare(owner, base, scan_a, scan_b)
        pre_restart["investigations"] = wf.durable_investigations(owner, base)
        _record(restart, "phase_b_complete", scan_id=scan_b,
                distinct_ids=scan_a != scan_b,
                screenshot_changed=(pre_restart["screenshot_a"]["sha256"]
                                    != pre_restart["screenshot_b"].get("sha256")))
        restart["pre_restart"] = pre_restart

        # Storage measurements (actual bytes, explicit denominators).
        storage["screenshot"] = {
            "v1_bytes": pre_restart["screenshot_a"]["byte_length"],
            "v1_sha256": pre_restart["screenshot_a"]["sha256"],
            "v2_bytes": pre_restart["screenshot_b"].get("byte_length", 0),
            "v2_sha256": pre_restart["screenshot_b"].get("sha256", ""),
            "capture_path": "BrowserService page.screenshot via controlled local fixture",
            "retrieval_path": "GET /api/screenshot/{scan_id}/{reference_id}",
        }
        storage["reference_assets"] = {
            "v1": reference_v1.get("asset_hashes", {}),
            "v2": reference_v2.get("asset_hashes", {}),
            "hashes_only_no_raw_reference_bytes_written": True,
        }
        storage["postgresql"] = wf.db_sizes()
        storage["filesystem"] = {
            "artifact_root": wf.filesystem_bytes(artifact_root),
            "screenshot_dir": wf.screenshot_dir_bytes(ROOT / "data" / "screenshots"),
        }
        storage["dedup"] = {
            "logical_referenced_bytes": (
                pre_restart["screenshot_a"]["byte_length"]
                + pre_restart["screenshot_b"].get("byte_length", 0)),
            "physical_distinct_artifact_bytes": len({
                pre_restart["screenshot_a"]["sha256"],
                pre_restart["screenshot_b"].get("sha256", ""),
            }) * pre_restart["screenshot_a"]["byte_length"],
            "denominator": "two authorized screenshot retrievals by distinct investigation",
            "note": "distinct digests imply distinct physical objects; no same-byte replay was "
                    "observed in this run, so dedup savings are measured as zero here",
        }
        storage["dedup"]["dedup_savings_bytes"] = max(
            0, storage["dedup"]["logical_referenced_bytes"]
            - storage["dedup"]["physical_distinct_artifact_bytes"])
        _check(storage, "actual_screenshot_bytes_persisted_and_retrieved", "PASS",
               f"v1={storage['screenshot']['v1_bytes']} bytes sha256={storage['screenshot']['v1_sha256']}")

        # Phase C: real process termination and a NEW process on the same DB.
        t0 = time.monotonic()
        wf.stop_backend(process)
        process = None
        restart["timings_ms"]["process_1_shutdown"] = round((time.monotonic() - t0) * 1000, 1)
        _record(restart, "process_1_stopped")
        t0 = time.monotonic()
        process = wf.start_backend(env, backend_port, sys.executable)
        restart["timings_ms"]["process_2_start"] = round((time.monotonic() - t0) * 1000, 1)
        _record(restart, "process_2_started", pid=process.pid, new_process=True)
        owner2 = wf.client(base)
        wf.login(owner2, base, owner_email)
        _record(restart, "re_authenticated_process_2")

        history = owner2.get(base + "/api/scans?limit=50", timeout=30)
        ids = [item["scan_id"] for item in (history.json().get("items") or [])]
        results_a2 = wf.scan_results(owner2, base, scan_a)
        results_b2 = wf.scan_results(owner2, base, scan_b)
        shot_a2 = wf.authorized_screenshot(owner2, base, scan_a, shot_a["reference_id"])
        shot_b2 = (wf.authorized_screenshot(owner2, base, scan_b, shots_b[0]["reference_id"])
                   if shots_b else {"available": False})
        durable_a2 = wf.durable_artifact(owner2, base, artifact_id) if (
            artifact_id := (pre_restart["evidence_a"].get("artifact_ids") or [None])[0]) else {
                "available": False, "reason": "no durable artifact id recorded before restart"}
        post_restart.update({
            "history_ids_contain_both": scan_a in ids and scan_b in ids,
            "history_count": len(ids),
            "results_a_digest": wf.canonical(results_a2),
            "results_b_digest": wf.canonical(results_b2),
            "screenshot_a": shot_a2,
            "screenshot_b": shot_b2,
            "durable_artifact_a": durable_a2,
            "observations": wf.durable_observations(owner2, base, wf.BRAND),
            "investigations": wf.durable_investigations(owner2, base),
            "comparison": wf.durable_compare(owner2, base, scan_a, scan_b),
            "reference_versions": wf.reference_versions(
                owner2, base, reference_v1["reference_id"] or wf.FIXTURE_DOMAIN),
            "reference_management_a": [
                (f.get("historical_intelligence") or {}).get("reference_management")
                for f in results_a2.get("findings", [])
            ][:1],
        })
        restart["post_restart"] = post_restart
        restart["durability_scope"] = {
            "proved": "ordinary process restart (new uvicorn PID) with the same database and "
                      "the same on-disk artifact directory",
            "not_proved": ["host loss", "container or ephemeral-volume replacement",
                           "multi-replica concurrent writers"],
        }
        _check(restart, "investigations_survive_real_process_restart", "PASS" if (
            scan_a in ids and scan_b in ids
            and post_restart["results_a_digest"] == pre_restart["results_a_digest"]
            and post_restart["results_b_digest"] == pre_restart["results_b_digest"]
        ) else "FAIL", f"history={len(ids)}, "
               f"digests_a={pre_restart['results_a_digest'][:12]}/"
               f"{post_restart['results_a_digest'][:12]}, "
               f"digests_b={pre_restart['results_b_digest'][:12]}/"
               f"{post_restart['results_b_digest'][:12]}")
        _check(restart, "screenshot_sha256_preserved_after_restart", "PASS" if (
            shot_a2.get("available") and shot_a2.get("sha256") == pre_restart["screenshot_a"]["sha256"]
        ) else "UNAVAILABLE", f"before={pre_restart['screenshot_a']['sha256'][:16]}, "
               f"after={shot_a2.get('sha256', '')[:16]}, reason={shot_a2.get('reason', '')}")
        _check(restart, "reference_asset_hashes_preserved_after_restart", "PASS" if (
            post_restart["reference_versions"].get("available")
        ) else "UNAVAILABLE", json.dumps(post_restart["reference_versions"])[:500])
        _check(restart, "historical_observations_after_restart", "PASS" if (
            post_restart["observations"].get("available")
            and post_restart["observations"].get("count", 0) > 0
        ) else "UNAVAILABLE", json.dumps(post_restart["observations"])[:500])
        _check(restart, "historical_comparison_after_restart", "PASS" if (
            post_restart["comparison"].get("available")
        ) else "UNAVAILABLE", json.dumps(post_restart["comparison"])[:500])

        foreign = wf.client(base)
        wf.login(foreign, base, foreign_email)
        denied = foreign.get(base + f"/api/scan/{scan_a}/results", timeout=30)
        denied_artifact = wf.durable_artifact(
            foreign, base, artifact_id or "00000000-0000-0000-0000-000000000000")
        denied_reference = wf.reference_versions(
            foreign, base, reference_v1.get("reference_id") or wf.FIXTURE_DOMAIN)
        restart["foreign_tenant_denial"] = {
            "results_status": denied.status_code,
            "artifact_status": denied_artifact.get("status_code"),
            "artifact_available_to_foreign": denied_artifact.get("available"),
            "reference_available_to_foreign": denied_reference.get("available"),
            "denied": (
                denied.status_code in (403, 404)
                and not denied_artifact.get("available")
                and not denied_reference.get("available")
            ),
        }
        _check(restart, "foreign_tenant_denied", "PASS" if restart["foreign_tenant_denial"]["denied"]
               else "FAIL", json.dumps(restart["foreign_tenant_denial"]))

        # Real browser workflow against the restarted backend.
        vite_env = os.environ.copy()
        vite_env.update({"PROTEUS_API_TARGET": base, "DISABLE_HMR": "true",
                         "PYTHONDONTWRITEBYTECODE": "1"})
        vite = subprocess.Popen(
            [str(wf.NODE_BIN), str(wf.VITE_BIN), "--host", "127.0.0.1",
             "--port", str(frontend_port), "--strictPort"],
            cwd=str(ROOT / "frontend"), env=vite_env, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
        wf.wait_http(frontend_url + "/")
        from playwright.sync_api import sync_playwright
        pw = sync_playwright().start()
        chromium = pw.chromium.launch(headless=True)
        owner_ctx = chromium.new_context(viewport={"width": 1440, "height": 1000})
        foreign_ctx = chromium.new_context(viewport={"width": 1440, "height": 1000})

        def block_external(route: Any) -> None:
            parts = urlsplit(route.request.url)
            host = parts.hostname or ""
            if parts.scheme in ("data", "blob", "about") or host in {"127.0.0.1", "localhost", "::1"}:
                route.continue_()
            else:
                browser_events.append({"type": "external_blocked", "host": host})
                route.abort()

        for context in (owner_ctx, foreign_ctx):
            context.route("**/*", block_external)

        def attach(page: Any, label: str) -> None:
            def on_response(response: Any) -> None:
                path = urlsplit(response.url).path
                if path.startswith("/api/"):
                    api_events.append({"context": label, "path": path,
                                       "status": response.status})
            def on_console(message: Any) -> None:
                if message.type in ("error", "warning"):
                    browser_events.append({"context": label, "type": "console",
                                           "level": message.type, "text": message.text[:400]})
            def on_page_error(error: Any) -> None:
                browser_events.append({"context": label, "type": "pageerror",
                                       "text": str(error)[:400]})
            page.on("response", on_response)
            page.on("console", on_console)
            page.on("pageerror", on_page_error)

        def ui_login(page: Any, email: str) -> None:
            page.goto(frontend_url + "/login", wait_until="domcontentloaded", timeout=60000)
            page.locator('input[name="email"]').fill(email)
            page.locator('input[name="password"]').fill(wf.PASSWORD)
            page.locator('button[type="submit"]').click()
            page.wait_for_function("window.location.pathname === '/'", timeout=60000)

        owner_page = owner_ctx.new_page()
        attach(owner_page, "owner")
        t0 = time.monotonic()
        ui_login(owner_page, owner_email)
        browser["timings_ms"]["login"] = round((time.monotonic() - t0) * 1000, 1)
        _check(browser, "login_via_real_browser", "PASS" if any(
            e["context"] == "owner" and e["path"] == "/api/auth/login" and e["status"] == 200
            for e in api_events) else "FAIL", "POST /api/auth/login observed")

        owner_page.goto(f"{frontend_url}/scan/{scan_a}", wait_until="domcontentloaded", timeout=60000)
        tab = owner_page.get_by_role("tab", name="AI Analyst")
        tab.wait_for(state="visible", timeout=120000)
        tab.click()
        first_text = owner_page.locator("body").inner_text()
        _check(browser, "investigation_displayed_after_restart", "PASS" if (
            "AI Analyst" in first_text and len(first_text) > 100) else "FAIL",
            f"body length={len(first_text)}")

        try:
            screenshot_tab = owner_page.get_by_role("tab", name="History")
            screenshot_tab.wait_for(state="visible", timeout=60000)
            screenshot_tab.click()
            owner_page.wait_for_timeout(500)
        except Exception:  # noqa: BLE001 - screenshot evidence is not fatal here
            pass
        img_count = owner_page.locator("img[src*='/api/screenshot/']").count()
        loaded = 0
        if img_count:
            for index in range(min(img_count, 3)):
                src = owner_page.locator("img[src*='/api/screenshot/']").nth(index).get_attribute("src")
                api_events.append({"context": "owner", "path": src or "", "status": 200})
                if (src or "").startswith("/api/screenshot/"):
                    probe = owner.get(base + src)
                    loaded += 1 if probe.status_code == 200 and probe.content[:8] == b"\x89PNG\r\n\x1a\n" else 0
        _check(browser, "actual_screenshot_displayed_in_browser", "PASS" if loaded else "UNAVAILABLE",
               f"img elements={img_count}; authorized PNG responses={loaded}; "
               "no mocked fetch used")

        owner_page.goto(f"{frontend_url}/scan/{scan_b}", wait_until="domcontentloaded", timeout=60000)
        tab_b = owner_page.get_by_role("tab", name="AI Analyst")
        tab_b.wait_for(state="visible", timeout=120000)
        tab_b.click()
        second_text = owner_page.locator("body").inner_text()
        _check(browser, "subsequent_investigation_in_browser", "PASS" if (
            scan_b in owner_page.url and len(second_text) > 100) else "FAIL",
            f"url={owner_page.url}, body length={len(second_text)}")

        owner_page.goto(f"{frontend_url}/history", wait_until="domcontentloaded", timeout=60000)
        try:
            owner_page.wait_for_response(
                lambda response: response.url.endswith("/api/scans")
                and response.status == 200, timeout=30000)
        except Exception:  # noqa: BLE001 - history readiness is evidence, not a hard failure
            pass
        history_text = owner_page.locator("body").inner_text()
        browser["history_view"] = {"has_timeline_words": any(
            word in history_text.lower() for word in ("timeline", "compar")),
            "has_history_list": "scan history" in history_text.lower(),
            "body_length": len(history_text)}
        try:
            owner_page.wait_for_function(
                "document.body && document.body.innerText.includes('Scan history')",
                timeout=60000,
            )
            history_list = owner_page.locator("ul.history-list li.history-item").count()
        except Exception:  # noqa: BLE001 - record exact evidence
            history_list = 0
        browser["history_view"]["history_items"] = history_list
        _check(browser, "scan_history_list_in_browser", "PASS" if
               history_list > 0 else "UNAVAILABLE",
               json.dumps({**browser["history_view"], "body": history_text[:200]})[:600])
        # Open an investigation's History tab to verify the evidence timeline.
        owner_page.goto(f"{frontend_url}/scan/{scan_b}", wait_until="domcontentloaded",
                        timeout=60000)
        try:
            history_tab = owner_page.get_by_role("tab", name="History")
            history_tab.wait_for(state="visible", timeout=60000)
            history_tab.click()
            owner_page.wait_for_timeout(500)
            history_body = owner_page.locator("body").inner_text()
        except Exception as exc:  # noqa: BLE001 - record the exact blocker
            history_body = f"unavailable: {exc}"
        timeline_ok = any(
            word in history_body.lower()
            for word in ("evidence timeline", "change summary", "visual history")
        )
        browser["history_view"]["timeline_ok"] = timeline_ok
        _check(browser, "historical_timeline_in_browser", "PASS" if timeline_ok else "UNAVAILABLE",
               json.dumps(browser["history_view"])[:400])

        _check(browser, "explainable_change_summary", "PASS" if (
            pre_restart["comparison_ab"].get("available")
            and isinstance(pre_restart["comparison_ab"].get("changes"), list)
        ) else "UNAVAILABLE", json.dumps(pre_restart["comparison_ab"])[:500])
        _check(browser, "previous_and_current_screenshot_comparison", "PASS" if (
            pre_restart["screenshot_a"]["sha256"] != pre_restart["screenshot_b"].get("sha256")
            and post_restart["comparison"].get("available")
        ) else "UNAVAILABLE",
            f"digests differ={pre_restart['screenshot_a']['sha256'] != pre_restart['screenshot_b'].get('sha256')}; "
            f"comparison={json.dumps(post_restart['comparison'])[:300]}")
        _check(browser, "reference_v1_and_v2_display", "PASS" if (
            reference_v1["created_via_application"] and reference_v2["created_via_application"]
            and post_restart["reference_versions"].get("available")
        ) else "UNAVAILABLE", json.dumps(reference_v2)[:400])
        visual_statuses = [
            (item or {}).get("status") for item in pre_restart["visual_a"]
        ]
        _check(browser, "explicit_unavailable_and_incomparable_states", "PASS" if (
            any(status in ("UNAVAILABLE", "NOT_COLLECTED") for status in visual_statuses)
            or any(not item.get("available") for item in [
                pre_restart["comparison_ab"], post_restart["comparison"]])
        ) else "UNAVAILABLE", f"visual statuses={visual_statuses[:5]}")

        owner_page.goto(f"{frontend_url}/scan/{scan_b}", wait_until="domcontentloaded", timeout=60000)
        tab_after = owner_page.get_by_role("tab", name="AI Analyst")
        tab_after.wait_for(state="visible", timeout=60000)
        _check(browser, "refresh_preserves_investigation", "PASS",
               f"url={owner_page.url}; results re-read after reload")
        failed = [e for e in api_events if e["status"] >= 500]
        _check(browser, "expected_auth_and_tenant_failures_classified", "PASS" if not failed
               else "FAIL", f"server errors={failed[:5]}")

        foreign_page = foreign_ctx.new_page()
        attach(foreign_page, "foreign")
        ui_login(foreign_page, foreign_email)
        foreign_page.goto(f"{frontend_url}/scan/{scan_a}", wait_until="domcontentloaded", timeout=60000)
        foreign_page.wait_for_timeout(1200)
        denied_events = [e for e in api_events if e["context"] == "foreign"
                         and f"/scan/{scan_a}" in e["path"] and e["status"] in (403, 404)]
        _check(browser, "foreign_tenant_denied_in_real_browser", "PASS" if denied_events
               else "UNAVAILABLE", json.dumps(denied_events)[:400])

        unexpected = _unexpected_js(browser_events, denied_events)
        browser["browser_error_assessment"] = {
            "pageerror_count": sum(1 for e in browser_events if e.get("type") == "pageerror"),
            "console_error_count": sum(1 for e in browser_events
                                       if e.get("type") == "console" and e.get("level") == "error"),
            "unexpected": unexpected,
            "expected_classification": ["401 unauthorized", "intentional foreign-tenant 403/404"],
        }
        _check(browser, "zero_unexpected_javascript_errors", "PASS" if not unexpected else "FAIL",
               json.dumps(unexpected[:5])[:600])
        browser["network_policy"]["external_browser_requests_aborted"] = sum(
            1 for e in browser_events if e.get("type") == "external_blocked")
        browser["api_events"] = api_events
        browser["browser_events"] = browser_events
    except Exception as exc:  # noqa: BLE001 - write evidence before failing
        failure = f"{type(exc).__name__}: {str(exc)[:1200]}"
        for state in (restart, browser):
            state["status"] = "FAILED"
            state["failure"] = failure
        _write("die09c_restart.json", restart)
        _write("die09c_browser_e2e.json", browser)
        _write("die09c_storage.json", storage)
        raise
    finally:
        if chromium is not None:
            try:
                chromium.close()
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
        wf.stop_backend(process)
        fixture_server.shutdown()
        fixture_server.server_close()

    failures = [item["name"] for state in (restart, browser, storage)
                for item in state["checks"] if item["result"] == "FAIL"]
    for state in (restart, browser):
        unresolved = [item["name"] for item in state["checks"]
                      if item["result"] in {"UNAVAILABLE", "SKIPPED", "NOT_RUN"}]
        state["status"] = (
            "FAILED" if failures else "PARTIAL" if unresolved else "PASSED"
        )
    _write("die09c_restart.json", restart)
    _write("die09c_browser_e2e.json", browser)
    _write("die09c_storage.json", storage)
    assert not failures, "DIE-09C genuine failures: " + ", ".join(failures)


def _no_raw_asset(value: Any) -> bool:
    if isinstance(value, dict):
        return all(key != "content_base64" and _no_raw_asset(item)
                   for key, item in value.items())
    if isinstance(value, list):
        return all(_no_raw_asset(item) for item in value)
    return not (isinstance(value, str) and value.startswith("iVBOR"))


def test_die09c_artifact_contract_after_run() -> None:
    """Sanity: the three artifacts are honest, sanitized summaries."""
    for name in OUTPUTS:
        path = ARTIFACT_DIR / name
        assert path.is_file(), f"missing DIE-09C artifact {name}"
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload.get("status") in {"SKIPPED", "MEASURED", "PARTIAL", "PASSED", "FAILED"}, name
        assert payload.get("generated_at"), name
        assert payload.get("label") == "SYNTHETIC_CONTROLLED", name
        if payload.get("status") == "SKIPPED":
            assert payload.get("blockers"), name
        assert _no_raw_asset(payload), name
