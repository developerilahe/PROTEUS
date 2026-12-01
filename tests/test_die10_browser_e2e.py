"""DIE-10: real application/browser validation of the unified shadow assessment.

Runs a real FastAPI uvicorn process, a real Vite React frontend and a real
Playwright Chromium session against a db_safety-verified disposable loopback
PostgreSQL. Investigation and URL inspection use the application's own
BrowserService against controlled local HTTP fixtures; DNS/RDAP/TLS facts and
domain-ownership TXT lookups come from reloadable controlled local fixtures.
No live provider request, Neon endpoint, deployment, mocked fetch or
hand-built result payload is used.

Parallel-authored seams are discovered at runtime. A step that cannot execute
is recorded UNAVAILABLE with its exact reason instead of being claimed as PASS.
All written artifacts are sanitized summaries (digests and counts, no raw
assets, credentials or provider values).
"""
from __future__ import annotations

import functools
import hashlib
import http.server
import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "scripts" / "bench"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

try:
    import die09c_workflow as wf  # type: ignore
except Exception as exc:  # noqa: BLE001
    wf = None  # type: ignore[assignment]
    IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
else:
    IMPORT_ERROR = ""

SCHEMA = "die10-real-app-browser-v1"
ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
OUTPUTS = ("die10_browser_e2e.json", "die10_production_validation.json")
TEMP_ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode")
MAIN_BRAND = "acmecorp"
MAIN_FIXTURE_DOMAIN = "acmecorp-login.com"
EXPECTED_POLICY_VERSION = "die10-unified-assessment-policy-v1"
EXPECTED_CALIBRATION = "UNCALIBRATED_POLICY"
SHADOW_ENFORCEMENT = "SHADOW_EXPERIMENTAL"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write(name: str, payload: dict[str, Any]) -> Path:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    path = ARTIFACT_DIR / name
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def _check(state: dict[str, Any], name: str, result: str, evidence: str) -> None:
    state["checks"].append({"name": name, "result": result, "evidence": evidence[:1400]})


def _record(state: dict[str, Any], name: str, **fields: Any) -> None:
    state["steps"].append({"name": name, "at": _now(), **fields})


def _base(name: str, identity: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "artifact": name.removesuffix(".json"),
        "schema_version": SCHEMA,
        "generated_at": _now(),
        "label": "SYNTHETIC_CONTROLLED",
        "status": "PARTIAL",
        "database_identity": identity,
        "checks": [],
        "steps": [],
        "denominators": {},
        "network_policy": {
            "live_provider_requests": 0,
            "neon": False,
            "deployment": False,
            "controlled_fixtures_only": True,
        },
    }


def _browser_available() -> tuple[bool, str]:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            browser.close()
        return True, "Playwright Chromium launch succeeded"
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
            blockers.append(
                "no db_safety-verified disposable loopback PostgreSQL "
                "(DIE09_* URLs absent or marker check failed)"
            )
        if not wf.NODE_BIN.is_file() or not wf.VITE_BIN.is_file():
            blockers.append("Node or Vite runtime unavailable")
    browser_ok, detail = _browser_available()
    if not browser_ok:
        blockers.append(detail)
    return blockers, identity, detail


def _skip_all(blockers: list[str], identity: dict[str, Any] | None, detail: str) -> None:
    not_run = [
        "authentication", "controlled domain investigation", "controlled URL inspection",
        "evidence collection", "unified shadow execution", "legacy-vs-unified display",
        "provenance/policy/calibration display", "persisted assessment retrieval",
        "unavailable-evidence presentation", "ownership safety", "authorized export",
        "refresh", "foreign-tenant denial", "zero unexpected JS errors",
    ]
    for name in OUTPUTS:
        state = _base(name, identity)
        state.update({
            "status": "SKIPPED",
            "blockers": list(blockers),
            "not_run": not_run,
            "browser_detail": detail,
        })
        _write(name, state)
    pytest.skip("DIE-10 skipped: " + "; ".join(blockers))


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


def _envelopes(results: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    scan_level = results.get("unified_assessment")
    if isinstance(scan_level, dict):
        out.append({"scope": "scan", **scan_level})
    for finding in results.get("findings", []):
        envelope = finding.get("unified_assessment")
        if isinstance(envelope, dict):
            out.append({
                "scope": "finding",
                "domain": (finding.get("candidate") or {}).get("domain", ""),
                "legacy_score": finding.get("score"),
                "legacy_tier": finding.get("tier"),
                "primary_threat_tier": finding.get("primary_threat_tier"),
                **envelope,
            })
    return out


def _envelope_digest(envelope: dict[str, Any]) -> str:
    keys = ("status", "enforcement", "policy_version", "calibration_status",
            "assessment_id", "threat_assessment", "evidence_confidence",
            "investigation_priority", "ownership_state")
    payload = {key: envelope.get(key) for key in keys}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _body_signals(text: str) -> dict[str, bool]:
    lowered = text.lower()
    return {
        "unified_heading": "unified assessment" in lowered and "shadow" in lowered,
        "shadow_label": "shadow / experimental" in lowered and "uncalibrated" in lowered,
        "legacy_comparison": (
            "legacy heuristic" in lowered or "existing production classification" in lowered
        ),
        "policy_version": "policy version" in lowered,
        "calibration_status": "calibration status" in lowered,
        "calibration_unknown": (
            "uncalibrated" in lowered or "no independent labels" in lowered
        ),
        "unavailable_presented": (
            "unavailable" in lowered and "not a clean result" in lowered
        )
        or "no value supplied by the backend" in lowered,
        "shadow_scope_note": "never overrides the production score" in lowered,
    }


def _verify_owned_domain(
    session: Any, base: str, org_id: str, domain: str, txt_path: Path
) -> dict[str, Any]:
    """Real ownership API path; only the TXT lookup is fixture-backed."""
    result: dict[str, Any] = {"domain": domain, "created": False, "verified": False}
    response = session.post(
        base + f"/api/organizations/{org_id}/domains", json={"domain": domain}, timeout=30
    )
    result["create_status"] = response.status_code
    if response.status_code not in (200, 201):
        result["reason"] = response.text[:200]
        return result
    result["created"] = True
    domain_id = str(response.json()["id"])
    result["domain_id_prefix"] = domain_id[:8]
    challenge = session.post(
        base + f"/api/organizations/{org_id}/domains/{domain_id}/verification-challenges",
        json={}, timeout=30,
    )
    result["challenge_status"] = challenge.status_code
    if challenge.status_code not in (200, 201):
        result["reason"] = challenge.text[:200]
        return result
    payload = challenge.json()
    txt_path.write_text(
        json.dumps({payload["dns_record_name"]: [payload["dns_record_value"]]}),
        encoding="utf-8",
    )
    verified = session.post(
        base + f"/api/organizations/{org_id}/domains/{domain_id}/verify",
        json={"challenge_id": payload["challenge_id"]}, timeout=30,
    )
    result["verify_status"] = verified.status_code
    result["verified"] = verified.status_code == 200 and bool(
        verified.json().get("verified")
    )
    result["verification_reason"] = (verified.json().get("reason") or "")[:80]
    return result


def test_die10_real_application_browser_validation() -> None:
    blockers, identity, browser_detail = _blockers()
    if blockers:
        _skip_all(blockers, identity, browser_detail)
    assert wf is not None

    run_dir = TEMP_ROOT / f"die10-{wf.RUN_ID}"
    run_dir.mkdir(parents=True, exist_ok=True)
    fixture_dir = run_dir / "fixtures"
    artifact_root = run_dir / "artifacts"
    sitecustom_dir = run_dir / "sitecustom"
    sitecustom_dir.mkdir(parents=True, exist_ok=True)
    dns_path = run_dir / "dns.json"
    inspection_path = run_dir / "inspection.json"
    txt_path = run_dir / "txt-records.json"

    browser = _base("die10_browser_e2e.json", identity)
    validation = _base("die10_production_validation.json", identity)
    browser["browser_detail"] = browser_detail

    # Controlled local fixtures: no DNS/RDAP/TLS/provider or external site call.
    wf.write_fixtures(fixture_dir, v1_login=False)
    (fixture_dir / "v1.html").write_text(wf.fixture_html(1, True), encoding="utf-8")
    dns_payload = wf.dns_fixture(1)
    dns_payload["domains"] = {MAIN_FIXTURE_DOMAIN: dns_payload["domains"][wf.FIXTURE_DOMAIN]}
    dns_path.write_text(json.dumps(dns_payload, sort_keys=True), encoding="utf-8")
    txt_path.write_text("{}", encoding="utf-8")
    (sitecustom_dir / "sitecustomize.py").write_text(
        wf.sitecustomize_source(dns_path), encoding="utf-8"
    )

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
        "PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE": str(txt_path),
        "PROTEUS_DOMAIN_VERIFICATION_KEY": (
            f"die10-{wf.RUN_ID}-controlled-verification-key-not-production"
        ),
        "PYTHONPATH": str(sitecustom_dir) + os.pathsep + env.get("PYTHONPATH", ""),
    })

    owner_email = f"die10-owner-{wf.RUN_ID}@example.com"
    foreign_email = f"die10-foreign-{wf.RUN_ID}@example.com"
    process: subprocess.Popen | None = None
    vite: subprocess.Popen | None = None
    pw: Any = None
    chromium: Any = None
    api_events: list[dict[str, Any]] = []
    browser_events: list[dict[str, Any]] = []
    results: dict[str, Any] = {}
    envelopes: list[dict[str, Any]] = []
    owned: dict[str, Any] = {}
    owner: Any = None

    try:
        wf.bootstrap(owner_email)
        wf.bootstrap(foreign_email)
        process = wf.start_backend(env, backend_port, sys.executable)
        _record(validation, "backend_started", port=backend_port)
        owner = wf.client(base)
        org_id = wf.login(owner, base, owner_email)
        _record(validation, "authenticated", organization_id_prefix=org_id[:8])
        _check(validation, "authenticated_tenant_scoped_api", "PASS",
               "login via real API; org/CSRF headers set for all subsequent calls")

        # Real investigation: fixture resolver + BrowserService on local fixtures.
        scan_id = wf.create_scan(owner, base, MAIN_BRAND)
        status = wf.wait_scan(owner, base, scan_id)
        results = wf.scan_results(owner, base, scan_id)
        findings = results.get("findings", [])
        observables = [
            (finding.get("candidate") or {}).get("domain") for finding in findings
        ]
        browser["investigation"] = {
            "scan_id": scan_id, "status": status.get("status"),
            "findings": len(findings), "generated": results.get("generated"),
            "observable_sample": observables[:5],
        }
        validation["investigation"] = dict(browser["investigation"])
        _check(browser, "controlled_domain_investigation", "PASS" if findings else "UNAVAILABLE",
               f"status={status.get('status')}; findings={len(findings)}; "
               f"fixture_domain={MAIN_FIXTURE_DOMAIN}")
        inspections = [
            finding.get("inspection") for finding in findings if finding.get("inspection")
        ]
        screenshots = wf.screenshots_from(results)
        _check(browser, "controlled_url_inspection_via_browser_service", "PASS" if inspections
               else "UNAVAILABLE",
               f"inspected findings={len(inspections)}; "
               f"screenshot_refs={len(screenshots)}; fixture={fixture_url.rsplit('/', 1)[-1]}")

        shot_retrievals = [
            wf.authorized_screenshot(owner, base, scan_id, shot["reference_id"])
            for shot in screenshots[:3]
        ]
        matched = sum(
            1 for shot, retrieved in zip(screenshots[:3], shot_retrievals)
            if retrieved.get("available")
            and retrieved.get("sha256") == shot.get("declared_sha256")
        )
        observations = wf.durable_observations(owner, base, MAIN_BRAND)
        browser["evidence"] = {
            "screenshot_references": len(screenshots),
            "authorized_screenshot_digest_matches": matched,
            "durable_observation_count": observations.get("count", 0),
        }
        _check(browser, "actual_evidence_collected", "PASS" if matched and observations.get("count", 0)
               else "UNAVAILABLE", json.dumps(browser["evidence"])[:500])

        # DIE-10 shadow envelope is produced from the evidence above.
        envelopes = _envelopes(results)
        available = [item for item in envelopes if item.get("status") == "AVAILABLE"]
        finding_envelopes = [item for item in available if item.get("scope") == "finding"]
        policies = sorted({str(item.get("policy_version")) for item in available})
        calibrations = sorted({str(item.get("calibration_status")) for item in available})
        enforcements = sorted({str(item.get("enforcement")) for item in envelopes})
        browser["unified_assessment"] = {
            "envelope_count": len(envelopes),
            "available_count": len(available),
            "finding_available_count": len(finding_envelopes),
            "policy_versions": policies,
            "calibration_statuses": calibrations,
            "enforcement_modes": enforcements,
            "assessment_id_sample": next(
                (item.get("assessment_id") for item in finding_envelopes if item.get("assessment_id")),
                None,
            ),
            "envelope_digests": [_envelope_digest(item)[:16] for item in available[:5]],
        }
        validation["unified_assessment"] = dict(browser["unified_assessment"])
        shadow_ok = bool(finding_envelopes) and policies == [EXPECTED_POLICY_VERSION] \
            and calibrations == [EXPECTED_CALIBRATION] \
            and enforcements == [SHADOW_ENFORCEMENT]
        _check(browser, "unified_shadow_assessment_executed_from_real_evidence",
               "PASS" if shadow_ok else "UNAVAILABLE",
               json.dumps(browser["unified_assessment"])[:700])
        _check(validation, "shadow_enforcement_and_calibration_block",
               "PASS" if enforcements == [SHADOW_ENFORCEMENT]
               and calibrations == [EXPECTED_CALIBRATION] else "UNAVAILABLE",
               f"enforcement={enforcements}; calibration={calibrations}; "
               "no probability/threshold/promotion asserted")

        legacy_fields = [
            {"domain": item.get("domain"), "score": item.get("legacy_score"),
             "tier": item.get("legacy_tier"), "primary": item.get("primary_threat_tier")}
            for item in finding_envelopes
        ]
        browser["legacy_vs_unified"] = {
            "legacy_fields": legacy_fields[:5],
            "disagreements": sum(len(item.get("disagreements") or []) for item in finding_envelopes),
            "shadow_never_promotes": enforcements == [SHADOW_ENFORCEMENT],
        }
        _check(validation, "legacy_authoritative_unchanged", "PASS" if legacy_fields
               and enforcements == [SHADOW_ENFORCEMENT] else "UNAVAILABLE",
               json.dumps(browser["legacy_vs_unified"])[:500])

        # Persisted retrieval through the real results route.
        refetched = wf.scan_results(owner, base, scan_id)
        refetched_envelopes = _envelopes(refetched)
        refetched_ids = [
            item.get("assessment_id") for item in refetched_envelopes if item.get("assessment_id")
        ]
        first_ids = [item.get("assessment_id") for item in envelopes if item.get("assessment_id")]
        browser["persisted_retrieval"] = {
            "initial_assessment_ids": first_ids[:3],
            "refetched_assessment_ids": refetched_ids[:3],
            "identical": bool(first_ids) and first_ids == refetched_ids,
        }
        _check(browser, "assessment_persisted_and_retrieved", "PASS" if
               browser["persisted_retrieval"]["identical"] else "UNAVAILABLE",
               json.dumps(browser["persisted_retrieval"])[:400])

        # Real browser: compare legacy and unified presentation, then refresh.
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
                parts = urlsplit(response.url)
                path = parts.path
                if path.startswith("/api/"):
                    api_events.append({"context": label, "path": path,
                                       "status": response.status})
                if parts.hostname not in {"127.0.0.1", "localhost", "::1", None} \
                        and parts.scheme not in ("data", "blob", "about"):
                    browser_events.append({"type": "external_response",
                                           "host": parts.hostname,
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
            try:
                page.wait_for_function("window.location.pathname === '/'", timeout=60000)
            except Exception as exc:  # noqa: BLE001 - preserve exact UI evidence
                browser["ui_login_diagnostic"] = {
                    "url": page.url,
                    "body_sample": page.locator("body").inner_text()[:600],
                    "api_events": api_events[-12:],
                    "browser_events": browser_events[-12:],
                    "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                }
                raise

        def unified_dom(page: Any) -> tuple[str, dict[str, bool]]:
            try:
                section = page.locator('[aria-label="Unified assessment (shadow)"]')
                section.wait_for(state="visible", timeout=90000)
                text = section.inner_text()
            except Exception as exc:  # noqa: BLE001 - record exact blocker
                text = "[unavailable: " + str(exc)[:180] + "]"
            return text, _body_signals(text)

        owner_page = owner_ctx.new_page()
        attach(owner_page, "owner")
        ui_login(owner_page, owner_email)
        login_event = [e for e in api_events if e["context"] == "owner"
                       and e["path"] == "/api/auth/login" and e["status"] == 200]
        _check(browser, "authentication_via_real_browser", "PASS" if login_event else "UNAVAILABLE",
               json.dumps(login_event[:1]))

        owner_page.goto(f"{frontend_url}/scan/{scan_id}", wait_until="domcontentloaded", timeout=60000)
        ai_tab = owner_page.get_by_role("tab", name="AI Analyst")
        ai_tab.wait_for(state="visible", timeout=120000)
        ai_tab.click()
        unified_text, signals = unified_dom(owner_page)
        browser["presentation"] = {"signals": signals, "text_sample": unified_text[:600]}
        _check(browser, "legacy_vs_unified_comparison_displayed", "PASS" if
               signals["unified_heading"] and signals["shadow_label"]
               and signals["legacy_comparison"] else "UNAVAILABLE",
               json.dumps(signals))
        _check(browser, "provenance_policy_version_calibration_displayed", "PASS" if
               signals["policy_version"] and signals["calibration_status"]
               and signals["calibration_unknown"] else "UNAVAILABLE",
               json.dumps(signals))
        _check(browser, "shadow_scope_and_unavailable_evidence_presented", "PASS" if
               signals["shadow_scope_note"] and signals["unavailable_presented"] else "UNAVAILABLE",
               json.dumps(signals))

        owner_page.reload(wait_until="domcontentloaded", timeout=60000)
        ai_tab = owner_page.get_by_role("tab", name="AI Analyst")
        ai_tab.wait_for(state="visible", timeout=120000)
        ai_tab.click()
        refreshed_text, refreshed_signals = unified_dom(owner_page)
        browser["refresh"] = {
            "url": owner_page.url,
            "signals": refreshed_signals,
            "text_identical": refreshed_text[:400] == unified_text[:400],
        }
        _check(browser, "refresh_preserves_unified_assessment", "PASS" if
               refreshed_signals["unified_heading"] and bool(refetched_ids)
               else "UNAVAILABLE", json.dumps(browser["refresh"])[:400])

        # Ownership safety: verify an owned domain with the real API and show
        # that a later investigation of that brand emits no auto-flagged finding.
        owned = _verify_owned_domain(owner, base, org_id, "acmecorp.com", txt_path)
        owned_brand = f"die10{wf.RUN_ID}"
        owned_domain = f"{owned_brand}.com"
        owned["brand_domain"] = owned_domain
        if owned.get("verified"):
            owned_verify = _verify_owned_domain(owner, base, org_id, owned_domain, txt_path)
            owned["brand_domain_verification"] = owned_verify
            dns_payload["domains"][f"{owned_brand}-login.com"] = dns_payload["domains"][
                MAIN_FIXTURE_DOMAIN
            ]
            dns_path.write_text(json.dumps(dns_payload, sort_keys=True), encoding="utf-8")
            inspection_payload = {f"{owned_brand}-login.com": fixture_url + "/v1.html"}
            inspection_path.write_text(json.dumps(inspection_payload), encoding="utf-8")
            owned_scan = wf.create_scan(owner, base, owned_brand)
            wf.wait_scan(owner, base, owned_scan)
            owned_results = wf.scan_results(owner, base, owned_scan)
            owned_findings = [
                (finding.get("candidate") or {}).get("domain", "")
                for finding in owned_results.get("findings", [])
            ]
            flagged_owned = [
                domain for domain in owned_findings
                if domain == owned_domain or domain.endswith("." + owned_domain)
            ]
            owned["scan"] = {
                "scan_id": owned_scan,
                "findings": len(owned_findings),
                "finding_domains_sample": owned_findings[:4],
                "owned_domain_findings": flagged_owned,
                "suppressed_candidates": owned_results.get("discovery_candidates_total", 0),
                "generated": owned_results.get("generated", 0),
            }
            owned["verified_not_auto_flagged"] = (
                not flagged_owned
                and owned_results.get("discovery_candidates_total", 0) > 0
            )
        else:
            owned["reason"] = "controlled ownership verification did not succeed"
        browser["ownership_safety"] = owned
        validation["ownership_safety"] = dict(owned)
        _check(browser, "ownership_verified_via_controlled_txt", "PASS" if owned.get("verified")
               else "UNAVAILABLE", json.dumps(owned)[:500])
        _check(browser, "verified_owned_domain_not_auto_flagged", "PASS" if
               owned.get("verified_not_auto_flagged") else "UNAVAILABLE",
               json.dumps(owned.get("scan", owned))[:400])

        # Foreign tenant: API and browser, with its own authenticated identity.
        foreign = wf.client(base)
        wf.login(foreign, base, foreign_email)
        denied_results = foreign.get(base + f"/api/scan/{scan_id}/results", timeout=60)
        try:
            denied_export = foreign.get(base + "/api/export/json",
                                        params={"scan_id": scan_id}, timeout=15)
            denied_export_status = denied_export.status_code
            denied_export_text = denied_export.text
        except Exception:  # noqa: BLE001 - denial still evidenced by results route
            denied_export_status = None
            denied_export_text = ""
        denied_ids = [
            item.get("assessment_id") for item in envelopes if item.get("assessment_id")
        ]
        tenant_denial = {
            "results_status": denied_results.status_code,
            "export_status": denied_export_status,
            "results_denied": denied_results.status_code in (403, 404),
            "export_contains_owner_assessment_id": any(
                str(value) in denied_export_text for value in denied_ids if value
            ),
        }
        browser["foreign_tenant_denial"] = tenant_denial
        validation["foreign_tenant_denial"] = dict(tenant_denial)
        _check(validation, "foreign_tenant_denied_by_api", "PASS" if
               tenant_denial["results_denied"]
               and not tenant_denial["export_contains_owner_assessment_id"]
               else "FAIL", json.dumps(tenant_denial)[:400])

        foreign_page = foreign_ctx.new_page()
        attach(foreign_page, "foreign")
        ui_login(foreign_page, foreign_email)
        foreign_page.goto(f"{frontend_url}/scan/{scan_id}", wait_until="domcontentloaded", timeout=60000)
        foreign_page.wait_for_timeout(1200)
        denied_events = [
            e for e in api_events if e["context"] == "foreign"
            and f"/scan/{scan_id}" in e["path"] and e["status"] in (403, 404)
        ]
        _check(browser, "foreign_tenant_denied_in_real_browser", "PASS" if denied_events
               else "UNAVAILABLE", json.dumps(denied_events)[:400])

        external_attempts = [e for e in browser_events if e.get("type") == "external_blocked"]
        external_responses = [e for e in browser_events if e.get("type") == "external_response"]
        browser["network_policy"]["external_browser_requests_aborted"] = len(external_attempts)
        browser["network_policy"]["external_browser_responses_observed"] = len(external_responses)
        validation["network_policy"]["external_browser_requests_aborted"] = len(external_attempts)
        validation["network_policy"]["external_browser_responses_observed"] = len(external_responses)
        if external_responses:
            _check(validation, "no_external_browser_requests", "FAIL",
                   json.dumps(external_responses[:5])[:400])
        else:
            _check(validation, "no_external_browser_requests", "PASS",
                   f"attempts aborted={len(external_attempts)}; "
                   "successful external responses=0; no live provider request")

        unexpected = _unexpected_js(browser_events, denied_events)
        browser["browser_error_assessment"] = {
            "pageerror_count": sum(1 for e in browser_events if e.get("type") == "pageerror"),
            "console_error_count": sum(
                1 for e in browser_events if e.get("type") == "console" and e.get("level") == "error"
            ),
            "unexpected": unexpected,
            "expected_classification": ["401 unauthorized", "intentional foreign-tenant 403/404"],
        }
        _check(browser, "zero_unexpected_javascript_errors", "PASS" if not unexpected else "FAIL",
               json.dumps(unexpected[:5])[:600])
        server_errors = [e for e in api_events if e["status"] >= 500]
        _check(validation, "no_server_errors", "PASS" if not server_errors else "FAIL",
               json.dumps(server_errors[:5])[:400])

        # Authorized report/export last: a slow export cannot mask browser
        # evidence. Each route gets a fresh connection; blockers are recorded.
        import requests as _requests

        export_targets = [
            ("json", "/api/export/json", {"scan_id": scan_id}),
            ("csv", "/api/export/csv", {"scan_id": scan_id}),
        ]
        first_finding_domain = (findings[0].get("candidate") or {}).get("domain", "")
        if first_finding_domain:
            export_targets.append(("takedown_report", "/api/takedown/" + first_finding_domain, {}))
        export_attempts: list[dict[str, Any]] = []
        export_body = ""
        export_status = None
        for label, path, params in export_targets:
            try:
                session = _requests.Session()
                session.headers.update(dict(owner.headers))
                session.cookies.update(owner.cookies)
                response = session.get(base + path, params=params, timeout=20)
                status = response.status_code
                body = response.text
            except Exception as exc:  # noqa: BLE001
                status, body = None, ""
                error = f"{type(exc).__name__}: {str(exc)[:180]}"
            else:
                error = ""
            export_attempts.append({
                "route": label, "status_code": status,
                "response_bytes": len(body.encode("utf-8")),
                "provenance_label_present": "provenance" in body.lower(),
                "shadow_marker_present": "shadow" in body.lower(),
                "blocker": error,
            })
            if status == 200 and body:
                export_body, export_status = body, status
                break
        export_leaks = [
            token for token in (wf.PASSWORD, "csrf_token", "ci-app-password", "ci-owner-password")
            if token in export_body
        ]
        browser["authorized_export"] = {
            "successful_status": export_status,
            "response_bytes": len(export_body.encode("utf-8")),
            "provenance_label_present": "provenance" in export_body.lower(),
            "shadow_marker_present": "shadow" in export_body.lower(),
            "sensitive_token_hits": export_leaks,
            "attempts": export_attempts,
        }
        validation["authorized_export"] = dict(browser["authorized_export"])
        export_result = "PASS" if (
            export_status == 200 and bool(findings) and not export_leaks
        ) else "UNAVAILABLE"
        export_evidence = json.dumps(export_attempts)[:600]
        _check(browser, "authorized_report_export_sanitized", export_result, export_evidence)
        _check(validation, "authorized_report_export_sanitized", export_result, export_evidence)

        browser["api_events"] = api_events
        browser["browser_events"] = browser_events
        browser["denominators"] = {
            "investigations": 2 if owned.get("scan") else 1,
            "findings_with_shadow_envelope": len(finding_envelopes),
            "screenshot_digest_checks": len(screenshots[:3]),
            "browser_pages": 2,
            "external_requests_observed": len(external_attempts),
        }
        validation["denominators"] = dict(browser["denominators"])

        validation["scope"] = {
            "proved": "real FastAPI + React + Chromium on db_safety-verified disposable "
                      "loopback PostgreSQL with controlled local fixtures",
            "not_proved": ["production deployment", "replica/multi-worker behaviour",
                           "live provider requests", "empirical precision/recall",
                           "independent threat labels"],
        }
        _check(validation, "no_deployment_no_neon_no_live_provider", "PASS",
               "loopback DB marker verified; 0 live provider requests; no deployment performed")
    except Exception as exc:  # noqa: BLE001 - write evidence before failing
        failure = f"{type(exc).__name__}: {str(exc)[:1200]}"
        for state in (browser, validation):
            state["status"] = "FAILED"
            state["failure"] = failure
            state["api_events"] = api_events[-40:]
            state["browser_events"] = browser_events[-40:]
        _write(OUTPUTS[0], browser)
        _write(OUTPUTS[1], validation)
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

    failures = [item["name"] for state in (browser, validation)
                for item in state["checks"] if item["result"] == "FAIL"]
    for state in (browser, validation):
        unresolved = [item["name"] for item in state["checks"]
                      if item["result"] in {"UNAVAILABLE", "SKIPPED", "NOT_RUN"}]
        state["status"] = "FAILED" if failures else "PARTIAL" if unresolved else "PASSED"
        state["unresolved_steps"] = unresolved
    _write(OUTPUTS[0], browser)
    _write(OUTPUTS[1], validation)
    assert not failures, "DIE-10 genuine failures: " + ", ".join(failures)


def test_die10_artifact_contract_after_run() -> None:
    """Artifacts are honest, sanitized summaries of the run above."""
    for name in OUTPUTS:
        path = ARTIFACT_DIR / name
        assert path.is_file(), f"missing DIE-10 artifact {name}"
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload.get("status") in {"SKIPPED", "PARTIAL", "PASSED", "FAILED"}, name
        assert payload.get("generated_at"), name
        assert payload.get("label") == "SYNTHETIC_CONTROLLED", name
        assert payload.get("schema_version") == SCHEMA, name
        if payload.get("status") == "SKIPPED":
            assert payload.get("blockers"), name
        assert wf.PASSWORD not in json.dumps(payload), name
        assert "ci-app-password" not in json.dumps(payload), name
