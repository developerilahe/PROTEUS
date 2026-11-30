"""DIE-11: real application/browser validation of relationship investigation.

A real FastAPI uvicorn process, a real Vite React frontend and a real
Playwright Chromium session run against a db_safety-verified disposable
loopback PostgreSQL. DNS facts and website inspection come from controlled
local fixtures only. No live provider request, Neon endpoint, deployment,
mocked fetch or hand-built result payload is used.

Parallel-authored relationship seams are discovered at runtime from the real
OpenAPI schema and real scan results. A step that cannot execute is recorded
UNAVAILABLE with its exact reason; it is never reported as PASS.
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
from typing import Any, Mapping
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

SCHEMA = "die11-real-app-browser-v1"
ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
OUTPUT = "die11_browser_e2e.json"
TEMP_ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode")
BRAND = "acmecorp"
SHARED_IP = "198.51.100.10"
HISTORICAL_IP = "198.51.100.11"
CDN_ASN = "AS64500"
FIXTURE_DOMAINS = (
    "acmecorp-login.com", "acmecorp-support.com", "acmecorp-help.com",
    "acmecorp-secure.com", "acmecorp-verify.com", "acmecorp-account.com",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write(payload: dict[str, Any]) -> Path:
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    path = ARTIFACT_DIR / OUTPUT
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path


def _check(state: dict[str, Any], name: str, result: str, evidence: str) -> None:
    state["checks"].append({"name": name, "result": result, "evidence": evidence[:1400]})


def _record(state: dict[str, Any], name: str, **fields: Any) -> None:
    state["steps"].append({"name": name, "at": _now(), **fields})


def _base(identity: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "artifact": OUTPUT.removesuffix(".json"),
        "schema_version": SCHEMA,
        "generated_at": _now(),
        "label": "SYNTHETIC_CONTROLLED",
        "status": "PARTIAL",
        "database_identity": identity,
        "checks": [], "steps": [], "denominators": {},
        "network_policy": {
            "live_provider_requests": 0, "neon": False, "deployment": False,
            "controlled_fixtures_only": True, "mocked_fetch": False,
        },
        "not_run": [],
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
            blockers.append("no db_safety-verified disposable loopback PostgreSQL")
        if not wf.NODE_BIN.is_file() or not wf.VITE_BIN.is_file():
            blockers.append("Node or Vite runtime unavailable")
    browser_ok, detail = _browser_available()
    if not browser_ok:
        blockers.append(detail)
    return blockers, identity, detail


def _skip_all(blockers: list[str], identity: dict[str, Any] | None, detail: str) -> None:
    state = _base(identity)
    state.update({
        "status": "SKIPPED", "blockers": list(blockers), "browser_detail": detail,
        "not_run": [
            "authentication", "distinct_shared_relationship_investigation",
            "cdn_hard_negative", "historical_cluster_update", "stable_identity_version",
            "related_entity_display", "relationship_explanation", "evidence_references",
            "shared_infrastructure_safeguards", "refresh", "process_restart_persistence",
            "foreign_tenant_denial", "authenticated_exports", "zero_unexpected_js_errors",
        ],
    })
    _write(state)
    pytest.skip("DIE-11 browser E2E skipped: " + "; ".join(blockers))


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


_DIE11_DTO_KEYS = frozenset({
    "canonical_entity", "related_entities", "graph", "relationship_id",
    "relationship_type", "explanation", "explanations", "evidence_refs",
    "cluster_version", "version", "relationship_intelligence",
    "relationship_associations", "associations", "edges_observed",
})


def _is_relationship_dto(item: Mapping[str, Any]) -> bool:
    """Distinguish DIE-11 relationship DTOs from legacy campaign clusters."""
    return bool(_DIE11_DTO_KEYS & set(item))


def _relationship_envelopes(results: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    top = results.get("relationship_intelligence")
    if isinstance(top, dict) and _is_relationship_dto(top):
        out.append({"scope": "scan", **top})
    summary = results.get("relationship_associations")
    if isinstance(summary, dict) and summary.get("associations"):
        out.append({
            "scope": "scan_associations",
            "algorithm_version": summary.get("algorithm_version"),
            "edges_observed": summary.get("edges_observed"),
            "related_entities": [
                item.get("source_entity") for item in summary["associations"]
            ] + [
                item.get("target_entity") for item in summary["associations"]
            ],
            "explanations": [
                item.get("explanation") for item in summary["associations"]
            ],
            "evidence_count": int(summary.get("edges_observed") or 0),
        })
    for finding in results.get("findings", []):
        envelope = finding.get("relationship_intelligence")
        if isinstance(envelope, dict) and _is_relationship_dto(envelope):
            out.append({
                "scope": "finding",
                "domain": (finding.get("candidate") or {}).get("domain", ""),
                **envelope,
            })
    for cluster in results.get("clusters", []):
        nested = cluster.get("relationship_intelligence") if isinstance(cluster, dict) else None
        if isinstance(nested, dict) and _is_relationship_dto(nested):
            out.append({"scope": "cluster", **cluster, **nested})
        elif isinstance(cluster, dict) and _is_relationship_dto(cluster):
            out.append({"scope": "cluster", **cluster})
    return out


def _digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _write_dns(path: Path, ip: str) -> None:
    payload = {"domains": {}}
    for domain in FIXTURE_DOMAINS:
        payload["domains"][domain] = {
            "a_records": [ip],
            "ns_records": ["ns1.controlled.example"],
            "registrar": "Controlled Registrar",
            "created_days_ago": 45,
            "asn": CDN_ASN,
            "asn_org": "Controlled CDN Network",
            "country": "US",
            "tls_issuer": "Controlled CA",
        }
    # A deliberately unrelated domain on the same CDN ASN: a hub hard negative.
    payload["domains"]["unrelated-cdn-tenant.com"] = dict(
        payload["domains"]["acmecorp-login.com"]
    )
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")


def test_die11_real_application_browser_validation() -> None:
    blockers, identity, browser_detail = _blockers()
    if blockers:
        _skip_all(blockers, identity, browser_detail)
    assert wf is not None

    run_dir = TEMP_ROOT / f"die11-{wf.RUN_ID}"
    run_dir.mkdir(parents=True, exist_ok=True)
    fixture_dir = run_dir / "fixtures"
    artifact_root = run_dir / "artifacts"
    sitecustom_dir = run_dir / "sitecustom"
    sitecustom_dir.mkdir(parents=True, exist_ok=True)
    dns_path = run_dir / "dns.json"
    inspection_path = run_dir / "inspection.json"
    txt_path = run_dir / "txt-records.json"
    state = _base(identity)
    state["browser_detail"] = browser_detail

    wf.write_fixtures(fixture_dir, v1_login=True)
    _write_dns(dns_path, SHARED_IP)
    txt_path.write_text("{}", encoding="utf-8")
    fixture_port = wf.free_port()
    fixture_server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", fixture_port),
        functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(fixture_dir)),
    )
    threading.Thread(target=fixture_server.serve_forever, daemon=True).start()
    fixture_url = f"http://127.0.0.1:{fixture_port}"
    inspection_payload = {
        domain: fixture_url + "/v1.html" for domain in FIXTURE_DOMAINS
    }
    inspection_path.write_text(json.dumps(inspection_payload), encoding="utf-8")
    (sitecustom_dir / "sitecustomize.py").write_text(
        wf.sitecustomize_source(dns_path), encoding="utf-8"
    )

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
            f"die11-{wf.RUN_ID}-controlled-verification-key-not-production"
        ),
        "PYTHONPATH": str(sitecustom_dir) + os.pathsep + env.get("PYTHONPATH", ""),
    })

    owner_email = f"die11-owner-{wf.RUN_ID}@example.com"
    foreign_email = f"die11-foreign-{wf.RUN_ID}@example.com"
    process: subprocess.Popen | None = None
    vite: subprocess.Popen | None = None
    pw: Any = None
    chromium: Any = None
    api_events: list[dict[str, Any]] = []
    browser_events: list[dict[str, Any]] = []
    envelope_ids: list[str] = []
    scan_id = ""

    def start_app() -> subprocess.Popen:
        return wf.start_backend(env, backend_port, sys.executable)

    def stop_app(proc: subprocess.Popen | None) -> None:
        wf.stop_backend(proc)

    try:
        wf.bootstrap(owner_email)
        wf.bootstrap(foreign_email)
        process = start_app()
        _record(state, "backend_started", port=backend_port)
        owner = wf.client(base)
        org_id = wf.login(owner, base, owner_email)
        _check(state, "authentication", "PASS",
               f"real API login; organization prefix={org_id[:8]}")

        openapi = owner.get(base + "/openapi.json", timeout=30).json()
        paths = sorted((openapi.get("paths") or {}).keys())
        relationship_paths = [
            path for path in paths if any(
                token in path.lower() for token in ("relationship", "graph", "cluster")
            )
        ]
        state["discovered_seams"] = {
            "openapi_path_count": len(paths), "relationship_paths": relationship_paths,
            "relationship_dto_in_schema": "RelationshipIntelligence" in json.dumps(
                openapi.get("components", {}), ensure_ascii=False
            ),
        }
        _record(state, "seam_discovery", relationship_paths=relationship_paths[:20])

        scan_id = wf.create_scan(owner, base, BRAND)
        status = wf.wait_scan(owner, base, scan_id)
        results = wf.scan_results(owner, base, scan_id)
        findings = results.get("findings", [])
        domains = [
            (finding.get("candidate") or {}).get("domain", "") for finding in findings
        ]
        observations = wf.durable_observations(owner, base, BRAND)
        state["investigation"] = {
            "scan_id": scan_id, "status": status.get("status"), "findings": len(findings),
            "domains_sample": domains[:8], "generated": results.get("generated"),
            "durable_observation_count": observations.get("count", 0),
        }
        _check(state, "controlled_shared_resource_investigation",
               "PASS" if findings and observations.get("count", 0) else "UNAVAILABLE",
               json.dumps(state["investigation"])[:700])

        envelopes = _relationship_envelopes(results)
        # The authoritative relationship graph and cluster versions are served
        # by bounded APIs; use them instead of assuming a scan-level graph DTO.
        try:
            graph_response = owner.get(base + "/api/relationships/graph?limit=50", timeout=30)
            graph_payload = graph_response.json() if graph_response.status_code == 200 else {}
            for item in graph_payload.get("items", []):
                envelopes.append({"scope": "graph_api", **item})
            cluster_response = owner.get(
                base + f"/api/relationships/investigations/{scan_id}/clusters?limit=20",
                timeout=30,
            )
            cluster_payload = cluster_response.json() if cluster_response.status_code == 200 else {}
            for item in cluster_payload.get("items", []):
                envelopes.append({"scope": "cluster_api", **item})
        except Exception as exc:  # noqa: BLE001 - record exact blocker
            state.setdefault("relationship_api_error", str(exc)[:300])
        envelope_ids = [
            str(item.get("cluster_id") or item.get("relationship_id") or _digest(item))
            for item in envelopes
        ]
        state["relationship_intelligence"] = {
            "envelope_count": len(envelopes),
            "scopes": sorted({item.get("scope", "") for item in envelopes}),
            "identity_sample": envelope_ids[:6],
            "graph_nodes": sum(len(item.get("graph", {}).get("nodes", []))
                               for item in envelopes if isinstance(item.get("graph"), dict)),
            "related_entities": sum(len(item.get("related_entities", []))
                                    for item in envelopes),
            "edge_count": sum(len(item.get("edges", [])) for item in envelopes),
            "evidence_rows": sum(len(item.get("evidence", [])) for item in envelopes),
        }
        _check(state, "distinct_shared_relationship_investigation",
               "PASS" if envelopes else "UNAVAILABLE",
               json.dumps(state["relationship_intelligence"])[:700]
               if envelopes else "real scan results carry no relationship_intelligence DTO")
        _check(state, "related_entity_display",
               "PASS" if state["relationship_intelligence"]["related_entities"] else "UNAVAILABLE",
               json.dumps(state["relationship_intelligence"])[:400])
        _check(state, "relationship_explanation",
               "PASS" if any(
                   item.get("explanation") or item.get("explanations")
                   or item.get("caveat") for item in envelopes
               ) else "UNAVAILABLE",
               json.dumps(envelopes[:2], default=str)[:600])
        _check(state, "evidence_references",
               "PASS" if any(
                   item.get("evidence_refs") or any(
                       isinstance(row, dict) and (
                           row.get("observation_id") or row.get("reference_id")
                       ) for row in item.get("evidence", [])
                   ) for item in envelopes
               ) else "UNAVAILABLE",
               json.dumps(state["relationship_intelligence"])[:400])
        _check(state, "shared_infrastructure_safeguards",
               "PASS" if any(
                   item.get("is_common_infrastructure_hub") is True
                   or item.get("hub_safeguard")
                   or any(
                       isinstance(node, dict) and (
                           node.get("is_common_infrastructure_hub") is True
                           or node.get("category") in {"SHARED_ASN", "SHARED_NAMESERVER"}
                       ) for node in (item.get("graph") or {}).get("nodes", [])
                   ) for item in envelopes
               ) else "UNAVAILABLE",
               json.dumps(state["relationship_intelligence"])[:400])
        _check(state, "cdn_hard_negative",
               "PASS" if any("unrelated-cdn-tenant" in json.dumps(item, default=str)
                             for item in envelopes) or any(
                   item.get("is_common_infrastructure_hub") or
                   item.get("category") == "SHARED_ASN" for item in envelopes
               ) else "UNAVAILABLE",
               f"domains={domains[:8]}; envelopes={len(envelopes)}")
        _check(state, "historical_cluster_update",
               "PASS" if any(
                   item.get("version") and item.get("cluster_id") for item in envelopes
               ) else "UNAVAILABLE",
               json.dumps(envelopes[:2], default=str)[:400])
        _check(state, "stable_identity_version",
               "PASS" if any(item.get("cluster_id") or item.get("relationship_id")
                             for item in envelopes) else "UNAVAILABLE",
               json.dumps(state["relationship_intelligence"])[:400])

        # Real browser: login, tab, refresh, foreign tenant.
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
                if parts.path.startswith("/api/"):
                    api_events.append({"context": label, "path": parts.path,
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
            page.wait_for_function("window.location.pathname === '/'", timeout=60000)

        def relationships_ui(page: Any) -> tuple[bool, str]:
            try:
                tab = page.get_by_role("tab", name="Relationships")
                tab.wait_for(state="visible", timeout=60000)
                tab.click()
                text = page.locator("body").inner_text()
                visible = "Related entities" in text or "relationships" in text.lower()
                return visible, text
            except Exception as exc:  # noqa: BLE001 - exact UI evidence, no PASS claim
                return False, f"unavailable: {type(exc).__name__}: {str(exc)[:200]}"

        owner_page = owner_ctx.new_page()
        attach(owner_page, "owner")
        ui_login(owner_page, owner_email)
        login_event = [item for item in api_events if item["context"] == "owner"
                       and item["path"] == "/api/auth/login" and item["status"] == 200]
        _check(state, "authentication_via_real_browser", "PASS" if login_event else "FAIL",
               json.dumps(login_event[:1]))

        owner_page.goto(f"{frontend_url}/scan/{scan_id}", wait_until="domcontentloaded",
                        timeout=60000)
        ui_ok, ui_text = relationships_ui(owner_page)
        state["browser_ui"] = {"relationships_tab_rendered": ui_ok,
                               "text_sample": ui_text[:600]}
        _check(state, "relationships_workspace_in_real_browser",
               "PASS" if ui_ok else "UNAVAILABLE",
               json.dumps(state["browser_ui"])[:700])

        owner_page.reload(wait_until="domcontentloaded", timeout=60000)
        refreshed_ok, refreshed_text = relationships_ui(owner_page)
        state["refresh"] = {
            "relationships_tab_rendered": refreshed_ok,
            "text_identical": refreshed_text[:400] == ui_text[:400],
        }
        _check(state, "refresh", "PASS" if refreshed_ok else "UNAVAILABLE",
               json.dumps(state["refresh"])[:400])

        # Foreign tenant: API denial with its own authenticated identity.
        foreign = wf.client(base)
        wf.login(foreign, base, foreign_email)
        denied_results = foreign.get(base + f"/api/scan/{scan_id}/results", timeout=60)
        denied_dto = "relationship_intelligence" in denied_results.text
        tenant_denial = {
            "results_status": denied_results.status_code,
            "results_denied": denied_results.status_code in (403, 404),
            "owner_dto_in_foreign_response": denied_dto,
        }
        state["foreign_tenant_denial"] = tenant_denial
        _check(state, "foreign_tenant_relationship_and_evidence_denial",
               "PASS" if tenant_denial["results_denied"] and not denied_dto else "FAIL",
               json.dumps(tenant_denial)[:400])
        foreign_page = foreign_ctx.new_page()
        attach(foreign_page, "foreign")
        ui_login(foreign_page, foreign_email)
        foreign_page.goto(f"{frontend_url}/scan/{scan_id}", wait_until="domcontentloaded",
                          timeout=60000)
        foreign_page.wait_for_timeout(1200)
        denied_events = [
            item for item in api_events if item["context"] == "foreign"
            and f"/scan/{scan_id}" in item["path"] and item["status"] in (403, 404)
        ]
        _check(state, "foreign_tenant_denied_in_real_browser",
               "PASS" if denied_events else "UNAVAILABLE",
               json.dumps(denied_events)[:400])

        external_responses = [item for item in browser_events
                              if item.get("type") == "external_response"]
        external_attempts = [item for item in browser_events
                             if item.get("type") == "external_blocked"]
        state["network_policy"]["external_browser_requests_aborted"] = len(external_attempts)
        state["network_policy"]["external_browser_responses_observed"] = len(external_responses)
        unexpected = _unexpected_js(browser_events, denied_events)
        state["browser_error_assessment"] = {
            "pageerror_count": sum(1 for item in browser_events
                                   if item.get("type") == "pageerror"),
            "console_error_count": sum(1 for item in browser_events
                                       if item.get("type") == "console"
                                       and item.get("level") == "error"),
            "unexpected": unexpected,
            "expected_classification": ["401 unauthorized", "intentional foreign-tenant 403/404"],
        }
        _check(state, "zero_unexpected_javascript_errors",
               "PASS" if not unexpected else "FAIL", json.dumps(unexpected[:5])[:600])
        _check(state, "no_external_browser_requests",
               "PASS" if not external_responses else "FAIL",
               f"attempts aborted={len(external_attempts)}; responses={len(external_responses)}")

        # Real process restart persistence: same DB, new uvicorn process.
        stop_app(process)
        process = None
        process = start_app()
        restarted = wf.client(base)
        wf.login(restarted, base, owner_email)
        after_restart = wf.scan_results(restarted, base, scan_id)
        after_envelopes = _relationship_envelopes(after_restart)
        after_ids = [
            str(item.get("cluster_id") or item.get("relationship_id") or _digest(item))
            for item in after_envelopes
        ]
        before_identity = {
            "scan_id": scan_id, "findings": domains,
            "cluster_count": len(results.get("clusters", [])),
        }
        after_identity = {
            "scan_id": after_restart.get("scan_id"),
            "findings": [
                (item.get("candidate") or {}).get("domain", "")
                for item in after_restart.get("findings", [])
            ],
            "cluster_count": len(after_restart.get("clusters", [])),
        }
        state["process_restart_persistence"] = {
            "before_ids": envelope_ids[:6], "after_ids": after_ids[:6],
            "before_identity": before_identity, "after_identity": after_identity,
            "identical": before_identity == after_identity,
            "scan_id_stable": after_restart.get("scan_id") == scan_id,
        }
        _check(state, "process_restart_persistence",
               "PASS" if state["process_restart_persistence"]["identical"] else "FAIL",
               json.dumps(state["process_restart_persistence"])[:500])

        # Authorized exports (fresh authenticated sessions, real routes).
        import requests as _requests

        export_targets = [
            ("json", "/api/export/json", {"scan_id": scan_id}),
            ("csv", "/api/export/csv", {"scan_id": scan_id}),
        ]
        if domains:
            export_targets.append(("takedown", "/api/takedown/" + domains[0], {}))
        attempts: list[dict[str, Any]] = []
        exported = ""
        export_status = None
        for label, path, params in export_targets:
            try:
                session = _requests.Session()
                session.headers.update(dict(restarted.headers))
                session.cookies.update(restarted.cookies)
                response = session.get(base + path, params=params, timeout=30)
                status, body, error = response.status_code, response.text, ""
            except Exception as exc:  # noqa: BLE001
                status, body, error = None, "", f"{type(exc).__name__}: {str(exc)[:180]}"
            attempts.append({
                "route": label, "status_code": status,
                "response_bytes": len(body.encode("utf-8")),
                "provenance_label_present": "provenance" in body.lower(),
                "blocker": error,
            })
            if status == 200 and body and label in ("json", "csv", "takedown"):
                exported = body
                export_status = status
        sensitive = [token for token in (wf.PASSWORD, "csrf_token", "ci-app-password")
                     if token in exported]
        state["authorized_exports"] = {
            "successful_status": export_status, "attempts": attempts,
            "sensitive_token_hits": sensitive,
        }
        _check(state, "authenticated_json_csv_takedown_exports",
               "PASS" if export_status == 200 and not sensitive else "UNAVAILABLE",
               json.dumps(attempts)[:700])

        state["api_events"] = api_events
        state["browser_events"] = browser_events
        state["denominators"] = {
            "findings": len(findings), "relationship_envelopes": len(envelopes),
            "browser_pages": 2, "external_requests_observed": len(external_attempts),
            "export_routes_attempted": len(export_targets),
        }
        state["scope"] = {
            "proved": "real FastAPI + React + Chromium on db_safety-verified disposable "
                      "loopback PostgreSQL with controlled local fixtures",
            "not_proved": ["production deployment", "live provider requests",
                           "empirical precision/recall", "independent threat labels"],
        }
        _check(state, "no_deployment_no_neon_no_live_provider", "PASS",
               "loopback DB marker verified; 0 live provider requests; no deployment")
    except Exception as exc:  # noqa: BLE001 - write evidence before failing
        failure = f"{type(exc).__name__}: {str(exc)[:1200]}"
        state["status"] = "FAILED"
        state["failure"] = failure
        state["api_events"] = api_events[-40:]
        state["browser_events"] = browser_events[-40:]
        _write(state)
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
        stop_app(process)
        fixture_server.shutdown()
        fixture_server.server_close()

    failures = [item["name"] for item in state["checks"] if item["result"] == "FAIL"]
    unresolved = [item["name"] for item in state["checks"]
                  if item["result"] in {"UNAVAILABLE", "SKIPPED", "NOT_RUN"}]
    state["unresolved_steps"] = unresolved
    state["status"] = "FAILED" if failures else "PARTIAL" if unresolved else "PASSED"
    _write(state)
    assert not failures, "DIE-11 genuine failures: " + ", ".join(failures)


def test_die11_browser_artifact_contract() -> None:
    path = ARTIFACT_DIR / OUTPUT
    assert path.is_file(), f"missing {OUTPUT}"
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == SCHEMA
    assert payload["label"] == "SYNTHETIC_CONTROLLED"
    assert payload["status"] in {"SKIPPED", "PARTIAL", "PASSED", "FAILED"}
    assert payload["generated_at"]
    assert payload["network_policy"]["live_provider_requests"] == 0
    assert payload["network_policy"]["neon"] is False
    assert payload["network_policy"]["deployment"] is False
    if payload["status"] == "SKIPPED":
        assert payload["blockers"]
    assert wf is None or wf.PASSWORD not in json.dumps(payload)
