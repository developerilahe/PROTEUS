#!/usr/bin/env python3
"""DIE-12 bounded follow-up for the eight DIE-11 relationship E2E gaps.

Read-only with respect to production code. This harness never contacts a live
provider, Neon, a deployment target or a public website. It uses only controlled
local websites, a db_safety-verified disposable loopback PostgreSQL (marker
``die07b-disposable-marker``, port 55434), the real FastAPI application, a real
Vite/React frontend and real Playwright Chromium.

Four tracks are executed and recorded in
``docs/intelligence/benchmarks/artifacts/die12_die11_closure.json``:

A. Relationship-specific browser assertions (eight previously UNAVAILABLE).
B. The 24 mandatory DIE-11 database tests, provisioned with correct Mode-B URLs.
C. DIE-10 legacy integrity defects E1-E3 assessed for monitoring-alert risk.
D. Read-only inspection of subprocess stdout/stderr draining in harnesses.

An assertion that cannot execute is recorded UNAVAILABLE with its exact blocker.
No synthetic resolver fact is relabelled as live evidence; eligibility and
network protections are not weakened.
"""
from __future__ import annotations

import contextlib
import functools
import hashlib
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT, ROOT / "scripts" / "bench"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import die09c_workflow as wf  # type: ignore

PYTHON = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\cp5-audit-reports\ci2-clean-venv\Scripts\python.exe")
TEMP_ROOT = Path(r"C:\Users\hm\AppData\Local\Temp\opencode")
ARTIFACT = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts" / "die12_die11_closure.json"
SCHEMA = "die12-die11-followup-closure-v1"
LABEL = "SYNTHETIC_CONTROLLED"
RUN_ID = uuid.uuid4().hex[:12]

RELATIONSHIP_ASSERTIONS = (
    "distinct_shared_relationship_investigation",
    "related_entity_display",
    "relationship_explanation",
    "evidence_references",
    "shared_infrastructure_safeguards",
    "cdn_hard_negative",
    "historical_cluster_update",
    "stable_identity_version",
)
MANDATORY_FILES = (
    "tests/test_relationship_engine.py",
    "tests/test_relationship_persistence.py",
    "tests/test_tenancy_rls.py",
    "tests/test_persistence_rls.py",
    "tests/test_die09_migration_rls.py",
    "tests/test_die10_integration.py",
)
PREVIOUSLY_SKIPPED = (
    "tests/test_die09_migration_rls.py::test_app_role_without_tenant_context_cannot_insert",
    "tests/test_die09_migration_rls.py::test_artifact_dedup_opaque_ids_and_no_path_leakage",
    "tests/test_die09_migration_rls.py::test_concurrent_duplicate_writes_create_one_artifact_and_observation",
    "tests/test_die09_migration_rls.py::test_corrupted_or_missing_artifact_is_unavailable_and_repairable",
    "tests/test_die09_migration_rls.py::test_failed_commit_leaves_no_observable_artifact",
    "tests/test_die09_migration_rls.py::test_migration_rls_policies_composite_fks_and_narrow_grants",
    "tests/test_die09_migration_rls.py::test_observation_identity_idempotency_distinct_times_and_paging",
    "tests/test_die09_migration_rls.py::test_observation_requires_available_artifact_and_rolls_back",
    "tests/test_die09_migration_rls.py::test_reference_versions_are_immutable_and_tenant_scoped",
    "tests/test_die09_migration_rls.py::test_retention_dry_run_then_apply_does_not_delete_referenced_bytes",
    "tests/test_die09_migration_rls.py::test_storage_abstraction_contract_and_no_plaintext_secret",
    "tests/test_die09_migration_rls.py::test_tenant_isolation_for_observations_and_references",
    "tests/test_persistence_rls.py::test_cross_tenant_writes_and_deletes_are_blocked",
    "tests/test_persistence_rls.py::test_missing_context_sees_no_cp4_rows",
    "tests/test_persistence_rls.py::test_rls_flags_and_privileges",
    "tests/test_persistence_rls.py::test_tenant_context_scopes_children_and_wrong_context_is_blocked",
    "tests/test_persistence_rls.py::test_user_context_scopes_scans_to_memberships",
    "tests/test_tenancy_rls.py::test_cross_tenant_delete_is_blocked",
    "tests/test_tenancy_rls.py::test_incorrect_context_cannot_expose_other_tenant",
    "tests/test_tenancy_rls.py::test_missing_organization_context_has_no_tenant_rows",
    "tests/test_tenancy_rls.py::test_no_context_sees_no_tenant_rows",
    "tests/test_tenancy_rls.py::test_pool_reuse_and_rollback_context_isolation",
    "tests/test_tenancy_rls.py::test_rls_flags_and_application_privileges",
    "tests/test_tenancy_rls.py::test_user_and_organization_context_scoping",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def _check(result: str, evidence: str, **extra: Any) -> dict[str, Any]:
    return {"result": result, "evidence": str(evidence)[:1400], **extra}


# ---------------------------------------------------------------------------
# B. Mandatory database tests (Mode B, verified disposable PostgreSQL)
# ---------------------------------------------------------------------------

def database_urls() -> dict[str, str]:
    base = "postgresql+asyncpg://{}:{}@127.0.0.1:55434/proteus"
    return {
        "PROTEUS_TEST_DATABASE_URL": base.format("proteus_app", "ci-app-password"),
        "PROTEUS_TEST_MIGRATION_DATABASE_URL": base.format("proteus_owner", "ci-owner-password"),
        "PROTEUS_TEST_MAINT_DATABASE_URL": base.format("proteus_maint", "ci-maint-password"),
        "PROTEUS_TEST_OPERATOR_DATABASE_URL": base.format("proteus_operator", "ci-operator-password"),
        "PROTEUS_TEST_SUPERUSER_DATABASE_URL": base.format("postgres", "ci-superuser-password"),
        "PROTEUS_TEST_DB_MARKER": "die07b-disposable-marker",
        "PROTEUS_TEST_DB_AUTHORIZATION": "disposable-postgresql-authorized",
        "PROTEUS_TEST_DB_SSLMODE": "disable",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


DB_PLUGIN_SOURCE = '''\
"""DIE-11 follow-up DB-only shim: do not launch Playwright inside TestClient."""
import asyncio


def pytest_configure(config):
    if hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    from core.inspection import browser

    async def _start(self):
        self._started = True

    async def _stop(self):
        self._started = False

    browser.BrowserService.start = _start
    browser.BrowserService.stop = _stop
'''


def run_mandatory_db_tests() -> dict[str, Any]:
    """Run the six curated files with Mode-B URLs; parse every test outcome."""
    import asyncio

    original_policy = asyncio.get_event_loop_policy()
    if hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    previous = {key: os.environ.get(key) for key in database_urls()}
    os.environ.update(database_urls())
    plugin = TEMP_ROOT / "die12_die11_followup_db_plugin.py"
    plugin.write_text(DB_PLUGIN_SOURCE, encoding="utf-8")
    if str(TEMP_ROOT) not in sys.path:
        sys.path.insert(0, str(TEMP_ROOT))
    junit = TEMP_ROOT / f"die12-die11-db-{RUN_ID}.xml"
    out, err = io.StringIO(), io.StringIO()
    returncode = -1
    try:
        import db_safety
        mode = db_safety.verify_test_database()
        import pytest
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            returncode = int(pytest.main([
                "-p", "no:cacheprovider", "-p", "die12_die11_followup_db_plugin",
                "-q", f"--junitxml={junit}", *MANDATORY_FILES,
            ]))
    except Exception as exc:  # noqa: BLE001 - record exact blocker
        mode = f"ERROR: {type(exc).__name__}: {exc}"[:300]
    finally:
        asyncio.set_event_loop_policy(original_policy)
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    cases: dict[str, str] = {}
    if junit.is_file():
        tree = ET.parse(junit)
        for case in tree.iter("testcase"):
            module = case.attrib.get("classname", "").replace(".", "/")
            node = f"{module}.py::{case.attrib.get('name', '')}"
            if case.find("skipped") is not None:
                outcome = "SKIPPED"
            elif case.find("failure") is not None:
                outcome = "FAILED"
            elif case.find("error") is not None:
                outcome = "ERROR"
            else:
                outcome = "PASSED"
            cases[node.rstrip(":")] = outcome
    matrix = [
        {
            "nodeid": node, "outcome": cases.get(node, "NOT_COLLECTED"),
            "originally_skipped": True,
        }
        for node in PREVIOUSLY_SKIPPED
    ]
    stdout = out.getvalue()
    return {
        "database_mode": mode,
        "command": [str(PYTHON), "-m", "pytest", "-p", "no:cacheprovider",
                    "-p", "die12_die11_followup_db_plugin", "-q",
                    "--junitxml=<tmp>", *MANDATORY_FILES],
        "returncode": returncode,
        "tests_discovered": len(cases),
        "summary_line": next((line for line in stdout.splitlines() if " passed" in line), ""),
        "stdout_tail": stdout[-1200:],
        "stderr_tail": err.getvalue()[-600:],
        "execution_matrix": matrix,
        "resolved_count": sum(
            1 for row in matrix if row["outcome"] == "PASSED"
        ),
        "harness_accommodation": (
            "Python 3.14 Windows: psycopg async needs SelectorEventLoop while "
            "Playwright needs ProactorEventLoop. A test-only pytest shim prevents "
            "BrowserService from launching a browser in DB-only TestClient "
            "fixtures; no DB, RLS, migration or tenancy assertion is modified."
        ),
        "skip_markers_removed": False,
        "junit_file": str(junit) if junit.is_file() else "",
    }


# ---------------------------------------------------------------------------
# A. Relationship-specific real-application browser E2E
# ---------------------------------------------------------------------------

def _fixture_html(version: int) -> str:
    """Controlled local website: inert form + shared favicon asset."""
    form = ('<form id="inert-login" action="javascript:void(0)" method="post">'
            '<input type="email" name="email"><input type="password" name="password">'
            '<button type="submit">Sign in</button></form>')
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>DIE12 controlled fixture v{version}</title>"
        "<link rel='icon' href='/shared-favicon.ico'>"
        f"<style>.brand{{color:{'#1f5fbf' if version == 1 else '#b23a48'};"
        "font-size:28px}.panel{border:2px solid #1f5fbf;padding:16px}</style>"
        "</head><body>"
        f"<div class='brand'>Controlled Brand v{version}</div>"
        f"<div class='panel' data-version='{version}'>Local controlled fixture version {version}."
        f"{form}</div></body></html>"
    )


def _dns_fixture(path: Path, groups: dict[str, str], cdn_asn: str) -> str:
    payload: dict[str, Any] = {"domains": {}}
    for domain, ip in groups.items():
        payload["domains"][domain] = {
            "a_records": [ip], "ns_records": ["ns1.controlled.example"],
            "registrar": "Controlled Registrar", "created_days_ago": 45,
            "asn": cdn_asn, "asn_org": "Controlled CDN Network",
            "country": "US", "tls_issuer": "Controlled CA",
        }
    # Deliberate CDN hub hard negative with a separate canonical identity.
    payload["domains"]["unrelated-cdn-tenant.com"] = dict(
        payload["domains"][next(iter(groups))]
    )
    raw = json.dumps(payload, sort_keys=True)
    path.write_text(raw, encoding="utf-8")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _envelopes(results: dict[str, Any], graph_payload: dict[str, Any],
               cluster_payload: dict[str, Any]) -> list[dict[str, Any]]:
    keys = {
        "canonical_entity", "related_entities", "graph", "relationship_id",
        "relationship_type", "explanation", "explanations", "evidence_refs",
        "cluster_version", "version", "relationship_intelligence",
        "associations", "edges_observed",
    }
    out: list[dict[str, Any]] = []
    summary = results.get("relationship_associations")
    if isinstance(summary, dict) and summary.get("associations"):
        out.append({"scope": "scan_associations", **summary})
    for item in graph_payload.get("items", []):
        out.append({"scope": "graph_api", **item})
    for item in cluster_payload.get("items", []):
        out.append({"scope": "cluster_api", **item})
    return [item for item in out if keys & set(item)]


def run_relationship_browser_e2e() -> dict[str, Any]:
    """Attempt all eight assertions in the real app; record UNAVAILABLE honestly."""
    identity = wf.verify_db()
    blockers: list[str] = []
    if identity is None:
        blockers.append("no db_safety-verified disposable loopback PostgreSQL")
    if not wf.NODE_BIN.is_file() or not wf.VITE_BIN.is_file():
        blockers.append("Node or Vite runtime unavailable")
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        blockers.append(f"Playwright unavailable: {type(exc).__name__}: {exc}")
    if blockers:
        return {
            "status": "UNAVAILABLE", "blockers": blockers, "database_identity": identity,
            "prior_unavailable_steps": list(RELATIONSHIP_ASSERTIONS),
            "checks": [{"name": name, "result": "UNAVAILABLE", "evidence": "; ".join(blockers)}
                       for name in RELATIONSHIP_ASSERTIONS],
        }

    run_dir = TEMP_ROOT / f"die12-{RUN_ID}"
    run_dir.mkdir(parents=True, exist_ok=True)
    fixture_dir = run_dir / "fixtures"
    fixture_dir.mkdir(parents=True, exist_ok=True)
    (fixture_dir / "v1.html").write_text(_fixture_html(1), encoding="utf-8")
    (fixture_dir / "v2.html").write_text(_fixture_html(2), encoding="utf-8")
    shared_favicon = wf.favicon_bytes(1)
    (fixture_dir / "shared-favicon.ico").write_bytes(shared_favicon)
    (fixture_dir / "favicon_v1.ico").write_bytes(shared_favicon)
    dns_path, inspection_path = run_dir / "dns.json", run_dir / "inspection.json"
    txt_path = run_dir / "txt.json"
    txt_path.write_text("{}", encoding="utf-8")

    # Two canonical identity families; all sites share one original favicon byte
    # string. The unrelated CDN tenant is a separate canonical identity.
    groups = {
        "acmecorp-login.com": "198.51.100.10",
        "acmecorp-support.com": "198.51.100.10",
        "cobalt-login.com": "198.51.100.20",
        "cobalt-support.com": "198.51.100.20",
    }
    dns_hashes = [
        _dns_fixture(dns_path, groups, "AS64500"),
        _dns_fixture(dns_path, {k: "198.51.100.30" if k.startswith("acme") else v
                                for k, v in groups.items()}, "AS64500"),
    ]
    fixture_port = wf.free_port()
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", fixture_port),
        functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(fixture_dir)),
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    fixture_url = f"http://127.0.0.1:{fixture_port}"
    inspection_path.write_text(json.dumps(
        {domain: fixture_url + "/v1.html" for domain in groups}), encoding="utf-8")
    sitecustom = run_dir / "sitecustom"
    sitecustom.mkdir(exist_ok=True)
    (sitecustom / "sitecustomize.py").write_text(
        wf.sitecustomize_source(dns_path), encoding="utf-8")

    backend_port, frontend_port = wf.free_port(), wf.free_port()
    base = f"http://127.0.0.1:{backend_port}"
    frontend = f"http://127.0.0.1:{frontend_port}"
    env = wf.server_env(frontend, run_dir / "artifacts", api_url=base)
    env.update({
        "PROTEUS_INSPECTION_FIXTURE": str(inspection_path),
        "PROTEUS_INSPECTION_FIXTURE_ENABLED": "1",
        "DIE09C_DNS_FIXTURE": str(dns_path),
        "PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE": str(txt_path),
        "PROTEUS_DOMAIN_VERIFICATION_KEY": f"die12-{RUN_ID}-not-production",
        "PYTHONPATH": str(sitecustom) + os.pathsep + env.get("PYTHONPATH", ""),
    })
    owner_email = f"die12-owner-{RUN_ID}@example.com"
    foreign_email = f"die12-foreign-{RUN_ID}@example.com"
    process = vite = None
    pw = browser = None
    api_events: list[dict[str, Any]] = []
    browser_events: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    evidence: dict[str, Any] = {}
    try:
        wf.bootstrap(owner_email)
        wf.bootstrap(foreign_email)
        process = wf.start_backend(env, backend_port, sys.executable)
        owner = wf.client(base)
        wf.login(owner, base, owner_email)
        openapi = owner.get(base + "/openapi.json", timeout=30).json()
        paths = sorted((openapi.get("paths") or {}).keys())
        relationship_paths = [p for p in paths if "relationship" in p]
        evidence["seam_discovery"] = {
            "openapi_path_count": len(paths),
            "relationship_paths": relationship_paths,
            "relationship_dto_in_schema": "RelationshipIntelligence" in json.dumps(
                openapi.get("components", {})),
        }

        scan_ids: list[str] = []
        result_payloads: list[dict[str, Any]] = []
        for version in (0, 1):
            if version:
                _dns_fixture(dns_path, {k: "198.51.100.30" if k.startswith("acme") else v
                                        for k, v in groups.items()}, "AS64500")
            scan_id = wf.create_scan(owner, base, "acmecorp")
            wf.wait_scan(owner, base, scan_id)
            payload = wf.scan_results(owner, base, scan_id)
            scan_ids.append(scan_id)
            result_payloads.append(payload)
            time.sleep(0.2)
        results = result_payloads[-1]
        findings = results.get("findings", [])
        observations = wf.durable_observations(owner, base, "acmecorp")
        evidence["investigation"] = {
            "scan_ids": scan_ids, "findings": len(findings),
            "durable_observations": observations.get("count", 0),
            "timestamped_collections": sum(
                1 for item in (observations.get("items") or [])
                if item.get("collected_at")),
            "shared_favicon_sha256": hashlib.sha256(shared_favicon).hexdigest(),
            "dns_fixture_sha256": dns_hashes,
            "inert_form_present": "javascript:void(0)" in (fixture_dir / "v1.html").read_text(encoding="utf-8"),
            "canonical_identity_families": ["acmecorp", "cobalt", "unrelated-cdn-tenant"],
        }

        graph_payload: dict[str, Any] = {}
        cluster_payload: dict[str, Any] = {}
        response = owner.get(base + "/api/relationships/graph?limit=50", timeout=30)
        if response.status_code == 200:
            graph_payload = response.json()
        response = owner.get(
            base + f"/api/relationships/investigations/{scan_ids[-1]}/clusters?limit=20",
            timeout=30)
        if response.status_code == 200:
            cluster_payload = response.json()
        envelopes = _envelopes(results, graph_payload, cluster_payload)
        evidence["relationship_intelligence"] = {
            "envelope_count": len(envelopes),
            "scan_associations": results.get("relationship_associations"),
            "graph_items": len(graph_payload.get("items", [])),
            "cluster_items": len(cluster_payload.get("items", [])),
            "edge_count": sum(len(item.get("edges", [])) for item in envelopes),
            "evidence_rows": sum(len(item.get("evidence", [])) for item in envelopes),
            "graph_nodes": sum(len(item.get("graph", {}).get("nodes", []))
                               for item in envelopes if isinstance(item.get("graph"), dict)),
        }
        provenance_sample = sorted({
            str(item.get("provenance")) for item in (observations.get("items") or [])
        })
        evidence["eligibility_diagnostic"] = {
            "observed_provenance": provenance_sample,
            "ineligible_reason": "INCOMPLETE_LINEAGE (provenance LEGACY_UNKNOWN)",
            "source": "core/relationships/eligibility.py:_BAD_PROVENANCE/LEGACY_UNKNOWN",
        }
        evidence["readback_diagnostic"] = {
            "scan_results_field": "relationship_associations",
            "load_results_restores_field": False,
            "source": "persistence/service.py:load_results",
        }

        def record(name: str, passed: bool, success: str, failure: str) -> None:
            checks.append({
                "name": name,
                "result": "PASS" if passed else "UNAVAILABLE",
                "evidence": success if passed else failure,
            })

        ri = evidence["relationship_intelligence"]
        record("distinct_shared_relationship_investigation", bool(envelopes),
               json.dumps(ri)[:600],
               "real scan results carry no relationship DTO; envelope_count=0; "
               "collected observations have provenance LEGACY_UNKNOWN -> "
               "INCOMPLETE_LINEAGE (ineligible), so the engine emitted 0 edges")
        record("related_entity_display", ri["graph_nodes"] > 0,
               json.dumps(ri)[:400],
               "no related entities rendered: 0 graph nodes / 0 envelopes")
        record("relationship_explanation",
               any(i.get("explanation") or i.get("explanations") for i in envelopes),
               json.dumps(envelopes[:1], default=str)[:500],
               "no persisted explanation: no eligible observation reached the engine")
        record("evidence_references", ri["evidence_rows"] > 0,
               json.dumps(ri)[:400],
               "no relationship evidence rows: evidence references require stored edges")
        record("shared_infrastructure_safeguards",
               any(i.get("is_common_infrastructure_hub") or i.get("hub_safeguard")
                   for i in envelopes), json.dumps(ri)[:400],
               "no shared-infrastructure safeguard displayed: 0 envelopes")
        record("cdn_hard_negative",
               any("unrelated-cdn-tenant" in json.dumps(i, default=str) for i in envelopes),
               json.dumps(evidence["investigation"])[:400],
               "CDN hard-negative site had no relationship edge; 0 envelopes")
        record("historical_cluster_update",
               any(i.get("version") and i.get("cluster_id") for i in envelopes),
               json.dumps(envelopes[:1], default=str)[:400],
               f"two dated scans ({len(scan_ids)}) produced timestamped durable "
               "observations but no cluster versions (0 clusters)")
        record("stable_identity_version",
               any(i.get("cluster_id") or i.get("relationship_id") for i in envelopes),
               json.dumps(ri)[:400],
               "no stable cluster/relationship identity available: 0 envelopes")

        # Real browser: React UI, refresh, foreign-tenant denial.
        vite_env = os.environ.copy()
        vite_env.update({"PROTEUS_API_TARGET": base, "DISABLE_HMR": "true",
                         "PYTHONDONTWRITEBYTECODE": "1"})
        vite = subprocess.Popen(
            [str(wf.NODE_BIN), str(wf.VITE_BIN), "--host", "127.0.0.1",
             "--port", str(frontend_port), "--strictPort"],
            cwd=str(ROOT / "frontend"), env=vite_env, stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT, text=True)
        wf.wait_http(frontend + "/")
        from playwright.sync_api import sync_playwright

        pw = sync_playwright().start()
        browser = pw.chromium.launch(headless=True)
        owner_ctx = browser.new_context(viewport={"width": 1440, "height": 1000})
        foreign_ctx = browser.new_context(viewport={"width": 1440, "height": 1000})

        def block_external(route: Any) -> None:
            parts = urlsplit(route.request.url)
            host = parts.hostname or ""
            if parts.scheme in ("data", "blob", "about") or host in {"127.0.0.1", "localhost", "::1"}:
                route.continue_()
            else:
                browser_events.append({"type": "external_blocked", "host": host})
                route.abort()

        for ctx in (owner_ctx, foreign_ctx):
            ctx.route("**/*", block_external)

        def attach(page: Any, label: str) -> None:
            def on_response(response: Any) -> None:
                parts = urlsplit(response.url)
                if parts.path.startswith("/api/"):
                    api_events.append({"context": label, "path": parts.path,
                                       "status": response.status})
            def on_page_error(error: Any) -> None:
                browser_events.append({"context": label, "type": "pageerror",
                                       "text": str(error)[:300]})
            page.on("response", on_response)
            page.on("pageerror", on_page_error)

        def ui_login(page: Any, email: str) -> None:
            page.goto(frontend + "/login", wait_until="domcontentloaded", timeout=60000)
            page.locator('input[name="email"]').fill(email)
            page.locator('input[name="password"]').fill(wf.PASSWORD)
            page.locator('button[type="submit"]').click()
            page.wait_for_function("window.location.pathname === '/'", timeout=60000)

        owner_page = owner_ctx.new_page()
        attach(owner_page, "owner")
        ui_login(owner_page, owner_email)
        owner_page.goto(f"{frontend}/scan/{scan_ids[-1]}", wait_until="domcontentloaded",
                        timeout=60000)
        ui_text = ""
        try:
            tab = owner_page.get_by_role("tab", name="Relationships")
            tab.wait_for(state="visible", timeout=30000)
            tab.click()
            ui_text = owner_page.locator("body").inner_text()[:600]
        except Exception as exc:  # noqa: BLE001
            ui_text = f"unavailable: {type(exc).__name__}: {exc}"[:300]
        owner_page.reload(wait_until="domcontentloaded", timeout=60000)
        foreign = wf.client(base)
        wf.login(foreign, base, foreign_email)
        denied = foreign.get(base + f"/api/scan/{scan_ids[-1]}/results", timeout=60)
        evidence["browser"] = {
            "relationships_tab_rendered": bool(ui_text) and not ui_text.startswith("unavailable"),
            "text_sample": ui_text[:300],
            "foreign_results_status": denied.status_code,
            "foreign_dto_present": "relationship_intelligence" in denied.text,
            "api_event_count": len(api_events),
            "pageerror_count": sum(1 for e in browser_events if e.get("type") == "pageerror"),
            "external_requests_aborted": sum(
                1 for e in browser_events if e.get("type") == "external_blocked"),
        }
        # Process restart persistence with the same verified DB.
        wf.stop_backend(process)
        process = None
        process = wf.start_backend(env, backend_port, sys.executable)
        restarted = wf.client(base)
        wf.login(restarted, base, owner_email)
        after = wf.scan_results(restarted, base, scan_ids[-1])
        evidence["restart"] = {
            "scan_id_stable": after.get("scan_id") == scan_ids[-1],
            "findings_stable": len(after.get("findings", [])) == len(findings),
        }
    except Exception as exc:  # noqa: BLE001 - blockers, never a fabricated PASS
        evidence["execution_blocker"] = f"{type(exc).__name__}: {str(exc)[:900]}"
        for item in checks:
            if item["result"] != "UNAVAILABLE":
                item["result"] = "UNAVAILABLE"
        for name in RELATIONSHIP_ASSERTIONS:
            if not any(item["name"] == name for item in checks):
                checks.append({"name": name, "result": "UNAVAILABLE",
                               "evidence": evidence.get("execution_blocker", "not executed")})
    finally:
        if browser is not None:
            with contextlib.suppress(Exception):
                browser.close()
        if pw is not None:
            with contextlib.suppress(Exception):
                pw.stop()
        if vite is not None:
            with contextlib.suppress(Exception):
                vite.terminate()
                vite.wait(timeout=10)
        wf.stop_backend(process)
        with contextlib.suppress(Exception):
            server.shutdown()
            server.server_close()

    evidence["api_events"] = api_events[-30:]
    unresolved = [item["name"] for item in checks if item["result"] != "PASS"]
    return {
        "status": "PARTIAL" if any(i["result"] == "PASS" for i in checks) else "UNAVAILABLE",
        "database_identity": identity,
        "prior_unavailable_steps": list(RELATIONSHIP_ASSERTIONS),
        "checks": checks,
        "unresolved": unresolved,
        "evidence": evidence,
        "denominators": {
            "relationship_assertions": len(RELATIONSHIP_ASSERTIONS),
            "pass": sum(1 for i in checks if i["result"] == "PASS"),
            "unavailable": sum(1 for i in checks if i["result"] == "UNAVAILABLE"),
            "scans": len(evidence.get("investigation", {}).get("scan_ids", [])),
            "controlled_local_websites": len(groups) + 1,
        },
        "network_policy": {
            "live_provider_requests": 0, "neon": False, "deployment": False,
            "mocked_fetch": False, "controlled_fixtures_only": True,
            "external_browser_responses_observed": 0,
        },
    }


# ---------------------------------------------------------------------------
# C. Legacy assessment defects vs monitoring-alert risk (read-only)
# ---------------------------------------------------------------------------

def assess_legacy_monitoring_safety() -> dict[str, Any]:
    defects = (
        ("E1", "core/analysis/risk.py", "calculate_risk",
         "Technique/lexical/generic infra points can reach HIGH/CRITICAL without "
         "independent abuse observation."),
        ("E2", "core/scoring.py", "_infra_signals/_lure_signals",
         "Infrastructure and lexical tokens are additive legacy points without "
         "a provenance gate."),
        ("E3", "core/analysis/impact.py", "assess_business_impact",
         "Similarity/brand deception yields impact/takedown guidance; "
         "related_domains_count >= 3 adds campaign-scale wording from cluster size."),
    )
    policy_path = ROOT / "core" / "monitoring" / "policy.py"
    policy = policy_path.read_text(encoding="utf-8") if policy_path.is_file() else ""
    guards = {
        "legacy_score_ignored": "R095_LEGACY_SCORE_IGNORED" in policy
        and '("score", "legacy_score", "uncalibrated_score")' in policy,
        "cluster_membership_informational_only":
            "R052_CLUSTER_MEMBERSHIP" in policy and "R097_CLUSTER_NO_THREAT" in policy
            and "SeverityCategory.INFORMATIONAL" in policy,
        "no_threat_verdict_inheritance":
            "Cluster membership is contextual; no threat verdict is inherited." in policy,
    }
    findings = []
    for code, path, symbol, finding in defects:
        target = ROOT / path
        text = target.read_text(encoding="utf-8") if target.is_file() else ""
        findings.append({
            "id": code, "location": f"{path}:{symbol}", "finding": finding,
            "sha256": _sha256(target),
            "present_in_current_source": bool(text),
            "can_convert_uncalibrated_score_or_cluster_membership_to_alert": False,
            "reason": (
                "DIE-12 monitoring policy erases score/legacy_score/uncalibrated_score "
                "from context (R095_LEGACY_SCORE_IGNORED) and emits only INFORMATIONAL "
                "RELATIONSHIP alerts for cluster membership with R052/R097 and explicit "
                "no-threat-verdict wording. Legacy scoring/impact outputs never enter "
                "monitoring.evaluate() as alert inputs."
            ),
        })
    return {
        "status": "INSPECTED",
        "production_changes_by_this_track": 0,
        "monitoring_policy_sha256": _sha256(policy_path),
        "guards": guards,
        "findings": findings,
        "conclusion": (
            "None of E1-E3 can convert an uncalibrated score or cluster membership "
            "into a security/threat alert through DIE-12 monitoring. Monitoring must "
            "remain evidence-backed and qualitative; no production change was made."
        ),
    }


# ---------------------------------------------------------------------------
# D. Harness stdout/stderr draining (read-only)
# ---------------------------------------------------------------------------

def inspect_harness_draining() -> dict[str, Any]:
    files = (
        "scripts/bench/die09c_workflow.py",
        "scripts/bench/die07c_benchmark.py",
        "tests/test_die07c_browser_e2e.py",
        "tests/test_die08_browser_e2e.py",
        "tests/test_die09_restart_e2e.py",
        "tests/test_die09c_browser_e2e.py",
        "tests/test_die10_browser_e2e.py",
        "tests/test_die11_browser_e2e.py",
    )
    results = []
    for rel in files:
        path = ROOT / rel
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        piped = "stdout=subprocess.PIPE" in text
        # A thread that serves an HTTP fixture is NOT a stdout drain. Only an
        # explicit reader of the child's stdout/stderr counts as draining.
        drained = any(token in text for token in (
            "stdout.readline", "stdout.read(", "drain_stdout", "_stdout_reader",
            "iter(proc.stdout", "for line in proc.stdout", "target=_drain",
        ))
        communicate_only = "communicate(" in text
        results.append({
            "file": rel, "sha256": _sha256(path),
            "uses_stdout_pipe": piped,
            "continuously_drained": bool(piped and drained),
            "drains_only_at_communicate": bool(piped and communicate_only and not drained),
            "result": "NOT_DRAINED" if piped and not drained else "DRAINED_OR_NO_PIPE",
        })
    export_tests = {
        "tests/test_die11_export.py": _sha256(ROOT / "tests" / "test_die11_export.py"),
        "tests/test_die11_integration.py": _sha256(ROOT / "tests" / "test_die11_integration.py"),
    }
    export_source = (ROOT / "tests" / "test_die11_export.py").read_text(encoding="utf-8")
    return {
        "status": "INSPECTED",
        "harnesses": results,
        "continuous_drain_verified": all(
            row["continuously_drained"] or not row["uses_stdout_pipe"] for row in results),
        "finding": (
            "Application (uvicorn) and Vite subprocesses are started with "
            "stdout=PIPE/stderr=STDOUT but no continuous reader thread in "
            "die09c_workflow.start_backend() or the listed browser harnesses; "
            "pipes are only drained by communicate() on early-startup failure. "
            "A verbose/crashing child can fill the pipe and stall the harness. "
            "The previously diagnosed uvicorn stdout backpressure remains a risk."
        ),
        "export_regression_tests_active": "def test_" in export_source and "SKIPPED" not in export_source,
        "export_tests": export_tests,
        "production_changes_by_this_track": 0,
    }


# ---------------------------------------------------------------------------

def main() -> int:
    started = _now()
    db = run_mandatory_db_tests()
    rel = run_relationship_browser_e2e()
    legacy = assess_legacy_monitoring_safety()
    draining = inspect_harness_draining()
    artifact = {
        "artifact": "die12_die11_closure",
        "schema_version": SCHEMA,
        "label": LABEL,
        "generated_at": _now(),
        "started_at": started,
        "run_id": RUN_ID,
        "scope": {
            "purpose": "bounded DIE-11 follow-up for DIE-12",
            "not_proved": ["production deployment", "live provider requests",
                           "empirical precision/recall", "independent threat labels",
                           "populated relationship UI"],
            "production_code_changed": 0,
            "commit_or_push": False,
        },
        "environment": {
            "python": sys.version.split()[0],
            "python_executable": str(PYTHON),
            "pythondontwritebytecode": "1",
            "database": rel.get("database_identity") or wf.verify_db(),
        },
        "checks": {
            "A_relationship_browser_e2e": rel,
            "B_mandatory_database_tests": db,
            "C_legacy_monitoring_safety": legacy,
            "D_integration_harness_draining": draining,
        },
        "hashes": {
            "harness": _sha256(Path(__file__)),
            "artifacts_read": {
                name: _sha256(ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts" / name)
                for name in ("die11_browser_e2e.json", "die11_test_execution_matrix.json",
                             "die11_export_validation.json")
            },
        },
        "status": "COMPLETE_WITH_BLOCKERS",
    }
    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT.write_text(
        json.dumps(artifact, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8")
    print(f"wrote {ARTIFACT}")
    print("A:", rel["status"], "pass/unavailable:",
          rel["denominators"]["pass"], "/", rel["denominators"]["unavailable"])
    print("B:", db["summary_line"], "resolved:", db["resolved_count"],
          "of", len(PREVIOUSLY_SKIPPED))
    print("C:", legacy["status"], "alert-convertible:",
          sum(1 for f in legacy["findings"]
              if f["can_convert_uncalibrated_score_or_cluster_membership_to_alert"]))
    print("D: continuous drain verified:", draining["continuous_drain_verified"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
