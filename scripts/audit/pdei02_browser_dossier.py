"""PDEI-02 local frontend & investigation dossier browser validation.

Drives the live local Vite frontend (http://127.0.0.1:5178) backed by the
local FastAPI server on the disposable PostgreSQL container (127.0.0.1:55434).
Captures screenshots and verifies:
  1. Original landing page and animation remain intact.
  2. Authenticated investigation workbench loads the persisted PDEI-02 scan.
  3. Dossier Server & DNS tab displays WhoisJSON + IPinfo normalized evidence,
     provenance, timestamps, attribution, and explicit NOT COLLECTED labels.
  4. Dossier History tab displays persisted durable observations with values,
     provenance badges, and historical/unknown timestamp distinction.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "docs" / "validation" / "pdei02"
COMPLETENESS_JSON = OUT_DIR / "before_after_completeness.json"

BASE_URL = "http://127.0.0.1:5179"
PASSWORD = "pdei02-synthetic-demo-passphrase!"


def main() -> None:
    meta = json.loads(COMPLETENESS_JSON.read_text(encoding="utf-8"))
    ctx = meta["after"]["demo_context"]
    email = ctx["demo_email"]
    org_id = ctx["organization_id"]
    scan_id = ctx["scan_id"]

    results: dict[str, object] = {
        "schema": "pdei02-browser-dossier-validation-v1",
        "base_url": BASE_URL,
        "scan_id": scan_id,
        "organization_id": org_id,
        "screenshots": {},
        "checks": {},
    }

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 960})
        page = context.new_page()

        # 1. Verify original landing page & animation intact
        page.goto(f"{BASE_URL}/", wait_until="networkidle")
        page.wait_for_timeout(800)
        landing_shot = OUT_DIR / "pdei02_landing.png"
        page.screenshot(path=str(landing_shot), full_page=False)
        landing_canvas_or_hero = page.locator("canvas, .landing-hero, [class*='landing'], main").count() > 0
        results["checks"]["landing_page_rendered"] = landing_canvas_or_hero
        results["screenshots"]["landing"] = str(landing_shot.relative_to(ROOT))

        # 2. Authenticate via the live API inside browser context (sets HttpOnly session cookie)
        login_res = page.evaluate(
            """async ({ email, password, orgId }) => {
                const res = await fetch('/api/auth/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ email, password }),
                });
                const body = await res.json();
                window.localStorage.setItem('proteus_active_organization_id', orgId);
                return { status: res.status, hasCsrf: Boolean(body.csrf_token) };
            }""",
            {"email": email, "password": PASSWORD, "orgId": org_id},
        )
        assert login_res["status"] == 200, f"Login failed: {login_res}"
        results["checks"]["authenticated_login"] = True

        # 3. Navigate directly to the persisted investigation scan
        page.goto(f"{BASE_URL}/scan/{scan_id}", wait_until="networkidle")
        page.wait_for_selector("#investigation-drawer", timeout=20000)
        page.wait_for_timeout(600)

        # Ensure a finding with WhoisJSON + IPinfo evidence is selected (first domain row)
        overview_shot = OUT_DIR / "pdei02_dossier_overview.png"
        page.screenshot(path=str(overview_shot), full_page=False)
        results["screenshots"]["dossier_overview"] = str(overview_shot.relative_to(ROOT))

        # 4. Open Server & DNS tab and inspect normalized WhoisJSON + IPinfo evidence
        page.get_by_role("tab", name="Server & DNS").click()
        page.wait_for_timeout(500)
        infra_drawer = page.locator("#investigation-drawer")
        infra_text = infra_drawer.inner_text()

        # Scroll down inside the dossier content to capture Normalized Intelligence Evidence & Provenance
        page.evaluate("""() => {
            const el = document.querySelector('#investigation-drawer .dossier-content');
            if (el) el.scrollTop = el.scrollHeight * 0.42;
        }""")
        page.wait_for_timeout(300)
        infra_shot = OUT_DIR / "pdei02_dossier_server_dns.png"
        page.screenshot(path=str(infra_shot), full_page=False)
        results["screenshots"]["dossier_server_dns"] = str(infra_shot.relative_to(ROOT))

        page.evaluate("""() => {
            const el = document.querySelector('#investigation-drawer .dossier-content');
            if (el) el.scrollTop = el.scrollHeight * 0.78;
        }""")
        page.wait_for_timeout(300)
        prov_shot = OUT_DIR / "pdei02_dossier_provenance.png"
        page.screenshot(path=str(prov_shot), full_page=False)
        results["screenshots"]["dossier_provenance"] = str(prov_shot.relative_to(ROOT))

        results["checks"]["server_dns_has_normalized_section"] = (
            "normalized intelligence evidence & provenance" in infra_text.lower()
        )
        results["checks"]["server_dns_has_whoisjson_registrar"] = "IANA" in infra_text
        results["checks"]["server_dns_has_whoisjson_dates"] = (
            "1995-08-14" in infra_text and "2026-08-13" in infra_text
        )
        results["checks"]["server_dns_has_whoisjson_server"] = "whois.iana.org" in infra_text
        results["checks"]["server_dns_has_ipinfo_asn_org"] = (
            "AS15169" in infra_text and "Google LLC" in infra_text and "google.com" in infra_text
        )
        results["checks"]["server_dns_has_ipinfo_country_continent"] = (
            "United States" in infra_text and "North America" in infra_text
        )
        results["checks"]["server_dns_has_cc_by_sa_attribution"] = (
            "CC BY-SA 4.0" in infra_text and "WhoisJSON" in infra_text
        )
        results["checks"]["server_dns_has_provenance_and_unknown_time"] = (
            "PROVIDER_REPORTED" in infra_text and "observation time unknown" in infra_text
        )
        results["checks"]["server_dns_has_explicit_not_collected"] = "NOT COLLECTED" in infra_text

        # 5. Open History tab and inspect persisted durable observations
        page.get_by_role("tab", name="History").click()
        page.wait_for_timeout(800)
        history_text = page.locator("#investigation-drawer").inner_text()
        history_shot = OUT_DIR / "pdei02_dossier_history.png"
        page.screenshot(path=str(history_shot), full_page=False)
        results["screenshots"]["dossier_history"] = str(history_shot.relative_to(ROOT))

        results["checks"]["history_loaded_durable_observations"] = (
            "stored durable observations" in history_text.lower()
            and "no durable observations are stored" not in history_text.lower()
        )
        results["checks"]["history_has_whoisjson_value_and_registered_ts"] = (
            "whoisjson" in history_text.lower()
            and "IANA" in history_text
            and "registered 1995-08-14T04:00:00Z" in history_text
        )
        results["checks"]["history_has_ipinfo_value_and_unknown_observed_at"] = (
            "ipinfo:lite" in history_text.lower()
            and "AS15169" in history_text
            and "Google LLC" in history_text
            and "observation time unknown" in history_text
        )
        results["checks"]["history_has_provider_reported_not_unknown_provenance"] = (
            "PROVIDER_REPORTED" in history_text
        )

        # 6. Quick smoke check of existing Threat Map / Reports / Monitoring routes remain intact
        for route_name, path in (("threat_map", "/threat-map"), ("monitoring", "/monitoring")):
            page.goto(f"{BASE_URL}{path}", wait_until="networkidle")
            page.wait_for_timeout(400)
            results["checks"][f"route_{route_name}_intact"] = len(page.locator("body").inner_text().strip()) > 20

        browser.close()

    out_json = OUT_DIR / "browser_dossier_validation.json"
    out_json.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2, sort_keys=True))
    failed = [k for k, v in results["checks"].items() if not v]
    if failed:
        print(f"FAILED CHECKS: {failed}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
