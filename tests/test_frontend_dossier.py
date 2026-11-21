"""Stage 4 final remediation: dossier per-finding impact rendering (Playwright)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
APP_JS = REPO / "static" / "app.js"

PAGE = b"""<!doctype html><html><body>
<div id="investigation-drawer"></div>
<div id="clusters-container"></div>
<script src="/static/app.js"></script>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: A003
        pass

    def do_GET(self):  # noqa: N802
        if self.path == "/":
            body, ctype = PAGE, "text/html"
        elif self.path == "/static/app.js":
            body, ctype = APP_JS.read_bytes(), "application/javascript"
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def server():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}/"
    httpd.shutdown()
    httpd.server_close()


def test_dossier_renders_selected_finding_impact_and_aggregate_stays_separate(server):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("Playwright not installed")

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.goto(server, wait_until="load")
        page.evaluate(
            """() => {
                currentData = {
                    online_enrich: false,
                    impact: {harm_category: "AGGREGATE HARM", triage_hours: 999,
                             exposure_low: "$AGG_LOW", exposure_high: "$AGG_HIGH",
                             defensive_cost: "$AGG_COST"},
                    findings: []
                };
                currentScanId = null;
                const base = (domain, impact) => ({
                    domain,
                    candidate: {domain, ascii_form: domain, registrable: domain,
                                family: "keyword", rule: "x",
                                technique: "combosquatting", importance: "High",
                                weight: 70},
                    facts: {source: "LIVE PUBLIC", a_records: ["1.2.3.4"],
                            mx_records: [], ns_records: [], spf: null, dmarc: null,
                            dns_status: "resolved", registrar: "R", asn: "AS1",
                            asn_org: "Org", country: "US", infra_role: "VPS"},
                    signals: [], tier: "HIGH", score: 70, similarity_pct: 90,
                    mutation_type: "x", status: "LIVE INFRA", timeline: [],
                    dna: null, drift: false, drift_data: null, inspection: null,
                    confidence_score: 80, confidence_level: "HIGH",
                    confidence_factors: ["factor-one"],
                    confidence_missing: ["missing-one"],
                    business_impact: impact
                });
                window.__a = base("a.example", {
                    impact_level: "CRITICAL",
                    harm_categories: ["Payment Card Fraud"],
                    financial_exposure_level: "HIGH",
                    reputation_damage_potential: "CRITICAL",
                    affected_stakeholders: ["Customers"],
                    recommended_remediation: ["Takedown"],
                    summary: "A-specific summary"
                });
                window.__b = base("b.example", {
                    impact_level: "LOW",
                    harm_categories: ["Lookalike Traffic"],
                    financial_exposure_level: "LOW",
                    reputation_damage_potential: "LOW",
                    affected_stakeholders: ["Security Operations"],
                    recommended_remediation: ["Monitor"],
                    summary: "B-specific summary"
                });
                window.__missing = base("c.example", null);
                renderDossier(window.__a);
            }"""
        )
        drawer = page.locator("#investigation-drawer")
        text_a = drawer.inner_text()
        assert "CRITICAL" in text_a
        assert "Payment Card Fraud" in text_a
        assert "A-specific summary" in text_a
        assert "Takedown" in text_a
        assert "$AGG_LOW" not in text_a and "AGGREGATE HARM" not in text_a
        assert "factor-one" in text_a and "missing-one" in text_a
        assert "LIVE DNS (NO INSPECTION)" in text_a and "FIXTURE MODEL" not in text_a

        page.evaluate("""() => {
            window.__fixture = Object.assign({}, window.__a, {
                domain: "fixture.example",
                status: "FIXTURE",
                inspection: null,
                facts: Object.assign({}, window.__a.facts, {
                    source: "OFFLINE FIXTURE", dns_status: "fixture"
                })
            });
            renderDossier(window.__fixture);
        }""")
        text_fixture = drawer.inner_text()
        assert "FIXTURE MODEL" in text_fixture
        assert "LIVE DNS" not in text_fixture

        page.evaluate("renderDossier(window.__b)")
        text_b = drawer.inner_text()
        assert "LOW" in text_b
        assert "Lookalike Traffic" in text_b
        assert "B-specific summary" in text_b
        assert "A-specific summary" not in text_b
        assert "$AGG_LOW" not in text_b

        page.evaluate("renderDossier(window.__missing)")
        text_missing = drawer.inner_text()
        assert "not calculated" in text_missing
        assert "$AGG_LOW" not in text_missing

        browser.close()


def test_dossier_dns_provenance_badge_reflects_actual_evidence(server):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("Playwright not installed")

    cases = [
        ("resolved", ["1.2.3.4"], "LIVE PUBLIC", False,
         "LIVE DNS (NO INSPECTION)"),
        ("resolved", ["1.2.3.4"], "LIVE PUBLIC", True,
         "LIVE DNS + LIVE INSPECTION"),
        ("source_unavailable", [], "LIVE PUBLIC", False,
         "LIVE LOOKUP UNAVAILABLE"),
        ("source_unavailable", [], "LIVE PUBLIC", True,
         "LIVE LOOKUP UNAVAILABLE + LIVE INSPECTION"),
        ("timeout", [], "LIVE PUBLIC", False,
         "LIVE DNS INCONCLUSIVE (TIMEOUT)"),
        ("nxdomain", [], "LIVE PUBLIC", False, "LIVE DNS: NXDOMAIN"),
        ("nodata", [], "LIVE PUBLIC", False, "LIVE DNS: NO RECORD"),
        ("not_collected", [], "LIVE PUBLIC", False, "NO DNS COLLECTION"),
        ("fixture", ["1.2.3.4"], "OFFLINE FIXTURE", False, "FIXTURE MODEL"),
        ("fixture", ["1.2.3.4"], "OFFLINE FIXTURE", True,
         "FIXTURE DNS + LIVE INSPECTION"),
    ]

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.goto(server, wait_until="load")
        for status, records, source, inspected, expected in cases:
            badge = page.evaluate(
                """({status, records, source, inspected}) => {
                    currentData = {findings: []};
                    const finding = {
                        domain: "probe.example",
                        candidate: {domain: "probe.example",
                                    ascii_form: "probe.example",
                                    registrable: "probe.example",
                                    family: "keyword", rule: "x",
                                    technique: "combosquatting",
                                    importance: "High", weight: 70},
                        facts: {source, dns_status: status, a_records: records,
                                mx_records: [], ns_records: [], spf: null,
                                dmarc: null, registrar: "R", asn: "AS1",
                                asn_org: "Org", country: "US",
                                infra_role: "VPS"},
                        signals: [], tier: "WATCH", score: 40,
                        similarity_pct: 80, mutation_type: "x",
                        status: source === "OFFLINE FIXTURE" ? "FIXTURE" : "LIVE INFRA",
                        timeline: [], dna: null, drift: false, drift_data: null,
                        inspection: inspected ? {title: "x"} : null,
                        confidence_score: 40, confidence_level: "LOW",
                        confidence_factors: [], confidence_missing: [],
                        business_impact: null
                    };
                    renderDossier(finding);
                    return document.querySelector(
                        "#investigation-drawer .dossier-meta .badge").textContent;
                }""",
                {"status": status, "records": records, "source": source,
                 "inspected": inspected},
            )
            assert badge == expected, f"{status}/{source}: {badge}"

        # No facts at all.
        badge = page.evaluate(
            """() => {
                renderDossier({
                    domain: "raw.example",
                    candidate: {domain: "raw.example", ascii_form: "raw.example",
                                registrable: "raw.example", family: "keyword",
                                rule: "x", technique: "combosquatting",
                                importance: "High", weight: 70},
                    facts: null, signals: [], tier: "WATCH", score: 10,
                    similarity_pct: 70, mutation_type: "x",
                    status: "UNRESOLVED", timeline: [], dna: null,
                    drift: false, drift_data: null, inspection: null,
                    confidence_score: null, confidence_level: null,
                    confidence_factors: [], confidence_missing: [],
                    business_impact: null
                });
                return document.querySelector(
                    "#investigation-drawer .dossier-meta .badge").textContent;
            }"""
        )
        assert badge == "NO ENRICHMENT"
        browser.close()


def test_cluster_ui_shows_weak_member_and_edge_evidence(server):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("Playwright not installed")

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.goto(server, wait_until="load")
        page.evaluate(
            """() => {
                currentData = {findings: [], clusters: [{
                    ip: "203.0.113.10", asn: "AS1", org: "Mixed",
                    country: "US", role: "VPS Provider",
                    confidence: 21, core_confidence: 48,
                    relationship_level: "strong_core_with_peripheral_members",
                    data_source: "live", threats: 0,
                    caveat: "co-location is not ownership",
                    evidence: [{indicator: "ip", value: "203.0.113.10",
                                weight: 20, strength: "shared_address"}],
                    edges: [
                        {from: "a.example", to: "b.example",
                         indicator: "ip", value: "203.0.113.10",
                         weight: 20, strength: "shared_address"},
                        {from: "b.example", to: "c.example",
                         indicator: "nameserver", value: "ns.x",
                         weight: 15, strength: "shared_authoritative_ns"}
                    ],
                    members: [
                        {domain: "a.example", tier: "WATCH", score: 1,
                         membership_class: "core", membership_confidence: 48,
                         connected_to: ["b.example"]},
                        {domain: "b.example", tier: "WATCH", score: 1,
                         membership_class: "core", membership_confidence: 48,
                         connected_to: ["a.example"]},
                        {domain: "c.example", tier: "WATCH", score: 1,
                         membership_class: "peripheral", membership_confidence: 21,
                         connected_to: ["b.example"]}
                    ]
                }]};
                renderClusters();
            }"""
        )
        text = page.locator("#clusters-container").inner_text()
        assert "STRONG_CORE_WITH_PERIPHERAL_MEMBERS" in text.upper()
        assert "weakest member" in text
        assert "Core confidence: 48%" in text
        assert "CORE" in text and "PERIPHERAL" in text
        assert "PERIPHERAL 21%" in text
        assert "Edge:" in text
        assert "b.example" in text and "c.example" in text
        browser.close()


def test_cluster_ui_separates_strong_cores_from_weak_bridges(server):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("Playwright not installed")

    cluster = {
        "ip": "198.51.100.20",
        "ips": ["198.51.100.20", "203.0.113.10"],
        "asn": "AS1", "org": "Mixed",
        "country": "US", "role": "VPS Provider",
        "confidence": 21, "core_confidence": 48,
        "relationship_level": "strong_cores_with_weak_links",
        "data_source": "live", "threats": 0,
        "caveat": "co-location is not ownership",
        "evidence": [
            {"indicator": "tls_certificate", "value": "AA",
             "values": ["AA", "CC"], "weight": 25,
             "strength": "shared_certificate", "provenance": "current"},
            {"indicator": "ip", "value": "198.51.100.20",
             "values": ["198.51.100.20", "203.0.113.10"], "weight": 20,
             "strength": "shared_address", "provenance": "current"},
            {"indicator": "nameserver", "value": "ns.bridge.example",
             "values": ["ns.bridge.example"], "weight": 15,
             "strength": "shared_authoritative_ns", "provenance": "current"},
            {"indicator": "asn", "value": "AS1", "values": ["AS1"],
             "weight": 3, "strength": "shared_provider",
             "provenance": "current"},
        ],
        "edges": [
            {"from": "a.example", "to": "b.example", "indicator": "ip",
             "value": "203.0.113.10", "weight": 20,
             "strength": "shared_address", "provenance": "current"},
            {"from": "b.example", "to": "c.example", "indicator": "nameserver",
             "value": "ns.bridge.example", "weight": 15,
             "strength": "shared_authoritative_ns", "provenance": "current"},
            {"from": "c.example", "to": "d.example", "indicator": "ip",
             "value": "198.51.100.20", "weight": 20,
             "strength": "shared_address", "provenance": "current"},
        ],
        "cores": [
            {"id": 0, "members": ["a.example", "b.example"],
             "confidence": 48, "level": "strong", "source": "live"},
            {"id": 1, "members": ["c.example", "d.example"],
             "confidence": 48, "level": "strong", "source": "live"},
        ],
        "bridges": [{
            "from": "b.example", "to": "c.example",
            "from_core": 0, "to_core": 1,
            "edges": [
                {"indicator": "nameserver", "value": "ns.bridge.example",
                 "weight": 15},
                {"indicator": "asn", "value": "AS1", "weight": 3},
            ],
            "strength": 18, "independent_indicators": 2,
            "confidence": 21, "level": "weak",
        }],
        "cohesion": {
            "confidence": 21, "level": "weak",
            "method": "maximum-spanning-tree bottleneck across strong cores",
            "core_count": 2, "bridge_count": 1, "bottleneck_strength": 18,
        },
        "members": [
            {"domain": "a.example", "tier": "WATCH", "score": 1,
             "membership_class": "core", "membership_confidence": 48,
             "connected_to": ["b.example"]},
            {"domain": "b.example", "tier": "WATCH", "score": 1,
             "membership_class": "core", "membership_confidence": 48,
             "connected_to": ["a.example"]},
            {"domain": "c.example", "tier": "WATCH", "score": 1,
             "membership_class": "core", "membership_confidence": 48,
             "connected_to": ["d.example"]},
            {"domain": "d.example", "tier": "WATCH", "score": 1,
             "membership_class": "core", "membership_confidence": 48,
             "connected_to": ["c.example"]},
        ],
    }

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        page.goto(server, wait_until="load")
        page.evaluate(
            """(clusters) => {
                currentData = {findings: [], clusters};
                renderClusters();
            }""",
            [cluster],
        )
        text = page.locator("#clusters-container").inner_text()
        upper = text.upper()
        assert "STRONG_CORES_WITH_WEAK_LINKS" in upper
        assert "STRONG_EVIDENCE_OF_COMMON_CONTROL" not in upper
        assert "cross-core coherence" in text
        assert "Strongest core: 48%" in text
        assert "Cores:" in text
        assert "Core 1" in text and "Core 2" in text
        assert "Bridge 1:" in text
        assert "b.example" in text and "c.example" in text
        assert "nameserver=ns.bridge.example (+15)" in text
        assert "= 18 (weak)" in text
        assert text.count("CORE 48%") == 4
        assert "Aggregate indicators" in text
        assert "LIVE DATA" in upper
        assert "IPs:" in text
        assert "198.51.100.20" in text and "203.0.113.10" in text
        assert "tls_certificate=AA | CC" in text
        assert "(LIVE)" in text
        assert "current" in text
        assert "Edge:" in text

        moderate = dict(cluster)
        moderate["relationship_level"] = "strong_cores_with_moderate_links"
        moderate["confidence"] = 25
        moderate["cohesion"] = dict(cluster["cohesion"], confidence=25,
                                     level="moderate", bottleneck_strength=23)
        moderate["bridges"] = [dict(cluster["bridges"][0], strength=23,
                                    level="moderate", confidence=25)]
        page.evaluate(
            """(clusters) => {
                currentData = {findings: [], clusters};
                renderClusters();
            }""",
            [moderate],
        )
        moderate_text = page.locator("#clusters-container").inner_text()
        assert "STRONG_CORES_WITH_MODERATE_LINKS" in moderate_text.upper()
        assert "cross-core coherence" in moderate_text
        assert "25%" in moderate_text
        assert "= 23 (moderate)" in moderate_text

        fixture = dict(cluster)
        fixture["data_source"] = "fixture"
        fixture["cores"] = [dict(core, source="fixture")
                            for core in cluster["cores"]]
        fixture["edges"] = [dict(edge, provenance="fixture")
                            for edge in cluster["edges"]]
        fixture["evidence"] = [dict(entry, provenance="fixture")
                               for entry in cluster["evidence"]]
        page.evaluate(
            """(clusters) => {
                currentData = {findings: [], clusters};
                renderClusters();
            }""",
            [fixture],
        )
        fixture_text = page.locator("#clusters-container").inner_text()
        assert "FIXTURE DATA" in fixture_text.upper()
        assert "(FIXTURE)" in fixture_text
        assert ", fixture)" in fixture_text
        browser.close()
