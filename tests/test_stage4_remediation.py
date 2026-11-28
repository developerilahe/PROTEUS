"""Stage 4 remediation: unified scoring, DNS semantics, clustering, confidence/impact."""
from __future__ import annotations

import csv
import io
import itertools
import json
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from core.analysis import assess_domain, calculate_confidence, calculate_risk
from core.enrichment.models import (
    DnsEnrichment, DomainEnrichment, LookupResult, LookupStatus, Registration,
    Reputation,
)
from core.intel import (
    build_campaign_clusters, get_brand_dna, get_drift_status, get_historical_timeline,
)
from core.models import Candidate, DnsFacts, Finding, Signal
from core.resolver import _live_facts
from core.scoring import analyze_candidate
import app as app_module

NOW = datetime.now(timezone.utc).isoformat()
BRAND = "acmecorp.com"


def scan(client, payload):
    response = client.post("/api/scan", json=payload)
    scan_id = response.json()["scan_id"]
    for _ in range(120):
        status = client.get(f"/api/scan/{scan_id}/status").json()
        if status["status"] in ("complete", "failed"):
            break
        time.sleep(0.1)
    return scan_id, client.get(f"/api/scan/{scan_id}/results").json()


def cand(domain="acmecorp-login.xyz", technique="combosquatting", weight=75):
    return Candidate(domain=domain, ascii_form=domain, registrable=domain,
                     family="keyword", rule="brand_plus_token",
                     technique=technique, importance="High", weight=weight)


def live_facts(**kwargs):
    defaults = dict(a_records=("93.184.216.34",), registrar="Example Registrar",
                    asn="AS15133", asn_org="Example CDN", source="LIVE PUBLIC",
                    dns_status="resolved", observed_at=NOW)
    defaults.update(kwargs)
    return DnsFacts(**defaults)


def dns_lookup(status, detail=None, data=None, source="System DNS", checked=NOW):
    return LookupResult(status, data=data, source=source, checked_at=checked,
                        detail=detail)


# --- DNS semantics ---------------------------------------------------------

@pytest.mark.parametrize(
    "primary,expected",
    [
        (dns_lookup(LookupStatus.FOUND, data=("1.2.3.4",)), "resolved"),
        (dns_lookup(LookupStatus.NO_RECORDS, detail="NXDOMAIN"), "nxdomain"),
        (dns_lookup(LookupStatus.NO_RECORDS, detail="No answer"), "nodata"),
        (dns_lookup(LookupStatus.LOOKUP_FAILED, detail="LifetimeTimeout"), "timeout"),
        (dns_lookup(LookupStatus.LOOKUP_FAILED, detail="SERVFAIL"), "servfail"),
        (dns_lookup(LookupStatus.LOOKUP_FAILED, detail="REFUSED"), "refused"),
        (dns_lookup(LookupStatus.LOOKUP_FAILED, detail="boom"), "lookup_failed"),
        (dns_lookup(LookupStatus.SOURCE_UNAVAILABLE), "source_unavailable"),
        (dns_lookup(LookupStatus.NOT_COLLECTED, checked=None), "not_collected"),
    ],
)
def test_dns_status_classification(primary, expected):
    enrichment = DomainEnrichment(
        "probe.example", "probe.example",
        rdap=LookupResult(LookupStatus.NO_RECORDS, source="RDAP", checked_at=NOW),
        dns=DnsEnrichment(a=primary),
    )
    facts = _live_facts(enrichment)
    assert facts is not None
    assert facts.dns_status == expected


def test_failed_dns_is_not_treated_as_nxdomain():
    failed = _live_facts(DomainEnrichment(
        "probe.example", "probe.example",
        rdap=LookupResult(LookupStatus.FOUND, Registration(registrar="R"),
                          source="RDAP", checked_at=NOW),
        dns=DnsEnrichment(a=dns_lookup(LookupStatus.LOOKUP_FAILED, "LifetimeTimeout")),
    ))
    nx = _live_facts(DomainEnrichment(
        "probe.example", "probe.example",
        rdap=LookupResult(LookupStatus.FOUND, Registration(registrar="R"),
                          source="RDAP", checked_at=NOW),
        dns=DnsEnrichment(a=dns_lookup(LookupStatus.NO_RECORDS, "NXDOMAIN")),
    ))
    c = cand()
    failed_conf = calculate_confidence(c, facts=failed)
    nx_conf = calculate_confidence(c, facts=nx)
    assert failed.dns_status == "timeout"
    assert nx.dns_status == "nxdomain"
    assert failed_conf.confidence_score < nx_conf.confidence_score
    assert all("no active routing" not in f.lower() for f in failed_conf.corroborating_factors)


def test_fixture_facts_do_not_earn_live_confidence():
    fixture = DnsFacts(a_records=("1.2.3.4",), source="OFFLINE FIXTURE",
                       dns_status="fixture", registrar="R", asn="AS1")
    live = live_facts()
    fixture_conf = calculate_confidence(cand(), facts=fixture)
    live_conf = calculate_confidence(cand(), facts=live)
    assert fixture_conf.confidence_score < live_conf.confidence_score
    assert any("Fixture" in f for f in fixture_conf.corroborating_factors)


# --- Unified scoring -------------------------------------------------------

def test_initial_and_final_share_one_model():
    c = cand()
    facts = live_facts(mx_records=("10 mx.example",))
    initial = calculate_risk(BRAND, c, facts)
    same = assess_domain(BRAND, c, facts, inspection=None)
    assert initial.risk_score == same["risk_score"]
    assert initial.severity == same["severity"]
    assert [(s.key, s.points) for s in initial.signals] == [
        (s["key"], s["points"]) for s in same["signals"]
    ]


def test_inspection_evidence_changes_final_only_when_present():
    c = cand()
    facts = live_facts()
    initial = calculate_risk(BRAND, c, facts)
    insp = {
        "title": "AcmeCorp Login", "brand_mentions": ["AcmeCorp"],
        "forms": [{"form_index": 0, "form_type": "login",
                   "fields": [{"name": "password", "type": "password"}],
                   "external_destination": False, "destination_domain": None,
                   "action": "/login", "method": "post"}],
        "redirects": [], "errors": [],
    }
    final = calculate_risk(BRAND, c, facts, inspection=insp)
    assert final.risk_score >= initial.risk_score
    assert "credential_form" in {s.key for s in final.signals}
    # Reassessment with the same evidence is deterministic.
    again = calculate_risk(BRAND, c, facts, inspection=insp)
    assert (again.risk_score, again.severity) == (final.risk_score, final.severity)


def test_risk_can_decrease_when_evidence_changes():
    c = cand()
    young = live_facts(created_days_ago=3)
    old = live_facts(created_days_ago=2000)
    high = calculate_risk(BRAND, c, young)
    low = calculate_risk(BRAND, c, old)
    assert high.risk_score > low.risk_score
    assert "fresh_domain" in {s.key for s in high.signals}
    assert "fresh_domain" not in {s.key for s in low.signals}


def test_similarity_only_is_marked_lexical_and_has_no_malicious_claim():
    c = cand("acmecorp-login.xyz")
    risk = calculate_risk(BRAND, c, None)
    assert {s.provenance for s in risk.signals} <= {"lexical", "heuristic", "static"}
    assert not any(s.provenance in ("observed", "threat_intel") for s in risk.signals)


# --- Threat intelligence ---------------------------------------------------

def test_threat_intel_mapping_hit_no_hit_unavailable_and_stale():
    hit = DomainEnrichment(
        "x.example", "x.example",
        reputation=LookupResult(LookupStatus.FOUND,
                                Reputation(malicious=4, suspicious=1),
                                source="VirusTotal", checked_at=NOW),
    )
    clean = DomainEnrichment(
        "x.example", "x.example",
        reputation=LookupResult(LookupStatus.NO_RECORDS, source="VirusTotal",
                                checked_at=NOW),
    )
    unavailable = DomainEnrichment(
        "x.example", "x.example",
        reputation=LookupResult(LookupStatus.SOURCE_UNAVAILABLE,
                                source="VirusTotal", checked_at=None),
    )
    stale = DomainEnrichment(
        "x.example", "x.example",
        reputation=LookupResult(LookupStatus.FOUND,
                                Reputation(malicious=4),
                                source="VirusTotal",
                                checked_at="2020-01-01T00:00:00+00:00"),
    )
    assert app_module._threat_intel_from_enrichment(hit)["malicious_votes"] == 4
    assert app_module._threat_intel_from_enrichment(clean)["status"] == "no_records"
    assert app_module._threat_intel_from_enrichment(unavailable) is None
    assert app_module._threat_intel_from_enrichment(stale)["stale"] is True

    c = cand()
    base = calculate_risk(BRAND, c, live_facts())
    scored = calculate_risk(BRAND, c, live_facts(),
                            threat_intel=app_module._threat_intel_from_enrichment(hit))
    assert scored.risk_score > base.risk_score
    assert any(s.provenance == "threat_intel" for s in scored.signals)


def test_missing_threat_intel_does_not_increase_confidence():
    c = cand()
    facts = live_facts()
    missing = calculate_confidence(c, facts=facts, threat_intel=None)
    clean = calculate_confidence(c, facts=facts, threat_intel={
        "source": "VirusTotal", "checked_at": NOW, "status": "no_records"})
    stale = calculate_confidence(c, facts=facts, threat_intel={
        "source": "VirusTotal", "checked_at": NOW, "malicious_votes": 9,
        "stale": True})
    # DIE-04/GAP-219: a successful no-match is a scoped negative observation,
    # not corroboration or benignness. It must not increase confidence; an
    # actual hit still may.
    assert clean.confidence_score == missing.confidence_score
    assert "No corroborating external threat report observed" in clean.missing_evidence
    hit = calculate_confidence(c, facts=facts, threat_intel={
        "source": "VirusTotal", "checked_at": NOW, "blocklists": ["test-list"]})
    assert hit.confidence_score > missing.confidence_score
    assert stale.confidence_score <= missing.confidence_score + 10


# --- Clustering ------------------------------------------------------------

def _finding(domain, ip, role="Shared Hosting", org="Host", tls=None, ns=()):
    facts = DnsFacts(a_records=(ip,), asn="AS1", asn_org=org, country="US",
                     infra_role=role, tls_fingerprint=tls,
                     ns_records=tuple(ns), source="LIVE PUBLIC",
                     dns_status="resolved", observed_at=NOW,
                     tls_observed_at=NOW if tls else None)
    return Finding(brand=BRAND, candidate=cand(domain), facts=facts,
                   signals=(Signal("x", "x", 10),), tier="WATCH")


def test_shared_cdn_ip_alone_does_not_create_a_campaign():
    findings = [
        _finding("a.example", "104.20.23.154", role="CDN", org="Cloudflare, Inc."),
        _finding("b.example", "104.20.23.154", role="CDN", org="Cloudflare, Inc."),
        _finding("c.example", "104.20.23.154", role="CDN", org="Cloudflare, Inc."),
    ]
    clusters = build_campaign_clusters(findings)
    assert clusters == []


def test_shared_non_cdn_ip_and_tls_is_stronger_than_one_indicator():
    findings = [
        _finding("a.example", "203.0.113.10", role="VPS Provider", tls="AA:BB"),
        _finding("b.example", "203.0.113.10", role="VPS Provider", tls="AA:BB"),
    ]
    clusters = build_campaign_clusters(findings)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["relationship_level"] == "strong_evidence_of_common_control"
    assert {e["indicator"] for e in cluster["evidence"]} >= {"ip", "tls_certificate"}
    assert cluster["confidence"] < 90


def test_clustering_is_deterministic_and_identity_is_not_confirmed():
    findings = [_finding("a.example", "203.0.113.10", role="VPS Provider"),
                _finding("b.example", "203.0.113.10", role="VPS Provider")]
    first = json.dumps(build_campaign_clusters(findings), sort_keys=True)
    second = json.dumps(build_campaign_clusters(findings), sort_keys=True)
    assert first == second
    cluster = build_campaign_clusters(findings)[0]
    assert cluster["relationship_level"] != "confirmed_campaign"
    assert cluster["pivot"]["indicator"] == "ip"


def test_nameserver_only_relationship_is_not_a_high_confidence_campaign():
    findings = [
        _finding("a.example", "203.0.113.10", ns=("ns1.private-host.example",)),
        _finding("b.example", "203.0.113.11", ns=("ns1.private-host.example",)),
    ]
    clusters = build_campaign_clusters(findings)
    assert all(c["confidence"] < 50 for c in clusters)


# --- Synthetic evidence ----------------------------------------------------

def test_hash_outputs_are_not_observations_or_status_inputs():
    facts = live_facts(past_ips=(("45.1.2.3", "2026-01-01T00:00:00+00:00"),))
    f = Finding(brand=BRAND, candidate=cand(), facts=facts,
                signals=(Signal("x", "x", 10),), tier="WATCH")
    drift, data = get_drift_status(f, 2)
    assert drift is True
    assert data["basis"] == "observed DNS history"
    assert data["synthetic"] is False

    fixture = Finding(brand=BRAND, candidate=cand(),
                      facts=DnsFacts(a_records=("1.2.3.4",), source="OFFLINE FIXTURE",
                                     dns_status="fixture"),
                      signals=(Signal("x", "x", 10),), tier="WATCH")
    assert get_drift_status(fixture, 2) == (False, None)
    assert "precrime" not in app_module.FindingSchema.model_fields
    assert "PRECRIME" not in {s.value for s in app_module.Status}
    dna = get_brand_dna(BRAND, fixture, 1)
    assert dna["synthetic"] is True
    assert "heuristic" in dna["basis"]


def test_signal_provenance_is_exposed_and_fixture_is_labelled():
    fixture = DnsFacts(a_records=("1.2.3.4",), source="OFFLINE FIXTURE",
                       dns_status="fixture")
    finding = analyze_candidate(BRAND, cand(), fixture, allowlist=None)
    infra = [s for s in finding.signals if s.key in ("a_record", "mx_present")]
    assert infra
    assert all(s.provenance == "fixture" for s in infra)
    schema = app_module._to_finding_schema(
        finding, BRAND, 1, False,
        initial_score=finding.score, initial_tier=app_module.Tier(finding.tier),
        initial_signals=finding.signals,
    )
    assert {s.provenance for s in schema.signals} >= {"fixture", "lexical", "heuristic"}


def test_score_cap_is_explicit():
    finding = Finding(brand=BRAND, candidate=cand(), facts=None,
                      signals=(Signal("x", "x", 50), Signal("y", "y", 50)),
                      tier="HIGH")
    schema = app_module._to_finding_schema(
        finding, BRAND, 1, False,
        initial_score=finding.score, initial_tier=app_module.Tier(finding.tier),
        initial_signals=finding.signals,
        final_score=100,
        final_tier=app_module.Tier.CRITICAL,
        final_signals=[
            app_module.SignalSchema(key=f"s{i}", label="s", points=30)
            for i in range(5)
        ],
    )
    assert schema.score_capped is True
    assert schema.signal_total == 150


def test_stale_dns_observation_loses_live_credit():
    fresh = live_facts()
    stale = live_facts(observed_at="2020-01-01T00:00:00+00:00")
    fresh_conf = calculate_confidence(cand(), facts=fresh)
    stale_conf = calculate_confidence(cand(), facts=stale)
    assert stale_conf.confidence_score < fresh_conf.confidence_score
    assert any("stale" in f.lower() for f in stale_conf.missing_evidence)


def test_risk_and_confidence_can_diverge():
    high_button = Candidate(
        domain="\u0430cmecorp.com", ascii_form="xn--cmecorp-1fg.com",
        registrable="\u0430cmecorp.com", family="homoglyph",
        rule="single_char_swap", technique="homoglyph",
        importance="Very High", weight=90)
    high_risk = calculate_risk(BRAND, high_button, None)
    low_conf = calculate_confidence(high_button)
    assert high_risk.risk_score >= 55
    assert low_conf.confidence_score < 50

    benign = Candidate(domain="shop.example", ascii_form="shop.example",
                       registrable="shop.example", family="unknown",
                       rule="unknown", technique="unknown",
                       importance="Low", weight=10)
    facts = live_facts(mx_records=("10 mx.example",), spf="v=spf1 -all",
                       dmarc="v=DMARC1; p=reject")
    insp = {"title": "Example Shop", "brand_mentions": [],
            "forms": [{"form_index": 0, "form_type": "login",
                       "fields": [{"name": "password", "type": "password"}],
                       "external_destination": False,
                       "destination_domain": None, "action": "/login",
                       "method": "post"}],
            "redirects": [], "errors": []}
    low_risk = calculate_risk(BRAND, benign, facts, inspection=insp)
    high_conf = calculate_confidence(
        benign, facts=facts, inspection=insp,
        threat_intel={"source": "VirusTotal", "checked_at": NOW,
                      "malicious_votes": 1})
    assert low_risk.risk_score < 55
    assert high_conf.confidence_score >= 75


def test_low_similarity_with_strong_intel_produces_intel_signal():
    benign = Candidate(domain="arp.com", ascii_form="arp.com",
                       registrable="arp.com", family="keyword",
                       rule="brand_abbreviation", technique="brand_abbreviation",
                       importance="Medium", weight=45)
    base = calculate_risk(BRAND, benign, live_facts())
    scored = calculate_risk(BRAND, benign, live_facts(), threat_intel={
        "source": "VirusTotal", "checked_at": NOW, "malicious_votes": 5})
    assert scored.risk_score > base.risk_score
    assert any(s.provenance == "threat_intel" for s in scored.signals)


def test_multiple_weak_signals_do_not_auto_escalate_without_observation():
    weak = Candidate(domain="secure-acmecorp.xyz", ascii_form="secure-acmecorp.xyz",
                     registrable="secure-acmecorp.xyz", family="keyword",
                     rule="brand_plus_token", technique="combosquatting",
                     importance="Medium", weight=45)
    risk = calculate_risk(BRAND, weak, None)
    assert risk.severity in ("LOW", "WATCH")
    assert not any(s.provenance in ("observed", "threat_intel") for s in risk.signals)


def test_api_wires_threat_intelligence_into_scoring(monkeypatch):
    from fastapi.testclient import TestClient
    from core.enrichment.models import Reputation

    domain = "acmecorp-login.com"

    class FakeResolver:
        def __init__(self, *args, **kwargs):
            pass

        def resolve(self, domain_arg, registrable):
            facts = DnsFacts(
                a_records=("93.184.216.34",), mx_records=("10 mx.example",),
                registrar="Example Registrar", asn="AS15133",
                source="LIVE PUBLIC", dns_status="resolved",
                observed_at=NOW)
            enrichment = DomainEnrichment(
                domain_arg, registrable,
                reputation=LookupResult(
                    LookupStatus.FOUND, Reputation(malicious=5),
                    source="VirusTotal", checked_at=NOW),
            )
            return facts, enrichment

        def lookup(self, registrable):
            return self.resolve(registrable, registrable)[0]

    monkeypatch.setattr(app_module, "DynamicResolver", FakeResolver)
    monkeypatch.setattr(app_module, "generate",
                        lambda brand, max_candidates=2000, **kwargs: [
                            Candidate(domain=domain, ascii_form=domain,
                                      registrable=domain, family="keyword",
                                      rule="brand_plus_token",
                                      technique="combosquatting",
                                      importance="High", weight=70,
                                      provenance=(("rule", "x"),))])
    client = TestClient(app_module.app, raise_server_exceptions=False)
    response = client.post("/api/scan", json={
        "brand": BRAND, "scan_pass": 1, "online_enrich": True,
        "inspect_websites": False})
    scan_id = response.json()["scan_id"]
    import time
    for _ in range(80):
        status = client.get(f"/api/scan/{scan_id}/status").json()
        if status["status"] in ("complete", "failed"):
            break
        time.sleep(0.1)
    results = client.get(f"/api/scan/{scan_id}/results").json()
    finding = results["findings"][0]
    keys = {s["key"] for s in finding["signals"]}
    assert "threat_intel_flagged" in keys
    assert any("VirusTotal" in factor for factor in finding["confidence_factors"])
    assert finding["confidence_score"] is not None


def test_fixture_and_live_timeline_semantics():
    from core.intel import get_historical_timeline

    fixture = Finding(brand=BRAND, candidate=cand(),
                      facts=DnsFacts(a_records=("1.2.3.4",),
                                     source="OFFLINE FIXTURE",
                                     dns_status="fixture"),
                      signals=(Signal("x", "x", 10),), tier="WATCH")
    assert get_historical_timeline(fixture) == []

    live = Finding(brand=BRAND, candidate=cand(),
                   facts=DnsFacts(
                       a_records=("93.184.216.34",), mx_records=("10 mx.example",),
                       tls_not_before="2026-10-01T00:00:00+00:00",
                       tls_issuer="Example CA", source="LIVE PUBLIC",
                       dns_status="resolved", observed_at=NOW),
                   signals=(Signal("x", "x", 10),), tier="WATCH")
    events = get_historical_timeline(live)
    assert events
    assert all(e["synthetic"] is False for e in events)
    assert all(e["source"] in ("DNS lookup", "TLS certificate", "scan") for e in events)
    assert all(e["time"] in (NOW, "2026-10-01T00:00:00+00:00") for e in events)


def test_status_fixture_versus_live():
    fixture = Finding(brand=BRAND, candidate=cand(),
                      facts=DnsFacts(a_records=("1.2.3.4",),
                                     source="OFFLINE FIXTURE",
                                     dns_status="fixture"),
                      signals=(Signal("x", "x", 10),), tier="WATCH")
    live = Finding(brand=BRAND, candidate=cand(),
                   facts=live_facts(), signals=(Signal("x", "x", 10),), tier="WATCH")
    fixture_schema = app_module._to_finding_schema(
        fixture, BRAND, 1, False, initial_score=10,
        initial_tier=app_module.Tier.WATCH, initial_signals=fixture.signals)
    live_schema = app_module._to_finding_schema(
        live, BRAND, 1, False, initial_score=10,
        initial_tier=app_module.Tier.WATCH, initial_signals=live.signals)
    assert fixture_schema.status.value == "FIXTURE"
    assert live_schema.status.value == "LIVE INFRA"


def test_online_resolver_has_no_fixture_fallback():
    from core.resolver import DynamicResolver
    from pathlib import Path
    fixture = Path(r"C:\Users\hm\PROTEUS\data\fixtures\dns_fixture.json")
    assert DynamicResolver(fixture, online=True)._fixture is None  # noqa: SLF001
    assert DynamicResolver(fixture, online=False)._fixture is not None  # noqa: SLF001


def test_cluster_edges_and_mixed_metadata():
    findings = [
        _finding("a.example", "203.0.113.10", role="VPS Provider", org="Org A",
                 tls="AA"),
        _finding("b.example", "203.0.113.10", role="Cloud Hosting", org="Org B",
                 tls="AA"),
    ]
    cluster = build_campaign_clusters(findings)[0]
    assert cluster["edges"]
    assert all({"from", "to", "indicator", "weight"} <= set(e) for e in cluster["edges"])
    assert cluster["org"] == "Mixed"
    assert cluster["role"] == "Mixed"
    assert cluster["data_source"] == "live"


def test_confidence_independence_wording():
    c = cand()
    facts = live_facts(mx_records=("10 mx.example",))
    insp = {"title": "x", "forms": [{"form_type": "login", "fields": []}],
            "redirects": [], "errors": []}
    no_provider = calculate_confidence(c, facts=facts, inspection=insp)
    with_provider = calculate_confidence(
        c, facts=facts, inspection=insp,
        threat_intel={"source": "VirusTotal", "checked_at": NOW,
                      "malicious_votes": 2})
    assert not any("independent live sources" in f.lower()
                   for f in no_provider.corroborating_factors)
    assert any("single provider" in f.lower() for f in with_provider.corroborating_factors)
    assert not any("three independent" in f.lower()
                   for f in with_provider.corroborating_factors)


def test_timeline_and_osint_have_no_precrime_or_fixture_history():
    client = TestClient(app_module.app, raise_server_exceptions=False)
    sid, results = scan(client, {"brand": BRAND, "scan_pass": 2,
                                 "online_enrich": False, "inspect_websites": False})
    for finding in results["findings"]:
        assert finding["timeline"] == []
        assert all(item.get("type") != "precrime"
                   for item in (finding.get("osint") or {}).get("intel", []))
        assert finding["status"] in ("FIXTURE", "UNRESOLVED", "DRIFT DETECTED")


def test_csv_includes_dns_status_confidence_and_impact_details():
    client = TestClient(app_module.app, raise_server_exceptions=False)
    sid, results = scan(client, {"brand": BRAND, "scan_pass": 1,
                                 "online_enrich": False, "inspect_websites": False})
    finding = results["findings"][0]
    assert all(c["data_source"] == "fixture" for c in results["clusters"])
    csv_text = client.get(f"/api/export/csv?scan_id={sid}").text
    row = next(r for r in csv.DictReader(io.StringIO(csv_text))
               if r["domain"] == finding["candidate"]["domain"])
    for column in ("dns_status", "confidence_factors", "confidence_missing",
                   "observed_at", "tls_observed_at",
                   "impact_harm_categories", "impact_financial", "impact_reputation"):
        assert column in row
    assert row["dns_status"] == "fixture"
    assert row["impact_level"] == (finding["business_impact"] or {}).get("impact_level")


def test_api_preserves_confidence_impact_and_final_clusters(monkeypatch):
    """End-to-end API: confidence, per-finding impact, and final clusters."""
    from fastapi.testclient import TestClient
    from core.schemas import (
        FormEvidenceSchema, FormFieldSchema, InspectionResultSchema,
        RedirectHopSchema,
    )
    from datetime import datetime, timezone

    domains = ["acmecorp-login.com", "acmecorp-verify.com"]

    def fake_generate(brand, max_candidates=2000, *, rank_by_similarity=False):
        return [Candidate(domain=d, ascii_form=d, registrable=d,
                          family="keyword", rule="brand_plus_token",
                          technique="combosquatting", importance="High",
                          weight=70, provenance=(("rule", "x"),))
                for d in domains]

    class FakeOrch:
        max_inspections = 20

        async def inspect_findings(self, findings, brand):
            return {
                f.candidate.domain: InspectionResultSchema(
                    domain=f.candidate.domain, url="http://x/", final_url="http://x/",
                    title="AcmeCorp Portal Login",
                    visible_text="Sign in",
                    metadata={}, brand_mentions=["AcmeCorp"], images=[],
                    forms=[FormEvidenceSchema(
                        form_index=0, action="https://drop.example/", method="post",
                        fields=[FormFieldSchema(name="password", type="password")],
                        external_destination=True,
                        destination_domain="drop.example", form_type="login")],
                    redirects=[RedirectHopSchema(
                        from_url="http://x/", to_url="https://drop.example/",
                        status_code=302, redirect_type="http")],
                    screenshots={}, errors=[],
                    timestamp=datetime.now(timezone.utc),
                    inspection_duration_ms=1)
                for f in findings
            }

    monkeypatch.setattr(app_module, "generate", fake_generate)
    monkeypatch.setattr(app_module, "inspection_orchestrator", FakeOrch())
    client = TestClient(app_module.app, raise_server_exceptions=False)
    response = client.post("/api/scan", json={
        "brand": BRAND, "scan_pass": 1, "online_enrich": False,
        "inspect_websites": True})
    scan_id = response.json()["scan_id"]
    import time
    for _ in range(80):
        status = client.get(f"/api/scan/{scan_id}/status").json()
        if status["status"] in ("complete", "failed"):
            break
        time.sleep(0.1)
    results = client.get(f"/api/scan/{scan_id}/results").json()
    findings = results["findings"]
    assert len(findings) == 2
    final_scores = {}
    for finding in findings:
        assert isinstance(finding["confidence_score"], int)
        assert finding["confidence_level"] in ("HIGH", "MEDIUM", "LOW")
        assert finding["business_impact"] is not None
        assert finding["business_impact"]["impact_level"] in (
            "CRITICAL", "HIGH", "MODERATE", "LOW")
        assert finding["initial_score"] is not None
        assert finding["score"] >= finding["initial_score"]
        final_scores[finding["candidate"]["domain"]] = (
            finding["tier"], finding["score"])
    # Clusters are rebuilt from final assessment data.
    assert results["clusters"]
    for cluster in results["clusters"]:
        assert cluster["relationship_level"] in (
            "infrastructure_cooccurrence",
            "potential_operational_relationship",
            "strong_core_with_peripheral_members",
            "strong_cores_with_weak_links",
            "strong_cores_with_moderate_links",
            "strong_evidence_of_common_control",
        )
        for member in cluster["members"]:
            assert final_scores[member["domain"]] == (member["tier"], member["score"])

    export = client.get(f"/api/export/json?scan_id={scan_id}").json()
    exported = next(f for f in export["findings"]
                    if f["domain"] == domains[0])
    assert exported["confidence_score"] is not None
    assert exported["business_impact"] is not None
    assert exported["facts"]["source"] == "OFFLINE FIXTURE"
    csv_text = client.get(f"/api/export/csv?scan_id={scan_id}").text
    header = csv_text.splitlines()[0]
    for column in ("confidence_score", "impact_level", "facts_source", "initial_score"):
        assert column in header


# --- REVIEW-4-012: TLS timeline uses observation time, not validity --------

def _timeline_finding(**facts_kwargs):
    defaults = dict(source="LIVE PUBLIC", dns_status="resolved")
    defaults.update(facts_kwargs)
    return Finding(brand=BRAND, candidate=cand("timeline.example"),
                   facts=DnsFacts(**defaults),
                   signals=(Signal("x", "x", 1),), tier="WATCH")


def test_tls_validity_without_observation_time_is_not_history():
    finding = _timeline_finding(
        tls_not_before="2020-01-01T00:00:00+00:00",
        tls_not_after="2021-01-01T00:00:00+00:00",
    )
    events = get_historical_timeline(finding)
    assert events == []
    assert not any(event["kind"] == "tls" for event in events)


def test_tls_timeline_uses_collection_time_and_preserves_validity():
    observed = "2026-11-21T05:30:00+00:00"
    finding = _timeline_finding(
        tls_not_before="2020-01-01T00:00:00+00:00",
        tls_not_after="2021-01-01T00:00:00+00:00",
        tls_observed_at=observed,
    )
    tls = [e for e in get_historical_timeline(finding) if e["kind"] == "tls"]
    assert len(tls) == 1
    event = tls[0]
    # The timeline time is the collection time, never the validity start.
    assert event["time"] == observed
    assert event["observed_at"] == observed
    assert event["time"] != event["valid_from"]
    assert event["valid_from"] == "2020-01-01T00:00:00+00:00"
    assert event["valid_to"] == "2021-01-01T00:00:00+00:00"
    assert event["synthetic"] is False
    assert event["source"] == "certificate lookup"


def test_stale_certificate_validity_with_recent_observation_uses_observation():
    observed = "2026-11-21T05:30:00+00:00"
    finding = _timeline_finding(
        tls_not_before="2015-06-01T00:00:00+00:00",
        tls_not_after="2016-06-01T00:00:00+00:00",
        tls_observed_at=observed,
    )
    event = next(e for e in get_historical_timeline(finding) if e["kind"] == "tls")
    assert event["time"] == observed


def test_fixture_certificate_never_produces_history():
    finding = Finding(
        brand=BRAND, candidate=cand("fixture.example"),
        facts=DnsFacts(
            a_records=("1.2.3.4",), source="OFFLINE FIXTURE",
            dns_status="fixture",
            tls_not_before="2020-01-01T00:00:00+00:00",
            tls_not_after="2021-01-01T00:00:00+00:00",
            tls_observed_at="2026-11-21T05:30:00+00:00",
        ),
        signals=(Signal("x", "x", 1),), tier="WATCH",
    )
    assert get_historical_timeline(finding) == []


def test_dns_and_mx_history_use_collection_time():
    observed = "2026-11-21T05:30:00+00:00"
    finding = _timeline_finding(
        a_records=("93.184.216.34",),
        mx_records=("10 mx.example",),
        observed_at=observed,
    )
    events = {e["kind"]: e for e in get_historical_timeline(finding)}
    assert events["dns"]["time"] == observed
    assert events["mail"]["time"] == observed
    assert events["dns"]["source"] == "DNS lookup"
    assert events["scan"]["time"] == observed
    assert "provider observation time" in events["scan"]["event"]


def test_live_finding_without_collection_time_has_no_history():
    finding = _timeline_finding(a_records=("93.184.216.34",))
    assert get_historical_timeline(finding) == []


def test_live_facts_populate_certificate_observation_and_validity():
    """Resolver keeps validity metadata separate from the collection time."""
    from core.enrichment.models import Certificate

    observed = "2026-11-21T05:30:00+00:00"
    enrichment = DomainEnrichment(
        "probe.example", "probe.example",
        rdap=LookupResult(LookupStatus.NO_RECORDS, source="RDAP",
                          checked_at=observed),
        dns=DnsEnrichment(a=dns_lookup(LookupStatus.FOUND, data=("1.2.3.4",),
                                       checked=observed)),
        certificates=LookupResult(
            LookupStatus.FOUND,
            data=(Certificate(
                names=("probe.example",),
                issuer="Example CA",
                not_before="2020-01-01T00:00:00",
                not_after="2021-01-01T00:00:00",
                logged_at="2019-12-31T00:00:00",
            ),),
            source="crt.sh", checked_at=observed,
        ),
    )
    facts = _live_facts(enrichment)
    assert facts.tls_observed_at == observed
    assert facts.tls_not_before == "2020-01-01T00:00:00"
    assert facts.tls_not_after == "2021-01-01T00:00:00"
    event = next(e for e in get_historical_timeline(Finding(
        brand=BRAND, candidate=cand("probe.example"), facts=facts,
        signals=(Signal("x", "x", 1),), tier="WATCH",
    )) if e["kind"] == "tls")
    assert event["time"] == observed
    assert event["time"] != facts.tls_not_before


# --- REVIEW-4-013: weak cluster members do not inherit strong confidence ---

_UNSET = object()


def cluster_finding(domain, ip, ns=(), tls=None, asn="AS1", org="Org",
                    source="LIVE PUBLIC", dns_status="resolved",
                    observed_at=NOW, tls_observed_at=_UNSET):
    if tls_observed_at is _UNSET:
        tls_observed_at = (
            observed_at if tls is not None and source == "LIVE PUBLIC" else None)
    return Finding(
        brand=BRAND, candidate=cand(domain),
        facts=DnsFacts(
            a_records=(ip,), ns_records=tuple(ns), tls_fingerprint=tls,
            asn=asn, asn_org=org, country="US", infra_role="VPS Provider",
            source=source, dns_status=dns_status,
            observed_at=observed_at, tls_observed_at=tls_observed_at,
        ),
        signals=(Signal("x", "x", 1),), tier="WATCH",
    )


def test_cluster_case_a_strong_pair_is_all_core():
    clusters = build_campaign_clusters([
        cluster_finding("a.example", "203.0.113.10", tls="AA:BB"),
        cluster_finding("b.example", "203.0.113.10", tls="AA:BB"),
    ])
    cluster = clusters[0]
    assert cluster["relationship_level"] == "strong_evidence_of_common_control"
    assert {m["membership_class"] for m in cluster["members"]} == {"core"}
    assert cluster["confidence"] == cluster["core_confidence"]


def test_cluster_case_b_weak_member_does_not_inherit_strong_confidence():
    clusters = build_campaign_clusters([
        cluster_finding("a.example", "203.0.113.10", tls="AA:BB"),
        cluster_finding("b.example", "203.0.113.10", tls="AA:BB",
                        ns=("ns.private-host.example",)),
        # c joins only through private NS (15) + shared ASN (3).
        cluster_finding("c.example", "203.0.113.99",
                        ns=("ns.private-host.example",)),
    ])
    assert len(clusters) == 1
    cluster = clusters[0]
    members = {m["domain"]: m for m in cluster["members"]}
    assert members["a.example"]["membership_class"] == "core"
    assert members["b.example"]["membership_class"] == "core"
    assert members["c.example"]["membership_class"] == "peripheral"
    assert members["c.example"]["membership_confidence"] < \
        members["a.example"]["membership_confidence"]
    # Whole-cluster coherence is bounded by the weakest member.
    assert cluster["confidence"] == members["c.example"]["membership_confidence"]
    assert cluster["core_confidence"] > cluster["confidence"]
    assert cluster["relationship_level"] == "strong_core_with_peripheral_members"
    assert cluster["relationship_level"] != "strong_evidence_of_common_control"
    c_edges = [e for e in cluster["edges"]
               if "c.example" in (e["from"], e["to"])]
    assert c_edges and max(e["weight"] for e in c_edges) <= 15
    assert members["c.example"]["membership_evidence"]


def test_cluster_case_c_shared_cdn_only_is_not_a_campaign():
    clusters = build_campaign_clusters([
        cluster_finding("a.example", "104.20.23.154", org="Cloudflare, Inc."),
        cluster_finding("b.example", "104.20.23.154", org="Cloudflare, Inc."),
        cluster_finding("c.example", "104.20.23.154", org="Cloudflare, Inc."),
    ])
    assert clusters == []


def test_cluster_case_d_independent_pairs_are_not_merged():
    clusters = build_campaign_clusters([
        cluster_finding("a.example", "203.0.113.10", tls="AA:BB"),
        cluster_finding("b.example", "203.0.113.10", tls="AA:BB"),
        cluster_finding("c.example", "198.51.100.20", tls="CC:DD"),
        cluster_finding("d.example", "198.51.100.20", tls="CC:DD"),
    ])
    assert len(clusters) == 2
    groups = [{m["domain"] for m in c["members"]} for c in clusters]
    assert {"a.example", "b.example"} in groups
    assert {"c.example", "d.example"} in groups


def test_cluster_case_e_missing_evidence_is_not_corroboration():
    # No shared indicator at all: no cluster.
    assert build_campaign_clusters([
        cluster_finding("a.example", "203.0.113.10", asn=None),
        cluster_finding("b.example", "203.0.113.11", asn=None),
    ]) == []
    # One weak indicator cannot create a strong label or high confidence.
    clusters = build_campaign_clusters([
        cluster_finding("a.example", "203.0.113.10",
                        ns=("ns.private-host.example",), asn=None),
        cluster_finding("b.example", "203.0.113.11",
                        ns=("ns.private-host.example",), asn=None),
    ])
    assert clusters
    for cluster in clusters:
        assert cluster["relationship_level"] == "infrastructure_cooccurrence"
        assert cluster["confidence"] < 50
        assert all(m["membership_class"] != "core" for m in cluster["members"])


# --- DNS status in API/export ---------------------------------------------

@pytest.mark.parametrize(
    "status,records,source,expected",
    [
        ("resolved", ("1.2.3.4",), "LIVE PUBLIC", "resolved"),
        ("source_unavailable", (), "LIVE PUBLIC", "source_unavailable"),
        ("timeout", (), "LIVE PUBLIC", "timeout"),
        ("nxdomain", (), "LIVE PUBLIC", "nxdomain"),
        ("nodata", (), "LIVE PUBLIC", "nodata"),
        ("fixture", ("1.2.3.4",), "OFFLINE FIXTURE", "fixture"),
    ],
)
def test_dns_status_reaches_api_and_csv(status, records, source, expected):
    from core.exporters import export_csv

    findings = [Finding(
        brand=BRAND, candidate=cand("dns.example"),
        facts=DnsFacts(a_records=records, source=source, dns_status=status),
        signals=(Signal("x", "x", 1),), tier="WATCH",
    )]
    schema = app_module._to_dns_facts_schema(findings[0].facts)
    assert schema.dns_status == expected
    rows = list(csv.DictReader(io.StringIO(export_csv(findings))))
    assert rows[0]["dns_status"] == expected
    assert rows[0]["facts_source"] == source


# --- REVIEW-4-020: multiple strong cores must not be merged by a weak bridge

def graph_finding(domain, ips=(), ns=(), tls=None, asn="AS1", org="Org",
                  source="LIVE PUBLIC", dns_status="resolved",
                  observed_at=NOW, tls_observed_at=_UNSET):
    if tls_observed_at is _UNSET:
        tls_observed_at = (
            observed_at if tls is not None and source == "LIVE PUBLIC" else None)
    return Finding(
        brand=BRAND, candidate=cand(domain),
        facts=DnsFacts(
            a_records=tuple(ips), ns_records=tuple(ns), tls_fingerprint=tls,
            asn=asn, asn_org=org, country="US", infra_role="VPS Provider",
            source=source, dns_status=dns_status,
            observed_at=observed_at, tls_observed_at=tls_observed_at,
        ),
        signals=(Signal("x", "x", 1),), tier="WATCH",
    )


def test_cluster_two_strong_pairs_joined_by_weak_bridge_is_not_strong_control():
    clusters = build_campaign_clusters([
        graph_finding("a.example", ["203.0.113.10"], tls="AA"),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.bridge.example"]),
        graph_finding("c.example", ["198.51.100.20"], tls="CC",
                      ns=["ns.bridge.example"]),
        graph_finding("d.example", ["198.51.100.20"], tls="CC"),
    ])
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["relationship_level"] == "strong_cores_with_weak_links"
    assert cluster["relationship_level"] != "strong_evidence_of_common_control"
    assert len(cluster["cores"]) == 2
    assert {tuple(core["members"]) for core in cluster["cores"]} == {
        ("a.example", "b.example"), ("c.example", "d.example")
    }
    assert len(cluster["bridges"]) == 1
    bridge = cluster["bridges"][0]
    assert {bridge["from"], bridge["to"]} == {"b.example", "c.example"}
    assert bridge["strength"] == 18
    assert bridge["level"] == "weak"
    assert cluster["cohesion"]["level"] == "weak"
    assert cluster["cohesion"]["confidence"] == bridge["confidence"] == 21
    assert cluster["cohesion"]["core_count"] == 2
    assert cluster["cohesion"]["bridge_count"] == 1
    assert cluster["confidence"] == 21
    assert cluster["core_confidence"] == 48
    assert cluster["confidence"] < cluster["core_confidence"]
    # Every member genuinely has a strong partner; the distinction is the
    # cross-core bridge, not the member classification.
    assert {m["membership_class"] for m in cluster["members"]} == {"core"}
    assert json.dumps(clusters, sort_keys=True) == json.dumps(
        build_campaign_clusters([
            graph_finding("a.example", ["203.0.113.10"], tls="AA"),
            graph_finding("b.example", ["203.0.113.10"], tls="AA",
                          ns=["ns.bridge.example"]),
            graph_finding("c.example", ["198.51.100.20"], tls="CC",
                          ns=["ns.bridge.example"]),
            graph_finding("d.example", ["198.51.100.20"], tls="CC"),
        ]), sort_keys=True)


def test_cluster_two_strong_pairs_without_bridge_stay_separate():
    clusters = build_campaign_clusters([
        graph_finding("a.example", ["203.0.113.10"], tls="AA"),
        graph_finding("b.example", ["203.0.113.10"], tls="AA"),
        graph_finding("c.example", ["198.51.100.20"], tls="CC"),
        graph_finding("d.example", ["198.51.100.20"], tls="CC"),
    ])
    assert len(clusters) == 2
    for cluster in clusters:
        assert cluster["relationship_level"] == "strong_evidence_of_common_control"
        assert len(cluster["cores"]) == 1
        assert cluster["bridges"] == []
        assert cluster["cohesion"] is None
        assert cluster["confidence"] == cluster["core_confidence"] == 48


def test_cluster_chain_does_not_promote_reachable_member():
    clusters = build_campaign_clusters([
        graph_finding("a.example", ["203.0.113.10"], tls="AA"),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.bc.example"]),
        graph_finding("c.example", ["203.0.113.31"],
                      ns=["ns.bc.example", "ns.cd.example"]),
        graph_finding("d.example", ["203.0.113.32"], ns=["ns.cd.example"]),
    ])
    assert len(clusters) == 1
    cluster = clusters[0]
    members = {m["domain"]: m for m in cluster["members"]}
    assert members["d.example"]["membership_class"] == "peripheral"
    assert cluster["relationship_level"] == "strong_core_with_peripheral_members"
    assert len(cluster["cores"]) == 1
    assert cluster["bridges"] == []
    assert cluster["cohesion"] is None


def test_cluster_correlated_bridge_is_not_strong_control():
    # The B-C bridge is the shared IP plus the ASN that the IP already implies;
    # repeated records must not turn it into independent corroboration.
    clusters = build_campaign_clusters([
        graph_finding("a.example", ["203.0.113.10"], tls="AA"),
        graph_finding("b.example", ["203.0.113.10"], tls="AA"),
        graph_finding("c.example", ["203.0.113.10", "198.51.100.20"],
                      tls="CC"),
        graph_finding("d.example", ["198.51.100.20", "198.51.100.20"],
                      tls="CC"),
    ])
    cluster = clusters[0]
    assert cluster["relationship_level"] == "strong_cores_with_moderate_links"
    assert cluster["relationship_level"] != "strong_evidence_of_common_control"
    assert len(cluster["cores"]) == 2
    assert len(cluster["bridges"]) == 1
    bridge = cluster["bridges"][0]
    assert bridge["strength"] == 23
    assert bridge["level"] == "moderate"
    assert {e["indicator"] for e in bridge["edges"]} == {"ip", "asn"}
    assert cluster["confidence"] < cluster["core_confidence"]


def test_cluster_strong_cross_core_indicators_legitimately_merge():
    # TLS + IP + private NS + ASN is genuinely strong; the strong-edge graph
    # merges these into one core and the cluster may be labelled strong.
    clusters = build_campaign_clusters([
        graph_finding("a.example", ["203.0.113.10"], tls="AA"),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.bridge.example"]),
        graph_finding("c.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.bridge.example"]),
        graph_finding("d.example", ["203.0.113.10"], tls="AA"),
    ])
    cluster = clusters[0]
    assert cluster["relationship_level"] == "strong_evidence_of_common_control"
    assert len(cluster["cores"]) == 1
    assert cluster["cores"][0]["members"] == [
        "a.example", "b.example", "c.example", "d.example"]
    assert cluster["bridges"] == []
    assert cluster["cohesion"] is None


def test_cluster_bridge_reaches_api_and_json(monkeypatch):
    from fastapi.testclient import TestClient

    facts = {
        "a.example": DnsFacts(
            a_records=("203.0.113.10",), tls_fingerprint="AA", asn="AS1",
            asn_org="Org", country="US", infra_role="VPS Provider",
            source="LIVE PUBLIC", dns_status="resolved",
            observed_at=NOW, tls_observed_at=NOW),
        "b.example": DnsFacts(
            a_records=("203.0.113.10",), ns_records=("ns.bridge.example",),
            tls_fingerprint="AA", asn="AS1", asn_org="Org", country="US",
            infra_role="VPS Provider", source="LIVE PUBLIC",
            dns_status="resolved", observed_at=NOW, tls_observed_at=NOW),
        "c.example": DnsFacts(
            a_records=("198.51.100.20",), ns_records=("ns.bridge.example",),
            tls_fingerprint="CC", asn="AS1", asn_org="Org", country="US",
            infra_role="VPS Provider", source="LIVE PUBLIC",
            dns_status="resolved", observed_at=NOW, tls_observed_at=NOW),
        "d.example": DnsFacts(
            a_records=("198.51.100.20",), tls_fingerprint="CC", asn="AS1",
            asn_org="Org", country="US", infra_role="VPS Provider",
            source="LIVE PUBLIC", dns_status="resolved",
            observed_at=NOW, tls_observed_at=NOW),
    }

    class FakeResolver:
        def __init__(self, *args, **kwargs):
            pass

        def resolve(self, domain, registrable):
            return facts.get(domain), DomainEnrichment(domain, registrable)

    monkeypatch.setattr(app_module, "DynamicResolver", FakeResolver)
    monkeypatch.setattr(
        app_module, "generate",
        lambda brand, max_candidates=2000, **kwargs: [
            Candidate(domain=d, ascii_form=d, registrable=d, family="keyword",
                      rule="brand_plus_token", technique="combosquatting",
                      importance="High", weight=70)
            for d in facts
        ])

    client = TestClient(app_module.app, raise_server_exceptions=False)
    scan_id, results = scan(client, {
        "brand": BRAND, "scan_pass": 1, "online_enrich": True,
        "inspect_websites": False})
    assert len(results["clusters"]) == 1
    cluster = results["clusters"][0]
    assert cluster["relationship_level"] == "strong_cores_with_weak_links"
    assert len(cluster["cores"]) == 2
    assert len(cluster["bridges"]) == 1
    assert cluster["bridges"][0]["strength"] == 18
    assert cluster["cohesion"]["level"] == "weak"
    assert cluster["confidence"] < cluster["core_confidence"]

    export = client.get(f"/api/export/json?scan_id={scan_id}").json()
    assert "clusters" in export
    exported_cluster = export["clusters"][0]
    assert exported_cluster == cluster
    assert exported_cluster["relationship_level"] == "strong_cores_with_weak_links"
    assert all(core["source"] == "live" for core in cluster["cores"])


# --- REVIEW-4-021: JSON export preserves historical IP records -------------

def test_json_export_preserves_legacy_past_ip_arrays():
    from core.exporters import export_json

    findings = [Finding(
        brand=BRAND, candidate=cand("history.example"),
        facts=DnsFacts(
            a_records=("1.2.3.4",), source="LIVE PUBLIC",
            dns_status="resolved",
            past_ips=(
                ("192.0.2.1", "2026-01-01T00:00:00+00:00"),
                ("192.0.2.2", "2026-02-01T00:00:00+00:00"),
            ),
        ),
        signals=(Signal("x", "x", 1),), tier="WATCH",
    )]
    payload = json.loads(export_json(findings, brand=BRAND))
    # Core Findings carry legacy (ip, seen) pairs; arrays stay arrays.
    assert payload["findings"][0]["facts"]["past_ips"] == [
        ["192.0.2.1", "2026-01-01T00:00:00+00:00"],
        ["192.0.2.2", "2026-02-01T00:00:00+00:00"],
    ]


def test_facts_dict_preserves_past_ip_dicts_and_extra_fields():
    from core.exporters import _facts_dict, _past_ip_record
    from core.schemas import DnsFactsSchema

    records = [
        {"ip": "192.0.2.1", "seen": "2026-01-01", "source": "historical"},
        {"ip": "192.0.2.2", "seen": "2026-02-01", "source": "historical"},
    ]
    schema = DnsFactsSchema(a_records=["1.2.3.4"], past_ips=records)
    assert _facts_dict(schema)["past_ips"] == records
    assert _facts_dict(DnsFactsSchema())["past_ips"] == []
    assert _facts_dict(DnsFacts())["past_ips"] == []
    assert _past_ip_record(("192.0.2.3",)) == ["192.0.2.3"]
    assert _past_ip_record(()) == []
    assert _past_ip_record(None) is None
    nested = {"ip": "192.0.2.4", "seen": "2026-03-01",
              "meta": {"source": "archive"}}
    assert _past_ip_record(nested) == nested


def test_api_and_json_past_ips_match(monkeypatch):
    from fastapi.testclient import TestClient

    domain = "acmecorp-history.com"
    history = (
        ("192.0.2.1", "2026-01-01T00:00:00+00:00"),
        ("192.0.2.2", "2026-02-01T00:00:00+00:00"),
    )

    class FakeResolver:
        def __init__(self, *args, **kwargs):
            pass

        def resolve(self, requested, registrable):
            return DnsFacts(
                a_records=("1.2.3.4",), source="LIVE PUBLIC",
                dns_status="resolved", past_ips=history,
            ), DomainEnrichment(requested, registrable)

    monkeypatch.setattr(app_module, "DynamicResolver", FakeResolver)
    monkeypatch.setattr(
        app_module, "generate",
        lambda brand, max_candidates=2000, **kwargs: [
            Candidate(domain=domain, ascii_form=domain, registrable=domain,
                      family="keyword", rule="brand_plus_token",
                      technique="combosquatting", importance="High", weight=70)
        ])

    client = TestClient(app_module.app, raise_server_exceptions=False)
    scan_id, results = scan(client, {
        "brand": BRAND, "scan_pass": 1, "online_enrich": True,
        "inspect_websites": False})
    api_finding = next(
        f for f in results["findings"]
        if f["candidate"]["domain"] == domain)
    export = client.get(f"/api/export/json?scan_id={scan_id}").json()
    json_finding = next(
        f for f in export["findings"] if f["domain"] == domain)
    assert api_finding["facts"]["past_ips"] == json_finding["facts"]["past_ips"]
    assert json_finding["facts"]["past_ips"] == [
        {"ip": "192.0.2.1", "seen": "2026-01-01T00:00:00+00:00"},
        {"ip": "192.0.2.2", "seen": "2026-02-01T00:00:00+00:00"},
    ]


# --- ACC-4-001: deterministic cluster summary fields -----------------------

def fresh_ts(days_ago=0):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()


def _summary(clusters):
    return json.dumps(clusters, sort_keys=True)


def test_cluster_summary_fields_are_permutation_invariant():
    findings = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA"),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.bridge.example"]),
        graph_finding("c.example", ["198.51.100.20"], tls="CC",
                      ns=["ns.bridge.example"]),
        graph_finding("d.example", ["198.51.100.20"], tls="CC"),
    ]
    baseline = _summary(build_campaign_clusters(findings))
    checked = 0
    for permutation in itertools.permutations(findings):
        checked += 1
        assert _summary(build_campaign_clusters(list(permutation))) == baseline
    assert checked == 24

    cluster = build_campaign_clusters(findings)[0]
    assert cluster["ip"] == "198.51.100.20"
    assert cluster["ips"] == ["198.51.100.20", "203.0.113.10"]
    assert cluster["pivot"]["value"] == "AA"
    assert cluster["pivot"]["values"] == ["AA", "CC"]
    evidence = {entry["indicator"]: entry for entry in cluster["evidence"]}
    assert evidence["ip"]["values"] == ["198.51.100.20", "203.0.113.10"]
    assert evidence["tls_certificate"]["values"] == ["AA", "CC"]
    assert evidence["nameserver"]["values"] == ["ns.bridge.example"]
    assert evidence["asn"]["values"] == ["AS1"]
    assert [(core["members"], core["source"]) for core in cluster["cores"]] == [
        (["a.example", "b.example"], "live"),
        (["c.example", "d.example"], "live"),
    ]
    assert len(cluster["bridges"]) == 1
    assert cluster["cohesion"]["level"] == "weak"


def test_cluster_summary_tie_prone_permutations_are_invariant():
    findings = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA"),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.tie.example"]),
        graph_finding("c.example", ["198.51.100.20"], tls="CC",
                      ns=["ns.tie.example"]),
        graph_finding("d.example", ["198.51.100.20"], tls="CC"),
        graph_finding("e.example", [], ns=["ns.tie.example"]),
    ]
    baseline = _summary(build_campaign_clusters(findings))
    checked = 0
    for permutation in itertools.permutations(findings):
        checked += 1
        assert _summary(build_campaign_clusters(list(permutation))) == baseline
    assert checked == 120
    cluster = build_campaign_clusters(findings)[0]
    assert cluster["relationship_level"] == "strong_cores_with_weak_links"
    assert cluster["pivot"]["values"] == ["AA", "CC"]
    assert cluster["ip"] == "198.51.100.20"


# --- ACC-4-002: freshness-gated cluster evidence ----------------------------

def test_fresh_evidence_forms_strong_pair_and_stale_does_not():
    fresh = fresh_ts(1)
    stale = fresh_ts(10)
    fresh_findings = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA",
                      observed_at=fresh, tls_observed_at=fresh),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      observed_at=fresh, tls_observed_at=fresh),
    ]
    fresh_clusters = build_campaign_clusters(fresh_findings)
    assert len(fresh_clusters) == 1
    assert fresh_clusters[0]["relationship_level"] == \
        "strong_evidence_of_common_control"
    assert fresh_clusters[0]["confidence"] == 48

    stale_findings = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA",
                      observed_at=stale, tls_observed_at=stale),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      observed_at=stale, tls_observed_at=stale),
    ]
    assert build_campaign_clusters(stale_findings) == []
    # The stale observation remains on the finding as historical context.
    assert stale_findings[0].facts.observed_at == stale
    assert stale_findings[0].facts.a_records == ("203.0.113.10",)


def test_mixed_fresh_and_stale_indicators_use_only_fresh_strength():
    stale = fresh_ts(10)
    fresh = fresh_ts(1)
    findings = [
        # DNS observation is stale; the TLS observation is current.
        graph_finding("a.example", ["203.0.113.10"], tls="AA",
                      observed_at=stale, tls_observed_at=fresh),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      observed_at=fresh, tls_observed_at=fresh),
    ]
    clusters = build_campaign_clusters(findings)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster["relationship_level"] == "potential_operational_relationship"
    assert cluster["core_confidence"] is None
    assert {edge["indicator"] for edge in cluster["edges"]} == {
        "tls_certificate"}
    assert cluster["evidence"][0]["indicator"] == "tls_certificate"
    # The stale DNS fact is retained, not converted into a negative claim.
    assert findings[0].facts.observed_at == stale
    assert findings[0].facts.a_records == ("203.0.113.10",)


def test_failed_or_unavailable_evidence_does_not_strengthen_live_relationship():
    findings = [
        graph_finding("a.example", [], asn="AS1", dns_status="timeout"),
        graph_finding("b.example", ["203.0.113.10"], asn="AS1"),
    ]
    assert build_campaign_clusters(findings) == []

    findings = [
        graph_finding("a.example", ["203.0.113.10"], asn="AS1",
                      dns_status="source_unavailable"),
        graph_finding("b.example", ["203.0.113.10"], asn="AS1"),
    ]
    assert build_campaign_clusters(findings) == []


def test_fixture_cores_are_labeled_and_do_not_merge_with_live():
    fixture = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA",
                      source="OFFLINE FIXTURE", dns_status="fixture",
                      observed_at=None),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      source="OFFLINE FIXTURE", dns_status="fixture",
                      observed_at=None),
    ]
    fixture_cluster = build_campaign_clusters(fixture)[0]
    assert fixture_cluster["data_source"] == "fixture"
    assert fixture_cluster["cores"][0]["source"] == "fixture"
    assert fixture_cluster["edges"][0]["provenance"] == "fixture"
    assert fixture_cluster["relationship_level"] == \
        "strong_evidence_of_common_control"

    live = [
        graph_finding("c.example", ["198.51.100.20"], tls="CC"),
        graph_finding("d.example", ["198.51.100.20"], tls="CC"),
    ]
    clusters = build_campaign_clusters(fixture + live)
    assert len(clusters) == 2
    sources = {cluster["data_source"] for cluster in clusters}
    assert sources == {"fixture", "live"}
    for cluster in clusters:
        assert all(core["source"] == cluster["data_source"]
                   for core in cluster["cores"])


def test_fixture_and_live_shared_indicators_do_not_form_a_mixed_core():
    fixture = graph_finding(
        "a.example", ["203.0.113.10"], tls="AA",
        source="OFFLINE FIXTURE", dns_status="fixture", observed_at=None)
    live = graph_finding(
        "b.example", ["203.0.113.10"], tls="AA")
    assert build_campaign_clusters([fixture, live]) == []


def test_stale_cluster_evidence_remains_in_exported_facts():
    from core.exporters import export_json

    stale = fresh_ts(10)
    finding = graph_finding(
        "stale.example", ["203.0.113.10"], tls="AA",
        observed_at=stale, tls_observed_at=stale)
    schema = app_module._to_dns_facts_schema(finding.facts)
    assert schema.observed_at == stale
    assert schema.tls_observed_at == stale
    payload = json.loads(export_json([finding], brand=BRAND))
    assert payload["findings"][0]["facts"]["observed_at"] == stale
    assert payload["findings"][0]["facts"]["tls"]["observed_at"] == stale


def test_freshness_boundary_and_equal_timestamps_are_deterministic():
    boundary = fresh_ts(7)
    stale = fresh_ts(8)
    for observed, tls_observed, expected in (
        (boundary, boundary, True),
        (stale, stale, False),
        (None, None, False),
    ):
        findings = [
            graph_finding("a.example", ["203.0.113.10"], tls="AA",
                          observed_at=observed, tls_observed_at=tls_observed),
            graph_finding("b.example", ["203.0.113.10"], tls="AA",
                          observed_at=observed, tls_observed_at=tls_observed),
        ]
        first = _summary(build_campaign_clusters(findings))
        second = _summary(build_campaign_clusters(list(reversed(findings))))
        assert first == second
        clusters = build_campaign_clusters(findings)
        assert bool(clusters) is expected
        if expected:
            assert clusters[0]["confidence"] == 48


# --- ACC-4-002: unknown freshness is not current --------------------------

def test_fresh_timestamped_ip_and_ns_contribute_to_relationship():
    findings = [
        graph_finding("a.example", ["203.0.113.10"],
                      ns=["ns.fresh.example"], asn="AS1"),
        graph_finding("b.example", ["203.0.113.10"],
                      ns=["ns.fresh.example"], asn="AS1"),
    ]
    clusters = build_campaign_clusters(findings)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert {edge["indicator"] for edge in cluster["edges"]} == {
        "ip", "nameserver", "asn"}
    assert cluster["relationship_level"] == "potential_operational_relationship"
    assert cluster["members"][0]["membership_class"] == "connected"


def test_missing_observed_at_cannot_create_current_strong_relationship():
    findings = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA",
                      observed_at=None, tls_observed_at=NOW),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      observed_at=None, tls_observed_at=NOW),
    ]
    cluster = build_campaign_clusters(findings)[0]
    assert {edge["indicator"] for edge in cluster["edges"]} == {
        "tls_certificate"}
    assert cluster["core_confidence"] is None
    assert cluster["relationship_level"] not in (
        "strong_evidence_of_common_control",
        "strong_core_with_peripheral_members",
        "strong_cores_with_weak_links",
        "strong_cores_with_moderate_links",
    )


def test_missing_tls_observed_at_cannot_make_tls_current():
    findings = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.fresh.example"], observed_at=NOW,
                      tls_observed_at=None),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.fresh.example"], observed_at=NOW,
                      tls_observed_at=None),
    ]
    cluster = build_campaign_clusters(findings)[0]
    assert {edge["indicator"] for edge in cluster["edges"]} == {
        "ip", "nameserver", "asn"}
    assert all(edge["indicator"] != "tls_certificate"
               for edge in cluster["edges"])
    assert cluster["core_confidence"] is None


def test_one_fresh_indicator_with_unknown_indicators_counts_only_fresh():
    # DNS unknown; only the fresh TLS observation counts.
    unknown_dns = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.fresh.example"], observed_at=None,
                      tls_observed_at=NOW),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.fresh.example"], observed_at=None,
                      tls_observed_at=NOW),
    ]
    cluster = build_campaign_clusters(unknown_dns)[0]
    assert {edge["indicator"] for edge in cluster["edges"]} == {
        "tls_certificate"}
    assert cluster["core_confidence"] is None

    # TLS unknown; only the fresh DNS indicators count.
    unknown_tls = [
        graph_finding("c.example", ["198.51.100.20"], tls="CC",
                      ns=["ns.fresh.example"], observed_at=NOW,
                      tls_observed_at=None),
        graph_finding("d.example", ["198.51.100.20"], tls="CC",
                      ns=["ns.fresh.example"], observed_at=NOW,
                      tls_observed_at=None),
    ]
    cluster = build_campaign_clusters(unknown_tls)[0]
    assert {edge["indicator"] for edge in cluster["edges"]} == {
        "ip", "nameserver", "asn"}
    assert cluster["core_confidence"] is None


def test_unknown_freshness_cannot_create_cores_or_bridges():
    findings = [
        graph_finding("a.example", ["203.0.113.10"], tls="AA"),
        graph_finding("b.example", ["203.0.113.10"], tls="AA",
                      ns=["ns.bridge.example"]),
        # The C/D pair has no timestamps, so it cannot become a core; the
        # B-C nameserver bridge also has an unknown-freshness end.
        graph_finding("c.example", ["198.51.100.20"], tls="CC",
                      ns=["ns.bridge.example"], observed_at=None,
                      tls_observed_at=None),
        graph_finding("d.example", ["198.51.100.20"], tls="CC",
                      observed_at=None, tls_observed_at=None),
    ]
    clusters = build_campaign_clusters(findings)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert {member["domain"] for member in cluster["members"]} == {
        "a.example", "b.example"}
    assert cluster["cores"] and cluster["cores"][0]["members"] == [
        "a.example", "b.example"]
    assert cluster["bridges"] == []
    assert cluster["cohesion"] is None


def test_stale_and_unknown_freshness_are_distinguishable_in_facts():
    stale = fresh_ts(10)
    stale_finding = graph_finding(
        "stale.example", ["203.0.113.10"], tls="AA",
        observed_at=stale, tls_observed_at=stale)
    unknown_finding = graph_finding(
        "unknown.example", ["203.0.113.10"], tls="AA",
        observed_at=None, tls_observed_at=None)
    # Same indicators, but no current edge can be formed.
    assert build_campaign_clusters([stale_finding, unknown_finding]) == []
    assert stale_finding.facts.observed_at == stale
    assert stale_finding.facts.tls_observed_at == stale
    assert unknown_finding.facts.observed_at is None
    assert unknown_finding.facts.tls_observed_at is None
    stale_schema = app_module._to_dns_facts_schema(stale_finding.facts)
    unknown_schema = app_module._to_dns_facts_schema(unknown_finding.facts)
    assert stale_schema.observed_at == stale
    assert stale_schema.tls_observed_at == stale
    assert unknown_schema.observed_at is None
    assert unknown_schema.tls_observed_at is None


def test_malformed_or_naive_timestamps_are_unknown_freshness():
    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    for observed in ("not-a-date", "2026-11-21T05:30:00", future):
        findings = [
            graph_finding("a.example", ["203.0.113.10"], tls="AA",
                          observed_at=observed, tls_observed_at=observed),
            graph_finding("b.example", ["203.0.113.10"], tls="AA",
                          observed_at=observed, tls_observed_at=observed),
        ]
        assert build_campaign_clusters(findings) == []
        assert findings[0].facts.observed_at == observed


def test_api_and_json_do_not_present_unknown_or_stale_as_current(monkeypatch):
    from fastapi.testclient import TestClient

    fresh = fresh_ts(1)
    stale = fresh_ts(10)
    facts = {
        "fresh-a.example": DnsFacts(
            a_records=("203.0.113.10",), tls_fingerprint="AA", asn="AS1",
            asn_org="Org", country="US", infra_role="VPS Provider",
            source="LIVE PUBLIC", dns_status="resolved",
            observed_at=fresh, tls_observed_at=fresh),
        "fresh-b.example": DnsFacts(
            a_records=("203.0.113.10",), tls_fingerprint="AA", asn="AS1",
            asn_org="Org", country="US", infra_role="VPS Provider",
            source="LIVE PUBLIC", dns_status="resolved",
            observed_at=fresh, tls_observed_at=fresh),
        "unknown-c.example": DnsFacts(
            a_records=("198.51.100.20",), tls_fingerprint="CC", asn="AS1",
            asn_org="Org", country="US", infra_role="VPS Provider",
            source="LIVE PUBLIC", dns_status="resolved",
            observed_at=None, tls_observed_at=None),
        "unknown-d.example": DnsFacts(
            a_records=("198.51.100.20",), tls_fingerprint="CC", asn="AS1",
            asn_org="Org", country="US", infra_role="VPS Provider",
            source="LIVE PUBLIC", dns_status="resolved",
            observed_at=None, tls_observed_at=None),
        "stale-e.example": DnsFacts(
            a_records=("192.0.2.30",), tls_fingerprint="EE", asn="AS2",
            asn_org="Org", country="US", infra_role="VPS Provider",
            source="LIVE PUBLIC", dns_status="resolved",
            observed_at=stale, tls_observed_at=stale),
        "stale-f.example": DnsFacts(
            a_records=("192.0.2.30",), tls_fingerprint="EE", asn="AS2",
            asn_org="Org", country="US", infra_role="VPS Provider",
            source="LIVE PUBLIC", dns_status="resolved",
            observed_at=stale, tls_observed_at=stale),
    }

    class FakeResolver:
        def __init__(self, *args, **kwargs):
            pass

        def resolve(self, domain, registrable):
            return facts.get(domain), DomainEnrichment(domain, registrable)

    monkeypatch.setattr(app_module, "DynamicResolver", FakeResolver)
    monkeypatch.setattr(
        app_module, "generate",
        lambda brand, max_candidates=2000, **kwargs: [
            Candidate(domain=d, ascii_form=d, registrable=d, family="keyword",
                      rule="brand_plus_token", technique="combosquatting",
                      importance="High", weight=70)
            for d in facts
        ])

    client = TestClient(app_module.app, raise_server_exceptions=False)
    scan_id, results = scan(client, {
        "brand": BRAND, "scan_pass": 1, "online_enrich": True,
        "inspect_websites": False})
    assert len(results["clusters"]) == 1
    cluster = results["clusters"][0]
    assert {member["domain"] for member in cluster["members"]} == {
        "fresh-a.example", "fresh-b.example"}

    findings = {f["candidate"]["domain"]: f for f in results["findings"]}
    assert findings["fresh-a.example"]["facts"]["observed_at"] == fresh
    assert findings["fresh-a.example"]["facts"]["tls_observed_at"] == fresh
    assert findings["unknown-c.example"]["facts"]["observed_at"] is None
    assert findings["unknown-c.example"]["facts"]["tls_observed_at"] is None
    assert findings["stale-e.example"]["facts"]["observed_at"] == stale
    assert findings["stale-e.example"]["facts"]["tls_observed_at"] == stale
    assert all("unknown-c.example" not in
               {m["domain"] for m in c["members"]}
               for c in results["clusters"])
    assert all("stale-e.example" not in
               {m["domain"] for m in c["members"]}
               for c in results["clusters"])

    export = client.get(f"/api/export/json?scan_id={scan_id}").json()
    assert export["clusters"] == results["clusters"]
    exported = {f["domain"]: f for f in export["findings"]}
    assert exported["unknown-c.example"]["facts"]["observed_at"] is None
    assert exported["unknown-c.example"]["facts"]["tls"]["observed_at"] is None
    assert exported["stale-e.example"]["facts"]["observed_at"] == stale
    assert exported["stale-e.example"]["facts"]["tls"]["observed_at"] == stale
