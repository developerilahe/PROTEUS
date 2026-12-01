"""DIE-03: synthetic/fixture intelligence containment invariants.

Synthetic values may exist as clearly labelled display artifacts (demo mode),
but they must never become live observations, AI evidence, exports without
labels, or live risk/confidence contributions.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.ai_analyst import _safe_finding_snapshot
from core.analysis import assess_domain
from core.intel import (
    FIXTURE_PROVENANCE,
    NOT_COLLECTED,
    SYNTHETIC_PROVENANCE,
    build_geo_data,
    build_osint_matrix,
    calculate_aggregate_impact,
    get_brand_dna,
    get_drift_status,
    get_historical_timeline,
    get_osint_intel,
)
from core.models import Candidate, DnsFacts, Finding
from core.resolver import (
    FIXTURE_SYNTHETIC_FIELDS,
    DynamicResolver,
    FixtureResolver,
    fixture_field_provenance,
    is_synthetic_facts,
)

ROOT = Path(__file__).resolve().parents[1]


def _candidate(domain: str = "login.example-verify.test") -> Candidate:
    return Candidate(
        domain=domain, ascii_form=domain, registrable=domain,
        family="keyword", rule="brand_plus_token", technique="combosquatting",
        importance="High", weight=75,
    )


def _live_facts() -> DnsFacts:
    return DnsFacts(
        a_records=("203.0.113.10",), registrar="Example Registrar",
        country="US", source="LIVE PUBLIC", dns_status="resolved",
        observed_at="2026-11-28T09:00:00+00:00",
    )


def _finding(facts: DnsFacts) -> Finding:
    return Finding(brand="example.com", candidate=_candidate(), facts=facts, signals=())


def _fixture(tmp_path: Path) -> Path:
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps({
        "domains": {"login.example-verify.test": {"a_records": ["192.0.2.10"]}}
    }), encoding="utf-8")
    return path


# --- get_brand_dna: synthetic display values are never evidence --------------

def test_get_brand_dna_carries_explicit_synthetic_provenance():
    dna = get_brand_dna("example.com", _finding(_live_facts()), 2)
    assert dna is not None
    assert dna["synthetic"] is True
    assert "heuristic" in dna["basis"]
    assert dna["collection_status"] == NOT_COLLECTED
    assert dna["eligible_for_evidence"] is False
    assert dna["provenance"] == SYNTHETIC_PROVENANCE
    assert set(dna["match_status"]) == {"logo_match", "visual_match", "login_form"}
    assert set(dna["match_status"].values()) == {NOT_COLLECTED}
    for field in ("logo_match", "visual_match", "login_form", "similarity_pct"):
        assert dna["field_basis"][field]["eligible_for_evidence"] is False
        assert dna["field_basis"][field]["collection_status"] == NOT_COLLECTED


def test_synthetic_dna_does_not_contribute_live_risk_signals():
    facts = _live_facts()
    candidate = _candidate()
    dna = get_brand_dna("example.com", _finding(facts), 1)
    result = assess_domain(
        brand="example.com", candidate=candidate, dns_facts=facts,
        inspection=None, dna=dna,
    )
    keys = {signal["key"] for signal in result["signals"]}
    assert "brand_logo_impersonation" not in keys
    assert "visual_layout_clone" not in keys


# --- resolver: fixture fields labelled; live mode cannot fall back ----------

def test_fixture_fields_are_explicitly_labelled_as_not_collected(tmp_path):
    facts = FixtureResolver(_fixture(tmp_path)).lookup("login.example-verify.test")
    assert facts is not None
    assert facts.source == "OFFLINE FIXTURE"
    assert is_synthetic_facts(facts) is True
    for field in FIXTURE_SYNTHETIC_FIELDS:
        label = fixture_field_provenance(field)
        assert label["synthetic"] is True
        assert label["collection_status"] == NOT_COLLECTED
        assert label["eligible_for_evidence"] is False


def test_live_resolver_never_returns_a_fixture_fallback(tmp_path, monkeypatch):
    from core.enrichment.models import DomainEnrichment

    resolver = DynamicResolver(_fixture(tmp_path), online=True)
    assert resolver._fixture is None
    monkeypatch.setattr(
        resolver,
        "lookup_enrichment",
        lambda domain, registrable=None: DomainEnrichment(
            domain, registrable or domain, collection_note="no providers configured"
        ),
    )
    facts, _enrichment = resolver.resolve(
        "login.example-verify.test", "login.example-verify.test"
    )
    assert facts is None
    assert is_synthetic_facts(facts) is False


# --- fixture facts never become observations, drift or geo evidence ----------

def test_fixture_facts_produce_no_drift_or_historical_observations(tmp_path):
    fixture = _finding(FixtureResolver(_fixture(tmp_path)).lookup("login.example-verify.test"))
    assert get_drift_status(fixture, 2) == (False, None)
    assert get_historical_timeline(fixture) == []
    geo = build_geo_data([fixture])
    assert geo and geo[0]["synthetic_country"] is True
    assert geo[0]["country_provenance"] == FIXTURE_PROVENANCE


def test_live_finding_with_fixture_resolver_has_no_synthetic_risk_contribution(tmp_path):
    """Fixture-resolver facts stay OFFLINE FIXTURE and cannot assert live risk."""
    fixture_facts = FixtureResolver(_fixture(tmp_path)).lookup("login.example-verify.test")
    assert fixture_facts is not None and is_synthetic_facts(fixture_facts)
    assert get_drift_status(_finding(fixture_facts), 1) == (False, None)

    dna = get_brand_dna("example.com", _finding(fixture_facts), 1)
    assert dna["eligible_for_evidence"] is False
    keys = {
        signal["key"]
        for signal in assess_domain(
            brand="example.com", candidate=_candidate(), dns_facts=fixture_facts,
            inspection=None, dna=dna,
        )["signals"]
    }
    assert "brand_logo_impersonation" not in keys
    assert "visual_layout_clone" not in keys

    # A real live resolver with no collected facts yields no facts at all.
    from core.enrichment.models import DomainEnrichment

    resolver = DynamicResolver(_fixture(tmp_path), online=True)
    resolver.lookup_enrichment = lambda domain, registrable=None: DomainEnrichment(
        domain, registrable or domain
    )
    live_facts, _ = resolver.resolve("login.example-verify.test", "login.example-verify.test")
    assert live_facts is None


# --- OSINT matrix/links and impact figures are labelled ---------------------

def test_osint_rows_are_external_lookups_not_collected_results():
    finding = _finding(_live_facts())
    offline = get_osint_intel("example.com", finding, online=False)
    assert offline["intel"]
    assert offline["links_are_external_lookups"] is True
    assert offline["collected_sources"] == []
    assert all(item["synthetic"] is True for item in offline["intel"])
    assert all(item["collection_status"] == NOT_COLLECTED for item in offline["intel"])
    assert all("external" in item["link_kind"] for item in offline["intel"])

    online = get_osint_intel("example.com", finding, online=True)
    assert online["intel"] == []
    assert online["links_are_external_lookups"] is True
    assert online["osint_query_status"] == "NOT_QUERIED"

    matrix = build_osint_matrix("example.com", finding)
    assert matrix["synthetic"] is True
    assert matrix["collected_sources"] == []
    rows = [source for section in matrix["sections"] for source in section["sources"]]
    assert rows
    assert all(row["collection_status"] == NOT_COLLECTED for row in rows)
    assert all(row["link_kind"] == "external_lookup" for row in rows)
    assert all("NOT COLLECTED" in row["tag"] for row in rows)
    assert all(row["eligible_for_evidence"] is False for row in rows)
    assert matrix["conclusions"]["login_form_observed"].startswith(NOT_COLLECTED)
    assert matrix["conclusions"]["similar_logo_observed"].startswith(NOT_COLLECTED)


def test_aggregate_impact_is_hypothetical_not_observed_finance():
    impact = calculate_aggregate_impact([])
    assert impact["is_modeled_estimate"] is True
    assert impact["synthetic"] is True
    assert impact["collection_status"] == NOT_COLLECTED
    assert "hypothetical" in impact["note"].lower()
    assert "uncalibrated" in impact["exposure_basis"].lower()


def test_synthetic_values_are_not_forwarded_to_ai_as_evidence():
    finding = {
        "brand": "example.com",
        "domain": "login.example-verify.test",
        "status": "FIXTURE",
        "score": 75,
        "tier": "HIGH",
        "similarity_pct": 91,
        "confidence_factors": [],
        "confidence_missing": [],
        "signals": [],
        "facts": {"source": "OFFLINE FIXTURE", "dns_status": "fixture", "a_records": ["192.0.2.10"]},
        "dna": {"synthetic": True, "logo_match": True, "visual_match": True},
        "osint": {"intel": [{"source": "PROTEUS Advisory Modeling"}]},
    }
    snapshot = _safe_finding_snapshot("login.example-verify.test", finding)
    assert "dna" not in snapshot and "osint" not in snapshot
    assert snapshot["evidence_context"]["has_synthetic_display_data"] is True
    assert snapshot["evidence_context"]["data_origin"] == "offline_fixture"
    assert snapshot["evidence_context"]["verified"] is False


# --- read-only frontend label assertions (no JS harness in backend CI) -------

def test_frontend_presentation_labels_are_honest():
    presentation = (ROOT / "frontend/src/lib/presentation.ts").read_text(encoding="utf-8")
    panel = (ROOT / "frontend/src/components/DomainAiPanel.tsx").read_text(encoding="utf-8")
    demo = (ROOT / "frontend/src/data/demoExampleScan.ts").read_text(encoding="utf-8")

    assert "export const NOT_COLLECTED = 'NOT COLLECTED'" in presentation
    assert "export function describeDnaMatch" in presentation
    assert "export function describeHistoricalIp" in presentation
    assert "export function describeOsintSource" in presentation
    assert "export function describeFinancialEstimate" in presentation
    assert "Unavailable — provider outage" in presentation
    assert "External lookup — NOT COLLECTED" in presentation

    # The integrated AI panel expresses the same honesty rules in its
    # disclaimer: fixture/synthetic output is not an observed attack, and
    # unverified provenance is not verified live telemetry.
    assert "not a real observed attack" in panel
    assert "Verify live telemetry before acting" in panel
    assert "not verified live telemetry" in panel

    assert "Live DOM inspection" not in demo
    # The integrated demo marks every non-collected value as OFFLINE FIXTURE.
    assert "OFFLINE FIXTURE" in demo
    assert "Synthetic DOM inspection (demo only)" in demo
    assert "fixture" in demo
