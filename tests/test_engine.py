"""Regression tests for the offline detection engine."""
from __future__ import annotations

from pathlib import Path

import pytest

from core.confusables import skeleton
from core.exporters import export_csv, export_json
from core.models import Candidate, Finding, Signal
from core.normalize import (
    brand_in_subdomain_only,
    from_ascii,
    has_mixed_script,
    registrable_domain,
    to_ascii,
)
from core.permutations import generate
from core.resolver import FixtureResolver
from core.scoring import analyze_candidate
from core.similarity import damerau_levenshtein
from core.triage import sort_findings, tier_counts

FIXTURE = Path(__file__).parent.parent / "data" / "fixtures" / "dns_fixture.json"
BRAND = "acmecorp.com"
ALLOWLIST = {"acmecorp.com", "acmecorp.net"}


def test_skeleton_folds_cyrillic() -> None:
    assert skeleton("p\u0430ypal") == "paypal"
    assert skeleton("\u0430cmecorp") == "acmecorp"


def test_skeleton_multi_char_ascii() -> None:
    assert skeleton("rnicrosoft") == "microsoft"
    assert skeleton("vvindows") == "windows"
    assert skeleton("cloudflare") == "doudflare"


def test_skeleton_decodes_punycode() -> None:
    assert skeleton("xn--pypal-4ve.com") == "paypal.com"


def test_registrable_domain_multipart() -> None:
    assert registrable_domain("acme.co.uk") == "acme.co.uk"
    assert registrable_domain("shop.acme.co.uk") == "acme.co.uk"
    assert registrable_domain("a.b.acme.xyz") == "acme.xyz"
    assert registrable_domain("acmecorp.com") == "acmecorp.com"


def test_punycode_roundtrip() -> None:
    assert to_ascii("p\u0430ypal.com") == "xn--pypal-4ve.com"
    assert from_ascii("xn--pypal-4ve.com") == "p\u0430ypal.com"


def test_mixed_script_detection() -> None:
    assert has_mixed_script("\u0430cmecorp") is True
    assert has_mixed_script("acmecorp") is False


def test_brand_in_subdomain_only() -> None:
    assert brand_in_subdomain_only("acmecorp", "acmecorp.login-portal.xyz") is True
    assert brand_in_subdomain_only("acmecorp", "acmecorp.com") is False
    assert brand_in_subdomain_only("acmecorp", "shop.acmecorp.xyz") is False


def test_damerau_levenshtein_transposition() -> None:
    assert damerau_levenshtein("acmecorp", "acmeocrp") == 1
    assert damerau_levenshtein("acmecorp", "acmecorpx") == 1
    assert damerau_levenshtein("acmecorp", "acmecorp") == 0


def test_permutations_provenance_and_cap() -> None:
    candidates = generate(BRAND, max_candidates=500)
    assert len(candidates) <= 500
    assert all(c.provenance for c in candidates)
    domains_a = [c.domain for c in generate(BRAND, max_candidates=200)]
    domains_b = [c.domain for c in generate(BRAND, max_candidates=200)]
    assert domains_a == domains_b
    ascii_forms = [c.ascii_form for c in candidates]
    assert len(ascii_forms) == len(set(ascii_forms))


def _make_finding(signals: list[Signal]) -> Finding:
    cand = Candidate(
        domain="acmecorp-login.xyz",
        ascii_form="acmecorp-login.xyz",
        registrable="acmecorp-login.xyz",
        family="combosquat",
        rule="brand_lure",
    )
    return Finding(brand=BRAND, candidate=cand, facts=None, signals=tuple(signals), tier="LOW")


def test_score_equals_sum_of_signals() -> None:
    signals = [
        Signal("a", "A", 10),
        Signal("b", "B", 7),
        Signal("c", "C", 3),
    ]
    f = _make_finding(signals)
    assert f.score == 20
    assert f.score == sum(s.points for s in f.signals)


def test_score_out_of_range_raises() -> None:
    with pytest.raises(ValueError):
        _make_finding([Signal("x", "X", 200)])


def test_fixture_resolver_hits_unicode_key() -> None:
    resolver = FixtureResolver(FIXTURE)
    decoded = resolver.lookup("\u0430cmecorp.com")
    ascii_form = resolver.lookup("xn--cmecorp-1fg.com")
    assert decoded is not None and ascii_form is not None
    assert decoded.a_records == ascii_form.a_records


def test_allowlist_excludes_owned_domains() -> None:
    resolver = FixtureResolver(FIXTURE)
    candidates = generate(BRAND)
    owned = [c for c in candidates if c.registrable in ALLOWLIST]
    assert owned
    for c in owned:
        facts = resolver.lookup(c.registrable)
        assert analyze_candidate(BRAND, c, facts, allowlist=ALLOWLIST) is None


def _scan() -> list[Finding]:
    resolver = FixtureResolver(FIXTURE)
    findings = []
    for c in generate(BRAND, max_candidates=800):
        facts = resolver.lookup(c.registrable)
        f = analyze_candidate(BRAND, c, facts, allowlist=ALLOWLIST)
        if f is not None:
            findings.append(f)
    return findings


def test_end_to_end_has_critical_and_low() -> None:
    findings = _scan()
    counts = tier_counts(findings)
    assert counts["CRITICAL"] >= 1, counts
    assert counts["LOW"] >= 1, counts
    assert any(
        f.candidate.registrable == "login-portal.xyz" and f.tier == "CRITICAL"
        for f in findings
    )


def test_end_to_end_deterministic_exports() -> None:
    findings = _scan()
    csv_1 = export_csv(findings)
    csv_2 = export_csv(findings)
    json_1 = export_json(findings, brand=BRAND)
    json_2 = export_json(findings, brand=BRAND)
    assert csv_1 == csv_2
    assert json_1 == json_2
    ordered = sort_findings(findings)
    assert ordered[0].tier == "CRITICAL"
    assert ordered[-1].tier == "LOW"


def test_export_csv_contains_reasons() -> None:
    findings = _scan()
    csv_text = export_csv(findings)
    header, first_row = csv_text.strip().split("\n", 1)
    assert "reasons" in header
    assert ":" in first_row
