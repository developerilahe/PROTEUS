"""PIC-02 evidence-interpretation invariants (offline, synthetic, no corpus labels).

These are correctness tests for signal semantics, not an effectiveness benchmark.
"""
from __future__ import annotations

import socket

import pytest

from core.analysis.confidence import calculate_confidence
from core.analysis.risk import calculate_risk
from core.models import Candidate, DnsFacts
from core.scoring import analyze_candidate
from core.verification import assess_verification, should_emit_finding
from evaluation.pic02_assessment import invariant_checks

BRAND = "acmecorp.com"


def cand(domain="acmec0rp.com", weight=70, technique="character_substitution",
         rule="digit_for_letter") -> Candidate:
    return Candidate(domain=domain, ascii_form=domain, registrable=domain,
                     family="substitution", rule=rule, technique=technique,
                     importance="High", weight=weight)


LIVE = DnsFacts(a_records=("203.0.113.21",), mx_records=("mail.acmec0rp.com",),
                ns_records=("ns1.example",), created_days_ago=2500,
                registrar="Example Registrar", asn="AS65001",
                asn_org="Example Hosting", country="US", tls_issuer="Example CA",
                tls_subject="acmec0rp.com", tls_sans=("acmec0rp.com",),
                source="LIVE PUBLIC", dns_status="resolved",
                spf="v=spf1 -all", dmarc="v=DMARC1; p=reject")


def _finding(facts, candidate=None, **kw):
    return analyze_candidate(BRAND, candidate or cand(), facts, allowlist={BRAND}, **kw)


def test_pic02_invariant_checks_all_pass():
    result = invariant_checks()
    failed = {k: v for k, v in result["checks"].items() if not v["passed"]}
    assert failed == {}, failed
    assert result["all_passed"] is True


def test_existence_points_are_zero_but_observations_retained():
    finding = _finding(LIVE)
    assert finding is not None
    by_key = {s.key: s for s in finding.signals}
    assert by_key["a_record"].points == 0
    assert by_key["mx_present"].points == 0
    assert finding.facts.a_records == LIVE.a_records
    assert finding.facts.mx_records == LIVE.mx_records


def test_removing_a_and_mx_records_does_not_change_score_or_tier():
    without = DnsFacts(ns_records=LIVE.ns_records, created_days_ago=2500,
                       registrar=LIVE.registrar, source="LIVE PUBLIC",
                       dns_status="unknown", spf=LIVE.spf, dmarc=LIVE.dmarc)
    f_with, f_without = _finding(LIVE), _finding(without)
    assert f_with is not None and f_without is not None
    assert f_with.score == f_without.score
    assert f_with.tier == f_without.tier


def test_missing_infrastructure_is_not_safety():
    finding = _finding(None)
    assessment = assess_verification(BRAND, cand(), None)
    assert finding is not None and finding.score > 0  # heuristic signals only
    assert assessment.eligible is False
    assert assessment.observation.value == "GENERATED_ONLY"
    assert not any("safe" in s.key or "benign" in s.key for s in finding.signals)


def test_age_spf_dmarc_award_no_safety_credit():
    fresh_noauth = DnsFacts(a_records=LIVE.a_records, mx_records=LIVE.mx_records,
                            created_days_ago=3, source="LIVE PUBLIC", dns_status="resolved")
    f_old = _finding(LIVE)
    f_fresh = _finding(fresh_noauth)
    assert f_old is not None and f_fresh is not None
    assert all(s.points >= 0 for s in f_old.signals)
    # Only concern signals differ (fresh age, absent SPF/DMARC); old+auth never scores lower via credit.
    assert f_fresh.score >= f_old.score


def test_certificate_presence_neither_scores_nor_certifies_legitimacy():
    with_cert = DnsFacts(a_records=LIVE.a_records, created_days_ago=2500,
                         tls_issuer="Example CA", tls_subject="acmec0rp.com",
                         source="LIVE PUBLIC", dns_status="resolved")
    without_cert = DnsFacts(a_records=LIVE.a_records, created_days_ago=2500,
                            source="LIVE PUBLIC", dns_status="resolved")
    f_with, f_without = _finding(with_cert), _finding(without_cert)
    assert f_with is not None and f_without is not None
    assert f_with.score == f_without.score


def test_shared_asn_adds_no_ownership_or_points():
    other_asn = DnsFacts(a_records=LIVE.a_records, mx_records=LIVE.mx_records,
                         created_days_ago=2500, asn="AS99999", asn_org="Other Hosting",
                         source="LIVE PUBLIC", dns_status="resolved",
                         spf=LIVE.spf, dmarc=LIVE.dmarc)
    f1, f2 = _finding(LIVE), _finding(other_asn)
    assert f1 is not None and f2 is not None
    assert f1.score == f2.score
    assert not any("owner" in s.key for s in f1.signals)


def test_conflicting_intel_visible_and_scores_nothing():
    conflict = {"conflicting": True, "blocklists": ["feed-a"], "source": "feed-a",
                "checked_at": "2026-12-01T00:00:00Z"}
    finding = _finding(LIVE, threat_intel=conflict)
    assessment = assess_verification(BRAND, cand(), LIVE, threat_intel=conflict)
    assert assessment.contradictory is True
    assert assessment.intelligence.value == "CONFLICTING"
    assert finding is not None
    assert not any(s.provenance == "threat_intel" for s in finding.signals)


def test_stale_and_duplicate_intel_never_corroborate():
    stale = {"stale": True, "blocklists": ["feed-a"], "source": "feed-a",
             "checked_at": "2026-01-01T00:00:00Z"}
    dup = {"blocklists": ["feed-a", "feed-a"], "source": "feed-a",
           "checked_at": "2026-12-01T00:00:00Z"}
    f_stale = _finding(LIVE, threat_intel=stale)
    f_dup = _finding(LIVE, threat_intel=dup)
    assert f_stale is not None and f_dup is not None
    assert not any(s.key == "blocklist_confirmed_hit" for s in f_stale.signals)
    assert sum(1 for s in f_dup.signals if s.key == "blocklist_confirmed_hit") == 1


def test_email_auth_present_does_not_offset_independent_concern():
    hit = {"blocklists": ["feed-a"], "source": "feed-a", "checked_at": "2026-12-01T00:00:00Z"}
    no_auth_facts = DnsFacts(a_records=LIVE.a_records, mx_records=LIVE.mx_records,
                             created_days_ago=2500, source="LIVE PUBLIC", dns_status="resolved")
    f_auth = _finding(LIVE, threat_intel=hit)
    f_noauth = _finding(no_auth_facts, threat_intel=hit)
    assert f_auth is not None and f_noauth is not None
    assert any(s.key == "blocklist_confirmed_hit" for s in f_auth.signals)
    assert f_noauth.score >= f_auth.score  # auth adds nothing; absent-auth concern signals add points


def test_synthetic_facts_keep_fixture_provenance():
    fixture_facts = DnsFacts(a_records=("203.0.113.21",), source="CONTROLLED FIXTURE",
                             dns_status="resolved", created_days_ago=2500)
    finding = _finding(fixture_facts)
    assessment = assess_verification(BRAND, cand(), fixture_facts)
    assert assessment.provenance == "fixture"
    assert finding is not None
    assert all(s.provenance != "observed" for s in finding.signals
               if s.key in ("a_record", "mx_present", "fresh_domain"))


def test_no_ai_provenance_in_signals():
    finding = _finding(LIVE)
    assert finding is not None
    assert all("ai" not in s.provenance.lower() for s in finding.signals)


def test_unobserved_categories_contribute_zero_not_inferred():
    risk = calculate_risk(BRAND, cand(), LIVE)
    for cat in ("branding", "credential_form", "redirect", "threat_intel"):
        assert risk.breakdown_by_category[cat] == 0
    risk_no_facts = calculate_risk(BRAND, cand(), None)
    assert risk_no_facts.breakdown_by_category["infra"] == 0


def test_timeout_plus_stale_is_historical_not_fresh():
    # Pre-existing CP9.1B semantics: stale intel alone yields a HISTORICAL
    # observation (eligible, like a historical certificate) — never CURRENT,
    # never POSITIVE polarity, and contributes no risk points.
    timeout_facts = DnsFacts(dns_status="timeout", source="LIVE PUBLIC")
    stale = {"stale": True, "blocklists": ["feed-a"], "source": "feed-a"}
    finding = _finding(timeout_facts, threat_intel=stale)
    assessment = assess_verification(BRAND, cand(), timeout_facts, threat_intel=stale)
    assert assessment.observation.value == "HISTORICAL_OBSERVATION"
    assert assessment.polarity.value != "POSITIVE"
    assert assessment.registration.value == "UNKNOWN"
    assert finding is not None
    assert not any(s.provenance == "threat_intel" for s in finding.signals)


def test_fresh_low_pattern_candidate_is_not_elevated():
    weak = cand(domain="acme-repl0cement.com", weight=20,
                technique="character_omission", rule="drop_char")
    fresh = DnsFacts(created_days_ago=2, source="LIVE PUBLIC", dns_status="unknown")
    finding = _finding(fresh, candidate=weak)
    assert finding is not None
    assert finding.tier in ("LOW", "WATCH")


def test_confidence_remains_evidence_based_not_suspicion():
    # Confidence measures corroboration of observations; ordinary live facts
    # may raise confidence without raising suspicion points (existence = 0).
    finding = _finding(LIVE)
    conf_live = calculate_confidence(cand(), LIVE, None, None)
    conf_none = calculate_confidence(cand(), None, None, None)
    assert finding is not None
    assert conf_live.confidence_score >= conf_none.confidence_score
    assert {s.key: s.points for s in finding.signals}["a_record"] == 0


def test_pic02_path_makes_no_network_calls(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network attempted in PIC-02 invariant path")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    assert _finding(LIVE) is not None
    assert invariant_checks()["all_passed"] is True
