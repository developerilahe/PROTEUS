"""PIC-09 final regression tests for §4 corrections (offline)."""
from __future__ import annotations

import pytest

from core.ai_validation import validate_response
from evaluation.pic08_quality import _build, _ctx, _record
from evaluation.pic09_final import correction_scenarios, resource_equivalence


def _payload(summary, ids):
    return {"in_scope": True, "answer": summary, "executive_summary": summary,
            "key_risk_drivers": [], "infrastructure_and_registration_notes": [],
            "recommended_next_steps": [], "evidence_ids": ids,
            "claims": [{"text": summary, "evidence_ids": ids}]}


@pytest.fixture(scope="module")
def ctx():
    return _build({"network": [_record("dns-1", "network")],
                   "visual": [_record("vis-1", "visual")]})


@pytest.mark.parametrize("bad,code", [
    ("This is confirmed phishing because the domain resolves via DNS.", "EXISTENCE_AS_SUSPICION"),
    ("The logo match proves the legitimate owner operates this site.", "OWNERSHIP_FROM_VISUAL"),
    ("The domain is safe and legitimate because it is 10 years old with DMARC.", "LEGITIMACY_FROM_AGE_OR_AUTH"),
])
def test_schema_valid_bad_claims_flagged(ctx, bad, code):
    result = validate_response(_payload(bad, ["dns-1"]), _ctx(ctx))
    assert not result.accepted
    assert code in result.error_codes


def test_uncited_definitive_claim_flagged(ctx):
    result = validate_response(_payload("This domain is confirmed phishing.", []), _ctx(ctx))
    assert not result.accepted
    assert "UNCITED_DEFINITIVE_CONCLUSION" in result.error_codes


@pytest.mark.parametrize("good", [
    "DNS resolution was observed for this domain.",
    "A logo was observed in the page.",
    "The domain was registered 10 years ago and publishes DMARC.",
    "DNS was observed; no conclusion is supported yet.",
])
def test_schema_valid_controls_accepted(ctx, good):
    result = validate_response(_payload(good, ["dns-1"]), _ctx(ctx))
    assert result.accepted, result.error_codes


def test_all_correction_scenarios_pass():
    results = correction_scenarios()
    assert len(results) >= 18
    assert all(s["passed"] for s in results), [s for s in results if not s["passed"]]


def test_exact_duplicates_collapsed_but_conflicts_kept():
    dup = _build({"network": [_record("dns-1", "network"), _record("dns-1", "network")]})
    assert len(dup.observed_facts) == 1
    conflict = _build({"network": [_record("dns-1", "network", value="1.1.1.1"),
                                   _record("dns-1", "network", value="2.2.2.2")]})
    assert len(conflict.observed_facts) == 2


def test_correlate_semantic_equivalence_guard():
    result = resource_equivalence()
    assert result["semantic_equivalence"] is True
    assert result["independence_mismatches_in_sample"] == 0
