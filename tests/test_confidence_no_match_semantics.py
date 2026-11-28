"""DIE-04 / GAP-219: reputation no-match is not corroboration or benignness."""
from __future__ import annotations

from core.analysis.confidence import calculate_confidence
from core.models import Candidate, DnsFacts


def _candidate() -> Candidate:
    return Candidate(
        domain="acme-login.example",
        ascii_form="acme-login.example",
        registrable="acme-login.example",
        family="brand",
        rule="test",
        technique="character_substitution",
        weight=50,
    )


def test_no_match_does_not_increase_confidence_or_claim_corroboration():
    facts = DnsFacts(a_records=("203.0.113.5",), dns_status="resolved")
    without = calculate_confidence(_candidate(), facts, None, None)
    no_match = calculate_confidence(
        _candidate(), facts, None, {"checked_at": "2026-01-01T00:00:00+00:00"}
    )
    hit = calculate_confidence(
        _candidate(),
        facts,
        None,
        {"blocklists": ["test-list"], "checked_at": "2026-01-01T00:00:00+00:00"},
    )
    assert no_match.confidence_score == without.confidence_score
    assert any("no matching report" in f.lower() for f in no_match.corroborating_factors)
    assert not any("corroborates" in f.lower() for f in no_match.corroborating_factors)
    assert "No corroborating external threat report observed" in no_match.missing_evidence
    assert hit.confidence_score > no_match.confidence_score
