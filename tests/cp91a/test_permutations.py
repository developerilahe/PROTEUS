"""CP9.1A regression coverage for all 17 implemented permutation techniques."""
from __future__ import annotations

import pytest

from core.analysis.risk import calculate_risk
from core.models import Candidate
from core.normalize import registrable_domain, to_ascii
from core.permutations import TECHNIQUES, generate
from core.scoring import analyze_candidate

BRAND = "acmecorp.com"
EXPECTED_TECHNIQUE_COUNT = 17


def test_all_17_techniques_are_declared_and_emitted() -> None:
    assert len(TECHNIQUES) == EXPECTED_TECHNIQUE_COUNT
    candidates = generate(BRAND, max_candidates=5000)
    emitted = {c.technique for c in candidates}
    assert emitted == set(TECHNIQUES), sorted(set(TECHNIQUES) - emitted)


@pytest.mark.parametrize("technique", sorted(TECHNIQUES))
def test_technique_metadata_and_scoring_signal(technique: str) -> None:
    candidate = next(
        c for c in generate(BRAND, max_candidates=5000) if c.technique == technique
    )
    meta = TECHNIQUES[technique]
    assert candidate.family == meta["family"]
    assert candidate.importance == meta["importance"]
    # Dedup merges provenance from colliding domains and keeps the maximum
    # weight, so weight may originate from a different contributing technique.
    contributing = {
        value for key, value in candidate.provenance if key == "technique"
    }
    assert technique in contributing
    assert candidate.weight == max(TECHNIQUES[t]["weight"] for t in contributing)
    assert candidate.provenance_dict["source"] == "permutation"
    assert candidate.rule

    risk = calculate_risk(BRAND, candidate)
    assert any(s.key == "technique_baseline" for s in risk.signals)
    finding = analyze_candidate(BRAND, candidate, None)
    assert finding is not None
    assert finding.score > 0


def test_generation_is_deterministic() -> None:
    first = generate(BRAND, max_candidates=5000)
    second = generate(BRAND, max_candidates=5000)
    assert [c.domain for c in first] == [c.domain for c in second]
    assert [c.ascii_form for c in first] == [c.ascii_form for c in second]


def test_deduplication_by_ascii_form() -> None:
    candidates = generate(BRAND, max_candidates=5000)
    ascii_forms = [c.ascii_form for c in candidates]
    assert len(ascii_forms) == len(set(ascii_forms))
    assert len(candidates) == len({c.domain for c in candidates})


@pytest.mark.parametrize("limit", [1, 10, 500, 2000])
def test_max_candidate_bound_is_respected(limit: int) -> None:
    assert len(generate(BRAND, max_candidates=limit)) <= limit


def test_invalid_inputs_return_empty() -> None:
    assert generate("") == []
    assert generate(BRAND, max_candidates=0) == []
    assert generate(BRAND, max_candidates=-1) == []


def test_unicode_and_punycode_normalization() -> None:
    candidates = generate(BRAND, max_candidates=5000)
    punycode = [c for c in candidates if c.ascii_form.split(".")[0].startswith("xn--")]
    assert punycode
    for candidate in punycode:
        assert candidate.ascii_form == to_ascii(candidate.domain)
        assert "xn--" in candidate.ascii_form
    homoglyph = next(c for c in candidates if c.technique == "homoglyph")
    assert homoglyph.domain != BRAND
    assert homoglyph.ascii_form.startswith("xn--")


def test_public_suffix_registrable_handling() -> None:
    assert registrable_domain("shop.acme.co.uk") == "acme.co.uk"
    assert registrable_domain("a.b.acmecorp.xyz") == "acmecorp.xyz"
    assert registrable_domain("acmecorp.com") == "acmecorp.com"
    for candidate in generate(BRAND, max_candidates=5000):
        assert candidate.registrable
        assert "." in candidate.registrable


def test_allowlisted_registrable_is_excluded_from_findings() -> None:
    candidate = generate(BRAND, max_candidates=5000)[0]
    assert analyze_candidate(
        BRAND, candidate, None, allowlist={candidate.registrable}
    ) is None


def test_current_generator_does_not_enforce_dns_label_length() -> None:
    """Characterization: a long brand yields labels longer than DNS allows.

    This documents a real gap for CP9.1B; it is not a claim that long labels
    are desirable or resolvable.
    """
    long_brand = "a" * 70 + ".com"
    candidates = generate(long_brand, max_candidates=5000)
    assert candidates
    assert max(len(c.domain.split(".")[0]) for c in candidates) > 63


def test_deduplication_merges_provenance_and_max_weight() -> None:
    """Characterization: a retained technique label can carry another technique's weight."""
    candidates = generate(BRAND, max_candidates=5000)
    merged = [
        c for c in candidates
        if len({v for k, v in c.provenance if k == "technique"}) > 1
    ]
    assert merged
    candidate = merged[0]
    contributing = {v for k, v in candidate.provenance if k == "technique"}
    assert candidate.technique in contributing
    assert candidate.weight == max(TECHNIQUES[t]["weight"] for t in contributing)


def test_candidate_is_immutable_contract() -> None:
    candidate: Candidate = generate(BRAND, max_candidates=1)[0]
    assert isinstance(candidate.provenance, tuple)
    assert dict(candidate.provenance)["source"] == "permutation"
    with pytest.raises(Exception):
        candidate.weight = 1  # type: ignore[misc]
