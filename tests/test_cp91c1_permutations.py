"""CP9.1C-1 defect fixes, bounded generation and incremental coverage tests."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from core.analysis.risk import (
    CATEGORY_CAPS,
    extract_dns_infra_signals,
    extract_registration_signals,
)
from core.discovery.deduplication import deduplicate_candidates
from core.models import Candidate, DnsFacts
from core.normalize import is_valid_domain, to_ascii
from core.permutations import (
    CONTEXT_CANDIDATE_CAP,
    GLOBAL_CANDIDATE_CAP,
    TECHNIQUE_CANDIDATE_CAP,
    TECHNIQUES,
    _GENERATORS,
    _gen_homoglyph_context,
    generate,
)
from core.schemas import FindingSchema
from core.verification import EvidencePolarity, assess_verification

BRAND = "acmecorp.com"


# --- Defect A ---------------------------------------------------------------

def test_standalone_risk_extractors_no_longer_raise_keyerror() -> None:
    assert CATEGORY_CAPS["registration"] > 0
    assert CATEGORY_CAPS["dns_infra"] > 0
    candidate = generate(BRAND, max_candidates=1)[0]
    facts = DnsFacts(created_days_ago=5, a_records=("203.0.113.10",))
    registration = extract_registration_signals(facts, candidate)
    infra = extract_dns_infra_signals(facts)
    assert registration and all(s.points > 0 for s in registration)
    # PIC-02: existence signals (live DNS) carry 0 points; concern signals
    # (SPF/DMARC absent on a live domain) still score.
    assert infra and all(s.points >= 0 for s in infra)
    # Existence contributes nothing: either dropped by the cap helper or 0 points.
    assert sum(s.points for s in infra if s.key == "live_dns_resolution") == 0
    assert any(s.points > 0 for s in infra)
    assert sum(s.points for s in registration) <= CATEGORY_CAPS["registration"]
    assert sum(s.points for s in infra) <= CATEGORY_CAPS["dns_infra"]


# --- Defect B ---------------------------------------------------------------

@pytest.mark.parametrize("domain,expected", [
    ("acmecorp.example", True),
    ("xn--cmecorp-1fg.example", True),
    ("аcmecorp.example", True),
    ("-bad.example", False),
    ("bad-.example", False),
    ("bad..example", False),
    ("a" * 64 + ".example", False),
    ("label", False),
    ("bad.123", False),
])
def test_strict_domain_validator(domain: str, expected: bool) -> None:
    assert is_valid_domain(domain) is expected


def test_total_encoded_domain_length_is_validated() -> None:
    long_domain = ".".join(["a" * 60] * 5) + ".example"
    assert len(long_domain) > 253
    assert is_valid_domain(long_domain) is False


def test_generate_drops_invalid_candidates_without_rewriting() -> None:
    candidates = generate("a" * 70 + ".com", max_candidates=5000)
    assert candidates
    assert all(is_valid_domain(c.domain) for c in candidates)
    assert all(len(c.ascii_form.split(".")[0]) <= 63 for c in candidates)
    # A valid domain's ASCII form is never silently changed.
    for candidate in candidates:
        assert to_ascii(candidate.domain) == candidate.ascii_form


# --- Defect C ---------------------------------------------------------------

def _rank(candidate: Candidate):
    return (-candidate.weight, candidate.technique, candidate.rule, candidate.ascii_form)


def test_deduplication_keeps_canonical_metadata_consistent() -> None:
    # Two colliding domains from different techniques, higher weight second.
    low = Candidate(
        domain="aacmecorp.example", ascii_form="aacmecorp.example",
        registrable="aacmecorp.example", family="typo", rule="double_char",
        technique="character_repetition", importance="Medium", weight=45,
        provenance=(("source", "permutation"), ("technique", "character_repetition")),
    )
    high = Candidate(
        domain="aacmecorp.example", ascii_form="aacmecorp.example",
        registrable="aacmecorp.example", family="keyword", rule="append_token",
        technique="suffix_addition", importance="High", weight=70,
        provenance=(("source", "permutation"), ("technique", "suffix_addition")),
    )
    merged = deduplicate_candidates([low, high])
    assert len(merged) == 1
    result = merged[0]
    assert result.weight == high.weight
    assert result.technique == high.technique
    assert result.family == high.family
    assert result.rule == high.rule
    assert {v for k, v in result.provenance if k == "technique"} == {
        "character_repetition", "suffix_addition"
    }
    assert deduplicate_candidates([high, low])[0] == result


def test_generated_candidates_have_consistent_metadata() -> None:
    metadata = {
        name: (info["family"], info["importance"], info["weight"])
        for name, info in TECHNIQUES.items()
    }
    for candidate in generate(BRAND, max_candidates=5000):
        family, importance, weight = metadata[candidate.technique]
        assert (candidate.family, candidate.importance, candidate.weight) == (
            family, importance, weight
        )


# --- New technique and bounded budgets -------------------------------------

def test_homoglyph_context_is_separate_deterministic_and_bounded() -> None:
    assert "homoglyph_context" in TECHNIQUES
    assert _gen_homoglyph_context not in _GENERATORS[:9]  # original generators first
    direct = _gen_homoglyph_context("acmecorp", "com")
    assert direct
    assert len(direct) <= CONTEXT_CANDIDATE_CAP
    assert [c.domain for c in direct] == [
        c.domain for c in _gen_homoglyph_context("acmecorp", "com")
    ]
    assert all(c.technique == "homoglyph_context" for c in direct)
    assert all(c.rule == "homoglyph_plus_context" for c in direct)
    assert all(is_valid_domain(c.domain) for c in direct)
    assert any(c.provenance_dict.get("token") == "login" for c in direct)


def test_incremental_coverage_over_original_17_generators() -> None:
    label = BRAND.split(".")[0]
    tld = BRAND.split(".", 1)[1]
    baseline: set[str] = set()
    for generator in _GENERATORS:
        if generator is _gen_homoglyph_context:
            continue
        baseline.update(c.ascii_form for c in generator(label, tld) if is_valid_domain(c.domain))

    upgraded = {c.ascii_form for c in generate(BRAND, max_candidates=5000)}

    def pattern(domain: str) -> bool:
        return domain.startswith("xn--") and any(
            token in domain for token in ("login", "verify", "secure")
        )

    before = {d for d in baseline if pattern(d)}
    after = {d for d in upgraded if pattern(d)}
    assert before == set()
    assert len(after) > 0
    assert len(after) <= CONTEXT_CANDIDATE_CAP
    # Redundancy check: new candidates must not be duplicates of baseline ones.
    assert after.isdisjoint(baseline)


def test_idn_rules_produce_distinct_transformations() -> None:
    from core.permutations import _gen_idn

    candidates = _gen_idn("acmecorp", "com")
    assert len(candidates) == 2
    assert candidates[0].rule == "full_idn_label"
    assert candidates[1].rule == "partial_idn_label"
    assert candidates[0].domain != candidates[1].domain
    single = _gen_idn("q", "com")
    assert all(c.domain != "q.com" for c in single)


def test_global_and_per_technique_budgets() -> None:
    assert len(generate(BRAND, max_candidates=10)) <= 10
    assert len(generate(BRAND, max_candidates=GLOBAL_CANDIDATE_CAP)) <= GLOBAL_CANDIDATE_CAP
    counts: dict[str, int] = {}
    for candidate in generate(BRAND, max_candidates=5000):
        counts[candidate.technique] = counts.get(candidate.technique, 0) + 1
    assert counts
    assert max(counts.values()) <= TECHNIQUE_CANDIDATE_CAP
    assert counts["homoglyph_context"] <= CONTEXT_CANDIDATE_CAP


def test_similarity_ranking_is_stable_and_is_not_risk() -> None:
    first = generate(BRAND, max_candidates=100, rank_by_similarity=True)
    second = generate(BRAND, max_candidates=100, rank_by_similarity=True)
    assert [c.domain for c in first] == [c.domain for c in second]
    assert [c.technique for c in first] == [c.technique for c in second]
    # Ranking only reorders known Candidate objects; no risk fields are added.
    assert set(type(first[0]).__dataclass_fields__) == {
        "domain", "ascii_form", "registrable", "family", "rule", "technique",
        "importance", "weight", "provenance",
    }


# --- Negative evidence polarity --------------------------------------------

def test_negative_only_observations_have_explicit_polarity() -> None:
    from core.models import Candidate
    from core.enrichment.models import DomainEnrichment, LookupResult, LookupStatus

    candidate = Candidate(
        domain="acmecorp.example", ascii_form="acmecorp.example",
        registrable="acmecorp.example", family="test", rule="test",
    )
    nxdomain = assess_verification(
        BRAND, candidate, DnsFacts(source="LIVE PUBLIC", dns_status="nxdomain")
    )
    assert nxdomain.polarity is EvidencePolarity.NEGATIVE
    assert nxdomain.eligible is True  # useful evidence, not a threat claim
    assert "active" not in nxdomain.label.lower()
    no_records = assess_verification(
        BRAND,
        candidate,
        None,
        enrichment=DomainEnrichment(
            domain=candidate.domain,
            registrable=candidate.registrable,
            rdap=LookupResult(
                LookupStatus.NO_RECORDS, source="stub:rdap",
                checked_at=datetime.now(timezone.utc).isoformat(),
            ),
        ),
    )
    assert no_records.polarity is EvidencePolarity.NEGATIVE
    not_registered = FindingSchema(
        brand=BRAND,
        candidate={**candidate.__dict__, "provenance": {}},
        facts=None,
        signals=[],
        tier="LOW",
        score=0,
        similarity_pct=0,
        mutation_type="test",
        status="UNRESOLVED",
    )
    assert not_registered.verification.polarity is EvidencePolarity.LEGACY
