"""Backward-compatible, opt-in similarity ranking tests."""

from core.discovery.similarity import lexical_similarity
from core.permutations import generate


def test_default_order_remains_weight_first():
    result = generate("pashabank.az", max_candidates=250)
    assert result
    assert result == sorted(result, key=lambda c: (-c.weight, c.ascii_form))


def test_opt_in_ranking_orders_by_similarity():
    result = generate("pashabank.az", max_candidates=250, rank_by_similarity=True)
    assert result
    assert result == sorted(
        result,
        key=lambda c: (
            -lexical_similarity(c.domain, "pashabank.az"),
            -c.weight,
            c.ascii_form,
        ),
    )


def test_default_and_explicit_false_agree():
    assert generate("pashabank.az", max_candidates=100) == generate(
        "pashabank.az", max_candidates=100, rank_by_similarity=False
    )


def test_rank_before_limit():
    complete = generate("pashabank.az", max_candidates=10000, rank_by_similarity=True)
    capped = generate("pashabank.az", max_candidates=25, rank_by_similarity=True)
    assert capped == complete[:25]


def test_opt_in_ranking_preserves_unique_domains():
    result = generate("pashabank.az", max_candidates=500, rank_by_similarity=True)
    ascii_domains = [c.ascii_form for c in result]
    assert len(ascii_domains) == len(set(ascii_domains))
