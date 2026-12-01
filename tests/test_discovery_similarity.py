
"""Tests for discovery lexical similarity."""

from core.discovery.similarity import (
    lexical_similarity,
    rank_candidates,
)
from core.permutations import generate


def test_identical_domain():
    assert lexical_similarity(
        "pashabank.az",
        "pashabank.az",
    ) == 100


def test_typo_is_high_similarity():
    score = lexical_similarity(
        "pashabamk.az",
        "pashabank.az",
    )
    assert score >= 80


def test_unrelated_domain_is_lower():
    typo_score = lexical_similarity(
        "pashabamk.az",
        "pashabank.az",
    )

    unrelated_score = lexical_similarity(
        "example.az",
        "pashabank.az",
    )

    assert typo_score > unrelated_score


def test_homoglyph_similarity():
    # Cyrillic "а" instead of Latin "a".
    score = lexical_similarity(
        "pаshabank.az",
        "pashabank.az",
    )
    assert score == 100


def test_punycode_and_unicode_match():
    from core.normalize import to_ascii

    unicode_domain = "pаshabank.az"
    ascii_domain = to_ascii(unicode_domain)

    assert lexical_similarity(
        ascii_domain,
        "pashabank.az",
    ) == lexical_similarity(
        unicode_domain,
        "pashabank.az",
    )


def test_multilevel_suffix():
    assert lexical_similarity(
        "pashabank.com.tr",
        "pashabank.com.tr",
    ) == 100


def test_ranking_is_descending():
    candidates = generate(
        "pashabank.az",
        max_candidates=500,
    )

    ranked = rank_candidates(
        candidates,
        "pashabank.az",
    )

    scores = [
        lexical_similarity(
            candidate.domain,
            "pashabank.az",
        )
        for candidate in ranked
    ]

    assert scores == sorted(scores, reverse=True)


def test_ranking_preserves_all_candidates():
    candidates = generate(
        "pashabank.az",
        max_candidates=500,
    )

    ranked = rank_candidates(
        candidates,
        "pashabank.az",
    )

    assert len(ranked) == len(candidates)
    assert set(ranked) == set(candidates)
