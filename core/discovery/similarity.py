
"""Lexical similarity prioritization for lookalike domains."""

from __future__ import annotations

from ..confusables import skeleton
from ..models import Candidate
from ..normalize import registrable_domain, from_ascii
from ..similarity import similarity_ratio


def _brand_label(domain: str) -> str:
    """
    Extract the brand label from the registrable domain.

    Examples:
        pashabank.az -> pashabank
        login.pashabank.az -> pashabank
        pashabank.com.tr -> pashabank
    """
    registrable = registrable_domain(domain)
    decoded = from_ascii(registrable)

    return decoded.split(".")[0].casefold() if decoded else ""


def lexical_similarity(
    candidate_domain: str,
    official_domain: str,
) -> int:
    """
    Calculate lexical similarity from 0 to 100.

    Uses:
    - Damerau-Levenshtein similarity
    - Unicode homoglyph skeleton comparison
    - IDN/Punycode normalization

    Does not perform DNS checks or risk classification.
    """
    candidate_label = _brand_label(candidate_domain)
    official_label = _brand_label(official_domain)

    if not candidate_label or not official_label:
        return 0

    normal_score = similarity_ratio(
        candidate_label,
        official_label,
    )

    skeleton_score = similarity_ratio(
        skeleton(candidate_label, aggressive=False),
        skeleton(official_label, aggressive=False),
    )

    return round(100 * max(normal_score, skeleton_score))


def rank_candidates(
    candidates: list[Candidate],
    official_domain: str,
) -> list[Candidate]:
    """
    Rank candidates by lexical similarity.

    Higher similarity ranks first.
    Existing candidate weight is used as a tie-breaker.

    Returns a new list without modifying Candidate objects.
    """
    return sorted(
        candidates,
        key=lambda candidate: (
            -lexical_similarity(
                candidate.domain,
                official_domain,
            ),
            -candidate.weight,
            candidate.ascii_form,
        ),
    )
