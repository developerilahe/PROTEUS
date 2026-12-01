"""Benchmark-only candidate ranking strategies.

Every strategy uses only inference-time information: candidate domain, weight,
technique and the protected official domain. No dataset label, observation or
known-positive identifier is used as a ranking feature.
"""
from __future__ import annotations

from collections import defaultdict

from core.discovery.similarity import lexical_similarity, rank_candidates
from core.models import Candidate
from core.normalize import to_ascii

STRATEGIES = ("production", "diversity", "weight_first", "token_aware", "balanced")


def _label(domain: str) -> str:
    return to_ascii(domain).split(".")[0]


def _similarity_key(candidate: Candidate, official: str) -> tuple:
    return (
        -lexical_similarity(candidate.domain, official),
        -candidate.weight,
        candidate.ascii_form,
    )


def _production(candidates: list[Candidate], official: str) -> list[Candidate]:
    return rank_candidates(candidates, official)


def _diversity(candidates: list[Candidate], official: str) -> list[Candidate]:
    """Round-robin across techniques; each technique stays similarity-sorted."""
    by_technique: dict[str, list[Candidate]] = defaultdict(list)
    for candidate in candidates:
        by_technique[candidate.technique].append(candidate)
    ordered = [
        sorted(group, key=lambda item: _similarity_key(item, official))
        for _, group in sorted(by_technique.items())
    ]
    result: list[Candidate] = []
    index = 0
    while len(result) < len(candidates):
        progressed = False
        for group in ordered:
            if index < len(group):
                result.append(group[index])
                progressed = True
        if not progressed:
            break
        index += 1
    return result


def _weight_first(candidates: list[Candidate], official: str) -> list[Candidate]:
    return sorted(candidates, key=lambda item: (
        -item.weight,
        -lexical_similarity(item.domain, official),
        item.ascii_form,
    ))


def _token_aware(candidates: list[Candidate], official: str) -> list[Candidate]:
    """Reward contiguous brand-token retention without consulting labels."""
    brand = _label(official)

    def key(candidate: Candidate) -> tuple:
        label = _label(candidate.domain)
        retained = brand in label or label in brand
        return (
            -lexical_similarity(candidate.domain, official),
            0 if retained else 1,
            -candidate.weight,
            candidate.ascii_form,
        )

    return sorted(candidates, key=key)


def _balanced(candidates: list[Candidate], official: str) -> list[Candidate]:
    """Allocate slots per technique, then fill leftovers by similarity."""
    by_technique: dict[str, list[Candidate]] = defaultdict(list)
    for candidate in candidates:
        by_technique[candidate.technique].append(candidate)
    sorted_groups = {
        name: sorted(group, key=lambda item: _similarity_key(item, official))
        for name, group in by_technique.items()
    }
    result: list[Candidate] = []
    remaining: dict[str, list[Candidate]] = dict(sorted_groups)
    # First pass: one from each technique, repeating until 250 slots filled.
    while len(result) < min(250, len(candidates)):
        progressed = False
        for name in sorted(remaining):
            group = remaining[name]
            if group and len(result) < 250:
                result.append(group.pop(0))
                progressed = True
        if not progressed:
            break
    seen = {item.domain for item in result}
    leftovers = sorted(
        (item for group in remaining.values() for item in group
         if item.domain not in seen),
        key=lambda item: _similarity_key(item, official),
    )
    result.extend(leftovers)
    return result


RANKERS = {
    "production": _production,
    "diversity": _diversity,
    "weight_first": _weight_first,
    "token_aware": _token_aware,
    "balanced": _balanced,
}


def apply(candidates: list[Candidate], official: str, strategy: str) -> list[Candidate]:
    if strategy not in RANKERS:
        raise ValueError(f"unknown ranking strategy: {strategy}")
    return RANKERS[strategy](candidates, official)
