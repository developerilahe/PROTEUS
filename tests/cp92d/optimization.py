"""Benchmark-only candidate-efficiency optimization.

Reuses the frozen CP9.2B generator; only allocation, ordering and redundant
TLD-variant suppression are experimental. No production file is imported for
modification and no generator rule in core/ is changed.
"""
from __future__ import annotations

from collections import defaultdict

from core import permutations as production
from core.normalize import to_ascii

from tests.cp92b import experimental_generator, ranking

from . import config


def _label(domain: str) -> str:
    return to_ascii(domain).split(".")[0]


def suppress_tld_variants(candidates: list, limit: int | None = None) -> list:
    """Keep at most `limit` TLD variants of an identical brand label."""
    limit = config.MAX_TLD_VARIANTS_PER_LABEL if limit is None else limit
    priority = {tld: index for index, tld in enumerate(config.TLD_PRIORITY)}
    grouped: dict[str, list] = defaultdict(list)
    for candidate in candidates:
        grouped[_label(candidate.domain)].append(candidate)
    result: list = []
    for label in sorted(grouped):
        ordered = sorted(
            grouped[label],
            key=lambda item: (
                priority.get(item.domain.rsplit(".", 1)[-1], 999),
                item.ascii_form,
            ),
        )
        result.extend(ordered[:limit])
    return result


def family_balanced(candidates: list, official: str, limit: int) -> list:
    """Allocate slots per technique, then interleave deterministically."""
    groups: dict[str, list] = defaultdict(list)
    for candidate in candidates:
        groups[candidate.technique].append(candidate)
    ordered = {
        name: sorted(group, key=lambda item: ranking._similarity_key(item, official))
        for name, group in sorted(groups.items())
    }
    queues: dict[str, list] = {}
    for name, group in ordered.items():
        share = config.FAMILY_ALLOCATION.get(name, 0)
        quota = min(len(group), max(1, round(limit * share)))
        queues[name] = group[:quota]
    result: list = []
    while len(result) < limit and any(queues.values()):
        for name in sorted(queues):
            if queues[name] and len(result) < limit:
                result.append(queues[name].pop(0))
    return result


def generate_efficient(
    brand: str,
    max_candidates: int = config.GLOBAL_CANDIDATE_CAP,
    *,
    suppress_tlds: bool = True,
) -> list:
    """Deterministic bounded experimental pool with a smaller candidate budget."""
    limit = min(max_candidates, config.MAX_OPTIMIZED_POOL)
    if limit <= 0:
        return []
    pool = experimental_generator.generate_experimental(
        brand, max_candidates=production.GLOBAL_CANDIDATE_CAP,
        rank_by_similarity=False,
    )
    if suppress_tlds:
        pool = suppress_tld_variants(pool)
    return family_balanced(pool, brand, limit)
