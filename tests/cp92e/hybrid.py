"""Offline hybrid deduplication, prioritization and 8-request scheduling."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from core.intelligence.orchestrator import VerificationScheduler
from core.models import Candidate
from core.normalize import registrable_domain, to_ascii

from . import models

STRATEGIES = ("A_permutation_only", "B_passive_first", "C_balanced", "D_quality_aware")

ASSOCIATION_SCORE = {"STRONG": 3, "MODERATE": 2, "WEAK": 1, "NONE": 0}
FRESHNESS_SCORE = {"CURRENT": 2, "HISTORICAL": 1, "UNKNOWN": 0}


@dataclass(frozen=True)
class MergedCandidate:
    domain: str
    permutation: Candidate | None
    observations: tuple[models.CandidateObservation, ...]
    similarity_pct: int

    @property
    def sources(self) -> tuple[str, ...]:
        values = []
        if self.permutation is not None:
            values.append("permutation")
        values.extend(sorted({item.discovery_source for item in self.observations}))
        return tuple(values)

    @property
    def passive_only(self) -> bool:
        return self.permutation is None and bool(self.observations)

    @property
    def independent_observed_sources(self) -> int:
        return len({item.discovery_source for item in self.observations})


def merge(permutations: Iterable[Candidate],
          observations: Iterable[models.CandidateObservation],
          *,
          official_domain: str = "") -> list[MergedCandidate]:
    """Deduplicate by normalized domain while preserving all provenance."""
    from core.discovery.similarity import lexical_similarity
    by_domain: dict[str, MergedCandidate] = {}
    for candidate in permutations:
        domain = to_ascii(candidate.domain).lower()
        by_domain[domain] = MergedCandidate(
            domain=domain, permutation=candidate, observations=(),
            similarity_pct=lexical_similarity(domain, official_domain or candidate.registrable),
        )
    for observation in observations:
        domain = to_ascii(observation.domain).lower()
        existing = by_domain.get(domain)
        if existing is None:
            by_domain[domain] = MergedCandidate(
                domain=domain, permutation=None,
                observations=(observation,),
                similarity_pct=ASSOCIATION_SCORE[observation.brand_association] * 25,
            )
        else:
            by_domain[domain] = MergedCandidate(
                domain=domain,
                permutation=existing.permutation,
                observations=existing.observations + (observation,),
                similarity_pct=existing.similarity_pct,
            )
    return [by_domain[key] for key in sorted(by_domain)]


def _quality(item: MergedCandidate) -> tuple:
    best_association = max(
        (ASSOCIATION_SCORE[obs.brand_association] for obs in item.observations),
        default=0,
    )
    best_freshness = max(
        (FRESHNESS_SCORE[obs.freshness] for obs in item.observations),
        default=0,
    )
    return (
        -(best_association * 10 + best_freshness * 5 + item.similarity_pct // 10),
        -len(item.observations),
        item.domain,
    )


def prioritize(items: list[MergedCandidate], strategy: str,
               official_domain: str) -> list[MergedCandidate]:
    """Deterministic ordering using only inference-time information."""
    if strategy not in STRATEGIES:
        raise ValueError(strategy)
    if strategy == "A_permutation_only":
        ordered = [item for item in items if item.permutation is not None]
        return sorted(ordered, key=lambda item: (
            -item.similarity_pct,
            -(item.permutation.weight if item.permutation else 0),
            item.domain,
        ))
    if strategy == "B_passive_first":
        passive = sorted(
            [item for item in items if item.passive_only], key=_quality
        )
        rest = sorted(
            [item for item in items if not item.passive_only],
            key=lambda item: (-item.similarity_pct, item.domain),
        )
        return passive + rest
    if strategy == "C_balanced":
        passive = sorted(
            [item for item in items if item.passive_only], key=_quality
        )
        permutation = sorted(
            [item for item in items if item.permutation is not None],
            key=lambda item: (-item.similarity_pct, item.domain),
        )
        result: list[MergedCandidate] = []
        for index in range(max(len(passive), len(permutation))):
            if index < len(passive):
                result.append(passive[index])
            if index < len(permutation):
                result.append(permutation[index])
        return result
    return sorted(items, key=_quality)


def schedule(items: list[MergedCandidate], *, max_requests: int = 8) -> dict:
    """Plan verification using the unchanged production scheduler semantics."""
    candidates: list[Candidate] = []
    for item in items:
        weight = (
            item.permutation.weight if item.permutation is not None
            else ASSOCIATION_SCORE.get(
                item.observations[0].brand_association, 0
            ) * 20 if item.observations else 0
        )
        candidates.append(Candidate(
            domain=item.domain, ascii_form=to_ascii(item.domain),
            registrable=registrable_domain(item.domain),
            family="hybrid", rule="experiment", technique="source_assisted",
            importance="Medium", weight=weight,
            provenance=(("source", "hybrid"),),
        ))
    scheduler = VerificationScheduler(max_requests=max_requests)
    plan = scheduler.plan(candidates)
    selected = set(scheduler.selected_domains(plan))
    selected_items = [item for item in items if item.domain in selected]
    return {
        "selected": len(selected_items),
        "requests": plan.counters.requests,
        "budget_exhausted": plan.counters.budget_exhausted,
        "passive_only_selected": sum(1 for item in selected_items if item.passive_only),
        "dual_source_selected": sum(
            1 for item in selected_items if item.permutation and item.observations
        ),
        "independent_observed_sources": sum(
            item.independent_observed_sources for item in selected_items
        ),
        "historical_selected": sum(
            1 for item in selected_items
            if any(obs.freshness == "HISTORICAL" for obs in item.observations)
        ),
        "current_selected": sum(
            1 for item in selected_items
            if any(obs.freshness == "CURRENT" for obs in item.observations)
        ),
        "source_diversity": len({
            source for item in selected_items for source in item.sources
        }),
        "selected_domains": [item.domain for item in selected_items],
    }
