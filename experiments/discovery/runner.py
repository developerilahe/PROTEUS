"""D0/D1/D2 experimental runners with equal-budget and sensitivity sweeps.

D0 = frozen generation only, D1 = observation only, D2 = combined. All three
use the same verification budget (8, the production cap). Sensitivity K values
change *offline ranking depth* only; they never raise live requests. No
strategy is tuned against a single historical rank (rank 49 in particular).
"""
from __future__ import annotations

import json
import tracemalloc
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

from . import metrics as m
from .budgets import (
    PRODUCTION_VERIFICATION_CAP,
    SENSITIVITY_K,
    BudgetExceeded,
    BudgetLimits,
    BudgetTracker,
)

POLICY_VERSION = "die05a-runner-v1"

POSITIVE_ORIGINS = frozenset({
    "INDEPENDENT_OBSERVATION",
    "HISTORICAL_INDEPENDENT_OBSERVATION",
    "EXTERNAL_THREAT_REPORT",
})
POSITIVE_PROVENANCE = frozenset({"DIRECT_OBSERVATION", "PROVIDER_REPORTED"})
NON_POSITIVE_OBSERVATIONS = frozenset({"EXPLICIT_NEGATIVE", "FAILURE"})


class ExperimentMode(str, Enum):
    D0_GENERATION_ONLY = "D0_GENERATION_ONLY"
    D1_OBSERVATION_ONLY = "D1_OBSERVATION_ONLY"
    D2_COMBINED = "D2_COMBINED"


class SchedulerStrategy(str, Enum):
    LEXICAL = "existing_lexical"
    OBSERVATION_FIRST = "observation_first"
    SOURCE_DIVERSE = "source_diverse"
    EVIDENCE_AWARE_RELEVANCE = "evidence_aware_relevance"
    COMBINED_ALLOCATION = "combined_allocation"


@dataclass(frozen=True, slots=True)
class StrategyConfig:
    mode: ExperimentMode
    strategy: SchedulerStrategy
    ranking_depth: int = PRODUCTION_VERIFICATION_CAP
    verification_budget: int = PRODUCTION_VERIFICATION_CAP
    reserve_observed_slots: int = 4

    def __post_init__(self) -> None:
        if self.ranking_depth <= 0:
            raise ValueError("ranking_depth must be positive")
        if self.ranking_depth == 49:
            raise ValueError("rank-49 tuning is not permitted in DIE-05A")
        if not 1 <= self.verification_budget <= PRODUCTION_VERIFICATION_CAP:
            raise ValueError("verification budget must be 1..8; production cap is never raised")
        if self.verification_budget > self.ranking_depth:
            raise ValueError("verification budget cannot exceed ranking depth")
        if not 0 <= self.reserve_observed_slots <= PRODUCTION_VERIFICATION_CAP:
            raise ValueError("reserve_observed_slots must be 0..8")

    @property
    def equal_budget(self) -> bool:
        return self.verification_budget == PRODUCTION_VERIFICATION_CAP

    def as_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "strategy": self.strategy.value,
            "ranking_depth": self.ranking_depth,
            "verification_budget": self.verification_budget,
            "reserve_observed_slots": self.reserve_observed_slots,
            "equal_budget_production_8": self.equal_budget,
            "rank_49_tuning": False,
        }


def equal_budget_configs() -> tuple[StrategyConfig, ...]:
    """D0/D1/D2 at the production budget of 8, plus five scheduler concepts."""
    modes = (
        ExperimentMode.D0_GENERATION_ONLY,
        ExperimentMode.D1_OBSERVATION_ONLY,
        ExperimentMode.D2_COMBINED,
    )
    return (
        *(StrategyConfig(mode, SchedulerStrategy.LEXICAL) for mode in modes),
        *(
            StrategyConfig(ExperimentMode.D2_COMBINED, strategy)
            for strategy in SchedulerStrategy
        ),
    )


def sensitivity_configs() -> tuple[StrategyConfig, ...]:
    """Offline ranking-depth sweep; verification requests stay at 8."""
    return tuple(
        StrategyConfig(
            ExperimentMode.D2_COMBINED,
            SchedulerStrategy.OBSERVATION_FIRST,
            ranking_depth=k,
            verification_budget=PRODUCTION_VERIFICATION_CAP,
        )
        for k in SENSITIVITY_K
    )


@dataclass(frozen=True, slots=True)
class RunnerCandidate:
    entity: str
    generated: bool = False
    observed: bool = False
    source_id: str = "gen:frozen"
    upstream_source_id: str | None = None
    source_record_id: str | None = None
    origin: str = "GENERATED_HYPOTHESIS"
    provenance: str = "GENERATED_HYPOTHESIS"
    observation_type: str = "ZONE_PRESENCE"
    outcome: str = "SUCCESS_WITH_VALUE"
    observed_at: str | None = None
    snapshot_cutoff: str | None = None
    entity_scope: str = "DOMAIN"
    lexical_score: int = 0
    relevance_score: float = 0.0
    brand_id: str | None = None
    ownership_state: str = "UNKNOWN"
    independent_compromise: bool = False
    wildcard_expanded: bool = False
    malformed: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "entity": self.entity,
            "generated": self.generated,
            "observed": self.observed,
            "source_id": self.source_id,
            "upstream_source_id": self.upstream_source_id,
            "source_record_id": self.source_record_id,
            "origin": self.origin,
            "provenance": self.provenance,
            "observation_type": self.observation_type,
            "outcome": self.outcome,
            "observed_at": self.observed_at,
            "snapshot_cutoff": self.snapshot_cutoff,
            "entity_scope": self.entity_scope,
            "lexical_score": self.lexical_score,
            "relevance_score": self.relevance_score,
            "brand_id": self.brand_id,
            "ownership_state": self.ownership_state,
            "independent_compromise": self.independent_compromise,
            "wildcard_expanded": self.wildcard_expanded,
            "malformed": self.malformed,
        }


def observation_eligible(candidate: RunnerCandidate) -> tuple[bool, str]:
    """Fail-closed eligibility for a positive, traceable, in-scope observation."""
    if candidate.malformed:
        return False, "PARSE_FAILURE"
    if candidate.wildcard_expanded or "*" in candidate.entity:
        return False, "WILDCARD_EXPANSION"
    if candidate.entity_scope.upper() != "DOMAIN":
        return False, "SCOPE_NOT_DOMAIN"
    if candidate.outcome != "SUCCESS_WITH_VALUE":
        return False, "NON_SUCCESS_OUTCOME"
    if candidate.observation_type in NON_POSITIVE_OBSERVATIONS:
        return False, "NON_POSITIVE_OBSERVATION"
    if candidate.origin not in POSITIVE_ORIGINS:
        return False, "NON_INDEPENDENT_ORIGIN"
    if candidate.provenance not in POSITIVE_PROVENANCE:
        return False, "NON_POSITIVE_PROVENANCE"
    if not candidate.source_record_id:
        return False, "NO_TRACEABLE_SOURCE_RECORD"
    observed = m.parse_timestamp(candidate.observed_at)
    cutoff = m.parse_timestamp(candidate.snapshot_cutoff)
    if observed is not None and cutoff is not None and observed > cutoff:
        return False, "FUTURE_OBSERVATION"
    return True, "OBSERVATION_INTRODUCED"


def _mode_pool(
    mode: ExperimentMode, candidates: Sequence[RunnerCandidate]
) -> tuple[list[RunnerCandidate], dict[str, str]]:
    reasons: dict[str, str] = {}
    pool: list[RunnerCandidate] = []
    for candidate in candidates:
        if mode is ExperimentMode.D0_GENERATION_ONLY:
            if candidate.generated:
                pool.append(candidate)
            continue
        eligible, reason = observation_eligible(candidate)
        reasons[candidate.entity] = reason
        if mode is ExperimentMode.D1_OBSERVATION_ONLY:
            if candidate.observed and eligible:
                pool.append(candidate)
        elif mode is ExperimentMode.D2_COMBINED:
            if eligible and (candidate.observed or candidate.generated):
                pool.append(candidate)
            elif candidate.generated:
                pool.append(candidate)
    unique: dict[str, RunnerCandidate] = {}
    for candidate in pool:
        unique.setdefault(candidate.entity, candidate)
    return [unique[key] for key in sorted(unique)], reasons


def rank_candidates(
    pool: Sequence[RunnerCandidate], strategy: SchedulerStrategy, config: StrategyConfig
) -> list[str]:
    """Order candidates for bounded experimental selection (no threat verdict)."""
    if strategy is SchedulerStrategy.LEXICAL:
        ordered = sorted(pool, key=lambda c: (-c.lexical_score, c.entity))
    elif strategy is SchedulerStrategy.OBSERVATION_FIRST:
        ordered = sorted(
            pool,
            key=lambda c: (not (c.observed and not c.generated), -c.lexical_score, c.entity),
        )
    elif strategy is SchedulerStrategy.EVIDENCE_AWARE_RELEVANCE:
        ordered = sorted(
            pool, key=lambda c: (-c.relevance_score, -c.lexical_score, c.entity)
        )
    elif strategy is SchedulerStrategy.SOURCE_DIVERSE:
        groups: dict[str, list[RunnerCandidate]] = {}
        for candidate in sorted(pool, key=lambda c: (-c.lexical_score, c.entity)):
            groups.setdefault(candidate.source_id, []).append(candidate)
        ordered = []
        while any(groups.values()):
            for source in sorted(groups, key=lambda s: (-len(groups[s]), s)):
                bucket = groups[source]
                if bucket:
                    ordered.append(bucket.pop(0))
    elif strategy is SchedulerStrategy.COMBINED_ALLOCATION:
        observed_unique = [c for c in pool if c.observed and not c.generated]
        rest = [c for c in pool if c not in observed_unique]
        ordered = sorted(
            observed_unique, key=lambda c: (-c.relevance_score, -c.lexical_score, c.entity)
        )[: config.reserve_observed_slots]
        ordered += sorted(rest, key=lambda c: (-c.lexical_score, c.entity))
        seen: set[str] = set()
        ordered = [c for c in ordered if not (c.entity in seen or seen.add(c.entity))]
    else:  # pragma: no cover - exhaustive enum
        raise ValueError(f"unsupported experimental strategy: {strategy}")
    return [candidate.entity for candidate in ordered]


@dataclass(frozen=True, slots=True)
class ExperimentResult:
    config: StrategyConfig
    ranked_entities: tuple[str, ...]
    selected_for_verification: tuple[str, ...]
    eligibility_reasons: Mapping[str, str]
    generated_entities: frozenset[str]
    observed_entities: frozenset[str]
    incremental_entities: tuple[str, ...]
    parse_failures: int
    duplicate_records: int
    record_count: int
    candidates_per_brand: Mapping[str, int]
    temporal: Mapping[str, Any]
    budget: Mapping[str, Any]
    runtime_seconds: float
    peak_memory_bytes: int
    input_bytes: int
    output_bytes: int

    @property
    def maliciousness_claim(self) -> bool:
        return False

    @property
    def production_change(self) -> bool:
        return False

    @property
    def live_collection(self) -> bool:
        return False

    def as_dict(self) -> dict[str, Any]:
        case = m.CoverageInput(
            name=self.config.mode.value,
            generated=self.generated_entities,
            observed=self.observed_entities,
            combined=self.generated_entities | self.observed_entities,
        )
        workload = m.WorkloadInput(
            records=self.record_count,
            unique_entities=len(self.generated_entities | self.observed_entities),
            candidates_per_brand=self.candidates_per_brand,
            d0_unique_entities=len(self.generated_entities),
            verification_selections=len(self.selected_for_verification),
            verification_cap=PRODUCTION_VERIFICATION_CAP,
            runtime_seconds=self.runtime_seconds,
            peak_memory_bytes=self.peak_memory_bytes,
            input_bytes=self.input_bytes,
            output_bytes=self.output_bytes,
            parse_failures=self.parse_failures,
            duplicate_records=self.duplicate_records,
        )
        return {
            "policy_version": POLICY_VERSION,
            "config": self.config.as_dict(),
            "ranked_entities": list(self.ranked_entities),
            "selected_for_verification": list(self.selected_for_verification),
            "eligibility_reasons": dict(self.eligibility_reasons),
            "generated_entities": sorted(self.generated_entities),
            "observed_entities": sorted(self.observed_entities),
            "coverage": m.coverage_report(case),
            "workload": m.workload_metrics(workload),
            "temporal": dict(self.temporal),
            "budget": dict(self.budget),
            "incremental_entities": list(self.incremental_entities),
            "maliciousness_claim": self.maliciousness_claim,
            "classification": "NO_THREAT_VERDICT",
            "production_change": self.production_change,
            "live_collection": self.live_collection,
            "provider_activation": False,
            "production_equivalent": False,
            "rank_49_tuning": False,
        }


def run_experiment(
    config: StrategyConfig,
    candidates: Sequence[RunnerCandidate],
    *,
    budgets: BudgetLimits | None = None,
    clock: Any = None,
) -> ExperimentResult:
    """Run one bounded experimental mode; no I/O, no providers, no verdicts."""
    limits = budgets or BudgetLimits()
    tracker = BudgetTracker(limits, clock=clock) if clock is not None else BudgetTracker(limits)
    for candidate in candidates:
        tracker.add_input_bytes(
            len(json.dumps(candidate.as_dict(), sort_keys=True).encode("utf-8"))
        )
        tracker.add_records(1)
    tracker.add_brands(len({c.brand_id for c in candidates if c.brand_id}))

    tracing_before = tracemalloc.is_tracing()
    if not tracing_before:
        tracemalloc.start()
    baseline = tracemalloc.get_traced_memory()[0] if tracing_before else 0

    pool, reasons = _mode_pool(config.mode, candidates)
    generated = frozenset(c.entity for c in pool if c.generated)
    observed = frozenset(
        c.entity for c in pool
        if c.observed and observation_eligible(c)[0]
    )
    ranked = rank_candidates(pool, config.strategy, config)[: config.ranking_depth]
    verification = ranked[: config.verification_budget]
    tracker.add_candidates(len(pool))
    tracker.reserve_verification(len(verification))
    if not tracker.check_runtime():
        raise BudgetExceeded("runtime budget exceeded before result assembly")

    _, peak = tracemalloc.get_traced_memory()
    peak_memory = max(0, peak - baseline)
    if not tracing_before:
        tracemalloc.stop()

    temporal = m.temporal_metrics(
        m.TemporalObservation(
            entity=c.entity,
            observed_at=c.observed_at,
            collected_at=None,
            snapshot_cutoff=c.snapshot_cutoff,
        )
        for c in pool
        if c.observed
    )
    brands: dict[str, int] = {}
    for candidate in pool:
        if candidate.brand_id:
            brands[candidate.brand_id] = brands.get(candidate.brand_id, 0) + 1
    preliminary = {
        "config": config.as_dict(),
        "ranked_entities": ranked,
        "generated": sorted(generated),
        "observed": sorted(observed),
    }
    output_bytes = len(json.dumps(preliminary, sort_keys=True).encode("utf-8"))
    tracker.reserve_output_bytes(output_bytes)
    report = tracker.report()
    result = ExperimentResult(
        config=config,
        ranked_entities=tuple(ranked),
        selected_for_verification=tuple(verification),
        eligibility_reasons=reasons,
        generated_entities=generated,
        observed_entities=observed,
        incremental_entities=tuple(sorted(observed - generated)),
        parse_failures=sum(1 for c in candidates if c.malformed),
        duplicate_records=len(candidates) - len({c.entity for c in candidates}),
        record_count=len(candidates),
        candidates_per_brand=brands,
        temporal=temporal,
        budget=report.as_dict(),
        runtime_seconds=float(report.counts.get("runtime_seconds", 0.0)),
        peak_memory_bytes=peak_memory,
        input_bytes=int(report.counts.get("input_bytes", 0)),
        output_bytes=output_bytes,
    )
    return result


__all__ = [
    "POLICY_VERSION", "ExperimentMode", "SchedulerStrategy", "StrategyConfig",
    "equal_budget_configs", "sensitivity_configs", "RunnerCandidate",
    "observation_eligible", "rank_candidates", "ExperimentResult", "run_experiment",
]
