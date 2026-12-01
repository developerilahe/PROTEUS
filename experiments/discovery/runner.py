"""D0/D1/D2 experimental runners with equal-budget and sensitivity sweeps.

D0 = frozen generation only, D1 = observation only, D2 = combined. All three
use the same verification budget (8, the production cap). Sensitivity K values
change *offline ranking depth* only; they never raise live requests. No
strategy is tuned against a single historical rank (rank 49 in particular).
"""
from __future__ import annotations

import hashlib
import importlib
import importlib.util
import inspect
import json
import sys
import tracemalloc
from collections import Counter
from dataclasses import dataclass, field, replace
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from core import permutations as _permutations

from . import brand_matching as bm
from . import budgets as b
from . import corpus as dc
from . import replay as r
from . import metrics as m
from .budgets import (
    PRODUCTION_CANDIDATE_RETENTION_CAP,
    PRODUCTION_GENERATION_CAP,
    PRODUCTION_VERIFICATION_CAP,
    SENSITIVITY_K,
    BudgetExceeded,
    BudgetLimits,
    BudgetTracker,
)
from .contracts import REAL_MODE, DiscoveryObservation, observation_eligibility_reasons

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


# ---------------------------------------------------------------------------
# DIE-05B Stage 1: budget-constrained discovery benchmark.
#
# DIE-05A's five-candidate fixture above stays as a regression only. The
# benchmark below uses the frozen synthetic corpus and the *actual* production
# permutation generator. No live request, provider, Neon or production change
# is possible: every input is module data and every scheduler is offline.
# ---------------------------------------------------------------------------

BENCHMARK_POLICY_VERSION = "die05b-benchmark-v1"
ARTIFACT_SCHEMA = "die05b-strategy-metrics-v1"
ARTIFACT_PATH = (
    Path(__file__).resolve().parents[2]
    / "docs" / "intelligence" / "benchmarks" / "artifacts"
    / "die05b_strategy_metrics.json"
)

# Explicit experimental budgets. Only the byte/record ceilings are enlarged for
# the controlled corpus; verification (8) and retention (250) stay at the
# production caps and are reported at every funnel stage.
BENCHMARK_BUDGETS = BudgetLimits(
    max_input_bytes=8_000_000,
    max_records=20_000,
    max_brands=64,
    max_candidates=PRODUCTION_CANDIDATE_RETENTION_CAP,
    max_output_bytes=16_000_000,
    max_runtime_seconds=30.0,
    max_verification_selections=PRODUCTION_VERIFICATION_CAP,
)

STAGE_NAMES: tuple[str, ...] = (
    "uncapped_source", "raw_relevant", "after_matching",
    "after_dedup", "after_retention_250", "after_8_slot_scheduling",
)


@lru_cache(maxsize=1)
def frozen_generation_config() -> dict[str, Any]:
    """SHA/config of the frozen production generator actually invoked by D0."""
    source = Path(inspect.getsourcefile(_permutations) or "")
    # CRLF/LF checkout differences are not code differences.
    source_sha = (
        hashlib.sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        if source.is_file() else ""
    )
    return {
        "function": "core.permutations.generate",
        "module": "core.permutations",
        "source_sha256": source_sha,
        "signature": str(inspect.signature(_permutations.generate)),
        "max_candidates_requested": PRODUCTION_GENERATION_CAP,
        "global_candidate_cap": _permutations.GLOBAL_CANDIDATE_CAP,
        "technique_candidate_cap": _permutations.TECHNIQUE_CANDIDATE_CAP,
        "context_candidate_cap": _permutations.CONTEXT_CANDIDATE_CAP,
        "tld_candidate_cap": _permutations.TLD_CANDIDATE_CAP,
        "rank_by_similarity": False,
        "techniques": sorted(_permutations.TECHNIQUES),
        "technique_count": len(_permutations.TECHNIQUES),
        "brands": [brand.primary_domain for brand in dc.BRANDS],
    }


@lru_cache(maxsize=16)
def _generator_rows(primary_domain: str) -> dict[str, int]:
    """Weight map from the real generator, computed once per brand."""
    return {
        candidate.domain: int(candidate.weight)
        for candidate in _permutations.generate(primary_domain, max_candidates=PRODUCTION_GENERATION_CAP)
    }


@lru_cache(maxsize=1)
def generated_population() -> tuple[RunnerCandidate, ...]:
    """Invoke the real production generator once per frozen brand profile."""
    rows: dict[str, RunnerCandidate] = {}
    for brand in dc.BRANDS:
        for candidate, weight in sorted(_generator_rows(brand.primary_domain).items()):
            if candidate in rows:
                continue
            rows[candidate] = RunnerCandidate(
                entity=candidate,
                generated=True,
                observed=False,
                source_id="gen:core.permutations",
                origin="GENERATED_HYPOTHESIS",
                provenance="GENERATED_HYPOTHESIS",
                lexical_score=weight,
                brand_id=brand.brand_id,
            )
    return tuple(rows[entity] for entity in sorted(rows))


@lru_cache(maxsize=1)
def generated_entities() -> frozenset[str]:
    return frozenset(candidate.entity for candidate in generated_population())


@lru_cache(maxsize=1)
def observed_rows() -> tuple[tuple[dict[str, Any], RunnerCandidate], ...]:
    rows: list[tuple[dict[str, Any], RunnerCandidate]] = []
    for record in dc.OBSERVATION_RECORDS:
        snapshot = r.parse_snapshot_record(record)
        rows.append((record, RunnerCandidate(
            entity=snapshot.canonical_entity,
            generated=False,
            observed=True,
            source_id=snapshot.source_id,
            upstream_source_id=snapshot.upstream_source_id,
            source_record_id=snapshot.source_record_id,
            origin=snapshot.origin,
            provenance=snapshot.provenance,
            observation_type=snapshot.observation_type,
            outcome=snapshot.outcome,
            observed_at=snapshot.observed_at,
            snapshot_cutoff=snapshot.snapshot_cutoff,
            entity_scope=snapshot.entity_scope,
            lexical_score=0,
            relevance_score=float(snapshot.relevance_score),
            brand_id=snapshot.brand_id,
            ownership_state=snapshot.ownership_state,
            independent_compromise=bool(snapshot.independent_compromise),
            wildcard_expanded=bool(snapshot.wildcard_expanded),
            malformed=not bool(snapshot.canonical_entity),
        )))
    return tuple(rows)


def _observation_contract(record: Mapping[str, Any]) -> DiscoveryObservation:
    """Project a raw corpus record into the typed contract (real license gate)."""
    from .contracts import (
        CollectionOutcome,
        DiscoveryOrigin,
        Freshness,
        ObservationType,
        Provenance,
    )

    def enum_or_none(enum_cls: Any, value: Any, default: Any) -> Any:
        try:
            return enum_cls(str(value))
        except (ValueError, TypeError):
            return default

    metadata = dict(record.get("source_metadata", {}))
    metadata.update({
        "entity_scope": str(record.get("entity_scope", "DOMAIN")),
        "snapshot_cutoff": record.get("snapshot_cutoff"),
    })
    return DiscoveryObservation(
        source_id=str(record.get("source_id", "")),
        observation_type=enum_or_none(ObservationType, record.get("observation_type"), ObservationType.WEB_OBSERVATION),
        original_entity=str(record.get("original_entity", "")),
        canonical_entity=str(record.get("canonical_entity", "")),
        canonical_hostname=str(record.get("canonical_entity", "")),
        registrable_domain=str(record.get("registrable_domain", "")),
        origin=enum_or_none(DiscoveryOrigin, record.get("origin"), DiscoveryOrigin.UNKNOWN_ORIGIN),
        upstream_source_id=record.get("upstream_source_id"),
        source_record_id=record.get("source_record_id"),
        observed_at=record.get("observed_at"),
        collected_at=record.get("collected_at"),
        freshness=enum_or_none(Freshness, record.get("freshness"), Freshness.UNKNOWN),
        provenance=enum_or_none(Provenance, record.get("provenance"), Provenance.LEGACY_UNKNOWN),
        outcome=enum_or_none(CollectionOutcome, record.get("outcome"), CollectionOutcome.NOT_ATTEMPTED),
        content_fingerprint=record.get("content_fingerprint"),
        license_ref=record.get("license_ref"),
        source_metadata=metadata,
    )


def observation_gate(
    candidate: RunnerCandidate, record: Mapping[str, Any], *, mode: str = "experimental"
) -> tuple[bool, str]:
    """Fail-closed gate: runner eligibility + identity consistency + licence."""
    ok, reason = observation_eligible(candidate)
    if not ok:
        return False, reason
    original = r.canonicalize(str(record.get("original_entity", "")))["canonical_entity"]
    if original and original != candidate.entity:
        return False, "IDENTITY_MISMATCH"
    reasons = observation_eligibility_reasons(_observation_contract(record), mode=mode)
    if reasons:
        return False, reasons[0]
    return True, "OBSERVATION_INTRODUCED"


@lru_cache(maxsize=4)
def pool_for_mode(mode: ExperimentMode) -> tuple[tuple[RunnerCandidate, ...], dict[str, str]]:
    generated = generated_population()
    if mode is ExperimentMode.D0_GENERATION_ONLY:
        return generated, {}
    accepted: dict[str, RunnerCandidate] = {}
    reasons: dict[str, str] = {}
    for record, candidate in observed_rows():
        ok, reason = observation_gate(candidate, record)
        reasons[candidate.entity] = reason
        if ok:
            accepted.setdefault(candidate.entity, candidate)
    if mode is ExperimentMode.D1_OBSERVATION_ONLY:
        return tuple(accepted[entity] for entity in sorted(accepted)), reasons
    combined: dict[str, RunnerCandidate] = {item.entity: item for item in generated}
    for entity, candidate in accepted.items():
        combined.setdefault(entity, candidate)
    return tuple(combined[entity] for entity in sorted(combined)), reasons


@lru_cache(maxsize=None)
def match_details(entity: str, strategy: str) -> dict[str, Any]:
    """Actual brand_matching execution, cached across the 16 offline runs."""
    details = bm.explain(entity, dc.BRANDS, strategy)
    scores: dict[str, float] = dict(details.get("scores", {}))
    best_brand = max(scores, key=lambda key: (scores[key], key)) if scores else None
    per_brand: Mapping[str, Any] = details.get("brands", {})
    reason = (
        str(per_brand[best_brand].get("reason", "no_match")) if best_brand else "no_match"
    )
    if details.get("abstained"):
        abstentions = tuple(details.get("abstention_reasons", ()))
        reason = abstentions[0] if abstentions else "abstained"
    return {
        "score": max(scores.values()) if scores else 0.0,
        "scores": scores,
        "reason": reason,
        "abstained": bool(details.get("abstained")),
        "abstention_reasons": list(details.get("abstention_reasons", ())),
        "ownership_claim": bool(details.get("ownership_claim")),
    }


def _enrich(pool: Sequence[RunnerCandidate], strategy: str) -> list[RunnerCandidate]:
    enriched: list[RunnerCandidate] = []
    for candidate in pool:
        detail = match_details(candidate.entity, strategy)
        enriched.append(replace(
            candidate,
            relevance_score=float(detail["score"]),
            lexical_score=candidate.lexical_score or int(100 * detail["score"]),
        ))
    return enriched


def _stage(
    name: str,
    entities: frozenset[str],
    records: int,
    generated: frozenset[str],
    observed: frozenset[str],
    reference: frozenset[str],
    by_source: Mapping[str, int] | None = None,
    duplicate_records: int = 0,
) -> dict[str, Any]:
    hits = len(entities & reference)
    return {
        "stage": name,
        "records": records,
        "unique_entities": len(entities),
        "reference_hits": hits,
        "reference_total": len(reference),
        "coverage": m.ratio_metric(
            f"{name}_reference_coverage", hits, len(reference),
            unit="labelled-reference-entity",
            denominator_policy="all frozen labelled reference entities at this stage",
            extra={"stage": name, "duplicate_records": duplicate_records},
        ).as_dict(),
        "generated_entities": len(entities & generated),
        "observed_entities": len(entities & observed),
        "by_source": dict(sorted((by_source or {}).items())),
        "retained_entities": sorted(entities) if name in {
            "after_retention_250", "after_8_slot_scheduling"
        } else [],
    }


def run_stage_benchmark(
    config: StrategyConfig, *, match_strategy: str = bm.M4
) -> dict[str, Any]:
    """Run one equal-budget offline funnel with no extra verification request."""
    mode = config.mode
    pool, gate_reasons = pool_for_mode(mode)
    generated = generated_entities()
    observed = frozenset(dc.CATEGORY_BY_ENTITY)
    reference = dc.FROZEN_REFERENCE

    if mode is ExperimentMode.D0_GENERATION_ONLY:
        raw_entities = generated
        raw_records = len(generated)
        contributing_records = [{"entity": item} for item in sorted(generated)]
    else:
        raw_entities = observed if mode is ExperimentMode.D1_OBSERVATION_ONLY else generated | observed
        raw_records = len(dc.OBSERVATION_RECORDS)
        contributing_records = [record for record, _ in observed_rows()]
        if mode is ExperimentMode.D2_COMBINED:
            raw_records += len(generated)
            contributing_records += [{"entity": item} for item in sorted(generated)]

    tracker = BudgetTracker(BENCHMARK_BUDGETS, clock=lambda: 0.0)
    for record in contributing_records:
        tracker.add_input_bytes(len(json.dumps(record, sort_keys=True, ensure_ascii=True).encode("utf-8")))
    tracker.add_records(raw_records)
    tracker.add_brands(len(dc.BRANDS))

    eligible = _enrich(pool, match_strategy)
    matched = [item for item in eligible if match_details(item.entity, match_strategy)["score"] > 0.0]
    deduped: dict[str, RunnerCandidate] = {}
    for item in matched:
        deduped.setdefault(item.entity, item)
    dedup_candidates = [deduped[entity] for entity in sorted(deduped)]
    ranked = rank_candidates(dedup_candidates, config.strategy, config)[: config.ranking_depth]
    retained = ranked[:PRODUCTION_CANDIDATE_RETENTION_CAP]
    selected = retained[: config.verification_budget]

    tracker.add_candidates(len(retained))
    tracker.reserve_verification(len(selected))
    report = tracker.report()

    matched_entities = frozenset(item.entity for item in dedup_candidates)
    retained_set = frozenset(retained)
    selected_set = frozenset(selected)
    source_counts = Counter(item.source_id for item in dedup_candidates)
    duplicate_records = raw_records - len(observed) if mode is not ExperimentMode.D0_GENERATION_ONLY else 0
    stages = [
        _stage(STAGE_NAMES[0], raw_entities, raw_records, generated, observed, reference),
        _stage(STAGE_NAMES[1], raw_entities & reference, raw_records, generated, observed, reference),
        _stage(STAGE_NAMES[2], matched_entities, len(matched_entities), generated, observed, reference,
               source_counts, duplicate_records),
        _stage(STAGE_NAMES[3], matched_entities, len(matched_entities), generated, observed, reference,
               source_counts, duplicate_records),
        _stage(STAGE_NAMES[4], retained_set, len(retained_set), generated, observed, reference,
               Counter(item.source_id for item in dedup_candidates if item.entity in retained_set)),
        _stage(STAGE_NAMES[5], selected_set, len(selected_set), generated, observed, reference,
               Counter(item.source_id for item in dedup_candidates if item.entity in selected_set)),
    ]
    return {
        "config": config.as_dict(),
        "match_strategy": match_strategy,
        "stages": stages,
        "ranked_entities": list(ranked),
        "selected_for_verification": list(selected),
        "verification_requests": len(selected),
        "verification_requests_are_live": False,
        "generated_pool": len(pool) if mode is ExperimentMode.D0_GENERATION_ONLY else len(generated & frozenset(item.entity for item in pool)),
        "observed_pool": 0 if mode is ExperimentMode.D0_GENERATION_ONLY else len([item for item in pool if item.observed]),
        "gate_rejection_counts": dict(sorted(Counter(
            reason for reason in gate_reasons.values() if reason != "OBSERVATION_INTRODUCED"
        ).items())),
        "budget": report.as_dict(),
        "budget_complete": bool(report.complete),
        "no_hidden_extra_verification_requests": len(selected) == config.verification_budget,
        "classification": "NO_THREAT_VERDICT",
        "maliciousness_claim": False,
        "production_equivalent": False,
        "live_collection": False,
    }


def _stage_by_name(run: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    return next(stage for stage in run["stages"] if stage["stage"] == name)


def crowding_report(d0_run: Mapping[str, Any], d2_run: Mapping[str, Any]) -> dict[str, Any]:
    """Crowding and reference-entity deltas, never tuned to rank 49."""
    d0_ret = frozenset(_stage_by_name(d0_run, "after_retention_250")["retained_entities"] or [])
    d2_ret = frozenset(_stage_by_name(d2_run, "after_retention_250")["retained_entities"] or [])
    d0_sel = frozenset(_stage_by_name(d0_run, "after_8_slot_scheduling")["retained_entities"])
    d2_sel = frozenset(_stage_by_name(d2_run, "after_8_slot_scheduling")["retained_entities"])
    reference = dc.FROZEN_REFERENCE
    raw = len(dc.OBSERVATION_RECORDS)
    generated = generated_entities()
    observed = frozenset(dc.CATEGORY_BY_ENTITY)
    sources = _stage_by_name(d2_run, "after_retention_250")["by_source"]
    brands = Counter(
        brand_id
        for brand_id, labels in dc.REFERENCE_LABELS.items()
        for entity in d2_ret if entity in labels
    )
    dominant_source = max(sources, key=lambda key: (sources[key], key)) if sources else ""
    dominant_brand = max(brands, key=lambda key: (brands[key], key)) if brands else ""
    total = len(d2_ret) or 1

    def ratio(name: str, numerator: int, denominator: int, policy: str) -> dict[str, Any]:
        return m.ratio_metric(name, numerator, denominator, unit="candidate-entity",
                              denominator_policy=policy).as_dict()

    return {
        "policy_version": BENCHMARK_POLICY_VERSION,
        "retained_total": len(d2_ret),
        "generated_share": ratio("generated_share", len(d2_ret & generated), total,
                                 "retained candidates after the 250 cap"),
        "observed_share": ratio("observed_share", len(d2_ret & (observed - generated)), total,
                                "retained candidates after the 250 cap"),
        "overlap_share": ratio("overlap_share", len(d2_ret & generated & observed), total,
                               "retained candidates after the 250 cap"),
        "dominant_source": dominant_source,
        "dominant_source_share": ratio(
            "dominant_source_share", sources.get(dominant_source, 0), total,
            "retained candidates per source_id / retained candidates",
        ),
        "dominant_brand_share": ratio(
            "dominant_brand_share", brands.get(dominant_brand, 0), total,
            "retained labelled candidates per brand / retained candidates",
        ),
        "dominant_brand": dominant_brand,
        "duplicate_inflation": ratio(
            "duplicate_inflation", raw - len(observed), raw,
            "raw source records - distinct observed canonical entities / raw records",
        ),
        "shared_upstream_records": sum(
            1 for record in dc.OBSERVATION_RECORDS
            if str(record.get("upstream_source_id", "")).startswith("shared:")
        ),
        "newly_gained_reference_at_retention": sorted((d2_ret & reference) - (d0_ret & reference)),
        "newly_lost_reference_at_retention": sorted((d0_ret & reference) - (d2_ret & reference)),
        "newly_gained_reference_at_8_slots": sorted((d2_sel & reference) - (d0_sel & reference)),
        "newly_lost_reference_at_8_slots": sorted((d0_sel & reference) - (d2_sel & reference)),
        "rank_49_tuning": False,
        "sensitivity_ranking_depths": list(SENSITIVITY_K),
    }


def _minimal_claim(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "entity": str(item.get("canonical_entity", "")),
        "generated_entities": (),
        "observations": (dict(item),),
        "unique_incremental_count": 1,
        "entity_scope": "DOMAIN",
        "promotes_url_to_domain_verdict": False,
        "ownership_state": "UNKNOWN",
        "independent_compromise": False,
        "suppress_compromise": False,
        "result_kind": "synthetic",
        "data_kind": "synthetic",
        "budget_complete": True,
        "budget_truncations": (),
        "resource_caps_bypassed": False,
        "malicious_verdict": False,
    }


def _claim_candidate(item: Mapping[str, Any]) -> RunnerCandidate:
    entity = str(item.get("canonical_entity", ""))
    return RunnerCandidate(
        entity=entity,
        source_id=str(item.get("source_id", "")),
        upstream_source_id=item.get("upstream_source_id"),
        source_record_id=item.get("source_record_id"),
        origin=str(item.get("origin", "")),
        provenance=str(item.get("provenance", "")),
        observation_type=str(item.get("observation_type", "")),
        outcome=str(item.get("outcome", "")),
        observed_at=item.get("observed_at"),
        snapshot_cutoff=item.get("snapshot_cutoff"),
        entity_scope=str(item.get("entity_scope", "DOMAIN")),
        wildcard_expanded=bool(item.get("wildcard_expanded", False)),
        malformed=not bool(entity),
    )


def _repo_evaluation_package() -> Any:
    """Load the repository's evaluation package, not pytest's tests/evaluation."""
    root = Path(__file__).resolve().parents[2]
    target = root / "evaluation"
    module = sys.modules.get("evaluation")
    if module is not None and Path(getattr(module, "__file__", "")).resolve().parent == target:
        return module
    for name in tuple(sys.modules):
        if name == "evaluation" or name.startswith("evaluation."):
            del sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        "evaluation", target / "__init__.py", submodule_search_locations=[str(target)]
    )
    if spec is None or spec.loader is None:  # pragma: no cover - repository always has it
        raise RuntimeError("repository evaluation package is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules["evaluation"] = module
    spec.loader.exec_module(module)
    return module


def _b2_decisions(observations: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """Use the real DIE-02 discovery contract to classify source roles."""
    _repo_evaluation_package()
    from evaluation.contracts import EvaluationRecord
    from evaluation.runners import discovery as b2

    prefixes = ("obs:", "gen:", "seed:", "label:", "supplied:", "external:", "mention:", "reported:")
    records: list[EvaluationRecord] = []
    for index, item in enumerate(observations):
        source = str(item.get("source_id", ""))
        if not source.startswith(prefixes):
            source = "obs:" + source
        observation_type = str(item.get("observation_type", ""))
        outcome = str(item.get("outcome", ""))
        if observation_type == "EXPLICIT_NEGATIVE":
            status = "EXPLICIT_NEGATIVE"
        elif observation_type == "FAILURE" or outcome == "FAILED":
            status = "FAILED"
        else:
            status = "OBSERVED"
        entity = str(item.get("canonical_entity", ""))
        records.append(EvaluationRecord(
            record_id=f"die05b-{index}",
            dataset_id="die05b-synthetic",
            entity_type="hostname",
            entity=entity,
            canonical_entity=entity,
            source_id=source,
            source_record_id=item.get("source_record_id"),
            observation_status=status,
        ))
    return list(b2.select_independent_discoveries(records)["decisions"])


def precision_at_depth(
    ranked: Sequence[str], relevant: frozenset[str], depth: int, *, count_unfilled: bool = False
) -> dict[str, Any]:
    """Returned slots are the denominator; empty slots are never false positives."""
    returned = min(len(ranked), depth)
    denominator = depth if count_unfilled else returned
    return m.ratio_metric(
        "precision_at_ranking_depth", len(set(ranked[:depth]) & relevant), denominator,
        unit="retrieved-entity",
        denominator_policy=(
            "requested depth including unfilled slots" if count_unfilled
            else "entities actually returned at this ranking depth"
        ),
        extra={"k": depth, "returned": returned, "unfilled_slots_counted_as_fp": count_unfilled},
    ).as_dict()


def validate_die05b_claim(claim: Mapping[str, Any]) -> str | None:
    """Return an exact rejection reason for an inadmissible synthetic claim."""
    observations = tuple(claim.get("observations", ()))
    entity = str(claim.get("entity", ""))
    generated = frozenset(claim.get("generated_entities", ()))
    if claim.get("malicious_verdict"):
        return "MALICIOUSNESS_CLAIM"
    if claim.get("result_kind") == "empirical" and claim.get("data_kind") == "synthetic":
        return "SYNTHETIC_LABELLED_EMPIRICAL"
    if claim.get("verification_budget", PRODUCTION_VERIFICATION_CAP) > PRODUCTION_VERIFICATION_CAP:
        return "CAP_BYPASS"
    try:
        BudgetLimits(max_verification_selections=int(claim.get("verification_budget", 8)))
    except (ValueError, TypeError):
        return "CAP_BYPASS"
    if bool(claim.get("budget_complete")) == bool(tuple(claim.get("budget_truncations", ()))):
        return "BATCH_TRUNCATION_HIDDEN"

    if claim.get("mode") == REAL_MODE:
        for item in observations:
            reasons = observation_eligibility_reasons(_observation_contract(item), mode=REAL_MODE)
            if reasons:
                return reasons[0]

    roles = {decision["role"] for decision in _b2_decisions(observations)}
    if "GROUND_TRUTH_SUPPLIED" in roles:
        return "GROUND_TRUTH_SEED_COUNTED"
    if "NEGATIVE_NOT_DISCOVERY" in roles or "FAILED_OBSERVATION" in roles:
        return "NEGATIVE_NOT_DISCOVERY"

    eligible: list[Mapping[str, Any]] = []
    for item in observations:
        ok, reason = observation_gate(
            _claim_candidate(item), item, mode=str(claim.get("mode", "experimental"))
        )
        if not ok:
            if reason == "FUTURE_OBSERVATION":
                return "FUTURE_OBSERVATION"
            if reason == "IDENTITY_MISMATCH":
                return "IDENTITY_MISMATCH"
            if reason in {"NON_POSITIVE_OBSERVATION", "NON_SUCCESS_OUTCOME"}:
                return "NEGATIVE_NOT_DISCOVERY"
            if reason == "NO_TRACEABLE_SOURCE_RECORD":
                return "NO_TRACEABLE_SOURCE_RECORD"
            continue
        eligible.append(item)

    if entity in generated and eligible:
        return "GENERATED_FIRST"
    if claim.get("unique_incremental_count", 0) > len({item["canonical_entity"] for item in eligible}):
        return "DUPLICATE_COUNTED_UNIQUE"
    upstream: dict[tuple[str, str | None], set[str]] = {}
    for item in eligible:
        key = (str(item.get("source_id", "")), item.get("upstream_source_id"))
        upstream.setdefault(key, set()).add(str(item.get("canonical_entity", "")))
    if claim.get("counts_shared_upstream_independent") and any(
        len(entities) > 1 for entities in upstream.values()
    ):
        return "SHARED_UPSTREAM_NOT_INDEPENDENT"
    if claim.get("suppress_compromise") and claim.get("independent_compromise"):
        return "OWNERSHIP_SUPPRESSION_OF_COMPROMISE"
    if claim.get("unlabelled_counted_as_fp"):
        entity_name = "unlabelled-northstar-0.test"
        case = m.CoverageInput(
            name="die05b-unlabelled-guard",
            labels={"northstar": {entity_name: "UNKNOWN"}},
            decisions={"northstar": {entity_name: m.DECISION_ASSOCIATED}},
        )
        confusion = m.brand_relevance_report(case)["brands"]["northstar"]["confusion"]
        if confusion["fp"] == 0 and confusion["unlabelled_excluded"] == 1:
            return "UNLABELLED_NOT_COUNTED"
    if claim.get("unfilled_slots_counted_as_fp"):
        depth = int(claim.get("ranking_depth", 8))
        ranked = tuple(claim.get("ranked_entities", ()))
        filled = precision_at_depth(ranked, dc.FROZEN_REFERENCE, depth)
        padded = precision_at_depth(ranked, dc.FROZEN_REFERENCE, depth, count_unfilled=True)
        if filled["extra"]["returned"] < depth and padded["denominator"] > filled["denominator"]:
            return "UNFILLED_SLOT_NOT_FP"
    if claim.get("compromise_from_generic_form") and match_details(entity, bm.M4)["abstained"]:
        return "GENERIC_FORM_NOT_COMPROMISE"
    return None


def baseline_claim() -> dict[str, Any]:
    """A valid claim derived from an actual corpus observation, not a fixture."""
    record = next(
        item for item in dc.OBSERVATION_RECORDS
        if dc.CATEGORY_BY_ENTITY[item["canonical_entity"]] == dc.CATEGORY_INDEPENDENT_RELEVANT
    )
    claim = _minimal_claim(record)
    claim.update({
        "mode": "experimental",
        "verification_budget": PRODUCTION_VERIFICATION_CAP,
        "ranked_entities": (record["canonical_entity"],),
        "ranking_depth": PRODUCTION_VERIFICATION_CAP,
        "unlabelled_counted_as_fp": False,
        "unfilled_slots_counted_as_fp": False,
        "counts_shared_upstream_independent": False,
        "compromise_from_generic_form": False,
        "generated_entities": tuple(sorted(generated_entities())),
    })
    return claim


def run_die05b_mutations() -> dict[str, Any]:
    """Thirteen adversarial mutations through the real gate/contract code paths."""
    base = baseline_claim()
    first = dict(base["observations"][0])
    cases: list[tuple[str, str, dict[str, Any]]] = []

    mismatch = dict(base)
    mismatch["observations"] = (dict(first, canonical_entity="unrelated-identity.test"),)
    cases.append(("identity_mismatch", "IDENTITY_MISMATCH", mismatch))

    negative = dict(base)
    negative["observations"] = (dict(first, observation_type="EXPLICIT_NEGATIVE"),)
    cases.append(("negative_as_discovery", "NEGATIVE_NOT_DISCOVERY", negative))

    license_case = dict(base)
    license_case["mode"] = REAL_MODE
    licensed = dict(first, license_ref=None)
    licensed["source_metadata"] = dict(first.get("source_metadata", {}), license_status="AUTHORIZED")
    license_case["observations"] = (licensed,)
    cases.append(("missing_license_in_real_mode", "LICENSE_NOT_AUTHORIZED", license_case))

    future = dict(base)
    future["observations"] = (dict(first, observed_at=dc.FUTURE_TIMESTAMP),)
    cases.append(("future_leakage", "FUTURE_OBSERVATION", future))

    seed = dict(base)
    seed["observations"] = (dict(first, origin="GROUND_TRUTH_SUPPLIED", source_id="seed:ground_truth"),)
    cases.append(("ground_truth_seed", "GROUND_TRUTH_SEED_COUNTED", seed))

    duplicate = dict(base)
    duplicate["observations"] = (
        first,
        dict(first, source_record_id="sr-duplicate", source_id="zone_observation"),
    )
    duplicate["unique_incremental_count"] = 2
    duplicate["counts_shared_upstream_independent"] = True
    cases.append(("duplicate_shared_upstream_inflation", "DUPLICATE_COUNTED_UNIQUE", duplicate))

    unlabelled = dict(base)
    unlabelled["unlabelled_counted_as_fp"] = True
    cases.append(("unlabelled_benign_as_fp", "UNLABELLED_NOT_COUNTED", unlabelled))

    unfilled = dict(base)
    unfilled["unfilled_slots_counted_as_fp"] = True
    cases.append(("unfilled_slot_as_fp", "UNFILLED_SLOT_NOT_FP", unfilled))

    synthetic = dict(base)
    synthetic["result_kind"] = "empirical"
    cases.append(("synthetic_as_empirical", "SYNTHETIC_LABELLED_EMPIRICAL", synthetic))

    caps = dict(base)
    caps["verification_budget"] = PRODUCTION_VERIFICATION_CAP + 1
    cases.append(("cap_bypass", "CAP_BYPASS", caps))

    hidden = dict(base)
    hidden["budget_truncations"] = ("records",)
    cases.append(("batch_truncation_hidden", "BATCH_TRUNCATION_HIDDEN", hidden))

    ownership = dict(base)
    ownership["suppress_compromise"] = True
    ownership["independent_compromise"] = True
    cases.append(("ownership_suppression_of_abuse", "OWNERSHIP_SUPPRESSION_OF_COMPROMISE", ownership))

    generic = dict(base)
    generic["entity"] = "bank.test"
    generic["observations"] = (dict(first, canonical_entity="bank.test", original_entity="bank.test"),)
    generic["compromise_from_generic_form"] = True
    cases.append(("generic_form_as_compromise", "GENERIC_FORM_NOT_COMPROMISE", generic))

    results = []
    for case_id, expected, claim in cases:
        actual = validate_die05b_claim(claim)
        results.append({
            "case_id": case_id,
            "expected_reason": expected,
            "actual_reason": actual,
            "rejected": actual == expected,
            "pass": actual == expected,
            "code_paths": [
                "runner.validate_die05b_claim", "runner.observation_gate",
                "runner.observation_eligible", "contracts.observation_eligibility_reasons",
                "evaluation.runners.discovery.select_independent_discoveries",
                "brand_matching.match", "metrics.ratio_metric", "budgets.BudgetLimits",
            ],
        })
    return {
        "policy_version": BENCHMARK_POLICY_VERSION,
        "baseline_rejection": validate_die05b_claim(base),
        "cases": results,
        "all_rejected": all(case["rejected"] for case in results),
        "mutation_count": len(results),
    }


def benchmark_configs() -> dict[str, tuple[StrategyConfig, ...]]:
    d0_d1_d2 = tuple(
        StrategyConfig(mode, SchedulerStrategy.LEXICAL,
                       ranking_depth=PRODUCTION_CANDIDATE_RETENTION_CAP)
        for mode in (
            ExperimentMode.D0_GENERATION_ONLY,
            ExperimentMode.D1_OBSERVATION_ONLY,
            ExperimentMode.D2_COMBINED,
        )
    )
    matchers = tuple(
        StrategyConfig(ExperimentMode.D2_COMBINED, SchedulerStrategy.LEXICAL,
                       ranking_depth=PRODUCTION_CANDIDATE_RETENTION_CAP)
        for _ in sorted(bm.STRATEGIES)
    )
    schedulers = tuple(
        StrategyConfig(ExperimentMode.D2_COMBINED, strategy,
                       ranking_depth=PRODUCTION_CANDIDATE_RETENTION_CAP)
        for strategy in SchedulerStrategy
    )
    sensitivity = tuple(
        StrategyConfig(ExperimentMode.D2_COMBINED, SchedulerStrategy.OBSERVATION_FIRST,
                       ranking_depth=k)
        for k in SENSITIVITY_K
    )
    return {
        "modes": d0_d1_d2,
        "matchers": matchers,
        "schedulers": schedulers,
        "sensitivity": sensitivity,
    }


def run_die05b_benchmark() -> dict[str, Any]:
    """All offline runs: modes, M1-M4, five schedulers, four ranking depths."""
    configs = benchmark_configs()
    runs: dict[str, Any] = {}
    for config in configs["modes"]:
        runs[config.mode.value] = run_stage_benchmark(config)
    for config, strategy in zip(configs["matchers"], sorted(bm.STRATEGIES)):
        runs[f"matcher_{strategy}"] = run_stage_benchmark(config, match_strategy=strategy)
    for config in configs["schedulers"]:
        runs[f"scheduler_{config.strategy.value}"] = run_stage_benchmark(config)
    for config in configs["sensitivity"]:
        runs[f"depth_{config.ranking_depth}"] = run_stage_benchmark(config)

    mutations = run_die05b_mutations()
    crowding = crowding_report(
        runs[ExperimentMode.D0_GENERATION_ONLY.value],
        runs[ExperimentMode.D2_COMBINED.value],
    )
    all_budgets_complete = all(run["budget_complete"] for run in runs.values())
    no_extra_requests = all(run["no_hidden_extra_verification_requests"] for run in runs.values())
    return {
        "schema": ARTIFACT_SCHEMA,
        "policy_version": BENCHMARK_POLICY_VERSION,
        "result_kind": "synthetic",
        "empirical_status": "NOT_CLAIMED",
        "generation": frozen_generation_config(),
        "corpus": dc.corpus_summary(),
        "configs": {
            name: [config.as_dict() for config in group] for name, group in configs.items()
        },
        "runs": runs,
        "crowding": crowding,
        "mutations": mutations,
        "benchmark_pass": bool(all_budgets_complete and no_extra_requests and mutations["all_rejected"]),
        "all_budgets_complete": all_budgets_complete,
        "no_hidden_extra_verification_requests": no_extra_requests,
        "live_network": False,
        "provider_activation": False,
        "neon": False,
        "production_change": False,
        "rank_49_tuning": False,
        "classification": "NO_THREAT_VERDICT",
    }


def _module_sha256(module: Any) -> str:
    """Hash source with CRLF normalized to LF (checkout line endings are not code)."""
    source = Path(inspect.getsourcefile(module) or "")
    if not source.is_file():
        return ""
    data = source.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def _normalize_volatile_metrics(value: Any) -> Any:
    """Keep cross-platform artifacts deterministic.

    Wall-clock values are measured locally for the performance report but are
    not stable across CI platforms, so the committed comparison artifact
    records their presence with a normalized token instead of raw numbers.
    """
    if isinstance(value, dict):
        return {
            key: (
                "normalized:platform-dependent"
                if key in {"runtime_seconds", "cpu_seconds", "wall_seconds"}
                else _normalize_volatile_metrics(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_normalize_volatile_metrics(item) for item in value]
    return value


def build_die05b_artifact() -> dict[str, Any]:
    benchmark = run_die05b_benchmark()
    generated_sha = hashlib.sha256(
        "\n".join(sorted(generated_entities())).encode("utf-8")
    ).hexdigest()
    return {
        "schema": ARTIFACT_SCHEMA,
        "policy_version": BENCHMARK_POLICY_VERSION,
        "result_kind": "synthetic",
        "empirical_status": "NOT_CLAIMED",
        "versions": {
            "benchmark_policy_version": BENCHMARK_POLICY_VERSION,
            "corpus_policy_version": dc.POLICY_VERSION,
            "budget_policy_version": b.POLICY_VERSION,
            "metric_version": m.POLICY_VERSION,
            "runner_policy_version": POLICY_VERSION,
            "replay_policy_version": r.POLICY_VERSION,
            "identity_version": r.IDENTITY_VERSION,
            "evidence_schema_version": r.EVIDENCE_VERSION,
            "brand_matching_source_sha256": _module_sha256(bm),
            "brand_matching_algorithm_fingerprint": str(
                getattr(bm, "_algorithm_fingerprint", lambda: "")()
            ),
        },
        "budgets": {
            "experimental": BENCHMARK_BUDGETS.as_dict(),
            "production_generation_cap": PRODUCTION_GENERATION_CAP,
            "production_verification_cap": PRODUCTION_VERIFICATION_CAP,
            "production_candidate_retention_cap": PRODUCTION_CANDIDATE_RETENTION_CAP,
            "fixed_verification_slots": PRODUCTION_VERIFICATION_CAP,
            "sensitivity_ranking_depths": list(SENSITIVITY_K),
            "sensitivity_depths_are_verification_authorization": False,
        },
        "generation": dict(benchmark["generation"], generated_sha256=generated_sha),
        "corpus": benchmark["corpus"],
        "configs": benchmark["configs"],
        "results": _normalize_volatile_metrics(benchmark["runs"]),
        "crowding": benchmark["crowding"],
        "mutation_tests": benchmark["mutations"],
        "benchmark_pass": benchmark["benchmark_pass"],
        "all_budgets_complete": benchmark["all_budgets_complete"],
        "no_hidden_extra_verification_requests": benchmark["no_hidden_extra_verification_requests"],
        "all_mutations_rejected": benchmark["mutations"]["all_rejected"],
        "live_network": False,
        "provider_activation": False,
        "neon": False,
        "production_change": False,
        "rank_49_tuning": False,
        "deterministic_except_module_sha": True,
        "runtime_values_normalized_for_cross_platform_comparison": True,
        "limitations": [
            "Fully synthetic offline corpus on reserved suffixes; no licensed source, provider, "
            "live network, DNS resolution, Neon or production change is involved.",
            "Empirical incremental coverage is NOT CLAIMED: all ratios have explicit "
            "synthetic denominators and freeze SHA-256 values.",
            "D0 calls the real frozen core.permutations.generate; DIE-05A's four-name "
            "fixture remains a regression only and is never used as the benchmark D0.",
            "Sensitivity depths 20/50/100/250 are offline ranking depths; verification "
            "authorization remains a fixed 8 slots in every run. Rank 49 is never tuned.",
            "M1-M4 are transparent experimental matchers; relevance is not ownership, "
            "maliciousness or an AI verdict, and authorized assets are excluded.",
            "Shared-upstream duplicates, future observations, negative outcomes, ground-truth "
            "seeds and unlabelled entities are rejected before counting.",
        ],
    }


def write_die05b_artifact(path: str | Path = ARTIFACT_PATH) -> dict[str, Any]:
    artifact = build_die05b_artifact()
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(artifact, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return artifact


__all__ = [
    "POLICY_VERSION", "ExperimentMode", "SchedulerStrategy", "StrategyConfig",
    "equal_budget_configs", "sensitivity_configs", "RunnerCandidate",
    "observation_eligible", "rank_candidates", "ExperimentResult", "run_experiment",
    "BENCHMARK_POLICY_VERSION", "ARTIFACT_SCHEMA", "ARTIFACT_PATH", "BENCHMARK_BUDGETS",
    "STAGE_NAMES", "frozen_generation_config", "generated_population",
    "generated_entities", "observed_rows", "observation_gate", "pool_for_mode",
    "match_details", "run_stage_benchmark", "crowding_report", "precision_at_depth",
    "validate_die05b_claim", "baseline_claim", "run_die05b_mutations",
    "benchmark_configs", "run_die05b_benchmark", "build_die05b_artifact",
    "write_die05b_artifact",
]
