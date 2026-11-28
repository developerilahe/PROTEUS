"""DIE-05A metrics with explicit numerators, denominators and policies.

All numbers here are experimental and synthetic unless an outer artifact says
otherwise. Unlabelled entities are excluded from relevance FP/TN counts and are
always reported separately.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Mapping, Sequence

POLICY_VERSION = "die05a-metrics-v1"

LABEL_RELEVANT = "RELEVANT"
LABEL_NOT_RELEVANT = "NOT_RELEVANT"
DECISION_ASSOCIATED = "ASSOCIATED"
DECISION_NOT_ASSOCIATED = "NOT_ASSOCIATED"
DECISION_ABSTAINED = "ABSTAINED"

DEFAULT_K_VALUES = (8, 20, 50, 100, 250)


@dataclass(frozen=True, slots=True)
class Metric:
    name: str
    value: float | None
    numerator: int | float | None
    denominator: int | None
    unit: str
    denominator_policy: str
    undefined_reason: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value,
            "numerator": self.numerator,
            "denominator": self.denominator,
            "unit": self.unit,
            "denominator_policy": self.denominator_policy,
            "undefined_reason": self.undefined_reason,
            "extra": dict(self.extra),
            "metric_version": POLICY_VERSION,
        }


def ratio_metric(
    name: str,
    numerator: int | float,
    denominator: int,
    *,
    unit: str,
    denominator_policy: str,
    extra: Mapping[str, Any] | None = None,
) -> Metric:
    if denominator == 0:
        return Metric(
            name, None, numerator, 0, unit, denominator_policy,
            "zero_denominator", dict(extra or {}),
        )
    return Metric(
        name, numerator / denominator, numerator, denominator,
        unit, denominator_policy, "", dict(extra or {}),
    )


def count_metric(name: str, count: int, *, unit: str) -> Metric:
    return Metric(
        name, float(count), count, None, unit,
        "count; no ratio denominator", "", {},
    )


@dataclass(frozen=True, slots=True)
class CoverageInput:
    """Entity sets and optional labels for a controlled discovery case."""

    name: str
    generated: frozenset[str] = frozenset()
    observed: frozenset[str] = frozenset()
    combined: frozenset[str] | None = None
    reference: frozenset[str] = frozenset()
    # brand_id -> entity -> RELEVANT | NOT_RELEVANT (all else is unlabelled)
    labels: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    # brand_id -> entity -> ASSOCIATED | NOT_ASSOCIATED | ABSTAINED
    decisions: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    # brand_id -> ordered retrieved entities
    ranked: Mapping[str, Sequence[str]] = field(default_factory=dict)
    k_values: tuple[int, ...] = DEFAULT_K_VALUES

    @property
    def combined_entities(self) -> frozenset[str]:
        return self.generated | self.observed if self.combined is None else self.combined


def generated_coverage(case: CoverageInput) -> Metric:
    hits = len(case.generated & case.reference)
    return ratio_metric(
        "generated_coverage", hits, len(case.reference),
        unit="labelled-reference-entity",
        denominator_policy="all labelled reference entities",
    )


def observation_coverage(case: CoverageInput) -> Metric:
    hits = len(case.observed & case.reference)
    return ratio_metric(
        "observation_coverage", hits, len(case.reference),
        unit="labelled-reference-entity",
        denominator_policy="all labelled reference entities",
    )


def combined_coverage(case: CoverageInput) -> Metric:
    hits = len(case.combined_entities & case.reference)
    return ratio_metric(
        "combined_coverage", hits, len(case.reference),
        unit="labelled-reference-entity",
        denominator_policy="all labelled reference entities",
    )


def incremental_observation_contribution(case: CoverageInput) -> dict[str, Any]:
    incremental = case.observed - case.generated
    reference_hits = len(incremental & case.reference)
    return {
        "incremental_unique_entities": ratio_metric(
            "incremental_unique_entities", len(incremental), len(case.observed),
            unit="observed-entity",
            denominator_policy="all distinct observation entities",
        ).as_dict(),
        "incremental_reference_coverage": ratio_metric(
            "incremental_reference_coverage", reference_hits, len(case.reference),
            unit="labelled-reference-entity",
            denominator_policy=(
                "all labelled reference entities; numerator is observed-and-not-generated"
            ),
        ).as_dict(),
        "incremental_entity_names": sorted(incremental),
        "overlap_entity_names": sorted(case.generated & case.observed),
    }


def source_overlap(case: CoverageInput) -> Metric:
    union = case.generated | case.observed
    return ratio_metric(
        "source_overlap", len(case.generated & case.observed), len(union),
        unit="entity",
        denominator_policy="union of distinct generated and observed entities (Jaccard)",
    )


def coverage_report(case: CoverageInput) -> dict[str, Any]:
    return {
        "case": case.name,
        "counts": {
            "generated": len(case.generated),
            "observed": len(case.observed),
            "combined": len(case.combined_entities),
            "reference": len(case.reference),
        },
        "generated_coverage": generated_coverage(case).as_dict(),
        "observation_coverage": observation_coverage(case).as_dict(),
        "combined_coverage": combined_coverage(case).as_dict(),
        "source_overlap": source_overlap(case).as_dict(),
        "incremental_observation": incremental_observation_contribution(case),
    }


def _brand_confusion(
    labels: Mapping[str, str], decisions: Mapping[str, str], brand_id: str
) -> dict[str, Any]:
    tp = fp = tn = fn = abstained = unlabelled = 0
    for entity, decision in sorted(decisions.items()):
        if decision == DECISION_ABSTAINED:
            abstained += 1
            continue
        label = labels.get(entity)
        if label not in {LABEL_RELEVANT, LABEL_NOT_RELEVANT}:
            # Unlabelled entities are never FP or TN.
            unlabelled += 1
            continue
        if decision == DECISION_ASSOCIATED:
            if label == LABEL_RELEVANT:
                tp += 1
            else:
                fp += 1
        elif decision == DECISION_NOT_ASSOCIATED:
            if label == LABEL_NOT_RELEVANT:
                tn += 1
            else:
                fn += 1
    # Labelled entities with no decision are not classified and never FP/TN.
    labelled_without_decision = sum(
        1 for entity, label in labels.items()
        if label in {LABEL_RELEVANT, LABEL_NOT_RELEVANT} and entity not in decisions
    )
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "abstained": abstained, "unlabelled_excluded": unlabelled,
        "labelled_without_decision_excluded": labelled_without_decision,
        "brand_id": brand_id,
    }


def brand_relevance_report(case: CoverageInput) -> dict[str, Any]:
    brands: dict[str, Any] = {}
    for brand_id in sorted(set(case.labels) | set(case.decisions) | set(case.ranked)):
        labels = case.labels.get(brand_id, {})
        decisions = case.decisions.get(brand_id, {})
        ranked = list(case.ranked.get(brand_id, ()))
        confusion = _brand_confusion(labels, decisions, brand_id)
        relevant = {
            entity for entity, label in labels.items() if label == LABEL_RELEVANT
        }
        all_considered = set(labels) | set(decisions) | set(ranked)
        per_k: dict[str, Any] = {}
        for k in case.k_values:
            hits = len(set(ranked[:k]) & relevant)
            per_k[f"precision@{k}"] = ratio_metric(
                f"precision@{k}", hits, k,
                unit="retrieved-entity",
                denominator_policy="requested K; unreturned slots are non-relevant",
                extra={"returned": min(len(ranked), k), "k": k},
            ).as_dict()
            per_k[f"recall@{k}"] = ratio_metric(
                f"recall@{k}", hits, len(relevant),
                unit="labelled-relevant-entity",
                denominator_policy="all labelled relevant entities for this brand",
                extra={"k": k},
            ).as_dict()
        brands[brand_id] = {
            "confusion": confusion,
            "precision": ratio_metric(
                "precision", confusion["tp"], confusion["tp"] + confusion["fp"],
                unit="labelled-decision",
                denominator_policy="labelled associated decisions only (tp + fp)",
                extra={"unlabelled_never_fp_or_tn": True},
            ).as_dict(),
            "recall": ratio_metric(
                "recall", confusion["tp"], confusion["tp"] + confusion["fn"],
                unit="labelled-relevant-entity",
                denominator_policy="labelled relevant decisions (tp + fn)",
                extra={"unlabelled_never_fp_or_tn": True},
            ).as_dict(),
            "abstention": ratio_metric(
                "abstention", confusion["abstained"], len(all_considered),
                unit="considered-entity",
                denominator_policy="all entities considered for this brand",
            ).as_dict(),
            "at_k": per_k,
        }
    return {"metric_version": POLICY_VERSION, "brands": brands}


@dataclass(frozen=True, slots=True)
class WorkloadInput:
    records: int = 0
    unique_entities: int = 0
    candidates_per_brand: Mapping[str, int] = field(default_factory=dict)
    d0_unique_entities: int = 0
    verification_selections: int = 0
    verification_cap: int = 8
    runtime_seconds: float = 0.0
    peak_memory_bytes: int = 0
    input_bytes: int = 0
    output_bytes: int = 0
    parse_failures: int = 0
    duplicate_records: int = 0


def workload_metrics(workload: WorkloadInput) -> dict[str, Any]:
    increase = workload.unique_entities - workload.d0_unique_entities
    d2_per_brand = sum(workload.candidates_per_brand.values())
    d0_per_brand = sum(workload.candidates_per_brand.values()) - increase
    return {
        "metric_version": POLICY_VERSION,
        "counts": {
            "records": workload.records,
            "unique_entities": workload.unique_entities,
            "verification_selections": workload.verification_selections,
            "verification_cap": workload.verification_cap,
            "runtime_seconds": workload.runtime_seconds,
            "peak_memory_bytes": workload.peak_memory_bytes,
            "input_bytes": workload.input_bytes,
            "output_bytes": workload.output_bytes,
        },
        "candidates_per_brand": dict(sorted(workload.candidates_per_brand.items())),
        "candidate_increase_over_d0": ratio_metric(
            "candidate_increase_over_d0", increase, workload.d0_unique_entities,
            unit="candidate-entity",
            denominator_policy="distinct D0 (generation-only) entities",
            extra={"d0": workload.d0_unique_entities, "d2": workload.unique_entities},
        ).as_dict(),
        "candidate_increase_per_brand": ratio_metric(
            "candidate_increase_per_brand", d2_per_brand - d0_per_brand, d0_per_brand,
            unit="candidate-entity",
            denominator_policy="sum of per-brand D0 candidates",
        ).as_dict(),
        "verification_selection_rate": ratio_metric(
            "verification_selection_rate", workload.verification_selections,
            workload.verification_cap,
            unit="verification-request",
            denominator_policy="production request cap 8; never increased",
        ).as_dict(),
        "parse_failure_pct": ratio_metric(
            "parse_failure_pct", 100 * workload.parse_failures, workload.records,
            unit="percent",
            denominator_policy="all input records",
        ).as_dict(),
        "duplicate_pct": ratio_metric(
            "duplicate_pct", 100 * workload.duplicate_records, workload.records,
            unit="percent",
            denominator_policy="all input records",
        ).as_dict(),
    }


@dataclass(frozen=True, slots=True)
class TemporalObservation:
    entity: str
    observed_at: str | None = None
    collected_at: str | None = None
    available_at: str | None = None
    snapshot_cutoff: str | None = None


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=None)


parse_timestamp = _parse_ts  # public alias for the experimental scheduler


def temporal_metrics(observations: Iterable[TemporalObservation]) -> dict[str, Any]:
    items = list(observations)
    total = len(items)
    timestamped = 0
    paired = 0
    unparseable = 0
    future_dated = 0
    historical = 0
    current = 0
    for item in items:
        observed = _parse_ts(item.observed_at)
        cutoff = _parse_ts(item.snapshot_cutoff)
        if item.observed_at and observed is None:
            unparseable += 1
        if observed is not None:
            timestamped += 1
        if observed is not None and cutoff is not None and observed > cutoff:
            future_dated += 1
        collected = _parse_ts(item.collected_at)
        if observed is not None and collected is not None:
            paired += 1
            if observed < collected:
                historical += 1
            else:
                current += 1
    return {
        "metric_version": POLICY_VERSION,
        "observations_total": total,
        "timestamped": ratio_metric(
            "timestamped_observations", timestamped, total,
            unit="observation", denominator_policy="all observations in workload",
        ).as_dict(),
        "future_dated": ratio_metric(
            "future_dated_observations", future_dated, total,
            unit="observation",
            denominator_policy="all observations; future means observed_at > snapshot cutoff",
            extra={"rejection_required": True},
        ).as_dict(),
        "historical_share": ratio_metric(
            "historical_share", historical, paired,
            unit="timestamped-observation",
            denominator_policy="observations with both observed_at and collected_at",
        ).as_dict(),
        "current_share": ratio_metric(
            "current_share", current, paired,
            unit="timestamped-observation",
            denominator_policy="observations with both observed_at and collected_at",
        ).as_dict(),
        "paired_timestamps": paired,
        "unparseable_timestamps": unparseable,
        "reported_only_when_timestamps_exist": bool(total and timestamped),
    }


__all__ = [
    "POLICY_VERSION", "LABEL_RELEVANT", "LABEL_NOT_RELEVANT",
    "DECISION_ASSOCIATED", "DECISION_NOT_ASSOCIATED", "DECISION_ABSTAINED",
    "DEFAULT_K_VALUES", "Metric", "ratio_metric", "count_metric",
    "CoverageInput", "generated_coverage", "observation_coverage",
    "combined_coverage", "incremental_observation_contribution",
    "source_overlap", "coverage_report", "brand_relevance_report",
    "WorkloadInput", "workload_metrics", "TemporalObservation",
    "temporal_metrics",
]
