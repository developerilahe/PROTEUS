"""Reusable, explicit-denominator metric engine (DIE-02)."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from .contracts import EvaluationRecord


@dataclass(frozen=True)
class MetricResult:
    name: str
    value: float | None
    numerator: int | None
    denominator: int | None
    undefined_reason: str = ""

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "value": self.value,
            "numerator": self.numerator,
            "denominator": self.denominator,
            "undefined_reason": self.undefined_reason,
        }


def _ratio(name: str, numerator: int, denominator: int) -> MetricResult:
    if denominator == 0:
        return MetricResult(name, None, numerator, 0, "zero_denominator")
    return MetricResult(name, numerator / denominator, numerator, denominator)


def counts(
    records: Iterable[EvaluationRecord],
    decision_field: str,
    positive_values: frozenset[str],
    negative_values: frozenset[str],
    abstain_values: frozenset[str] = frozenset({"UNKNOWN", "ABSTAINED"}),
) -> dict[str, int]:
    tp = fp = tn = fn = abstained = 0
    for record in records:
        decision = getattr(record, decision_field)
        if decision in abstain_values:
            abstained += 1
        elif decision in positive_values:
            if record.is_positive:
                tp += 1
            else:
                fp += 1
        elif decision in negative_values:
            if record.is_benign:
                tn += 1
            else:
                fn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "abstained": abstained}


def precision(tp: int, fp: int) -> MetricResult:
    return _ratio("precision", tp, tp + fp)


def recall(tp: int, fn: int) -> MetricResult:
    return _ratio("recall", tp, tp + fn)


def f1(prec: MetricResult, rec: MetricResult) -> MetricResult:
    if prec.value is None or rec.value is None:
        return MetricResult("f1", None, 0, 0, "undefined_component")
    denom = prec.value + rec.value
    if denom == 0:
        return MetricResult("f1", None, 0, 0, "zero_denominator")
    value = 2 * prec.value * rec.value / denom
    return MetricResult("f1", value, 2, 1)  # numerator/denominator are formula terms


def specificity(tn: int, fp: int) -> MetricResult:
    return _ratio("specificity", tn, tn + fp)


def false_positive_rate(tn: int, fp: int) -> MetricResult:
    return _ratio("false_positive_rate", fp, fp + tn)


def false_negative_rate(tp: int, fn: int) -> MetricResult:
    return _ratio("false_negative_rate", fn, fn + tp)


def abstention_rate(abstained: int, total: int) -> MetricResult:
    return _ratio("abstention_rate", abstained, total)


def recall_at_k(
    ranked_ids: Sequence[str], positive_ids: frozenset[str] | set[str], k: int
) -> MetricResult:
    """Recall@K = positives in top K / all positives (not /K)."""
    hits = len(set(ranked_ids[:k]) & set(positive_ids))
    return _ratio(f"recall@{k}", hits, len(positive_ids))


def precision_at_k(ranked_ids: Sequence[str], positive_ids: set[str], k: int) -> MetricResult:
    """Precision@K = positives in top K / K. Undefined if k <= 0."""
    if k <= 0:
        return MetricResult(f"precision@{k}", None, 0, 0, "zero_denominator")
    hits = len(set(ranked_ids[:k]) & positive_ids)
    return _ratio(f"precision@{k}", hits, k)


def mean_reciprocal_rank(ranked_ids: Sequence[str], positive_ids: set[str]) -> MetricResult:
    ranks = [i + 1 for i, item in enumerate(ranked_ids) if item in positive_ids]
    if not ranks:
        return MetricResult("mrr", None, 0, 0, "no_relevant_results")
    return MetricResult("mrr", sum(1 / rank for rank in ranks), len(ranks), len(ranked_ids))


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float | None, float | None]:
    """95% Wilson interval for a binomial proportion; undefined when total=0."""
    if total == 0:
        return (None, None)
    p = successes / total
    z2 = z * z
    denom = 1 + z2 / total
    centre = (p + z2 / (2 * total)) / denom
    margin = z * math.sqrt((p * (1 - p) + z2 / (4 * total)) / total) / denom
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def macro_average(values: Sequence[float | None]) -> MetricResult:
    present = [value for value in values if value is not None]
    if not present:
        return MetricResult("macro_average", None, 0, 0, "no_defined_groups")
    return MetricResult("macro_average", sum(present) / len(present), len(present), len(values))


def micro_average(numerators: Sequence[int], denominators: Sequence[int]) -> MetricResult:
    num = sum(numerators)
    den = sum(denominators)
    return _ratio("micro_average", num, den)


def grouped_bootstrap(
    groups: Mapping[str, tuple[int, int]], *, samples: int = 1000, seed: int = 20261128
) -> tuple[float | None, float | None]:
    """Cluster bootstrap CI over (successes, total) per independent group."""
    import random

    names = list(groups)
    if not names or samples <= 0:
        return (None, None)
    rng = random.Random(seed)
    totals = []
    for _ in range(samples):
        drawn = [names[rng.randrange(len(names))] for _ in names]
        s = sum(groups[name][0] for name in drawn)
        n = sum(groups[name][1] for name in drawn)
        totals.append(s / n if n else 0.0)
    totals.sort()
    lower = totals[int(0.025 * len(totals))]
    upper = totals[min(len(totals) - 1, int(0.975 * len(totals)))]
    return (lower, upper)


def brier_score(probabilities: Sequence[float], outcomes: Sequence[int]) -> MetricResult:
    if len(probabilities) != len(outcomes) or not outcomes:
        return MetricResult("brier_score", None, 0, 0, "empty_or_mismatched")
    value = sum((p - y) ** 2 for p, y in zip(probabilities, outcomes)) / len(outcomes)
    return MetricResult("brier_score", value, len(outcomes), len(outcomes))


def expected_calibration_error(
    probabilities: Sequence[float], outcomes: Sequence[int], bins: int = 10
) -> MetricResult:
    if len(probabilities) != len(outcomes) or not outcomes or bins <= 0:
        return MetricResult("ece", None, 0, 0, "empty_or_mismatched")
    total = len(outcomes)
    ece = 0.0
    for index in range(bins):
        lo, hi = index / bins, (index + 1) / bins
        members = [
            (p, y) for p, y in zip(probabilities, outcomes) if lo <= p < hi or (index == bins - 1 and p == 1.0)
        ]
        if not members:
            continue
        avg_p = sum(p for p, _ in members) / len(members)
        avg_y = sum(y for _, y in members) / len(members)
        ece += len(members) / total * abs(avg_p - avg_y)
    return MetricResult("ece", ece, total, total)


# ---------------------------------------------------------------------------
# DIE-03 versioned v2 metrics. Everything above is the frozen DIE-02 v1 engine
# and is deliberately untouched. v2 adds explicit units, denominator policies
# and aggregation levels rather than silently reinterpreting v1 numbers.
# ---------------------------------------------------------------------------

METRIC_VERSION_V2 = "die03-metrics-v2"


@dataclass(frozen=True)
class RankedQuery:
    """One eligible brand/positive query and its ordered retrieved entities."""

    query_id: str
    ranked_ids: tuple[str, ...]
    relevant_ids: frozenset[str]


@dataclass(frozen=True)
class MetricResultV2:
    """Versioned metric result with an explicit, auditable denominator policy."""

    name: str
    value: float | None
    numerator: float | None
    denominator: int | None
    unit: str
    denominator_policy: str
    aggregation: str
    undefined_reason: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    metric_version: str = METRIC_VERSION_V2

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "metric_version": self.metric_version,
            "value": self.value,
            "numerator": self.numerator,
            "denominator": self.denominator,
            "unit": self.unit,
            "denominator_policy": self.denominator_policy,
            "aggregation": self.aggregation,
            "undefined_reason": self.undefined_reason,
            "extra": dict(self.extra),
        }


def mrr_v1_legacy(ranked_ids: Sequence[str], positive_ids: set[str]) -> MetricResult:
    """Historical DIE-02 MRR: sum of reciprocal ranks of retrieved hits only.

    Kept solely to reproduce the recorded 0.0204 value (a single hit at rank
    49). A query with no retrieved hit was undefined under v1, and only hits
    contributed. This is not an effectiveness metric.
    """
    result = mean_reciprocal_rank(ranked_ids, positive_ids)
    return MetricResult(
        "mrr_v1_legacy",
        result.value,
        result.numerator,
        result.denominator,
        result.undefined_reason,
    )


def mrr_v2_query_level(queries: Sequence[RankedQuery]) -> MetricResultV2:
    """Query-level MRR over ALL eligible queries.

    The unit is an eligible brand/positive query. Only the first relevant
    result of a query contributes 1/rank; a query with no retrieved relevant
    entity contributes 0 (it is not dropped and is not undefined). The macro
    denominator is the number of eligible queries. An empty eligible set is
    undefined.
    """
    if not queries:
        return MetricResultV2(
            "mrr_v2_query_level", None, 0.0, 0, "query",
            "all eligible queries; a zero-hit query contributes 0",
            "macro", "no_eligible_queries",
        )
    total = 0.0
    per_query: list[dict[str, Any]] = []
    for query in queries:
        ranks = [
            index + 1
            for index, item in enumerate(query.ranked_ids)
            if item in query.relevant_ids
        ]
        first = min(ranks) if ranks else None
        contribution = 1.0 / first if first is not None else 0.0
        total += contribution
        per_query.append(
            {
                "query_id": query.query_id,
                "first_relevant_rank": first,
                "reciprocal_contribution": contribution,
            }
        )
    return MetricResultV2(
        "mrr_v2_query_level",
        total / len(queries),
        total,
        len(queries),
        "query",
        "all eligible brand/positive queries (zero-hit queries included as 0)",
        "macro",
        "",
        {"per_query": per_query},
    )


def hit_rank_stats(queries: Sequence[RankedQuery]) -> dict[str, Any]:
    """Per-positive first-retrieval rank statistics, reported separately from MRR."""
    per_positive: list[dict[str, Any]] = []
    first_ranks: list[int] = []
    for query in queries:
        for positive in sorted(query.relevant_ids):
            positions = [
                index + 1
                for index, item in enumerate(query.ranked_ids)
                if item == positive
            ]
            first = min(positions) if positions else None
            if first is not None:
                first_ranks.append(first)
            per_positive.append(
                {
                    "query_id": query.query_id,
                    "positive_id": positive,
                    "first_rank": first,
                    "retrieved": first is not None,
                }
            )
    return {
        "name": "hit_rank_stats",
        "metric_version": METRIC_VERSION_V2,
        "unit": "positive-retrieval",
        "retrieved_positives": len(first_ranks),
        "unretrieved_positives": len(per_positive) - len(first_ranks),
        "total_positives": len(per_positive),
        "min_rank": min(first_ranks) if first_ranks else None,
        "max_rank": max(first_ranks) if first_ranks else None,
        "mean_rank": sum(first_ranks) / len(first_ranks) if first_ranks else None,
        "per_positive": per_positive,
        "undefined_reason": "" if first_ranks else "no_retrieved_positives",
    }


def counts_v2(
    records: Iterable[EvaluationRecord],
    decision_field: str,
    positive_values: frozenset[str],
    negative_values: frozenset[str],
    abstain_values: frozenset[str] = frozenset({"UNKNOWN", "ABSTAINED"}),
) -> dict[str, int]:
    """Confusion counts where unlabelled candidates are never FP or TN."""
    tp = fp = tn = fn = abstained = unlabelled = 0
    for record in records:
        decision = getattr(record, decision_field)
        if decision in abstain_values:
            abstained += 1
        elif not (record.is_positive or record.is_benign):
            unlabelled += 1
        elif decision in positive_values:
            if record.is_positive:
                tp += 1
            else:
                fp += 1
        elif decision in negative_values:
            if record.is_benign:
                tn += 1
            else:
                fn += 1
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "abstained": abstained, "unlabelled_decided": unlabelled,
    }


def recall_classified_v2(tp: int, fn: int) -> MetricResultV2:
    """Recall over classified positives only (abstained/unclassified excluded)."""
    denominator = tp + fn
    return MetricResultV2(
        "recall_classified_v2",
        None if denominator == 0 else tp / denominator,
        tp,
        denominator,
        "classified-positive",
        "positives that reached a classification decision (tp + fn)",
        "classified-only",
        "zero_denominator" if denominator == 0 else "",
        {"excludes": "abstained, unclassified and end-to-end losses"},
    )


def recall_end_to_end_v2(tp: int, all_eligible_positives: int) -> MetricResultV2:
    """Recall across every eligible positive, including those never classified."""
    return MetricResultV2(
        "recall_end_to_end_v2",
        None if all_eligible_positives == 0 else tp / all_eligible_positives,
        tp,
        all_eligible_positives,
        "eligible-positive",
        "all eligible positives, including abstained/unclassified/lost positives",
        "end-to-end",
        "zero_denominator" if all_eligible_positives == 0 else "",
        {"classified_only_numerator": tp},
    )


def precision_labelled_v2(tp: int, fp: int, unlabelled_decided: int = 0) -> MetricResultV2:
    """Precision with unlabelled candidates excluded from FP and TN."""
    denominator = tp + fp
    return MetricResultV2(
        "precision_labelled_v2",
        None if denominator == 0 else tp / denominator,
        tp,
        denominator,
        "labelled-decision",
        "labelled positive decisions only (tp + fp); unlabelled candidates excluded",
        "classified-only",
        "zero_denominator" if denominator == 0 else "",
        {"unlabelled_excluded": unlabelled_decided,
         "note": "unlabelled candidates are never counted as FP or TN"},
    )


def precision_at_k_v2(
    ranked_ids: Sequence[str],
    positive_ids: set[str],
    k: int,
    *,
    denominator_policy: str,
) -> MetricResultV2:
    """Precision@K with a mandatory, declared denominator policy.

    ``denominator_policy`` must be ``"requested_k"`` (unreturned slots count as
    non-relevant) or ``"returned"`` (denominator is the number actually
    returned, capped at K). Fewer-than-K results are reported explicitly.
    """
    if k <= 0:
        return MetricResultV2(
            f"precision@{k}", None, 0.0, 0, "retrieved-entity",
            "policy must be requested_k or returned", "micro",
            "zero_denominator", {"k": k, "denominator_policy": denominator_policy},
        )
    if denominator_policy not in {"requested_k", "returned"}:
        return MetricResultV2(
            f"precision@{k}", None, 0.0, 0, "retrieved-entity",
            "policy must be requested_k or returned", "micro",
            "unknown_denominator_policy",
            {"k": k, "denominator_policy": denominator_policy},
        )
    returned = len(ranked_ids)
    denominator = k if denominator_policy == "requested_k" else min(k, returned)
    hits = len(set(ranked_ids[:k]) & set(positive_ids))
    policy_text = (
        "requested K; unreturned slots are treated as non-relevant"
        if denominator_policy == "requested_k"
        else "number actually returned, capped at K; shortfall is not penalised"
    )
    return MetricResultV2(
        f"precision@{k}",
        None if denominator == 0 else hits / denominator,
        hits,
        denominator,
        "retrieved-entity",
        policy_text,
        "micro",
        "zero_denominator" if denominator == 0 else "",
        {
            "k": k,
            "denominator_policy": denominator_policy,
            "returned_count": returned,
            "shortfall": max(0, k - returned),
        },
    )


def macro_average_v2(values: Sequence[float | None], *, unit: str = "group") -> MetricResultV2:
    present = [value for value in values if value is not None]
    return MetricResultV2(
        "macro_average_v2",
        None if not present else sum(present) / len(present),
        float(len(present)),
        len(values),
        unit,
        "unweighted mean of defined groups; undefined groups are reported, not imputed",
        "macro",
        "no_defined_groups" if not present else "",
    )


def micro_average_v2(
    numerators: Sequence[int], denominators: Sequence[int], *, unit: str = "observation"
) -> MetricResultV2:
    numerator = float(sum(numerators))
    denominator = sum(denominators)
    return MetricResultV2(
        "micro_average_v2",
        None if denominator == 0 else numerator / denominator,
        numerator,
        denominator,
        unit,
        "sum of numerators / sum of denominators (pooled)",
        "micro",
        "zero_denominator" if denominator == 0 else "",
    )


def wilson_interval_v2(successes: int, total: int, z: float = 1.96) -> dict[str, Any]:
    """Wilson interval, applicable only to a binary proportion 0 <= s <= n."""
    if total < 0 or successes < 0 or successes > total:
        return {
            "name": "wilson_interval_v2",
            "lower": None,
            "upper": None,
            "metric_version": METRIC_VERSION_V2,
            "applicability": "binary-proportion-only",
            "undefined_reason": "not_a_binary_proportion",
        }
    lower, upper = wilson_interval(successes, total, z=z)
    return {
        "name": "wilson_interval_v2",
        "lower": lower,
        "upper": upper,
        "successes": successes,
        "total": total,
        "metric_version": METRIC_VERSION_V2,
        "applicability": "binary-proportion-only",
        "undefined_reason": "" if total else "zero_denominator",
    }
