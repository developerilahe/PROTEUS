"""Reusable, explicit-denominator metric engine (DIE-02)."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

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
