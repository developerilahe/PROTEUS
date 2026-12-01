"""Metric primitives for CP9.2A.

All functions return explicit None for undefined denominators. Confidence is
never converted into a probability of maliciousness.
"""
from __future__ import annotations

import math
from typing import Iterable


def safe_ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float] | None:
    """95% Wilson score interval; None when the denominator is zero."""
    if total <= 0:
        return None
    phat = successes / total
    denom = 1 + z * z / total
    centre = (phat + z * z / (2 * total)) / denom
    half = (z * math.sqrt(phat * (1 - phat) / total + z * z / (4 * total * total))) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def confusion(pairs: Iterable[tuple[bool, bool]]) -> dict:
    """Pairs are (actual_positive, predicted_positive)."""
    tp = fp = tn = fn = 0
    for actual, predicted in pairs:
        if actual and predicted:
            tp += 1
        elif actual and not predicted:
            fn += 1
        elif predicted:
            fp += 1
        else:
            tn += 1
    total = tp + fp + tn + fn
    precision = safe_ratio(tp, tp + fp)
    recall = safe_ratio(tp, tp + fn)
    fpr = safe_ratio(fp, fp + tn)
    fnr = safe_ratio(fn, fn + tp)
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "n": total,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "f1": f1,
        "precision_ci95": wilson_interval(tp, tp + fp),
        "recall_ci95": wilson_interval(tp, tp + fn),
        "false_positive_rate_ci95": wilson_interval(fp, fp + tn),
        "abstention_rate": None,
    }


def with_abstention(metrics: dict, abstentions: int) -> dict:
    result = dict(metrics)
    result["abstentions"] = abstentions
    result["abstention_rate"] = safe_ratio(abstentions, metrics["n"])
    return result


def recall_at(ranks: list[int | None], k: int) -> dict:
    """ranks are 0-based generator ranks or None when not generated."""
    matched = [rank for rank in ranks if rank is not None]
    hits = sum(1 for rank in matched if rank < k)
    mrr = None
    if matched:
        mrr = sum(1.0 / (rank + 1) for rank in matched) / len(matched)
    return {
        "k": k,
        "hits": hits,
        "eligible": len(ranks),
        "generated": len(matched),
        "recall": safe_ratio(hits, len(ranks)),
        "generation_coverage": safe_ratio(len(matched), len(ranks)),
        "mean_reciprocal_rank": mrr,
        "recall_ci95": wilson_interval(hits, len(ranks)),
    }


def distribution(values: Iterable[str]) -> dict[str, int]:
    result: dict[str, int] = {}
    for value in values:
        result[value] = result.get(value, 0) + 1
    return dict(sorted(result.items()))
