"""Metric accounting for PEEP-04R-B/C development evaluation."""
from __future__ import annotations

from typing import Iterable, Sequence

import numpy as np

PHISH = "PHISH"
ABSTAIN = "ABSTAIN"
BENIGN = "BENIGN"


def confusion(labels: Sequence[int], decisions: Sequence[str], scores: Sequence[float] | None = None) -> dict:
    if len(labels) != len(decisions):
        raise ValueError("labels and decisions must align")
    tp = fp = tn = fn = pos_abstain = neg_abstain = 0
    for label, decision in zip(labels, decisions, strict=True):
        if label == 1:
            if decision == PHISH:
                tp += 1
            else:
                fn += 1
                if decision == ABSTAIN:
                    pos_abstain += 1
        else:
            if decision == PHISH:
                fp += 1
            else:
                tn += 1
                if decision == ABSTAIN:
                    neg_abstain += 1
    total = len(labels)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    specificity = tn / (tn + fp) if tn + fp else 0.0
    decided_positives = tp + (fn - pos_abstain)
    recall_decided = tp / decided_positives if decided_positives else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    coverage = (total - pos_abstain - neg_abstain) / total if total else 0.0
    result = {
        "n": total,
        "positive": tp + fn,
        "negative": fp + tn,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "positive_abstentions": pos_abstain,
        "negative_abstentions": neg_abstain,
        "precision": precision,
        "recall_full": recall,
        "recall_decided": recall_decided,
        "f1": f1,
        "fpr": fpr,
        "specificity": specificity,
        "balanced_accuracy": (recall + specificity) / 2,
        "coverage": coverage,
    }
    if scores is not None and len(scores) == total and len(set(labels)) == 2:
        from sklearn.metrics import average_precision_score, roc_auc_score

        result["roc_auc"] = float(roc_auc_score(labels, scores))
        result["pr_auc"] = float(average_precision_score(labels, scores))
    return result


def decisions(scores: Iterable[float], *, high: float, low: float) -> list[str]:
    return [PHISH if score >= high else ABSTAIN if score >= low else BENIGN for score in scores]


def bootstrap_ci(
    labels: Sequence[int], decisions_seq: Sequence[str], *, iterations: int = 500,
    seed: int = 42,
) -> dict[str, list[float]]:
    rng = np.random.default_rng(seed)
    values = {name: [] for name in ("precision", "recall_full", "fpr", "f1")}
    count = len(labels)
    for _ in range(iterations):
        indices = rng.integers(0, count, count)
        sample_labels = [labels[index] for index in indices]
        sample_decisions = [decisions_seq[index] for index in indices]
        result = confusion(sample_labels, sample_decisions)
        for name in values:
            values[name].append(result[name])
    return {
        name: [float(np.percentile(items, 2.5)), float(np.percentile(items, 97.5))]
        for name, items in values.items()
    }


def alert_burden(precision: float, recall: float, fpr: float, prevalence: float, per: int = 10_000) -> dict:
    positives = per * prevalence
    negatives = per - positives
    true_positives = positives * recall
    false_positives = negatives * fpr
    alerts = true_positives + false_positives
    return {
        "prevalence": prevalence,
        "screened": per,
        "alerts": alerts,
        "true_positives": true_positives,
        "false_positives": false_positives,
        "alerts_per_10k": alerts,
        "precision_at_prevalence": true_positives / alerts if alerts else 0.0,
    }
