"""B3 - brand association against explicit independent labels.

Labels come only from ``EvaluationRecord.brand_association`` supplied by an
independent fixture. The current lexical matcher is never executed and its
output is never used as ground truth.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable, Mapping

from ..contracts import BRAND_ASSOCIATION, EvaluationRecord
from ..metrics import MetricResult, abstention_rate, f1, precision, recall, specificity
from ..scenarios import inputs_for, parse_timestamp

suite_id = "B3"

POSITIVE_DECISIONS = frozenset({"ASSOCIATED"})
NEGATIVE_DECISIONS = frozenset({"NOT_ASSOCIATED"})
ABSTAIN_DECISIONS = frozenset({"UNKNOWN", "AMBIGUOUS", "ABSTAINED"})
KNOWN_LABELS = frozenset({"ASSOCIATED", "NOT_ASSOCIATED"})
OBSERVABLE_STATES = frozenset(
    {"OBSERVED", "HISTORICAL_OBSERVATION", "EXPLICIT_NEGATIVE"}
)


def _infer_category(record: EvaluationRecord) -> str:
    inputs = inputs_for(record)
    if "alias_of" in inputs:
        return "aliases"
    if "xn--" in record.entity.lower() or inputs.get("unicode_confusable"):
        return "unicode_punycode"
    if inputs.get("channel") == "infra":
        return "shared_hosting"
    if inputs.get("channel") == "ct":
        return "third_party_providers"
    if "regional" in (record.brand_id or "").lower():
        return "regional_names"
    if record.brand_id == "shared-token-brand":
        return "multiple_similar_brands"
    return "other"


def label_eligibility(record: EvaluationRecord) -> tuple[bool, str]:
    """Return (eligible, reason); ineligible records never contribute to metrics."""
    if record.brand_association not in KNOWN_LABELS:
        return False, "label_unknown_or_ambiguous"
    if record.label_scope != "brand":
        return False, "label_scope_mismatch"
    if not record.label_source:
        return False, "label_source_missing"
    if record.observation_status not in OBSERVABLE_STATES:
        return False, "entity_not_observed"
    observed = parse_timestamp(record.observation_ts)
    label_observed = parse_timestamp(record.label_observation_ts)
    if observed is None:
        return False, "invalid_observation_timestamp"
    if label_observed is None:
        return False, "missing_label_timestamp"
    if label_observed < observed:
        return False, "label_precedes_observation"
    available = parse_timestamp(record.label_available_ts)
    if available is not None and available < label_observed:
        return False, "label_available_before_observation"
    return True, "OK"


def _count(decisions: Iterable[tuple[str, str]]) -> dict[str, int]:
    result = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "abstained": 0}
    for label, decision in decisions:
        if decision in ABSTAIN_DECISIONS:
            result["abstained"] += 1
        elif decision in POSITIVE_DECISIONS:
            result["tp" if label == "ASSOCIATED" else "fp"] += 1
        elif decision in NEGATIVE_DECISIONS:
            result["tn" if label == "NOT_ASSOCIATED" else "fn"] += 1
    return result


def run(records: list[EvaluationRecord], **kwargs: Any) -> dict[str, Any]:
    categories: Mapping[str, str] = kwargs.get("categories", {}) or {}
    eligible: list[tuple[EvaluationRecord, str]] = []
    excluded: dict[str, int] = defaultdict(int)
    for record in records:
        ok, reason = label_eligibility(record)
        if ok:
            eligible.append((record, _infer_category(record)))
        else:
            excluded[reason] += 1

    pairs = [(record.brand_association, record.association_decision) for record, _ in eligible]
    totals = _count(pairs)
    prec = precision(totals["tp"], totals["fp"])
    rec = recall(totals["tp"], totals["fn"])
    metrics = {
        "association_precision": prec.as_dict(),
        "association_recall": rec.as_dict(),
        "association_f1": f1(prec, rec).as_dict(),
        "association_specificity": specificity(totals["tn"], totals["fp"]).as_dict(),
        "abstention_rate": abstention_rate(totals["abstained"], len(eligible)).as_dict(),
        "label_coverage": MetricResult(
            "label_coverage",
            len(eligible) / len(records) if records else None,
            len(eligible),
            len(records),
            "" if records else "zero_denominator",
        ).as_dict(),
    }

    by_category: dict[str, dict[str, Any]] = {}
    grouped: dict[str, list[EvaluationRecord]] = defaultdict(list)
    for record in records:
        category = categories.get(record.record_id, _infer_category(record))
        grouped[category].append(record)
    for category, category_records in sorted(grouped.items()):
        category_pairs = [
            (record.brand_association, record.association_decision)
            for record in category_records
            if label_eligibility(record)[0]
        ]
        counts = _count(category_pairs)
        c_prec = precision(counts["tp"], counts["fp"])
        c_rec = recall(counts["tp"], counts["fn"])
        by_category[category] = {
            "denominator": len(category_records),
            "eligible": len(category_pairs),
            "counts": counts,
            "precision": c_prec.as_dict(),
            "recall": c_rec.as_dict(),
            "f1": f1(c_prec, c_rec).as_dict(),
        }

    return {
        "suite_id": suite_id,
        "status": "SYNTHETIC",
        "empirical_status": "BLOCKED",
        "empirical_reason": (
            "No licensed independent brand-association labels are available for "
            "real entities; synthetic fixtures only."
        ),
        "ground_truth_source": "explicit independent brand_association labels",
        "lexical_matcher_used": False,
        "decision_states": sorted(BRAND_ASSOCIATION),
        "abstain_states": sorted(ABSTAIN_DECISIONS),
        "counts": totals,
        "excluded": dict(sorted(excluded.items())),
        "metrics": metrics,
        "by_category": by_category,
        "category_assignment": {
            "source": "explicit categories kwarg when supplied, else controlled scenario inputs",
            "required_categories": [
                "aliases", "multiple_similar_brands", "unicode_punycode",
                "shared_hosting", "third_party_providers", "regional_names",
            ],
        },
        "live_collection_claimed": False,
    }
