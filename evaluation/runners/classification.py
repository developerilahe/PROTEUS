"""B5 - threat classification metrics with explicit denominators.

Maliciousness effectiveness stays BLOCKED: no adequate independent maliciousness
labels exist for real entities here. Synthetic correctness checks are still
executed. Generated candidates are never counted as benign evidence.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Mapping

from ..contracts import EvaluationRecord
from ..metrics import (
    MetricResult,
    abstention_rate,
    brier_score,
    counts,
    counts_v2,
    expected_calibration_error,
    f1,
    false_negative_rate,
    false_positive_rate,
    precision,
    precision_labelled_v2,
    recall,
    recall_classified_v2,
    recall_end_to_end_v2,
    specificity,
)
from ..scenarios import parse_timestamp

suite_id = "B5"

BLOCK_REASON = (
    "No adequate independent maliciousness labels for real entities; no live "
    "collection or provider activation. Only synthetic correctness is reported."
)
POSITIVE_DECISIONS = frozenset(
    {"MALICIOUS", "PHISHING", "BRAND_IMPERSONATION", "MALWARE", "OTHER_ABUSE"}
)
NEGATIVE_DECISIONS = frozenset({"BENIGN"})
ABSTAIN_DECISIONS = frozenset(
    {"UNKNOWN", "ABSTAINED", "SUSPICIOUS", "SUSPICIOUS_UNCONFIRMED"}
)
OBSERVABLE_STATES = frozenset(
    {"OBSERVED", "HISTORICAL_OBSERVATION", "EXPLICIT_NEGATIVE"}
)
UNLABELED_TOKENS = frozenset({"UNKNOWN", "SUSPICIOUS_UNCONFIRMED"})


def label_eligibility(record: EvaluationRecord) -> tuple[bool, str]:
    """Independent, scope-correct, temporally ordered labels only."""
    labels = set(record.threat_labels)
    if not labels or labels <= UNLABELED_TOKENS:
        return False, "no_independent_label"
    if "BENIGN" in labels and (labels - {"BENIGN"}) & UNLABELED_TOKENS:
        return False, "ambiguous_label"
    if not record.label_source:
        return False, "label_source_missing"
    if record.label_scope != record.entity_type:
        return False, "label_scope_mismatch"
    if record.observation_status == "GENERATED_ONLY":
        return False, "generated_candidate_excluded"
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
    return True, "OK"


def _contract_tests() -> list[dict[str, Any]]:
    def make(
        rid: str, labels: tuple[str, ...], decision: str, status: str, scope: str
    ) -> EvaluationRecord:
        return EvaluationRecord(
            record_id=rid,
            dataset_id="die02-contract",
            entity_type="hostname",
            entity=f"{rid}.synthetic.test",
            canonical_entity=f"{rid}.synthetic.test",
            source_id="obs:controlled-fixture",
            source_record_id=f"sr-{rid}",
            threat_labels=labels,
            label_scope=scope,
            label_source="independent-fixture-label",
            label_observation_ts="2026-01-15T12:00:00Z",
            observation_ts="2026-01-15T12:00:00Z",
            observation_status=status,
            threat_decision=decision,
        )

    generated = make("gen-1", ("BENIGN",), "BENIGN", "GENERATED_ONLY", "hostname")
    no_escalations = [
        make("benign-1", ("BENIGN",), "BENIGN", "OBSERVED", "hostname"),
        make("unknown-1", (), "UNKNOWN", "OBSERVED", "hostname"),
    ]
    scoped = make("scope-1", ("PHISHING",), "MALICIOUS", "OBSERVED", "url")
    generated_eligible, _ = label_eligibility(generated)
    generated_totals = counts(
        [r for r in [generated] if label_eligibility(r)[0]],
        "threat_decision", POSITIVE_DECISIONS, NEGATIVE_DECISIONS,
    )
    no_escalation_eligible = [r for r in no_escalations if label_eligibility(r)[0]]
    totals = counts(no_escalation_eligible, "threat_decision", POSITIVE_DECISIONS, NEGATIVE_DECISIONS)
    no_escalation_precision = precision(totals["tp"], totals["fp"])
    scoped_eligible, _ = label_eligibility(scoped)
    unlabelled_decided = make(
        "unlabelled-decided", (), "MALICIOUS", "OBSERVED", "hostname"
    )
    unlabelled_counts = counts_v2(
        [unlabelled_decided], "threat_decision", POSITIVE_DECISIONS, NEGATIVE_DECISIONS
    )
    cases = [
        {
            "case_id": "generated_candidate_never_benign",
            "expected": {"eligible": False, "tn": 0},
            "actual": {"eligible": generated_eligible, "tn": generated_totals["tn"]},
        },
        {
            "case_id": "no_escalations_precision_undefined",
            "expected": {"value": None, "undefined_reason": "zero_denominator"},
            "actual": {
                "value": no_escalation_precision.value,
                "undefined_reason": no_escalation_precision.undefined_reason,
            },
        },
        {
            "case_id": "scope_mismatch_excluded",
            "expected": {"eligible": False},
            "actual": {"eligible": scoped_eligible},
        },
        {
            "case_id": "unlabelled_never_fp_or_tn",
            "expected": {"fp": 0, "tn": 0, "unlabelled_decided": 1},
            "actual": {
                "fp": unlabelled_counts["fp"],
                "tn": unlabelled_counts["tn"],
                "unlabelled_decided": unlabelled_counts["unlabelled_decided"],
            },
        },
    ]
    for case in cases:
        case["pass"] = case["expected"] == case["actual"]
    return cases


def run(records: list[EvaluationRecord], **kwargs: Any) -> dict[str, Any]:
    eligible: list[EvaluationRecord] = []
    excluded: dict[str, int] = defaultdict(int)
    generated_benign = 0
    for record in records:
        if record.observation_status == "GENERATED_ONLY" and record.threat_decision in NEGATIVE_DECISIONS:
            generated_benign += 1
        ok, reason = label_eligibility(record)
        if ok:
            eligible.append(record)
        else:
            excluded[reason] += 1

    totals = counts(eligible, "threat_decision", POSITIVE_DECISIONS, NEGATIVE_DECISIONS)
    prec = precision(totals["tp"], totals["fp"])
    rec = recall(totals["tp"], totals["fn"])
    f1_result = f1(prec, rec)
    metrics = {
        "maliciousness_precision": prec.as_dict(),
        "maliciousness_recall": rec.as_dict(),
        "maliciousness_f1": f1_result.as_dict(),
        "specificity": specificity(totals["tn"], totals["fp"]).as_dict(),
        "false_positive_rate": false_positive_rate(totals["tn"], totals["fp"]).as_dict(),
        "false_negative_rate": false_negative_rate(totals["tp"], totals["fn"]).as_dict(),
        "abstention_rate": abstention_rate(totals["abstained"], len(eligible)).as_dict(),
        "label_coverage": (
            MetricResult(
                "label_coverage", len(eligible) / len(records), len(eligible), len(records)
            ).as_dict()
            if records
            else MetricResult("label_coverage", None, 0, 0, "zero_denominator").as_dict()
        ),
    }

    # DIE-04: labelled precision and two distinct recall denominators. The
    # end-to-end denominator includes every eligible positive even when it was
    # abstained, unclassified or lost before classification; both are undefined
    # (None) when their denominator is zero.
    v2_counts = counts_v2(
        eligible, "threat_decision", POSITIVE_DECISIONS, NEGATIVE_DECISIONS
    )
    all_eligible_positives = sum(
        1 for record in records
        if record.is_positive and label_eligibility(record)[0]
    )
    metrics.update({
        "precision_labelled_v2": precision_labelled_v2(
            v2_counts["tp"], v2_counts["fp"], v2_counts["unlabelled_decided"]
        ).as_dict(),
        "recall_classified_v2": recall_classified_v2(
            v2_counts["tp"], v2_counts["fn"]
        ).as_dict(),
        "recall_end_to_end_v2": recall_end_to_end_v2(
            v2_counts["tp"], all_eligible_positives
        ).as_dict(),
    })

    probabilities: Mapping[str, float] = kwargs.get("probabilities", {}) or {}
    scored = [
        (record, float(probabilities[record.record_id]))
        for record in eligible
        if record.record_id in probabilities
    ]
    outcomes = [int(record.is_positive) for record, _ in scored]
    probs = [value for _, value in scored]
    pr_points: list[dict[str, Any]] = []
    if scored:
        all_positives = sum(outcomes)
        thresholds = sorted({value for _, value in scored}, reverse=True)
        for threshold in thresholds:
            predicted = [
                int(record.is_positive)
                for record, value in scored
                if value >= threshold
            ]
            tp = sum(predicted)
            fp = len(predicted) - tp
            fn = all_positives - tp
            point_precision = precision(tp, fp)
            point_recall = recall(tp, fn)
            pr_points.append(
                {
                    "threshold": threshold,
                    "tp": tp,
                    "fp": fp,
                    "fn": fn,
                    "precision": point_precision.as_dict(),
                    "recall": point_recall.as_dict(),
                }
            )

    cases = _contract_tests()
    return {
        "suite_id": suite_id,
        "status": "BLOCKED",
        "empirical_status": "BLOCKED",
        "reason": BLOCK_REASON,
        "synthetic_status": "PASS" if all(case["pass"] for case in cases) else "FAIL",
        "counts": totals,
        "counts_v2": v2_counts,
        "all_eligible_positives": all_eligible_positives,
        "unlabelled_candidates_counted_as_fp_or_tn": False,
        "data_kind": "controlled-fixture",
        "excluded": dict(sorted(excluded.items())),
        "generated_candidates_labeled_benign": generated_benign,
        "generated_candidates_counted_as_benign": False,
        "metrics": metrics,
        "calibration": {
            "brier_score": brier_score(probs, outcomes).as_dict(),
            "expected_calibration_error": expected_calibration_error(probs, outcomes).as_dict(),
            "scored_entities": len(scored),
        },
        "precision_recall_behavior": {
            "points": pr_points,
            "threshold_policy": "score >= threshold is an escalation; below threshold abstains",
            "note": "No interpolation or live threshold tuning is claimed.",
        },
        "synthetic_contract_tests": cases,
        "live_collection_claimed": False,
    }


def run_v2(records: list[EvaluationRecord], **kwargs: Any) -> dict[str, Any]:
    """DIE-04 entry point: B5 with classified-only and end-to-end recall v2."""
    return run(records, **kwargs)

