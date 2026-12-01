"""Exact known-value checks for the DIE-02 metric engine."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

# pytest binds tests/evaluation as the top-level "evaluation" package, so load
# the repository's evaluation package under an unambiguous alias.
_ROOT = Path(__file__).resolve().parents[2]
_ALIAS = "die02_evaluation"
if _ALIAS not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        _ALIAS,
        _ROOT / "evaluation" / "__init__.py",
        submodule_search_locations=[str(_ROOT / "evaluation")],
    )
    assert _spec is not None and _spec.loader is not None
    _package = importlib.util.module_from_spec(_spec)
    sys.modules[_ALIAS] = _package
    _spec.loader.exec_module(_package)

import pytest

from die02_evaluation.contracts import EvaluationRecord
from die02_evaluation.metrics import (
    METRIC_VERSION_V2,
    RankedQuery,
    abstention_rate,
    brier_score,
    counts,
    counts_v2,
    expected_calibration_error,
    f1,
    false_negative_rate,
    false_positive_rate,
    hit_rank_stats,
    macro_average,
    macro_average_v2,
    mean_reciprocal_rank,
    micro_average,
    micro_average_v2,
    mrr_v1_legacy,
    mrr_v2_query_level,
    precision,
    precision_at_k,
    precision_at_k_v2,
    precision_labelled_v2,
    recall,
    recall_at_k,
    recall_classified_v2,
    recall_end_to_end_v2,
    specificity,
    wilson_interval,
    wilson_interval_v2,
)


def _record(record_id: str, labels: tuple[str, ...], **overrides: object) -> EvaluationRecord:
    fields: dict[str, object] = {
        "record_id": record_id,
        "dataset_id": "unit-test",
        "entity_type": "domain",
        "entity": f"{record_id}.example",
        "canonical_entity": f"{record_id}.example",
        "source_id": "unit-test",
        "threat_labels": labels,
    }
    fields.update(overrides)
    return EvaluationRecord(**fields)  # type: ignore[arg-type]


def test_precision_recall_and_f1_exact_values() -> None:
    prec = precision(3, 1)
    rec = recall(3, 2)
    assert prec.name == "precision"
    assert prec.value == 0.75
    assert (prec.numerator, prec.denominator) == (3, 4)
    assert rec.value == 0.6
    assert f1(prec, rec).value == pytest.approx(2 / 3, abs=1e-12)


def test_specificity_fpr_fnr_and_abstention_exact_values() -> None:
    assert specificity(9, 1).value == 0.9
    assert false_positive_rate(9, 1).value == 0.1
    assert false_negative_rate(3, 2).value == 0.4
    assert abstention_rate(2, 10).value == 0.2


def test_counts_explicit_denominators() -> None:
    records = [
        _record("p1", ("PHISHING",), association_decision="ASSOCIATED"),
        _record("p2", ("MALWARE",), association_decision="ASSOCIATED"),
        _record("p3", ("PHISHING",), association_decision="NOT_ASSOCIATED"),
        _record("b1", ("BENIGN",), association_decision="NOT_ASSOCIATED"),
        _record("b2", ("BENIGN",), association_decision="ASSOCIATED"),
        _record("u1", ("UNKNOWN",), association_decision="UNKNOWN"),
    ]
    result = counts(
        records,
        "association_decision",
        frozenset({"ASSOCIATED"}),
        frozenset({"NOT_ASSOCIATED"}),
    )
    assert result == {"tp": 2, "fp": 1, "tn": 1, "fn": 1, "abstained": 1}
    assert precision(result["tp"], result["fp"]).value == pytest.approx(2 / 3)
    assert false_negative_rate(result["tp"], result["fn"]).value == pytest.approx(1 / 3)


def test_undefined_precision_and_f1_do_not_invent_values() -> None:
    undefined = precision(0, 0)
    assert undefined.value is None
    assert undefined.undefined_reason == "zero_denominator"
    assert (undefined.numerator, undefined.denominator) == (0, 0)
    assert f1(undefined, recall(1, 0)).value is None
    assert f1(undefined, recall(1, 0)).undefined_reason == "undefined_component"


def test_recall_at_k_uses_all_positives_as_denominator() -> None:
    ranked = ["a", "b", "c", "d"]
    positives = {"a", "d"}
    result = recall_at_k(ranked, positives, 2)
    assert result.name == "recall@2"
    assert result.value == 0.5
    assert (result.numerator, result.denominator) == (1, 2)
    assert recall_at_k(ranked, positives, 4).value == 1.0
    assert recall_at_k(ranked, {"z"}, 4).value == 0.0  # no hits, but positives exist
    assert recall_at_k(ranked, set(), 4).undefined_reason == "zero_denominator"


def test_precision_at_k_uses_k_as_denominator() -> None:
    ranked = ["a", "b", "c"]
    result = precision_at_k(ranked, {"a"}, 2)
    assert result.value == 0.5
    assert (result.numerator, result.denominator) == (1, 2)
    assert precision_at_k(ranked, {"a"}, 0).undefined_reason == "zero_denominator"
    assert precision_at_k(ranked, {"a", "b"}, 2).value == 1.0


def test_mean_reciprocal_rank_exact_value() -> None:
    single = mean_reciprocal_rank(["x", "a", "y"], {"a"})
    assert single.value == pytest.approx(0.5, abs=1e-12)  # first relevant item at rank 2
    # The engine sums reciprocal ranks for every relevant result in the list.
    result = mean_reciprocal_rank(["x", "a", "y", "b"], {"a", "b"})
    assert result.value == pytest.approx(0.75, abs=1e-12)  # 1/2 + 1/4
    missing = mean_reciprocal_rank(["x", "y"], {"a"})
    assert missing.value is None
    assert missing.undefined_reason == "no_relevant_results"


def test_wilson_interval_known_1_of_44_value() -> None:
    lower, upper = wilson_interval(1, 44)
    assert lower == pytest.approx(0.004023148385637013, abs=1e-12)
    assert upper == pytest.approx(0.11807979131537633, abs=1e-12)
    assert wilson_interval(0, 0) == (None, None)


def test_macro_and_micro_average_exact_values() -> None:
    macro = macro_average([0.5, None, 1.0])
    assert macro.value == 0.75
    assert (macro.numerator, macro.denominator) == (2, 3)
    assert macro_average([None, None]).undefined_reason == "no_defined_groups"
    micro = micro_average([1, 3], [2, 6])
    assert micro.value == 0.5
    assert (micro.numerator, micro.denominator) == (4, 8)
    assert micro_average([], []).undefined_reason == "zero_denominator"


def test_brier_and_ece_exact_values() -> None:
    brier = brier_score([0.9, 0.2, 0.4], [1, 0, 0])
    assert brier.value == pytest.approx(0.07, abs=1e-12)  # (0.01+0.04+0.16)/3
    assert (brier.numerator, brier.denominator) == (3, 3)
    assert brier_score([0.5], [1, 0]).undefined_reason == "empty_or_mismatched"
    ece = expected_calibration_error([0.2, 0.3, 0.7, 0.8], [0, 0, 1, 1], bins=2)
    assert ece.value == pytest.approx(0.25, abs=1e-12)
    assert expected_calibration_error([], [], bins=2).undefined_reason == "empty_or_mismatched"


# ---------------------------------------------------------------------------
# DIE-03 additive v2 metrics (v1 definitions and expectations are unchanged).
# ---------------------------------------------------------------------------
def _ranked(query_id: str, hit_rank: int | None, size: int = 50) -> RankedQuery:
    ranked = [f"r{i}" for i in range(1, size + 1)]
    relevant: set[str] = set()
    if hit_rank is not None:
        relevant.add(f"r{hit_rank}")
    return RankedQuery(query_id, tuple(ranked), frozenset(relevant))


def test_mrr_v1_legacy_preserves_historical_single_hit_value() -> None:
    ranked = [f"r{i}" for i in range(1, 50)]
    ranked[48] = "hit"
    historical = mean_reciprocal_rank(ranked, {"hit"})
    assert historical.value == pytest.approx(1 / 49, abs=1e-12)
    legacy = mrr_v1_legacy(ranked, {"hit"})
    assert legacy.name == "mrr_v1_legacy"
    assert legacy.value == pytest.approx(0.0204, abs=0.00005)
    assert legacy.value == historical.value
    assert mrr_v1_legacy(ranked, set()).value is None


def test_mrr_v2_query_level_exact_known_values() -> None:
    result = mrr_v2_query_level([_ranked("q1", 49), _ranked("q2", None)])
    assert result.name == "mrr_v2_query_level"
    assert result.value == pytest.approx((1 / 49 + 0) / 2, abs=1e-12)
    assert result.numerator == pytest.approx(1 / 49, abs=1e-12)
    assert (result.denominator, result.unit, result.aggregation) == (2, "query", "macro")
    assert result.metric_version == METRIC_VERSION_V2
    assert "zero-hit" in result.denominator_policy

    no_hits = mrr_v2_query_level([_ranked("a", None), _ranked("b", None)])
    assert no_hits.value == 0.0
    assert no_hits.undefined_reason == ""

    empty = mrr_v2_query_level([])
    assert empty.value is None
    assert empty.undefined_reason == "no_eligible_queries"
    assert empty.denominator == 0


def test_hit_rank_stats_reports_per_positive_ranks_separately() -> None:
    missing = RankedQuery(
        "q2", tuple(f"r{i}" for i in range(1, 50)), frozenset({"never-retrieved"})
    )
    stats = hit_rank_stats([_ranked("q1", 49), missing])
    assert stats["name"] == "hit_rank_stats"
    assert stats["unit"] == "positive-retrieval"
    assert stats["retrieved_positives"] == 1
    assert stats["unretrieved_positives"] == 1
    assert stats["min_rank"] == stats["max_rank"] == stats["mean_rank"] == 49
    assert stats["per_positive"][1]["first_rank"] is None
    assert hit_rank_stats([_ranked("q", None)])["undefined_reason"] == "no_retrieved_positives"


def test_classified_only_and_end_to_end_recall_have_distinct_denominators() -> None:
    classified = recall_classified_v2(1, 1)
    end_to_end = recall_end_to_end_v2(1, 44)
    assert classified.value == 0.5
    assert (classified.numerator, classified.denominator) == (1, 2)
    assert classified.aggregation == "classified-only"
    assert end_to_end.value == pytest.approx(1 / 44, abs=1e-12)
    assert (end_to_end.numerator, end_to_end.denominator) == (1, 44)
    assert end_to_end.aggregation == "end-to-end"
    assert recall_classified_v2(0, 0).value is None
    assert recall_end_to_end_v2(0, 0).undefined_reason == "zero_denominator"


def test_unlabelled_candidates_are_not_false_positives_or_true_negatives() -> None:
    records = [
        _record("labelled_pos", ("PHISHING",), association_decision="ASSOCIATED"),
        _record("labelled_neg", ("BENIGN",), association_decision="NOT_ASSOCIATED"),
        _record("unknown_decided", ("UNKNOWN",), association_decision="ASSOCIATED"),
    ]
    result = counts_v2(
        records,
        "association_decision",
        frozenset({"ASSOCIATED"}),
        frozenset({"NOT_ASSOCIATED"}),
    )
    assert result == {"tp": 1, "fp": 0, "tn": 1, "fn": 0,
                      "abstained": 0, "unlabelled_decided": 1}
    precision = precision_labelled_v2(result["tp"], result["fp"], result["unlabelled_decided"])
    assert precision.value == 1.0
    assert (precision.numerator, precision.denominator) == (1, 1)
    assert precision.extra["unlabelled_excluded"] == 1


def test_precision_at_k_v2_declares_fewer_than_k_denominator_policy() -> None:
    ranked = ["a", "b"]
    positives = {"a"}
    requested = precision_at_k_v2(ranked, positives, 5, denominator_policy="requested_k")
    returned = precision_at_k_v2(ranked, positives, 5, denominator_policy="returned")
    assert (requested.numerator, requested.denominator) == (1, 5)
    assert (returned.numerator, returned.denominator) == (1, 2)
    assert requested.extra["shortfall"] == 3
    assert "unreturned slots" in requested.denominator_policy
    assert "shortfall is not penalised" in returned.denominator_policy
    with pytest.raises(TypeError):
        precision_at_k_v2(ranked, positives, 5)  # type: ignore[call-arg]
    assert precision_at_k_v2(
        ranked, positives, 5, denominator_policy="made_up"
    ).undefined_reason == "unknown_denominator_policy"
    assert precision_at_k_v2(
        ranked, positives, 0, denominator_policy="requested_k"
    ).value is None


def test_macro_micro_v2_are_explicit_and_wilson_is_binary_only() -> None:
    macro = macro_average_v2([0.5, None, 1.0], unit="brand")
    assert (macro.value, macro.aggregation, macro.unit) == (0.75, "macro", "brand")
    assert (macro.numerator, macro.denominator) == (2.0, 3)
    micro = micro_average_v2([1, 3], [2, 6], unit="brand-day")
    assert (micro.value, micro.aggregation, micro.unit) == (0.5, "micro", "brand-day")
    assert micro_average_v2([], [], unit="brand-day").value is None
    assert wilson_interval_v2(1, 44)["applicability"] == "binary-proportion-only"
    assert wilson_interval_v2(1, 44)["lower"] == pytest.approx(
        wilson_interval(1, 44)[0], abs=1e-12
    )
    assert wilson_interval_v2(5, 4)["undefined_reason"] == "not_a_binary_proportion"

