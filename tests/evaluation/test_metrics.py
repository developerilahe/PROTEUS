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
    abstention_rate,
    brier_score,
    counts,
    expected_calibration_error,
    f1,
    false_negative_rate,
    false_positive_rate,
    macro_average,
    mean_reciprocal_rank,
    micro_average,
    precision,
    precision_at_k,
    recall,
    recall_at_k,
    specificity,
    wilson_interval,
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
