"""Accounting regressions independent of dataset access."""
import pytest

from scripts.eval.peep03_evaluate import confusion, _pr_auc


def test_abstentions_are_undetected_in_population_recall():
    rows = [
        {"label": "phish", "decision": "PHISH"},
        {"label": "phish", "decision": "BENIGN"},
        {"label": "phish", "decision": "ABSTAIN"},
        {"label": "benign", "decision": "BENIGN"},
        {"label": "benign", "decision": "UNKNOWN"},
    ]
    result = confusion(rows, "decision")
    assert result["recall"] == pytest.approx(1 / 3)
    assert result["decided_recall"] == 0.5
    assert result["false_negative_rate"] == pytest.approx(2 / 3)
    assert result["decision_coverage"] == 0.6
    assert result["specificity"] == 0.5


def test_zero_true_positives_has_zero_precision_and_f1():
    result = confusion([
        {"label": "phish", "decision": "BENIGN"},
        {"label": "benign", "decision": "PHISH"},
    ], "decision")
    assert result["precision"] == 0
    assert result["f1"] == 0


def test_unknown_decision_retains_class_accounting():
    result = confusion([{"label": "phish", "decision": "OTHER"}], "decision")
    assert result["positive_abstentions"] == 1
    assert result["recall"] == 0
    assert result["decided_recall"] is None


def test_invalid_labels_fail_closed():
    with pytest.raises(ValueError, match="label"):
        confusion([{"label": "unlabelled", "decision": "BENIGN"}], "decision")


def test_average_precision_groups_ties():
    assert _pr_auc([(0.5, 1), (0.5, 0)]) == 0.5
    assert _pr_auc([(0.5, 0), (0.5, 1)]) == 0.5
