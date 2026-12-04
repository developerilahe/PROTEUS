import pytest

pytest.importorskip("numpy")

from experiments.peep04r_bc.metrics import ABSTAIN, BENIGN, PHISH, alert_burden, confusion, decisions


def test_confusion_counts_abstentions_and_full_recall():
    labels = [1, 1, 0, 0]
    calls = [PHISH, ABSTAIN, ABSTAIN, PHISH]
    result = confusion(labels, calls)
    assert (result["tp"], result["fn"], result["tn"], result["fp"]) == (1, 1, 1, 1)
    assert result["positive_abstentions"] == 1
    assert result["negative_abstentions"] == 1
    assert result["recall_full"] == 0.5
    assert result["recall_decided"] == 1.0
    assert result["precision"] == 0.5
    assert result["fpr"] == 0.5
    assert result["coverage"] == 0.5


def test_decision_bands():
    assert decisions([0.9, 0.4, 0.1], high=0.8, low=0.2) == [PHISH, ABSTAIN, BENIGN]


def test_alert_burden_is_illustrative():
    burden = alert_burden(0.9, 0.7, 0.05, 0.01)
    assert burden["screened"] == 10_000
    assert burden["true_positives"] == 70.0
    assert burden["false_positives"] == 495.0
    assert burden["alerts_per_10k"] == 565.0
