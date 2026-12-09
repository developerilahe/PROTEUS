"""Synthetic tests for the offline historical evidence adapter (DDI-02B.2)."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from evaluation.phreshphish_adapter import (
    INFRASTRUCTURE,
    UNAVAILABLE,
    HistoricalAdapterError,
    adapt_record,
)


def _record(**overrides):
    row = {
        "sha256": "a" * 64,
        "url": "https://accounts.example.test/login",
        "label": "phish",
        "target": "example",
        "date": "2024-05-06",
        "lang": "en",
        "lang_score": 0.98,
    }
    row.update(overrides)
    return row


def test_valid_record_preserves_source_and_normalizes_url():
    source, assessment, truth = adapt_record(_record())
    assert source.sample_id == "a" * 64
    assert source.observed_at == "2024-05-06"
    assert source.partition == "test"
    assert assessment.host == "accounts.example.test"
    assert assessment.registrable_domain == "example.test"
    assert assessment.observed_at == "2024-05-06"
    assert assessment.monitored_brand == "example"
    assert assessment.eligible


def test_ground_truth_is_isolated_from_assessment():
    source1, a1, t1 = adapt_record(_record(label="phish"))
    source2, a2, t2 = adapt_record(_record(label="benign"))
    assert t1.phishing_label == "phish"
    assert t2.phishing_label == "benign"
    assert a1 == a2
    assert source1 == source2


def test_independent_attribution_never_exposes_target():
    _, assessment, truth = adapt_record(_record(target="secret-brand"), brand_conditioned=False)
    assert truth.target_brand == "secret-brand"
    assert assessment.monitored_brand is None
    assert "secret-brand" not in assessment.normalized_url
    assert not hasattr(assessment, "target_brand")


def test_missing_brand_abstains_in_brand_conditioned_mode():
    _, assessment, truth = adapt_record(_record(label="benign", target=""))
    assert truth.target_brand is None
    assert assessment.eligible is False
    assert assessment.abstention_reason == "missing_monitored_brand_context"


def test_missing_brand_is_fine_for_independent_mode():
    _, assessment, _ = adapt_record(_record(target=""), brand_conditioned=False)
    assert assessment.eligible is True
    assert assessment.monitored_brand is None


def test_all_infrastructure_is_explicitly_unavailable():
    _, assessment, _ = adapt_record(_record())
    assert set(assessment.evidence) == set(INFRASTRUCTURE)
    assert all(item["state"] == UNAVAILABLE for item in assessment.evidence.values())


def test_invalid_label_and_missing_date_rejected():
    with pytest.raises(HistoricalAdapterError):
        adapt_record(_record(label="malware"))
    with pytest.raises(HistoricalAdapterError):
        adapt_record(_record(date=""))


def test_input_record_is_not_mutated():
    row = _record()
    original = copy.deepcopy(row)
    adapt_record(row)
    assert row == original
