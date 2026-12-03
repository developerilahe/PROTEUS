import json
from pathlib import Path

import pytest

from experiments.hcd import product
from experiments.hcd.retention import RetentionStore


def _seed(tmp_path):
    store = RetentionStore(tmp_path / "data")
    store.write("cohort.json", {"candidates": [{"identity": "a.example.com",
                "registrable_domain": "example.com"}], "rdap_domains": ["example.com"]},
                expires=10**12)
    store.write("review-blinded.json", {"items": [{"review_id": "R1", "brand": "x",
                "identity": "a.example.com", "human_decision": "UNKNOWN"}]}, expires=10**12)
    store.write("verification-evidence.json", {"results": [{"identity": "a.example.com",
                "fresh_dns": True, "registration_evidence": True, "investigation_ready": True}]},
                expires=10**12)
    return store.root


def test_review_items_hide_ranking(tmp_path):
    root = _seed(tmp_path)
    out = product.review_items(root)
    assert out["items"][0]["review_id"] == "R1"
    assert "score" not in out["items"][0] and out["ranking_hidden"] is True


def test_review_decision_persists_and_summarizes(tmp_path):
    root = _seed(tmp_path)
    product.submit_review_decision(root, "11111111-1111-1111-1111-111111111111", "R1",
                                   {"brand_resemblance": "resembles", "unknown": None})
    summary = product.review_summary(root)
    assert summary["completed_human_decisions"] == 1
    assert summary["by_field"]["brand_resemblance"] == 1


def test_review_rejects_unknown_fields(tmp_path):
    root = _seed(tmp_path)
    with pytest.raises(ValueError):
        product.submit_review_decision(root, "11111111-1111-1111-1111-111111111111", "R1",
                                       {"expected_label": "phishing"})


def test_verification_progress_counts(tmp_path):
    root = _seed(tmp_path)
    p = product.verification_progress(root)
    assert p["cohort"] == 1 and p["evaluated"] == 1 and p["investigation_ready"] == 1


def test_expired_verification_is_purged(tmp_path):
    root = _seed(tmp_path)
    expired = RetentionStore(root, clock=lambda: 10**13)
    assert expired.purge() >= 1
    assert product.verification_map(root) == {}