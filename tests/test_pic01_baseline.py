"""PIC-01 diagnostic regression tests (offline, development partition only)."""
from __future__ import annotations

import socket

import pytest

from evaluation.demo03a_corpus import build_corpus
from evaluation.pic01_baseline import (
    dataset_suitability, error_analysis, instrumented_generate,
    profile_development, verify_frozen_artifacts,
)


def _dev():
    return [r for r in build_corpus() if r.partition == "development"]


def test_frozen_corpus_checksum_matches_manifest():
    frozen = verify_frozen_artifacts()
    assert frozen["corpus_checksum_matches_manifest"] is True
    assert frozen["demo03b_corpus_checksum_matches"] is True


def test_instrumented_generate_matches_production_generate():
    from core.permutations import generate

    candidates, stats = instrumented_generate("acmecorp.com")
    assert [c.domain for c in candidates] == [
        c.domain for c in generate("acmecorp.com", rank_by_similarity=True)]
    assert stats["generated_raw"] == (
        stats["valid_pre_dedup"] + stats["invalid_dropped"] + stats["technique_cap_dropped"]
    ) or stats["generated_raw"] >= stats["valid_pre_dedup"]
    assert stats["duplicates_collapsed_in_dedup"] == (
        stats["valid_pre_dedup"] - stats["unique_after_dedup"])


def test_profile_rejects_heldout_records():
    heldout = [r for r in build_corpus() if r.partition == "heldout"][:1]
    with pytest.raises(ValueError):
        profile_development(heldout, None)


def test_development_unlimited_reconciles_and_is_deterministic(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network access attempted during PIC-01 diagnostic")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    first = profile_development(_dev(), None)
    second = profile_development(_dev(), None)
    strip = lambda rows: [{k: v for k, v in r.items()} for r in rows]  # noqa: E731
    assert strip(first["rows"]) == strip(second["rows"])
    m = first["metrics_corrected"]
    assert m["reconciles"] is True
    assert m["samples"] == 80
    # Frozen DEMO-03C development headline (unlimited): 78 evaluated.
    # PIC-02 removed existence points (a_record/mx_present = 0), so elevated
    # negatives drop from the frozen 11/26 to 1/26; PIC-01 frozen artifacts
    # in docs/validation/pic-01/ remain the historical record of 11/26.
    assert m["evaluated"] == 78
    assert m["assessment_quality"]["negatives_elevated_of_emitted"] == {
        "numerator": 1, "denominator": 26}


def test_budget8_defers_almost_everything_and_credits_no_abstention():
    result = profile_development(_dev(), 8)
    m = result["metrics_corrected"]
    assert m["evaluated"] == 2
    assert m["deferred_budget"] == 76
    assert m["abstention"]["correct"] == 0
    assert m["abstention"]["deferred_budget_not_credited"] == 9


def test_evidence_matrix_sums_to_evaluated_plus_deferred():
    unlimited = profile_development(_dev(), None)
    for dim, counts in unlimited["dimension_counts"].items():
        assert sum(counts.values()) == unlimited["totals"]["evaluated"], dim
        # Corpus supplies no website/visual evidence by construction.
        if dim in ("website_behavior", "visual"):
            assert counts.get("not_collected") == unlimited["totals"]["evaluated"]


def test_error_analysis_only_elevated_negatives_with_traceable_signals():
    unlimited = profile_development(_dev(), None)
    errors = error_analysis(unlimited["rows"])
    # PIC-02: existence points removed -> 1 elevated negative remains (was 11 pre-fix).
    assert errors["elevated_negative_count"] == 1
    assert errors["evaluated_negative_total"] == 26
    for rec in errors["records"]:
        assert rec["tier"] in ("HIGH", "CRITICAL")
        assert rec["signals"], "elevated record must carry contributing signals"
        assert rec["classification"]
        assert rec["confidence_score"] is not None


def test_dataset_suitability_phreshphish_counts_and_no_heldout_tuning_surface():
    out = dataset_suitability(scan_large=False)
    phresh = out["phreshphish_test_0000"]
    assert phresh["present"] is True
    assert phresh["sha256_matches_manifest"] is True
    assert phresh["phish_with_target"] == 453
    assert phresh["benign_with_target"] == 0
    assert out["demo03a_controlled_corpus"]["partitions"] == {
        "development": 80, "heldout": 40}
    assert out["minimum_requirements_for_new_independent_corpus"]
