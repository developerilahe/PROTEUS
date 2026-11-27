"""CP9.2C validation tests. Synthetic fixtures unless an approved snapshot is present."""
from __future__ import annotations

import json
import os
import socket
from pathlib import Path

import pytest

from core.normalize import is_valid_domain, registrable_domain, to_ascii

from tests.cp92a import metrics as a_metrics
from tests.cp92b import experimental_generator, ranking

from . import benchmark, brand_reference, freeze, snapshot

SNAPSHOT_DIR = Path(
    os.environ.get(
        "PROTEUS_CP92C_SNAPSHOT_DIR",
        str(Path(__file__).resolve().parents[2] / "data" / "cp92c" / "raw"),
    )
)
A_DATA_DIR = Path(
    os.environ.get(
        "PROTEUS_CP92A_DATA_DIR",
        str(Path(__file__).resolve().parents[2] / "data" / "cp92a" / "raw"),
    )
)
RESULT_JSON = Path(__file__).resolve().parent / "data" / "benchmark_results.json"


def _patch_a_dataset(monkeypatch) -> None:
    from types import SimpleNamespace
    known = SimpleNamespace(domain="github.com", official_domain=None, label="BENIGN")
    monkeypatch.setattr(
        snapshot.a_dataset, "load_samples",
        lambda path: {
            "samples": [known],
            "duplicates_removed": 0,
            "conflicting_domains": [],
            "snapshot_sha256": "synthetic",
        },
    )


def _synthetic_snapshot() -> dict:
    return {
        "source": "phreshphish/phreshphish",
        "source_url": "https://huggingface.co/datasets/phreshphish/phreshphish",
        "version": "phreshphish-v1.0.1",
        "repo_commit_sha": "eca603e0ecd4f698f8d4d226c088659e72681239",
        "license": "CC BY 4.0 (anti-phishing research use only)",
        "access_date": "2026-11-26",
        "filter_partial": True,
        "per_brand": {"kleinanzeigen": 2},
        "benign_domains": ["kleinanzeigen.de"],
        "positives": [
            {
                "sha256": "a" * 64, "domain": "kleinanzeig3.de",
                "original_host": "kleinanzeig3.de", "brand": "kleinanzeigen",
                "official_domain": "kleinanzeigen.de",
                "label": "PHISHER_PUBLISHER_LABELED",
                "observed_at": "2025-11-01", "similarity": 0.9,
                "strict_lookalike": True,
            },
            {
                "sha256": "b" * 64, "domain": "github.com",
                "original_host": "github.com", "brand": "kleinanzeigen",
                "official_domain": "kleinanzeigen.de",
                "label": "PHISHER_PUBLISHER_LABELED",
                "observed_at": "2025-11-01", "similarity": 0.2,
                "strict_lookalike": False,
            },
        ],
    }


def test_dataset_license_enforcement(tmp_path, monkeypatch) -> None:
    _patch_a_dataset(monkeypatch)
    bad = _synthetic_snapshot()
    bad["license"] = "UNKNOWN"
    (tmp_path / "independent_snapshot.json").write_text(
        json.dumps(bad), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="license"):
        snapshot.load(tmp_path / "independent_snapshot.json", cp92a_data_dir=A_DATA_DIR)


def test_experiment_freeze_integrity() -> None:
    assert freeze.verify()["status"] == "verified"
    manifest = freeze.manifest()
    assert manifest["baseline_sha"] == "59d9e52113d1a0a12b5f557e4e2eeb601be9d251"
    assert manifest["global_candidate_cap"] == 2000
    assert manifest["production_technique_cap"] == 250
    assert manifest["ranking_selection_rule"].startswith("max development recall")
    assert manifest["claims"]["frozen_before_independent_data_review"] is True
    original = freeze.FROZEN_FILES["tests/cp92b/experimental_generator.py"]
    freeze.FROZEN_FILES["tests/cp92b/experimental_generator.py"] = "0" * 64
    try:
        with pytest.raises(RuntimeError, match="frozen experiment changed"):
            freeze.verify()
    finally:
        freeze.FROZEN_FILES["tests/cp92b/experimental_generator.py"] = original


def test_domain_normalization_and_public_suffix() -> None:
    assert registrable_domain("www.example.co.jp") == "example.co.jp"
    assert to_ascii("example.com") == "example.com"
    assert is_valid_domain("xn--80ak6aa92e.com")


def test_brand_overlap_and_independence() -> None:
    assert brand_reference.unseen("kleinanzeigen") is True
    assert brand_reference.unseen("microsoft") is False
    assert brand_reference.BRAND_OFFICIAL["kleinanzeigen"] == "kleinanzeigen.de"
    assert "microsoft" not in brand_reference.BRAND_OFFICIAL


def test_sample_leakage_and_label_quality(tmp_path, monkeypatch) -> None:
    _patch_a_dataset(monkeypatch)
    (tmp_path / "independent_snapshot.json").write_text(
        json.dumps(_synthetic_snapshot()), encoding="utf-8"
    )
    loaded = snapshot.load(tmp_path / "independent_snapshot.json", cp92a_data_dir=A_DATA_DIR)
    assert loaded["eligibility"]["strict_lookalikes"] == 1
    assert loaded["eligibility"]["broader_brand_targeted"] == 1
    assert loaded["eligibility"]["label_quality"].startswith("publisher-labeled")
    assert "github.com" in loaded["leakage"]["exact_domain_overlap_with_cp92a"]
    assert "github.com" in loaded["leakage"]["excluded_domains"]
    assert all(item["domain"] != "github.com" for item in loaded["samples"])


def test_snapshot_hash_and_duplicate_handling(tmp_path, monkeypatch) -> None:
    _patch_a_dataset(monkeypatch)
    payload = _synthetic_snapshot()
    payload["positives"].append(dict(payload["positives"][0]))
    (tmp_path / "independent_snapshot.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    loaded = snapshot.load(tmp_path / "independent_snapshot.json", cp92a_data_dir=A_DATA_DIR)
    assert loaded["eligibility"]["duplicates_removed"] == 1
    assert len(loaded["file_sha256"]) == 64
    assert loaded["repo_commit_sha"] == "eca603e0ecd4f698f8d4d226c088659e72681239"


def test_deterministic_ranking_and_candidate_caps() -> None:
    pool = experimental_generator.generate_experimental("kleinanzeigen.de", 250)
    assert len(pool) <= 250
    assert all(is_valid_domain(item.domain) for item in pool)
    for strategy in ranking.STRATEGIES:
        first = [item.domain for item in ranking.apply(pool, "kleinanzeigen.de", strategy)]
        assert first == [item.domain for item in
                         ranking.apply(pool, "kleinanzeigen.de", strategy)]
    assert generation_is_deterministic()


def generation_is_deterministic() -> bool:
    first = [item.domain for item in
             experimental_generator.generate_experimental("kleinanzeigen.de")]
    second = [item.domain for item in
              experimental_generator.generate_experimental("kleinanzeigen.de")]
    return first == second


def test_zero_denominator_and_confidence_intervals() -> None:
    empty = a_metrics.confusion([])
    assert empty["precision"] is None
    assert a_metrics.wilson_interval(0, 0) is None
    low, high = a_metrics.wilson_interval(0, 22)
    assert 0.0 <= low <= high <= 1.0


def test_paired_difference_and_benign_accounting() -> None:
    base = {"per_brand": [
        {"official_domain": "a.com", "recall_at_250": 0.0},
        {"official_domain": "b.com", "recall_at_250": 0.1},
    ]}
    experimental = {"per_brand": [
        {"official_domain": "a.com", "recall_at_250": 0.1},
        {"official_domain": "b.com", "recall_at_250": 0.2},
    ]}
    result = benchmark._paired_difference(base, experimental, "recall_at_250")
    assert result["brands"] == 2
    assert result["mean_delta"] == pytest.approx(0.1)
    assert result["ci95"][0] <= result["mean_delta"] <= result["ci95"][1]


def test_offline_execution(monkeypatch) -> None:
    def fake_load(path, *, cp92a_data_dir):
        socket.create_connection(("example.com", 80), timeout=1)
        return {}

    monkeypatch.setattr(snapshot, "load", fake_load)
    with pytest.raises(benchmark.OfflineViolation):
        benchmark.run_offline(Path("unused"), Path("unused"))
    assert callable(socket.socket.connect)
    assert callable(socket.create_connection)


@pytest.mark.skipif(not RESULT_JSON.exists(), reason="benchmark output not present")
def test_committed_results_contract() -> None:
    payload = json.loads(RESULT_JSON.read_text(encoding="utf-8"))
    assert payload["freeze"]["status"] == "verified"
    assert payload["dataset"]["eligibility"]["brand_count"] == 17
    assert payload["dataset"]["eligibility"]["strict_lookalikes"] == 22
    assert payload["dataset"]["leakage"]["excluded_samples"] == 1
    assert payload["claims"]["generator_tuned_on_independent_data"] is False
    assert payload["claims"]["production_generator_changed"] is False
    strict = payload["cohorts"]["strict_lookalikes"]["variants"]
    assert strict["A_production"]["summary"]["recall_at_250"]["hits"] == 0
    assert strict["B_frozen_full"]["summary"]["recall_at_250"]["hits"] == 1
    assert payload["gate_assessment"]["recommendation"] == "REQUIRES FURTHER IMPROVEMENT"
