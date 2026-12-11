"""PIC-03 evaluation-data foundation tests (offline; no held-out evaluation)."""
from __future__ import annotations

import hashlib
import json
import socket
from dataclasses import asdict
from pathlib import Path

import pytest

from evaluation.datasets import load_manifest, validate_manifest
from evaluation.phreshphish_adapter import adapt_record
from evaluation.pic03_data import (
    ROOT, TASK_CONTRACTS, adapter_eligibility, inventory_csv, overlap_stats,
)

REC = {
    "sha256": "a" * 64, "url": "https://login-example.test/signin",
    "label": "phish", "target": "ExampleBank", "date": "2025-01-15",
    "lang": "en", "lang_score": 0.99,
}
BENIGN = {
    "sha256": "b" * 64, "url": "https://example.test/",
    "label": "benign", "target": "", "date": "2025-01-16",
    "lang": "en", "lang_score": 0.98,
}


def test_task_contracts_cover_all_six_tasks():
    assert set(TASK_CONTRACTS) == {
        "A_controlled_assessment_correctness",
        "B_historical_evidence_interpretation",
        "C_brand_attribution",
        "D_archived_visual_evidence",
        "E_generic_phishing_classification_research",
        "F_evidence_availability_uncertainty",
    }


def test_label_flip_does_not_change_assessment_input():
    _, assessment_phish, truth_phish = adapt_record(dict(REC))
    flipped = dict(REC, label="benign")
    _, assessment_benign, truth_benign = adapt_record(flipped)
    assert truth_phish.phishing_label == "phish"
    assert truth_benign.phishing_label == "benign"
    assert asdict(assessment_phish) == asdict(assessment_benign)

    # Benign without brand context: flipping the label must not manufacture eligibility.
    _, a_benign, _ = adapt_record(dict(BENIGN))
    _, a_phish, _ = adapt_record(dict(BENIGN, label="phish"))
    assert a_benign.eligible is False and a_phish.eligible is False
    assert a_benign.abstention_reason == a_phish.abstention_reason == "missing_monitored_brand_context"
    assert a_benign.monitored_brand == a_phish.monitored_brand is None


def test_adapter_eligibility_counts_and_unavailable_evidence():
    result = adapter_eligibility([REC, BENIGN])
    assert result["brand_conditioned_eligible"] == 1
    assert result["abstained"] == 1
    _, assessment, _ = adapt_record(REC)
    assert all(v["state"] == "UNAVAILABLE" for v in assessment.evidence.values())


def test_overlap_stats_detect_exact_and_family_overlap():
    a = [REC, BENIGN]
    b = [dict(REC), dict(BENIGN, sha256="c" * 64, url="https://other.test/x")]
    stats = overlap_stats(a, b)
    assert stats["sha256_overlap"] == 1
    assert stats["url_overlap"] == 1
    assert stats["target_brand_overlap"] == 1


def test_inventory_csv_duplicates_and_conflicts(tmp_path):
    path = tmp_path / "mini.csv"
    path.write_text(
        "URL,ClassLabel\nhttps://a.test/,0\nhttps://a.test/,0\nhttps://a.test/,1\nhttps://b.test/,1\n",
        encoding="utf-8")
    inv = inventory_csv(path, "URL", "ClassLabel")
    assert inv["records"] == 4
    assert inv["duplicate_url_records"] == 2
    assert inv["urls_with_conflicting_labels"] == 1
    assert inv["label_distribution"] == {"0": 2, "1": 2}


def test_manifest_roundtrip_validates(tmp_path):
    data = tmp_path / "records.jsonl"
    data.write_text(json.dumps(REC) + "\n", encoding="utf-8")
    manifest = {
        "dataset_id": "pic03-test", "version": "1.0.0",
        "dataset_type": "historical_brand_conditioned",
        "license": "CC BY 4.0", "license_evidence": "test",
        "publisher": "PIC-03 tests", "observation_period": "2025-01-15",
        "source_files": [["records.jsonl", hashlib.sha256(data.read_bytes()).hexdigest()]],
        "partitions": {"development": ["a" * 64]},
        "exclusion_rules": ["html excluded"],
    }
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    loaded = load_manifest(mpath)
    report = validate_manifest(loaded, root=str(tmp_path))
    assert report["ok"] is True
    assert loaded.dataset_id == "pic03-test"


def test_frozen_demo03a_checksum_unchanged():
    manifest = json.loads((ROOT / "docs/validation/demo-03a/manifest.json").read_text(encoding="utf-8"))
    corpus = ROOT / "docs/validation/demo-03a/corpus.jsonl"
    assert hashlib.sha256(corpus.read_bytes()).hexdigest() == dict(manifest["source_files"])["corpus.jsonl"]


def test_acquired_train_subset_manifest_if_present():
    subset = ROOT / "datasets" / "pic03" / "phreshphish_train_subset_1000.jsonl"
    manifest_path = ROOT / "datasets" / "pic03" / "manifest.json"
    if not subset.exists() or not manifest_path.exists():
        pytest.skip("PIC-03 acquired subset not present in this worktree (untracked data)")
    loaded = load_manifest(manifest_path)
    report = validate_manifest(loaded, root=str(manifest_path.parent))
    assert report["ok"] is True
    assert len(loaded.partitions["development"]) == 1000


def test_pic03_offline_paths_make_no_network_calls(monkeypatch, tmp_path):
    def _blocked(*args, **kwargs):
        raise AssertionError("network attempted in PIC-03 offline path")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    path = tmp_path / "m.csv"
    path.write_text("URL,ClassLabel\nhttps://a.test/,1\n", encoding="utf-8")
    assert inventory_csv(path, "URL", "ClassLabel")["records"] == 1
    assert adapter_eligibility([REC])["brand_conditioned_eligible"] == 1
