"""Manifest registration tests for the PhreshPhish historical shard."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evaluation.datasets import (
    DatasetValidationError,
    list_datasets,
    load_manifest,
    validate_manifest,
)

MANIFEST = ROOT / "datasets" / "ddi02" / "manifest.json"


def test_historical_manifest_is_registered_with_type_and_limitations():
    manifests = [m for m in list_datasets(ROOT / "datasets") if m.get("dataset_id") == "phreshphish-historical-test-shard"]
    assert len(manifests) == 1
    entry = manifests[0]
    assert entry["ok"] is True
    assert entry["dataset_type"] == "historical_brand_conditioned"
    assert entry["partitions"] == {"test": ["0000.parquet"]}
    assert "binary precision/recall/F1" in entry["unsupported_capabilities"]


def test_manifest_checksum_and_partition_integrity():
    report = validate_manifest(MANIFEST)
    assert report["ok"] is True
    assert report["files"][0]["verified"] is True
    parsed = load_manifest(MANIFEST)
    assert parsed.partitions["test"] == ["0000.parquet"]


def test_checksum_mismatch_is_rejected(tmp_path):
    payload = json.loads(MANIFEST.read_text())
    payload["source_files"] = [[payload["source_files"][0][0], "0" * 64]]
    bad = tmp_path / "manifest.json"
    bad.write_text(json.dumps(payload))
    report = validate_manifest(bad, root=MANIFEST.parent)
    assert report["ok"] is False
    assert any("SHA-256 mismatch" in error for error in report["errors"])


def test_invalid_manifest_missing_fields_rejected(tmp_path):
    bad = tmp_path / "manifest.json"
    bad.write_text(json.dumps({"dataset_id": "x"}))
    with pytest.raises(DatasetValidationError):
        load_manifest(bad)


def test_unsupported_dataset_type_rejected(tmp_path):
    payload = json.loads(MANIFEST.read_text())
    payload["dataset_type"] = "unknown_type"
    bad = tmp_path / "manifest.json"
    bad.write_text(json.dumps(payload))
    with pytest.raises(DatasetValidationError):
        load_manifest(bad)
