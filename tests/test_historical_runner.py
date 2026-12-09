"""DDI-02B.4 tests for the offline historical evaluation runner."""
from __future__ import annotations

import copy
import hashlib
import json
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evaluation.cli import main
from evaluation.datasets import DatasetValidationError
from evaluation.historical_runner import (
    ADAPTER_ID,
    HISTORICAL_TYPE,
    HistoricalRunnerError,
    synthetic_records,
)

_ENV_NAMES = (
    "PROTEUS_DATABASE_URL", "PROTEUS_MIGRATION_DATABASE_URL",
    "PROTEUS_TEST_DATABASE_URL", "PROTEUS_TEST_MIGRATION_DATABASE_URL",
    "PROTEUS_EVALUATION_ALLOW_LIVE",
)


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch):
    for name in _ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    for name in list(__import__("os").environ):
        if name.startswith("NEON_"):
            monkeypatch.delenv(name, raising=False)


def _dataset(tmp_path: Path, records: list[dict], *, partition="test") -> Path:
    root = tmp_path / "dataset"
    root.mkdir()
    jsonl = root / "records.jsonl"
    jsonl.write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
        encoding="utf-8",
    )
    digest = hashlib.sha256(jsonl.read_bytes()).hexdigest()
    manifest = {
        "dataset_id": "synthetic-historical",
        "dataset_type": HISTORICAL_TYPE,
        "version": "synthetic-v1/test/0000",
        "license": "CC BY 4.0",
        "license_evidence": "synthetic",
        "publisher": "synthetic fixture",
        "observation_period": "2024-05-06/2024-05-06",
        "source_files": [["records.jsonl", digest]],
        "partitions": {partition: ["0000.parquet"]},
        "partition_id_kind": "upstream_shard",
        "partition_files": {partition: ["records.jsonl"]},
        "adapter": ADAPTER_ID,
        "exclusion_rules": [],
        "supported_capabilities": ["offline historical record ingestion"],
        "unsupported_capabilities": ["binary precision/recall/F1"],
    }
    path = root / "manifest.json"
    path.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")
    return path


def test_manifest_to_runner_routing_and_partition_resolution(tmp_path):
    manifest = _dataset(tmp_path, synthetic_records())
    out = tmp_path / "resolve.json"
    assert main(["historical", "--manifest", str(manifest), "--resolve-only", "--out", str(out)]) == 0
    payload = json.loads(out.read_text())
    assert payload["dataset_type"] == HISTORICAL_TYPE
    assert payload["partition_resolution"]["upstream_ids"] == ["0000.parquet"]
    assert payload["partition_resolution"]["local_files"] == ["records.jsonl"]
    assert payload["checksums"]["source_files"][0]["verified"] is True
    assert "invocations" not in payload


def test_checksum_mismatch_is_rejected(tmp_path):
    manifest = _dataset(tmp_path, synthetic_records())
    jsonl = manifest.parent / "records.jsonl"
    jsonl.write_text(jsonl.read_text() + "\n", encoding="utf-8")
    with pytest.raises(DatasetValidationError):
        from evaluation.historical_runner import run
        run(manifest, resolve_only=True)


def test_unsupported_dataset_type_rejected(tmp_path):
    manifest = _dataset(tmp_path, synthetic_records())
    raw = json.loads(manifest.read_text())
    raw["dataset_type"] = "scenario"
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(HistoricalRunnerError):
        from evaluation.historical_runner import run
        run(manifest, resolve_only=True)


def test_missing_partition_mapping_rejected(tmp_path):
    manifest = _dataset(tmp_path, synthetic_records())
    raw = json.loads(manifest.read_text())
    del raw["partition_files"]
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(HistoricalRunnerError):
        from evaluation.historical_runner import run
        run(manifest, resolve_only=True)


def test_existing_components_are_invoked_and_ground_truth_isolated(tmp_path):
    from evaluation.historical_runner import run

    manifest = _dataset(tmp_path, synthetic_records())
    first = run(manifest)
    flipped = copy.deepcopy(synthetic_records())
    for record in flipped:
        if record["label"] in {"phish", "benign"}:
            record["label"] = "benign" if record["label"] == "phish" else "phish"
    second = run(manifest, synthetic_records=flipped)

    assert first["component_calls"]["core.identity.parse_url_identity"] > 0
    assert first["component_calls"]["core.normalize.is_valid_domain"] > 0
    assert first["component_calls"]["core.verification.assess_verification"] > 0
    assert first["component_calls"]["core.verification.should_emit_finding"] > 0
    assert first["invocations"] == second["invocations"]
    assert all(item["ground_truth_included"] is False for item in first["invocations"])


def test_missing_evidence_and_unsupported_capabilities(tmp_path):
    from evaluation.historical_runner import run

    result = run(_dataset(tmp_path, synthetic_records()))
    assert result["records"]["input"] == 7
    assert result["records"]["adapted"] == 5
    assert result["records"]["excluded"] == 2
    assert result["records"]["abstained"] == 1
    assert result["records"]["eligible_brand_conditioned"] == 4
    assert result["evidence"]["all_unavailable"] is True
    assert result["findings"]["emitted"] == 0
    assert result["findings"]["detection_claim"] is False
    names = {item["component"] for item in result["unsupported_capabilities"]}
    assert {"core.scoring.analyze_candidate", "binary_precision_recall_f1",
            "prospective_discovery_effectiveness"} <= names


def test_offline_only_and_reproducible_result(tmp_path, monkeypatch):
    from evaluation.historical_runner import run

    def blocked(*_args, **_kwargs):
        raise AssertionError("network call attempted")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    manifest = _dataset(tmp_path, synthetic_records())
    first = run(manifest)
    second = run(manifest)
    a = {key: value for key, value in first.items() if key != "runtime_ms"}
    b = {key: value for key, value in second.items() if key != "runtime_ms"}
    assert a == b


def test_cli_synthetic_command_is_offline(tmp_path):
    out = tmp_path / "smoke.json"
    manifest = _dataset(tmp_path, synthetic_records())
    assert main([
        "historical", "--manifest", str(manifest), "--synthetic", "--out", str(out)
    ]) == 0
    payload = json.loads(out.read_text())
    assert payload["data_kind"] == "synthetic"
    assert payload["offline"] is True
    assert payload["ground_truth"]["comparison_performed"] is False
