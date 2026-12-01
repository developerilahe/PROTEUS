"""Manifest verification, record loading, CLI errors and offline enforcement."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import socket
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

from die02_evaluation import cli
from die02_evaluation.contracts import EvaluationRecord
from die02_evaluation.datasets import (
    DatasetValidationError,
    build_manifest,
    list_datasets,
    load_manifest,
    load_records,
    validate_manifest,
)
from die02_evaluation.offline import OfflineViolation, assert_no_live_collection, offline_boundary

MANIFEST_FIELDS = {
    "license": "synthetic-only",
    "license_evidence": "internal-fixture",
    "publisher": "die02-tests",
    "observation_period": "2026-01/2026-02",
}


@pytest.fixture(autouse=True)
def _no_external_database_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests stay hermetic even if the developer shell exports DB variables."""
    for name in list(os.environ):
        if name.startswith("NEON_") or name in {
            "PROTEUS_DATABASE_URL", "PROTEUS_MIGRATION_DATABASE_URL",
            "PROTEUS_TEST_DATABASE_URL", "PROTEUS_TEST_MIGRATION_DATABASE_URL",
            "PROTEUS_EVALUATION_ALLOW_LIVE",
        }:
            monkeypatch.delenv(name, raising=False)


def _payload(record_id: str = "r1", **overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "record_id": record_id,
        "dataset_id": "synthetic",
        "entity_type": "domain",
        "entity": f"{record_id}.example",
        "canonical_entity": f"{record_id}.example",
        "source_id": "fixture",
        "threat_labels": ["BENIGN"],
        "partition": "development",
    }
    data.update(overrides)
    return data


def _write_records(directory: Path, *, filename: str = "records.jsonl", count: int = 2) -> Path:
    path = directory / filename
    path.write_text(
        "".join(json.dumps(_payload(f"r{i}")) + "\n" for i in range(1, count + 1)),
        encoding="utf-8",
    )
    return path


def _manifest_dict(directory: Path) -> dict[str, object]:
    path = directory / "records.jsonl"
    return {
        "dataset_id": "synthetic",
        "version": "1.0",
        **MANIFEST_FIELDS,
        "source_files": [[
            "records.jsonl", hashlib.sha256(path.read_bytes()).hexdigest()
        ]],
        "partitions": {"development": ["r1", "r2"]},
        "exclusion_rules": ["no-restricted-raw-data"],
    }


def _write_manifest(directory: Path) -> Path:
    path = directory / "manifest.json"
    path.write_text(json.dumps(_manifest_dict(directory)), encoding="utf-8")
    return path


def test_build_manifest_hashes_files_and_ignores_unmatched(tmp_path: Path) -> None:
    _write_records(tmp_path)
    (tmp_path / "extra.json").write_text(
        json.dumps([_payload("r3")]), encoding="utf-8"
    )
    (tmp_path / "restricted.csv").write_text("secret,raw\n", encoding="utf-8")
    manifest = build_manifest(
        tmp_path, dataset_id="synthetic", patterns=("*.jsonl", "*.json"), **MANIFEST_FIELDS
    )
    assert [rel for rel, _ in manifest.source_files] == ["extra.json", "records.jsonl"]
    for rel, digest in manifest.source_files:
        assert digest == hashlib.sha256((tmp_path / rel).read_bytes()).hexdigest()
    assert all("restricted.csv" not in rel for rel, _ in manifest.source_files)
    assert all(len(digest) == 64 for _, digest in manifest.source_files)


def test_validate_manifest_accepts_verified_hashes(tmp_path: Path) -> None:
    _write_records(tmp_path)
    path = _write_manifest(tmp_path)
    report = validate_manifest(path)
    assert report["ok"] is True
    assert report["errors"] == []
    assert report["credentials_free"] is True
    assert report["files"][0]["verified"] is True
    assert report["dataset_id"] == "synthetic"


def test_validate_manifest_rejects_missing_file_and_hash_mismatch(tmp_path: Path) -> None:
    _write_records(tmp_path)
    manifest = _manifest_dict(tmp_path)
    manifest["source_files"].append(["missing.jsonl", "a" * 64])  # type: ignore[union-attr]
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    report = validate_manifest(tmp_path / "manifest.json")
    assert report["ok"] is False
    assert any("missing source file" in error for error in report["errors"])

    manifest["source_files"] = [["records.jsonl", "0" * 64]]
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    report = validate_manifest(tmp_path / "manifest.json")
    assert report["ok"] is False
    assert any("SHA-256 mismatch" in error for error in report["errors"])


@pytest.mark.parametrize("bad_path", ["/etc/passwd", "../secret.jsonl", "C:\\secret.jsonl"])
def test_load_manifest_rejects_unsafe_paths(tmp_path: Path, bad_path: str) -> None:
    _write_records(tmp_path)
    data = _manifest_dict(tmp_path)
    data["source_files"] = [[bad_path, "a" * 64]]  # type: ignore[assignment]
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="unsafe source_files path"):
        load_manifest(path)


def test_load_manifest_requires_sha256_and_rejects_credentials(tmp_path: Path) -> None:
    _write_records(tmp_path)
    data = _manifest_dict(tmp_path)
    data["source_files"] = [["records.jsonl", "not-a-hash"]]  # type: ignore[assignment]
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="SHA-256"):
        load_manifest(path)

    data["source_files"] = [["records.jsonl", "a" * 64]]  # type: ignore[assignment]
    data["NEON_DATABASE_URL"] = "postgresql://user:pw@neon.example/db"  # type: ignore[assignment]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="credential field"):
        load_manifest(path)

    data.pop("NEON_DATABASE_URL")
    data["notes"] = "connect via postgresql://user:pw@example/db"  # type: ignore[assignment]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="connection details"):
        load_manifest(path)


def test_load_records_jsonl_json_and_partition_filter(tmp_path: Path) -> None:
    _write_records(tmp_path, count=2)
    (tmp_path / "more.json").write_text(
        json.dumps({"records": [_payload("r3", partition="validation")]}),
        encoding="utf-8",
    )
    manifest = build_manifest(
        tmp_path, dataset_id="synthetic", patterns=("*.jsonl", "*.json"), **MANIFEST_FIELDS
    )
    records = load_records(tmp_path, manifest=manifest)
    assert len(records) == 3
    assert all(isinstance(record, EvaluationRecord) for record in records)
    assert [record.record_id for record in load_records(tmp_path, manifest=manifest,
                                                        partitions=("validation",))] == ["r3"]
    single = load_records(tmp_path / "records.jsonl")
    assert [record.record_id for record in single] == ["r1", "r2"]


@pytest.mark.parametrize("bad_field", [
    {"threat_labels": ["NOT_A_LABEL"]},
    {"entity_type": "ip_address"},
    {"partition": "production"},
    {"brand_association": "PROBABLY"},
    {"unexpected_field": 1},
])
def test_load_records_rejects_invalid_labels_and_fields(
    tmp_path: Path, bad_field: dict[str, object]
) -> None:
    path = tmp_path / "records.jsonl"
    path.write_text(json.dumps(_payload("r1", **bad_field)) + "\n", encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="record 1 rejected"):
        load_records(path)


def test_load_records_rejects_malformed_json_and_missing_path(tmp_path: Path) -> None:
    path = tmp_path / "records.jsonl"
    path.write_text("not json\n", encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="invalid JSON"):
        load_records(path)
    with pytest.raises(DatasetValidationError, match="not found"):
        load_records(tmp_path / "absent.jsonl")


def test_load_records_refuses_bad_manifest_hashes(tmp_path: Path) -> None:
    path = _write_records(tmp_path)
    manifest = _manifest_dict(tmp_path)
    manifest["source_files"] = [["records.jsonl", "0" * 64]]  # type: ignore[assignment]
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(DatasetValidationError, match="manifest verification failed"):
        load_records(path, manifest=manifest_path)


def test_list_datasets_handles_absent_and_present_roots(tmp_path: Path) -> None:
    assert list_datasets(tmp_path / "absent") == []
    _write_records(tmp_path)
    _write_manifest(tmp_path)
    summaries = list_datasets(tmp_path)
    assert len(summaries) == 1
    assert summaries[0]["dataset_id"] == "synthetic"
    assert summaries[0]["source_files"] == ["records.jsonl"]
    assert summaries[0]["ok"] is True


def test_offline_boundary_blocks_sockets_and_restores_on_exit() -> None:
    original = socket.socket.connect
    with offline_boundary():
        with pytest.raises(OfflineViolation, match="must not open network"):
            socket.socket().connect(("127.0.0.1", 65530))
        with pytest.raises(OfflineViolation, match="must not open network"):
            socket.create_connection(("127.0.0.1", 65530))
    assert socket.socket.connect is original


@pytest.mark.parametrize("env_name", ["NEON_DATABASE_URL", "NEON_PROJECT_ID"])
def test_offline_boundary_rejects_neon_environment(
    monkeypatch: pytest.MonkeyPatch, env_name: str
) -> None:
    monkeypatch.setenv(env_name, "configured")
    with pytest.raises(OfflineViolation, match="external database configuration"):
        with offline_boundary():
            pass


def test_offline_boundary_rejects_database_url_and_live_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PROTEUS_DATABASE_URL", "postgresql://localhost/proteus")
    with pytest.raises(OfflineViolation, match="database configuration present"):
        with offline_boundary():
            pass
    monkeypatch.delenv("PROTEUS_DATABASE_URL")
    monkeypatch.setenv("PROTEUS_EVALUATION_ALLOW_LIVE", "1")
    with pytest.raises(OfflineViolation, match="live evaluation is not authorized"):
        assert_no_live_collection()


def test_cli_unknown_and_missing_suite_report_clear_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    records = _write_records(tmp_path, count=1)
    assert cli.main(["run", "--suite", "B99", "--records", str(records), "--offline"]) == 2
    assert "unknown suite 'B99'" in capsys.readouterr().err

    monkeypatch.setitem(cli.SUITE_MODULES, "B1", "absent_suite_for_test")
    assert cli.main(["run", "--suite", "B1", "--records", str(records), "--offline"]) == 2
    error = capsys.readouterr().err
    assert "B1 is unavailable" in error
    assert "absent_suite_for_test" in error
    assert "Traceback" not in error


def test_cli_validate_and_list_emit_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_records(tmp_path)
    manifest = _write_manifest(tmp_path)
    assert cli.main(["validate", "--manifest", str(manifest)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert cli.main(["list", "--root", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["count"] == 1
