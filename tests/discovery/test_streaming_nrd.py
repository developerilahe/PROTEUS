"""Exact offline tests for DIE-05B bounded streaming and the NRD sample adapter."""
from __future__ import annotations

import hashlib
import importlib
import io
import json
import os
import sys
import tarfile
import tracemalloc
import zipfile
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from experiments.discovery import source_registry
from experiments.discovery.adapters import (
    STREAM_POLICY_VERSION,
    ArchivePolicyError,
    CheckpointMismatchError,
    RunStatus,
    StreamLimitError,
    StreamLimits,
    ingest_stream,
    iter_json_array_stream,
    read_snapshot_bytes,
)
from experiments.discovery.adapters import nrd_sample as nrd
from experiments.discovery.budgets import BudgetExceeded
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryOrigin,
    Freshness,
    Provenance,
)

FIXTURES = Path(__file__).parent / "fixtures"
NRD_PATH = FIXTURES / "nrd_sample.json"
METRICS_PATH = _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts" / "die05b_streaming_metrics.json"
SNAPSHOT = "2026-11-29T00:00:00Z"


def _record(index: int, domain: str | None = None, *, registration: str | None = None) -> dict:
    return {
        "domain": domain or f"d{index}.example.com",
        "source_record_id": f"nrd-{index:06d}",
        "snapshot_date": SNAPSHOT,
        **({"registration_date": registration} if registration else {}),
        "tld": "com",
    }


def _write_records(path: Path, records: list[dict]) -> None:
    path.write_text(json.dumps(records, separators=(",", ":")), encoding="utf-8")


def _write_synthetic(path: Path, count: int) -> None:
    with path.open("w", encoding="utf-8") as handle:
        handle.write("[")
        for index in range(count):
            if index:
                handle.write(",")
            handle.write(json.dumps(_record(index, registration="2026-11-28T09:00:00Z"),
                                    separators=(",", ":")))
        handle.write("]")


def _zip(path: Path, members: list[tuple[str, bytes, int]]) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name, data, mode in members:
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            archive.writestr(info, data)


# --- NRD field semantics and license gating ----------------------------------


def test_nrd_field_semantics_and_personal_whois_discarded() -> None:
    batch = nrd.parse_snapshot(NRD_PATH)
    assert batch.stats.records_read == 5
    assert batch.stats.records_rejected == 1
    assert batch.stats.names_rejected == 1
    assert batch.stats.duplicates_dropped == 1
    assert batch.stats.parse_errors == 2
    assert batch.stats.observations_emitted == len(batch) == 4

    positives = [o for o in batch if o.observation_type is nrd.NrdObservationType.NEW_REGISTRATION]
    assert len(positives) == 2
    first = next(o for o in positives if o.source_record_id == "wf-nrd-000001")
    assert first.original_entity == "brandnew.example.com"
    assert first.canonical_entity == first.canonical_hostname == "brandnew.example.com"
    assert first.registrable_domain == "example.com"
    assert first.entity_type == "domain"
    assert first.observed_at == SNAPSHOT
    assert first.availability_at == "2026-11-29T02:00:00Z"
    assert first.collected_at is None
    assert first.snapshot_id == "nrd:" + SNAPSHOT
    assert first.upstream_source_id is None
    assert first.origin is DiscoveryOrigin.INDEPENDENT_OBSERVATION
    assert first.provenance is Provenance.PROVIDER_REPORTED
    assert first.outcome is CollectionOutcome.SUCCESS_WITH_VALUE
    assert first.freshness is Freshness.CURRENT
    assert first.license_ref == "UNRESOLVED"
    assert first.is_positive_observation
    assert first.content_fingerprint == hashlib.sha256(
        "brandnew.example.com|wf-nrd-000001|2026-11-29T00:00:00Z|2026-11-28T09:00:00Z".encode()
    ).hexdigest()

    metadata = first.source_metadata
    assert metadata["feed_type"] == "NRD"
    assert metadata["registration_at"] == "2026-11-28T09:00:00Z"
    assert metadata["registration_time_source"] == "source_supplied"
    assert metadata["registration_from_download"] is False
    assert metadata["registration_from_snapshot"] is False
    assert metadata["activation_inferred_from_registration"] is False
    assert metadata["nod_noh_label"] is False
    assert metadata["first_seen_claim"] is None
    assert metadata["registry"] == "synthetic-registry.example.net"
    assert metadata["tld"] == "com"
    assert metadata["real_mode"] is False
    assert metadata["license_status"] == "UNRESOLVED"
    assert metadata["whois_personal_fields_discarded"] == 3
    assert metadata["source_metadata"] == {
        "provider": "synthetic-whois-freaks-shape",
        "feed": "nrd-gtld-sample",
        "tier": "domains-only",
    }

    second = next(o for o in positives if o.source_record_id == "wf-nrd-000002")
    assert second.source_metadata["registration_at"] is None
    assert second.source_metadata["registration_time_source"] == "not_supplied"
    assert second.observed_at == SNAPSHOT
    assert second.availability_at is None

    blob = json.dumps([o.to_dict() for o in batch])
    for forbidden in (
        "personal-data-must-be-discarded@example.invalid",
        "Personal Name Must Not Be Retained",
        "+1-555-0100",
    ):
        assert forbidden not in blob
    assert {o.observation_type.value for o in batch} == {"NEW_REGISTRATION", "FAILURE"}
    assert all(o.source_metadata["nod_noh_label"] is False for o in positives)


def test_nrd_license_gating_requires_explicit_authorization_in_real_mode() -> None:
    with pytest.raises(nrd.LicenseError):
        nrd.check_license(nrd.REAL_MODE, "UNRESOLVED", None)
    with pytest.raises(nrd.LicenseError):
        nrd.check_license(nrd.REAL_MODE, "LICENSE-B03", "  ")
    with pytest.raises(nrd.LicenseError):
        nrd.parse_snapshot(NRD_PATH, mode=nrd.REAL_MODE, license_ref="LICENSE-B03")
    with pytest.raises(ValueError):
        nrd.check_license("production", "LICENSE-B03", "authorization")

    batch = nrd.parse_snapshot(
        NRD_PATH, mode=nrd.REAL_MODE, license_ref="LICENSE-B03",
        license_authorization="owner-signed-B03",
    )
    positives = [o for o in batch if o.observation_type is nrd.NrdObservationType.NEW_REGISTRATION]
    assert len(positives) == 2
    assert all(o.license_ref == "LICENSE-B03" for o in positives)
    assert all(o.source_metadata["real_mode"] is True for o in positives)
    assert all(o.source_metadata["license_status"] == "EXPLICIT_AUTHORIZATION" for o in positives)


def test_nrd_is_registered_as_offline_unresolved() -> None:
    spec = source_registry.get_source("nrd_sample")
    assert spec.source_id == "nrd_sample"
    assert spec.category == "newly_registered_domain"
    assert spec.discovery_capability is True
    assert spec.enrichment_capability is False
    assert spec.offline_only is True
    assert spec.license_status == "UNRESOLVED"
    module = importlib.import_module(spec.adapter)
    assert callable(module.parse_snapshot)
    assert callable(module.iter_records)
    assert callable(module.stream_snapshot)
    assert "NRD" in spec.note and "NOD/NOH" in spec.note


# --- bounded streaming, dedup, ordering, checkpoints --------------------------


def test_cross_batch_dedup_and_deterministic_canonical_order(tmp_path: Path) -> None:
    records = [
        _record(1, "z.example.com"), _record(2, "a.example.com"),
        _record(1, "z.example.com"), _record(3, "m.example.com"),
        _record(4, "b.example.com"), _record(2, "a.example.com"),
        _record(5, "c.example.com"),
    ]
    path = tmp_path / "source.json"
    _write_records(path, records)
    first_out = tmp_path / "first.jsonl"
    second_out = tmp_path / "second.jsonl"
    limits = StreamLimits(max_records_per_batch=3)

    first = nrd.stream_snapshot(path, first_out, limits=limits)
    assert first.status is RunStatus.COMPLETE
    assert first.complete is True and first.source_complete is True
    assert first.silently_truncated is False
    assert first.errors == () and first.truncations == ()
    assert first.counts["records"] == 7
    assert first.counts["duplicates_dropped"] == 2
    assert first.counts["candidates"] == 5
    assert first.counts["candidates_dropped"] == 0
    assert len(first.batches) == 3
    assert [batch.records_read for batch in first.batches] == [3, 3, 1]
    assert [batch.observations_written for batch in first.batches] == [2, 2, 1]
    assert first.batches[0].first_source_record_id == "nrd-000001"

    lines = first_out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5
    domains = [json.loads(line)["canonical_entity"] for line in lines]
    assert domains == [
        "a.example.com", "z.example.com", "b.example.com", "m.example.com", "c.example.com",
    ]
    ids = [json.loads(line)["source_record_id"] for line in lines]
    assert ids == [
        "nrd-000002", "nrd-000001", "nrd-000004", "nrd-000003", "nrd-000005",
    ]

    second = nrd.stream_snapshot(path, second_out, limits=limits)
    assert second_out.read_bytes() == first_out.read_bytes()
    first_dict, second_dict = first.as_dict(), second.as_dict()
    first_dict["counts"].pop("runtime_seconds")
    second_dict["counts"].pop("runtime_seconds")
    assert second_dict == first_dict
    assert first.checkpoint["input_sha256"] == second.checkpoint["input_sha256"]
    assert first.final_input_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert first.checkpoint["policy_version"] == STREAM_POLICY_VERSION
    assert first.checkpoint["source_complete"] is True
    assert first.checkpoint["records_consumed"] == 7


def test_resume_from_checkpoint_replays_and_verifies_prefix(tmp_path: Path) -> None:
    path = tmp_path / "source.json"
    _write_records(path, [_record(i) for i in range(7)])
    full_out = tmp_path / "full.jsonl"
    full = nrd.stream_snapshot(path, full_out, limits=StreamLimits(max_records_per_batch=3))
    boundary = full.batches[1]
    checkpoint = {
        "policy_version": STREAM_POLICY_VERSION,
        "records_consumed": boundary.end_record,
        "input_sha256": boundary.input_sha256,
    }
    resumed_out = tmp_path / "resumed.jsonl"
    resumed = nrd.stream_snapshot(path, resumed_out, resume_from=checkpoint)
    assert resumed.status is RunStatus.COMPLETE and resumed.source_complete
    assert resumed.checkpoint["records_consumed"] == 7
    assert len(resumed_out.read_text(encoding="utf-8").splitlines()) == 7 - boundary.end_record

    bad = dict(checkpoint, input_sha256="0" * 64)
    bad_out = tmp_path / "bad.jsonl"
    bad_report = nrd.stream_snapshot(path, bad_out, resume_from=bad)
    assert bad_report.status is RunStatus.FAILED
    assert bad_report.complete is False and bad_report.source_complete is False
    assert any("CheckpointMismatchError" in error for error in bad_report.errors)
    assert bad_out.read_bytes() == b""
    with pytest.raises(ValueError):
        nrd.stream_snapshot(path, bad_out, resume_from={"policy_version": "wrong"})


def test_cancellation_and_record_limit_are_explicit(tmp_path: Path) -> None:
    path = tmp_path / "source.json"
    _write_records(path, [_record(i) for i in range(6)])
    cancelled_out = tmp_path / "cancelled.jsonl"
    cancelled = nrd.stream_snapshot(
        path, cancelled_out, cancel=lambda: True, limits=StreamLimits(max_records_per_batch=2)
    )
    assert cancelled.status is RunStatus.CANCELLED
    assert cancelled.complete is False and cancelled.source_complete is False
    assert cancelled.counts["records"] == 0
    assert cancelled_out.read_bytes() == b""
    with pytest.raises(BudgetExceeded):
        cancelled.require_complete()

    limited_out = tmp_path / "limited.jsonl"
    limited = nrd.stream_snapshot(
        path, limited_out, limits=StreamLimits(max_total_records=3, max_records_per_batch=2)
    )
    assert limited.status is RunStatus.INCOMPLETE
    assert limited.complete is False and limited.source_complete is False
    assert limited.counts["records"] == 3
    assert len(limited.batches) == 2
    assert [event.field for event in limited.truncations] == ["records"]
    assert limited.truncations[0].limit == 3
    assert len(limited_out.read_text(encoding="utf-8").splitlines()) == 3


def test_byte_limits_and_per_batch_bytes_are_separate(tmp_path: Path) -> None:
    path = tmp_path / "source.json"
    _write_records(path, [_record(i) for i in range(6)])
    out = tmp_path / "out.jsonl"

    record_limited = nrd.stream_snapshot(
        path, out, limits=StreamLimits(max_record_bytes=40)
    )
    assert record_limited.status is RunStatus.INCOMPLETE
    assert [event.field for event in record_limited.truncations] == ["record_bytes"]

    input_limited = nrd.stream_snapshot(
        path, out, limits=StreamLimits(max_total_input_bytes=20)
    )
    assert input_limited.status is RunStatus.INCOMPLETE
    assert [event.field for event in input_limited.truncations] == ["input_bytes"]

    output_limited = nrd.stream_snapshot(
        path, out, limits=StreamLimits(
            max_total_output_bytes=1, max_batch_bytes=1, max_records_per_batch=2
        )
    )
    assert output_limited.status is RunStatus.INCOMPLETE
    assert [event.field for event in output_limited.truncations] == ["output_bytes"]
    assert out.read_bytes() == b""

    batched = nrd.stream_snapshot(
        path, out, limits=StreamLimits(max_batch_bytes=300, max_records_per_batch=6)
    )
    assert batched.status is RunStatus.COMPLETE and batched.complete
    assert len(batched.batches) > 1
    assert batched.truncations == ()
    assert batched.counts["output_bytes"] == sum(batch.output_bytes for batch in batched.batches)

    with pytest.raises(ValueError):
        StreamLimits(max_records_per_batch=11, max_total_records=10)
    with pytest.raises(ValueError):
        StreamLimits(max_records_per_batch=0)


def test_malformed_input_is_reported_failed_not_complete(tmp_path: Path) -> None:
    path = tmp_path / "malformed.json"
    path.write_text('[{"domain": "a.example.com"},]', encoding="utf-8")
    out = tmp_path / "out.jsonl"
    report = nrd.stream_snapshot(path, out)
    assert report.status is RunStatus.FAILED
    assert report.complete is False and report.source_complete is False
    assert report.errors and "trailing comma" in report.errors[0]
    partial = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(partial) == 1
    assert partial[0]["outcome"] == "FAILED"
    assert partial[0]["source_metadata"]["parse_error"] == "missing_source_record_id"


# --- archive policy -----------------------------------------------------------


def test_archives_refused_by_default_and_safe_in_test_mode(tmp_path: Path) -> None:
    payload = json.dumps([_record(1)], separators=(",", ":")).encode("utf-8")
    safe_zip = tmp_path / "safe.zip"
    _zip(safe_zip, [("snapshot.json", payload, 0o644)])

    with pytest.raises(ArchivePolicyError):
        read_snapshot_bytes(safe_zip)
    out = tmp_path / "out.jsonl"
    refused = nrd.stream_snapshot(safe_zip, out)
    assert refused.status is RunStatus.FAILED
    assert any("archives are refused" in error for error in refused.errors)

    accepted = nrd.stream_snapshot(safe_zip, out, allow_archives=True)
    assert accepted.status is RunStatus.COMPLETE and accepted.complete
    assert len(out.read_text(encoding="utf-8").splitlines()) == 1

    traversal = tmp_path / "traversal.zip"
    _zip(traversal, [("../evil.json", payload, 0o644)])
    with pytest.raises(ArchivePolicyError):
        read_snapshot_bytes(traversal, allow_archives=True)
    assert not (tmp_path / "evil.json").exists()

    executable = tmp_path / "executable.zip"
    _zip(executable, [("snapshot.json", payload, 0o755)])
    with pytest.raises(ArchivePolicyError):
        read_snapshot_bytes(executable, allow_archives=True)

    symlink = tmp_path / "symlink.zip"
    _zip(symlink, [("snapshot.json", b"", 0o120777)])
    with pytest.raises(ArchivePolicyError):
        read_snapshot_bytes(symlink, allow_archives=True)

    tar_path = tmp_path / "traversal.tar.gz"
    with tarfile.open(tar_path, "w:gz") as archive:
        info = tarfile.TarInfo("../evil.json")
        data = io.BytesIO(payload)
        info.size = len(payload)
        archive.addfile(info, data)
    with pytest.raises(ArchivePolicyError):
        read_snapshot_bytes(tar_path, allow_archives=True)

    many = tmp_path / "many.zip"
    _zip(many, [("a.json", b"[]", 0o644), ("b.json", b"[]", 0o644)])
    with pytest.raises(StreamLimitError) as exc:
        read_snapshot_bytes(many, allow_archives=True,
                            limits=StreamLimits(max_archive_entries=1))
    assert exc.value.field == "archive_entries"

    with pytest.raises(StreamLimitError) as exc:
        read_snapshot_bytes(safe_zip, allow_archives=True,
                            limits=StreamLimits(max_archive_decompressed_bytes=8))
    assert exc.value.field in {"archive_decompressed_bytes", "archive_member_bytes"}


# --- large-scale streaming ----------------------------------------------------


def test_100k_records_stream_with_bounded_memory(tmp_path: Path) -> None:
    path = tmp_path / "hundredk.json"
    _write_synthetic(path, 100_000)
    out = tmp_path / "hundredk.jsonl"
    limits = StreamLimits(max_records_per_batch=2_000, max_total_records=100_000)
    tracemalloc.start()
    try:
        report = nrd.stream_snapshot(path, out, limits=limits)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert report.status is RunStatus.COMPLETE
    assert report.complete is True and report.source_complete is True
    assert report.counts["records"] == 100_000
    assert report.counts["candidates"] == 250
    assert report.counts["candidates_dropped"] == 99_750
    assert len(report.batches) == 50
    assert len(out.read_text(encoding="utf-8").splitlines()) == 100_000
    assert peak < 64 * 1024 * 1024
    assert report.counts["input_bytes"] == path.stat().st_size
    assert report.checkpoint["records_consumed"] == 100_000


@pytest.mark.skipif(os.environ.get("DIE05B_RUN_1M") != "1", reason="opt-in 1M synthetic streaming")
def test_1m_records_stream_when_explicitly_enabled(tmp_path: Path) -> None:
    path = tmp_path / "million.json"
    _write_synthetic(path, 1_000_000)
    out = tmp_path / "million.jsonl"
    limits = StreamLimits(max_records_per_batch=5_000, max_total_records=1_000_000)
    report = nrd.stream_snapshot(path, out, limits=limits)
    assert report.complete is True and report.source_complete is True
    assert report.counts["records"] == 1_000_000
    assert len(report.batches) == 200
    assert len(out.read_text(encoding="utf-8").splitlines()) == 1_000_000


def test_streaming_metrics_artifact_is_measured_and_explicit() -> None:
    artifact = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    assert artifact["checkpoint"] == "DIE-05B"
    assert artifact["result_kind"] == "synthetic_controlled"
    assert artifact["offline"] is True
    assert set(artifact["measurements"]) == {"1000", "10000", "100000", "1000000"}
    for key in ("1000", "10000", "100000"):
        measurement = artifact["measurements"][key]
        assert measurement["records_requested"] == int(key)
        assert measurement["observations_written"] == int(key)
        assert measurement["records_per_second"] > 0
        assert measurement["peak_memory_bytes"] > 0
        assert measurement["input_bytes"] > 0
        assert measurement["output_bytes"] > 0
        assert measurement["batch_count"] == int(key) // measurement["records_per_batch"]
        assert measurement["truncations"] == []
        assert measurement["complete"] is True
        assert measurement["source_complete"] is True
        assert measurement["silently_truncated"] is False
        assert measurement["synthetic"] is True

    blocked = artifact["measurements"]["1000000"]
    # Honest partial execution: a bounded run was stopped at the experiment
    # deadline. Partial measurements are retained rather than fabricated or
    # discarded; the run is explicitly incomplete and not source-complete.
    assert blocked["status"] in {"BLOCKED", "INCOMPLETE"}
    assert blocked["records_requested"] == 1_000_000
    assert blocked["observations_written"] < 1_000_000
    assert blocked["complete"] is False and blocked["source_complete"] is False
    assert blocked["silently_truncated"] is False
    evidence = blocked["measured_evidence"]
    assert evidence["completed_population"] == "100000"
    assert evidence["records_per_second"] > 0
    assert evidence["peak_memory_bytes"] > 0
    assert evidence["complete"] is True
    assert "not claimed" in evidence["note"]
