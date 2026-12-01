"""CP9.2A framework tests. Synthetic fixtures only; no real-world claims."""
from __future__ import annotations

import socket
from dataclasses import replace
from pathlib import Path

import pytest

from core.intelligence.evidence import CollectionStatus

from . import (
    candidate_eval,
    dataset,
    evidence_eval,
    fixtures,
    manifest,
    metrics,
    runner,
    schema,
)


def test_license_approval_is_explicit() -> None:
    assert manifest.approved("zenodo-8041387") is True
    assert manifest.approved("phishtank") is False
    assert manifest.approved("openphish") is False
    assert manifest.approved("urlhaus") is False
    assert manifest.approved("tranco") is False
    assert manifest.approved("phishvn") is False
    assert manifest.approved("nonexistent") is False


def test_unapproved_source_cannot_be_loaded() -> None:
    original = manifest.approved
    manifest.approved = lambda source_id: False  # type: ignore[assignment]
    try:
        with pytest.raises(RuntimeError, match="not license-approved"):
            dataset.load_samples(Path("unused"))
    finally:
        manifest.approved = original  # type: ignore[assignment]


def test_timestamp_parsing_and_normalization() -> None:
    assert schema.parse_utc("2023-05-01T12:00:00Z") is not None
    assert schema.parse_utc("null") is None
    assert schema.parse_utc("not-a-date") is None
    assert schema.normalize_timestamp("2023-05-01T12:00:00Z") == (
        "2023-05-01T12:00:00+00:00"
    )


def test_schema_validation_rejects_bad_samples() -> None:
    good = fixtures.sample("acmecorpp.com")
    assert schema.validate_sample(good, cutoff=fixtures.CUTOFF) == []
    assert "invalid_domain" in schema.validate_sample(
        replace(good, domain="not a domain"), cutoff=fixtures.CUTOFF
    )
    assert "invalid_label" in schema.validate_sample(
        replace(good, label="MALICIOUS"), cutoff=fixtures.CUTOFF
    )
    assert "temporal_leakage" in schema.validate_sample(
        replace(good, observed_at="2024-01-01T00:00:00+00:00"),
        cutoff=fixtures.CUTOFF,
    )
    assert "missing_observed_at" in schema.validate_sample(
        replace(good, observed_at=None), cutoff=fixtures.CUTOFF
    )
    assert "phishing_without_brand" in schema.validate_sample(
        replace(good, brand_id=None), cutoff=fixtures.CUTOFF
    )
    assert "license_not_approved" in schema.validate_sample(
        replace(good, license_status=manifest.CONDITIONAL), cutoff=fixtures.CUTOFF
    )


def test_duplicates_and_conflicting_labels_are_handled() -> None:
    one = fixtures.sample("acmecorpp.com")
    duplicate = replace(one, historical=schema.HistoricalEvidence())
    benign = fixtures.sample("acmecorpp.com", label=schema.BENIGN, brand=None)
    result = schema.validate_samples([one, duplicate, benign], cutoff=fixtures.CUTOFF)
    assert result["conflicting_domains"] == ["acmecorpp.com"]
    assert result["samples"] == []
    assert result["duplicates_removed"] == 0  # conflicts take precedence

    no_conflict = schema.validate_samples([one, duplicate], cutoff=fixtures.CUTOFF)
    assert len(no_conflict["samples"]) == 1
    assert no_conflict["duplicates_removed"] == 1


def test_confusion_metrics_and_zero_denominators() -> None:
    result = metrics.confusion([
        (True, True), (True, False), (False, True), (False, False),
    ])
    assert (result["tp"], result["fp"], result["tn"], result["fn"]) == (1, 1, 1, 1)
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5
    assert result["false_positive_rate"] == 0.5
    assert result["f1"] == 0.5

    empty = metrics.confusion([])
    assert empty["precision"] is None
    assert empty["recall"] is None
    assert metrics.wilson_interval(0, 0) is None
    low, high = metrics.wilson_interval(0, 100)
    assert 0.0 <= low <= high <= 1.0


def test_ranking_metrics_handle_missing_and_ties() -> None:
    result = metrics.recall_at([0, 250, None], 250)
    assert result["hits"] == 1
    assert result["generated"] == 2
    assert result["recall"] == pytest.approx(1 / 3)
    assert result["generation_coverage"] == pytest.approx(2 / 3)
    assert result["mean_reciprocal_rank"] is not None
    assert metrics.recall_at([], 250)["recall"] is None


def test_task_a_scope_is_decided_before_generation() -> None:
    samples = list(fixtures.SAMPLES)
    scoped, counts = candidate_eval.scope_samples(samples)
    names = {item.sample.domain for item in scoped}
    assert "acmecorpp.com" in names
    assert "random-abused.example" not in names
    assert counts["phishing_subdomain_shared_hosting"] == 1
    assert counts["lookalike_eligible"] == len(scoped)


def test_replay_does_not_use_dataset_label() -> None:
    phishing = fixtures.sample("acmecorpp.com", label=schema.PHISHING)
    benign = replace(phishing, label=schema.BENIGN)
    kwargs = {"generated": {}, "cutoff": fixtures.CUTOFF}
    first = evidence_eval.replay_one(phishing, **kwargs)
    second = evidence_eval.replay_one(benign, **kwargs)
    for key in (
        "primary_tier", "risk_score", "verification_eligible",
        "observation_class", "observation_count", "evidence_sources",
    ):
        assert first[key] == second[key]


def test_replay_marks_historical_evidence_and_respects_cutoff() -> None:
    row = evidence_eval.replay_one(
        fixtures.sample("acmecorpp.com"), generated={}, cutoff=fixtures.CUTOFF
    )
    assert row["observation_class"] == "HISTORICAL_OBSERVATION"
    assert row["observation_count"] > 0


def test_offline_guard_blocks_network_and_restores_sockets(monkeypatch) -> None:
    def fake_load(data_dir):
        with pytest.raises(runner.OfflineViolation):
            socket.create_connection(("example.com", 80), timeout=1)
        return {"samples": []}

    monkeypatch.setattr(dataset, "load_samples", fake_load)
    monkeypatch.setattr(candidate_eval, "evaluate", lambda samples: {"recall_at_250": {}})
    monkeypatch.setattr(evidence_eval, "evaluate", lambda samples: {"task_d_stage_attribution": {}})
    payload = runner.run_offline(Path("unused"))
    assert payload["mode"] == "offline-approved-historical-dataset"
    assert callable(socket.socket.connect)
    assert callable(socket.create_connection)


def test_runner_is_reproducible_with_identical_inputs(monkeypatch) -> None:
    monkeypatch.setattr(dataset, "load_samples", lambda path: {"samples": list(fixtures.SAMPLES)})
    monkeypatch.setattr(candidate_eval, "evaluate", lambda samples: {"n": len(samples)})
    monkeypatch.setattr(evidence_eval, "evaluate", lambda samples: {"n": len(samples)})
    first = runner.run_offline(Path("unused"))
    second = runner.run_offline(Path("unused"))
    assert first["schema_version"] == second["schema_version"] == runner.SCHEMA_VERSION
    assert first["tasks"] == second["tasks"]
    assert first["claims"]["trained_or_tuned_on_this_dataset"] is False


DATA_DIR = Path(
    __import__("os").environ.get(
        "PROTEUS_CP92A_DATA_DIR",
        str(dataset.DEFAULT_DATA_DIR),
    )
)


@pytest.mark.skipif(
    not (DATA_DIR / "phishing.csv").exists(),
    reason="approved raw snapshot not present in this environment",
)
def test_real_snapshot_benchmark_contract() -> None:
    payload = runner.run_offline(DATA_DIR)
    assert payload["dataset"]["accepted_count"] > 0
    assert payload["dataset"]["snapshot_sha256"]
    assert manifest.approved(payload["dataset"]["source_id"])
    task_a = payload["tasks"]["A"]
    assert task_a["recall_at_250"]["eligible"] > 0
    assert 0.0 <= task_a["recall_at_250"]["recall"] <= 1.0
    classification = payload["tasks"]["B_C_D"]["task_c_classification"]
    assert classification["escalation_confusion"]["classification_population"] > 0
    assert sum(payload["tasks"]["B_C_D"]["task_d_stage_attribution"].values()) >= 0
    assert all(
        item["decision"] != manifest.UNKNOWN
        for item in payload["license_manifest"]
    )
    assert CollectionStatus.OBSERVED.value == "OBSERVED"
