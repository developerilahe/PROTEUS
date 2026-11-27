"""CP9.2D framework tests (synthetic unless committed results are checked)."""
from __future__ import annotations

import json
import socket
import statistics
import time
from dataclasses import replace
from pathlib import Path

import pytest

from core.normalize import is_valid_domain

from tests.cp92b import fixtures as b_fixtures, metrics as b_metrics
from tests.cp92c import snapshot as c_snapshot

from . import benchmark, config, freeze, optimization, source_interface, taxonomy

RESULT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
FREEZE_JSON = Path(__file__).resolve().parent / "data" / "frozen_config.json"


def test_candidate_budget_enforcement() -> None:
    for budget in config.EVALUATION_BUDGETS:
        pool = optimization.generate_efficient("microsoft.com", budget)
        assert len(pool) <= min(budget, config.MAX_OPTIMIZED_POOL)


def test_deterministic_output() -> None:
    first = [item.domain for item in optimization.generate_efficient("microsoft.com")]
    second = [item.domain for item in optimization.generate_efficient("microsoft.com")]
    assert first == second


def test_candidate_family_deduplication() -> None:
    pool = optimization.generate_efficient("microsoft.com")
    by_label: dict[str, int] = {}
    for item in pool:
        label = item.domain.split(".")[0]
        by_label[label] = by_label.get(label, 0) + 1
    assert max(by_label.values()) <= config.MAX_TLD_VARIANTS_PER_LABEL
    assert len(pool) == len({item.domain for item in pool})


def test_ranking_stability() -> None:
    pool = optimization.generate_efficient("metamask.io")
    official = "metamask.io"
    first = [item.domain for item in optimization.family_balanced(pool, official, 250)]
    second = [item.domain for item in optimization.family_balanced(pool, official, 250)]
    assert first == second


def test_idna_dns_validity_and_technique_attribution() -> None:
    for item in optimization.generate_efficient("microsoft.com"):
        assert is_valid_domain(item.domain)
        assert item.technique in config.FAMILY_ALLOCATION
        assert dict(item.provenance_dict)["source"] == "experimental-permutation"


def test_source_provenance_and_timestamp_handling() -> None:
    observation = source_interface.CandidateObservation(
        domain="microsoft-login.example", source_id="offline-fixture",
        discovery_method="test", observed_at="2026-01-01T00:00:00+00:00",
        collected_at="2026-01-01T00:00:00+00:00", brand_id="microsoft",
        source_confidence="LOW", discovery_reason="fixture",
        provenance={"source": "test"},
    )
    payload = observation.to_dict()
    for key in ("source_id", "discovery_method", "observed_at", "collected_at",
                "source_confidence", "brand_id", "discovery_reason",
                "verification_status", "provenance"):
        assert key in payload
    with pytest.raises(ValueError):
        replace(observation, domain="not a domain")
    with pytest.raises(ValueError):
        replace(observation, observed_at="2026-01-01")


def test_offline_fixture_source() -> None:
    observation = source_interface.CandidateObservation(
        domain="microsoft-login.example", source_id="offline-fixture",
        discovery_method="test", observed_at="2026-01-01T00:00:00+00:00",
        collected_at="2026-01-01T00:00:00+00:00", brand_id="microsoft",
    )
    source = source_interface.OfflineFixtureSource([observation])
    assert source.observe("microsoft", "microsoft.com") == [observation]
    assert source.observe("other", "other.com") == []


def test_dataset_licensing_and_leakage_prevention(tmp_path, monkeypatch) -> None:
    payload = {
        "source": "phreshphish/phreshphish", "source_url": "x",
        "version": "phreshphish-v1.0.1", "repo_commit_sha": "x",
        "license": "UNKNOWN", "access_date": "2026-11-27",
        "filter_partial": True, "per_brand": {},
        "benign_domains": [], "positives": [],
    }
    (tmp_path / "independent_snapshot.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="license"):
        c_snapshot.load(tmp_path / "independent_snapshot.json", cp92a_data_dir=tmp_path)


def test_source_simulation_integrity() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    for cohort in payload["cohorts"].values():
        assert set(cohort["strategies"]) == {
            "A_production", "B_experimental", "C_optimized"
        }
        assert cohort["D_source_assisted"]["status"] == "NOT MEASURABLE"
        assert "label" not in cohort["D_source_assisted"]["reason"].lower() or (
            "dataset malicious labels" in cohort["D_source_assisted"]["reason"]
        )


def test_benign_overlap_and_candidate_volume_accounting() -> None:
    pool = [
        b_fixtures.candidate("acmecorpp.com"),
        b_fixtures.candidate("acmecorp.co"),
    ]
    row = b_metrics.evaluate_pool(pool, "acmecorp.com", ["acmecorpp.com"], ["acmecorp.co"])
    assert row["benign_overlap"] == [{"domain": "acmecorp.co", "rank": 1}]
    assert row["candidate_count"] == 2
    from tests.cp92b import experimental_generator
    optimized = optimization.generate_efficient("microsoft.com")
    experimental = experimental_generator.generate_experimental(
        "microsoft.com", max_candidates=2000, rank_by_similarity=False
    )
    assert 0 < len(optimized) <= len(experimental)


def test_offline_network_prohibition(monkeypatch) -> None:
    monkeypatch.setattr(benchmark, "_cohorts", lambda a, c: (
        socket.create_connection(("example.com", 80), timeout=1), []
    ))
    expected = json.loads(FREEZE_JSON.read_text(encoding="utf-8"))
    with pytest.raises(benchmark.OfflineViolation):
        benchmark.run_offline(Path("unused"), Path("unused"))
    assert callable(socket.socket.connect)


def test_freeze_integrity() -> None:
    expected = json.loads(FREEZE_JSON.read_text(encoding="utf-8"))
    assert freeze.verify(expected["file_hashes"])["status"] == "verified"
    assert expected["claims"]["frozen_before_comparison"] is True
    assert expected["verification_request_cap"] == 8


def test_taxonomy_labels_are_not_inferred_from_strings() -> None:
    row = taxonomy.classify("acmecorp-login.example", "acmecorp-login.example",
                            "acmecorp", "acmecorp.com", 0.60)
    assert "B" in row["categories"]
    assert row["content_category"] == "UNKNOWN"
    assert row["external_intelligence_category"] == "UNKNOWN"


def test_runtime_bounds() -> None:
    samples = []
    for _ in range(3):
        start = time.perf_counter()
        optimization.generate_efficient("microsoft.com")
        samples.append((time.perf_counter() - start) * 1000)
    assert statistics.median(samples) < 5000.0


@pytest.mark.skipif(not RESULT.exists(), reason="benchmark output not present")
def test_committed_results_contract() -> None:
    payload = json.loads(RESULT.read_text(encoding="utf-8"))
    assert payload["freeze"]["status"] == "verified"
    assert payload["claims"]["production_generator_changed"] is False
    assert payload["claims"]["network_requests"] == 0
    assert payload["taxonomy"]["cohorts"]["cp92a_strict_lookalikes"]["n"] == 44
    assert payload["taxonomy"]["cohorts"]["cp92c_strict_lookalikes"]["n"] == 22
    cohort = payload["cohorts"]["cp92c_strict"]
    assert cohort["D_source_assisted"]["status"] == "NOT MEASURABLE"
    assert cohort["strategies"]["C_optimized"]["summary"]["candidate_count"] < (
        cohort["strategies"]["B_experimental"]["summary"]["candidate_count"]
    )
