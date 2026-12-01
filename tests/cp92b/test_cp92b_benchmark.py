"""CP9.2B framework tests. Synthetic fixtures unless a raw snapshot is present."""
from __future__ import annotations

import json
import os
import socket
import statistics
import time
from dataclasses import replace
from pathlib import Path

import pytest

from core import permutations as production
from core.normalize import is_valid_domain, registrable_domain, to_ascii

from tests.cp92a import dataset, fixtures as cp92a_fixtures

from . import benchmark, experimental_generator, failure_analysis, fixtures, metrics, ranking

DATA_DIR = Path(os.environ.get("PROTEUS_CP92A_DATA_DIR", str(dataset.DEFAULT_DATA_DIR)))
BENCHMARK_JSON = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
CP92A_JSON = (
    Path(__file__).resolve().parents[1] / "cp92a" / "data" / "baseline_results.json"
)


def test_deterministic_experimental_generation() -> None:
    first = experimental_generator.generate_experimental(fixtures.BRAND)
    second = experimental_generator.generate_experimental(fixtures.BRAND)
    assert [item.domain for item in first] == [item.domain for item in second]
    assert [item.technique for item in first] == [item.technique for item in second]


@pytest.mark.parametrize("limit", (50, 100, 250, 500, 1000, 2000))
def test_budget_enforcement(limit: int) -> None:
    result = experimental_generator.generate_experimental(fixtures.BRAND, limit)
    assert len(result) <= limit


def test_technique_caps() -> None:
    counts: dict[str, int] = {}
    for item in experimental_generator.generate_experimental(
        fixtures.BRAND, max_candidates=10_000
    ):
        counts[item.technique] = counts.get(item.technique, 0) + 1
    for technique, count in counts.items():
        assert technique in experimental_generator.TECHNIQUES
        assert count <= experimental_generator.TECHNIQUES[technique][2]


def test_idna_validity_and_ascii_form() -> None:
    for item in experimental_generator.generate_experimental(fixtures.BRAND):
        assert is_valid_domain(item.domain)
        assert item.ascii_form == to_ascii(item.domain)
        assert item.ascii_form.lower() == item.ascii_form


def test_public_suffix_handling() -> None:
    label, tld = production._base_brand("anz.com.au")
    assert (label, tld) == ("anz", "com.au")
    pool = experimental_generator.generate_experimental("anz.com.au")
    assert pool
    assert registrable_domain("anz.org") == "anz.org"
    assert all(
        item.domain.endswith(".com.au") for item in pool
        if item.technique in {
            "exp_letter_substitution", "exp_adjacent_affix", "exp_token_composition"
        }
    )


def test_duplicate_elimination() -> None:
    domains = [
        item.domain for item in
        experimental_generator.generate_experimental(fixtures.BRAND, 10_000)
    ]
    assert len(domains) == len(set(domains))


def test_technique_provenance() -> None:
    for item in experimental_generator.generate_experimental(fixtures.BRAND):
        prov = item.provenance_dict
        assert item.technique in experimental_generator.TECHNIQUES
        assert prov["source"] == "experimental-permutation"
        assert prov["technique"] == item.technique
        assert prov["rule"] == item.rule


def test_ranking_stability_and_no_label_feature() -> None:
    pool = [
        fixtures.candidate("acmecorpp.com", "exp_letter_substitution", 60),
        fixtures.candidate("acmecorp-login.com", "exp_adjacent_affix", 55),
        fixtures.candidate("acmecorp.co", "exp_tld_swap", 60),
    ]
    for strategy in ranking.STRATEGIES:
        first = [item.domain for item in ranking.apply(pool, fixtures.BRAND, strategy)]
        assert first == [item.domain for item in
                         ranking.apply(pool, fixtures.BRAND, strategy)]
        labelled = [
            replace(item, provenance=item.provenance + (("dataset_label", "PHISHING"),))
            for item in pool
        ]
        assert first == [item.domain for item in
                         ranking.apply(labelled, fixtures.BRAND, strategy)]


def test_benign_overlap_metrics() -> None:
    pool = [
        fixtures.candidate("acmecorpp.com"),
        fixtures.candidate("acmecorp.co"),
    ]
    result = metrics.evaluate_pool(pool, fixtures.BRAND, ["acmecorpp.com"], ["acmecorp.co"])
    assert result["benign_overlap"] == [{"domain": "acmecorp.co", "rank": 1}]
    assert "false_positive_rate" not in result
    aggregate = metrics.aggregate([result])
    assert aggregate["benign_overlap"] == 1
    assert aggregate["recall_at_250"]["hits"] == 1


def test_brand_level_split_integrity() -> None:
    brands = ("microsoft.com", "metamask.io", "whatsapp.com", "coinbase.com")
    partitions = {name: set() for name in ("development", "evaluation")}
    for official in brands:
        partitions["evaluation" if benchmark._split(official) == "evaluation"
                   else "development"].add(official)
    assert partitions["development"] | partitions["evaluation"] == set(brands)
    assert not partitions["development"] & partitions["evaluation"]
    assert benchmark._split("microsoft.com") == benchmark._split("microsoft.com")


def test_offline_network_prohibition(monkeypatch) -> None:
    original = dataset.load_samples

    def fake_load(path):
        socket.create_connection(("example.com", 80), timeout=1)
        return {
            "samples": [], "source_id": "zenodo-8041387",
            "snapshot_sha256": "synthetic",
            "cutoff": "2023-07-02T00:00:00+00:00",
            "duplicates_removed": 0, "conflicting_domains": [],
        }

    monkeypatch.setattr(dataset, "load_samples", fake_load)
    monkeypatch.setattr(
        failure_analysis, "analyze",
        lambda path: {"miss_count": 0, "root_cause_counts": {}},
    )
    monkeypatch.setattr(benchmark, "_performance", lambda pools: {"note": "synthetic"})
    with pytest.raises(benchmark.OfflineViolation):
        benchmark.run_offline(Path("unused"))
    monkeypatch.setattr(dataset, "load_samples", original)
    assert callable(socket.socket.connect)
    assert callable(socket.create_connection)


def test_runtime_bounds() -> None:
    timings: list[float] = []
    for _ in range(3):
        start = time.perf_counter()
        pool = experimental_generator.generate_experimental("metamask.io")
        timings.append((time.perf_counter() - start) * 1000)
        assert len(pool) <= production.GLOBAL_CANDIDATE_CAP
    assert statistics.median(timings) < 5000.0


@pytest.mark.skipif(not DATA_DIR.exists(), reason="approved raw snapshot not present")
def test_dataset_snapshot_integrity() -> None:
    loaded = dataset.load_samples(DATA_DIR)
    reference = json.loads(CP92A_JSON.read_text(encoding="utf-8"))["dataset"]
    assert loaded["snapshot_sha256"] == reference["snapshot_sha256"]
    assert loaded["file_sha256"] == reference["file_sha256"]
    assert loaded["accepted_count"] == reference["accepted_count"]


@pytest.mark.skipif(not BENCHMARK_JSON.exists(), reason="benchmark output not present")
def test_baseline_and_comparison_reproducibility() -> None:
    result = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
    baseline = json.loads(CP92A_JSON.read_text(encoding="utf-8"))
    production_variant = result["variants"]["A_production"]["summary"]
    cp92a = baseline["tasks"]["A"]["recall_at_250"]
    assert production_variant["recall_at_250"]["hits"] == cp92a["hits"]
    assert production_variant["recall_at_2000"]["hits"] == cp92a["hits"]
    assert production_variant["positive_samples"] == cp92a["eligible"]
    assert result["snapshot_sha256"] == baseline["dataset"]["snapshot_sha256"]
    assert result["failure_analysis"]["miss_count"] == 43
    counts = result["failure_analysis"]["root_cause_counts"]
    assert sum(counts.values()) == 43
    assert counts["1_existing_technique_defect"] == 0
    assert counts["2_existing_cap_or_ranking_limit"] == 0
    assert counts["3_missing_bounded_lexical_transformation"] == 20
    assert counts["4_missing_bounded_affix_or_combosquat_transformation"] == 13
    assert counts["5_missing_bounded_tld_substitution"] == 9
    assert counts["6_brand_reference_or_dataset_mapping_issue"] == 1
    assert result["claims"]["production_generator_changed"] is False
    assert result["claims"]["label_used_in_ranking"] is False


def test_experimental_comparison_reproducibility(monkeypatch) -> None:
    monkeypatch.setattr(
        failure_analysis, "analyze",
        lambda path: {"miss_count": 0, "root_cause_counts": {}},
    )
    monkeypatch.setattr(
        dataset, "load_samples",
        lambda path: {
            "samples": list(cp92a_fixtures.SAMPLES),
            "source_id": "zenodo-8041387",
            "snapshot_sha256": "synthetic",
            "cutoff": "2023-07-02T00:00:00+00:00",
            "duplicates_removed": 0,
            "conflicting_domains": [],
        },
    )
    monkeypatch.setattr(benchmark, "REPEATS", 1)
    monkeypatch.setattr(
        benchmark, "_performance", lambda pools: {"note": "synthetic"}
    )
    first = benchmark.run_offline(Path("unused"))
    second = benchmark.run_offline(Path("unused"))
    assert first["variants"] == second["variants"]
    assert first["by_partition"] == second["by_partition"]
    assert first["ranking_selection"] == second["ranking_selection"]
