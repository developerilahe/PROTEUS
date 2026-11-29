"""Exact-outcome tests for the DIE-05B Stage 1 discovery benchmark (offline)."""
from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path

import pytest

from core import permutations
from experiments.discovery import brand_matching as bm
from experiments.discovery import budgets as b
from experiments.discovery import corpus as dc
from experiments.discovery import experiments as e
from experiments.discovery import runner as rn

ARTIFACT_PATH = rn.ARTIFACT_PATH


@pytest.fixture(scope="module")
def artifact() -> dict:
    return rn.build_die05b_artifact()


@pytest.fixture(scope="module")
def benchmark() -> dict:
    return rn.run_die05b_benchmark()


def _stage(run: dict, name: str) -> dict:
    return next(stage for stage in run["stages"] if stage["stage"] == name)


def test_d0_calls_frozen_production_generator_not_a_four_name_list(artifact: dict) -> None:
    generation = artifact["generation"]
    assert generation["function"] == "core.permutations.generate"
    assert generation["module"] == "core.permutations"
    source = Path(inspect.getsourcefile(permutations) or "")
    assert generation["source_sha256"] == hashlib.sha256(
        source.read_bytes().replace(b"\r\n", b"\n")
    ).hexdigest()
    assert generation["max_candidates_requested"] == b.PRODUCTION_GENERATION_CAP == 2000
    assert generation["global_candidate_cap"] == permutations.GLOBAL_CANDIDATE_CAP
    assert generation["rank_by_similarity"] is False
    assert generation["technique_count"] == len(permutations.TECHNIQUES)
    assert generation["brands"] == [brand.primary_domain for brand in dc.BRANDS]
    assert len(generation["generated_sha256"]) == 64
    assert artifact["corpus"]["corpus_sha256"] == dc.CORPUS_SHA256

    population = rn.generated_population()
    expected = sorted({
        candidate.domain for brand in dc.BRANDS
        for candidate in permutations.generate(brand.primary_domain, max_candidates=2000)
    })
    assert [item.entity for item in population] == expected
    assert len(population) > 1_000
    assert set(expected).isdisjoint(set(e.FROZEN_GENERATED))


def test_corpus_is_large_frozen_and_adversarial() -> None:
    summary = dc.corpus_summary()
    assert summary["policy_version"] == "die05b-corpus-v1"
    assert summary["result_kind"] == "synthetic"
    assert summary["empirical_status"] == "NOT_CLAIMED"
    assert summary["observation_records"] == 1708
    assert summary["unique_observed_entities"] == 1587
    assert summary["frozen_reference_entities"] == 1176
    assert summary["duplicate_records"] == 121
    assert summary["brand_count"] == 6
    assert summary["reserved_suffixes"] == ["test", "invalid", "example"]
    assert summary["categories"] == {
        "AMBIGUOUS_BRAND": 1,
        "AUTHORIZED_ASSET": 6,
        "DUPLICATE_UPSTREAM": 60,
        "FUTURE": 18,
        "GENERATED_OVERLAP": 18,
        "GENERIC_FORM": 2,
        "HISTORICAL": 60,
        "INDEPENDENT_RELEVANT": 1020,
        "LEGITIMATE_UNRELATED": 360,
        "NEGATIVE_NOT_DISCOVERY": 12,
        "UNLABELLED": 30,
    }
    assert set(summary["sources"]) == set(dc.SOURCE_IDS)
    assert len(dc.CORPUS_SHA256) == 64
    assert dc.CORPUS_SHA256 == "11be73147a4890f2e57e4e3748ac1fcada816b409a443600d70568b289305dbe"
    assert "solara.test" in dc.CATEGORY_BY_ENTITY
    assert "northstar-official.example" in dc.CATEGORY_BY_ENTITY
    assert dc.CATEGORY_BY_ENTITY["solara.test"] == dc.CATEGORY_AMBIGUOUS


def test_d0_d1_d2_use_equal_budgets_and_identical_frozen_inputs(benchmark: dict) -> None:
    runs = benchmark["runs"]
    d0, d1, d2 = (runs[name] for name in (
        rn.ExperimentMode.D0_GENERATION_ONLY.value,
        rn.ExperimentMode.D1_OBSERVATION_ONLY.value,
        rn.ExperimentMode.D2_COMBINED.value,
    ))
    configs = benchmark["configs"]["modes"]
    assert [config["mode"] for config in configs] == list(runs)[:3]
    assert len({(config["ranking_depth"], config["verification_budget"],
                 config["reserve_observed_slots"]) for config in configs}) == 1
    assert all(config["equal_budget_production_8"] for config in configs)
    for run in (d0, d1, d2):
        assert [stage["stage"] for stage in run["stages"]] == list(rn.STAGE_NAMES)
        counts = [stage["unique_entities"] for stage in run["stages"]]
        assert counts[1] <= counts[0]
        assert counts[2] <= counts[0]
        assert counts[3] <= counts[2]
        assert counts[4] <= counts[3]
        assert counts[5] <= counts[4]
        assert run["verification_requests"] == 8
        assert run["verification_requests_are_live"] is False
        assert run["no_hidden_extra_verification_requests"] is True
        assert run["budget_complete"] is True
        assert not run["budget"]["truncations"]
        assert run["classification"] == "NO_THREAT_VERDICT"
        assert run["maliciousness_claim"] is False
        assert run["live_collection"] is False
    assert _stage(d2, "after_retention_250")["unique_entities"] == 250
    assert _stage(d2, "after_8_slot_scheduling")["unique_entities"] == 8
    raw = _stage(d2, "uncapped_source")["unique_entities"]
    assert raw > 3_000
    assert _stage(d2, "raw_relevant")["reference_hits"] > 1_000
    assert d2["gate_rejection_counts"]["FUTURE_OBSERVATION"] == 18
    assert d2["gate_rejection_counts"]["NON_POSITIVE_OBSERVATION"] == 6
    assert d2["gate_rejection_counts"]["NON_SUCCESS_OUTCOME"] == 6


def test_m1_to_m4_execute_real_matcher_and_change_matched_coverage(benchmark: dict) -> None:
    runs = benchmark["runs"]
    matchers = [key for key in runs if key.startswith("matcher_")]
    assert matchers == [f"matcher_{strategy}" for strategy in sorted(bm.STRATEGIES)]
    assert len(matchers) == 4
    counts = {
        key: _stage(runs[key], "after_matching")["unique_entities"] for key in matchers
    }
    assert len(set(counts.values())) == 4
    assert all(0 < count <= _stage(runs[key], "uncapped_source")["unique_entities"]
               for key, count in counts.items())
    assert all(runs[key]["verification_requests"] == 8 for key in matchers)
    assert bm.match("solara.test", dc.BRANDS, bm.M4) == {}
    assert bm.match("bank.test", dc.BRANDS, bm.M4) == {}
    assert bm.match("northstar1.test", dc.BRANDS, bm.M4) == {"northstar": 0.85}


def test_five_schedulers_and_four_ranking_depths_keep_eight_slots(benchmark: dict) -> None:
    runs = benchmark["runs"]
    schedulers = [key for key in runs if key.startswith("scheduler_")]
    assert schedulers == [
        f"scheduler_{strategy.value}" for strategy in rn.SchedulerStrategy
    ]
    assert len(schedulers) == 5
    assert all(runs[key]["verification_requests"] == 8 for key in schedulers)
    depths = [key for key in runs if key.startswith("depth_")]
    assert depths == ["depth_20", "depth_50", "depth_100", "depth_250"]
    assert b.SENSITIVITY_K == (20, 50, 100, 250)
    assert 49 not in b.SENSITIVITY_K
    for key in depths:
        config = runs[key]["config"]
        assert config["mode"] == "D2_COMBINED"
        assert config["verification_budget"] == 8
        assert config["rank_49_tuning"] is False
        assert len(runs[key]["ranked_entities"]) <= config["ranking_depth"]
        assert runs[key]["verification_requests"] == 8
    with pytest.raises(ValueError, match="rank-49"):
        rn.StrategyConfig(rn.ExperimentMode.D2_COMBINED, rn.SchedulerStrategy.LEXICAL,
                          ranking_depth=49)


def test_crowding_reports_generated_observed_gains_and_duplicates(benchmark: dict) -> None:
    crowding = benchmark["crowding"]
    assert crowding["retained_total"] == 250
    assert crowding["generated_share"]["denominator"] == 250
    assert crowding["observed_share"]["denominator"] == 250
    assert crowding["dominant_source_share"]["denominator"] == 250
    assert crowding["dominant_brand_share"]["denominator"] == 250
    assert crowding["duplicate_inflation"]["numerator"] == 121
    assert crowding["duplicate_inflation"]["denominator"] == 1708
    assert crowding["shared_upstream_records"] == 120
    assert crowding["newly_gained_reference_at_retention"]
    assert set(crowding["newly_gained_reference_at_retention"]).issubset(dc.FROZEN_REFERENCE)
    assert isinstance(crowding["newly_lost_reference_at_retention"], list)
    assert crowding["rank_49_tuning"] is False
    assert crowding["sensitivity_ranking_depths"] == [20, 50, 100, 250]


def test_thirteen_mutations_rejected_with_exact_reasons(benchmark: dict) -> None:
    mutations = benchmark["mutations"]
    expected = {
        "identity_mismatch": "IDENTITY_MISMATCH",
        "negative_as_discovery": "NEGATIVE_NOT_DISCOVERY",
        "missing_license_in_real_mode": "LICENSE_NOT_AUTHORIZED",
        "future_leakage": "FUTURE_OBSERVATION",
        "ground_truth_seed": "GROUND_TRUTH_SEED_COUNTED",
        "duplicate_shared_upstream_inflation": "DUPLICATE_COUNTED_UNIQUE",
        "unlabelled_benign_as_fp": "UNLABELLED_NOT_COUNTED",
        "unfilled_slot_as_fp": "UNFILLED_SLOT_NOT_FP",
        "synthetic_as_empirical": "SYNTHETIC_LABELLED_EMPIRICAL",
        "cap_bypass": "CAP_BYPASS",
        "batch_truncation_hidden": "BATCH_TRUNCATION_HIDDEN",
        "ownership_suppression_of_abuse": "OWNERSHIP_SUPPRESSION_OF_COMPROMISE",
        "generic_form_as_compromise": "GENERIC_FORM_NOT_COMPROMISE",
    }
    assert mutations["mutation_count"] == 13
    assert mutations["baseline_rejection"] is None
    assert mutations["all_rejected"] is True
    assert {case["case_id"]: case["actual_reason"] for case in mutations["cases"]} == expected
    assert all(case["pass"] is True for case in mutations["cases"])
    assert all(case["code_paths"] for case in mutations["cases"])


def test_unfilled_slot_is_never_a_false_positive() -> None:
    ranked = ("northstar1.test",)
    filled = rn.precision_at_depth(ranked, dc.FROZEN_REFERENCE, 8)
    padded = rn.precision_at_depth(ranked, dc.FROZEN_REFERENCE, 8, count_unfilled=True)
    assert filled["numerator"] == padded["numerator"] == 1
    assert filled["denominator"] == 1
    assert padded["denominator"] == 8
    assert filled["extra"]["unfilled_slots_counted_as_fp"] is False
    assert padded["extra"]["unfilled_slots_counted_as_fp"] is True


def test_artifact_is_deterministic_explicitly_synthetic_and_on_disk() -> None:
    artifact = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
    # Compare stable semantic fields. Raw wall-clock values and source hashes
    # depend on the checkout's line endings/platform, so those are recorded as
    # normalized tokens in the committed artifact and validated separately.
    fresh = rn.build_die05b_artifact()
    stable_keys = (
        "schema", "policy_version", "result_kind", "empirical_status",
        "budgets", "configs", "generation", "corpus", "crowding",
        "mutation_tests", "benchmark_pass", "all_budgets_complete",
        "no_hidden_extra_verification_requests", "all_mutations_rejected",
        "live_network", "provider_activation", "neon", "production_change",
        "rank_49_tuning", "deterministic_except_module_sha",
        "runtime_values_normalized_for_cross_platform_comparison",
        "limitations",
    )
    for key in stable_keys:
        assert artifact[key] == fresh[key], key
    assert artifact["results"].keys() == fresh["results"].keys()
    assert artifact["schema"] == "die05b-strategy-metrics-v1"
    assert artifact["result_kind"] == "synthetic"
    assert artifact["empirical_status"] == "NOT_CLAIMED"
    assert artifact["benchmark_pass"] is True
    assert artifact["all_mutations_rejected"] is True
    assert artifact["all_budgets_complete"] is True
    assert artifact["no_hidden_extra_verification_requests"] is True
    assert artifact["budgets"]["experimental"]["max_verification_selections"] == 8
    assert artifact["budgets"]["sensitivity_ranking_depths"] == [20, 50, 100, 250]
    assert artifact["budgets"]["sensitivity_depths_are_verification_authorization"] is False
    assert artifact["live_network"] is False
    assert artifact["provider_activation"] is False
    assert artifact["neon"] is False
    assert artifact["production_change"] is False
    assert artifact["rank_49_tuning"] is False
    assert len(artifact["limitations"]) >= 6
    assert set(artifact["versions"]) >= {
        "benchmark_policy_version", "corpus_policy_version", "budget_policy_version",
        "metric_version", "runner_policy_version", "replay_policy_version",
        "identity_version", "evidence_schema_version",
    }


def test_die05a_small_fixture_remains_a_regression_only() -> None:
    benchmark = e.run_benchmark()
    assert benchmark["benchmark_pass"] is True
    assert benchmark["result_kind"] == "synthetic"
    assert e.FROZEN_GENERATED == (
        "acmebank-login.example.com", "acmebank-secure.example.com",
        "acmebank-support.example.com", "acmebank-online.example.com",
    )
    assert e.INCREMENTAL_ENTITY not in dc.FROZEN_REFERENCE
