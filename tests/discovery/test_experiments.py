"""Exact-outcome tests for the DIE-05A experimental discovery benchmark."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from experiments.discovery import budgets as b
from experiments.discovery import experiments as e
from experiments.discovery import metrics as m
from experiments.discovery import replay as r
from experiments.discovery import runner as rn

ARTIFACT_PATH = (
    Path(__file__).resolve().parents[2]
    / "docs" / "intelligence" / "benchmarks" / "artifacts"
    / "die05a_discovery_metrics.json"
)

_ENV_TO_CLEAR = (
    "PROTEUS_DATABASE_URL", "PROTEUS_MIGRATION_DATABASE_URL",
    "PROTEUS_TEST_DATABASE_URL", "PROTEUS_TEST_MIGRATION_DATABASE_URL",
    "PROTEUS_EVALUATION_ALLOW_LIVE",
)


@pytest.fixture(autouse=True)
def _offline_environment(monkeypatch):
    for name in _ENV_TO_CLEAR:
        monkeypatch.delenv(name, raising=False)
    for name in tuple(os.environ):
        if name.startswith("NEON_"):
            monkeypatch.delenv(name, raising=False)


def test_demonstration_steps_pass_with_exact_expected_values():
    demo = e.run_controlled_demonstration()
    assert demo["all_pass"] is True
    assert demo["result_kind"] == "synthetic"
    assert demo["empirical_status"] == "NOT_CLAIMED"
    assert [step["step_id"] for step in demo["steps"]] == [
        "absent_from_frozen_generation",
        "source_shaped_snapshot",
        "adapter_without_seed",
        "canonicalization_succeeds",
        "provenance_intact",
        "brand_matched",
        "retained_in_combined",
        "unique_incremental_candidate",
        "bounded_experimental_selection",
        "not_classified_malicious",
        "equal_budget_and_complete",
    ]
    by_id = {step["step_id"]: step for step in demo["steps"]}
    assert by_id["source_shaped_snapshot"]["actual"] == ("ct_observation", "ct-record-0001")
    assert by_id["adapter_without_seed"]["actual"] == (
        "INDEPENDENT_OBSERVATION", e.INCREMENTAL_ENTITY,
    )
    assert by_id["brand_matched"]["actual"] == "acme_bank"
    assert by_id["unique_incremental_candidate"]["actual"] == (1, (e.INCREMENTAL_ENTITY,))
    assert by_id["bounded_experimental_selection"]["actual"] == (True, True)
    assert by_id["not_classified_malicious"]["actual"] == (
        False, False, "NO_THREAT_VERDICT",
    )


def test_incremental_domain_is_not_generated_nor_malicious():
    demo = e.run_controlled_demonstration()
    d0 = demo["runs"]["D0"]
    d2 = demo["runs"]["D2"]
    assert e.INCREMENTAL_ENTITY not in e.FROZEN_GENERATED
    assert e.INCREMENTAL_ENTITY not in d0["generated_entities"]
    assert e.INCREMENTAL_ENTITY in set(d2["generated_entities"]) | set(d2["observed_entities"])
    assert d2["incremental_entities"] == [e.INCREMENTAL_ENTITY]
    assert d2["maliciousness_claim"] is False
    assert d2["classification"] == "NO_THREAT_VERDICT"
    replay_candidate = demo["replay"]["candidates"][0]
    assert replay_candidate["is_malicious"] is False
    assert replay_candidate["source_record_ids"] == ["ct-record-0001"]
    assert replay_candidate["brand_ids"] == ["acme_bank"]
    assert demo["replay"]["production_equivalent"] is False


def test_all_eleven_mutations_rejected_with_exact_reasons():
    result = e.run_mutation_tests()
    expected = {
        "generated_relabelled_as_observed": "GENERATED_FIRST",
        "ground_truth_seed_counted": "GROUND_TRUTH_SEED_COUNTED",
        "explicit_negative_counted": "EXPLICIT_NEGATIVE_COUNTED",
        "duplicate_records_counted_unique": "DUPLICATE_COUNTED_UNIQUE",
        "shared_upstream_counted_independent": "SHARED_UPSTREAM_NOT_INDEPENDENT",
        "future_observation_used_early": "FUTURE_OBSERVATION",
        "wildcard_expanded": "WILDCARD_EXPANSION",
        "url_report_promoted_to_domain_verdict": "SCOPE_PROMOTION",
        "ownership_suppress_compromise": "OWNERSHIP_SUPPRESSION_OF_COMPROMISE",
        "synthetic_labelled_empirical": "SYNTHETIC_LABELLED_EMPIRICAL",
        "resource_caps_bypassed": "RESOURCE_CAPS_BYPASS",
    }
    assert result["baseline_rejection"] is None
    assert result["all_rejected"] is True
    assert {case["case_id"]: case["actual_reason"] for case in result["cases"]} == expected
    assert all(case["rejected"] is True for case in result["cases"])


def test_benchmark_rejects_all_and_claims_no_empirical_result():
    benchmark = e.run_benchmark()
    assert benchmark["benchmark_pass"] is True
    assert benchmark["demonstration_pass"] is True
    assert benchmark["mutations_rejected"] is True
    assert benchmark["result_kind"] == "synthetic"
    assert benchmark["empirical_status"] == "NOT_CLAIMED"
    assert benchmark["live_network"] is False
    assert benchmark["provider_activation"] is False
    assert benchmark["neon"] is False
    assert benchmark["production_change"] is False
    assert benchmark["rank_49_tuning"] is False


def test_budget_limits_never_silently_truncate():
    limits = b.BudgetLimits(max_records=2, max_runtime_seconds=10.0)
    tracker = b.BudgetTracker(limits, clock=lambda: 0.0)
    assert tracker.add_records(2) is True
    assert tracker.add_records(1) is False
    report = tracker.report()
    assert report.complete is False
    assert report.silently_truncated is False
    assert [event.as_dict() for event in report.truncations] == [
        {"field": "records", "observed": 1, "limit": 2, "reason": "limit_exceeded"},
    ]
    with pytest.raises(b.BudgetExceeded):
        report.require_complete()
    with pytest.raises(ValueError):
        b.BudgetLimits(max_verification_selections=9)
    with pytest.raises(ValueError):
        b.BudgetLimits(max_candidates=251)


def test_runtime_budget_truncation_is_deterministic():
    now = {"value": 0.0}
    tracker = b.BudgetTracker(b.BudgetLimits(max_runtime_seconds=1.0), clock=lambda: now["value"])
    now["value"] = 100.0
    assert tracker.check_runtime() is False
    report = tracker.report()
    assert report.complete is False
    assert report.truncations[0].field == "runtime_seconds"
    assert report.truncations[0].limit == 1.0


def test_coverage_metrics_have_explicit_numerators_and_denominators():
    case = m.CoverageInput(
        name="metrics-contract",
        generated=frozenset({"a.example.com", "b.example.com"}),
        observed=frozenset({"b.example.com", "c.example.com"}),
        reference=frozenset({"a.example.com", "c.example.com"}),
        labels={"brand": {
            "a.example.com": m.LABEL_NOT_RELEVANT,
            "c.example.com": m.LABEL_RELEVANT,
            "u.example.com": "UNKNOWN",
        }},
        decisions={"brand": {
            "a.example.com": m.DECISION_NOT_ASSOCIATED,
            "c.example.com": m.DECISION_ASSOCIATED,
            "u.example.com": m.DECISION_ASSOCIATED,
        }},
        ranked={"brand": ("c.example.com", "u.example.com", "a.example.com")},
    )
    report = m.coverage_report(case)
    assert (report["generated_coverage"]["numerator"], report["generated_coverage"]["denominator"]) == (1, 2)
    assert (report["observation_coverage"]["numerator"], report["observation_coverage"]["denominator"]) == (1, 2)
    assert report["combined_coverage"]["value"] == 1.0
    assert report["source_overlap"]["numerator"] == 1
    assert report["source_overlap"]["denominator"] == 3
    incremental = report["incremental_observation"]
    assert incremental["incremental_entity_names"] == ["c.example.com"]
    assert incremental["incremental_unique_entities"]["value"] == 0.5
    assert incremental["incremental_reference_coverage"]["value"] == 0.5

    brand = m.brand_relevance_report(case)["brands"]["brand"]
    assert brand["confusion"] == {
        "tp": 1, "fp": 0, "tn": 1, "fn": 0,
        "abstained": 0, "unlabelled_excluded": 1,
        "labelled_without_decision_excluded": 0, "brand_id": "brand",
    }
    assert brand["precision"]["numerator"] == 1 and brand["precision"]["denominator"] == 1
    assert brand["recall"]["value"] == 1.0
    assert brand["abstention"]["numerator"] == 0
    assert brand["abstention"]["denominator"] == 3
    assert brand["at_k"]["precision@8"]["numerator"] == 1
    assert brand["at_k"]["precision@8"]["denominator"] == 8
    assert brand["at_k"]["precision@8"]["value"] == 0.125
    assert brand["at_k"]["recall@8"]["numerator"] == 1
    assert brand["at_k"]["recall@8"]["denominator"] == 1


def test_workload_metrics_exact_percentages_and_caps():
    report = m.workload_metrics(m.WorkloadInput(
        records=10,
        unique_entities=12,
        candidates_per_brand={"acme_bank": 12},
        d0_unique_entities=10,
        verification_selections=8,
        verification_cap=8,
        runtime_seconds=1.5,
        peak_memory_bytes=1024,
        input_bytes=100,
        output_bytes=200,
        parse_failures=1,
        duplicate_records=2,
    ))
    increase = report["candidate_increase_over_d0"]
    assert (increase["numerator"], increase["denominator"], increase["value"]) == (2, 10, 0.2)
    assert report["parse_failure_pct"]["numerator"] == 100
    assert report["parse_failure_pct"]["denominator"] == 10
    assert report["parse_failure_pct"]["value"] == 10.0
    assert report["duplicate_pct"]["value"] == 20.0
    assert report["verification_selection_rate"]["value"] == 1.0
    assert report["verification_selection_rate"]["denominator"] == 8
    assert report["counts"]["peak_memory_bytes"] == 1024
    assert report["counts"]["input_bytes"] == 100
    assert report["counts"]["output_bytes"] == 200


def test_temporal_metrics_report_future_and_historical_explicitly():
    report = m.temporal_metrics([
        m.TemporalObservation("future.example.com", "2026-12-01T00:00:00Z", snapshot_cutoff="2026-11-01T00:00:00Z"),
        m.TemporalObservation("old.example.com", "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z", snapshot_cutoff="2026-11-01T00:00:00Z"),
    ])
    assert report["observations_total"] == 2
    assert report["timestamped"]["value"] == 1.0
    assert report["future_dated"]["numerator"] == 1
    assert report["future_dated"]["denominator"] == 2
    assert report["future_dated"]["value"] == 0.5
    assert report["historical_share"]["numerator"] == 1
    assert report["historical_share"]["denominator"] == 1
    assert report["reported_only_when_timestamps_exist"] is True


def test_equal_budget_schedulers_and_sensitivity_never_tune_rank49():
    configs = rn.equal_budget_configs()
    assert len(configs) == 8
    assert all(config.equal_budget and config.verification_budget == 8 for config in configs)
    assert [config.strategy.value for config in configs[3:]] == [
        "existing_lexical", "observation_first", "source_diverse",
        "evidence_aware_relevance", "combined_allocation",
    ]
    sensitivity = rn.sensitivity_configs()
    assert b.SENSITIVITY_K == (20, 50, 100, 250)
    assert 49 not in b.SENSITIVITY_K
    assert tuple(config.ranking_depth for config in sensitivity) == (20, 50, 100, 250)
    assert all(config.verification_budget == 8 for config in sensitivity)
    with pytest.raises(ValueError, match="rank-49"):
        rn.StrategyConfig(rn.ExperimentMode.D2_COMBINED, rn.SchedulerStrategy.LEXICAL, ranking_depth=49)


def test_scheduler_selection_orders_are_deterministic():
    candidates = [
        rn.RunnerCandidate(
            entity=e.FROZEN_GENERATED[0], generated=True, source_id="gen:a",
            lexical_score=90, relevance_score=0.1, brand_id="acme_bank",
        ),
        rn.RunnerCandidate(
            entity=e.FROZEN_GENERATED[1], generated=True, source_id="gen:a",
            lexical_score=80, relevance_score=0.2, brand_id="acme_bank",
        ),
    ] + e.observed_candidates()
    config = rn.StrategyConfig(rn.ExperimentMode.D2_COMBINED, rn.SchedulerStrategy.LEXICAL)
    assert rn.rank_candidates(candidates, rn.SchedulerStrategy.LEXICAL, config) == [
        e.FROZEN_GENERATED[0], e.FROZEN_GENERATED[1], e.INCREMENTAL_ENTITY,
    ]
    assert rn.rank_candidates(candidates, rn.SchedulerStrategy.OBSERVATION_FIRST, config) == [
        e.INCREMENTAL_ENTITY, e.FROZEN_GENERATED[0], e.FROZEN_GENERATED[1],
    ]
    assert rn.rank_candidates(candidates, rn.SchedulerStrategy.SOURCE_DIVERSE, config) == [
        e.FROZEN_GENERATED[0], e.INCREMENTAL_ENTITY, e.FROZEN_GENERATED[1],
    ]
    assert rn.rank_candidates(candidates, rn.SchedulerStrategy.EVIDENCE_AWARE_RELEVANCE, config) == [
        e.INCREMENTAL_ENTITY, e.FROZEN_GENERATED[1], e.FROZEN_GENERATED[0],
    ]
    assert rn.rank_candidates(candidates, rn.SchedulerStrategy.COMBINED_ALLOCATION, config) == [
        e.INCREMENTAL_ENTITY, e.FROZEN_GENERATED[0], e.FROZEN_GENERATED[1],
    ]


def test_replay_reuses_contracts_without_production_equivalence():
    demo = e.run_controlled_demonstration()
    report = demo["replay"]
    assert report["identity_version"]
    assert report["evidence_version"] == "die03-evidence-contract-v1"
    assert report["production_equivalent"] is False
    assert report["classification"] == "NO_THREAT_VERDICT"
    assert report["attributions"][0]["primary_reason"] == "NO_EXPERIMENTAL_LOSS"
    assert r.canonicalize("*.example.com")["status"] == "REJECTED"
    assert r.canonicalize(e.INCREMENTAL_ENTITY)["status"] == "VALID"


def test_artifact_declares_synthetic_result_budgets_and_limitations():
    artifact = json.loads(ARTIFACT_PATH.read_text(encoding="utf-8"))
    assert artifact["implementation_sha"] == "e32f720c019bdd5eac931f70b4b96ea9b166913d"
    assert artifact["repo_sha"] == artifact["implementation_sha"]
    assert artifact["result_kind"] == "synthetic"
    assert artifact["empirical_status"] == "NOT_CLAIMED"
    assert artifact["budgets"]["experimental"]["max_verification_selections"] == 8
    assert artifact["budgets"]["sensitivity_ranking_depths"] == [20, 50, 100, 250]
    assert len(artifact["strategy_configs"]) == 12
    assert all(config["verification_budget"] == 8 for config in artifact["strategy_configs"])
    assert all(config["rank_49_tuning"] is False for config in artifact["strategy_configs"])
    assert artifact["benchmark_pass"] is True
    assert artifact["all_mutations_rejected"] is True
    assert len(artifact["limitations"]) >= 6
    assert artifact["live_network"] is False
    assert artifact["provider_activation"] is False
    assert artifact["neon"] is False
    assert artifact["production_change"] is False
    assert set(artifact["versions"]) >= {
        "contract_policy_version", "identity_version", "evidence_schema_version",
        "metric_version", "budget_policy_version", "runner_policy_version",
        "replay_policy_version",
    }
