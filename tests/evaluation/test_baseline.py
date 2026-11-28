"""Offline unit tests for the DIE-02 baseline adapter and suites B1/B6/B8."""
from __future__ import annotations

import importlib.util
import json
import socket
import sys
from pathlib import Path

import pytest

# pytest's default import mode imports this file as `evaluation.test_baseline`,
# so `tests/evaluation` shadows the repository's `evaluation` package. Load the
# repository package under an alias instead of disturbing pytest's own module.
_REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO_ROOT))
_EVALUATION_PKG = _REPO_ROOT / "evaluation"
if "die02_eval" not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        "die02_eval", _EVALUATION_PKG / "__init__.py",
        submodule_search_locations=[str(_EVALUATION_PKG)],
    )
    _module = importlib.util.module_from_spec(_spec)
    sys.modules["die02_eval"] = _module
    _spec.loader.exec_module(_module)

from die02_eval import cli
from core.intelligence.orchestrator import VerificationScheduler
from core.permutations import generate as production_generate
from die02_eval.adapters import baseline
from die02_eval.adapters.baseline import (
    BaselineAdapter,
    DISCOVERY_CANDIDATE_CAP,
    GLOBAL_CANDIDATE_CAP,
    TECHNIQUE_CANDIDATE_CAP,
    VERIFICATION_REQUEST_CAP,
    scheduler_default_requests,
)
from die02_eval.metrics import mean_reciprocal_rank, recall_at_k
from die02_eval.offline import OfflineViolation, offline_boundary
from die02_eval.replay import STAGES, attribute_loss
from die02_eval.runners.generation import run_generation_suite
from die02_eval.runners.pipeline import DIFFERENCES, run_pipeline
from die02_eval.runners.ranking import run_ranking_suite


@pytest.fixture()
def adapter():
    return BaselineAdapter()


# ---------------------------------------------------------------- constants --
def test_budget_constants_are_read_from_production_source():
    source = baseline.read_source_constants()
    assert source == {
        "GLOBAL_CANDIDATE_CAP": 2000,
        "TECHNIQUE_CANDIDATE_CAP": 250,
        "VERIFICATION_REQUEST_CAP": 8,
        "DISCOVERY_CANDIDATE_CAP": 250,
    }
    assert GLOBAL_CANDIDATE_CAP == source["GLOBAL_CANDIDATE_CAP"] == 2000
    assert TECHNIQUE_CANDIDATE_CAP == source["TECHNIQUE_CANDIDATE_CAP"] == 250
    assert VERIFICATION_REQUEST_CAP == source["VERIFICATION_REQUEST_CAP"] == 8
    assert DISCOVERY_CANDIDATE_CAP == source["DISCOVERY_CANDIDATE_CAP"] == 250
    assert scheduler_default_requests() == 8
    assert VerificationScheduler().max_requests == 8


# ----------------------------------------------------------------- adapter --
def test_generate_delegates_exactly_to_production(adapter):
    with offline_boundary():
        actual = adapter.generate("example.com", rank=True)
        expected = production_generate(
            "example.com", max_candidates=2000, rank_by_similarity=True
        )
    assert [c.domain for c in actual] == [c.domain for c in expected]
    assert [c.technique for c in actual] == [c.technique for c in expected]
    assert len(actual) == 298
    assert len({c.ascii_form for c in actual}) == 298
    with offline_boundary():
        capped = adapter.generate("example.com", cap=25, rank=False)
    assert len(capped) == 25
    assert [c.domain for c in capped] == [
        c.domain for c in production_generate(
            "example.com", max_candidates=25, rank_by_similarity=False
        )
    ]


def test_plan_uses_actual_scheduler_and_exhausts_budget(adapter):
    with offline_boundary():
        candidates = adapter.generate("example.com", rank=True)
        plan = adapter.plan(candidates, max_requests=8)
        reference = VerificationScheduler(max_requests=8).plan(candidates)
    assert plan.decisions == reference.decisions
    assert plan.counters.to_dict() == reference.counters.to_dict()
    assert plan.counters.requests == 8
    assert plan.counters.budget_exhausted == 298 - 8
    assert len(adapter.plan(candidates, max_requests=2).decisions) == 298
    assert adapter.plan(candidates, max_requests=2).counters.requests == 2


def test_trace_candidate_has_19_stages_and_single_primary_loss(adapter):
    with offline_boundary():
        candidates = adapter.generate("example.com", rank=True)
        plan = adapter.plan(candidates, max_requests=8)
    trace = adapter.trace_candidate(
        candidates[49],
        brand="example.com",
        rank=49,
        total_generated=len(candidates),
        decision=plan.decisions[49],
        emitted=False,
    )
    assert len(trace.events) == len(STAGES) == 19
    assert [event.stage for event in trace.events] == list(STAGES)
    assert trace.terminal_loss == "BUDGET_EXHAUSTED"
    attribution = attribute_loss(trace)
    assert attribution["primary_stage"] == "budget_selection"
    assert attribution["primary_reason"] == "BUDGET_EXHAUSTED"
    assert attribution["secondary_reasons"] == []
    # Later stages must not add competing terminal losses.
    assert sum(
        event.status in {"rejected", "failed", "skipped"} for event in trace.events
    ) == 1


def test_trace_allowlist_and_cap_losses(adapter):
    with offline_boundary():
        candidates = adapter.generate("example.com", rank=True)
    suppressed = adapter.trace_candidate(
        candidates[0],
        brand="example.com",
        rank=0,
        allowlist=[candidates[0].registrable],
    )
    assert suppressed.terminal_loss == "ALLOWLIST_SUPPRESSED"
    assert attribute_loss(suppressed)["primary_stage"] == "allowlist_gate"
    capped = adapter.trace_candidate(
        candidates[0], brand="example.com", rank=2000, cap=2000
    )
    assert capped.terminal_loss == "GLOBAL_CAP_EXCLUDED"


def test_offline_boundary_blocks_sockets_during_generation(adapter):
    with offline_boundary():
        assert len(adapter.generate("example.com", cap=10)) == 10
        with pytest.raises(OfflineViolation):
            socket.socket().connect(("127.0.0.1", 9))


# -------------------------------------------------------------- metric core --
def test_metric_helpers_use_explicit_denominators():
    ranked = ["a", "b", "c", "d"]
    positive = {"b", "d"}
    assert recall_at_k(ranked, positive, 2).as_dict() == {
        "name": "recall@2", "value": 0.5, "numerator": 1, "denominator": 2,
        "undefined_reason": "",
    }
    assert recall_at_k(ranked, positive, 4).value == 1.0
    assert recall_at_k(ranked, set(), 4).as_dict()["undefined_reason"] == "zero_denominator"
    # evaluation.metrics implements MRR as the SUM of reciprocal ranks.
    assert mean_reciprocal_rank(ranked, positive).value == 0.5 + 0.25


# ------------------------------------------------------------------- B1 ----
def _b1_cases():
    with offline_boundary():
        first = BaselineAdapter().generate("example.com", rank=True)
        second = BaselineAdapter().generate("pashabank.az", rank=True)
    return [
        ("example.com", [first[0].domain, first[9].domain]),
        ("pashabank.az", [second[0].domain]),
    ]


def test_b1_generation_exact_values_and_ks():
    report = run_generation_suite(_b1_cases())
    assert report["suite"] == "B1"
    assert report["ks"] == [8, 20, 25, 50, 100, 250, 500, 1000, 2000]
    first, second = report["per_brand"]
    assert first["brand"] == "example.com"
    assert first["candidate_count"] == first["unique_candidate_count"] == 298
    assert first["positive_count"] == 2
    assert first["recall"]["recall@8"] == {
        "name": "recall@8", "value": 0.5, "numerator": 1, "denominator": 2,
        "undefined_reason": "",
    }
    assert first["recall"]["recall@20"]["value"] == 1.0
    assert first["recall"]["recall@8"]["numerator"] == 1  # rank 1 positive only
    assert first["mrr"]["value"] == 1.1  # ranks 1 and 10
    assert second["candidate_count"] == 333
    assert second["recall"]["recall@8"]["value"] == 1.0
    assert second["mrr"]["value"] == 1.0
    assert report["micro_recall"]["recall@8"]["value"] == pytest.approx(2 / 3)
    assert report["micro_recall"]["recall@8"]["numerator"] == 2
    assert report["micro_recall"]["recall@8"]["denominator"] == 3
    assert report["macro_recall"]["recall@8"]["value"] == 0.75
    assert report["macro_recall"]["recall@8"]["denominator"] == 2
    assert report["volume"]["total_candidates"] == 298 + 333
    assert report["runtime_ms"]["generation_and_ranking_total"] > 0
    assert json.loads(json.dumps(report)) == report


def test_b1_technique_overlap_uses_dedup_provenance():
    report = run_generation_suite(_b1_cases())
    contribution = report["technique_contribution"]
    assert contribution["canonical_counts"]["character_insertion"] > 0
    # Production dedup merges technique provenance; overlap must be measured.
    assert contribution["contributing_counts"]["character_repetition"] > 0
    assert sum(
        row["multi_technique_candidate_count"] for row in report["per_brand"]
    ) > 0
    assert any(pair["count"] > 0 for pair in contribution["overlap_pairs"])


# ------------------------------------------------------------------- B6 ----
def test_b6_equal_budget_comparison_exact_values():
    report = run_ranking_suite(_b1_cases(), budgets=(8,))
    assert report["suite"] == "B6"
    budget = report["per_budget"]["8"]
    assert budget["equal_budget_across_strategies"] is True
    assert budget["comparable"] is True
    assert all(
        not value for value in budget["strictly_superior"].values()
    )
    first = budget["per_brand"][0]
    sim = first["strategies"]["production_similarity"]
    weight = first["strategies"]["production_weight_order"]
    assert sim["requests_used"] == weight["requests_used"] == 8
    assert sim["budget_exhausted"] == weight["budget_exhausted"] == 290
    assert sim["metrics"]["recall@8"]["numerator"] == 1
    assert sim["metrics"]["recall@8"]["denominator"] == 2
    assert sim["metrics"]["precision@8"]["value"] == 0.125
    assert sim["metrics"]["mrr"]["value"] == 1.0
    assert weight["metrics"]["recall@8"]["value"] == 0.0
    assert weight["metrics"]["mrr"]["undefined_reason"] == "no_relevant_results"
    assert len(sim["relevant_lost_before_collection"]) == 1
    assert sim["relevant_lost_before_collection"][0]["reason"] == "BUDGET_EXHAUSTED"
    assert all(
        item["reason"] == "BUDGET_EXHAUSTED"
        for item in weight["relevant_lost_before_collection"]
    )
    assert json.loads(json.dumps(report)) == report


def test_b6_never_claims_superiority_with_more_requests():
    # Even with unequal configured budgets, strategies are never compared
    # across budgets and the superiority map stays empty.
    report = run_ranking_suite(_b1_cases(), budgets=(8, 4))
    assert set(report["per_budget"]) == {"8", "4"}
    for budget in report["per_budget"].values():
        assert all(not value for value in budget["strictly_superior"].values())
    assert report["per_budget"]["4"]["per_brand"][0]["strategies"][
        "production_similarity"
    ]["requests_used"] == 4


# ------------------------------------------------------------------- B8 ----
def test_b8_pipeline_offline_replay_and_differences():
    report = run_pipeline([("example.com", [])])
    assert report["suite"] == "B8"
    assert report["production_equivalent"] is False
    assert report["offline_boundary"] == "enforced"
    assert DIFFERENCES and all(isinstance(item, str) for item in report["differences"])
    assert report["constants"] == {
        "generation_cap": 2000,
        "verification_requests": 8,
        "discovery_candidate_retention_cap": 250,
    }
    brand = report["per_brand"][0]
    assert brand["generated_count"] == 298
    assert brand["rank_order_stable"] is True
    assert brand["requests_used"] == 8
    assert brand["budget_exhausted"] == 290
    assert brand["findings_emitted"] == 0  # no provider evidence offline
    assert report["totals"]["traces"] == 298
    replay = report["replay"]
    assert replay["sum_to_total_pass"] is True
    assert replay["stage_aggregate"]["total_traces"] == 298
    assert replay["stage_aggregate"]["primary_loss_total"] == 298
    assert replay["per_brand"]["example.com"]["total_traces"] == 298
    assert json.loads(json.dumps(report)) == report


# ------------------------------------------------------- DIE-04 v2 additions --
def test_b1_reports_query_level_mrr_v2_separately_from_v1_legacy():
    report = run_generation_suite(_b1_cases())
    first = report["per_brand"][0]
    legacy = first["mrr_v1_legacy"]
    query = first["mrr_v2_query_level"]
    assert legacy["name"] == "mrr_v1_legacy"
    assert legacy["value"] == pytest.approx(1.1)  # ranks 1 and 10, SUM of 1/rank
    assert query["name"] == "mrr_v2_query_level"
    assert query["unit"] == "query"
    assert query["value"] == 1.0  # first relevant hit is rank 1
    assert query["denominator_policy"].startswith("all eligible")
    assert report["mrr_v2"]["macro_over_queries"]["value"] == pytest.approx(1.0)
    assert report["mrr_v2"]["hit_rank_stats"]["metric_version"] == "die03-metrics-v2"
    assert "not comparable" in report["mrr_v2"]["comparability_note"]
    assert report["budgets"]["generation_candidate_cap"] == 2000
    assert json.loads(json.dumps(report)) == report


def test_b6_query_level_mrr_is_descriptive_and_precision_policies_are_explicit():
    report = run_ranking_suite(_b1_cases(), budgets=(8,))
    budget = report["per_budget"]["8"]
    assert budget["strictly_superior"] == {
        "production_similarity": False, "production_weight_order": False,
    }
    assert set(budget["mrr_v2_macro_by_strategy"]) == {
        "production_similarity", "production_weight_order",
    }
    strategies = budget["per_brand"][0]["strategies"]
    sim = strategies["production_similarity"]["metrics"]
    weight = strategies["production_weight_order"]["metrics"]
    assert sim["mrr_v2_query_level"]["value"] == 1.0
    assert sim["mrr_v1_legacy"]["value"] == 1.0
    assert weight["mrr_v2_query_level"]["value"] == 0.0  # zero-hit query is 0, not undefined
    assert weight["mrr_v2_query_level"]["denominator"] == 1
    for policy in ("requested_k", "returned"):
        row = sim[f"precision@8_v2_{policy}"]
        assert row["extra"]["denominator_policy"] == policy
        assert row["denominator_policy"] in {
            "requested K; unreturned slots are treated as non-relevant",
            "number actually returned, capped at K; shortfall is not penalised",
        }
    assert "single rank-49 hit" in budget["mrr_policy_note"]
    assert report["budgets"]["verification_request_cap"] == 8


def test_b8_controlled_observations_reconcile_stage_counts():
    report = run_pipeline([("example.com", [])])
    assert report["production_equivalent"] is False
    assert len(report["differences"]) >= 9
    assert set(report["controlled_observation_counts"]) == {
        "success", "failure", "ownership", "inspection",
        "findings", "persistence", "budget",
    }
    assert all(item["controlled"] for item in report["controlled_observations"])
    reconciliation = report["stage_reconciliation"]
    assert reconciliation["per_stage_reconciles"] is True
    assert len(reconciliation["stage_presence"]) == len(STAGES) == 19
    assert set(reconciliation["stage_presence"].values()) == {298}
    assert report["replay"]["sum_to_total_pass"] is True
    assert report["budgets"] == {
        "generation_cap": 2000,
        "verification_requests": 8,
        "discovery_candidate_retention_cap": 250,
    }


def test_cli_executes_versioned_runners_and_records_provenance(tmp_path, monkeypatch):
    # pytest binds tests/evaluation as top-level "evaluation"; point that name at
    # the aliased repository package so the CLI's runner imports resolve here.
    monkeypatch.setitem(sys.modules, "evaluation", sys.modules["die02_eval"])
    records = _REPO_ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts" / "synthetic_records.jsonl"
    out = tmp_path / "b4.json"
    assert cli.main([
        "run", "--suite", "B4", "--records", str(records),
        "--offline", "--sha", "deadbeef", "--out", str(out),
    ]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema"] == "die04-benchmark-results-v1"
    assert payload["checkpoint"] == "die04-ownership-safety"
    assert payload["repo_sha"] == "deadbeef"
    assert payload["metric_version"] == "die03-metrics-v2"
    assert payload["identity_version"] == "die03-identity-v1"
    assert payload["evidence_schema_version"] == "die03-evidence-contract-v1"
    assert isinstance(payload["manifest_hashes"], dict)
    assert payload["live_collection_claimed"] is False
    assert len(payload["compatibility_notes"]) >= 2
    # B4 must have used the DIE-03 run_v2 production-adapter validation, not
    # the frozen v1 fixture mapping.
    assert payload["results"][0]["adapter"]["label"] == "production:core.intelligence"
    assert payload["results"][0]["status"] == "PASS"
