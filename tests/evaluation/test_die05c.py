"""DIE-05C exact offline tests: freeze, equal budgets, leakage, identity,
unknown metrics, determinism and replay. No live provider, DNSniffer raw data,
Neon, credential or production change is used.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Iterator

import pytest

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from experiments.discovery import brand_matching as bm  # noqa: E402
from experiments.discovery import corpus as dc  # noqa: E402
from experiments.discovery import die05c_config as cfg  # noqa: E402
from experiments.discovery import die05c_runner as runner  # noqa: E402
from experiments.discovery import die05c_scheduler as sch  # noqa: E402
from experiments.discovery import experiments as die05a  # noqa: E402
from experiments.discovery import replay as rp  # noqa: E402

ARTIFACTS = _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"


@pytest.fixture(scope="module")
def config() -> dict[str, Any]:
    return cfg.freeze_config()


@pytest.fixture(scope="module")
def arms() -> dict[str, Any]:
    return runner.build_arms()


@pytest.fixture(scope="module")
def artifacts(config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return runner.run_evaluation(config["sha256"])


def _walk(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item)


# --- freeze and determinism ---------------------------------------------------


def test_frozen_config_is_deterministic_and_hashed(config: dict[str, Any]) -> None:
    again = cfg.freeze_config()
    assert again == config
    assert cfg.config_sha256(config) == config["sha256"]
    assert config["freeze_precedes_evaluation"] is True
    assert config["freeze_order"][:2] == ["freeze_config", "assert_frozen_hash"]
    assert config["budgets"]["effective"] == {
        "generation": 2000, "retention": 250, "verification": 8,
        "inspection": 20, "observation": 20, "ip": 4,
    }
    assert config["partition"]["held_out_labels_present"] is False


def test_evaluation_refuses_changed_frozen_hash(config: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="frozen config mismatch"):
        runner.run_evaluation("0" * 64)


def test_committed_artifacts_match_recomputation(config: dict[str, Any]) -> None:
    on_disk = json.loads((ARTIFACTS / "die05c_frozen_config.json").read_text(encoding="utf-8"))
    assert on_disk == config
    rebuilt = runner.run_evaluation(config["sha256"])
    deterministic_names = [
        name for name in runner.ARTIFACT_NAMES if name != "die05c_performance"
    ]
    for name in deterministic_names:
        committed = json.loads((ARTIFACTS / f"{name}.json").read_text(encoding="utf-8"))
        assert committed == rebuilt[name], name
    perf = json.loads((ARTIFACTS / "die05c_performance.json").read_text(encoding="utf-8"))
    assert perf["deterministic_view"] == rebuilt["die05c_performance"]["deterministic_view"]


# --- equal budgets and source-neutral scheduling ------------------------------


def test_source_arms_share_scheduler_and_budget(arms: dict[str, Any]) -> None:
    for name in cfg.SOURCE_CONTRIBUTION_ARMS:
        assert arms[name].strategy == sch.SOURCE_NEUTRAL
        assert len(arms[name].ranked[:8]) == 8
        assert len(arms[name].ranked[:250]) <= cfg.EFFECTIVE_BUDGETS["retention"]
    assert arms["D2_UNION"].ranked == arms["D2_BASELINE"].ranked
    assert set(arms["D2_UNION"].source_entities) == set(arms["D2_BASELINE"].source_entities)


def test_ranking_depths_do_not_raise_budgets(artifacts: dict[str, Any],
                                             arms: dict[str, Any]) -> None:
    funnel = artifacts["die05c_candidate_funnel"]
    for arm, report in funnel["arms"].items():
        assert report["budgets"] == cfg.EFFECTIVE_BUDGETS
        ranked = arms[arm].ranked
        for k in cfg.K_VALUES:
            stage = {row["stage"]: row for row in report["at_k"][str(k)]["funnel"]}
            assert stage["selected_for_verification"]["denominator"] == 8
            assert stage["selected_for_verification"]["numerator"] == 8
            assert stage["retained_at_K"]["denominator"] == k
            assert stage["retained_at_K"]["numerator"] == min(len(ranked), k)
            assert stage["retained_at_K"]["extra"]["unfilled_slots"] == max(0, k - len(ranked))


# --- leakage guards -----------------------------------------------------------


def test_selection_projection_rejects_label_fields() -> None:
    sch.assert_no_label_fields({"entity": "a.test", "relevance_score": 0.5})
    for forbidden in ("label", "reference", "held_out", "verdict", "ground_truth"):
        with pytest.raises(sch.LabelLeakageError):
            sch.assert_no_label_fields({forbidden: "x"})
    with pytest.raises(sch.LabelLeakageError):
        sch.assert_no_label_fields({"independent_label_recall": 0.5})


def test_ranking_does_not_read_corpus_labels(monkeypatch: pytest.MonkeyPatch,
                                             arms: dict[str, Any],
                                             artifacts: dict[str, Any]) -> None:
    baseline = sch.rank_views(
        [
            sch.build_view(entity, "ct", "INDEPENDENT_OBSERVATION", 0.5, 1)
            for entity in arms["D2_BASELINE"].ranked[:100]
        ],
        sch.D4_EVIDENCE_AWARE,
    )
    monkeypatch.setattr(dc, "REFERENCE_LABELS", {})
    monkeypatch.setattr(dc, "FROZEN_REFERENCE", frozenset())
    after = sch.rank_views(
        [
            sch.build_view(entity, "ct", "INDEPENDENT_OBSERVATION", 0.5, 1)
            for entity in arms["D2_BASELINE"].ranked[:100]
        ],
        sch.D4_EVIDENCE_AWARE,
    )
    assert after == baseline
    assert artifacts["die05c_scheduler_ablations"]["held_out_labels_used_in_selection"] is False


# --- identity accounting ------------------------------------------------------


def test_identity_layers_are_separate_and_bounded(arms: dict[str, Any]) -> None:
    for name in cfg.SOURCE_CONTRIBUTION_ARMS:
        data = arms[name]
        layers = data.layers
        assert tuple(layers) == tuple(cfg.IDENTITY_LAYERS)
        assert layers["raw_records"]["count"] == data.raw_records
        assert layers["observations"]["count"] == data.observation_records
        assert layers["canonical_hostnames"]["count"] <= data.deduplicated_candidates
        assert layers["icann_registrable_domains"]["count"] <= layers["canonical_hostnames"]["count"]
        assert layers["hosted_tenants"]["count"] >= 0
        assert layers["urls"]["count"] >= 0
        for layer in layers.values():
            assert layer["share_of_raw_records"]["numerator"] == layer["count"]
            assert layer["share_of_raw_records"]["denominator"] == data.raw_records


def test_observation_gate_identity_contracts(arms: dict[str, Any]) -> None:
    d1 = arms["D1_OBSERVATION_ONLY"]
    assert d1.observation_records == len(dc.OBSERVATION_RECORDS)
    assert d1.eligible_observations < d1.observation_records
    assert "FUTURE_OBSERVATION" in d1.gate_rejections
    assert "NON_POSITIVE_OBSERVATION" in d1.gate_rejections
    assert d0_no_observation_source(arms)


def d0_no_observation_source(arms: dict[str, Any]) -> bool:
    d0 = arms["D0_GENERATION_ONLY"]
    return d0.observation_records == 0 and d0.layers["observations"]["count"] == 0


# --- unknown metrics ----------------------------------------------------------


def test_label_dependent_metrics_are_unknown_not_zero(artifacts: dict[str, Any]) -> None:
    unknown = [
        row for row in _walk(artifacts)
        if row.get("status") == "UNKNOWN" and "name" in row
    ]
    assert unknown
    for row in unknown:
        assert row["value"] is None
        assert row["numerator"] is None
        assert row["denominator"] is None
        assert row["undefined_reason"] == "independent_labels_blocked"
        assert row["value"] != 0
    d2 = artifacts["die05c_candidate_funnel"]["arms"]["D2_UNION"]["at_k"]["8"]["metrics"]
    assert set(d2["label_dependent_metrics"]) == set(cfg.LABEL_DEPENDENT_METRICS)
    assert d2["production_relevant"] is True


def test_measured_metrics_have_explicit_denominators(artifacts: dict[str, Any]) -> None:
    d2 = artifacts["die05c_candidate_funnel"]["arms"]["D2_UNION"]["at_k"]["8"]["metrics"]
    for name in ("source_coverage", "overlap_jaccard", "retention_rate",
                 "displacement", "abstention"):
        assert d2[name]["denominator"] > 0
        assert d2[name]["numerator"] >= 0
        assert d2[name]["undefined_reason"] == ""
    assert d2["unfilled_slots"]["extra"]["counted_as_false_positive"] is False


# --- replay, equivalence and performance --------------------------------------


def test_die03_replay_contracts_are_preserved() -> None:
    record = die05a.SNAPSHOT_RECORD
    snapshot = rp.parse_snapshot_record(record)
    observation = rp.snapshot_to_observation(snapshot)
    report = rp.replay_snapshots([record], selected=(die05a.INCREMENTAL_ENTITY,))
    candidate = report.candidates[0]
    assert getattr(candidate, "threat_verdict", None) == "NO_THREAT_VERDICT"
    assert getattr(candidate, "is_malicious", True) is False
    assert observation.source_record_id == "ct-record-0001"
    assert observation.upstream_source_id == "ct-snapshot-2026-11-01"
    assert report.classifications[0]["threat_verdict"] == "NO_THREAT_VERDICT"
    assert rp.IDENTITY_VERSION == "die03-identity-v1"


def test_sound_prefilter_equivalence_on_sample(arms: dict[str, Any]) -> None:
    entities = sorted(arms["D2_UNION"].source_entities)[:50]
    for entity in entities:
        assert bm.match(entity, dc.BRANDS, bm.M4) == bm.match_reference(entity, dc.BRANDS, bm.M4)


def test_performance_is_measured_not_extrapolated(
    artifacts: dict[str, Any], config: dict[str, Any]
) -> None:
    perf = artifacts["die05c_performance"]
    assert perf["runs_complete"] is True
    assert perf["incomplete_runs"] == []
    assert perf["extrapolation"] == "NOT_PERFORMED"
    assert perf["data_classification"]["primary_corpus"] == "SYNTHETIC_CONTROLLED"
    assert perf["data_classification"]["dnsniffer_raw_data_reused"] is False
    assert perf["measured_local"]["resume_correctness"]["pass"] is True
    assert perf["measured_local"]["historical_regression_replay"]["pass"] is True
    assert perf["measured_local"]["historical_regression_replay"]["data_kind"] == (
        "PERMITTED_HISTORICAL_REGRESSION"
    )
    for stage in ("parse", "canonicalize", "match", "rank"):
        assert perf["measured_local"][stage]["records"] > 0
        assert perf["measured_local"][stage]["seconds_local"] > 0
    assert perf["measured_local"]["data_sizes"]["union_entities"] == (
        artifacts["die05c_scheduler_ablations"]["union_entities"]
    )


# --- source selection ---------------------------------------------------------


def test_source_selection_is_no_selection_with_gate_meanings(
    artifacts: dict[str, Any]
) -> None:
    selection = artifacts["die05c_source_selection"]
    assert selection["decision"] == "NO_SELECTION"
    assert selection["gates"]["G3-B"]["meaning"] == runner.GATE_MEANINGS["G3-B"]
    assert selection["gates"]["G3-C"]["meaning"] == runner.GATE_MEANINGS["G3-C"]
    assert selection["gates"]["G4"]["meaning"] == runner.GATE_MEANINGS["G4"]
    assert all(gate["status"] == "NOT_PASSED" for gate in selection["gates"].values())
    assert selection["data_restrictions"]["dnsniffer_raw_data_reuse"] is False
    assert selection["owner_decisions"] == "PENDING"
    assert selection["result_kind"] == "synthetic"
    assert selection["empirical_status"] == "BLOCKED"
