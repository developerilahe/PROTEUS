"""Exact-value and invariant verification for the DIE-10 controlled benchmark.

These tests validate the frozen benchmark specification and the six committed
artifacts. They use the DIE-02 offline boundary and metric helpers; they never
call a provider, open a socket or promote a score.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "scripts" / "eval" / "die10_benchmark.py"
_ARTIFACTS = _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"

sys.path.insert(0, str(_ROOT))

# pytest binds tests/evaluation as top-level "evaluation"; load the repository
# DIE-02 package under an unambiguous alias, then expose it only while the
# benchmark module (which imports evaluation.*) is being loaded.
_ALIAS = "die02_evaluation"
if _ALIAS not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        _ALIAS,
        _ROOT / "evaluation" / "__init__.py",
        submodule_search_locations=[str(_ROOT / "evaluation")],
    )
    assert _spec and _spec.loader
    _package = importlib.util.module_from_spec(_spec)
    sys.modules[_ALIAS] = _package
    _spec.loader.exec_module(_package)

_original_evaluation = sys.modules.get("evaluation")
sys.modules["evaluation"] = sys.modules[_ALIAS]
try:
    if "die10_benchmark" not in sys.modules:
        _spec = importlib.util.spec_from_file_location("die10_benchmark", _SCRIPT)
        assert _spec and _spec.loader
        _module = importlib.util.module_from_spec(_spec)
        sys.modules["die10_benchmark"] = _module
        _spec.loader.exec_module(_module)
finally:
    if _original_evaluation is not None:
        sys.modules["evaluation"] = _original_evaluation
    else:
        sys.modules.pop("evaluation", None)

die10 = sys.modules["die10_benchmark"]

from die02_evaluation.offline import offline_boundary  # noqa: E402


@pytest.fixture(scope="module")
def artifacts() -> dict[str, dict]:
    return {
        name: json.loads((_ARTIFACTS / f"{name}.json").read_text(encoding="utf-8"))
        for name in (
            "die10_frozen_policy", "die10_controlled_cases", "die10_legacy_vs_unified",
            "die10_ablations", "die10_mutations", "die10_performance",
        )
    }


# ---------------------------------------------------------------------------
# Freeze integrity
# ---------------------------------------------------------------------------


def test_policy_and_config_freeze_before_evaluation() -> None:
    policy = die10.freeze_policy()
    assert policy["policy_version"] == die10.POLICY_VERSION
    assert policy["policy_hash"] == die10.sha256_payload(
        {key: value for key, value in policy.items() if key != "policy_hash"}
    )
    assert policy["constraints"]["new_weights"] == 0
    assert policy["constraints"]["new_thresholds"] == 0
    assert policy["constraints"]["new_probabilities"] == 0
    assert policy["constraints"]["threat_verdict"] == "NEVER"
    assert len(policy["safety_rule_ids"]) == 9
    cases = die10.freeze_cases()
    config = die10.freeze_config(cases)
    assert config["case_count"] == len(cases)
    assert config["cases_hash"] == die10.sha256_payload(list(cases))
    assert config["config_hash"] != ""


def test_case_corpus_is_meaningful_and_grouped() -> None:
    cases = die10.freeze_cases()
    assert 50 <= len(cases) <= 100
    scenario_ids = {case["scenario_id"] for case in cases}
    assert {item["scenario_id"] for item in die10.SCENARIOS} <= scenario_ids
    assert {item["scenario_id"] for item in die10.HARD_NEGATIVES} <= scenario_ids
    assert {item["scenario_id"] for item in die10.POLICY_INVARIANTS} <= scenario_ids
    assert len(scenario_ids) == 31
    assert sum(1 for case in cases if case["hard_negative"]) == 68
    assert sum(1 for case in cases if case["kind"] == "POLICY_INVARIANT") == 8
    partitions = Counter(case["partition"] for case in cases)
    assert set(partitions) == {"development", "validation", "heldout"}
    assert all(value > 0 for value in partitions.values())
    families: dict[str, set[str]] = {}
    for case in cases:
        families.setdefault(case["family_id"], set()).add(case["partition"])
    assert all(len(values) == 1 for values in families.values())
    report = die10.leakage_report_v2(die10.evaluation_records(cases))
    assert report["pass"] is True
    assert report["duplicate_entities_across_partitions"] == []
    assert report["connected_groups_across_partitions"] == []


def test_frozen_expectations_match_unified_arm() -> None:
    cases = die10.freeze_cases()
    families = die10.ARM_FAMILIES["R6_FULL_UNIFIED"]
    for case in cases:
        decision = die10.evaluate_case(case, policy="unified", families=families)
        assert decision["conclusion"] == case["expected"]["unified_conclusion"], case["case_id"]
        assert decision["tier"] == case["expected"]["unified_tier"], case["case_id"]
        assert decision["threat_verdict"] == "NO_THREAT_VERDICT"


def test_safety_rules_are_shared_and_applied() -> None:
    assert len(die10.SAFETY_RULE_IDS) == 9
    assert all(rule["category"] == "safety" for rule in die10.FROZEN_RULES
               if rule["rule_id"] in die10.SAFETY_RULE_IDS)
    cases = die10.freeze_cases()
    for case in cases:
        for policy, families in (
            ("legacy", ()),
            ("unified", die10.ARM_FAMILIES["R6_FULL_UNIFIED"]),
        ):
            decision = die10.evaluate_case(case, policy=policy, families=families)
            assert die10.SAFETY_RULE_IDS <= set(decision["rule_trace"])


# ---------------------------------------------------------------------------
# Legacy vs unified
# ---------------------------------------------------------------------------


def test_zero_unexplained_legacy_unified_disagreements(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die10_legacy_vs_unified"]
    assert payload["identical_frozen_evidence"] is True
    assert payload["unexplained_disagreement"]["value"] == 0
    assert payload["disagreement_guard"]["pass"] is True
    assert payload["material_disagreement"]["value"] > 0
    assert len(payload["disagreements"]) == payload["material_disagreement"]["value"]
    for disagreement in payload["disagreements"]:
        assert disagreement["reason_codes"]
        assert set(disagreement["reason_codes"]) <= die10.ALL_RULE_IDS
        assert disagreement["explanation"]
        assert set(disagreement["before_legacy"]) == set(disagreement["after_unified"])
        assert set(disagreement["dimensions"]) <= set(die10.DISAGREEMENT_RULE_MAP)
    for record in payload["per_case"]:
        assert set(record["legacy"]) == set(record["unified"])
        assert record["legacy"]["threat_verdict"] in {"NO_THREAT_VERDICT", "BRAND_IMPERSONATION"}


def test_engine_cross_check_preserves_safety_and_uncertainty(artifacts: dict[str, dict]) -> None:
    cross = artifacts["die10_legacy_vs_unified"]["engine_cross_check"]
    assert cross["status"] in {"MEASURED", "NOT_RUN"}
    if cross["status"] == "MEASURED":
        assert cross["guard"]["pass"] is True
        assert cross["invariants_passed"]["value"] == cross["invariants_checked"]["value"] == 960
        assert cross["failures"] == {}
        assert cross["engine_policy_version"] == "die10-unified-assessment-policy-v1"


# ---------------------------------------------------------------------------
# Ablations
# ---------------------------------------------------------------------------


def test_ablations_incremental_and_safe(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die10_ablations"]
    arms = payload["arm_results"]
    assert tuple(arms) == die10.ARMS
    assert set(payload["safety_rules_applied_to_every_arm"]) == die10.SAFETY_RULE_IDS
    assert arms["R0_LEGACY"]["unsupported_conclusion"]["numerator"] > 0
    assert arms["R0_LEGACY"]["hard_negative_escalation"]["numerator"] > 0
    assert arms["R0_LEGACY"]["abstention"]["value"] == 0
    for arm in die10.ARMS[1:]:
        assert arms[arm]["unsupported_conclusion"]["numerator"] == 0
        assert arms[arm]["hard_negative_escalation"]["numerator"] == 0
        assert arms[arm]["safety_rule_failures"]["value"] == 0
    assert arms["R1_LEXICAL"]["supported_conclusions"]["count"] == 0
    assert arms["R2_NATIVE_INFRA"]["supported_conclusions"]["count"] == 8
    assert arms["R6_FULL_UNIFIED"]["supported_conclusions"]["count"] == 14
    assert payload["stability"]["value"] == 1.0
    assert len(payload["incremental_results"]) == 6
    increments = {
        (item["from"], item["to"]): item["incremental_useful_conclusions"]["numerator"]
        for item in payload["incremental_results"]
    }
    assert increments[("R1_LEXICAL", "R2_NATIVE_INFRA")] == 8
    assert increments[("R5_TEMPORAL", "R6_FULL_UNIFIED")] == 6
    assert increments[("R2_NATIVE_INFRA", "R3_VISUAL")] == 0


# ---------------------------------------------------------------------------
# Mutations and performance
# ---------------------------------------------------------------------------


def test_mutations_assert_all_safety_and_uncertainty_invariants(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die10_mutations"]
    assert len(payload["mutations"]) == len(die10.MUTATION_IDS) == 14
    assert payload["mutation_pass"]["value"] == 14
    assert payload["invariant_passed"] == payload["invariant_total"] == 29
    assert payload["guard"]["pass"] is True
    for mutation in payload["mutations"]:
        assert mutation["pass"] is True
        assert set(mutation["invariants"]) == set(die10.MUTATION_INVARIANTS[mutation["mutation_id"]])
        assert set(mutation["safety_rules_applied"]) == die10.SAFETY_RULE_IDS
        assert mutation["source_case_id"].startswith("die10-")
        assert all(result["pass"] for result in mutation["results"])


def test_performance_measured_deterministic_and_offline(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die10_performance"]
    scenarios = {item["scenario"]: item for item in payload["scenarios"]}
    for name in ("single_candidate", "eight_candidates", "250_candidates", "large_evidence",
                 "correlated_observations", "conflicting_observations", "historical_comparison",
                 "concurrent_investigations"):
        assert scenarios[name]["status"] == "MEASURED"
        assert scenarios[name]["wall_seconds"] > 0
        assert scenarios[name]["peak_memory_bytes"] > 0
    assert scenarios["250_candidates"]["candidate_count"] == 250
    assert payload["error_rate"]["value"] == 0
    assert payload["determinism"]["byte_identical_replay"] is True
    assert len(payload["rule_time"]) == len(die10.ALL_RULE_IDS)
    assert payload["correlation_overhead"]["denominator"] == die10.DENOMINATORS["correlation_overhead"]
    assert payload["measurement_scope"].startswith("in-process synthetic")


# ---------------------------------------------------------------------------
# Artifact provenance / honesty
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", (
    "die10_frozen_policy", "die10_controlled_cases", "die10_legacy_vs_unified",
    "die10_ablations", "die10_mutations", "die10_performance",
))
def test_artifact_provenance_and_uncalibrated_status(artifacts: dict[str, dict], name: str) -> None:
    payload = artifacts[name]
    assert payload["status"] == "UNCALIBRATED"
    assert payload["calibration"]["status"] == "BLOCKED"
    assert payload["label_dependent_metrics"]["precision"]["value"] is None
    assert payload["label_dependent_metrics"]["recall"]["value"] is None
    assert payload["label_dependent_metrics"]["precision"]["status"] == "UNKNOWN"
    assert payload["label_dependent_metrics"]["recall"]["status"] == "UNKNOWN"
    for key in ("implementation_sha256", "execution_sha256", "policy_sha256",
                "config_sha256", "cases_sha256"):
        assert len(payload["hashes"][key]) == 64
    assert payload["implementation_hash"] == payload["hashes"]["implementation_sha256"]
    assert payload["execution_hash"] == payload["hashes"]["execution_sha256"]
    assert payload["execution_contract"]["network"] == "FORBIDDEN"
    assert payload["execution_contract"]["provider_calls"] == 0
    assert payload["execution_contract"]["new_collection"] == 0
    assert payload["denominators"] == die10.DENOMINATORS


_TIMING_KEYS = frozenset({
    "wall_seconds", "cpu_seconds", "peak_memory_bytes", "overhead_seconds",
    "uncorrelated_wall_seconds", "correlated_wall_seconds",
})


def _without_timings(value):
    """Wall/CPU/peak-memory are measured values; only structure is replayable."""
    if isinstance(value, dict):
        return {key: _without_timings(item) for key, item in value.items()
                if key not in _TIMING_KEYS}
    if isinstance(value, list):
        return [_without_timings(item) for item in value]
    return value


def test_committed_artifacts_match_fresh_offline_regeneration(tmp_path: Path) -> None:
    with offline_boundary():
        fresh = die10.generate_artifacts(tmp_path)
    for filename, payload in fresh.items():
        committed = json.loads((_ARTIFACTS / filename).read_text(encoding="utf-8"))
        if filename == "die10_performance.json":
            committed = _without_timings(committed)
            payload = _without_timings(payload)
        assert committed == payload, filename
        assert (tmp_path / filename).exists()
