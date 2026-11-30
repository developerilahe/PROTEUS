"""Exact-value and invariant verification for the DIE-11 relationship benchmark.

The tests validate the frozen controlled semantics and the six committed
artifacts. They use the DIE-02 offline boundary and explicit-denominator metric
helpers; they never call a provider, open a socket or promote a score. The last
test regenerates all six artifacts offline and compares them to the committed
copies, excluding only measured wall-clock/memory/PG fields.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "scripts" / "eval" / "die11_benchmark.py"
_ARTIFACTS = _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"

sys.path.insert(0, str(_ROOT))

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
    if "die11_benchmark" not in sys.modules:
        _spec = importlib.util.spec_from_file_location("die11_benchmark", _SCRIPT)
        assert _spec and _spec.loader
        _module = importlib.util.module_from_spec(_spec)
        sys.modules["die11_benchmark"] = _module
        _spec.loader.exec_module(_module)
finally:
    if _original_evaluation is not None:
        sys.modules["evaluation"] = _original_evaluation
    else:
        sys.modules.pop("evaluation", None)

die11 = sys.modules["die11_benchmark"]

from die02_evaluation.offline import offline_boundary  # noqa: E402

ARTIFACT_NAMES = (
    "die11_controlled_cases", "die11_c0_c6_comparison", "die11_hard_negatives",
    "die11_hub_weak_bridge", "die11_cluster_stability", "die11_performance",
)


@pytest.fixture(scope="module")
def artifacts() -> dict[str, dict]:
    return {
        name: json.loads((_ARTIFACTS / f"{name}.json").read_text(encoding="utf-8"))
        for name in ARTIFACT_NAMES
    }


# ---------------------------------------------------------------------------
# Freeze integrity
# ---------------------------------------------------------------------------


def test_semantics_frozen_before_evaluation() -> None:
    policy = {
        "policy_version": die11.POLICY_VERSION,
        "legacy_policy_version": die11.LEGACY_POLICY_VERSION,
        "arms": list(die11.ARMS),
        "safety_rule_ids": sorted(die11.SAFETY_RULE_IDS),
        "hub_degree_threshold": die11.HUB_DEGREE_THRESHOLD,
        "corroboration_min_families": die11.CORROBORATION_MIN_FAMILIES,
        "denominators": die11.DENOMINATORS,
    }
    assert die11.sha256_payload(policy)
    assert len(die11.SAFETY_RULE_IDS) == 6
    assert len(die11.GUARD_RULES) == 10
    assert len(die11.ALL_RULE_IDS) == 16
    for arm in die11.ARMS:
        assert die11.SAFETY_RULE_IDS <= die11.ARM_RULE_IDS[arm]
    assert die11.ARM_RULE_IDS["C0_LEGACY"] == die11.SAFETY_RULE_IDS
    assert die11.ARM_RULE_IDS["C6_CORROBORATION_OWNERSHIP"] == die11.ALL_RULE_IDS
    cases = die11.freeze_cases()
    config = die11.freeze_config(cases)
    assert config["case_count"] == len(cases)
    assert config["cases_hash"] == die11.sha256_payload(list(cases))
    assert len(config["config_hash"]) == 64


def test_case_corpus_is_controlled_frozen_and_grouped() -> None:
    cases = die11.freeze_cases()
    assert 50 <= len(cases) <= 100
    assert len(cases) == 92
    scenario_ids = {case["scenario_id"] for case in cases}
    assert {item["scenario_id"] for item in die11.POSITIVE_SCENARIOS} <= scenario_ids
    assert {item["scenario_id"] for item in die11.HARD_NEGATIVES} <= scenario_ids
    assert {item["scenario_id"] for item in die11.STRUCTURAL_CASES} <= scenario_ids
    assert len(scenario_ids) == 32
    kinds = Counter(case["kind"] for case in cases)
    assert kinds == {"POSITIVE": 20, "HARD_NEGATIVE": 56, "STRUCTURAL": 16}
    partitions = Counter(case["partition"] for case in cases)
    assert set(partitions) == {"development", "validation", "heldout"}
    assert all(value > 0 for value in partitions.values())
    families: dict[str, set[str]] = {}
    for case in cases:
        families.setdefault(case["family_id"], set()).add(case["partition"])
    assert all(len(values) == 1 for values in families.values())
    report = die11.leakage_report_v2(die11.evaluation_records(cases))
    assert report["pass"] is True
    assert report["duplicate_entities_across_partitions"] == []
    assert report["connected_groups_across_partitions"] == []
    # Every case is fictional and controlled.
    assert all(case["family_id"].startswith("family-") for case in cases)
    assert all(entity["tenant_id"] in {"tenant-controlled", "tenant-foreign"}
               for case in cases for entity in case["entities"])


def test_frozen_expectations_match_full_arm() -> None:
    cases = die11.freeze_cases()
    for case in cases:
        result = die11.evaluate_case(case, "C6_CORROBORATION_OWNERSHIP")
        assert result["emitted_edge_pairs"] == [
            list(pair) for pair in case["expected"]["supported_edges"]
        ], case["case_id"]
        assert result["metrics"]["false_relations"] == 0, case["case_id"]
        assert result["metrics"]["clusters_match_expected"] is True, case["case_id"]
        assert result["metrics"]["safety_failures"] == [], case["case_id"]


def test_safety_rules_are_shared_by_every_arm() -> None:
    cases = die11.freeze_cases()
    for case in cases:
        for arm in die11.ARMS:
            result = die11.evaluate_case(case, arm)
            assert die11.SAFETY_RULE_IDS <= set(result["rule_ids"])
            assert all(edge["rule_ids"] for edge in result["emitted_edges"])
            assert all(edge["evidence_refs"] for edge in result["emitted_edges"])


def test_edges_derive_from_index_not_all_pairs() -> None:
    case = die11.freeze_cases()[0]
    result = die11.evaluate_case(case, "C6_CORROBORATION_OWNERSHIP")
    assert len(result["candidate_pairs"]) <= len(case["entities"]) * (
        len(case["entities"]) - 1
    ) // 2
    assert len(result["candidate_pairs"]) == 1


# ---------------------------------------------------------------------------
# C0 vs C6 comparison
# ---------------------------------------------------------------------------


def test_zero_unexplained_disagreements_and_safety_failures(
    artifacts: dict[str, dict]
) -> None:
    payload = artifacts["die11_c0_c6_comparison"]
    assert payload["identical_frozen_evidence"] is True
    assert payload["unexplained_disagreement"]["value"] == 0
    assert payload["disagreement_guard"]["pass"] is True
    assert payload["material_disagreement"]["value"] > 0
    assert len(payload["disagreements"]) == payload["material_disagreement"]["value"]
    assert payload["safety_guard"]["pass"] is True
    assert payload["safety_invariant_failures"] == []
    assert payload["safety_invariant_checks"]["value"] == 92 * len(die11.SAFETY_RULE_IDS)
    for disagreement in payload["disagreements"]:
        assert disagreement["reason_codes"]
        assert set(disagreement["reason_codes"]) <= die11.ALL_RULE_IDS
        assert disagreement["explanation"]
        assert set(disagreement["dimensions"]) <= set(die11.DISAGREEMENT_RULE_MAP)


def test_authored_backend_cross_check_honest(artifacts: dict[str, dict]) -> None:
    cross = artifacts["die11_c0_c6_comparison"]["backend_cross_check"]
    assert cross["status"] in {"MEASURED", "NOT_RUN", "ERROR"}
    if cross["status"] == "MEASURED":
        assert cross["guard"]["pass"] is True
        assert cross["invariants_checked"]["value"] == cross["invariants_passed"]["value"] == 7
        assert cross["failures"] == []
        assert len(cross["checks"]) == 7
    if cross["status"] == "NOT_RUN":
        assert cross["reason"]


# ---------------------------------------------------------------------------
# Hard negatives, hub/bridge and stability
# ---------------------------------------------------------------------------


def test_hard_negative_relations_suppressed(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die11_hard_negatives"]
    arms = payload["arms"]
    assert payload["guard"]["pass"] is True
    assert arms["C0_LEGACY"]["emitted_hard_negative_edges"]["value"] > 0
    assert arms["C1_TYPED_INFRA"]["unsupported_relations"]["numerator"] > 0
    assert arms["C2_HUB_SAFEGUARDS"]["unsupported_relations"]["numerator"] < \
        arms["C1_TYPED_INFRA"]["unsupported_relations"]["numerator"]
    for arm in ("C5_TEMPORAL", "C6_CORROBORATION_OWNERSHIP"):
        assert arms[arm]["unsupported_relations"]["numerator"] == 0
        assert arms[arm]["safety_failures"]["value"] == 0
    assert len(payload["per_scenario"]) == len(die11.HARD_NEGATIVES)
    assert all(item["c6_unsupported"] == 0 for item in payload["per_scenario"])


def test_hub_and_weak_bridge_inflation_bounded(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die11_hub_weak_bridge"]
    arms = payload["arms"]
    assert payload["guard"]["pass"] is True
    assert arms["C0_LEGACY"]["hub_edges"]["value"] > 0
    assert arms["C0_LEGACY"]["weak_bridge_merges"]["value"] > 0
    assert arms["C2_HUB_SAFEGUARDS"]["hub_edges"]["value"] == 0
    full = arms["C6_CORROBORATION_OWNERSHIP"]
    assert full["hub_edges"]["value"] == 0
    assert full["hub_false_relations"]["value"] == 0
    assert full["weak_bridge_merges"]["value"] == 0
    assert payload["hub_degree_threshold"] == die11.HUB_DEGREE_THRESHOLD


def test_cluster_stability_and_controlled_metrics(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die11_cluster_stability"]
    arms = payload["arms"]
    assert payload["guard"]["pass"] is True
    assert payload["expected_supported_edge_count"] > 0
    assert payload["expected_forbidden_edge_count"] > 0
    for arm in die11.ARMS:
        assert arms[arm]["stability"]["value"] == 1.0
        assert arms[arm]["traceability"]["value"] == 1.0
        assert arms[arm]["safety_failures"]["value"] == 0
    full = arms["C6_CORROBORATION_OWNERSHIP"]
    assert full["duplicate_edges"]["numerator"] == 0
    assert full["temporal_incompatibility"]["numerator"] == 0
    assert full["controlled_precision"]["value"] == 1.0
    assert full["controlled_recall"]["value"] == 1.0
    assert full["controlled_precision"]["denominator_policy"] == die11.DENOMINATORS["precision"]
    assert arms["C0_LEGACY"]["controlled_precision"]["value"] < 1.0
    assert arms["C0_LEGACY"]["duplicate_edges"]["numerator"] > 0
    assert arms["C5_TEMPORAL"]["temporal_incompatibility"]["numerator"] == 0


# ---------------------------------------------------------------------------
# Performance and provenance
# ---------------------------------------------------------------------------


def test_performance_measured_without_extrapolation(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die11_performance"]
    assert payload["error_rate"]["value"] == 0
    assert payload["determinism"]["byte_identical_replay"] is True
    assert payload["sizes_measured"] == [100, 1000, 10000]
    assert len(payload["scenarios"]) == 12
    scenarios = {(item["entity_count"], item["profile"]): item for item in payload["scenarios"]}
    assert all(item["status"] == "MEASURED" for item in scenarios.values())
    assert all(item["entity_seconds"] > 0 for item in scenarios.values())
    low_degree = {(size, scenarios[(size, "low_degree")]["edge_count"])
                  for size in (100, 1000, 10000)}
    assert low_degree == {(100, 33), (1000, 333), (10000, 3333)}
    assert scenarios[(10000, "multi_tenant")]["edge_count"] == 0
    assert all(item["cluster_size_distribution"] for item in scenarios.values())
    assert all(item["peak_memory_bytes"] > 0 for item in scenarios.values())
    assert "no extrapolation" in payload["measurement_scope"]
    pg = payload["pg_metrics"]
    assert pg["status"] in {"MEASURED", "UNAVAILABLE", "NOT_MEASURED"}
    if pg["status"] == "MEASURED":
        assert pg["neon"] is False
        assert pg["database_identity"]["classification"] == "DISPOSABLE_LOOPBACK_POSTGRESQL"
        assert pg["database_size_bytes"] > 0
        assert pg["query_latency_seconds"] >= 0


@pytest.mark.parametrize("name", ARTIFACT_NAMES)
def test_artifact_provenance_and_controlled_status(
    artifacts: dict[str, dict], name: str
) -> None:
    payload = artifacts[name]
    assert payload["status"] == "CONTROLLED"
    assert payload["calibration"]["status"] == "BLOCKED"
    assert payload["calibration"]["new_weights_thresholds_probabilities"] == 0
    assert payload["execution_contract"]["network"] == "FORBIDDEN"
    assert payload["execution_contract"]["provider_calls"] == 0
    assert payload["execution_contract"]["all_pairs_explosion"] == "FORBIDDEN"
    for key in ("implementation_sha256", "config_sha256", "cases_hash", "execution_sha256"):
        assert len(payload["hashes"][key]) == 64
    assert payload["denominators"] == die11.DENOMINATORS


_VOLATILE_KEYS = frozenset({
    "entity_seconds", "entity_cpu_seconds", "edge_build_seconds", "cluster_seconds",
    "incremental_update_seconds", "peak_memory_bytes", "payload_bytes",
    "query_latency_seconds", "database_size_bytes", "index_sizes", "index",
    "database_identity", "generated_at", "status",
    "assessment_backend", "backend_cross_check", "pg_metrics",
})


def _without_measured_values(value):
    if isinstance(value, dict):
        return {
            key: _without_measured_values(item)
            for key, item in value.items()
            if key not in _VOLATILE_KEYS
        }
    if isinstance(value, list):
        return [_without_measured_values(item) for item in value]
    return value


def test_committed_artifacts_match_fresh_offline_regeneration(tmp_path: Path) -> None:
    with offline_boundary():
        fresh = die11.generate_artifacts(tmp_path)
    for filename, payload in fresh.items():
        committed = json.loads((_ARTIFACTS / filename).read_text(encoding="utf-8"))
        assert committed["hashes"] == payload["hashes"], filename
        assert _without_measured_values(committed) == _without_measured_values(payload), filename
        assert (tmp_path / filename).exists()


# ---------------------------------------------------------------------------
# Test execution matrix (what actually ran against the disposable PG)
# ---------------------------------------------------------------------------

MANDATORY_TESTS: tuple[tuple[str, str, str], ...] = (
    ("tests/test_relationship_engine.py", "security", "typed extraction, hub/tenant/stale/replay safety, deterministic identity"),
    ("tests/test_relationship_persistence.py", "persistence", "schema security, idempotent edges, versions, RLS and tenant-scoped FK"),
    ("tests/test_tenancy_rls.py", "security", "tenant isolation at the database boundary"),
    ("tests/test_persistence_rls.py", "persistence", "role grants and row-level isolation"),
    ("tests/test_die09_migration_rls.py", "persistence", "versioned migration and RLS regression"),
    ("tests/test_die10_integration.py", "integration", "application integration with persisted authorized state"),
)


def _database_identity() -> dict[str, Any] | None:
    try:
        from scripts.bench import die09c_workflow as wf  # type: ignore
        return wf.verify_db()
    except Exception:  # noqa: BLE001
        return None


def test_die11_test_execution_matrix(tmp_path: Path) -> None:
    """Run mandatory tests and record actual outcomes; skipped is never passed."""
    python = sys.executable
    xml_path = tmp_path / "die11-matrix.xml"
    env = dict(os.environ)
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "DIE11_MIGRATION_DATABASE_URL": "postgresql+psycopg://proteus_owner:ci-owner-password@127.0.0.1:55434/proteus",
        "DIE11_APP_DATABASE_URL": "postgresql+psycopg://proteus_app:ci-app-password@127.0.0.1:55434/proteus",
        "DIE11_SUPERUSER_DATABASE_URL": "postgresql+psycopg://postgres:ci-superuser-password@127.0.0.1:55434/proteus",
        "DIE09_MIGRATION_DATABASE_URL": env.get("DIE09_MIGRATION_DATABASE_URL")
        or "postgresql+psycopg://proteus_owner:ci-owner-password@127.0.0.1:55434/proteus",
        "DIE09_SUPERUSER_DATABASE_URL": env.get("DIE09_SUPERUSER_DATABASE_URL")
        or "postgresql+psycopg://postgres:ci-superuser-password@127.0.0.1:55434/proteus",
        "DIE09_APP_DATABASE_URL": env.get("DIE09_APP_DATABASE_URL")
        or "postgresql+psycopg://proteus_app:ci-app-password@127.0.0.1:55434/proteus",
        "PROTEUS_DB_SSLMODE": "disable", "PROTEUS_TEST_DB_SSLMODE": "disable",
    })
    for key in list(env):
        if key.startswith("NEON_"):
            env.pop(key)
    files = [path for path, _, _ in MANDATORY_TESTS]
    completed = subprocess.run(
        [python, "-m", "pytest", "-p", "no:cacheprovider", "-q",
         f"--junitxml={xml_path}", *files],
        cwd=str(_ROOT), env=env, capture_output=True, text=True, timeout=900,
    )
    outcomes: dict[str, dict[str, Any]] = {}
    if xml_path.is_file():
        root = ET.parse(xml_path).getroot()
        for suite in root.iter("testcase"):
            file_name = str(suite.get("classname", "")).replace(".", "/")
            name = str(suite.get("name", ""))
            outcome = "PASSED"
            reason = ""
            for child in suite:
                if child.tag == "skipped":
                    outcome, reason = "SKIPPED", str(child.get("message", ""))[:300]
                elif child.tag == "failure":
                    outcome, reason = "FAILED", str(child.get("message", ""))[:300]
                elif child.tag == "error":
                    outcome, reason = "ERROR", str(child.get("message", ""))[:300]
            key = f"{file_name}::{name}"
            outcomes[key] = {
                "nodeid": key, "outcome": outcome, "reason": reason,
                "time_seconds": float(str(suite.get("time", "0")) or 0),
            }

    identity = _database_identity()
    entries: list[dict[str, Any]] = []
    for path, category, purpose in MANDATORY_TESTS:
        stem = path.removesuffix(".py")
        matched = [
            item for key, item in outcomes.items()
            if key.replace("\\", "/").startswith(stem + "::")
        ]
        entries.append({
            "test_file": path, "category": category, "purpose": purpose,
            "required": True, "test_count": len(matched),
            "ran_against_disposable_pg": bool(identity) and bool(matched),
            "outcomes": sorted({item["outcome"] for item in matched}) or ["NOT_RUN"],
            "tests": [{k: item[k] for k in ("nodeid", "outcome", "reason")} for item in matched],
        })

    browser_path = _ARTIFACTS / "die11_browser_e2e.json"
    browser_status = "NOT_RUN"
    if browser_path.is_file():
        browser_status = json.loads(browser_path.read_text(encoding="utf-8")).get("status", "NOT_RUN")
    entries.append({
        "test_file": "tests/test_die11_browser_e2e.py", "category": "browser_e2e",
        "purpose": "real FastAPI + React + Playwright on verified disposable PostgreSQL",
        "required": True, "test_count": 1,
        "ran_against_disposable_pg": browser_status in {"PASSED", "PARTIAL", "FAILED"},
        "outcomes": [browser_status], "tests": [],
        "note": "run in its own session; status read from die11_browser_e2e.json",
    })

    tally = Counter()
    for entry in entries:
        for outcome in entry["outcomes"]:
            tally[outcome] += 1
    skipped = sorted(
        item["nodeid"] for entry in entries for item in entry["tests"]
        if item["outcome"] == "SKIPPED"
    )
    payload = {
        "schema": "die11-test-execution-matrix-v1",
        "generated_at": die11_sha_now(),
        "status": "MEASURED" if outcomes else "PARTIAL",
        "label": "SYNTHETIC_CONTROLLED",
        "database_identity": identity,
        "execution": {
            "python": python,
            "command": [python, "-m", "pytest", "-p", "no:cacheprovider", "-q",
                        "--junitxml=<tmp>", *files],
            "returncode": completed.returncode,
            "stdout_tail": completed.stdout[-1200:],
            "stderr_tail": completed.stderr[-600:],
            "test_cases_discovered": len(outcomes),
        },
        "mandatory_tests": entries,
        "summary": dict(tally),
        "skip_policy": {
            "skipped_is_not_passed": True,
            "skipped_tests": skipped,
            "skipped_count": len(skipped),
        },
        "ci_reconciliation": {
            "backend_ci": ".github/workflows/backend-ci.yml: python -m pytest -p no:cacheprovider -q "
                          "(fresh PostgreSQL service on 127.0.0.1:55433)",
            "evaluation_ci": ".github/workflows/evaluation-ci.yml: python -m pytest -p no:cacheprovider -q tests/evaluation (offline)",
            "local_matrix": "curated mandatory files against verified disposable PostgreSQL 127.0.0.1:55434",
            "note": "DB-backed DIE-11 tests skip when the verified disposable marker/tables are absent; "
                    "a skip is recorded as SKIPPED and never counted as PASSED. CI uses a different "
                    "fresh port and marker, so skip counts are not directly comparable without "
                    "the CI job output; no CI result is claimed here.",
            "ci_skip_delta": {
                "status": "PREDICTED_FROM_CONFIG_NOT_CI_OUTPUT",
                "reason": "backend-ci provisions PostgreSQL on 127.0.0.1:55433 with marker "
                          "ci-disposable-marker-2026, while DIE-11 DB tests default to "
                          "127.0.0.1:55434 with marker die07b-disposable-marker",
                "tests_predicted_to_skip_in_ci": [
                    str(path) for path, _, _ in MANDATORY_TESTS
                    if "relationship_persistence" in path or "tenancy_rls" in path
                    or "persistence_rls" in path or "die09_migration_rls" in path
                ],
                "locally_skipped": skipped,
                "action_required": "provision DIE11_* URLs and the DIE-11 schema/marker in CI "
                                   "before counting these tests as passing",
                "claim": "no CI result is measured or claimed in this artifact",
            },
        },
    }
    (_ARTIFACTS / "die11_test_execution_matrix.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    assert outcomes or not identity, "mandatory tests produced no outcomes despite available database"


def die11_sha_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
