"""Exact-value and invariant verification for the DIE-12 monitoring benchmark.

The tests validate the frozen controlled expectations, the mandatory invariants
with explicit numerators/denominators, the real-module backend cross-check and
the honest provenance of every committed artifact. They are offline: no socket,
provider request, Neon endpoint, deployment or policy promotion is involved.

The final test regenerates the offline artifacts and compares them with the
committed copies, excluding only measured wall-clock/memory/database fields.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = _ROOT / "scripts" / "bench" / "die12_benchmark.py"
_ARTIFACTS = _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
sys.path.insert(0, str(_ROOT))
sys.path.insert(0, str(_ROOT / "scripts" / "bench"))

if "die12_benchmark" not in sys.modules:
    _spec = importlib.util.spec_from_file_location("die12_benchmark", _SCRIPT)
    assert _spec and _spec.loader
    _module = importlib.util.module_from_spec(_spec)
    sys.modules["die12_benchmark"] = _module
    _spec.loader.exec_module(_module)

die12 = sys.modules["die12_benchmark"]

ARTIFACT_NAMES = (
    "die12_controlled_benchmark", "die12_scheduler_concurrency",
    "die12_alert_dedup", "die12_quota_enforcement", "die12_performance",
    "die12_application_restart", "die12_browser_e2e",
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


def test_expectations_frozen_before_execution() -> None:
    frozen = die12.freeze_expectations()
    assert die12.sha256_payload(frozen) == die12.FROZEN_EXPECTATIONS_HASH
    assert len(die12.FROZEN_EXPECTATIONS_HASH) == 64
    assert len(frozen) == 23
    families = {}
    for scenario_id, spec in frozen.items():
        assert scenario_id.startswith("S") and "_" in scenario_id
        families[spec["family"]] = families.get(spec["family"], 0) + 1
        assert spec["expected"], scenario_id
    assert families == die12.FAMILY_COUNTS
    assert die12.DENOMINATORS["mandatory_invariants"] == 20


def test_frozen_corpus_covers_every_declared_scenario() -> None:
    required = {
        "S01_REPEATED_UNCHANGED", "S02_NEW_ELIGIBLE_OBSERVATION",
        "S03_CONTROLLED_DNS_CHANGE", "S04_SCREENSHOT_VISUAL_CHANGE",
        "S05_INERT_AUTH_FORM_ADDED", "S06_FORM_DESTINATION_CHANGED",
        "S07_RELATIONSHIP_MEMBERSHIP_CHANGE", "S08_UNSUPPORTED_COMPARISON",
        "S09_PROVIDER_TIMEOUT", "S10_AUTHORITATIVE_REMOVAL",
        "S11_BUDGET_EXHAUSTION", "S12_PAUSE_RESUME", "S13_AUTH_REVOCATION",
        "S14_DUPLICATE_SCHEDULED_OCCURRENCE", "S15_CONCURRENT_JOB_CLAIMS",
        "S16_WORKER_TERMINATION", "S17_LEASE_EXPIRY_STALE_REJECTION",
        "S18_RESTART_RECOVERY", "S19_DOWNTIME_CATCHUP", "S20_RETRY_EXHAUSTION",
        "S21_DUPLICATE_ALERT_DELIVERY", "S22_RESOLUTION_RECURRENCE",
        "S23_CROSS_TENANT_ATTEMPT",
    }
    assert set(die12.FROZEN_EXPECTATIONS) == required


# ---------------------------------------------------------------------------
# Controlled benchmark artifact
# ---------------------------------------------------------------------------


def test_controlled_benchmark_matches_frozen_expectations(
    artifacts: dict[str, dict]
) -> None:
    payload = artifacts["die12_controlled_benchmark"]
    assert payload["status"] == "CONTROLLED"
    assert payload["expectations_declared_before_execution"] is True
    assert payload["frozen_expectations_hash"] == die12.FROZEN_EXPECTATIONS_HASH
    assert payload["hashes"]["expectations_sha256"] == die12.FROZEN_EXPECTATIONS_HASH
    assert payload["scenario_count"] == 23
    assert payload["match_count"] == 23
    assert payload["all_scenarios_match"] is True
    assert payload["mandatory_invariants_pass"] is True
    scenarios = {item["scenario_id"]: item for item in payload["scenarios"]}
    assert len(scenarios) == 23
    for scenario_id, expected in die12.FROZEN_EXPECTATIONS.items():
        item = scenarios[scenario_id]
        assert item["declared_expected"] == expected["expected"], scenario_id
        assert all(item["observed"].get(key) == value
                   for key, value in expected["expected"].items()), scenario_id
        assert item["match"] is True, scenario_id


def test_mandatory_invariants_have_numerators_and_denominators(
    artifacts: dict[str, dict]
) -> None:
    payload = artifacts["die12_controlled_benchmark"]
    invariants = {item["id"]: item for item in payload["invariants"]}
    assert len(invariants) == 20
    assert set(invariants) == {f"INV-{index:02d}" for index in range(1, 21)}
    for item in invariants.values():
        assert item["denominator"] > 0, item["id"]
        assert 0 <= item["numerator"] <= item["denominator"], item["id"]
        assert isinstance(item["pass"], bool) and item["pass"] is True, item["id"]
        assert item["description"]
    assert invariants["INV-01"]["numerator"] == 0
    assert 0 < invariants["INV-02"]["numerator"] == invariants["INV-02"]["denominator"]
    assert invariants["INV-04"]["numerator"] == 0
    assert invariants["INV-05"]["numerator"] == 0
    assert invariants["INV-07"]["numerator"] == invariants["INV-07"]["denominator"] == 1
    assert invariants["INV-12"]["numerator"] == 0
    assert invariants["INV-15"]["numerator"] == 0
    assert invariants["INV-16"]["numerator"] == invariants["INV-16"]["denominator"] == 3
    assert invariants["INV-19"]["numerator"] == invariants["INV-19"]["denominator"] == 23
    assert invariants["INV-20"]["numerator"] == invariants["INV-20"]["denominator"] == 23


def test_backend_cross_check_is_real_and_honest(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die12_controlled_benchmark"]
    cross = payload["backend_cross_check"]
    assert cross["scenarios_checked"] == 10
    assert cross["agreements"] == 10
    assert cross["material_disagreements"] == []
    assert cross["policy"]
    scenarios = {item["scenario_id"]: item for item in payload["scenarios"]}
    for scenario_id in (
        "S01_REPEATED_UNCHANGED", "S02_NEW_ELIGIBLE_OBSERVATION",
        "S03_CONTROLLED_DNS_CHANGE", "S04_SCREENSHOT_VISUAL_CHANGE",
        "S05_INERT_AUTH_FORM_ADDED", "S06_FORM_DESTINATION_CHANGED",
        "S07_RELATIONSHIP_MEMBERSHIP_CHANGE", "S08_UNSUPPORTED_COMPARISON",
        "S09_PROVIDER_TIMEOUT", "S10_AUTHORITATIVE_REMOVAL",
    ):
        backend = scenarios[scenario_id]["backend_cross_check"]
        assert backend["status"] == "MEASURED", scenario_id
        assert backend["agreement"] is True, scenario_id
        assert backend["score_fields"] == 0, scenario_id
        assert backend["evidence_refs_present"] is True, scenario_id


def test_controlled_correctness_is_not_effectiveness(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die12_controlled_benchmark"]
    controls = payload["controls"]
    assert controls["controlled_correctness_is_not_empirical_detection_accuracy"] is True
    assert controls["no_effectiveness_claim"] is True
    assert controls["no_policy_promotion"] is True
    assert controls["no_ai_features"] is True
    assert controls["frozen_fixtures_only"] is True
    assert payload["calibration"]["status"] == "BLOCKED"
    assert payload["calibration"]["new_weights_thresholds_probabilities"] == 0
    assert payload["calibration"]["independent_threat_labels"] == 0


# ---------------------------------------------------------------------------
# Scheduler, dedup and quota artifacts
# ---------------------------------------------------------------------------


def test_scheduler_artifact_exercises_real_modules(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die12_scheduler_concurrency"]
    assert payload["status"] == "MEASURED"
    assert len(payload["scenarios"]) == 9
    assert payload["real_modules_exercised"]["core.monitoring.schedule"] is True
    assert payload["real_modules_exercised"]["core.monitoring.scheduler"] is True
    assert all(item["status"] == "MEASURED" for item in payload["scenarios"])
    assert all(item["match"] is True for item in payload["scenarios"])
    assert len(payload["invariants"]) == 8
    assert all(item["pass"] is True for item in payload["invariants"])
    assert payload["fencing"]["stale_token_rejected"] is True
    assert payload["fencing"]["lease_expiry_requeues"] is True


def test_alert_dedup_artifact_exercises_real_lifecycle(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die12_alert_dedup"]
    assert payload["status"] == "MEASURED"
    assert len(payload["scenarios"]) == 2
    assert all(item["status"] == "MEASURED" for item in payload["scenarios"])
    assert all(item["match"] is True for item in payload["scenarios"])
    assert payload["alert_policy"]["fingerprint_excludes"] == [
        "investigation_id", "collected_at", "observed_at",
    ]
    assert payload["alert_policy"]["resolution_requires_authoritative_evidence"] is True
    assert payload["alert_policy"]["no_score_or_probability"] is True
    assert all(item["pass"] is True for item in payload["invariants"])


def test_quota_artifact_fail_closed_and_tenant_scoped(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die12_quota_enforcement"]
    assert payload["status"] == "MEASURED"
    assert len(payload["scenarios"]) == 2
    assert all(item["status"] == "MEASURED" for item in payload["scenarios"])
    assert all(item["match"] is True for item in payload["scenarios"])
    assert payload["quota_category"] == "operational"
    assert payload["fail_closed_on_accounting_error"] is True
    assert payload["cross_tenant_keys_isolated"] is True
    assert all(item["pass"] is True for item in payload["invariants"])


# ---------------------------------------------------------------------------
# Performance artifact
# ---------------------------------------------------------------------------


def test_performance_measured_with_explicit_separation(
    artifacts: dict[str, dict]
) -> None:
    payload = artifacts["die12_performance"]
    assert payload["status"] == "MEASURED"
    assert payload["sizes_measured"] == [10, 100, 1000]
    assert payload["error_count"] == 0
    assert payload["peak_memory_bytes"] > 0
    assert payload["payload_sizes"]["single_observation_and_alert_bytes"] > 0
    assert "investigation cost" in payload["separation"]["investigation_cost"]
    assert payload["separation"]["no_extrapolation"] is True
    for key in ("schedule_materialization", "claim_latency", "alert_processing", "alert_dedup"):
        rows = {item["targets"]: item for item in payload[key]}
        assert set(rows) == {10, 100, 1000}, key
        assert all(item["status"] == "MEASURED" for item in rows.values()), key
    assert all(item["targets"] == 10 for item in payload["claim_latency"][:1])


def test_database_metrics_are_disposable_and_clean(
    artifacts: dict[str, dict]
) -> None:
    payload = artifacts["die12_performance"]
    db = payload["database"]
    assert db["status"] in {"MEASURED", "UNAVAILABLE", "NOT_MEASURED"}
    if db["status"] == "MEASURED":
        assert db["neon"] is False
        assert db["database_identity"]["classification"] == "DISPOSABLE_LOOPBACK_POSTGRESQL"
        assert db["rows_inserted"] == 1000
        assert db["query_rows"] > 0
        assert db["database_size_bytes"] > 0
        assert db["cleanup_verified"] is True
        assert db["leftover_tables"] == []
        assert db["credentials_in_artifact"] is False
    if db["status"] == "UNAVAILABLE":
        assert db["reason"]


def test_projected_workloads_state_assumptions(artifacts: dict[str, dict]) -> None:
    payload = artifacts["die12_performance"]
    projection = payload["projected_workloads"]
    assert projection["status"] == "PROJECTION_FROM_EXPLICIT_ASSUMPTIONS"
    assert projection["not_a_measurement"] is True
    assert projection["assumptions"]["brands"] == [1, 10, 50]
    rows = {item["brands"]: item for item in projection["rows"]}
    assert set(rows) == {1, 10, 50}
    assert all(item["quota_binding"] is True for item in rows.values())
    assert ([rows[brands]["quota_capped_daily_occurrences"] for brands in (1, 10, 50)]
            == [100, 1000, 5000])
    assert all(item["nominal_daily_observation_bytes"] > 0 for item in rows.values())


# ---------------------------------------------------------------------------
# Provenance and regeneration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ARTIFACT_NAMES)
def test_artifact_provenance_and_controlled_status(
    artifacts: dict[str, dict], name: str
) -> None:
    payload = artifacts[name]
    assert payload.get("schema") == die12.SCHEMA, name
    assert payload.get("label") == die12.LABEL, name
    assert payload.get("generated_at"), name
    assert payload["calibration"]["status"] == "BLOCKED", name
    assert payload["calibration"]["new_weights_thresholds_probabilities"] == 0, name
    contract = payload["execution_contract"]
    assert contract["network"] == "FORBIDDEN", name
    assert contract["provider_calls"] == 0, name
    assert contract["neon"] is False, name
    assert contract["deployment"] is False, name


_VOLATILE_KEYS = frozenset({
    "generated_at", "status", "database", "database_identity", "insert_ms",
    "indexed_query_ms", "peak_memory_bytes", "materialize_ms", "claim_ms",
    "process_ms", "dedup_ms", "query_rows", "database_size_bytes",
    "history_replay_ms", "payload_sizes", "artifact_growth", "index_sizes",
    "timings_ms", "steps", "browser_events", "api_events", "checks",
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
    fresh = die12.generate_artifacts(tmp_path)
    for filename, payload in fresh.items():
        committed = json.loads((_ARTIFACTS / filename).read_text(encoding="utf-8"))
        assert committed["hashes"] == payload["hashes"], filename
        assert _without_measured_values(committed) == _without_measured_values(payload), filename


def test_no_forbidden_numeric_claims_in_any_scenario(artifacts: dict[str, dict]) -> None:
    for name in ARTIFACT_NAMES[:4]:
        payload = artifacts[name]
        for scenario in payload["scenarios"]:
            observed = scenario["observed"]
            assert die12._has_forbidden_fields(observed) is False, (name, scenario["scenario_id"])
