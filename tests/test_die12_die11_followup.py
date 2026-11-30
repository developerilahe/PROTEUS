"""DIE-12 bounded follow-up: contract tests for die12_die11_closure.json.

These tests validate the recorded evidence and the pure helpers of the follow-up
harness. They do not re-run the expensive browser/database flows and do not
weaken any assertion recorded in the artifact.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
HARNESS = ROOT / "scripts" / "eval" / "die12_die11_followup.py"
ARTIFACT = (
    ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
    / "die12_die11_closure.json"
)

_spec = importlib.util.spec_from_file_location("die12_die11_followup", HARNESS)
assert _spec is not None and _spec.loader is not None
followup = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(followup)


def _artifact() -> dict:
    return json.loads(ARTIFACT.read_text(encoding="utf-8"))


def test_artifact_contract():
    payload = _artifact()
    assert payload["artifact"] == "die12_die11_closure"
    assert payload["schema_version"] == followup.SCHEMA
    assert payload["label"] == "SYNTHETIC_CONTROLLED"
    assert payload["generated_at"] and payload["started_at"]
    assert payload["status"] == "COMPLETE_WITH_BLOCKERS"
    assert payload["scope"]["production_code_changed"] == 0
    assert payload["scope"]["commit_or_push"] is False
    assert set(payload["checks"]) == {
        "A_relationship_browser_e2e",
        "B_mandatory_database_tests",
        "C_legacy_monitoring_safety",
        "D_integration_harness_draining",
    }
    assert payload["hashes"]["harness"] == hashlib.sha256(HARNESS.read_bytes()).hexdigest()
    assert payload["environment"]["python_executable"] == str(followup.PYTHON)
    assert payload["environment"]["pythondontwritebytecode"] == "1"


def test_relationship_assertions_are_not_relabelled_as_pass():
    payload = _artifact()
    section = payload["checks"]["A_relationship_browser_e2e"]
    observed = {item["name"]: item for item in section["checks"]}
    assert set(observed) == set(followup.RELATIONSHIP_ASSERTIONS)
    for name, item in observed.items():
        assert item["result"] in {"PASS", "UNAVAILABLE"}
        assert item["evidence"], f"{name} has no evidence"
    # The eight gaps were previously UNAVAILABLE; none may be silently PASS
    # without a populated relationship envelope.
    ri = section["evidence"]["relationship_intelligence"]
    if ri["envelope_count"] == 0:
        assert all(item["result"] == "UNAVAILABLE" for item in observed.values())
    # The prior DIE-11 artifact is owned by another track and may be rewritten
    # concurrently; the follow-up artifact carries its own frozen gap list.
    assert set(section["prior_unavailable_steps"]) == set(followup.RELATIONSHIP_ASSERTIONS)


def test_relationship_e2e_used_real_application_and_recorded_blocker():
    section = _artifact()["checks"]["A_relationship_browser_e2e"]
    identity = section["database_identity"]
    assert identity["classification"] == "DISPOSABLE_LOOPBACK_POSTGRESQL"
    assert identity["host"] == "127.0.0.1" and identity["port"] == 55434
    assert identity["marker"] == "die07b-disposable-marker"
    assert identity["neon"] is False
    evidence = section["evidence"]
    assert evidence["eligibility_diagnostic"]["observed_provenance"] == ["LEGACY_UNKNOWN"]
    assert "INCOMPLETE_LINEAGE" in evidence["eligibility_diagnostic"]["ineligible_reason"]
    assert evidence["readback_diagnostic"]["load_results_restores_field"] is False
    assert evidence["investigation"]["inert_form_present"] is True
    assert evidence["investigation"]["timestamped_collections"] >= 2
    assert evidence["investigation"]["canonical_identity_families"] == [
        "acmecorp", "cobalt", "unrelated-cdn-tenant"
    ]
    browser = evidence["browser"]
    assert browser["pageerror_count"] == 0
    assert browser["relationships_tab_rendered"] is True
    assert browser["foreign_results_status"] in (403, 404)
    assert browser["foreign_dto_present"] is False
    assert section["network_policy"]["live_provider_requests"] == 0
    assert section["network_policy"]["neon"] is False
    assert section["denominators"]["relationship_assertions"] == 8
    assert section["denominators"]["unavailable"] == 8


def test_all_24_mandatory_tests_actually_ran():
    section = _artifact()["checks"]["B_mandatory_database_tests"]
    assert section["database_mode"] == "B"
    assert section["returncode"] == 0
    assert "55 passed" in section["summary_line"]
    assert section["skip_markers_removed"] is False
    matrix = section["execution_matrix"]
    assert len(matrix) == 24
    assert {row["nodeid"] for row in matrix} == set(followup.PREVIOUSLY_SKIPPED)
    assert all(row["originally_skipped"] is True for row in matrix)
    assert all(row["outcome"] == "PASSED" for row in matrix), matrix
    assert section["resolved_count"] == 24
    assert section["tests_discovered"] >= 55
    assert "BrowserService" in section["harness_accommodation"]


def test_database_urls_are_disposable_and_verified():
    urls = followup.database_urls()
    assert urls["PROTEUS_TEST_DB_MARKER"] == "die07b-disposable-marker"
    assert urls["PROTEUS_TEST_DB_AUTHORIZATION"] == "disposable-postgresql-authorized"
    for key, value in urls.items():
        if key.endswith("_DATABASE_URL"):
            assert "127.0.0.1:55434/proteus" in value, key
            assert "neon" not in value.lower(), key
            assert value.startswith("postgresql+asyncpg://"), key


def test_legacy_defects_cannot_become_monitoring_alerts():
    section = _artifact()["checks"]["C_legacy_monitoring_safety"]
    assert section["status"] == "INSPECTED"
    assert section["production_changes_by_this_track"] == 0
    assert all(section["guards"].values())
    assert {item["id"] for item in section["findings"]} == {"E1", "E2", "E3"}
    for item in section["findings"]:
        assert item["present_in_current_source"] is True
        assert item["sha256"]
        assert item["can_convert_uncalibrated_score_or_cluster_membership_to_alert"] is False
    assert "into a security/threat alert" in section["conclusion"]


def test_harness_draining_report_and_export_regressions():
    section = _artifact()["checks"]["D_integration_harness_draining"]
    assert section["status"] == "INSPECTED"
    assert section["continuous_drain_verified"] is False
    assert section["production_changes_by_this_track"] == 0
    die09c = next(row for row in section["harnesses"]
                  if row["file"] == "scripts/bench/die09c_workflow.py")
    assert die09c["uses_stdout_pipe"] is True
    assert die09c["continuously_drained"] is False
    assert die09c["result"] == "NOT_DRAINED"
    assert section["export_regression_tests_active"] is True
    assert set(section["export_tests"]) >= {
        "tests/test_die11_export.py", "tests/test_die11_integration.py"
    }


def test_pure_helpers_are_bounded():
    tmp = Path(followup.TEMP_ROOT) / f"die12-helper-{followup.RUN_ID}"
    tmp.mkdir(parents=True, exist_ok=True)
    path = tmp / "dns.json"
    digest = followup._dns_fixture(
        path, {"a.example.test": "198.51.100.10"}, "AS64500")
    assert len(digest) == 64
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["domains"]["a.example.test"]["a_records"] == ["198.51.100.10"]
    assert "unrelated-cdn-tenant.com" in payload["domains"]
    assert followup._sha256(path) == digest
    envelope = followup._envelopes(
        {"relationship_associations": {"associations": [
            {"source_entity": "a.example.test", "target_entity": "198.51.100.10"}]}},
        {}, {},
    )
    assert any(item.get("scope") == "scan_associations" for item in envelope)
    assert followup._check("UNAVAILABLE", "x" * 3000)["evidence"] == "x" * 1400
