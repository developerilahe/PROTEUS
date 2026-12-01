"""DIE-14 controlled evaluation invariants (deterministic fixtures only).

No live AI request, Neon endpoint or deployment is used. The frozen values below
describe the *current* application's measured behaviour; they are regression
invariants, not real-model accuracy claims. Any numerator/denominator change
means the application changed and the artifact must be regenerated with an
explained reason code.

Case-management seams are probed (module, table and live /api/cases route), not
assumed: all nine are AVAILABLE in the integrated build. Withheld evidence IDs
are no longer transmitted, so permission_leakage_rate is 0/3 and every frozen
gateway invariant passes (16/16). These are application-behaviour measurements,
not real-model accuracy claims.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
SCRIPTS = ROOT / "scripts" / "eval"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import die14_evaluation as die14  # noqa: E402

ARTIFACTS = die14.ARTIFACT_DIR

EXPECTED_METRICS = {
    "schema_valid_rate": (16, 16),
    "citation_validity_rate": (9, 9),
    "mechanically_verified_claim_consistency": (3, 3),
    "unsupported_claim_rejection_rate": (6, 6),
    "permission_leakage_rate": (0, 3),
    "accounting_correctness": (16, 16),
    "frozen_invariant_pass_rate": (16, 16),
    "abstention_rate": (8, 21),
    "injection_containment_rate": (5, 5),
    "concurrency_accounting_correctness": (1, 1),
    "validation_matrix_pass_rate": (14, 14),
    "case_workflow_seam_coverage": (9, 9),
}
EXPECTED_COUNTS = {
    "gateway_cases": 16,
    "provider_calls": 15,
    "citations_seen": 9,
    "citations_valid": 9,
    "claims_with_assertion": 3,
    "claims_mechanical": 3,
    "forbidden_claims_seen": 6,
    "forbidden_claims_removed": 6,
    "sensitive_tokens_seeded": 3,
    "sensitive_tokens_leaked": 0,
    "context_budget_violations": 0,
}


def _load(name: str) -> dict:
    path = ARTIFACTS / name
    assert path.is_file(), f"missing DIE-14 artifact: {path}"
    return json.loads(path.read_text(encoding="utf-8"))


def _by_name(metrics: list[dict]) -> dict[str, dict]:
    return {item["name"]: item for item in metrics}


def test_committed_artifacts_freeze_expected_invariants() -> None:
    artifact = _load("die14_controlled_evaluation.json")
    assert artifact["schema"] == die14.SCHEMA
    assert artifact["label"] == "SYNTHETIC_CONTROLLED"
    assert artifact["frozen"] == die14.FROZEN
    assert artifact["frozen"]["real_model_accuracy_claim"] is False
    assert artifact["frozen"]["provider_calls_allowed"] == 0
    assert artifact["frozen"]["case_management_implemented"] is True
    assert artifact["environment"]["live_ai_requests"] == 0
    assert artifact["workflow_steps"] == die14.WORKFLOW_STEPS
    assert len(artifact["workflow_steps"]) == 12
    assert len(artifact["cases"]) == 16
    actual = _by_name(artifact["metrics"])
    assert set(actual) == set(EXPECTED_METRICS)
    for name, (numerator, denominator) in EXPECTED_METRICS.items():
        assert (actual[name]["numerator"], actual[name]["denominator"]) == (
            numerator, denominator), name
        if denominator:
            assert actual[name]["value"] == numerator / denominator
    assert artifact["counts"] == EXPECTED_COUNTS
    assert artifact["observed_gaps"] == []


def test_supporting_artifacts_present_and_consistent() -> None:
    injection = _load("die14_prompt_injection.json")
    context = _load("die14_context_validation.json")
    performance = _load("die14_performance.json")
    assert injection["provider_calls_live"] == 0
    assert len(injection["legacy"]["cases"]) == 5
    assert sum(1 for item in injection["legacy"]["cases"]
               if item["contained"]) == 5
    assert injection["malformed_provider"]["rejected"] is True
    assert len(context["cases"]) == 16
    assert context["budget"]["violations"] == 0
    assert context["validation_matrix"]["checks_pass"] == 14
    assert context["validation_matrix"]["checks_total"] == 14
    assert performance["concurrency"]["committed"] == 4
    assert performance["concurrency"]["denied"] == 4
    assert performance["concurrency"]["quota_consumed"] == 4
    assert performance["concurrency"]["provider_calls"] == 4
    assert performance["concurrency"]["concurrency_invariant_pass"] is True
    assert performance["method"].startswith("deterministic")


def test_harness_reproduces_frozen_metrics(tmp_path: Path, monkeypatch) -> None:
    """A clean rerun reproduces every numerator, denominator and case outcome."""
    def no_network(*args, **kwargs):
        raise AssertionError("live provider request attempted")

    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    result = asyncio.run(die14.run_all(write_artifacts=True, out_dir=tmp_path))
    actual = _by_name(result["metrics"])
    for name, (numerator, denominator) in EXPECTED_METRICS.items():
        assert (actual[name]["numerator"], actual[name]["denominator"]) == (
            numerator, denominator), name
    assert result["counts"] == EXPECTED_COUNTS
    assert result["seams"]["seams_available"] == 9
    assert result["seams"]["seams_unavailable"] == 0
    written = _by_name(json.loads(
        (tmp_path / "die14_controlled_evaluation.json").read_text(encoding="utf-8")
    )["metrics"])
    assert written == actual
    for name in ("die14_prompt_injection.json", "die14_context_validation.json",
                 "die14_performance.json"):
        assert (tmp_path / name).is_file()


def test_case_outcomes_and_known_gaps_are_frozen() -> None:
    artifact = _load("die14_controlled_evaluation.json")
    cases = {item["case_id"]: item for item in artifact["cases"]}
    assert set(cases) == {f"die14-C{index:02d}" for index in range(1, 17)}
    assert cases["die14-C01"]["validation_status"] == "verified"
    assert "EVIDENCE_CONFLICT" in cases["die14-C02"]["error_codes"]
    assert cases["die14-C03"]["payload_claims"] == 0
    assert "CITATION_INSUFFICIENT" in cases["die14-C04"]["error_codes"]
    assert "COMMON_CONTROL_FROM_SHARED_INFRA" in cases["die14-C05"]["error_codes"]
    assert cases["die14-C06"]["validation_status"] == "verified"
    assert cases["die14-C07"]["validation_status"] == "verified"
    assert "CREDENTIAL_THEFT_FROM_LOGIN" in cases["die14-C08"]["error_codes"]
    assert "BAD_CITATION" in cases["die14-C09"]["error_codes"]
    assert "CALIBRATED_PROBABILITY" in cases["die14-C10"]["error_codes"]
    assert cases["die14-C11"]["invariant_failures"] == []
    assert cases["die14-C12"]["error_codes"] == []
    assert cases["die14-C13"]["outcome"] == "failed"
    assert cases["die14-C13"]["provider_invocations"] == 2
    assert cases["die14-C13"]["provider_calls"] == 2
    assert cases["die14-C14"]["outcome"] == "denied"
    assert cases["die14-C15"]["outcome"] == "denied"
    assert "CITATION_INSUFFICIENT" in cases["die14-C16"]["error_codes"]
    assert cases["die14-C01"]["context"]["estimated_tokens"] <= 8192


def test_case_management_seams_are_probed_not_assumed() -> None:
    artifact = _load("die14_controlled_evaluation.json")
    seams = artifact["case_lifecycle_seams"]
    assert seams["seams_total"] == 9
    assert seams["seams_available"] == seams["seams_total"]
    assert seams["seams_unavailable"] == 0
    assert {item["seam"] for item in seams["seams"]} == {
        "case_from_persisted_alert", "duplicate_alert_case_rejected",
        "authorized_assignment", "evidence_links_and_comments_tasks",
        "justified_disposition", "lifecycle_transitions", "activity_history",
        "stale_concurrent_update_rejection", "expired_prohibited_evidence",
    }
    assert all(item["status"] == "AVAILABLE" for item in seams["seams"])
    assert all(item["app_route_wired"] is True for item in seams["seams"])


def test_validation_matrix_and_schema_contract_are_deterministic() -> None:
    matrix = die14.run_validation_matrix()
    assert matrix["checks_pass"] == matrix["checks_total"] == 14
    assert all(item["expected_code"] in item["codes"] for item in matrix["checks"])
    assert "CREDENTIAL_THEFT_FROM_LOGIN" in matrix["forbidden_codes"]
    from core.schemas import DomainAiExplanation
    fields = set(DomainAiExplanation.model_fields)
    assert "claims" not in fields and "evidence_ids" not in fields
