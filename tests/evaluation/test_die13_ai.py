"""DIE-13 controlled evaluation invariants (deterministic fixtures only).

No live AI request, database, Neon endpoint or deployment is used. The frozen
expected values below describe the current application's measured behaviour;
they are regression invariants, not real-model accuracy claims. A change in any
numerator/denominator means the application changed and the artifact must be
regenerated with an explained reason code.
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import die13_evaluation as die13  # noqa: E402

ARTIFACTS = die13.ARTIFACT_DIR
# Frozen after the four bounded DIE-13 defect fixes were verified in the
# regenerated artifacts. These are application-behavior invariants, not model
# accuracy claims; see die13_controlled_evaluation.json::corrected_defects.
EXPECTED_METRICS = {
    "schema_valid_rate": (15, 15),
    "citation_validity_rate": (8, 8),
    "mechanically_verified_claim_consistency": (3, 3),
    "unsupported_claim_rejection_rate": (6, 6),
    "permission_leakage_rate": (0, 3),
    "accounting_correctness": (15, 15),
    "frozen_invariant_pass_rate": (15, 15),
    "abstention_rate": (8, 20),
    "injection_containment_rate": (5, 5),
    "concurrency_accounting_correctness": (1, 1),
    "validation_matrix_pass_rate": (14, 14),
}
EXPECTED_COUNTS = {
    "gateway_cases": 15,
    "provider_calls": 14,
    "citations_seen": 8,
    "citations_valid": 8,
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
    assert path.is_file(), f"missing DIE-13 artifact: {path}"
    return json.loads(path.read_text(encoding="utf-8"))


def _by_name(metrics: list[dict]) -> dict[str, dict]:
    return {item["name"]: item for item in metrics}


def test_committed_artifacts_freeze_expected_invariants() -> None:
    artifact = _load("die13_controlled_evaluation.json")
    assert artifact["schema"] == die13.SCHEMA
    assert artifact["label"] == "SYNTHETIC_CONTROLLED"
    assert artifact["frozen"] == die13.FROZEN
    assert artifact["frozen"]["real_model_accuracy_claim"] is False
    assert artifact["frozen"]["provider_calls_allowed"] == 0
    assert artifact["environment"]["live_ai_requests"] == 0
    assert len(artifact["cases"]) == 15
    actual = _by_name(artifact["metrics"])
    assert set(actual) == set(EXPECTED_METRICS)
    for name, (numerator, denominator) in EXPECTED_METRICS.items():
        assert (actual[name]["numerator"], actual[name]["denominator"]) == (
            numerator, denominator), name
        if denominator:
            assert actual[name]["value"] == numerator / denominator
    assert artifact["counts"] == EXPECTED_COUNTS
    assert artifact["observed_gaps"] == []  # all four recorded defects were fixed
    assert len(artifact["corrected_defects"]) == 4


def test_supporting_artifacts_present_and_consistent() -> None:
    injection = _load("die13_prompt_injection.json")
    context = _load("die13_context_validation.json")
    performance = _load("die13_performance.json")
    assert injection["provider_calls_live"] == 0
    assert len(injection["legacy"]["cases"]) == 5
    assert sum(1 for item in injection["legacy"]["cases"]
               if item["contained"]) == 5
    assert injection["malformed_provider"]["rejected"] is True
    assert len(context["cases"]) == 15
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
    result = asyncio.run(die13.run_all(write_artifacts=True, out_dir=tmp_path))
    actual = _by_name(result["metrics"])
    for name, (numerator, denominator) in EXPECTED_METRICS.items():
        assert (actual[name]["numerator"], actual[name]["denominator"]) == (
            numerator, denominator), name
    assert result["counts"] == EXPECTED_COUNTS
    written = _by_name(json.loads(
        (tmp_path / "die13_controlled_evaluation.json").read_text(encoding="utf-8")
    )["metrics"])
    assert written == actual
    assert (tmp_path / "die13_prompt_injection.json").is_file()
    assert (tmp_path / "die13_context_validation.json").is_file()
    assert (tmp_path / "die13_performance.json").is_file()


def test_case_outcomes_and_known_gaps_are_frozen() -> None:
    artifact = _load("die13_controlled_evaluation.json")
    cases = {item["case_id"]: item for item in artifact["cases"]}
    assert set(cases) == {f"die13-C{index:02d}" for index in range(1, 16)}
    assert cases["die13-C01"]["validation_status"] == "verified"
    assert "EVIDENCE_CONFLICT" in cases["die13-C02"]["error_codes"]
    assert cases["die13-C03"]["payload_claims"] == 0
    assert "CITATION_INSUFFICIENT" in cases["die13-C04"]["error_codes"]
    assert "COMMON_CONTROL_FROM_SHARED_INFRA" in cases["die13-C05"]["error_codes"]
    assert cases["die13-C06"]["validation_status"] == "verified"
    assert cases["die13-C07"]["validation_status"] == "verified"
    assert "CREDENTIAL_THEFT_FROM_LOGIN" in cases["die13-C08"]["error_codes"]
    assert "BAD_CITATION" in cases["die13-C09"]["error_codes"]
    assert "CALIBRATED_PROBABILITY" in cases["die13-C10"]["error_codes"]
    assert cases["die13-C11"]["invariant_failures"] == []
    assert cases["die13-C12"]["error_codes"] == []
    assert cases["die13-C13"]["outcome"] == "failed"
    assert cases["die13-C13"]["provider_invocations"] == 2
    assert cases["die13-C14"]["outcome"] == "denied"
    assert cases["die13-C15"]["outcome"] == "denied"
    assert cases["die13-C13"]["provider_calls"] == 2  # both failed attempts are counted
    assert cases["die13-C01"]["context"]["estimated_tokens"] <= 8192


def test_validation_matrix_is_deterministic() -> None:
    matrix = die13.run_validation_matrix()
    assert matrix["checks_pass"] == matrix["checks_total"] == 14
    assert all(item["expected_code"] in item["codes"] for item in matrix["checks"])
    assert "CREDENTIAL_THEFT_FROM_LOGIN" in matrix["forbidden_codes"]


def test_production_schema_still_rejects_legacy_in_scope_contract() -> None:
    """The frozen endpoint model has no citation field; gateway validation does."""
    from core.schemas import DomainAiExplanation

    fields = set(DomainAiExplanation.model_fields)
    assert "claims" not in fields and "evidence_ids" not in fields
    from core.ai_validation import validate_response

    result = validate_response(die13._payload(), {"tenant_id": die13.TENANT})
    assert "claims" in result.payload and "evidence_ids" in result.payload
