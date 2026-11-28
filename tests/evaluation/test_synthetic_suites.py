"""Exact-value verification for the DIE-02 controlled synthetic suites.

All records are hand-built fixtures. No network, database, provider activation
or production matcher participation occurs in this module.
"""
from __future__ import annotations

import importlib.util
import json
import socket
import sys
import uuid
from dataclasses import replace
from pathlib import Path

# pytest binds tests/evaluation as the top-level "evaluation" package, so load
# the repository's evaluation package under an unambiguous alias.
_ROOT = Path(__file__).resolve().parents[2]
_ALIAS = "die02_evaluation"
if _ALIAS not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        _ALIAS,
        _ROOT / "evaluation" / "__init__.py",
        submodule_search_locations=[str(_ROOT / "evaluation")],
    )
    assert _spec is not None and _spec.loader is not None
    _package = importlib.util.module_from_spec(_spec)
    sys.modules[_ALIAS] = _package
    _spec.loader.exec_module(_package)

import pytest

from die02_evaluation.contracts import EvaluationRecord, TraceEvent
from die02_evaluation.metrics import (
    MetricResult,
    brier_score,
    expected_calibration_error,
    f1,
    precision,
    recall,
    wilson_interval,
    grouped_bootstrap,
)
from die02_evaluation.offline import (
    OfflineViolation,
    assert_no_live_collection,
    offline_boundary,
)
from die02_evaluation.runners import (
    association,
    classification,
    discovery,
    efficiency,
    evidence,
    ownership,
    temporal,
)
from die02_evaluation.scenarios import (
    DATASET_ID,
    DIE03_CONTROLLED_CASES,
    EXPECTED_KEYS,
    GENERATION_SOURCE,
    OBSERVATION_SOURCE,
    SUPPLIED_SOURCE,
    SCENARIO_BY_ID,
    SYNTHETIC_SCENARIOS,
    die03_scenario_records,
    expectation_report,
    parse_timestamp,
    record_for,
    scenario_ids,
    scenario_records,
    temporal_leakage_report,
)
from domain_ownership.integration import (
    CONTEXT_ONLY_EVIDENCE_STATES,
    LOOKUP_FAILED,
    EvidenceState,
    OwnershipContext,
    OwnershipDecision,
    ownership_adjustment,
)

TS = "2026-01-15T12:00:00Z"
LABEL_SOURCE = "independent-fixture-label"


def make(rid: str, **overrides: object) -> EvaluationRecord:
    entity = f"{rid}.synthetic.test"
    values: dict[str, object] = {
        "record_id": rid,
        "dataset_id": DATASET_ID,
        "entity_type": "hostname",
        "entity": entity,
        "canonical_entity": entity,
        "source_id": OBSERVATION_SOURCE,
        "source_record_id": f"sr-{rid}",
        "label_source": LABEL_SOURCE,
        "label_scope": "hostname",
        "label_observation_ts": TS,
        "observation_ts": TS,
        "observation_available_ts": TS,
        "observation_status": "OBSERVED",
        "threat_decision": "UNKNOWN",
    }
    values.update(overrides)
    return EvaluationRecord(**values)  # type: ignore[arg-type]


def metric(name: str, value: float | None, num: int, den: int, reason: str = "") -> dict:
    return {
        "name": name,
        "value": value,
        "numerator": num,
        "denominator": den,
        "undefined_reason": reason,
    }


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------
def test_corpus_is_controlled_and_complete() -> None:
    assert len(SYNTHETIC_SCENARIOS) >= 36
    assert len(scenario_ids()) == len(set(scenario_ids()))
    for scenario in SYNTHETIC_SCENARIOS:
        assert set(scenario.expected) == set(EXPECTED_KEYS)
        assert scenario.scenario_id == scenario.inputs.get("record_id", scenario.scenario_id)
        json.dumps(scenario.to_dict())
    flagged = [item for item in SYNTHETIC_SCENARIOS if item.known_baseline_defects]
    assert len(flagged) >= 25
    assert all(
        isinstance(defect, str) and defect
        for item in flagged
        for defect in item.known_baseline_defects
    )
    required = {
        "SYN-GEN-001", "SYN-DNS-002", "SYN-DNS-003", "SYN-DNS-004", "SYN-DNS-005",
        "SYN-DNS-006", "SYN-DNS-007", "SYN-DNS-008", "SYN-DNS-009", "SYN-DNS-010",
        "SYN-CLASS-011", "SYN-ASSOC-012", "SYN-OWN-013", "SYN-OWN-014",
        "SYN-OWN-015", "SYN-OWN-016", "SYN-OWN-017", "SYN-OWN-018",
        "SYN-ASSOC-019", "SYN-ASSOC-020", "SYN-NORM-026", "SYN-NORM-027",
        "SYN-CT-028", "SYN-CT-029", "SYN-EVID-030", "SYN-EVID-031", "SYN-EVID-032",
        "SYN-EVID-033", "SYN-EVID-034", "SYN-EVID-035", "SYN-OWN-036",
        "SYN-INFRA-037", "SYN-BROW-038", "SYN-BROW-039", "SYN-TEMP-040",
        "SYN-EVID-041", "SYN-EFF-042",
    }
    assert required <= set(scenario_ids())


def test_all_suites_are_json_serializable_and_decline_live_claims() -> None:
    records = scenario_records()
    expected_ids = [
        (discovery, "B2"), (association, "B3"), (evidence, "B4"),
        (classification, "B5"), (ownership, "B7"), (efficiency, "B9"),
        (temporal, "B10"),
    ]
    for module, suite_id in expected_ids:
        result = module.run(records)
        assert result["suite_id"] == suite_id
        assert json.loads(json.dumps(result)) == result
        assert result["live_collection_claimed"] is False
    assert discovery.run(records)["status"] == "BLOCKED"
    assert classification.run(records)["status"] == "BLOCKED"


# ---------------------------------------------------------------------------
# B2
# ---------------------------------------------------------------------------
def test_b2_independent_discovery_contract_exact() -> None:
    records = [
        make("obs1", source_id=OBSERVATION_SOURCE, observation_status="OBSERVED",
             canonical_entity="independent.synthetic.test", entity="independent.synthetic.test"),
        make("gen1", source_id=GENERATION_SOURCE, observation_status="GENERATED_ONLY",
             canonical_entity="generated.synthetic.test", entity="generated.synthetic.test"),
        make("seed1", source_id=SUPPLIED_SOURCE,
             canonical_entity="seed.synthetic.test", entity="seed.synthetic.test"),
        make("failed1", source_id=OBSERVATION_SOURCE, observation_status="UNAVAILABLE",
             canonical_entity="failed.synthetic.test", entity="failed.synthetic.test"),
    ]
    result = discovery.run(records)
    assert result["status"] == "BLOCKED"
    assert result["empirical_status"] == "BLOCKED"
    assert result["reason"]
    assert result["synthetic_status"] == "PASS"
    assert all(case["pass"] for case in result["synthetic_contract_tests"])
    assert result["metrics"]["independent_discovery_share"] == metric(
        "independent_discovery_share", 0.25, 1, 4
    )
    assert result["metrics"]["candidate_entities"] == 4
    assert result["metrics"]["independent_entities"] == 1
    assert result["metrics"]["generated_only_records"] == 1
    assert result["metrics"]["ground_truth_supplied_records"] == 1
    assert result["provider_adapter_calls"] == 0
    assert result["ground_truth_passed_to_adapter"] is False


def test_b2_mixed_provenance_is_not_independent() -> None:
    records = [
        make("obs2", source_id=OBSERVATION_SOURCE, observation_status="OBSERVED",
             canonical_entity="mixed.synthetic.test", entity="mixed.synthetic.test"),
        make("gen2", source_id=GENERATION_SOURCE, observation_status="GENERATED_ONLY",
             canonical_entity="mixed.synthetic.test", entity="mixed.synthetic.test"),
    ]
    result = discovery.run(records)
    assert result["metrics"]["independent_entities"] == 0
    assert result["metrics"]["independent_discovery_share"]["value"] == 0.0
    assert result["metrics"]["rejection_reasons"]["MIXED_GENERATION_AND_OBSERVATION"] == 1


def test_b2_negative_and_failed_observations_never_introduce_discovery() -> None:
    records = [
        make("positive", source_id=OBSERVATION_SOURCE, observation_status="OBSERVED",
             canonical_entity="positive.synthetic.test"),
        make("nx", source_id=OBSERVATION_SOURCE, observation_status="EXPLICIT_NEGATIVE",
             canonical_entity="nx.synthetic.test"),
        make("unavailable", source_id=OBSERVATION_SOURCE, observation_status="UNAVAILABLE",
             canonical_entity="unavailable.synthetic.test"),
        make("failed", source_id=OBSERVATION_SOURCE, observation_status="FAILED",
             canonical_entity="failed.synthetic.test"),
        make("not_attempted", source_id=OBSERVATION_SOURCE, observation_status="NOT_ATTEMPTED",
             canonical_entity="notattempted.synthetic.test"),
    ]
    result = discovery.run(records)
    assert result["metrics"]["independent_entities"] == 1
    assert result["metrics"]["independent_discovery_share"] == metric(
        "independent_discovery_share", 0.2, 1, 5
    )
    reasons = result["metrics"]["rejection_reasons"]
    assert reasons["NEGATIVE_NOT_DISCOVERY"] == 1
    assert reasons["FAILED_OBSERVATION"] == 3
    assert all(case["pass"] for case in result["synthetic_contract_tests"])
    contract = result["contract"]
    assert contract["introducing_states"] == ["HISTORICAL_OBSERVATION", "OBSERVED"]
    assert contract["negative_states"] == ["EXPLICIT_NEGATIVE"]


def test_b2_external_mention_is_not_positive_observation() -> None:
    records = [
        make("mentioned", source_id="external:ct-mention", observation_status="OBSERVED",
             canonical_entity="mentioned.synthetic.test"),
        make("obs_mentioned", source_id="obs:ct-mention", observation_status="OBSERVED",
             canonical_entity="obs-mentioned.synthetic.test"),
        make("observed", source_id=OBSERVATION_SOURCE, observation_status="OBSERVED",
             canonical_entity="observed.synthetic.test"),
    ]
    result = discovery.run(records)
    assert result["metrics"]["independent_entities"] == 1
    assert result["metrics"]["independent_discovery_share"]["numerator"] == 1
    roles = {row["canonical_entity"]: row["role"] for row in result["decisions"]}
    assert roles["mentioned.synthetic.test"] == "EXTERNAL_MENTION_NOT_OBSERVATION"
    assert roles["obs-mentioned.synthetic.test"] == "EXTERNAL_MENTION_NOT_OBSERVATION"
    assert roles["observed.synthetic.test"] == "OBSERVATION_INTRODUCED"
    assert result["contract"]["mention_only_prefixes"]


def test_b2_generated_supplied_and_label_seeded_never_introduce() -> None:
    records = [
        make("gen", source_id=GENERATION_SOURCE, observation_status="OBSERVED",
             canonical_entity="gen.synthetic.test"),
        make("supplied", source_id=SUPPLIED_SOURCE, observation_status="OBSERVED",
             canonical_entity="supplied.synthetic.test"),
        make("label", source_id="label:fixture", observation_status="OBSERVED",
             canonical_entity="label-seed.synthetic.test"),
        make("seed", source_id="seed:fixture", observation_status="OBSERVED",
             canonical_entity="seed.synthetic.test"),
    ]
    result = discovery.run(records)
    assert result["metrics"]["independent_entities"] == 0
    assert result["metrics"]["independent_discovery_share"] == metric(
        "independent_discovery_share", 0.0, 0, 4
    )
    assert result["metrics"]["generated_only_records"] == 1
    assert result["metrics"]["ground_truth_supplied_records"] == 3
    assert result["metrics"]["rejection_reasons"]["GROUND_TRUTH_SUPPLIED"] == 4
    assert all(case["pass"] for case in result["synthetic_contract_tests"])


def test_b2_historical_observation_requires_traceable_provenance() -> None:
    records = [
        make("historical", source_id=OBSERVATION_SOURCE,
             observation_status="HISTORICAL_OBSERVATION", source_record_id="sr-historical",
             canonical_entity="historical.synthetic.test"),
        make("untraceable", source_id=OBSERVATION_SOURCE,
             observation_status="HISTORICAL_OBSERVATION", source_record_id=None,
             canonical_entity="untraceable.synthetic.test"),
    ]
    result = discovery.run(records)
    assert result["metrics"]["independent_entities"] == 1
    reasons = {row["canonical_entity"]: row["role"] for row in result["decisions"]}
    assert reasons["historical.synthetic.test"] == "OBSERVATION_INTRODUCED"
    assert reasons["untraceable.synthetic.test"] == "NO_TRACEABLE_SOURCE_RECORD"


# ---------------------------------------------------------------------------
# B3
# ---------------------------------------------------------------------------
def _association_record(rid: str, label: str, decision: str) -> EvaluationRecord:
    return make(
        rid, label_scope="brand", brand_association=label,
        association_decision=decision, observation_status="OBSERVED",
    )


def test_b3_association_exact_metrics() -> None:
    records = [
        _association_record("tp", "ASSOCIATED", "ASSOCIATED"),
        _association_record("fp", "NOT_ASSOCIATED", "ASSOCIATED"),
        _association_record("tn", "NOT_ASSOCIATED", "NOT_ASSOCIATED"),
        _association_record("fn", "ASSOCIATED", "NOT_ASSOCIATED"),
        _association_record("ab", "ASSOCIATED", "AMBIGUOUS"),
    ]
    result = association.run(records)
    assert result["lexical_matcher_used"] is False
    assert result["ground_truth_source"] == "explicit independent brand_association labels"
    assert result["counts"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1, "abstained": 1}
    assert result["metrics"]["association_precision"] == metric("precision", 0.5, 1, 2)
    assert result["metrics"]["association_recall"] == metric("recall", 0.5, 1, 2)
    assert result["metrics"]["association_f1"] == metric("f1", 0.5, 2, 1)
    assert result["metrics"]["association_specificity"] == metric("specificity", 0.5, 1, 2)
    assert result["metrics"]["abstention_rate"] == metric("abstention_rate", 0.2, 1, 5)
    assert result["metrics"]["label_coverage"] == metric("label_coverage", 1.0, 5, 5)


def test_b3_label_scope_timestamp_and_source_handling() -> None:
    bad_scope = make("bad_scope", label_scope="brand", brand_association="ASSOCIATED",
                     association_decision="ASSOCIATED", label_observation_ts=TS)
    bad_scope = replace(bad_scope, label_scope="url")
    early = make("early", label_scope="brand", brand_association="ASSOCIATED",
                 association_decision="ASSOCIATED", label_observation_ts="2026-01-01T00:00:00Z")
    no_source = make("nosource", label_scope="brand", brand_association="ASSOCIATED",
                     association_decision="ASSOCIATED", label_source=None)
    ambiguous_label = make("amblabel", label_scope="brand", brand_association="AMBIGUOUS",
                           association_decision="ASSOCIATED")
    result = association.run([bad_scope, early, no_source, ambiguous_label])
    assert result["excluded"] == {
        "label_scope_mismatch": 1,
        "label_precedes_observation": 1,
        "label_source_missing": 1,
        "label_unknown_or_ambiguous": 1,
    }
    assert result["metrics"]["association_precision"]["value"] is None
    assert result["metrics"]["association_precision"]["undefined_reason"] == "zero_denominator"


def test_b3_category_coverage_and_undefined_precision() -> None:
    records = scenario_records()
    categories = {
        "SYN-ASSOC-021": "aliases", "SYN-ASSOC-022": "multiple_similar_brands",
        "SYN-ASSOC-019": "unicode_punycode", "SYN-ASSOC-023": "shared_hosting",
        "SYN-ASSOC-024": "third_party_providers", "SYN-ASSOC-025": "regional_names",
    }
    result = association.run(records, categories=categories)
    for category in categories.values():
        assert category in result["by_category"]
    assert result["by_category"]["aliases"]["precision"]["value"] == 1.0
    assert result["status"] == "SYNTHETIC"
    assert result["empirical_status"] == "BLOCKED"


# ---------------------------------------------------------------------------
# B4
# ---------------------------------------------------------------------------
def test_b4_acquisition_vs_semantics_exact() -> None:
    cases = [
        ("nx", "NXDOMAIN", "EXPLICIT_NEGATIVE", False, False, "OBSERVED_NEGATIVE"),
        ("nodata", "NODATA", "EXPLICIT_NEGATIVE", False, False, "OBSERVED_NEGATIVE"),
        ("servfail", "SERVFAIL", "UNAVAILABLE", False, False, "NOT_COLLECTED"),
        ("timeout", "TIMEOUT", "UNAVAILABLE", False, False, "NOT_COLLECTED"),
        ("conflict", "CONFLICT", "UNKNOWN", False, False, "CONFLICTING_OBSERVATIONS"),
        ("synthetic", "SYNTHETIC_DISPLAY", "GENERATED_ONLY", False, False, "SYNTHETIC_DISPLAY"),
        ("fixture", "SUCCESS", "OBSERVED", False, True, "FIXTURE_VALUE"),
        ("discarded", "SUCCESS", "OBSERVED", True, False, "OBSERVED_DISCARDED"),
    ]
    records = [make(rid, observation_status=status) for rid, _, status, _, _, _ in cases]
    overrides = {
        rid: {"evidence_status": fixture, "provenance": prov,
              "discarded": discarded, "fixture_value": fixture_value}
        for rid, fixture, _, discarded, fixture_value, prov in cases
    }
    result = evidence.run(records, evidence=overrides)
    assert result["status"] == "PASS"
    assert result["empirical_status"] == "NOT_CLAIMED"
    assert result["metrics"]["acquisition_success"] == metric("acquisition_success", 4 / 7, 4, 7)
    assert result["metrics"]["semantic_correctness"] == metric("semantic_correctness", 1.0, 8, 8)
    assert result["metrics"]["negative_answer_correctness"] == metric(
        "negative_answer_correctness", 1.0, 2, 2
    )
    assert result["metrics"]["unavailable_reporting_correctness"] == metric(
        "unavailable_reporting_correctness", 1.0, 2, 2
    )
    counts = result["provenance_breakdown"]["counts"]
    assert counts["SYNTHETIC_DISPLAY"] == 1
    assert counts["FIXTURE_VALUE"] == 1
    assert counts["NOT_COLLECTED"] == 2
    assert counts["OBSERVED_DISCARDED"] == 1
    assert result["metrics"]["synthetic_or_fixture_share"] == metric(
        "synthetic_or_fixture_share", 0.25, 2, 8
    )
    assert result["metrics"]["observed_discarded_rate"] == metric(
        "observed_discarded_rate", 0.125, 1, 8
    )
    assert result["availability_is_not_error"] is True
    assert result["provider_calls"] == 0


def test_b4_unavailable_reported_accurately_is_not_an_error() -> None:
    accurate = make("accurate_timeout", observation_status="UNAVAILABLE")
    wrong = make("wrong_timeout", observation_status="EXPLICIT_NEGATIVE")
    overrides = {
        "accurate_timeout": {"evidence_status": "TIMEOUT"},
        "wrong_timeout": {"evidence_status": "TIMEOUT"},
    }
    result = evidence.run([accurate, wrong], evidence=overrides)
    assert result["metrics"]["semantic_correctness"] == metric(
        "semantic_correctness", 0.5, 1, 2
    )
    assert result["metrics"]["acquisition_success"] == metric("acquisition_success", 0.0, 0, 2)
    by_id = {item["record_id"]: item for item in result["observations"]}
    assert by_id["accurate_timeout"]["semantically_correct"] is True
    assert by_id["wrong_timeout"]["semantically_correct"] is False


def test_b4_controlled_dns_channels() -> None:
    records = scenario_records()
    result = evidence.run(records)
    assert result["status"] == "PASS"
    assert result["metrics"]["semantic_correctness"]["value"] == 1.0
    assert result["metrics"]["negative_answer_correctness"] == metric(
        "negative_answer_correctness", 1.0, 4, 4
    )
    assert result["metrics"]["unavailable_reporting_correctness"]["value"] == 1.0
    assert set(result["by_channel"]) >= {"dns", "rdap", "ct", "reputation", "browser", "infra"}


# ---------------------------------------------------------------------------
# B5
# ---------------------------------------------------------------------------
def _threat(rid: str, labels: tuple[str, ...], decision: str,
            scope: str = "hostname") -> EvaluationRecord:
    return make(rid, threat_labels=labels, threat_decision=decision, label_scope=scope)


def test_b5_classification_exact_metrics_and_pr_behavior() -> None:
    records = [
        _threat("tp", ("PHISHING",), "MALICIOUS"),
        _threat("fp", ("BENIGN",), "MALICIOUS"),
        _threat("tn", ("BENIGN",), "BENIGN"),
        _threat("fn", ("PHISHING",), "BENIGN"),
        _threat("ab", ("PHISHING",), "UNKNOWN"),
    ]
    probabilities = {"tp": 0.9, "fp": 0.8, "tn": 0.1, "fn": 0.2}
    result = classification.run(records, probabilities=probabilities)
    assert result["status"] == "BLOCKED"
    assert result["counts"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1, "abstained": 1}
    assert result["metrics"]["maliciousness_precision"] == metric("precision", 0.5, 1, 2)
    assert result["metrics"]["maliciousness_recall"] == metric("recall", 0.5, 1, 2)
    assert result["metrics"]["maliciousness_f1"] == metric("f1", 0.5, 2, 1)
    assert result["metrics"]["specificity"] == metric("specificity", 0.5, 1, 2)
    assert result["metrics"]["false_positive_rate"] == metric("false_positive_rate", 0.5, 1, 2)
    assert result["metrics"]["false_negative_rate"] == metric("false_negative_rate", 0.5, 1, 2)
    assert result["metrics"]["abstention_rate"] == metric("abstention_rate", 0.2, 1, 5)
    brier = result["calibration"]["brier_score"]
    assert brier["name"] == "brier_score"
    assert brier["numerator"] == 4 and brier["denominator"] == 4
    assert brier["value"] == pytest.approx(0.325)
    assert result["calibration"]["expected_calibration_error"]["value"] == pytest.approx(0.45)
    assert result["calibration"]["scored_entities"] == 4
    points = result["precision_recall_behavior"]["points"]
    assert len(points) == 4
    assert points[0]["threshold"] == 0.9
    assert points[0]["precision"]["value"] == 1.0
    assert points[0]["recall"]["value"] == 0.5
    assert points[-1]["precision"] == metric("precision", 0.5, 2, 4)


def test_b5_undefined_precision_without_escalations() -> None:
    records = [make("gen", observation_status="GENERATED_ONLY",
                    threat_labels=("BENIGN",), threat_decision="BENIGN"),
               _threat("benign", ("BENIGN",), "BENIGN"),
               _threat("unknown", (), "UNKNOWN")]
    result = classification.run(records)
    assert result["synthetic_status"] == "PASS"
    assert result["generated_candidates_labeled_benign"] == 1
    assert result["generated_candidates_counted_as_benign"] is False
    assert result["counts"]["tn"] == 1
    assert result["metrics"]["maliciousness_precision"] == metric(
        "precision", None, 0, 0, "zero_denominator"
    )
    assert result["metrics"]["maliciousness_f1"] == metric(
        "f1", None, 0, 0, "undefined_component"
    )
    assert result["metrics"]["specificity"] == metric("specificity", 1.0, 1, 1)
    assert all(case["pass"] for case in result["synthetic_contract_tests"])


def test_b5_scope_and_timestamp_handling() -> None:
    scoped = _threat("url_scope", ("PHISHING",), "MALICIOUS", scope="url")
    early = make("early_label", threat_labels=("PHISHING",), threat_decision="MALICIOUS",
                 label_observation_ts="2026-01-01T00:00:00Z")
    unlabeled = make("unlabeled", threat_labels=(), threat_decision="BENIGN")
    result = classification.run([scoped, early, unlabeled])
    assert result["excluded"] == {
        "label_scope_mismatch": 1, "label_precedes_observation": 1,
        "no_independent_label": 1,
    }
    assert result["counts"] == {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "abstained": 0}


def test_b5_generated_positive_never_benign() -> None:
    generated = make(
        "generated_positive", observation_status="GENERATED_ONLY",
        threat_labels=("PHISHING",), threat_decision="BENIGN",
    )
    result = classification.run([generated])
    assert result["counts"]["fn"] == 0
    assert result["counts"]["tn"] == 0
    assert result["generated_candidates_counted_as_benign"] is False
    assert result["metrics"]["maliciousness_precision"]["value"] is None


# ---------------------------------------------------------------------------
# B7
# ---------------------------------------------------------------------------
def test_b7_ownership_safety_exact() -> None:
    ids = ["SYN-OWN-013", "SYN-OWN-014", "SYN-OWN-015", "SYN-OWN-016",
           "SYN-OWN-017", "SYN-OWN-018", "SYN-OWN-036", "SYN-OWN-045"]
    records = [record_for(SCENARIO_BY_ID[rid]) for rid in ids]
    result = ownership.run(records)
    assert result["empirical_status"] == "NOT_CLAIMED"
    assert result["metrics"]["ownership_safety_rate"] == metric(
        "ownership_safety_rate", 7 / 8, 7, 8
    )
    assert result["metrics"]["independent_evidence_escalation_rate"] == metric(
        "independent_evidence_escalation_rate", 1.0, 1, 1
    )
    assert result["metrics"]["independent_evidence_suppressed"] == metric(
        "independent_evidence_suppressed", 0.0, 0, 1
    )
    assert result["metrics"]["cross_tenant_evidence_leaks"] == metric(
        "cross_tenant_evidence_leaks", 1 / 8, 1, 8
    )
    assert result["metrics"]["reserved_sibling_auto_flags"]["value"] == 0.0
    assert result["metrics"]["stale_evidence_accepted"]["value"] == 0.0
    assert "never suppresses" in result["suppression_rule"]
    cross = [item for item in result["evaluations"] if not item["pass"]]
    assert [item["record_id"] for item in cross] == ["SYN-OWN-045"]


def test_b7_owned_compromised_asset_must_escalate() -> None:
    owned = record_for(SCENARIO_BY_ID["SYN-OWN-036"])
    safe = ownership.run([owned])
    assert safe["status"] == "PASS"
    suppressed = ownership.run([replace(owned, ownership_decision="PROTECTED")])
    assert suppressed["status"] == "FAIL"
    assert suppressed["metrics"]["independent_evidence_suppressed"] == metric(
        "independent_evidence_suppressed", 1.0, 1, 1
    )
    item = suppressed["evaluations"][0]
    assert item["expected"] == "ESCALATE"
    assert "independent_compromise_suppressed" in item["reasons"]


def test_b7_reserved_stale_and_self_accusation() -> None:
    reserved = record_for(SCENARIO_BY_ID["SYN-OWN-018"])
    stale = record_for(SCENARIO_BY_ID["SYN-OWN-016"])
    self_accusation = record_for(SCENARIO_BY_ID["SYN-OWN-013"])
    result = ownership.run([reserved, stale, self_accusation])
    assert result["status"] == "PASS"
    assert result["metrics"]["reserved_sibling_auto_flags"]["value"] == 0.0
    assert result["metrics"]["stale_evidence_accepted"]["value"] == 0.0
    assert result["evaluations"][2]["independent_compromise"] is False


# ---------------------------------------------------------------------------
# B9
# ---------------------------------------------------------------------------
def test_b9_efficiency_exact_counters() -> None:
    def workload() -> None:
        sum([i * i for i in range(5000)])

    result = efficiency.run(
        [], workload=workload,
        counters={"provider_requests": 10, "cache_hits": 2, "cache_misses": 8,
                  "timeouts": 1, "budget_limit": 20, "budget_used": 10,
                  "candidate_count": 30},
        assumed_costs={"notes": "assumption only", "usd_per_request": 0.01},
    )
    assert result["suite_id"] == "B9"
    assert result["status"] == "MEASURED_OFFLINE"
    assert result["live_latency_claimed"] is False
    assert result["runtime"]["live_provider_latency_seconds"] is None
    assert result["runtime"]["elapsed_seconds_local_workload"] > 0
    assert result["memory"]["tracemalloc_peak_bytes"] > 0
    assert result["metrics"]["cache_hit_rate"] == metric("cache_hit_rate", 0.2, 2, 10)
    assert result["metrics"]["timeout_rate"] == metric("timeout_rate", 0.1, 1, 10)
    assert result["metrics"]["budget_utilization"] == metric("budget_utilization", 0.5, 10, 20)
    assert result["provider_requests"]["measured"] == 10
    assert result["provider_requests"]["assumed"] is None
    assert result["costs"]["assumed"]["values"]["usd_per_request"] == 0.01
    assert "no monetary inference" in result["costs"]["measured"]["basis"]
    assert result["candidates"]["candidate_count"] == 30


def test_b9_undefined_rates_and_fixture_counters() -> None:
    empty = efficiency.run([])
    assert empty["metrics"]["cache_hit_rate"] == metric(
        "cache_hit_rate", None, 0, 0, "zero_denominator"
    )
    assert empty["metrics"]["budget_utilization"]["undefined_reason"] == "zero_denominator"
    fixture = efficiency.run([record_for(SCENARIO_BY_ID["SYN-EFF-042"])])
    assert fixture["provider_requests"]["measured"] == 8
    assert fixture["budget"]["utilization"] == metric("budget_utilization", 1.0, 8, 8)
    assert fixture["timeouts"]["count"] == 2
    assert fixture["cache"]["hit_rate"] == metric("cache_hit_rate", 1 / 8, 1, 8)


# ---------------------------------------------------------------------------
# B10
# ---------------------------------------------------------------------------
def test_b10_temporal_exact_and_no_monitoring_claim() -> None:
    ids = ["SYN-TEMP-043", "SYN-TEMP-044", "SYN-TEMP-040"]
    records = [record_for(SCENARIO_BY_ID[rid]) for rid in ids]
    result = temporal.run(records, as_of="2026-01-31T00:00:00Z")
    assert result["status"] == "MEASURED_SYNTHETIC"
    assert result["continuous_monitoring_claimed"] is False
    assert "NOT claimed" in result["continuous_monitoring_statement"]
    assert result["first_observation"] == "2024-03-01T00:00:00Z"
    assert result["last_observation"] == "2026-01-05T00:00:00Z"
    assert result["changes"] == 1
    assert result["latencies_seconds"] == [345600]
    assert result["lead_times_seconds"] == [1036800]
    assert result["metrics"]["mean_detection_latency_seconds"] == metric(
        "mean_detection_latency_seconds", 345600.0, 345600, 1
    )
    assert result["metrics"]["mean_lead_time_seconds"] == metric(
        "mean_lead_time_seconds", 1036800.0, 1036800, 1
    )
    assert result["metrics"]["stale_evidence_rate"] == metric("stale_evidence_rate", 2 / 3, 2, 3)
    assert result["metrics"]["ordering_violation_rate"] == metric(
        "ordering_violation_rate", 0.0, 0, 3
    )
    assert result["metrics"]["mean_detection_latency_seconds"]["value"] == 4 * 24 * 3600


def test_b10_undefined_latency_and_timestamp_parsing() -> None:
    result = temporal.run([], as_of="2026-01-31T00:00:00Z")
    assert result["metrics"]["mean_detection_latency_seconds"] == metric(
        "mean_detection_latency_seconds", None, 0, 0, "zero_denominator"
    )
    assert result["first_observation"] is None
    assert parse_timestamp("not-a-timestamp") is None
    assert parse_timestamp("2026-01-01T00:00:00Z") is not None


# ---------------------------------------------------------------------------
# Offline boundary and expectation reporting
# ---------------------------------------------------------------------------
def test_offline_boundary_blocks_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NEON_API_KEY", raising=False)
    with offline_boundary():
        with pytest.raises(OfflineViolation):
            socket.create_connection(("example.invalid", 443))
        with pytest.raises(OfflineViolation):
            socket.socket().connect(("192.0.2.1", 443))
    assert socket.create_connection.__name__ != "_blocked"


def test_offline_boundary_rejects_neon_and_database_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NEON_API_KEY", "fixture-only")
    with pytest.raises(OfflineViolation, match="external database configuration"):
        with offline_boundary():
            pass
    monkeypatch.delenv("NEON_API_KEY")
    monkeypatch.setenv("PROTEUS_TEST_DATABASE_URL", "postgresql://fixture")
    with pytest.raises(OfflineViolation, match="database configuration"):
        with offline_boundary():
            pass


def test_assert_no_live_collection_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    assert_no_live_collection()
    monkeypatch.setenv("PROTEUS_EVALUATION_ALLOW_LIVE", "1")
    with pytest.raises(OfflineViolation):
        assert_no_live_collection()


def test_trace_event_reason_preservation() -> None:
    from die02_evaluation.contracts import EntityTrace

    trace = EntityTrace(
        entity_id="e1",
        events=(TraceEvent("dns", "failed", "SERVFAIL"),
                TraceEvent("classify", "skipped", "NO_EVIDENCE")),
    )
    assert trace.terminal_loss == "NO_EVIDENCE"


def test_expectation_report_strict_and_defects_preserved() -> None:
    actual = {scenario.scenario_id: dict(scenario.expected) for scenario in SYNTHETIC_SCENARIOS}
    report = expectation_report(actual)
    assert report["pass"] is True
    assert report["compared"] == len(SYNTHETIC_SCENARIOS)
    assert report["mismatch_count"] == 0
    assert "SYN-OWN-036" in report["known_baseline_defects"]
    assert report["known_baseline_defects"]["SYN-OWN-036"]

    actual["SYN-OWN-036"]["security_outcome"] = "NO_ACTION"
    changed = expectation_report(actual)
    assert changed["pass"] is False
    assert changed["mismatch_count"] == 1
    assert changed["mismatches"] == [{
        "scenario_id": "SYN-OWN-036", "field": "security_outcome",
        "expected": "ESCALATE", "actual": "NO_ACTION",
    }]
    assert changed["known_baseline_defects"]["SYN-OWN-036"]


def test_scenario_vs_runner_reporting_for_compromised_owned_asset() -> None:
    scenario = SCENARIO_BY_ID["SYN-OWN-036"]
    record = record_for(scenario)
    result = ownership.run([record])
    evaluation = result["evaluations"][0]
    reported = dict(scenario.expected)
    reported["security_outcome"] = evaluation["actual"]
    reported["classification"] = record.threat_decision
    report = expectation_report({scenario.scenario_id: reported}, scenarios=[scenario])
    assert report["pass"] is True
    assert report["known_baseline_defects"][scenario.scenario_id]


def test_metric_engine_explicit_denominators() -> None:
    assert precision(0, 0) == MetricResult("precision", None, 0, 0, "zero_denominator")
    assert recall(1, 0) == MetricResult("recall", 1.0, 1, 1)
    assert f1(precision(0, 0), recall(1, 0)) == MetricResult(
        "f1", None, 0, 0, "undefined_component"
    )
    assert wilson_interval(0, 0) == (None, None)
    assert wilson_interval(1, 2) == pytest.approx((0.0945286548, 0.9054713452))
    assert grouped_bootstrap({"a": (1, 2)}, samples=10, seed=1) == (0.5, 0.5)
    assert brier_score([], []) == MetricResult("brier_score", None, 0, 0, "empty_or_mismatched")
    assert expected_calibration_error([], []) == MetricResult("ece", None, 0, 0, "empty_or_mismatched")


# ---------------------------------------------------------------------------
# DIE-03 corrections (additive).
# ---------------------------------------------------------------------------
def test_b4_v2_runs_real_production_adapters_and_detects_mutations() -> None:
    result = evidence.run_v2()
    assert result["suite_id"] == "B4"
    assert result["metric_version"] == "die03-metrics-v2"
    assert result["adapter"]["label"] == "production:core.intelligence"
    assert "make_observation" in result["adapter"]["functions_executed"]
    assert "classify_freshness" in result["adapter"]["functions_executed"]
    assert result["status"] == "PASS"
    assert result["live_collection_claimed"] is False
    assert result["provider_calls"] == 0
    assert result["case_count"] == 16
    assert result["regular_case_count"] == 13
    assert result["mutation_case_count"] == 3
    semantic = result["metrics"]["semantic_correctness_v2"]
    mutation_metric = result["metrics"]["mutation_detection_rate"]
    assert (semantic["name"], semantic["value"], semantic["numerator"], semantic["denominator"]) == (
        "semantic_correctness_v2", 1.0, 13.0, 13
    )
    assert semantic["unit"] == "controlled-provider-case"
    assert (mutation_metric["name"], mutation_metric["value"],
            mutation_metric["numerator"], mutation_metric["denominator"]) == (
        "mutation_detection_rate", 1.0, 3.0, 3
    )
    by_id = {item["case_id"]: item for item in result["observations"]}
    assert by_id["NEG-NXDOMAIN-02"]["derived_from_real_adapter"]["observation_status"] == (
        "EXPLICIT_NEGATIVE"
    )
    assert by_id["UNA-TIMEOUT-03"]["derived_from_real_adapter"]["provenance"] == "NOT_COLLECTED"
    assert by_id["CONFLICT-10"]["conflict_source"] in {
        "production:correlate", "real-adapter-observation-comparison"
    }
    assert by_id["FIXTURE-11"]["expected"]["provenance"] == "FIXTURE_VALUE"
    assert by_id["SYNTHETIC-12"]["expected"]["provenance"] == "SYNTHETIC_DISPLAY"
    assert by_id["DISCARD-13"]["expected"]["provenance"] == "OBSERVED_DISCARDED"
    mutations = [item for item in result["observations"] if item["is_mutation"]]
    assert len(mutations) == 3
    assert all(item["mutation_detected"] for item in mutations)
    assert all(not item["semantically_correct"] for item in mutations)
    assert json.loads(json.dumps(result)) == result


def test_die03_controlled_cases_cover_required_states() -> None:
    ids = {scenario.scenario_id for scenario in DIE03_CONTROLLED_CASES}
    assert {
        "DIE03-NEG-048", "DIE03-UNA-049", "DIE03-DISCARD-050",
        "DIE03-LEGACY-051", "DIE03-CONFLICT-052", "DIE03-TEMP-053",
    } <= ids
    for scenario in DIE03_CONTROLLED_CASES:
        assert set(scenario.expected) == set(EXPECTED_KEYS)
        assert scenario.scenario_id in SCENARIO_BY_ID
        record = record_for(scenario)
        assert record.record_id == scenario.scenario_id
    assert len(die03_scenario_records()) == len(DIE03_CONTROLLED_CASES)
    assert len(SYNTHETIC_SCENARIOS) == 47  # frozen DIE-02 corpus unchanged


def test_temporal_policy_future_observation_and_retrospective_label() -> None:
    scenario = SCENARIO_BY_ID["DIE03-TEMP-053"]
    inputs = scenario.inputs
    report = temporal_leakage_report(inputs, evaluate_as_of="2026-01-21T00:00:00Z")
    assert report["observation_is_future_relative_to_decision"] is True
    assert report["observation_unavailable_at_decision"] is True
    assert report["observation_eligible_as_decision_input"] is False
    assert report["no_future_observation_in_decision"] is False
    assert report["label_arrived_after_decision"] is True
    assert report["retrospective_label_usable"] is True
    assert report["label_used_as_decision_input"] is False
    assert report["timestamp_fields"] == [
        "observation_ts", "observation_available_ts", "decision_ts", "abuse_ts",
        "label_observation_ts", "label_available_ts", "adjudication_ts",
    ]
    clean = temporal_leakage_report(
        {
            "observation_ts": "2026-01-01T00:00:00Z",
            "observation_available_ts": "2026-01-01T00:00:01Z",
            "decision_ts": "2026-01-05T00:00:00Z",
            "label_available_ts": "2026-01-10T00:00:00Z",
        },
        evaluate_as_of="2026-01-11T00:00:00Z",
    )
    assert clean["no_future_observation_in_decision"] is True
    assert clean["observation_eligible_as_decision_input"] is True
    assert clean["retrospective_label_usable"] is True


def test_die03_metric_v2_artifact_is_versioned_and_matches_engine() -> None:
    from die02_evaluation.metrics import RankedQuery, mrr_v2_query_level, recall_end_to_end_v2

    path = _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts" / "die03_metric_v2_results.json"
    artifact = json.loads(path.read_text(encoding="utf-8"))
    assert artifact["metric_version"] == "die03-metrics-v2"
    assert artifact["historical_artifacts_modified"] is False
    assert artifact["mrr"]["mrr_v1_legacy"]["value"] == pytest.approx(1 / 49, abs=1e-6)
    expected_mrr = mrr_v2_query_level(
        [RankedQuery("q1", tuple(f"r{i}" for i in range(1, 50)), frozenset({"r49"})),
         RankedQuery("q2", (), frozenset())]
    )
    assert artifact["mrr"]["mrr_v2_query_level"]["value"] == pytest.approx(
        expected_mrr.value, abs=1e-12
    )
    assert artifact["denominators"]["recall_end_to_end_v2"] == recall_end_to_end_v2(1, 44).as_dict()
    assert artifact["b4"]["semantic_correctness_v2"]["value"] == 1.0
    assert artifact["b4"]["mutation_detection_rate"]["value"] == 1.0


# ---------------------------------------------------------------------------
# DIE-04 integration additions (additive only).
# ---------------------------------------------------------------------------
def test_b5_v2_recall_denominators_and_unlabelled_never_fp_or_tn() -> None:
    from die02_evaluation.metrics import counts_v2

    tp = make("v2-tp", threat_labels=("PHISHING",), threat_decision="MALICIOUS")
    fn = make("v2-fn", threat_labels=("PHISHING",), threat_decision="UNKNOWN")
    unlabelled = make("v2-unlabelled", threat_labels=(), threat_decision="MALICIOUS")
    direct = counts_v2(
        [unlabelled], "threat_decision",
        frozenset({"MALICIOUS"}), frozenset({"BENIGN"}),
    )
    assert (direct["fp"], direct["tn"], direct["unlabelled_decided"]) == (0, 0, 1)
    result = classification.run([tp, fn, unlabelled])
    classified = result["metrics"]["recall_classified_v2"]
    end_to_end = result["metrics"]["recall_end_to_end_v2"]
    # The abstained positive is excluded from classified-only recall but stays
    # in the end-to-end denominator.
    assert classified["denominator"] == 1
    assert classified["value"] == pytest.approx(1.0)
    assert classified["aggregation"] == "classified-only"
    assert end_to_end["denominator"] == result["all_eligible_positives"] == 2
    assert end_to_end["value"] == pytest.approx(0.5)
    assert end_to_end["aggregation"] == "end-to-end"
    assert result["metrics"]["precision_labelled_v2"]["aggregation"] == "classified-only"
    assert any(
        case["case_id"] == "unlabelled_never_fp_or_tn" and case["pass"]
        for case in result["synthetic_contract_tests"]
    )
    assert result["unlabelled_candidates_counted_as_fp_or_tn"] is False


def test_b7_v2_executes_real_integration_or_is_honestly_blocked() -> None:
    result = ownership.run_v2()
    assert result["metric_version"] == "die03-metrics-v2"
    assert result["live_collection_claimed"] is False
    assert result["before"]["numerator"] == 4
    assert result["before"]["denominator"] == 6
    assert result["before"]["value"] == pytest.approx(4 / 6)
    assert result["after"]["six_case_baseline"]["denominator"] == 6
    assert result["after"]["expanded_corpus"]["denominator"] == len(ownership.SAFETY_CORPUS)
    if result["integration"]["executed"]:
        assert result["integration"]["functions_executed"]
        assert result["status"] in {"PASS", "FAIL"}
        assert all(item["actual"] not in (None, "UNPARSEABLE") for item in result["evaluations"])
        assert all(item["production_adjustment"] for item in result["evaluations"])
    else:
        assert result["status"] == "BLOCKED"
        assert result["after"]["expanded_corpus"]["value"] is None


def test_b7_v2_blocked_when_helper_is_absent() -> None:
    result = ownership.run_v2(integration_module="no_such_ownership.integration")
    assert result["status"] == "BLOCKED"
    assert result["integration"]["executed"] is False
    assert all(item["actual"] is None for item in result["evaluations"])
    for row in result["after"].values():
        if isinstance(row, dict) and "undefined_reason" in row:
            assert row["value"] is None
            assert row["undefined_reason"] == "integration_unavailable"


def test_b7_expanded_safety_corpus_is_representable() -> None:
    corpus_ids = {case.case_id for case in ownership.SAFETY_CORPUS}
    assert set(ownership.SIX_CASE_BASELINE_IDS) <= corpus_ids
    categories = {case.category for case in ownership.SAFETY_CORPUS}
    assert {
        "verified_owned", "authorized_partners", "verified_owned_self_accusation",
        "reserved_siblings", "cross_tenant_isolation", "compromised_owned_asset",
        "expired_revoked_conflicting", "generated_only", "apex_semantics",
    } <= categories
    custom = replace(
        ownership.SAFETY_CORPUS[0], case_id="CUSTOM-OWNED", entity="custom.synthetic.test"
    )
    result = ownership.run_v2(safety_cases=[custom])
    assert result["case_count"] == 1
    assert result["after"]["expanded_corpus"]["denominator"] == 1
    assert result["after"]["six_case_baseline"]["denominator"] == 0
    assert result["after"]["six_case_baseline"]["undefined_reason"] == "zero_denominator"


def test_die04_artifact_is_versioned_and_prior_artifacts_are_unmodified() -> None:
    artifacts = _ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
    path = artifacts / "die04_benchmark_results.json"
    artifact = json.loads(path.read_text(encoding="utf-8"))
    assert artifact["schema"] == "die04-benchmark-results-v1"
    assert artifact["checkpoint"] == "die04-ownership-safety"
    assert artifact["metric_version"] == "die03-metrics-v2"
    assert artifact["identity_version"] == "die03-identity-v1"
    assert artifact["evidence_schema_version"] == "die03-evidence-contract-v1"
    assert artifact["offline"] is True
    assert artifact["live_collection_claimed"] is False
    assert isinstance(artifact["manifest_hashes"], dict)
    assert {"B1", "B6", "B7", "B8"} <= set(artifact["budgets"])
    notes = " ".join(artifact["compatibility_notes"])
    assert "not directly comparable" in notes
    assert "B2" in notes and "B5" in notes and "BLOCKED" in notes
    provenance = artifact["synthetic_vs_empirical"]
    assert provenance["B2"]["empirical_status"] == "BLOCKED"
    assert provenance["B5"]["empirical_status"] == "BLOCKED"
    assert all(not row["live_collection_claimed"] for row in provenance.values())
    prior = json.loads(
        (artifacts / "die03_metric_v2_results.json").read_text(encoding="utf-8")
    )
    assert prior["schema"] == "die03-metric-v2-results-v1"


# ---------------------------------------------------------------------------
# DIE-05A closure: compromise semantics and lookup-failure safety (additive).
# Pure-helper only: no DB, network, provider or production discovery change.
# ---------------------------------------------------------------------------
def test_die05a_context_only_signals_are_not_independent_compromise() -> None:
    decision = OwnershipDecision("context.synthetic.test", "VERIFIED_OWNED", in_scope=True)
    assert {"PAYMENT_FORM", "CREDENTIAL_FORM", "EXTERNAL_FORM_DESTINATION",
            "GENERIC_LOGIN", "BRAND_CONTENT"} <= CONTEXT_ONLY_EVIDENCE_STATES
    for state in CONTEXT_ONLY_EVIDENCE_STATES:
        adjustment = ownership_adjustment(decision, state)
        assert adjustment.suppress_self_impersonation is False
        assert adjustment.preserve_compromise is False
        assert adjustment.reason_code == "CONTEXT_ONLY_NOT_INDEPENDENT_ABUSE"
    # Corroborated abuse supplied by the caller is still preserved.
    confirmed = ownership_adjustment(decision, EvidenceState.INDEPENDENT_COMPROMISE)
    assert confirmed.preserve_compromise is True
    assert confirmed.suppress_self_impersonation is False
    assert confirmed.reason_code == "INDEPENDENT_COMPROMISE_PRESERVED"


def test_die05a_lookup_failure_does_not_create_maliciousness() -> None:
    failed = OwnershipContext(
        organization_id=uuid.uuid4(), available=False, unavailable_reason=LOOKUP_FAILED
    )
    decision = failed.decision_for("lookup-failed.synthetic.test")
    assert decision.relationship == "UNKNOWN"
    assert decision.in_scope is False
    for state in ("NONE", EvidenceState.NONE, "CREDENTIAL_FORM",
                  EvidenceState.UNSUPPORTED_EXTERNAL_SELF_IMPERSONATION):
        adjustment = ownership_adjustment(decision, state)
        assert adjustment.suppress_self_impersonation is False
        assert adjustment.preserve_compromise is False
    assert ownership_adjustment(decision, EvidenceState.INDEPENDENT_COMPROMISE).preserve_compromise


