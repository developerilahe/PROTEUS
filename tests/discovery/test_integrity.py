"""DIE-05B Stage 1 integrity corrections for the DIE-05A experiments."""
from __future__ import annotations

import importlib.util
import json
from dataclasses import replace
from pathlib import Path

import pytest

from core.identity import parse_domain_identity
from experiments.discovery import experiments as e
from experiments.discovery import metrics as m
from experiments.discovery import normalization as nz
from experiments.discovery import replay as r
from experiments.discovery.attribution import classify_discovery
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryCandidate,
    DiscoveryObservation,
    DiscoveryOrigin,
    Freshness,
    ObservationType,
    Provenance,
)

ROOT = Path(__file__).resolve().parents[2]
BENCHMARK_SCRIPT = ROOT / "scripts" / "audit" / "die05b_benchmarks.py"


def _load_benchmark_module():
    spec = importlib.util.spec_from_file_location("die05b_benchmarks", BENCHMARK_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _observation(**changes) -> DiscoveryObservation:
    base = dict(
        source_id="ct_observation",
        observation_type=ObservationType.CERTIFICATE,
        original_entity=e.INCREMENTAL_ENTITY,
        canonical_entity=e.INCREMENTAL_ENTITY,
        canonical_hostname=e.INCREMENTAL_ENTITY,
        registrable_domain="example.com",
        origin=DiscoveryOrigin.INDEPENDENT_OBSERVATION,
        provenance=Provenance.DIRECT_OBSERVATION,
        outcome=CollectionOutcome.SUCCESS_WITH_VALUE,
        source_record_id="ct-record-0001",
        observed_at="2026-10-01T00:00:00Z",
        source_metadata={
            "identity_validation": "VALID",
            "entity_scope": "DOMAIN",
            "snapshot_cutoff": "2026-11-01T00:00:00Z",
        },
    )
    base.update(changes)
    return DiscoveryObservation(**base)


def _candidate(observation: DiscoveryObservation) -> DiscoveryCandidate:
    return DiscoveryCandidate(
        canonical_entity=observation.canonical_entity,
        registrable_domain="example.com",
        origins=frozenset({observation.origin}),
        source_ids=frozenset({observation.source_id}),
        source_record_ids=frozenset(filter(None, [observation.source_record_id])),
        brand_ids=frozenset(),
        observations=(observation,),
    )


def test_fixture_uses_core_identity_registrable_domain():
    assert "registrable_domain" not in e.SNAPSHOT_RECORD
    snapshot = r.parse_snapshot_record(e.SNAPSHOT_RECORD)
    authoritative = parse_domain_identity(e.INCREMENTAL_ENTITY).registrable_domain
    assert snapshot.registrable_domain == authoritative == "example.com"
    observation = r.snapshot_to_observation(snapshot)
    assert observation.original_entity == e.INCREMENTAL_ENTITY
    assert observation.source_metadata["identity_source"] == "core.identity"
    projection = e.run_controlled_demonstration()["identity_projection"]
    assert projection["registrable_domain"] == "example.com"
    assert projection["original_source_value"] == e.INCREMENTAL_ENTITY


def test_non_conflicting_source_values_stay_distinguishable():
    snapshot = r.parse_snapshot_record(
        dict(e.SNAPSHOT_RECORD, registrable_domain="example.com")
    )
    supplied = snapshot.source_metadata["source_supplied_identity"]
    assert supplied["registrable_domain"] == "example.com"
    assert supplied["canonical_entity"] == e.INCREMENTAL_ENTITY
    assert snapshot.registrable_domain == "example.com"


def test_conflicting_derived_identity_is_rejected_not_repaired():
    conflicting = dict(e.SNAPSHOT_RECORD, registrable_domain="example.test")
    with pytest.raises(nz.IdentityConflictError) as caught:
        r.parse_snapshot_record(conflicting)
    assert caught.value.reason == "IDENTITY_FIELD_CONFLICT"
    report = r.replay_snapshots([conflicting, e.SNAPSHOT_RECORD])
    assert report.counts["identity_conflicts_rejected"] == 1
    assert len(report.candidates) == 1


def test_identity_and_scope_mutations_are_rejected_by_benchmark():
    expected = {
        case["case_id"]: case["expected_reason"]
        for case in e.identity_mutation_cases()
    }
    result = e.run_mutation_tests()
    assert {case["case_id"]: case["actual_reason"] for case in result["identity_cases"]} == expected
    assert result["all_rejected"] is True
    benchmark = e.run_benchmark()
    assert benchmark["identity_mutations_rejected"] is True
    assert benchmark["benchmark_pass"] is True


def test_metric_semantics_separate_slots_labels_and_recall_populations():
    case = m.CoverageInput(
        name="integrity",
        generated=frozenset({"g.example.com"}),
        observed=frozenset({"p.example.com", "u.example.com"}),
        reference=frozenset({"p.example.com", "q.example.com"}),
        labels={"brand": {
            "p.example.com": m.LABEL_RELEVANT,
            "q.example.com": m.LABEL_RELEVANT,
            "g.example.com": m.LABEL_NOT_RELEVANT,
            "u.example.com": "UNKNOWN",
        }},
        decisions={"brand": {
            "p.example.com": m.DECISION_ASSOCIATED,
            "g.example.com": m.DECISION_NOT_ASSOCIATED,
            "u.example.com": m.DECISION_ASSOCIATED,
        }},
        ranked={"brand": ("p.example.com", "u.example.com")},
        k_values=(8,),
    )
    brand = m.brand_relevance_report(case)["brands"]["brand"]
    assert (brand["precision"]["numerator"], brand["precision"]["denominator"]) == (1, 1)
    assert brand["precision_among_returned_labelled"]["denominator"] == 1
    assert brand["precision_among_all_returned"]["undefined_reason"] == "incomplete_labels"
    assert (brand["label_coverage"]["numerator"], brand["label_coverage"]["denominator"]) == (1, 2)
    assert brand["unlabelled_returned_entities"]["value"] == 1
    assert brand["confusion"]["unlabelled_excluded"] == 1
    assert brand["confusion"]["labelled_without_decision_excluded"] == 1
    assert brand["unfilled_slots"]["unfilled_slots@8"]["value"] == 6
    assert (brand["at_k"]["relevant_per_slot@8"]["numerator"],
            brand["at_k"]["relevant_per_slot@8"]["denominator"]) == (1, 8)
    assert (brand["recall_end_to_end"]["numerator"],
            brand["recall_end_to_end"]["denominator"]) == (1, 2)
    assert brand["recall_end_to_end"]["extra"]["eligible_positives_without_decision"] == ["q.example.com"]
    assert (brand["recall_classified_only"]["numerator"],
            brand["recall_classified_only"]["denominator"]) == (1, 1)


def test_d0_d1_d2_and_aggregate_share_one_nonzero_reference():
    demonstration = e.run_controlled_demonstration()
    reference = m.frozen_reference_population()
    assert len(reference) > 0
    for mode in ("D0", "D1", "D2"):
        coverage = demonstration["runs"][mode]["coverage"]
        assert coverage["reference_policy"] == m.FROZEN_REFERENCE_POLICY
        assert coverage["counts"]["reference"] == len(reference)
        assert coverage["generated_coverage"]["denominator"] == len(reference)
    assert demonstration["coverage"]["reference_policy"] == m.FROZEN_REFERENCE_POLICY


def test_discovery_eligibility_is_observation_level_and_fail_closed():
    valid = _observation()
    assert valid.eligibility_reasons() == ()
    assert _candidate(valid).independently_observed is True
    assert _candidate(replace(valid, source_record_id=None)).independently_observed is False
    assert "FUTURE_OBSERVATION" in replace(
        valid, observed_at="2026-12-01T00:00:00Z"
    ).eligibility_reasons()
    assert "GROUND_TRUTH_SEED_COUNTED" in replace(
        valid, origin=DiscoveryOrigin.GROUND_TRUTH_SUPPLIED
    ).eligibility_reasons()
    metadata = dict(valid.source_metadata, identity_validation="REJECTED")
    assert "IDENTITY_VALIDATION_FAILED" in replace(
        valid, source_metadata=metadata
    ).eligibility_reasons()
    wildcard = replace(
        valid,
        canonical_entity="*.example.com",
        source_metadata=dict(valid.source_metadata, entity_scope="WILDCARD"),
    )
    assert "SCOPE_NOT_DOMAIN" in wildcard.eligibility_reasons()
    assert _candidate(wildcard).independently_observed is False


def test_real_mode_requires_license_authorization():
    valid = _observation()
    assert "LICENSE_NOT_AUTHORIZED" in valid.eligibility_reasons(mode="real")
    assert _candidate(valid).independently_observed_in("real") is False
    licensed = replace(
        valid,
        license_ref="license:ct-0001",
        source_metadata=dict(valid.source_metadata, license_status="AUTHORIZED"),
    )
    assert licensed.eligibility_reasons(mode="real") == ()
    assert _candidate(licensed).independently_observed_in("real") is True


def test_historical_reported_and_population_relative_classification():
    historical = _observation(
        origin=DiscoveryOrigin.HISTORICAL_INDEPENDENT_OBSERVATION,
        freshness=Freshness.HISTORICAL,
    )
    candidate = _candidate(historical)
    assert historical.is_historical is True and candidate.historical is True
    assert candidate.independently_observed is True
    classification = classify_discovery(
        candidate,
        generated_entities={"other.example.com"},
        prior_entities={"seen.example.com"},
    )
    assert classification["observed"] is True
    assert classification["reported"] is False
    assert classification["absent_from_generation"] is True
    assert classification["newly_introduced"] is True
    assert classification["previously_unseen"] is True
    assert "no global novelty claim" in classification["novelty_scope"]
    reported = _candidate(_observation(
        origin=DiscoveryOrigin.EXTERNAL_THREAT_REPORT,
        provenance=Provenance.PROVIDER_REPORTED,
    ))
    assert reported.reported is True


def test_threat_verdict_is_explicit_and_boolean_is_compatibility_only():
    replayed = e.run_controlled_demonstration()["replay"]["candidates"][0]
    assert replayed["threat_verdict"] == "NO_THREAT_VERDICT"
    assert replayed["is_malicious"] is False
    assert _candidate(_observation()).threat_verdict == "NO_THREAT_VERDICT"


def test_demonstration_accounting_comes_from_executed_steps():
    artifact = e.build_artifact()
    accounting = artifact["accounting"]
    steps = artifact["demonstration"]["steps"]
    assert accounting["named_steps"] == len(steps) == 11
    assert accounting["named_step_ids"] == [step["step_id"] for step in steps]
    assert accounting["passing_steps"] == 11
    assert accounting["all_named_steps_pass"] is True
    assert accounting["mutation_cases"] == 16
    assert accounting["rejected_cases"] == 16


def test_benchmark_script_refuses_dirty_tree(monkeypatch, tmp_path):
    module = _load_benchmark_module()
    monkeypatch.setattr(module, "git", lambda *args: " M experiments/discovery/metrics.py")
    with pytest.raises(SystemExit, match="REFUSING"):
        module.build_reexecution_artifact(tmp_path)


def test_benchmark_script_writes_one_new_versioned_artifact(monkeypatch, tmp_path):
    module = _load_benchmark_module()
    sha = "a" * 40

    def fake_git(*args):
        if args[0] == "status":
            return ""
        if args[0] == "rev-parse":
            return sha
        raise AssertionError(f"unexpected git call: {args}")

    monkeypatch.setattr(module, "git", fake_git)
    payload, path = module.build_reexecution_artifact(tmp_path)
    assert path.name == f"die05b_die05a_reexecution_{sha}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["implementation_sha"] == sha
    assert data["dirty_tree"] is False
    assert data["reexecution_performed"] is True
    assert data["historical_artifacts_modified"] is False
    assert data["result_classification"]["classification"] == "SYNTHETIC_CONTROLLED_PASS"
    assert data["result_classification"]["empirical_effectiveness_claimed"] is False
    assert data["accounting"]["named_steps"] == 11
    assert set(data["input_hashes"]) >= {
        "config_sha256", "dataset_sha256", "brand_profiles_sha256"
    }
    assert data["generated_at_utc"].endswith("+00:00")
    assert payload["artifact_path"] == str(path)
    with pytest.raises(SystemExit, match="already exists"):
        module.build_reexecution_artifact(tmp_path)
