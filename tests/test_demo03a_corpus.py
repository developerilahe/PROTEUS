"""DEMO-03A corpus regression tests: schema, isolation, partitions, metrics."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import socket

import pytest

from evaluation.demo03a_corpus import (
    build_corpus, compute_metrics, corpus_manifest, prediction_input, run_evaluation,
    LABEL_INSUFFICIENT, LABEL_SYNTHETIC_IMPERSONATION, LABEL_SIMILARITY_UNSUPPORTED,
)


def test_corpus_size_uniqueness_and_stability():
    records = build_corpus()
    assert len(records) >= 100
    ids = [r.sample_id for r in records]
    assert len(ids) == len(set(ids))
    again = build_corpus()
    assert [(r.sample_id, r.candidate_domain, r.label) for r in records] == [
        (r.sample_id, r.candidate_domain, r.label) for r in again
    ]


def test_label_classes_cover_required_scenarios():
    labels = {r.label for r in build_corpus()}
    assert {
        "synthetic_impersonation", "legitimate_activity", "benign_similarity",
        "insufficient_evidence", "similarity_without_supporting_evidence",
    } <= labels
    assert any(r.evidence_conflicts for r in build_corpus())


def test_provenance_preserved_on_every_record():
    for record in build_corpus():
        assert record.provenance_type == "synthetic_controlled"
        assert record.evidence["data_provenance"] == "synthetic_fixture"
        assert record.evidence["provenance"] == "synthetic:controlled-fixture"
        assert record.label_source


def test_partition_families_do_not_cross_and_duplicates_share_partition():
    records = build_corpus()
    dev_families = {r.family_id for r in records if r.partition == "development"}
    held_families = {r.family_id for r in records if r.partition == "heldout"}
    assert dev_families.isdisjoint(held_families)
    assert dev_families and held_families
    by_domain: dict[str, set[str]] = {}
    for r in records:
        by_domain.setdefault(f"{r.monitored_brand}|{r.candidate_domain}", set()).add(r.partition)
    multi = {k: v for k, v in by_domain.items() if len(v) > 1}
    assert multi == {}, f"same domain leaked across partitions: {multi}"


def test_label_flip_does_not_change_prediction():
    from core.scoring import analyze_candidate
    from core.verification import assess_verification, should_emit_finding

    record = next(r for r in build_corpus() if r.label == LABEL_SYNTHETIC_IMPERSONATION)
    flipped = dataclasses.replace(record, label="legitimate_activity")

    def predict(rec):
        facts, enrichment, intel = prediction_input(rec)
        from core.permutations import generate
        candidates = generate(rec.monitored_brand, rank_by_similarity=True)
        candidate = next(c for c in candidates if c.domain.lower() == rec.candidate_domain.lower())
        finding = analyze_candidate(rec.monitored_brand, candidate, facts,
                                    allowlist={rec.monitored_brand}, threat_intel=intel)
        assessment = assess_verification(rec.monitored_brand, candidate, facts,
                                           enrichment=enrichment, threat_intel=intel)
        return should_emit_finding(finding is not None, assessment)

    assert predict(record) == predict(flipped)


def test_missing_evidence_abstains_and_metrics_denominators():
    records = build_corpus()
    run = run_evaluation(records, None)
    metrics = compute_metrics(run["rows"])["all"]
    abstain_classes = [r for r in run["rows"]
                       if r["label"] in (LABEL_INSUFFICIENT, LABEL_SIMILARITY_UNSUPPORTED)
                       and r["stage"] in ("emitted", "not_emitted")]
    assert abstain_classes and all(not r["emitted"] for r in abstain_classes)
    conf = metrics["confusion"]
    evaluated_pos = sum(1 for r in run["rows"] if r["label"] == LABEL_SYNTHETIC_IMPERSONATION
                        and r["stage"] in ("emitted", "not_emitted"))
    assert conf["tp"] + conf["fn"] == evaluated_pos
    if conf["tp"] + conf["fp"]:
        assert metrics["precision_evaluated"] == pytest.approx(
            conf["tp"] / (conf["tp"] + conf["fp"]))


def test_deterministic_evaluation_and_no_network(monkeypatch):
    records = build_corpus()

    def _blocked(*args, **kwargs):
        raise AssertionError("network access attempted during offline evaluation")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    first = run_evaluation(records, None)["rows"]
    second = run_evaluation(records, None)["rows"]
    assert first == second


def test_manifest_matches_corpus_and_loads_with_existing_loader(tmp_path):
    from evaluation.datasets import load_manifest

    records = build_corpus()
    corpus_text = "\n".join(json.dumps(r.to_dict(), sort_keys=True) for r in records) + "\n"
    manifest = corpus_manifest(records, corpus_text.encode())
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    loaded = load_manifest(path)
    assert loaded.dataset_id == manifest["dataset_id"]
    assert manifest["source_files"][0][1] == hashlib.sha256(corpus_text.encode()).hexdigest()
    assert set(manifest["partitions"]) == {"development", "heldout"}
