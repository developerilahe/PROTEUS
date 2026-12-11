"""DEMO-03C corrected metric accounting regression tests."""
from evaluation.demo03b_metrics import corrected_metrics


def _row(label, stage, tier=None, polarity=None, family="f1"):
    return {
        "sample_id": f"s-{label}-{stage}-{tier}-{polarity}-{family}",
        "label": label, "stage": stage,
        "emitted": stage == "emitted", "tier": tier if stage == "emitted" else None,
        "polarity": polarity if stage in ("emitted", "not_emitted") else None,
        "family_id": family, "partition": "development",
    }


def test_deferred_and_not_generated_are_never_credited_as_abstentions():
    rows = [
        _row("insufficient_evidence", "deferred_budget"),
        _row("insufficient_evidence", "not_generated"),
        _row("insufficient_evidence", "not_emitted", polarity="INCONCLUSIVE"),
        _row("similarity_without_supporting_evidence", "not_emitted", polarity="GENERATED_ONLY"),
    ]
    m = corrected_metrics(rows)
    assert m["abstention"]["evaluated_total"] == 2
    assert m["abstention"]["correct"] == 2
    assert m["abstention"]["deferred_budget_not_credited"] == 1
    assert m["abstention"]["not_generated_not_credited"] == 1
    assert m["abstention"]["corpus_total"] == 4
    assert m["reconciles"] is True


def test_totals_reconcile_and_all_aggregate_is_full_set():
    rows = [
        _row("synthetic_impersonation", "emitted", tier="HIGH", polarity="POSITIVE"),
        _row("synthetic_impersonation", "deferred_budget"),
        _row("legitimate_activity", "emitted", tier="WATCH", polarity="POSITIVE"),
        _row("legitimate_activity", "not_emitted", polarity="POSITIVE"),
        _row("benign_similarity", "not_generated"),
    ]
    m = corrected_metrics(rows)
    assert m["samples"] == 5
    assert m["evaluated"] == 3
    assert m["deferred_budget"] == 1
    assert m["not_generated"] == 1
    assert m["reconciles"] is True
    assert all(v["reconciles"] for v in m["by_label"].values())
    # Full-corpus denominators differ from evaluated-only denominators.
    assert m["emission"]["positives_emitted_of_evaluated"]["denominator"] == 1
    assert m["emission"]["positives_emitted_of_corpus"]["denominator"] == 2
    assert m["emission"]["negatives_emitted_of_corpus"]["denominator"] == 3


def test_positive_polarity_is_renamed_and_reported_for_negatives():
    rows = [
        _row("synthetic_impersonation", "emitted", tier="HIGH", polarity="POSITIVE"),
        _row("legitimate_activity", "emitted", tier="WATCH", polarity="POSITIVE"),
        _row("legitimate_activity", "not_emitted", polarity="NEGATIVE"),
    ]
    m = corrected_metrics(rows)
    assert "positives_emitted_with_positive_polarity" in m["assessment_quality"]
    assert "negatives_emitted_with_positive_polarity" in m["assessment_quality"]
    assert "evidence_supported" not in str(m["assessment_quality"])
    legit = m["by_label"]["legitimate_activity"]
    assert legit["polarity_distribution_evaluated"] == {"POSITIVE": 1, "NEGATIVE": 1}
    assert legit["emitted_with_positive_polarity"] == 1
