import hashlib
import json
from pathlib import Path

MAN = Path(__file__).resolve().parents[1] / "docs/peep/manifests"
PROTOCOL = MAN / "peep04r_d_acceptance_protocol.json"
RESULTS = MAN / "peep04r_d_acceptance_results.json"
LEAKAGE = MAN / "peep04r_d_leakage_audit.json"


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_protocol_was_frozen_and_results_reference_it():
    protocol = _load(PROTOCOL)
    results = _load(RESULTS)
    digest = hashlib.sha256(PROTOCOL.read_bytes()).hexdigest()
    assert results["protocol_sha256"] == digest
    assert protocol["opened_before_protocol"] is False
    assert protocol["frozen_model"]["bundle_sha256"] == results["model"]["bundle_sha256"]
    assert abs(protocol["frozen_model"]["threshold"] - results["model"]["threshold"]) < 1e-15
    assert protocol["frozen_model"]["retraining_or_threshold_optimization"] == "PROHIBITED"
    assert results["model"]["artifact_verification"]["status"] == "PASS"
    assert results["model"]["artifact_verification"]["match"] is True
    assert results["model"]["artifact_verification"]["threshold_match"] is True


def test_selected_model_fails_independent_acceptance():
    results = _load(RESULTS)
    decision = results["decision"]
    assert decision["selected_url_html_empirical_acceptance"] == "FAIL"
    assert decision["visual_acceptance"] == "DEFERRED"
    assert decision["full_multimodal_acceptance"] == "NOT_ESTABLISHED"
    assert decision["peep04_overall_acceptance"] == "FAIL"
    assert decision["post_acceptance_retuning"] is False
    assert decision["model_selection_changed_after_acceptance"] is False
    assert decision["new_untouched_cohort_required_for_optimized_models"] is True
    for dataset in ("phish360_test", "phreshphish_final"):
        assert results["decisions"][dataset]["selected_url_html"]["status"] == "FAIL"
        # The comparator is reported, never promoted.
        assert results["decisions"][dataset]["B4_comparator_not_selected"]["status"] == "PASS"


def test_population_and_leakage_accounting_is_consistent():
    results = _load(RESULTS)
    leakage = _load(LEAKAGE)
    assert leakage["protocol_sha256"] == results["protocol_sha256"]
    assert leakage["development_sources"]["cgo3_acceptance_access"] == "NONE"
    assert leakage["development_sources"]["cgo3_acceptance_records_sealed"] == 1121
    for dataset, payload in results["results"].items():
        stages = payload["stages"]
        order = ("original", "paired_html", "exact_qualified", "domain_qualified")
        counts = [stages[name]["n"] for name in order]
        assert counts == sorted(counts, reverse=True), dataset
        for name in order:
            item = stages[name]
            assert item["positive"] + item["negative"] == item["n"]
        assert payload["leakage_counts"]["invalid_or_missing_url"] >= 0
        assert payload["leakage_counts"]["missing_html"] >= 0
    # No acceptance result modified the frozen model or promoted a new winner.
    assert "B4 fixed 0.575" not in results["model"]["configuration"]
    assert results["model"]["configuration"] == "D1+D2 URL+HTML fusion"
