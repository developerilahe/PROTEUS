import hashlib
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MAN = ROOT / "docs/peep/manifests"
CORRECTIONS = MAN / "peep04r_e_measurement_corrections.json"
EXPERIMENTS = MAN / "peep04r_e_experiments.json"
SHORTCUT = MAN / "peep04r_e_shortcut_analysis.json"
COHORT = MAN / "peep04r_e_acceptance_eligibility.json"
FREEZE = MAN / "peep04r_e_model_freeze.json"
PRODUCT = MAN / "peep04r_e_product_verification.json"
OLD_FREEZE = MAN / "peep04_model_freeze.json"
REPORT = ROOT / "docs/peep/reports/PEEP_04R_E_GENERALIZATION_REPORT.md"


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_all_manifests_and_report_exist():
    for path in (CORRECTIONS, EXPERIMENTS, SHORTCUT, COHORT, FREEZE, PRODUCT, REPORT):
        assert path.exists(), path
    _load(CORRECTIONS)
    _load(EXPERIMENTS)
    _load(SHORTCUT)
    _load(COHORT)
    _load(FREEZE)
    _load(PRODUCT)


def test_metric_reconciliation_partitions_and_denominators():
    data = _load(CORRECTIONS)
    assert data["historical_results_altered"] is False
    assert data["artifact_checksums"]["B4"]["matches_freeze"] is True
    assert data["artifact_checksums"]["Phish360_v1"]["matches_freeze"] is True
    for dataset in ("phish360_test", "phreshphish_final"):
        for model in ("selected_url_html", "B4_fixed_0_575"):
            item = data["reconciled_primary_populations"][dataset][model]
            assert item["partition_check"] is True
            assert item["tp"] + item["fp"] + item["tn"] + item["fn"] == item["population"]
            assert abs(item["recall_full_exact"] - item["reported"]["recall_full"]) < 1e-12
            assert abs(item["fpr_exact"] - item["reported"]["fpr"]) < 1e-12


def test_b4_exact_fpr_is_below_ceiling_before_rounding():
    data = _load(CORRECTIONS)["reconciled_primary_populations"]
    assert data["phish360_test"]["B4_fixed_0_575"]["fpr_exact"] < 0.05
    assert round(data["phish360_test"]["B4_fixed_0_575"]["fpr_exact"] * 100, 2) == 5.00
    assert data["phreshphish_final"]["B4_fixed_0_575"]["fpr_exact"] < 0.05


def test_password_diagnostics_are_denominators_not_false_positives():
    data = _load(CORRECTIONS)
    phish = next(c for c in data["corrections"] if c["id"] == "C1")
    phresh = next(c for c in data["corrections"] if c["id"] == "C2")
    assert phish["evidence"]["selected_fp"] == 107
    assert phish["evidence"]["legitimate_password_pages"] == 81
    assert phresh["evidence"]["selected_fp"] == 687
    assert phresh["evidence"]["legitimate_password_pages"] == 488


def test_development_experiments_are_isolated_from_acceptance():
    data = _load(EXPERIMENTS)
    boundary = data["data_boundary"]
    assert boundary["development_only_for_model_selection"] is True
    assert boundary["exposed_acceptance_used_for_selection"] is False
    assert boundary["phish360_publisher_test_used_for_model_selection"] is False
    assert boundary["phreshphish_final_used_for_model_selection"] is False
    assert boundary["phish360_test_content_opened_for_overlap_audit"] is True
    assert boundary["phreshphish_final_content_opened_for_overlap_audit"] is True
    assert boundary["cgo3_records_accessed"] is False


def test_all_seven_configurations_are_reported_per_source():
    data = _load(EXPERIMENTS)
    expected = {
        "G0", "G1", "G2_combined", "G3_source_balanced",
        "G4_shortcut_controlled", "G5_conservative", "G6_fallback",
    }
    assert set(data["configurations"]) == expected
    assert set(data["results"]) == expected
    for config in expected:
        for source in ("phish360_dev", "phreshphish_dev"):
            item = data["results"][config][source]
            assert item["n"] == item["tp"] + item["fp"] + item["tn"] + item["fn"]
            assert item["group_ci"] is not None
            assert item["scored_n"] > 0


def test_no_configuration_is_eligible_and_b4_is_retained_not_promoted():
    data = _load(EXPERIMENTS)
    selection = data["selection"]
    assert selection["eligible"] == []
    assert selection["selected"] == "G0"
    assert selection["status"] == "RETAINED_NOT_PROMOTED"
    assert selection["new_model_promoted"] is False
    assert selection["leading_challenger"] == "G3_source_balanced"
    for item in data["worst_source"].values():
        assert not (
            item["worst_precision"] >= 0.90
            and item["worst_recall"] >= 0.70
            and item["worst_fpr"] <= 0.05
        )


def test_worst_source_threshold_policy_is_recorded():
    data = _load(EXPERIMENTS)
    policy = data["threshold_policy"]
    assert policy["target_fpr_on_calibration"] == 0.045
    assert "maximum" in policy["rule"]
    assert policy["pooled_threshold_results"]
    for config in ("G2_combined", "G3_source_balanced", "G4_shortcut_controlled"):
        thresholds = data["configurations"][config]["thresholds"]
        assert thresholds["threshold_worst_source"] >= max(thresholds["threshold_per_source"].values())


def test_shortcut_ablations_and_missing_html_are_measured():
    data = _load(SHORTCUT)
    assert set(data["ablations"]) == {"500", "1000", "2000", "4000"}
    for cap in data["ablations"].values():
        for source in ("phish360_dev", "phreshphish_dev"):
            assert "precision" in cap["results"][source]
            assert "fpr" in cap["results"][source]
    assert data["missing_html"]["n"] > 0
    assert data["diagnostics"]["phish360_dev"]["feature_auc"]["html_text_length_only"] > 0.8
    assert data["diagnostics"]["phreshphish_dev"]["feature_auc"]["html_text_length_only"] > 0.7


def test_cohort_meets_minimum_and_is_sealed():
    data = _load(COHORT)
    counts = data["counts"]
    assert counts["minimum_met"] is True
    assert counts["selected"]["phish"] >= 500
    assert counts["selected"]["legit"] >= 1000
    assert counts["total"] >= 2000
    assert data["isolation"]["acceptance_predictions"] == 0
    assert data["isolation"]["detector_features_extracted"] is False
    assert data["isolation"]["used_for_model_development"] is False
    assert data["isolation"]["cgo3_records_accessed"] is False
    assert data["sealed"]["inside_git"] is False
    assert re.fullmatch(r"[0-9a-f]{64}", data["sealed"]["file_sha256"])
    assert re.fullmatch(r"[0-9a-f]{64}", data["sealed"]["membership_sha256"])
    assert data["sealed"]["records_written"] == counts["total"]


def test_cohort_overlap_categories_are_reported():
    data = _load(COHORT)
    for label in ("phish", "legit"):
        overlap = data["counts"]["cross_source_overlap_removed"][label]
        assert isinstance(overlap, dict)
        assert set(overlap).issubset({"exact_url", "exact_html", "near_duplicate_text", "domain"})
    assert data["filters"]["exact_url_deduplicated"] is True
    assert data["filters"]["exact_html_deduplicated"] is True


def test_model_freeze_reaffirms_b4_and_does_not_promote():
    freeze = _load(FREEZE)
    old = _load(OLD_FREEZE)
    assert freeze["selected_configuration"] == "G0_B4_unchanged"
    assert freeze["selection_status"] == "RETAINED_NOT_PROMOTED"
    assert freeze["new_model_promoted"] is False
    assert freeze["artifacts"]["bundle_sha256"] == old["bundle_sha256"]
    assert freeze["artifacts"]["D1_sha256"] == old["models"]["D1"]["model_sha256"]
    assert freeze["artifacts"]["D2_sha256"] == old["models"]["D2"]["model_sha256"]
    assert freeze["thresholds"]["acceptance_operating_point"] == 0.575
    assert freeze["acceptance_protocol"]["predictions_executed"] == 0
    assert freeze["production_scoring_changed"] is False
    assert freeze["production_monitoring_changed"] is False
    assert freeze["shared_neon_access"] is False
    assert freeze["external_ai_inference"] == 0
    assert freeze["financial_expenditure_usd"] == 0


def test_b4_artifact_bytes_match_freeze_when_available():
    freeze = _load(FREEZE)
    root = Path(freeze["artifacts"]["directory_outside_git"])
    if not (root / "bundle.json").exists():
        pytest.skip("external frozen B4 bundle not present")
    assert hashlib.sha256((root / "bundle.json").read_bytes()).hexdigest() == freeze["artifacts"]["bundle_sha256"]
    assert hashlib.sha256((root / "D1.json").read_bytes()).hexdigest() == freeze["artifacts"]["D1_sha256"]
    assert hashlib.sha256((root / "D2.json").read_bytes()).hexdigest() == freeze["artifacts"]["D2_sha256"]


def test_b4_interface_and_monitoring_compatibility():
    data = _load(PRODUCT)
    interface = data["interface"]
    assert interface["classification"] in {"PHISH", "BENIGN", "ABSTAIN"}
    assert interface["available_modalities"]["url"] is True
    assert interface["available_modalities"]["visual"] is False
    assert re.fullmatch(r"[0-9a-f]{64}", interface["evidence_reference"])
    assert interface["missing_html_classification"] == "ABSTAIN"
    assert interface["detector_version"].startswith("peep04-internal-v1:")
    assert data["monitoring"]["status"] in {"PASS", "SKIPPED"}
    if data["monitoring"]["status"] == "PASS":
        assert data["monitoring"]["execution"]["status"] == "COMPLETED"
        assert data["monitoring"]["execution"]["ocr_status"] == "UNAVAILABLE"
        assert data["monitoring"]["execution"]["clip_status"] == "UNAVAILABLE"


def test_generalization_runner_uses_group_aware_fusion():
    source = (ROOT / "experiments/peep04r_e/generalization.py").read_text(encoding="utf-8")
    assert "StratifiedGroupKFold" in source
    assert "build_groups" in source
    assert "threshold_for_fpr" in source
    assert "worst_source_thresholds" in source
