import json
import re
from pathlib import Path

MAN = Path(__file__).resolve().parents[1] / "docs/peep/manifests"


def _load(name):
    return json.loads((MAN / name).read_text(encoding="utf-8"))


def test_protocol_and_manifests_exist():
    for name in (
        "peep04r_f_protocol.json", "peep04r_f_visual_results.json",
        "peep04r_f_generalization_results.json", "peep04r_f_shortcut_results.json",
        "peep04r_f_modality_policy_results.json", "peep04r_f_model_freeze.json",
        "peep04r_f_product_verification.json",
    ):
        assert (MAN / name).exists(), name
    protocol = _load("peep04r_f_protocol.json")
    assert protocol["status"] == "PREDECLARED_BEFORE_OPTIMIZATION"
    assert protocol["budget"]["visual_configurations"] == 6
    assert protocol["budget"]["url_html_configurations"] == 6
    assert protocol["budget"]["multimodal_policy_configurations"] == 4


def test_visual_reconciliation_and_objectives():
    data = _load("peep04r_f_visual_results.json")
    integration = data["integration"]
    assert integration["matched"] == 7976
    assert integration["readable"] + integration["corrupt"] == integration["matched"]
    assert integration["unopened_kaggle_rows"] == 2772
    assert integration["publisher_test_rows"] == 2771
    assert integration["test_only_unopened"] + integration["shared_url_unopened"] + integration["trainval_duplicate_unopened"] == integration["unopened_kaggle_rows"]
    assert data["population"]["known_brand_eval"] >= 200
    assert data["population"]["brands"] >= 10
    assert data["selection"]["objective_top1_met"] is False
    assert data["selection"]["objective_unknown_met"] is True
    assert data["selection"]["holdout_unknown_rejection"] >= 0.8555
    assert len(data["results"]) == 6


def test_shortcut_perturbations_are_measured():
    data = _load("peep04r_f_shortcut_results.json")
    assert set(data["perturbations"]) == {"baseline", "resize_half", "jpeg_q50", "metadata_stripped"}
    for item in data["perturbations"].values():
        assert 0.0 <= item["top1"] <= 1.0
        assert 0.0 <= item["agreement_with_baseline"] <= 1.0
    assert 0.4 <= data["collection_artifact_auc"]["image_width"] <= 0.6
    assert data["blank_error_diagnostics"]["blank_or_short_ocr"] >= 0


def test_cross_source_configurations_are_bounded():
    data = _load("peep04r_f_generalization_results.json")
    assert set(data["configurations"]) == {"G7", "G8", "G9", "G10", "G11", "G12"}
    assert data["eligible"] == []
    assert data["selected"] is None
    for item in data["summary"].values():
        assert item["worst_fpr"] > 0.05
    for source in ("phish360_dev", "phreshphish_dev"):
        assert source in data["results"]["G7"]


def test_multimodal_policy_comparisons_and_removal():
    data = _load("peep04r_f_modality_policy_results.json")
    expected = {"M4", "M5", "M7", "M8", "FP1_conservative_url_html",
                "FP2_m5_equal_coverage", "FP3_m7_equal_fpr",
                "FP4_visual_benign", "FP4_visual_abstain"}
    assert expected.issubset(set(data["results"]))
    assert len(data["paired_confidence_intervals"]) >= 6
    assert len(data["risk_coverage"]["M4"]) == 6
    assert data["controlled_html_removal"]["natural_missing_html"]["n"] == 0
    assert data["controlled_html_removal"]["url_visual_fallback"]["n"] == data["population"]["evaluation"]
    assert data["false_positive_categories_M8"]
    assert "M8_vs_equally_conservative_url_html" in data["attribution"]


def test_model_freeze_and_acceptance_boundary():
    data = _load("peep04r_f_model_freeze.json")
    primary = data["primary_classification_candidate"]
    assert primary["configuration"].startswith("M4")
    assert primary["status"] == "RESEARCH_CANDIDATE_NOT_ACCEPTANCE_READY"
    assert re.fullmatch(r"[0-9a-f]{64}", primary["artifacts"]["bundle_sha256"])
    assert data["visual_investigation_candidate"]["status"] == "INVESTIGATION_CAPABILITY_ONLY"
    assert data["multimodal_policy"]["status"].startswith("ALTERNATIVE")
    assert data["acceptance"]["readiness"] == "NOT_READY"
    assert data["acceptance"]["acceptance_predictions"] == 0
    assert data["acceptance"]["protected"]["PWD2016"] == 2200
    assert data["acceptance"]["protected"]["CGO3"] == 1121
    assert data["production_scoring_changed"] is False
    assert data["shared_neon_accessed"] is False
    assert data["external_ai_inference"] == 0


def test_product_verification():
    data = _load("peep04r_f_product_verification.json")
    assert data["interface"]["detector_version"].startswith("peep04r-bc-v1:")
    assert data["interface"]["available_modalities"]["visual"] is True
    assert data["interface"]["missing_visual_status"] == "UNAVAILABLE"
    assert data["interface"]["evidence_reference_length"] == 64
    assert data["monitoring"]["status"] == "PASS"
    assert data["monitoring"]["execution"]["status"] == "COMPLETED"
    assert data["monitoring"]["clip_status"] == "AVAILABLE"
    assert data["monitoring"]["ocr_status"] == "AVAILABLE"


def test_experiment_sources_enforce_bounded_matrix():
    root = Path(__file__).resolve().parents[1]
    visual = (root / "experiments/peep04r_f/visual.py").read_text()
    generalization = (root / "experiments/peep04r_f/generalization.py").read_text()
    multimodal = (root / "experiments/peep04r_f/multimodal.py").read_text()
    assert 'configs = {' in visual and set(re.findall(r'"FV\d+', visual)) == {
        '"FV0', '"FV1', '"FV2', '"FV3', '"FV4', '"FV5'}
    assert 'configs = (' in generalization
    for name in ('"G7"', '"G8"', '"G9"', '"G10"', '"G11"', '"G12"'):
        assert name in generalization
    assert 'FP4_visual_benign' in multimodal and 'risk_coverage' in multimodal
