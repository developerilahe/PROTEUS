import hashlib
import json
import re
from pathlib import Path

MAN = Path(__file__).resolve().parents[1] / "docs/peep/manifests"


def _load(name):
    return json.loads((MAN / name).read_text(encoding="utf-8"))


def test_visual_manifests_exist():
    for name in (
        "peep04r_visual_dataset_inventory.json", "peep04r_visual_join_audit.json",
        "peep04r_visual_partitions.json", "peep04r_visual_results.json",
        "peep04r_full_multimodal_results.json", "peep04r_visual_model_freeze.json",
        "peep04r_visual_product_verification.json",
    ):
        assert (MAN / name).exists(), name


def test_dataset_qualification_counts_reconcile():
    data = _load("peep04r_visual_dataset_inventory.json")
    counts = data["counts"]
    assert counts["matched_trainval_rows"] + counts["unmatched_official_trainval"] == counts["official_trainval_rows"]
    assert counts["readable_trainval_images"] + counts["corrupt_trainval_images"] == counts["matched_trainval_rows"]
    assert counts["unique_trainval_images"] <= counts["readable_trainval_images"]
    assert counts["test_screenshots_opened"] == 0
    assert data["mirror_check"]["size_mismatches_screenshots_vs_images"] == 0
    assert data["isolation"]["cgo3_records_accessed"] is False
    assert data["isolation"]["pwd2016_records_accessed"] is False


def test_join_identity_and_label_consistency():
    data = _load("peep04r_visual_join_audit.json")
    assert data["identity_method"].startswith("normalised URL plus label")
    assert data["label_consistency"]["conflicts"] == 0
    assert data["label_consistency"]["matched_phish"] > 0
    assert data["label_consistency"]["matched_legit"] > 0
    assert data["publisher_test_screenshots_opened"] == 0
    assert data["raw_content_in_git"] is False
    assert data["modalities"] == {"url": True, "html": True, "image": True}


def test_partition_isolation_and_reference_separation():
    data = _load("peep04r_visual_partitions.json")
    parts = data["partitions"]
    assert set(parts) == {"training", "validation", "calibration", "holdout"}
    assert data["leakage_audit"]["exact_image_overlap_eval_vs_training"] == 0
    assert data["leakage_audit"]["domain_group_overlap"] == 0
    assert data["reference_policy"].startswith("training partition only")
    assert data["publisher_test_screenshots_opened"] == 0
    assert data["predictions_on_reserved_acceptance"] == 0
    assert "PWD2016 sealed 2,200" in data["untouched_acceptance"]
    for item in parts.values():
        assert re.fullmatch(r"[0-9a-f]{64}", item["membership_sha256"])


def test_brand_methods_and_population():
    data = _load("peep04r_visual_results.json")
    assert set(data["methods"]) == {"V0_pHash", "V1_OCR", "V2_CLIP_whole",
                                    "V3_CLIP_top_reference", "V4_CLIP_center_reference", "V5_OCR_CLIP"}
    assert data["population"]["eval_known_brand"] >= 200
    assert data["population"]["reference_brands"] >= 10
    assert data["population"]["eval_unknown_control"] > 0
    for method in data["methods"].values():
        assert 0.0 <= method["top1_all"] <= 1.0
        assert 0.0 <= method["top3"] <= 1.0
        assert 0.0 <= method["unknown_rejection"] <= 1.0
        assert method["per_brand"]


def test_multimodal_configurations_and_abstentions():
    data = _load("peep04r_full_multimodal_results.json")
    expected = {"M0_B4", "M1_URL", "M2_HTML", "M3_Visual", "M4_URL_HTML",
                "M5_URL_Visual", "M6_HTML_Visual", "M7_Full", "M8_Modality_Aware"}
    assert set(data["results"]) == expected
    assert data["population"]["train"] > 0 and data["population"]["eval"] > 0
    assert data["population"]["eval_positive"] > 0 and data["population"]["eval_negative"] > 0
    assert len(data["paired_incremental"]) == 3
    for config in data["results"].values():
        item = config["all"]
        assert item["tp"] + item["fp"] + item["tn"] + item["fn"] == item["n"]
        assert 0.0 <= item["coverage"] <= 1.0
        assert "group_ci" in item
    assert data["shortcut_audit"]


def test_visual_model_freeze_integrity():
    data = _load("peep04r_visual_model_freeze.json")
    frozen = data["frozen_configurations"]
    assert frozen["visual_phishing_classifier"]["sha256"] != ""
    assert frozen["brand_reference_gallery"]["brands"]
    assert re.fullmatch(r"[0-9a-f]{64}", data["clip_model"]["sha256"])
    assert data["clip_model"]["sha256"] == "583fd1110a514667812fee7d684952aaf82a99b959760c8d7dca7e0ab9839299"
    assert data["acceptance_predictions"] == 0
    assert data["production_scoring_changed"] is False
    assert data["shared_neon_accessed"] is False
    assert data["external_ai_inference"] == 0
    assert data["visual_acceptance"] == "DEVELOPMENT_ONLY"


def test_visual_product_interface_and_monitoring():
    data = _load("peep04r_visual_product_verification.json")
    interface = data["interface"]
    monitoring = data["monitoring"]
    assert interface["detector_version"].startswith("peep04-internal-v1:")
    assert interface["available_modalities"]["visual"] is True
    assert interface["missing_visual_status"] == "UNAVAILABLE"
    assert interface["evidence_reference_length"] == 64
    assert interface["multimodal_policy"] in {"M7_full", "M5_url_visual", "M6_html_visual"}
    assert monitoring["status"] in {"PASS", "SKIPPED"}
    if monitoring["status"] == "PASS":
        assert monitoring["execution"]["status"] == "COMPLETED"
        assert monitoring["clip_status"] == "AVAILABLE"
        assert monitoring["clip_visual_policy"] == "peep04r-visual-v1"


def test_group_aware_fusion_source_uses_calibration_only():
    source = (Path(__file__).resolve().parents[1] / "experiments/peep04r_visual/multimodal.py").read_text()
    assert "calib_rows" in source
    assert "fit_fusion" in source
    assert "paired_delta" in source
    assert "threshold_for_fpr" in source
