"""Build PEEP-04R-F model freeze and decision manifest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAN = ROOT / "docs/peep/manifests"
WORK = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    visual = json.loads((MAN / "peep04r_f_visual_results.json").read_text())
    multimodal = json.loads((MAN / "peep04r_f_modality_policy_results.json").read_text())
    generalization = json.loads((MAN / "peep04r_f_generalization_results.json").read_text())
    product = json.loads((MAN / "peep04r_f_product_verification.json").read_text())
    bundle = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\dev\models")
    payload = {
        "checkpoint": "PEEP-04R-F",
        "baseline_sha": "2e8379b5237e92680608a36cf04a4d80d6e01eb8",
        "selection_protocol": "docs/peep/manifests/peep04r_f_protocol.json",
        "primary_classification_candidate": {
            "configuration": "M4 URL+HTML (existing Phish360-trained D1+D2 fusion)",
            "status": "RESEARCH_CANDIDATE_NOT_ACCEPTANCE_READY",
            "reason": "no visual-assisted configuration showed a paired incremental F1 gain with a confidence interval excluding zero at equivalent coverage; an equally conservative URL+HTML policy (FP1) matched M8 F1 without screenshots",
            "artifacts": {
                "bundle_sha256": sha(bundle / "bundle.json"),
                "D1_sha256": sha(bundle / "D1.json"),
                "D2_sha256": sha(bundle / "D2.json"),
                "D3_sha256": sha(bundle / "D3.json"),
            },
            "threshold": 0.03876433093579745,
            "operating_point": "frozen PEEP-04R-B/C fusion with abstain band",
        },
        "visual_investigation_candidate": {
            "configuration": "FV1 normalized OCR+CLIP candidate reranking",
            "status": "INVESTIGATION_CAPABILITY_ONLY",
            "top1_holdout": visual["selection"]["holdout_top1"],
            "top3_holdout": visual["selection"]["holdout_top3"],
            "unknown_rejection_holdout": visual["selection"]["holdout_unknown_rejection"],
            "objective_top1_met": visual["selection"]["objective_top1_met"],
            "artifacts": {
                "brand_gallery_sha256": sha(WORK / "brand_gallery.json"),
                "visual_model_sha256": sha(WORK / "visual_model.json"),
                "fusion_models_sha256": sha(WORK / "fusion_models.json"),
                "clip_model_sha256": "583fd1110a514667812fee7d684952aaf82a99b959760c8d7dca7e0ab9839299",
            },
            "reference_gallery": "training-partition Phish360 phishing screenshots; not legitimate brand assets",
            "parameters": {"ocr_clip_weight": 0.35, "score_normalization": "per-brand calibration z-score",
                           "open_set": "gallery cosine threshold"},
        },
        "multimodal_policy": {
            "configuration": "M8 two-of-three modality agreement",
            "status": "ALTERNATIVE_INVESTIGATION_POLICY_NOT_PROMOTED",
            "thresholds": multimodal["fixed_operating_points"]["M7"]["fpr_3"]["threshold"],
            "abstention": "abstain unless at least two modalities agree",
            "paired_f1_ci_vs_M4": multimodal["paired_confidence_intervals"]["M8_vs_M4"]["f1"],
            "equally_conservative_url_html_f1": multimodal["results"]["FP1_conservative_url_html"]["eval"]["f1"],
            "m8_f1": multimodal["results"]["M8"]["eval"]["f1"],
        },
        "url_html_candidates": {
            "configurations": list(generalization["configurations"]),
            "eligible": generalization["eligible"],
            "selected": generalization["selected"],
            "note": "all new configurations remain research candidates; see generalization manifest",
        },
        "modality_specific_policies": {
            "url_only": {"threshold": 0.6028234706462436, "fpr": 0.0461, "coverage": 0.8854},
            "url_html": {"threshold": 0.03876433093579745, "fpr": 0.0407, "coverage": 0.9992},
            "url_visual": {"threshold": 0.19399969279766083, "fpr": 0.0353, "coverage": 0.9996},
            "url_html_visual": {"threshold": 0.032038044184446335, "fpr": 0.0407, "coverage": 0.9883},
        },
        "acceptance": {
            "readiness": "NOT_READY",
            "reason": "Phish360-only visual evidence, unresolved cross-source objectives, no second visual benchmark",
            "acceptance_predictions": 0,
            "protected": {"PWD2016": 2200, "CGO3": 1121, "Phish360_test_screenshots": 0},
        },
        "product_verification": {
            "interface_detector_version": product["interface"]["detector_version"],
            "monitoring_status": product["monitoring"]["status"],
            "ocr_status": product["monitoring"]["ocr_status"],
            "clip_status": product["monitoring"]["clip_status"],
            "visual_policy": product["monitoring"]["clip_visual_policy"],
        },
        "resource_consumption": {
            "visual_configurations": 6, "url_html_configurations": 6,
            "multimodal_policy_configurations": 4, "new_datasets": 0,
            "new_model_families": 0, "financial_expenditure_usd": 0,
            "note": "reused all OCR, CLIP and screenshot caches from PEEP-04R-C-VISUAL",
        },
        "production_scoring_changed": False,
        "shared_neon_accessed": False,
        "external_ai_inference": 0,
    }
    (MAN / "peep04r_f_model_freeze.json").write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    print("wrote freeze", payload["primary_classification_candidate"]["configuration"],
          payload["visual_investigation_candidate"]["top1_holdout"])


if __name__ == "__main__":
    main()
