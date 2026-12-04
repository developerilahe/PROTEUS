"""Build the PEEP-04R-E experiment, shortcut and model-freeze manifests.

Reads aggregate development results from the external run directory. No URLs,
raw HTML or sample-level labels are written into the committed manifests.
"""

import json
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import numpy as np
import pyarrow.parquet as pq
from sklearn.metrics import roc_auc_score

RESULTS = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\generalization\generalization_v2.json")
PREDICTIONS = RESULTS.parent / "holdout_predictions.parquet"
WORK = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work")
EXPERIMENTS_OUT = ROOT / "docs/peep/manifests/peep04r_e_experiments.json"
SHORTCUT_OUT = ROOT / "docs/peep/manifests/peep04r_e_shortcut_analysis.json"
FREEZE_OUT = ROOT / "docs/peep/manifests/peep04r_e_model_freeze.json"

DESCRIPTIONS = {
    "G0": "Previous frozen B4 detector, unchanged (fusion with URL fallback, 0.575 operating point)",
    "G1": "Phish360-trained D1+D2 detector, unchanged (threshold 0.03876433093579745)",
    "G2_combined": "Combined Phish360 + PhreshPhish training, unweighted, OOF group-aware D1+D2 fusion",
    "G3_source_balanced": "Combined training with equal total weight per source, OOF group-aware fusion",
    "G4_shortcut_controlled": "Combined training with binary TF-IDF and capped URL/text length",
    "G5_conservative": "Evidence-aware conjunction of D1, D2 and fusion gates with abstention",
    "G6_fallback": "G3 fusion when HTML is present; separately calibrated URL-only fallback when missing",
}

NUMERIC_FEATURES = [
    "html_text_length", "url_length", "html_password_inputs", "html_forms",
    "html_inputs", "html_iframes", "html_hidden_inputs", "html_cross_origin_forms",
    "html_sensitive_inputs", "html_static_redirects", "brand_mentioned",
    "official_domain_match", "url_host_entropy", "url_digit_fraction",
]


def metric_payload(item):
    keys = ("n", "positive", "negative", "tp", "fp", "tn", "fn",
            "positive_abstentions", "negative_abstentions", "precision",
            "recall_full", "recall_decided", "f1", "fpr", "specificity",
            "coverage", "roc_auc", "pr_auc")
    payload = {key: item.get(key) for key in keys}
    payload["group_ci"] = item.get("group_ci")
    return payload


def add_scored_aucs(experiments, predictions):
    from sklearn.metrics import average_precision_score, roc_auc_score
    specs = {
        "G0": "G0_score", "G1": "G1_score",
        "G2_combined": "G2_combined_score",
        "G3_source_balanced": "G3_source_balanced_score",
        "G4_shortcut_controlled": "G4_shortcut_controlled_score",
        "G5_conservative": "G5_conservative_score",
        "G6_fallback": "G6_score",
    }
    for config, key in specs.items():
        for source in ("phish360_dev", "phreshphish_dev"):
            rows = [row for row in predictions if row["source"] == source and row.get(key) is not None]
            labels = [row["label"] for row in rows]
            if len(rows) >= 2 and len(set(labels)) == 2:
                scores = [row[key] for row in rows]
                experiments["results"][config][source]["roc_auc_scored"] = float(roc_auc_score(labels, scores))
                experiments["results"][config][source]["pr_auc_scored"] = float(average_precision_score(labels, scores))
                experiments["results"][config][source]["scored_n"] = len(rows)
            else:
                experiments["results"][config][source]["roc_auc_scored"] = None
                experiments["results"][config][source]["pr_auc_scored"] = None
                experiments["results"][config][source]["scored_n"] = len(rows)


def numeric_aucs(predictions):
    caches = {}
    for path in (WORK / "features.parquet", WORK / "phresh_dev_features.parquet"):
        for row in pq.read_table(path, columns=["url", "numeric"]).to_pylist():
            import hashlib
            sid = hashlib.sha256(str(row["url"]).lower().encode("utf-8")).hexdigest()
            caches[sid] = json.loads(row["numeric"])
    result = {}
    for source in ("phish360_dev", "phreshphish_dev"):
        subset = [row for row in predictions if row["source"] == source]
        labels = np.asarray([row["label"] for row in subset])
        values = {}
        for feature in NUMERIC_FEATURES:
            series = np.asarray([caches.get(row["sample_id"], {}).get(feature, 0) for row in subset], dtype=float)
            if len(set(series.tolist())) > 1:
                values[feature] = float(roc_auc_score(labels, series))
            else:
                values[feature] = None
        lengths = np.asarray([row["text_length"] for row in subset], dtype=float)
        values["html_text_length_only"] = float(roc_auc_score(labels, -lengths))
        result[source] = {"n": len(subset), "positive": int(labels.sum()), "feature_auc": values}
    return result


def dependencies():
    try:
        out = subprocess.run(
            [sys.executable, "-m", "pip", "freeze"],
            capture_output=True, text=True, timeout=60,
        ).stdout.splitlines()
        wanted = [line for line in out if line.split("==")[0].lower() in
                  {"numpy", "scikit-learn", "scipy", "pyarrow", "pandas"}]
        return {"python": platform.python_version(), "packages": wanted}
    except Exception as error:  # pragma: no cover - diagnostic only
        return {"python": platform.python_version(), "error": str(error)}


def main():
    data = json.loads(RESULTS.read_text())
    predictions = pq.read_table(PREDICTIONS).to_pylist()

    experiments = {
        "checkpoint": "PEEP-04R-E",
        "baseline_sha": data["baseline_sha"],
        "data_boundary": {
            "development_only_for_model_selection": True,
            "exposed_acceptance_used_for_selection": False,
            "phish360_publisher_test_used_for_model_selection": False,
            "phreshphish_final_used_for_model_selection": False,
            "phish360_test_content_opened_for_overlap_audit": True,
            "phreshphish_final_content_opened_for_overlap_audit": True,
            "cgo3_records_accessed": False,
        },
        "populations": data["partitions"],
        "cross_source_overlap": data["cross_source_overlap"],
        "training": data["training"],
        "threshold_policy": {
            "target_fpr_on_calibration": data["target_fpr"],
            "rule": "global threshold = maximum of the two per-source calibration thresholds",
            "note": "Pooled-threshold results are reported only as a correction; they let one source carry a much higher FPR.",
            "pooled_threshold_results": {
                name: {source: metric_payload(item) for source, item in payload.items()}
                for name, payload in data["results"].items() if name.endswith("__pooled_threshold")
            },
        },
        "configurations": {
            name: {
                "description": DESCRIPTIONS[name],
                "thresholds": data["configs"].get(name, {}),
            }
            for name in DESCRIPTIONS
        },
        "frozen_thresholds": {
            "G0": {
                "D1": 0.5362588712058959, "D2": 0.5310880452888813,
                "D4_bundle": 0.3258769361896405, "acceptance_operating_point": 0.575,
                "freeze": "docs/peep/manifests/peep04_model_freeze.json",
            },
            "G1": {
                "D1": 0.5821455617983463, "D2": 0.1634412074499455,
                "D3": 0.5723350414455679, "D4": 0.03876433093579745,
                "freeze": "docs/peep/manifests/peep04r_bc_model_freeze.json",
            },
        },
        "results": {
            name: {source: metric_payload(item) for source, item in payload.items()}
            for name, payload in data["results"].items() if not name.endswith("__pooled_threshold")
        },
        "worst_source": data["summary"],
        "selection": {
            "objective": data["objective"],
            "eligible": data["eligible"],
            "selected": data["selected"],
            "status": data["selection_status"],
            "rule": data["selection_rule"],
            "leading_challenger": "G3_source_balanced",
            "new_model_promoted": False,
            "interpretation": (
                "No configuration met precision >= 90%, full recall >= 70% and FPR <= 5% on both "
                "development sources. Combined training repairs Phish360 but leaves PhreshPhish at "
                "87-88% precision and 6-7% FPR on holdout. The unchanged B4 detector is retained for "
                "continuity, not declared robust: its Phish360 development FPR is 26.6%."
            ),
        },
        "interpretation": [
            "The Phish360-trained and PhreshPhish-trained detectors are mirror images: each is strong on its own source and weak on the other.",
            "Combined training with source-balanced weights materially improves worst-source precision and FPR versus B4, but does not reach the objectives on PhreshPhish.",
            "Worst-source thresholding removes the pooled-threshold artefact that previously produced ~15-16% PhreshPhish FPR.",
            "Calibration-to-holdout FPR overshoot remains (about 2.4 points on PhreshPhish), indicating threshold instability on small calibration partitions.",
        ],
        "resources": data["resources"],
        "dependencies": dependencies(),
    }
    add_scored_aucs(experiments, predictions)
    experiments["alert_burden"] = {}
    for config, per_source in experiments["results"].items():
        experiments["alert_burden"][config] = {}
        for source, item in per_source.items():
            if source == "pooled":
                continue
            experiments["alert_burden"][config][source] = {}
            for prevalence in (0.001, 0.01, 0.05, 0.10):
                alerts = 10_000 * (prevalence * item["recall_full"] + (1 - prevalence) * item["fpr"])
                true_alerts = 10_000 * prevalence * item["recall_full"]
                experiments["alert_burden"][config][source][f"{prevalence:.3f}"] = {
                    "alerts_per_10k_screened": alerts,
                    "true_phish_alerts_per_10k": true_alerts,
                    "alert_precision": (true_alerts / alerts) if alerts else None,
                }
    experiments["alert_burden_note"] = (
        "Illustrative projections from development-holdout recall and FPR at the stated "
        "prevalence. They are not measured production performance."
    )
    EXPERIMENTS_OUT.write_text(json.dumps(experiments, indent=2, allow_nan=False) + "\n")

    shortcut = {
        "checkpoint": "PEEP-04R-E",
        "baseline_sha": data["baseline_sha"],
        "diagnostics": numeric_aucs(predictions),
        "direction_notes": {
            "html_text_length_only": "AUC uses negative text length, so values above 0.5 mean phishing pages are shorter.",
            "html_text_length": "Raw feature direction; values below 0.5 mean phishing pages are shorter.",
            "url_length": "Phish360 values above 0.5 and PhreshPhish values below 0.5 indicate an unstable URL-length shortcut across sources.",
        },
        "ablations": data["ablations"],
        "missing_html": data["missing_html"],
        "selected_false_positives_on_password_pages": {
            source: data["shortcut"][source]["g3_false_positives_on_password_pages"]
            for source in data["shortcut"]
        },
        "interpretation": [
            "HTML text length is strongly predictive on Phish360 development (AUC 0.864) and moderately predictive on PhreshPhish (0.757).",
            "Password-input presence separates Phish360 (AUC 0.717) but is uninformative on PhreshPhish (0.501), where legitimate password pages are common.",
            "Capping or rebuilding the HTML model on 500-4000 characters does not remove the PhreshPhish FPR problem; the measured FPR remains 6.1-7.6%.",
            "The failure is not explained by a single length shortcut: removing long-tail length leaves both precision and FPR outside the objectives.",
            "Missing-HTML URL-only fallback remains weak (n=28 development; precision 52.9%, recall 64.3%, FPR 57.1%) and is not improved enough to claim operational readiness.",
        ],
        "limitations": [
            "Ablations retrain the HTML modality on capped text but reuse the G3 fusion; they isolate length sensitivity, not all shortcut classes.",
            "The development holdouts are small (723 and 454 records), so per-source FPR confidence intervals are wide.",
            "Numeric shortcut AUCs are descriptive, not causal.",
        ],
    }
    SHORTCUT_OUT.write_text(json.dumps(shortcut, indent=2, allow_nan=False) + "\n")

    old = json.loads((ROOT / "docs/peep/manifests/peep04_model_freeze.json").read_text())
    freeze = {
        "checkpoint": "PEEP-04R-E",
        "selected_configuration": "G0_B4_unchanged",
        "selection_status": "RETAINED_NOT_PROMOTED",
        "new_model_promoted": False,
        "rationale": (
            "No development configuration met all operating objectives on both sources. Combined "
            "models shifted errors between sources and still failed PhreshPhish. The unchanged B4 "
            "detector is retained for continuity and fresh independent acceptance; it is not declared "
            "robust because its Phish360 development FPR is 26.6%."
        ),
        "artifacts": {
            "directory_outside_git": r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-research\internal-v2",
            "bundle_sha256": old["bundle_sha256"],
            "D1_sha256": old["models"]["D1"]["model_sha256"],
            "D2_sha256": old["models"]["D2"]["model_sha256"],
            "fusion_sha256": old["fusion_sha256"],
            "membership_sha256": old["membership_sha256"],
        },
        "feature_version": old["feature_version"],
        "thresholds": {
            "D1_calibrated": old["models"]["D1"]["threshold"],
            "D2_calibrated": old["models"]["D2"]["threshold"],
            "D4_bundle": old["models"]["D4"]["threshold"],
            "acceptance_operating_point": 0.575,
            "abstain_below": 0.20,
            "policy": "peep04-final-fusion-url-fallback-0575-v1",
        },
        "score_semantics": "sigmoid-calibrated research estimate; not a production probability",
        "training_membership": {
            "source": "PhreshPhish internal trainval",
            "eligible_rows": 5730,
            "partitions": "PEEP-04 internal training/validation/calibration (frozen)",
            "new_training_in_peep04r_e": False,
        },
        "calibration_membership": {
            "source": "PEEP-04 internal calibration partition (frozen)",
            "new_calibration_in_peep04r_e": False,
        },
        "missing_modality_behavior": {
            "html_missing": "URL-only D1 score passed through detection_refinement.refine at 0.575",
            "calibration_note": "0.575 is the fusion operating point, not a separately calibrated URL-only threshold; this is a known limitation.",
            "visual": "UNAVAILABLE",
        },
        "acceptance_protocol": {
            "cohort_manifest": "docs/peep/manifests/peep04r_e_acceptance_eligibility.json",
            "predictions_executed": 0,
            "execution_deferred_to_next_checkpoint": True,
            "leakage_exclusion_policy": "exact URL, exact HTML, near-duplicate text (simhash <= 3), registrable-domain overlap against training and exposed acceptance populations",
        },
        "visual_acceptance": "DEFERRED",
        "production_scoring_changed": False,
        "production_monitoring_changed": False,
        "shared_neon_access": False,
        "external_ai_inference": 0,
        "financial_expenditure_usd": 0,
        "dependencies": dependencies(),
        "limitations": [
            "B4 was trained on PhreshPhish only and fails the Phish360 development holdout (precision 61.7%, FPR 26.6%).",
            "The 0.575 operating point was informed by previously exposed comparator results; it requires fresh independent acceptance.",
            "The URL-only fallback reuses a fusion-calibrated threshold.",
            "Visual modalities remain unavailable.",
        ],
    }
    FREEZE_OUT.write_text(json.dumps(freeze, indent=2, allow_nan=False) + "\n")
    print("wrote", EXPERIMENTS_OUT)
    print("wrote", SHORTCUT_OUT)
    print("wrote", FREEZE_OUT)


if __name__ == "__main__":
    main()
