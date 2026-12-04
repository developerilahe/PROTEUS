"""PEEP-04R-F modality-policy comparisons and incremental-value attribution."""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
import pyarrow.parquet as pq

from experiments.peep04r_bc.metrics import confusion

WORK = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")


def threshold_for_target(scores, labels, *, recall=None, fpr=None):
    pairs = [(float(value), int(label)) for value, label in zip(scores, labels) if value is not None]
    if not pairs:
        return 1.0
    scores = np.asarray([value for value, _ in pairs], dtype=float)
    labels = np.asarray([label for _, label in pairs])
    positives, negatives = labels == 1, labels == 0
    best = float(np.max(scores)) + 1e-9
    for value in sorted(set(scores.tolist()), reverse=True):
        predicted = scores >= value
        if recall is not None and predicted[positives].sum() / max(1, positives.sum()) >= recall:
            best = float(value)
        elif fpr is not None and predicted[negatives].sum() / max(1, negatives.sum()) <= fpr:
            best = float(value)
        else:
            break
    return best


def threshold_for_coverage(scores, target):
    scores = np.asarray(scores, dtype=float)
    return float(np.quantile(scores, 1.0 - target))


def decide(score, threshold, low=0.2):
    if score is None:
        return "ABSTAIN"
    return "PHISH" if score >= threshold else "ABSTAIN" if score >= low else "BENIGN"


def metrics(rows, key):
    scores = [r.get("D4") if key == "D4_call" else r.get(f"{key[:-4]}_score") for r in rows]
    if any(value is None for value in scores):
        scores = None
    return confusion([r["label"] for r in rows], [r[key] for r in rows], scores)


def bootstrap_ci(rows, key_a, key_b, *, iterations=400, seed=42):
    rng = np.random.default_rng(seed)
    groups = defaultdict(list)
    for index, row in enumerate(rows):
        groups[row["domain"]].append(index)
    keys = list(groups)
    out = {}
    for name in ("precision", "recall_full", "fpr", "f1"):
        values = []
        for _ in range(iterations):
            picked = rng.choice(len(keys), len(keys), replace=True)
            indices = [i for key in picked for i in groups[keys[key]]]
            labels = [rows[i]["label"] for i in indices]
            a = confusion(labels, [rows[i][key_a] for i in indices])[name]
            b = confusion(labels, [rows[i][key_b] for i in indices])[name]
            values.append(b - a)
        out[name] = [float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))]
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores", default=str(WORK / "multimodal_scores.parquet"))
    parser.add_argument("--out", default="docs/peep/manifests/peep04r_f_modality_policy_results.json")
    args = parser.parse_args()
    rows = pq.read_table(args.scores).to_pylist()
    calib = [r for r in rows if r["partition"] == "calibration"]
    evaluation = [r for r in rows if r["partition"] in ("validation", "holdout")]
    print("calibration", len(calib), "eval", len(evaluation), flush=True)

    results = {}
    for name, call in (("M4", "M4_call"), ("M5", "M5_url_visual_call"),
                       ("M7", "M7_full_call"), ("M8", "M8_call")):
        results[name] = {"eval": metrics(evaluation, call), "calibration": metrics(calib, call)}

    # FP1: equally conservative URL+HTML-only at M8's calibration FPR.
    target_fpr = results["M8"]["calibration"]["fpr"]
    tau_m4 = threshold_for_target([r["D4"] for r in calib], [r["label"] for r in calib], fpr=max(target_fpr, 0.001))
    for row in calib + evaluation:
        row["FP1_call"] = decide(row["D4"], tau_m4)
    results["FP1_conservative_url_html"] = {"eval": metrics(evaluation, "FP1_call"),
                                             "calibration": metrics(calib, "FP1_call"),
                                             "threshold": tau_m4, "target_fpr": target_fpr}

    # FP2: M5 abstention band matched to M8 calibration coverage.
    target_coverage = results["M8"]["calibration"]["coverage"]
    low_m5 = 0.2
    eligible_scores = sorted(r["M5_url_visual_score"] for r in calib
                             if r.get("M5_url_visual_score") is not None and r["M5_url_visual_score"] >= low_m5)
    tau_m5 = float(np.quantile(eligible_scores, max(0.0, min(1.0, 1.0 - target_coverage)))) if eligible_scores else 1.0
    for row in calib + evaluation:
        score = row["M5_url_visual_score"]
        row["FP2_call"] = (decide(score, tau_m5, low_m5) if score is not None else "ABSTAIN")
    results["FP2_m5_equal_coverage"] = {"eval": metrics(evaluation, "FP2_call"),
                                        "calibration": metrics(calib, "FP2_call"),
                                        "threshold": tau_m5, "low": low_m5,
                                        "target_coverage": target_coverage}

    # FP3: M7 threshold matched to M8 calibration FPR.
    tau_m7 = threshold_for_target([r["M7_full_score"] for r in calib], [r["label"] for r in calib],
                                  fpr=max(target_fpr, 0.001))
    for row in calib + evaluation:
        row["FP3_call"] = decide(row["M7_full_score"], tau_m7)
    results["FP3_m7_equal_fpr"] = {"eval": metrics(evaluation, "FP3_call"),
                                   "calibration": metrics(calib, "FP3_call"),
                                   "threshold": tau_m7}

    # FP4: attribution: M8 with visual call forced BENIGN or ABSTAIN.
    for row in calib + evaluation:
        calls = [row["M1_call"], row["M2_call"], row["M3_call"]]
        positives = sum(call == "PHISH" for call in calls)
        benign = sum(call == "BENIGN" for call in calls)
        row["FP4_visual_benign_call"] = "PHISH" if positives >= 2 else "BENIGN" if benign >= 2 else "ABSTAIN"
        row["FP4_visual_abstain_call"] = "PHISH" if positives >= 2 else "BENIGN" if benign >= 2 else "ABSTAIN"
        row["FP4_visual_benign_call"] = "PHISH" if sum(c == "PHISH" for c in (row["M1_call"], row["M2_call"], "BENIGN")) >= 2 else "ABSTAIN"
        row["FP4_visual_abstain_call"] = "PHISH" if sum(c == "PHISH" for c in (row["M1_call"], row["M2_call"], "ABSTAIN")) >= 2 else "ABSTAIN"
    results["FP4_visual_benign"] = {"eval": metrics(evaluation, "FP4_visual_benign_call")}
    results["FP4_visual_abstain"] = {"eval": metrics(evaluation, "FP4_visual_abstain_call")}

    # Fixed-recall / fixed-FPR operating points using calibration only.
    fixed = {}
    for name, score_key in (("M4", "D4"), ("M5", "M5_url_visual_score"),
                            ("M7", "M7_full_score"), ("M8", "M7_full_score")):
        values = [r.get(score_key) for r in calib]
        labels = [r["label"] for r in calib]
        tau_recall = threshold_for_target(values, labels, recall=0.90)
        tau_fpr = threshold_for_target(values, labels, fpr=0.03)
        fixed[name] = {}
        for mode, tau in (("recall_90", tau_recall), ("fpr_3", tau_fpr)):
            key = f"{name}_{mode}_call"
            for row in calib + evaluation:
                row[key] = decide(row.get(score_key), tau) if row.get(score_key) is not None else "ABSTAIN"
            fixed[name][mode] = {"threshold": tau, "eval": metrics(evaluation, key)}

    # Risk vs coverage curves on calibration-selected quantiles.
    curves = {}
    for name, score_key in (("M4", "D4"), ("M5", "M5_url_visual_score"),
                            ("M7", "M7_full_score"), ("M8", "M7_full_score")):
        entries = []
        for quantile in (0.0, 0.05, 0.10, 0.20, 0.35, 0.50):
            tau = float(np.quantile([r.get(score_key) for r in calib if r.get(score_key) is not None],
                                    1.0 - quantile))
            key = f"{name}_curve_{int(quantile*100)}"
            for row in calib + evaluation:
                row[key] = decide(row.get(score_key), tau) if row.get(score_key) is not None else "ABSTAIN"
            item = metrics(evaluation, key)
            entries.append({"excluded_fraction": quantile, "threshold": tau,
                            "precision": item["precision"], "recall": item["recall_full"],
                            "fpr": item["fpr"], "coverage": item["coverage"]})
        curves[name] = entries

    # Paired comparisons at equivalent coverage and baseline.
    paired = {
        "M5_vs_M4": bootstrap_ci(evaluation, "M4_call", "M5_url_visual_call"),
        "M7_vs_M4": bootstrap_ci(evaluation, "M4_call", "M7_full_call"),
        "M8_vs_M4": bootstrap_ci(evaluation, "M4_call", "M8_call"),
        "FP1_vs_M8": bootstrap_ci(evaluation, "M8_call", "FP1_call"),
        "FP2_vs_M8": bootstrap_ci(evaluation, "M8_call", "FP2_call"),
        "FP3_vs_M8": bootstrap_ci(evaluation, "M8_call", "FP3_call"),
    }

    # Controlled HTML removal.
    removal = []
    for row in evaluation:
        item = dict(row)
        item["M1_call"] = row["M1_call"]
        item["M3_call"] = row["M3_call"]
        item["M5_removed_call"] = row["M1_call"] if row.get("D1") is not None else "ABSTAIN"
        votes = [row["M1_call"], "ABSTAIN", row["M3_call"]]
        item["M8_removed_call"] = "PHISH" if sum(v == "PHISH" for v in votes) >= 2 else "ABSTAIN"
        removal.append(item)
    removed_results = {
        "natural_missing_html": {"n": sum(1 for r in evaluation if r.get("D4") is None)},
        "url_only": metrics(removal, "M1_call"),
        "visual_only": metrics(removal, "M3_call"),
        "url_visual_fallback": metrics(removal, "M5_removed_call"),
        "modality_aware_fallback": metrics(removal, "M8_removed_call"),
        "note": "controlled removal is not evidence about naturally unreachable websites",
    }

    # FP categories on M8.
    ocr = {item["sample_id"]: item["text"] for item in
           pq.read_table(WORK / "ocr_texts.parquet", columns=["sample_id", "text"]).to_pylist()}
    categories = defaultdict(int)
    for row in evaluation:
        if row["label"] == 0 and row["M8_call"] == "PHISH":
            text = ocr.get(row["sample_id"], "").lower()
            if any(term in text for term in ("password", "sign in", "log in", "login")):
                categories["legit_authentication_page"] += 1
            elif row["brand"] not in ("unknown", ""):
                categories["legit_known_brand"] += 1
            else:
                categories["legit_other"] += 1

    payload = {
        "checkpoint": "PEEP-04R-F",
        "population": {"calibration": len(calib), "evaluation": len(evaluation),
                       "eval_positive": sum(1 for r in evaluation if r["label"] == 1),
                       "eval_negative": sum(1 for r in evaluation if r["label"] == 0)},
        "results": results, "fixed_operating_points": fixed, "risk_coverage": curves,
        "paired_confidence_intervals": paired, "controlled_html_removal": removed_results,
        "false_positive_categories_M8": dict(categories),
        "attribution": {
            "M8_vs_equally_conservative_url_html": results["FP1_conservative_url_html"]["eval"]["f1"] - results["M8"]["eval"]["f1"],
            "visual_forced_benign_f1": results["FP4_visual_benign"]["eval"]["f1"],
            "visual_forced_abstain_f1": results["FP4_visual_abstain"]["eval"]["f1"],
            "interpretation": "Compare M8 with FP1 and FP4 to separate abstention, thresholds and visual routing.",
        },
        "limitations": ["Phish360-only development population", "M8 score is a research estimate, not production probability"],
    }
    Path(args.out).write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    print(json.dumps({name: {k: round(results[name]["eval"][k], 4) for k in
                             ("precision", "recall_full", "fpr", "f1", "coverage")}
                      for name in results if "eval" in results[name]}, indent=2), flush=True)


if __name__ == "__main__":
    main()
