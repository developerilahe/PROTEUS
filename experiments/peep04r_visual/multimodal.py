"""Visual phishing classification and genuine three-modality fusion."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from experiments.peep04r_bc.metrics import confusion
from core.experimental.detection_inference import Detector
from core.experimental.detection_refinement import refine

NEW_MODELS = Path(os.environ.get("PROTEUS_PEEP04R_E_PHISH360_MODELS",
                                 r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\dev\models"))
NEW_SHA = "b33b6a62402c158e7ec234cee871707b75a52f0bd806bf0109037df63396a4fb"
OLD_MODELS = Path(os.environ.get("PROTEUS_PEEP04R_E_B4_DIR",
                                 r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-research\internal-v2"))
OLD_SHA = "70bf19647d87c6e887b4565df166d15d9c072eae052c05988ddd8ec1468839da"
KAGGLE = Path(os.environ.get("PROTEUS_PEEP04R_VISUAL_KAGGLE", r"C:\Users\hm\Downloads\archive\phish360-data"))

OCR_TERMS = ["login", "log in", "sign in", "signin", "password", "account", "verify",
             "secure", "security", "bank", "payment", "card", "billing", "update",
             "confirm", "unlock", "suspend", "wallet", "invoice"]
BRAND_TERMS = ["paypal", "chase", "facebook", "google", "amazon", "apple", "microsoft",
               "office", "orange", "wells fargo", "bank of america", "dhl", "adobe",
               "dropbox", "outlook", "yahoo", "netflix", "linkedin", "usaa", "xfinity"]


def domain_of(url: str) -> str:
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return ".".join(host.split(".")[-2:])


def ocr_features(text: str) -> list[float]:
    value = str(text or "").lower()
    length = len(value)
    tokens = re.findall(r"[a-z0-9]+", value)
    digits = sum(ch.isdigit() for ch in value)
    uppercase = sum(ch.isupper() for ch in str(text or ""))
    return [
        math.log1p(length),
        math.log1p(len(tokens)),
        digits / max(1, length),
        uppercase / max(1, length),
        *[value.count(term) for term in OCR_TERMS],
        *[int(term in value) for term in BRAND_TERMS],
        float(any(term in value for term in ("password", "sign in", "log in", "login"))),
        float(any(term in value for term in ("verify", "confirm", "unlock", "suspend"))),
        float(any(term in value for term in ("bank", "payment", "billing", "card"))),
    ]


def fit_platt(margins, labels):
    model = LogisticRegression(C=1.0, max_iter=2000, random_state=42)
    model.fit(np.asarray(margins).reshape(-1, 1), labels)
    return float(model.coef_[0][0]), float(model.intercept_[0])


def sigmoid(value):
    return 1.0 / (1.0 + np.exp(-np.clip(value, -700, 700)))


def threshold_for_fpr(scores, labels, target=0.045):
    scores = np.asarray(scores, dtype=float)
    labels = np.asarray(labels)
    negatives = labels == 0
    best = float(np.max(scores)) + 1e-9
    for threshold in np.unique(scores)[::-1]:
        fpr = ((scores >= threshold) & negatives).sum() / max(1, negatives.sum())
        if fpr <= target:
            best = float(threshold)
        else:
            break
    return best


def decide(score, threshold):
    return "ABSTAIN" if score is None else "PHISH" if score >= threshold else "ABSTAIN" if score >= min(0.2, threshold) else "BENIGN"


def metrics(rows, key, score_key, *, ci=True):
    labels = [row["label"] for row in rows]
    calls = [row[key] for row in rows]
    scores = [row[score_key] if row.get(score_key) is not None else float("nan") for row in rows]
    result = confusion(labels, calls)
    scored = [(y, s) for y, s in zip(labels, scores) if not math.isnan(s)]
    if len(scored) >= 2 and len({y for y, _ in scored}) == 2:
        result["roc_auc_scored"] = float(roc_auc_score([y for y, _ in scored], [s for _, s in scored]))
        result["pr_auc_scored"] = float(average_precision_score([y for y, _ in scored], [s for _, s in scored]))
        result["scored_n"] = len(scored)
    if ci:
        rng = np.random.default_rng(42)
        groups = defaultdict(list)
        for index, row in enumerate(rows):
            groups[row["domain"]].append(index)
        keys = list(groups)
        vals = {name: [] for name in ("precision", "recall_full", "fpr", "f1")}
        for _ in range(300):
            sampled = rng.choice(len(keys), len(keys), replace=True)
            indices = [i for key in sampled for i in groups[keys[key]]]
            item = confusion([labels[i] for i in indices], [calls[i] for i in indices])
            for name in vals:
                vals[name].append(item[name])
        result["group_ci"] = {name: [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))] for name, v in vals.items()}
    return result


def paired_delta(rows, key_a, key_b, *, iterations=400, seed=42):
    rng = np.random.default_rng(seed)
    groups = defaultdict(list)
    for index, row in enumerate(rows):
        groups[row["domain"]].append(index)
    keys = list(groups)
    out = {}
    for name in ("precision", "recall_full", "fpr", "f1"):
        values = []
        for _ in range(iterations):
            sampled = rng.choice(len(keys), len(keys), replace=True)
            indices = [i for key in sampled for i in groups[keys[key]]]
            labels = [rows[i]["label"] for i in indices]
            a = confusion(labels, [rows[i][key_a] for i in indices])[name]
            b = confusion(labels, [rows[i][key_b] for i in indices])[name]
            values.append(b - a)
        out[name] = [float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))]
    return out


def load_html() -> dict[str, str]:
    result = {}
    for filename in ("Phish360_phish.parquet", "Phish360_legit.parquet"):
        for row in pq.read_table(KAGGLE / filename, columns=["sample_id", "full_html"]).to_pylist():
            result[str(row["sample_id"])] = str(row["full_html"] or "")
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual\trainval_images.parquet")
    parser.add_argument("--work", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")
    parser.add_argument("--out", default=str(ROOT / "docs/peep/manifests/peep04r_full_multimodal_results.json"))
    args = parser.parse_args()
    work = Path(args.work)
    rows = pq.read_table(args.cache).to_pylist()
    for row in rows:
        row["domain"] = domain_of(row["url"])
    embeddings = {}
    for item in pq.read_table(work / "clip_embeddings.parquet").to_pylist():
        embeddings[(item["sample_id"], item["region"])] = item["embedding"]
    ocr = {item["sample_id"]: item["text"] for item in pq.read_table(work / "ocr_texts.parquet").to_pylist()}
    html = load_html()

    def feature(row, include_ocr=True):
        whole = embeddings.get((row["sample_id"], "whole"), [0.0] * 512)
        top = embeddings.get((row["sample_id"], "top"), [0.0] * 512)
        values = list(whole) + list(top)
        if include_ocr:
            values += ocr_features(ocr.get(row["sample_id"], ""))
        return values

    train_rows = [row for row in rows if row["partition"] == "training" and not row["corrupt"] and row["label"] in (0, 1)]
    calib_rows = [row for row in rows if row["partition"] == "calibration" and not row["corrupt"]]
    eval_rows = [row for row in rows if row["partition"] in ("validation", "holdout") and not row["corrupt"]]

    print("training visual", len(train_rows), flush=True)
    x_train = np.asarray([feature(row, True) for row in train_rows], dtype=np.float32)
    y_train = np.asarray([row["label"] for row in train_rows])
    model = LogisticRegression(C=0.5, max_iter=3000, class_weight="balanced", random_state=42)
    model.fit(x_train, y_train)

    cal_margin = model.decision_function(np.asarray([feature(row, True) for row in calib_rows], dtype=np.float32))
    coef, intercept = fit_platt(cal_margin, np.asarray([row["label"] for row in calib_rows]))
    cal_score = sigmoid(coef * cal_margin + intercept)
    threshold = threshold_for_fpr(cal_score, [row["label"] for row in calib_rows])

    def visual_score(row):
        margin = model.decision_function(np.asarray([feature(row, True)], dtype=np.float32))[0]
        return float(sigmoid(coef * margin + intercept))

    # Frozen URL/HTML detectors.
    new = Detector(NEW_MODELS, NEW_SHA)
    old = Detector(OLD_MODELS, OLD_SHA)
    for row in rows:
        content = html.get(row["kaggle_id"])
        if content is None:
            row["D1"] = row["D2"] = row["D4"] = row["B4"] = None
            row["M4_call"] = "ABSTAIN"
            row["M0_call"] = "ABSTAIN"
            continue
        result = new.detect(row["url"], content)
        scores = result.get("modality_scores", {})
        row["D1"] = scores.get("D1")
        row["D2"] = scores.get("D2")
        row["D4"] = result.get("model_score")
        row["M4_call"] = result["classification"]
        old_result = old.detect(row["url"], content)
        row["B4"] = old_result.get("model_score")
        row["M0_call"] = refine({"classification": old_result["classification"],
                                 "model_score": old_result.get("model_score"),
                                 "modality_scores": old_result.get("modality_scores", {})},
                                reachable=bool(content))["classification"]
    print("scored URL/HTML", sum(1 for row in eval_rows if row.get("D4") is not None), flush=True)

    for row in rows:
        row["visual_score"] = visual_score(row) if not row["corrupt"] else None

    # Modality thresholds on calibration.
    def threshold_modality(key):
        subset = [row for row in calib_rows if row.get(key) is not None]
        return threshold_for_fpr([row[key] for row in subset], [row["label"] for row in subset])

    t_d1, t_d2, t_visual = threshold_modality("D1"), threshold_modality("D2"), threshold_modality("visual_score")
    for row in rows:
        row["M1_call"] = decide(row.get("D1"), t_d1)
        row["M2_call"] = decide(row.get("D2"), t_d2)
        row["M3_call"] = decide(row.get("visual_score"), t_visual)

    # Fusion layers trained on calibration predictions only (out-of-fold relative to
    # the training partition and the frozen detectors).
    def fit_fusion(keys):
        subset = [row for row in calib_rows if all(row.get(key) is not None for key in keys)]
        x = np.asarray([[row[key] for key in keys] for row in subset], dtype=np.float32)
        y = np.asarray([row["label"] for row in subset])
        fusion = LogisticRegression(C=1.0, max_iter=2000, random_state=42)
        fusion.fit(x, y)
        margin = fusion.decision_function(x)
        coef, intercept = fit_platt(margin, y)
        score = sigmoid(coef * margin + intercept)
        threshold = threshold_for_fpr(score, y)
        return fusion, coef, intercept, threshold

    fusions = {}
    for name, keys in {"M5_url_visual": ("D1", "visual_score"),
                       "M6_html_visual": ("D2", "visual_score"),
                       "M7_full": ("D1", "D2", "visual_score")}.items():
        fusion, coef, intercept, tau = fit_fusion(keys)
        fusions[name] = (fusion, keys, coef, intercept, tau)
    (work / "fusion_models.json").write_text(json.dumps({
        name: {"keys": list(keys), "coef": [float(value) for value in details[0].coef_[0]],
               "intercept": float(details[0].intercept_[0]),
               "platt_coef": details[2], "platt_intercept": details[3],
               "threshold": details[4]}
        for name, details in fusions.items()
    }, indent=2) + "\n")

    for row in rows:
        for name, (fusion, keys, coef, intercept, tau) in fusions.items():
            if any(row.get(key) is None for key in keys):
                row[f"{name}_score"] = None
                row[f"{name}_call"] = "ABSTAIN"
            else:
                margin = fusion.decision_function(np.asarray([[row[key] for key in keys]], dtype=np.float32))[0]
                score = float(sigmoid(coef * margin + intercept))
                row[f"{name}_score"] = score
                row[f"{name}_call"] = decide(score, tau)

    # M8: two-of-three modality agreement, explicit abstention otherwise.
    for row in rows:
        calls = [row["M1_call"], row["M2_call"], row["M3_call"]]
        positives = sum(call == "PHISH" for call in calls)
        benign = sum(call == "BENIGN" for call in calls)
        row["M8_call"] = "PHISH" if positives >= 2 else "BENIGN" if benign >= 2 else "ABSTAIN"
        row["M8_score"] = row.get("M7_full_score")

    configs = {
        "M0_B4": ("M0_call", "B4"), "M1_URL": ("M1_call", "D1"),
        "M2_HTML": ("M2_call", "D2"), "M3_Visual": ("M3_call", "visual_score"),
        "M4_URL_HTML": ("M4_call", "D4"),
        "M5_URL_Visual": ("M5_url_visual_call", "M5_url_visual_score"),
        "M6_HTML_Visual": ("M6_html_visual_call", "M6_html_visual_score"),
        "M7_Full": ("M7_full_call", "M7_full_score"),
        "M8_Modality_Aware": ("M8_call", "M8_score"),
    }
    results = {}
    for name, (key, score) in configs.items():
        results[name] = {
            "all": metrics(eval_rows, key, score),
            "html_available": metrics([row for row in eval_rows if row.get("D4") is not None], key, score),
        }

    # Paired incremental comparisons on the common scored population.
    paired = {}
    for name, base_name, base_call, new_call, new_score in (
        ("M5_URL_Visual", "M1_URL", "M1_call", "M5_url_visual_call", "M5_url_visual_score"),
        ("M6_HTML_Visual", "M2_HTML", "M2_call", "M6_html_visual_call", "M6_html_visual_score"),
        ("M7_Full", "M4_URL_HTML", "M4_call", "M7_full_call", "M7_full_score"),
    ):
        common = [row for row in eval_rows
                  if row.get(base_call) is not None and row.get(new_score) is not None]
        paired[f"{name}_vs_{base_name}"] = paired_delta(common, base_call, new_call)

    # Shortcut audit.
    shortcut = {}
    for partition in ("training", "validation", "holdout"):
        subset = [row for row in rows if row["partition"] == partition and not row["corrupt"]]
        labels = np.asarray([row["label"] for row in subset])
        values = {}
        for name, getter in (
            ("image_width", lambda row: row["width"] or 0),
            ("image_height", lambda row: row["height"] or 0),
            ("image_bytes", lambda row: row["image_bytes"] or 0),
            ("ocr_length", lambda row: len(ocr.get(row["sample_id"], ""))),
            ("visual_score", lambda row: row["visual_score"] if row["visual_score"] is not None else 0),
        ):
            series = np.asarray([getter(row) for row in subset], dtype=float)
            if len(set(series.tolist())) > 1:
                values[name] = float(roc_auc_score(labels, series))
        shortcut[partition] = {"n": len(subset), "positive": int(labels.sum()), "auc": values}

    artifact = {
        "feature": "clip_whole_512 + clip_top_512 + ocr_contextual",
        "coef": [float(value) for value in model.coef_[0]],
        "intercept": float(model.intercept_[0]),
        "platt_coef": coef, "platt_intercept": intercept, "threshold": threshold,
        "fpr_target": 0.045,
        "clip_model_sha256": "583fd1110a514667812fee7d684952aaf82a99b959760c8d7dca7e0ab9839299",
        "training_membership_sha256": hashlib.sha256(
            json.dumps(sorted(row["sample_id"] for row in train_rows)).encode()
        ).hexdigest(),
    }
    (work / "visual_model.json").write_text(json.dumps(artifact, indent=2) + "\n")

    payload = {
        "checkpoint": "PEEP-04R-C-VISUAL",
        "population": {
            "train": len(train_rows), "calibration": len(calib_rows), "eval": len(eval_rows),
            "eval_positive": sum(1 for row in eval_rows if row["label"] == 1),
            "eval_negative": sum(1 for row in eval_rows if row["label"] == 0),
            "html_available_eval": sum(1 for row in eval_rows if row.get("D4") is not None),
        },
        "visual_model": {
            "features": "CLIP whole + CLIP top + OCR contextual features",
            "classifier": "L2 logistic regression, balanced",
            "calibration": "Platt on calibration partition",
            "threshold": threshold, "fpr_target": 0.045,
            "ocr_available": len(ocr), "clip_vectors": len(embeddings),
        },
        "thresholds": {"D1": t_d1, "D2": t_d2, "visual": t_visual,
                       **{name: details[4] for name, details in fusions.items()}},
        "results": results,
        "paired_incremental": paired,
        "shortcut_audit": shortcut,
        "limitations": [
            "Phish360 is the only visual dataset; cross-dataset visual generalization is not claimed.",
            "The evaluation population is development-exposed and shares the Phish360 source.",
            "Fusion layers use calibration predictions from frozen models; no in-sample fusion was used.",
            "M8 abstention is rule-based, not a trained meta-classifier.",
        ],
    }
    Path(args.out).write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    scores_rows = [{key: row.get(key) for key in (
        "sample_id", "kaggle_id", "label", "brand", "partition", "domain",
        "D1", "D2", "D4", "B4", "visual_score",
        "M1_call", "M2_call", "M3_call", "M4_call", "M0_call",
        "M5_url_visual_score", "M5_url_visual_call", "M6_html_visual_score",
        "M6_html_visual_call", "M7_full_score", "M7_full_call", "M8_call")} for row in rows]
    pq.write_table(pa.Table.from_pylist(scores_rows), work / "multimodal_scores.parquet", compression="zstd")
    print(json.dumps({name: {k: results[name]["all"][k] for k in ("precision", "recall_full", "fpr", "f1", "coverage")}
                      for name in results}, indent=2), flush=True)


if __name__ == "__main__":
    main()
