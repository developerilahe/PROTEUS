"""PEEP-04R-F bounded combined-source URL/HTML generalization (G7-G12)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments.detection.partitions import fingerprint
from experiments.peep04r_bc.metrics import confusion
from experiments.peep04r_bc.partitioning import assign_partitions, build_groups

WORK = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work")
P360 = WORK / "features.parquet"
PHRESH = WORK / "phresh_dev_features.parquet"
TARGET_FPR = 0.045
SOURCES = ("phish360_dev", "phreshphish_dev")

NUMERIC_KEYS = [
    "html_password_inputs", "html_forms", "html_inputs", "html_iframes",
    "html_hidden_inputs", "html_cross_origin_forms", "html_sensitive_inputs",
    "html_static_redirects", "html_term_login", "html_term_password",
    "html_term_verify", "html_term_urgent", "url_term_login", "url_term_verify",
    "url_term_password", "url_digit_fraction", "url_host_entropy",
    "brand_mentioned", "brand_mentioned_count", "official_domain_match",
    "url_host_depth", "url_hyphens", "url_percent_encoding",
    "html_text_length", "url_length", "url_path_length", "url_query_length",
]


def domain(url):
    from urllib.parse import urlsplit
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return ".".join(host.split(".")[-2:])


def row_from(item, source):
    url = str(item["url"])
    return {
        "source": source,
        "sample_id": hashlib.sha256(url.lower().encode("utf-8")).hexdigest(),
        "url": url, "domain": domain(url), "label": int(item["label"]),
        "brand": str(item.get("brand") or "unknown"),
        "text": str(item.get("text") or ""), "numeric": json.loads(item["numeric"]),
        "simhash": fingerprint(str(item.get("text") or "")),
    }


def normalized_numeric(numeric, config):
    values = []
    n = float(numeric.get("html_text_length") or 0)
    forms = max(1.0, float(numeric.get("html_forms") or 0))
    inputs = max(1.0, float(numeric.get("html_inputs") or 0))
    for key in NUMERIC_KEYS:
        if config == "G10" and key in ("html_text_length", "url_length", "url_path_length", "url_query_length"):
            continue
        value = float(numeric.get(key) or 0)
        if key in ("html_password_inputs", "html_cross_origin_forms", "html_hidden_inputs",
                   "html_sensitive_inputs"):
            value = value / forms
        elif key in ("html_iframes", "html_inputs"):
            value = value / inputs
        elif key in ("brand_mentioned_count", "html_term_login", "html_term_password",
                     "html_term_verify", "html_term_urgent"):
            value = value / max(1.0, n)
        values.append(value)
    if config == "G8":
        values += [
            float(numeric.get("html_password_inputs") or 0) * float(numeric.get("brand_mentioned") or 0) / forms,
            float(numeric.get("html_cross_origin_forms") or 0) / forms,
            float(numeric.get("html_sensitive_inputs") or 0) * float(numeric.get("html_term_verify") or 0) / forms,
        ]
    return values


def fit_text(kind, texts, labels, weights=None, binary=False, max_features=30000):
    vec = TfidfVectorizer(analyzer="char" if kind == "url" else "word",
                          ngram_range=(3, 5) if kind == "url" else (1, 2),
                          max_features=max_features, min_df=2,
                          sublinear_tf=not binary, binary=binary, dtype=np.float64)
    x = vec.fit_transform(texts)
    model = LogisticRegression(C=2.0, max_iter=2000, random_state=42, class_weight="balanced")
    model.fit(x, labels, sample_weight=weights)
    return vec, model


def calibrate(margins, labels):
    model = LogisticRegression(C=1.0, random_state=42).fit(np.asarray(margins).reshape(-1, 1), labels)
    return float(model.coef_[0][0]), float(model.intercept_[0])


def score(coef, margins):
    coef_value, intercept = coef
    return 1.0 / (1.0 + np.exp(-np.clip(coef_value * np.asarray(margins) + intercept, -700, 700)))


def threshold_for_fpr(scores, labels, target=TARGET_FPR):
    negatives = np.asarray(labels) == 0
    scores = np.asarray(scores)
    best = float(np.max(scores)) + 1e-9
    for value in np.unique(scores)[::-1]:
        if ((scores >= value) & negatives).sum() / max(1, negatives.sum()) <= target:
            best = float(value)
        else:
            break
    return best


def metrics(rows, key, score_key):
    labels = [r["label"] for r in rows]
    calls = [r[key] for r in rows]
    return confusion(labels, calls, [r.get(score_key) for r in rows])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "docs/peep/manifests/peep04r_f_generalization_results.json"))
    args = parser.parse_args()
    started = time.perf_counter()
    rows = [row_from(item, "phish360_dev") for item in pq.read_table(P360).to_pylist()]
    rows += [row_from(item, "phreshphish_dev") for item in pq.read_table(PHRESH).to_pylist()]
    urls = {r["sample_id"] for r in rows if r["source"] == "phish360_dev"}
    domains = {r["domain"] for r in rows if r["source"] == "phish360_dev"}
    for row in rows:
        row["cross_url"] = row["sample_id"] in urls and row["source"] == "phreshphish_dev"
        row["cross_domain"] = row["domain"] in domains and row["source"] == "phreshphish_dev"
    rows = [r for r in rows if not (r["cross_url"] or r["cross_domain"])]
    splits, partitions = {}, {}
    for source in SOURCES:
        subset = [r for r in rows if r["source"] == source]
        groups = build_groups(subset)
        parts = assign_partitions(groups, [r["label"] for r in subset])
        for row, part in zip(subset, parts, strict=True):
            row["partition"] = part
        splits[source] = {name: [r for r, p in zip(subset, parts, strict=True) if p == name]
                          for name in ("training", "validation", "calibration", "holdout")}
        partitions[source] = {name: len(value) for name, value in splits[source].items()}
    train = [r for source in SOURCES for r in splits[source]["training"]]
    calib = [r for source in SOURCES for r in splits[source]["calibration"]]
    eval_rows = [r for source in SOURCES for r in splits[source]["validation"] + splits[source]["holdout"]]
    y_train = np.asarray([r["label"] for r in train])
    groups = np.asarray([r["domain"] for r in train])
    counts = {source: sum(1 for r in train if r["source"] == source) for source in SOURCES}
    weights = np.asarray([1.0 / counts[r["source"]] for r in train])
    weights /= weights.mean()
    print("train", len(train), counts, "eval", len(eval_rows), flush=True)

    configs = ("G7", "G8", "G9", "G10", "G11", "G12")
    results, summary, thresholds = {}, {}, {}
    for config in configs:
        d1v, d1m = fit_text("url", [r["url"] for r in train], y_train, weights)
        d2v, d2m = fit_text("html", [r["text"] for r in train], y_train, weights)
        def margins(vec, model, rows_):
            return model.decision_function(vec.transform([r["url"] if vec == d1v else r["text"][:4000]
                                                          for r in rows_]))
        oof = np.zeros((len(train), 2))
        splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42)
        for fit_idx, hold_idx in splitter.split(np.zeros(len(train)), y_train, groups):
            fit_rows = [train[i] for i in fit_idx]
            fold_w = weights[fit_idx]
            v1, m1 = fit_text("url", [r["url"] for r in fit_rows], y_train[fit_idx], fold_w)
            v2, m2 = fit_text("html", [r["text"][:4000] for r in fit_rows], y_train[fit_idx], fold_w)
            oof[hold_idx, 0] = m1.decision_function(v1.transform([r["url"] for r in fit_rows][:0] or [r["url"] for r in [train[i] for i in hold_idx]]))
            oof[hold_idx, 1] = m2.decision_function(v2.transform([r["text"][:4000] for r in [train[i] for i in hold_idx]]))
        scale = 0.5 if config == "G11" else 1.0
        num_train = np.asarray([normalized_numeric(r["numeric"], config) for r in train], dtype=np.float32) * scale
        num_eval = np.asarray([normalized_numeric(r["numeric"], config) for r in calib + eval_rows], dtype=np.float32) * scale
        fusion_x = np.column_stack([oof, num_train])
        fusion = LogisticRegression(C=1.0, max_iter=2000, random_state=42).fit(fusion_x, y_train, sample_weight=weights)
        cal_scores = {}
        for source in SOURCES:
            idx = [i for i, row in enumerate(calib) if row["source"] == source]
            d1 = d1m.decision_function(d1v.transform([calib[i]["url"] for i in idx]))
            d2 = d2m.decision_function(d2v.transform([calib[i]["text"][:4000] for i in idx]))
            m = fusion.decision_function(np.column_stack([d1, d2, num_eval[idx]]))
            coef = calibrate(m, [calib[i]["label"] for i in idx])
            cal_scores[source] = (score(coef, m), coef, idx)
        worst_threshold = max(threshold_for_fpr(cal_scores[s][0], [calib[i]["label"] for i in cal_scores[s][2]])
                              for s in SOURCES)
        thresholds[config] = worst_threshold
        cal_coefs = {s: cal_scores[s][1] for s in SOURCES}
        num_by_id = {row["sample_id"]: num_eval[i] for i, row in enumerate(calib + eval_rows)}
        for row in eval_rows:
            d1 = d1m.decision_function(d1v.transform([row["url"]]))[0]
            d2 = d2m.decision_function(d2v.transform([row["text"][:4000]]))[0]
            vector = np.asarray([[d1, d2, *num_by_id[row["sample_id"]]]], dtype=np.float32)
            margin = fusion.decision_function(vector)[0]
            value = float(score(cal_coefs[row["source"]], [margin])[0])
            row[f"{config}_score"] = value
            low = min(0.2, worst_threshold) if config != "G12" else 0.35
            row[f"{config}_call"] = "PHISH" if value >= worst_threshold else "ABSTAIN" if value >= low else "BENIGN"
        results[config] = {source: metrics([r for r in eval_rows if r["source"] == source],
                                           f"{config}_call", f"{config}_score") for source in SOURCES}
        summary[config] = {
            "worst_precision": min(results[config][s]["precision"] for s in SOURCES),
            "worst_recall": min(results[config][s]["recall_full"] for s in SOURCES),
            "worst_fpr": max(results[config][s]["fpr"] for s in SOURCES),
            "min_coverage": min(results[config][s]["coverage"] for s in SOURCES),
        }
        print(config, summary[config], flush=True)

    objective = {"precision": 0.90, "recall_full": 0.70, "fpr": 0.05}
    eligible = [name for name, item in summary.items() if item["worst_precision"] >= 0.90
                and item["worst_recall"] >= 0.70 and item["worst_fpr"] <= 0.05]
    selected = max(eligible, key=lambda n: (summary[n]["worst_recall"], summary[n]["worst_f1"] if "worst_f1" in summary[n] else 0)) if eligible else None
    payload = {
        "checkpoint": "PEEP-04R-F", "baseline_sha": "2e8379b5237e92680608a36cf04a4d80d6e01eb8",
        "partitions": partitions, "objective": objective,
        "configurations": {name: {"features": "TF-IDF URL+HTML + normalized numeric/contextual features",
                                  "source_balanced": True, "group_aware_oof": True,
                                  "per_source_calibration": True, "threshold": thresholds[name]}
                           for name in configs},
        "results": results, "summary": summary, "eligible": eligible, "selected": selected,
        "resources": {"seconds": time.perf_counter() - started},
    }
    Path(args.out).write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    print(json.dumps({"eligible": eligible, "selected": selected}, indent=2), flush=True)


if __name__ == "__main__":
    main()
