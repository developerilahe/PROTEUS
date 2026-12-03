"""Bounded, offline internal experiments. This runner cannot select a final shard."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import time

for name in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[name] = "1"

import numpy as np
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score, brier_score_loss
from sklearn.model_selection import StratifiedGroupKFold
from threadpoolctl import threadpool_limits

from core.experimental.detection_features import extract, VERSION
from core.experimental.detection_model import export_linear, LinearTextModel
from experiments.detection.partitions import partition
from scripts.eval.peep03_evaluate import confusion

ROOT = Path(__file__).resolve().parents[2]
TRAIN_HASH = "260cb9c93299f6b244d48321fe115523159770f4e73446b382473628c6e81d74"


def write(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def measure(y, scores, threshold=0.0, lower=None):
    records = [{"label": "phish" if label else "benign",
                "decision": "PHISH" if score >= threshold else
                "ABSTAIN" if lower is not None and score >= lower else "BENIGN"}
               for label, score in zip(y, scores, strict=True)]
    result = confusion(records, "decision")
    # Avoid quadratic rank computation for experiment-sized arrays.
    if len(set(y)) == 2:
        result["roc_auc"] = float(roc_auc_score(y, scores))
        result["pr_auc"] = float(average_precision_score(y, scores))
    result["score_coverage"] = 1.0
    return result


def vectorizer(kind):
    return TfidfVectorizer(
        analyzer="char" if kind == "url" else "word",
        ngram_range=(3, 5) if kind == "url" else (1, 2),
        max_features=40_000 if kind == "url" else 30_000,
        min_df=2, sublinear_tf=True, dtype=np.float64)


def fit_linear(kind, texts, labels, algorithm):
    vec = vectorizer(kind)
    x = vec.fit_transform(texts)
    model = (LogisticRegression(C=2.0, max_iter=400, random_state=42)
             if algorithm == "logistic" else LinearSVC(C=1.0, random_state=42, max_iter=3000))
    model.fit(x, labels)
    return vec, model


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.is_relative_to(ROOT):
        raise ValueError("raw membership and models must be outside repository")
    output.mkdir(parents=True, exist_ok=True)
    source = args.data_root / "die16b2-phreshphish-train-001.parquet"
    digest = hashlib.file_digest(source.open("rb"), "sha256").hexdigest()
    if digest != TRAIN_HASH:
        raise ValueError("training shard checksum mismatch")
    start, cpu_start = time.perf_counter(), time.process_time()
    # No target, language, timestamp or publisher/path metadata is read as input.
    table = pq.read_table(source, columns=["url", "html", "label"])
    rows, excluded = [], Counter()
    for item in table.to_pylist():
        if item["label"] not in ("phish", "benign"):
            excluded["invalid_label"] += 1
            continue
        try:
            evidence = extract(item["url"], item["html"])
        except ValueError:
            excluded["invalid_url_or_html_type"] += 1
            continue
        evidence["label"] = int(item["label"] == "phish")
        rows.append(evidence)
    membership = partition(rows)
    write(output / "membership.json", membership)
    y = np.array([r["label"] for r in rows])
    groups = np.array([m["group"] for m in membership])
    splits = {name: np.array([i for i, m in enumerate(membership) if m["partition"] == name])
              for name in ("training", "validation", "calibration")}
    for indices in splits.values():
        if len(set(y[indices])) != 2:
            raise ValueError("partition missing a class; do not re-seed to improve results")
    paired = np.array([r["html_status"] == "AVAILABLE" and bool(r["text"]) for r in rows])
    result = {
        "version": "peep04-internal-v2", "feature_version": VERSION, "source_sha256": digest,
        "source_rows": len(table), "eligible_rows": len(rows), "exclusions": dict(excluded),
        "html_states": dict(Counter(r["html_status"] for r in rows)),
        "partitions": {name: {"n": len(ids), "positive": int(y[ids].sum()),
                            "negative": int(len(ids) - y[ids].sum()),
                            "groups": len(set(groups[ids]))}
                       for name, ids in splits.items()},
        "grouping": "connected conservative last-two-label domain + exact text + 64-bit simhash distance<=3",
        "limitations": [
            "Internal validation used for model selection; not untouched acceptance.",
            "Calibration used for sigmoid fitting and threshold selection; its results are optimistic.",
            "Temporal and externally annotated campaign grouping unavailable.",
            "Simhash is a bounded heuristic, not proof of absence of all near-duplicate leakage.",
            "No screenshots; D3/D5/D6/D7 unavailable on this population.",
        ],
        "candidates": {}, "selected": {}, "classification": {}, "resources": {},
        "final_test_access": False, "final_test_predictions": 0,
    }
    fitted = {}
    with threadpool_limits(limits=1):
        for modality, kind, text_key, structured_key in (
            ("D1", "url", "url", "url_features"),
            ("D2", "html", "text", "html_features"),
        ):
            eligible = np.ones(len(rows), dtype=bool) if modality == "D1" else paired
            ids = {name: values[eligible[values]] for name, values in splits.items()}
            texts = [r[text_key] for r in rows]
            candidates = []
            for algorithm in ("logistic", "svm"):
                before = time.perf_counter()
                vec, model = fit_linear(kind, [texts[i] for i in ids["training"]], y[ids["training"]], algorithm)
                score = model.decision_function(vec.transform([texts[i] for i in ids["validation"]]))
                metrics = measure(y[ids["validation"]], score)
                name = f"{modality}_{algorithm}"
                result["candidates"][name] = {
                    "validation": metrics, "wall_seconds": time.perf_counter() - before,
                    "selection_eligible": True, "score_semantics": "uncalibrated linear margin",
                }
                candidates.append((metrics["f1"] or 0.0, name, algorithm, vec, model))
            # A genuinely distinct structured-only comparator.
            dv = DictVectorizer(sparse=False)
            train_x = dv.fit_transform([rows[i][structured_key] for i in ids["training"]])
            boost = HistGradientBoostingClassifier(max_iter=100, max_leaf_nodes=15, random_state=42)
            boost.fit(train_x, y[ids["training"]])
            scores = boost.predict_proba(dv.transform([rows[i][structured_key] for i in ids["validation"]]))[:, 1]
            result["candidates"][f"{modality}_structured_boosting"] = {
                "validation": measure(y[ids["validation"]], scores, 0.5),
                "selection_eligible": False,
                "reason": "Comparator only; compact safe linear deployment family predeclared",
                "score_semantics": "uncalibrated classifier response",
            }
            _, name, algorithm, vec, model = max(candidates, key=lambda v: (v[0], v[1]))
            payload = export_linear(vec, model)
            safe = LinearTextModel(payload)
            # Check export against the training library before accepting artifacts.
            check_texts = [texts[i] for i in ids["validation"][:25]]
            expected = model.decision_function(vec.transform(check_texts))
            actual = [safe.margin(text) for text in check_texts]
            if not np.allclose(expected, actual, atol=1e-9, rtol=1e-9):
                raise ValueError("safe model export changes predictions")
            model_path = output / f"{modality}.json"
            write(model_path, payload)
            fitted[modality] = (kind, algorithm, texts, ids, vec, model)
            result["selected"][modality] = {
                "candidate": name, "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
                "model_bytes": model_path.stat().st_size, "export_max_error": float(np.max(np.abs(expected-actual))),
            }
        # OOF margins prevent the fusion learner from seeing in-sample base predictions.
        train_ids = splits["training"]
        oof = np.full((len(rows), 2), np.nan)
        splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42)
        folds = []
        for fold, (local_train, local_hold) in enumerate(splitter.split(train_ids, y[train_ids], groups[train_ids])):
            training, hold = train_ids[local_train], train_ids[local_hold]
            assert not set(groups[training]) & set(groups[hold])
            folds.append({"fold": fold, "training": len(training), "held_out": len(hold), "group_overlap": 0})
            for column, modality in enumerate(("D1", "D2")):
                kind, algorithm, texts, _, _, _ = fitted[modality]
                fit_ids = training if modality == "D1" else training[paired[training]]
                vec, model = fit_linear(kind, [texts[i] for i in fit_ids], y[fit_ids], algorithm)
                oof[hold, column] = model.decision_function(vec.transform([texts[i] for i in hold]))
        fusion_ids = train_ids[paired[train_ids]]
        fusion = LogisticRegression(C=1.0, random_state=42).fit(oof[fusion_ids], y[fusion_ids])
        result["fusion_folds"] = folds
        write(output / "fusion.json", {"version": "peep04-oof-fusion-v1",
                                      "coef": fusion.coef_[0].tolist(), "intercept": float(fusion.intercept_[0])})
        margins = {}
        for modality, (_, _, texts, _, vec, model) in fitted.items():
            margins[modality] = model.decision_function(vec.transform(texts))
        margins["D4"] = fusion.decision_function(np.column_stack([margins["D1"], margins["D2"]]))
        for modality in ("D1", "D2", "D4"):
            eligible = np.ones(len(rows), dtype=bool) if modality == "D1" else paired
            cal = splits["calibration"]
            cal = cal[eligible[cal]]
            calibrator = LogisticRegression(C=1.0, random_state=42).fit(margins[modality][cal, None], y[cal])
            scores = calibrator.predict_proba(margins[modality][:, None])[:, 1]
            thresholds = []
            for threshold in sorted(set(scores[cal])):
                predictions = scores[cal] >= threshold
                true = int(y[cal][predictions].sum())
                predicted = int(predictions.sum())
                if predicted >= 10 and true / predicted >= 0.9:
                    thresholds.append((true / int(y[cal].sum()), float(threshold)))
            threshold = max(thresholds, default=(0.0, 1.0), key=lambda pair: (pair[0], pair[1]))[1]
            result["selected"].setdefault(modality, {}).update(
                threshold=threshold, calibration_coef=float(calibrator.coef_[0, 0]),
                calibration_intercept=float(calibrator.intercept_[0]))
            result["classification"][modality] = {}
            for name, indices in splits.items():
                # Controlled comparisons always use the same paired URL+HTML population.
                ids = indices[paired[indices]]
                stats = measure(y[ids], scores[ids], threshold)
                stats["brier_score"] = float(brier_score_loss(y[ids], scores[ids]))
                result["classification"][modality][name] = stats
            if modality == "D4":
                result["classification"]["D8"] = {
                    name: measure(y[indices[paired[indices]]], scores[indices[paired[indices]]],
                                  threshold, lower=min(0.2, threshold))
                    for name, indices in splits.items()}
        result["resources"] = {"wall_seconds": time.perf_counter()-start,
                               "process_cpu_seconds": time.process_time()-cpu_start,
                               "threads": 1}
        result["entry_gate"] = {"status": "FAIL", "reason": "Full engineering, leakage review, visual eligibility and committed freeze pending"}
        write(output / "experiments.json", result)
        print(json.dumps({key: result[key] for key in ("partitions", "selected", "classification", "resources", "entry_gate")}, indent=2))


if __name__ == "__main__":
    main()
