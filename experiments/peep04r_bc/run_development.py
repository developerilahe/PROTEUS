"""PEEP-04R-B/C development runner: cache, partitions, training, evaluation.

Raw trainval Parquet, the cache, membership and model artifacts are written
outside the repository.  Only aggregate manifests and reproducible scripts are
committed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from collections import Counter
from pathlib import Path

for name in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(name, "1")

import numpy as np
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from core.experimental.detection_model import export_linear
from core.experimental.detection_numeric import export_numeric
from experiments.peep04r_bc.dataset import inventory
from experiments.peep04r_bc.leakage import apply_exclusions, audit
from experiments.peep04r_bc.metrics import alert_burden, bootstrap_ci, confusion, decisions
from experiments.peep04r_bc.partitioning import (
    PARTITIONS, assign_partitions, build_groups, manifest,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PREVIOUS = ROOT / "docs/peep/manifests/peep04_benchmark_partitions.json"


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def load_cache(path: Path) -> list[dict]:
    table = pq.read_table(path)
    rows = []
    for item in table.to_pylist():
        rows.append({
            "sample_id": item["sample_id"],
            "source_id": item["source_id"],
            "url": item["url"],
            "domain": item["domain"],
            "label": int(item["label"]),
            "brand": item["brand"],
            "text": item["text"] or "",
            "html_hash": item["html_hash"],
            "html": item["html_hash"],
            "html_status": item["html_status"],
            "numeric": json.loads(item["numeric"]),
            "screenshot_available": bool(item["screenshot_available"]),
            "baseline_d1": item["baseline_d1"],
            "baseline_d2": item["baseline_d2"],
            "baseline_d4": item["baseline_d4"],
            "baseline_refined": item["baseline_refined"],
        })
    return rows


def fit_text(kind: str, texts: list[str], labels: list[int], *, C: float, balanced: bool):
    analyzer = "char" if kind == "url" else "word"
    vectorizer = TfidfVectorizer(
        analyzer=analyzer,
        ngram_range=(3, 5) if analyzer == "char" else (1, 2),
        max_features=40_000 if analyzer == "char" else 30_000,
        min_df=2, sublinear_tf=True, dtype=np.float64,
    )
    matrix = vectorizer.fit_transform(texts)
    model = LogisticRegression(
        C=C, max_iter=2000, random_state=42,
        class_weight="balanced" if balanced else None,
    )
    model.fit(matrix, labels)
    return vectorizer, model


def fit_numeric(rows: list[dict], names: list[str], labels: list[int]):
    matrix = np.asarray(
        [[float(row["numeric"].get(name, 0.0)) for name in names] for row in rows],
        dtype=np.float64,
    )
    scaler = StandardScaler().fit(matrix)
    model = LogisticRegression(
        C=1.0, max_iter=2000, random_state=42, class_weight="balanced",
    )
    model.fit(scaler.transform(matrix), labels)
    return scaler, model


def calibrate(margins: np.ndarray, labels: np.ndarray) -> tuple[float, float]:
    if len(set(labels.tolist())) < 2:
        return 1.0, 0.0
    model = LogisticRegression(C=1.0, random_state=42).fit(margins.reshape(-1, 1), labels)
    return float(model.coef_[0][0]), float(model.intercept_[0])


def calibrated(coefficients: tuple[float, float], margins: np.ndarray) -> np.ndarray:
    coef, intercept = coefficients
    return 1 / (1 + np.exp(-np.clip(coef * margins + intercept, -700, 700)))


def threshold_for_fpr(scores: np.ndarray, labels: np.ndarray, *, max_fpr: float = 0.05) -> float:
    positives = labels == 1
    negatives = labels == 0
    if negatives.sum() == 0:
        return float(np.max(scores))
    order = np.unique(scores)[::-1]
    best = float(np.max(scores))
    for threshold in order:
        predicted = scores >= threshold
        fpr = (predicted & negatives).sum() / negatives.sum()
        if fpr <= max_fpr:
            best = float(threshold)
        else:
            break
    return best


def evaluate(scores: np.ndarray, labels: np.ndarray, threshold: float, low: float | None = None):
    low = min(0.2, threshold) if low is None else low
    return confusion(labels.tolist(), decisions(scores.tolist(), high=threshold, low=low), scores.tolist())


def _subset(rows: list[dict], indices: list[int]) -> list[dict]:
    return [rows[index] for index in indices]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--previous-manifest", type=Path, default=DEFAULT_PREVIOUS)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.is_relative_to(ROOT):
        raise ValueError("raw cache, membership and models must be outside the repository")
    output.mkdir(parents=True, exist_ok=True)
    started, cpu_started = time.perf_counter(), time.process_time()
    with threadpool_limits(limits=1):
        rows = load_cache(args.cache)
        labels = np.asarray([row["label"] for row in rows], dtype=np.int8)
        sample_ids = [row["sample_id"] for row in rows]
        groups = build_groups(rows)
        partitions = assign_partitions(groups, labels.tolist())
        audit_result = audit(rows, groups, partitions, previous_manifest=args.previous_manifest)
        partitions = apply_exclusions(sample_ids, groups, partitions, audit_result)
        partition_manifest = manifest(sample_ids, groups, labels.tolist(), partitions)
        # Refresh audit partition counts after exclusions.
        audit_result["partitions"] = partition_manifest["partitions"]
        membership = [
            {"sample_id": sid, "group": group, "partition": part}
            for sid, group, part in zip(sample_ids, groups, partitions, strict=True)
        ]
        write_json(output / "membership.json", membership)
        splits = {
            name: [index for index, part in enumerate(partitions) if part == name]
            for name in PARTITIONS
        }
        for name, indices in splits.items():
            if not indices:
                raise ValueError(f"empty partition: {name}")
            if len(set(labels[indices].tolist())) < 2:
                raise ValueError(f"partition missing a class: {name}")

        names = sorted(rows[0]["numeric"])
        train = splits["training"]
        validation = splits["validation"]
        calibration = splits["calibration"]
        holdout = splits["holdout"]
        paired_train = [i for i in train if rows[i]["html_status"] == "AVAILABLE" and rows[i]["text"]]
        paired_validation = [i for i in validation if rows[i]["html_status"] == "AVAILABLE" and rows[i]["text"]]
        paired_calibration = [i for i in calibration if rows[i]["html_status"] == "AVAILABLE" and rows[i]["text"]]
        paired_holdout = [i for i in holdout if rows[i]["html_status"] == "AVAILABLE" and rows[i]["text"]]

        # Base models fitted on full training.
        url_vec, url_model = fit_text("url", [rows[i]["url"] for i in train], labels[train].tolist(), C=2.0, balanced=True)
        html_vec, html_model = fit_text("html", [rows[i]["text"] for i in paired_train], labels[paired_train].tolist(), C=2.0, balanced=True)
        num_scaler, num_model = fit_numeric([rows[i] for i in train], names, labels[train].tolist())

        def margins(indices: list[int]) -> dict[str, np.ndarray]:
            d1 = url_model.decision_function(url_vec.transform([rows[i]["url"] for i in indices]))
            html_indices = [i for i in indices if rows[i]["html_status"] == "AVAILABLE" and rows[i]["text"]]
            d2 = np.zeros(len(indices), dtype=np.float64)
            if html_indices:
                d2_values = html_model.decision_function(html_vec.transform([rows[i]["text"] for i in html_indices]))
                positions = {index: pos for pos, index in enumerate(indices) if index in set(html_indices)}
                for index, value in zip(html_indices, d2_values, strict=True):
                    d2[positions[index]] = value
            numeric_matrix = np.asarray(
                [[float(rows[i]["numeric"].get(name, 0.0)) for name in names] for i in indices],
                dtype=np.float64,
            )
            d3 = num_model.decision_function(num_scaler.transform(numeric_matrix))
            return {"D1": d1, "D2": d2, "D3": d3}

        train_margins = margins(train)
        val_margins = margins(validation)
        cal_margins = margins(calibration)
        hold_margins = margins(holdout)

        # OOF margins for fusion; no in-sample base prediction is used.
        oof = {name: np.zeros(len(train), dtype=np.float64) for name in ("D1", "D2", "D3")}
        splitter = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42)
        folds = []
        train_labels = labels[train]
        train_groups = np.asarray([groups[i] for i in train])
        for fold, (local_train, local_hold) in enumerate(splitter.split(train, train_labels, train_groups)):
            fit_indices = [train[i] for i in local_train]
            hold_indices = [train[i] for i in local_hold]
            assert not set(groups[i] for i in fit_indices) & set(groups[i] for i in hold_indices)
            fold_url_vec, fold_url_model = fit_text("url", [rows[i]["url"] for i in fit_indices], labels[fit_indices].tolist(), C=2.0, balanced=True)
            fold_html_paired = [i for i in fit_indices if rows[i]["html_status"] == "AVAILABLE" and rows[i]["text"]]
            fold_html_vec, fold_html_model = fit_text("html", [rows[i]["text"] for i in fold_html_paired], labels[fold_html_paired].tolist(), C=2.0, balanced=True)
            fold_scaler, fold_numeric = fit_numeric([rows[i] for i in fit_indices], names, labels[fit_indices].tolist())
            d1 = fold_url_model.decision_function(fold_url_vec.transform([rows[i]["url"] for i in hold_indices]))
            d2 = np.zeros(len(hold_indices), dtype=np.float64)
            hold_html = [i for i in hold_indices if rows[i]["html_status"] == "AVAILABLE" and rows[i]["text"]]
            if hold_html:
                values = fold_html_model.decision_function(fold_html_vec.transform([rows[i]["text"] for i in hold_html]))
                positions = {index: pos for pos, index in enumerate(hold_indices) if index in set(hold_html)}
                for index, value in zip(hold_html, values, strict=True):
                    d2[positions[index]] = value
            numeric = np.asarray([[float(rows[i]["numeric"].get(name, 0.0)) for name in names] for i in hold_indices])
            d3 = fold_numeric.decision_function(fold_scaler.transform(numeric))
            for column, values in (("D1", d1), ("D2", d2), ("D3", d3)):
                oof[column][local_hold] = values
            folds.append({"fold": fold, "training": len(fit_indices), "held_out": len(hold_indices), "group_overlap": 0})

        fusion_models = {}
        for subset in (("D1",), ("D2",), ("D3",), ("D1", "D2"), ("D1", "D3"), ("D2", "D3"), ("D1", "D2", "D3")):
            matrix = np.column_stack([oof[name] for name in subset])
            model = LogisticRegression(C=1.0, max_iter=2000, random_state=42).fit(matrix, train_labels)
            fusion_models[subset] = model

        def fusion_margin(subset: tuple[str, ...], split_margins: dict[str, np.ndarray]) -> np.ndarray:
            model = fusion_models[subset]
            matrix = np.column_stack([split_margins[name] for name in subset])
            return model.decision_function(matrix)

        # Calibrate each modality and fusion on the calibration partition.
        calibrators = {}
        thresholds = {}
        for name in ("D1", "D2", "D3"):
            calibrators[name] = calibrate(cal_margins[name], labels[calibration])
            scores = calibrated(calibrators[name], cal_margins[name])
            thresholds[name] = threshold_for_fpr(scores, labels[calibration])
        for subset in fusion_models:
            cal_fusion = fusion_margin(subset, cal_margins)
            calibrators[subset] = calibrate(cal_fusion, labels[calibration])
            thresholds[subset] = threshold_for_fpr(calibrated(calibrators[subset], cal_fusion), labels[calibration])

        results = {}
        for name in ("D1", "D2", "D3"):
            for split_name, split_indices, split_margins in (
                ("validation", validation, val_margins),
                ("calibration", calibration, cal_margins),
                ("holdout", holdout, hold_margins),
            ):
                scores = calibrated(calibrators[name], split_margins[name])
                results[f"{name}:{split_name}"] = evaluate(scores, labels[split_indices], thresholds[name])
        for subset in fusion_models:
            key = "+".join(subset)
            for split_name, split_indices, split_margins in (
                ("validation", validation, val_margins),
                ("calibration", calibration, cal_margins),
                ("holdout", holdout, hold_margins),
            ):
                scores = calibrated(calibrators[subset], fusion_margin(subset, split_margins))
                results[f"{key}:{split_name}"] = evaluate(scores, labels[split_indices], thresholds[subset])

        # Predeclared selection: FPR<=5% and precision>=90% on validation, max full recall.
        candidates = []
        for subset in fusion_models:
            key = "+".join(subset)
            valid = results[f"{key}:validation"]
            candidates.append({
                "configuration": key,
                "validation": valid,
                "threshold": thresholds[subset],
            })
        eligible = [
            item for item in candidates
            if item["validation"]["precision"] >= 0.90 and item["validation"]["fpr"] <= 0.05
        ]
        if eligible:
            selected = max(eligible, key=lambda item: (item["validation"]["recall_full"], item["validation"]["f1"]))
            selection_reason = "met precision>=0.90 and FPR<=0.05 on validation; maximized full-population recall"
        else:
            fpr_ok = [item for item in candidates if item["validation"]["fpr"] <= 0.05]
            if fpr_ok:
                selected = max(fpr_ok, key=lambda item: (item["validation"]["f1"], item["validation"]["recall_full"]))
                selection_reason = "no configuration met both objectives; maximized F1 subject to FPR<=0.05"
            else:
                selected = max(candidates, key=lambda item: item["validation"]["f1"])
                selection_reason = "no configuration met FPR objective; maximized F1"
        selected_key = selected["configuration"]
        selected_subset = tuple(selected_key.split("+"))
        selected_threshold = thresholds[selected_subset]
        selected_calibrator = calibrators[selected_subset]
        holdout_scores = calibrated(selected_calibrator, fusion_margin(selected_subset, hold_margins))
        holdout_result = evaluate(holdout_scores, labels[holdout], selected_threshold)
        holdout_calls = decisions(
            holdout_scores.tolist(), high=selected_threshold, low=min(0.2, selected_threshold)
        )
        holdout_ci = bootstrap_ci(labels[holdout].tolist(), holdout_calls)
        per_brand = {}
        for brand in sorted({rows[index]["brand"] for index in holdout}):
            if brand == "unknown":
                continue
            positions = [pos for pos, index in enumerate(holdout) if rows[index]["brand"] == brand]
            if not positions:
                continue
            subset_labels = [labels[holdout[pos]] for pos in positions]
            subset_calls = [holdout_calls[pos] for pos in positions]
            subset = confusion(subset_labels, subset_calls)
            per_brand[brand] = {
                "n": subset["positive"],
                "tp": subset["tp"],
                "fn": subset["fn"],
                "recall": subset["recall_full"],
                "precision": subset["precision"],
            }
        false_negative_categories = Counter()
        for position, index in enumerate(holdout):
            if labels[index] == 1 and holdout_calls[position] != "PHISH":
                numeric = rows[index]["numeric"]
                if numeric.get("html_missing", 0) or numeric.get("html_oversize", 0):
                    false_negative_categories["missing_or_unusable_html"] += 1
                elif numeric.get("html_password_inputs", 0) == 0:
                    false_negative_categories["phishing_page_without_password_or_auth_form"] += 1
                else:
                    false_negative_categories["other_phishing"] += 1
        shortcut_diagnostics = {
            "html_text_length_auc": float(roc_auc_score(
                labels[holdout], -np.asarray([len(rows[i]["text"]) for i in holdout], dtype=np.float64)
            )),
            "url_length_auc": float(roc_auc_score(
                labels[holdout], -np.asarray([len(rows[i]["url"]) for i in holdout], dtype=np.float64)
            )),
            "password_form_count_auc": float(roc_auc_score(
                labels[holdout], np.asarray([rows[i]["numeric"].get("html_password_inputs", 0) for i in holdout])
            )),
            "note": "Length-only and password-form-only AUCs are shortcut diagnostics, not detector results.",
        }
        selected_bundle = {
            "configuration": selected_key,
            "threshold": selected_threshold,
            "validation": selected["validation"],
            "holdout": holdout_result,
            "holdout_ci": holdout_ci,
            "per_brand": per_brand,
            "false_negative_categories": dict(false_negative_categories),
            "selection_reason": selection_reason,
        }

        # Baseline transfer results from the cached frozen detector.
        baseline = {}
        for name, score_key, fixed in (
            ("B1", "baseline_d1", None),
            ("B2", "baseline_d2", None),
            ("B3", "baseline_d4", None),
        ):
            scores = np.asarray([rows[i][score_key] if rows[i][score_key] is not None else np.nan for i in calibration], dtype=np.float64)
            valid = ~np.isnan(scores)
            if valid.sum() and len(set(labels[calibration][valid].tolist())) == 2:
                threshold = threshold_for_fpr(scores[valid], labels[calibration][valid])
                hold_scores = np.asarray([rows[i][score_key] if rows[i][score_key] is not None else np.nan for i in holdout], dtype=np.float64)
                mask = ~np.isnan(hold_scores)
                baseline[name] = {
                    "threshold": threshold,
                    "holdout": evaluate(hold_scores[mask], labels[holdout][mask], threshold),
                }
            else:
                baseline[name] = {"status": "NOT_COMPUTABLE"}
        b4_decisions = [rows[i]["baseline_refined"] for i in holdout]
        b4_mapped = [
            "PHISH" if value == "PHISH" else "ABSTAIN" if value == "ABSTAIN" else "BENIGN"
            for value in b4_decisions
        ]
        baseline["B4"] = {
            "threshold": 0.575,
            "holdout": confusion(labels[holdout].tolist(), b4_mapped),
        }
        baseline["B0"] = {"status": "NOT_COMPUTABLE", "reason": "PEEP-03 rules require brand candidate and infrastructure facts not present in Phish360 trainval."}
        for key in ("B5", "B6", "B7", "B8"):
            baseline[key] = {"status": "NOT_COMPUTABLE", "reason": "Screenshots are unavailable because the encrypted publisher image archive could not be opened."}

        # False-positive categories on holdout.
        holdout_decisions = decisions(holdout_scores.tolist(), high=selected_threshold, low=min(0.2, selected_threshold))
        fp_categories = Counter()
        for index, decision in zip(holdout, holdout_decisions, strict=True):
            if labels[index] == 0 and decision == "PHISH":
                row = rows[index]
                numeric = row["numeric"]
                if numeric.get("html_password_inputs", 0) > 0:
                    fp_categories["legitimate_password_or_login_page"] += 1
                elif numeric.get("html_term_login", 0) or numeric.get("html_term_signin", 0):
                    fp_categories["authentication_vocabulary"] += 1
                elif numeric.get("url_term_payment", 0) or numeric.get("html_term_payment", 0):
                    fp_categories["legitimate_payment"] += 1
                elif numeric.get("html_missing", 0):
                    fp_categories["missing_html"] += 1
                else:
                    fp_categories["other_legitimate"] += 1

        # Visual path is blocked without screenshots.
        visual = {
            "status": "NOT_COMPUTABLE",
            "screenshots_available": 0,
            "reason": "The publisher zip is AES-encrypted and the extracted tree contains no screenshot files. No image was read, decoded, embedded, OCR'd or used as a reference.",
            "methods": {
                name: {"status": "NOT_COMPUTABLE", "eligible_images": 0}
                for name in ("pHash", "OCR", "CLIP", "Combined")
            },
        }

        # Resource and objective accounting.
        elapsed = time.perf_counter() - started
        cpu_elapsed = time.process_time() - cpu_started
        objectives = {
            "precision": {"target": 0.90, "actual": holdout_result["precision"], "met": holdout_result["precision"] >= 0.90},
            "recall_full": {"target": 0.70, "actual": holdout_result["recall_full"], "met": holdout_result["recall_full"] >= 0.70},
            "fpr": {"target": 0.05, "actual": holdout_result["fpr"], "met": holdout_result["fpr"] <= 0.05},
        }
        inventory_payload = {
            "dataset": "Phish360 trainval",
            "source": "official Phish360 Parquet files, isolated with the zip central-directory trainval identifiers",
            "trainval_records": len(rows),
            "phishing": int(labels.sum()),
            "legitimate": int(len(labels) - labels.sum()),
            "url_records": sum(1 for row in rows if row["url"]),
            "html_records": sum(1 for row in rows if row["html_status"] == "AVAILABLE" and row["text"]),
            "screenshots": sum(1 for row in rows if row["screenshot_available"]),
            "fully_joined": sum(1 for row in rows if row["screenshot_available"] and row["url"] and row["html_status"] == "AVAILABLE"),
            "brand_labelled": sum(1 for row in rows if row["brand"] != "unknown"),
            "brands": len({row["brand"] for row in rows if row["brand"] != "unknown"}),
            "brand_counts": dict(Counter(row["brand"] for row in rows).most_common()),
            "html_states": dict(Counter(row["html_status"] for row in rows)),
            "unique_urls": len({row["sample_id"] for row in rows}),
            "duplicate_sample_ids": len(rows) - len({row["sample_id"] for row in rows}),
            "unique_registrable_domains": len({row["domain"] for row in rows}),
            "legitimate_password_pages": sum(
                1 for row in rows if row["label"] == 0 and row["numeric"].get("html_password_inputs", 0) > 0
            ),
            "collection_period": "2020-2023 (publisher dataset-level); per-sample collection timestamps are not present in the official Parquet.",
            "limitations": [
                "Screenshots are unavailable: the publisher zip is encrypted and the extracted tree is empty.",
                "Brand labels exist only on phishing samples; legitimate samples are labelled 'unknown'.",
                "The publisher test partition was never read, extracted, predicted or used for features.",
            ],
        }
        def operating_curve(scores: np.ndarray, split_labels: np.ndarray) -> list[dict]:
            points = []
            for threshold in np.unique(np.quantile(scores, np.linspace(0.0, 1.0, 101))):
                calls = decisions(scores.tolist(), high=float(threshold), low=float(threshold))
                metric = confusion(split_labels.tolist(), calls)
                points.append({
                    "threshold": float(threshold),
                    "precision": metric["precision"],
                    "recall_full": metric["recall_full"],
                    "fpr": metric["fpr"],
                    "f1": metric["f1"],
                    "coverage": metric["coverage"],
                })
            return points

        curves = {
            "selected_validation": operating_curve(
                calibrated(selected_calibrator, fusion_margin(selected_subset, val_margins)),
                labels[validation],
            ),
            "selected_holdout": operating_curve(holdout_scores, labels[holdout]),
        }
        for name, key in (("B1", "baseline_d1"), ("B2", "baseline_d2"), ("B3", "baseline_d4")):
            scores = np.asarray([rows[i][key] if rows[i][key] is not None else np.nan for i in holdout])
            mask = ~np.isnan(scores)
            if mask.sum() and len(set(labels[holdout][mask].tolist())) == 2:
                curves[f"{name}_holdout"] = operating_curve(scores[mask], labels[holdout][mask])

        classifier_payload = {
            "checkpoint": "PEEP-04R-B/C",
            "selected": selected_bundle,
            "operating_curves": curves,
            "baselines": baseline,
            "experiments": {key: results[key] for key in sorted(results)},
            "false_positive_categories": dict(fp_categories),
            "shortcut_diagnostics": shortcut_diagnostics,
            "alert_burden": [
                alert_burden(holdout_result["precision"], holdout_result["recall_full"], holdout_result["fpr"], prevalence)
                for prevalence in (0.001, 0.01, 0.05, 0.10)
            ],
            "objectives": objectives,
            "training": {
                "groups": len(set(groups)),
                "folds": folds,
                "hyperparameters": {
                    "D1": {"analyzer": "char", "ngram_range": [3, 5], "C": 2.0, "balanced": True},
                    "D2": {"analyzer": "word", "ngram_range": [1, 2], "C": 2.0, "balanced": True},
                    "D3": {"model": "standardized_logistic", "C": 1.0, "balanced": True},
                    "fusion": "oof_logistic_3fold_grouped",
                },
                "selection_reason": selection_reason,
            },
            "resources": {"wall_seconds": elapsed, "cpu_seconds": cpu_elapsed},
            "limitations": [
                "Internal holdout is not the sealed publisher test partition and is not independent acceptance.",
                "Calibration thresholds are optimistic for calibration; holdout is the single final internal evaluation.",
                "Visual and multimodal visual results are NOT_COMPUTABLE because screenshots are unavailable.",
                "PEEP-03 rules baseline is not computable from URL/HTML alone.",
            ],
        }
        multimodal_payload = {
            "status": "PARTIAL",
            "url_only": results.get("D1:holdout"),
            "html_only": results.get("D2:holdout"),
            "url_html": results.get("D1+D2:holdout"),
            "selected_fusion": holdout_result,
            "visual": visual,
            "visual_incremental_value": "NOT_COMPUTABLE",
            "contextual_incremental_value": {
                "url_html_f1": results.get("D1+D2:holdout", {}).get("f1"),
                "selected_f1": holdout_result.get("f1"),
                "delta_f1": (holdout_result.get("f1") or 0) - (results.get("D1+D2:holdout", {}).get("f1") or 0),
            },
            "missing_modality": {
                "html_missing_fallback": "D1 URL-only calibrated threshold",
                "visual_missing": "NOT_COMPUTABLE",
            },
        }
        freeze_payload = {
            "checkpoint": "PEEP-04R-B/C",
            "selected_configuration": selected_key,
            "threshold": selected_threshold,
            "calibration": {
                name: calibrators[selected_subset] if name == "fusion" else calibrators[name]
                for name in ("fusion",)
            },
            "hyperparameters": classifier_payload["training"]["hyperparameters"],
            "feature_names": names,
            "partition_manifest_sha256": hashlib.sha256(json.dumps(partition_manifest, sort_keys=True).encode()).hexdigest(),
            "leakage_excluded_samples": len(audit_result["excluded_sample_ids"]),
            "limitations": classifier_payload["limitations"],
            "entry_readiness": "RECOMMEND_PEEP_04R_D_FOR_URL_HTML; VISUAL_BRANCH_BLOCKED_BY_ENCRYPTED_IMAGE_ARCHIVE",
        }

        write_json(output / "inventory.json", inventory_payload)
        write_json(output / "partition_manifest.json", partition_manifest)
        write_json(output / "leakage_audit.json", audit_result)
        write_json(output / "classifier_results.json", classifier_payload)
        write_json(output / "visual_results.json", visual)
        write_json(output / "multimodal_results.json", multimodal_payload)
        write_json(output / "model_freeze.json", freeze_payload)

        # Export selected model artifacts (outside Git).
        models = output / "models"
        models.mkdir(exist_ok=True)
        d1_payload = export_linear(url_vec, url_model)
        d2_payload = export_linear(html_vec, html_model)
        (models / "D1.json").write_text(json.dumps(d1_payload), encoding="utf-8")
        (models / "D2.json").write_text(json.dumps(d2_payload), encoding="utf-8")
        d3_payload = export_numeric(
            num_scaler, num_model, names,
            threshold=thresholds["D3"],
            calibration_coef=calibrators["D3"][0],
            calibration_intercept=calibrators["D3"][1],
        )
        (models / "D3.json").write_text(json.dumps(d3_payload), encoding="utf-8")
        fusion_model = fusion_models[selected_subset]
        selection = {}
        for name, payload_path in (
            ("D1", models / "D1.json"), ("D2", models / "D2.json"), ("D3", models / "D3.json"),
        ):
            selection[name] = {
                "candidate": f"{name}_logistic",
                "model_sha256": hashlib.sha256(payload_path.read_bytes()).hexdigest(),
                "model_bytes": payload_path.stat().st_size,
                "threshold": thresholds[name],
                "calibration_coef": calibrators[name][0],
                "calibration_intercept": calibrators[name][1],
            }
        selection["D4"] = {
            "threshold": selected_threshold,
            "calibration_coef": selected_calibrator[0],
            "calibration_intercept": selected_calibrator[1],
        }
        # The bundle always carries all three base modalities; the selected
        # fusion vector zeroes any modality not used by the selected config.
        fusion_coef = []
        for name in ("D1", "D2", "D3"):
            if name in selected_subset:
                fusion_coef.append(float(fusion_model.coef_[0][selected_subset.index(name)]))
            else:
                fusion_coef.append(0.0)
        bundle = {
            "version": "peep04r-bc-v1",
            "feature_version": "peep04-static-v2",
            "selected": selection,
            "fusion": {
                "version": "peep04r-bc-oof-fusion-v1",
                "coef": fusion_coef,
                "intercept": float(fusion_model.intercept_[0]),
            },
            "missing_html": {
                "fallback_modality": "D1",
                "threshold": thresholds["D1"],
                "calibration_coef": calibrators["D1"][0],
                "calibration_intercept": calibrators["D1"][1],
            },
        }
        (models / "bundle.json").write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        classifier_payload["selected"]["model_artifacts"] = {
            "directory": str(models),
            "bundle_sha256": hashlib.sha256((models / "bundle.json").read_bytes()).hexdigest(),
            "D1_sha256": selection["D1"]["model_sha256"],
            "D2_sha256": selection["D2"]["model_sha256"],
            "D3_sha256": selection["D3"]["model_sha256"],
        }
        write_json(output / "classifier_results.json", classifier_payload)
        print(json.dumps({
            "inventory": inventory_payload,
            "partitions": partition_manifest,
            "selected": selected_bundle,
            "baselines": baseline,
            "resources": classifier_payload["resources"],
        }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
