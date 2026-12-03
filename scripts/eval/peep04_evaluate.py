"""Evaluate fixed internal artifacts; never opens reserved acceptance records."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import time
from urllib.parse import urlsplit

import pyarrow.parquet as pq

from core.experimental.detection_features import extract, VERSION
from core.experimental.detection_inference import Detector
from scripts.eval import peep03_evaluate as baseline

TRAIN_HASH = "260cb9c93299f6b244d48321fe115523159770f4e73446b382473628c6e81d74"
CONFIGS = ("D0", "D1", "D2", "D4", "D8")


def write(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def interval(k, n):
    if not n:
        return None
    z = 1.959963984540054
    p = k / n
    center = (p + z*z/(2*n))/(1+z*z/n)
    half = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/(1+z*z/n)
    return [max(0, center-half), min(1, center+half)]


def summarize(rows, config):
    result = baseline.confusion(rows, config, f"{config}_score")
    result["precision_ci95_wilson"] = interval(result["tp"], result["tp"]+result["fp"])
    result["recall_ci95_wilson"] = interval(result["tp"], result["positive_denominator"])
    result["fpr_ci95_wilson"] = interval(result["fp"], result["negative_denominator"])
    result["ci_caveat"] = "Wilson intervals assume independent records; grouped paired bootstrap is separate"
    return result


def paired_bootstrap(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["group"]].append(row)
    keys = sorted(groups)
    rng = random.Random(42)
    differences = []
    for _ in range(500):
        sample = [row for key in rng.choices(keys, k=len(keys)) for row in groups[key]]
        scores = []
        for config in ("D1", "D4"):
            tp = sum(r["label"] == "phish" and r[config] == "PHISH" for r in sample)
            fp = sum(r["label"] == "benign" and r[config] == "PHISH" for r in sample)
            positives = sum(r["label"] == "phish" for r in sample)
            scores.append(2*tp/(tp+fp+positives) if tp+fp+positives else 0.0)
        differences.append(scores[1]-scores[0])
    differences.sort()
    return {"comparison": "D4 minus D1 population F1", "resamples": 500,
            "group_count": len(keys), "mean_delta": statistics.mean(differences),
            "percentile_ci95": [differences[12], differences[487]]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    args = parser.parse_args()
    start, cpu_start = time.perf_counter(), time.process_time()
    source = args.data_root / "die16b2-phreshphish-train-001.parquet"
    with source.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != TRAIN_HASH:
            raise ValueError("training source checksum mismatch")
    training = json.loads((args.artifacts / "experiments.json").read_text())
    if training.get("feature_version") != VERSION:
        raise ValueError("model training feature version mismatch")
    fusion = json.loads((args.artifacts / "fusion.json").read_text())
    bundle = {"feature_version": VERSION, "selected": training["selected"], "fusion": fusion}
    write(args.artifacts / "bundle.json", bundle)
    bundle_hash = hashlib.sha256((args.artifacts / "bundle.json").read_bytes()).hexdigest()
    detector = Detector(args.artifacts, bundle_hash)
    membership = json.loads((args.artifacts / "membership.json").read_text())
    by_id = {row["sample_id"]: row for row in membership}
    baseline.PROFILES = baseline.brand_profiles()
    baseline.OFFICIAL = [p.primary_domain for p in baseline.PROFILES]
    predictions, latencies = [], defaultdict(list)
    error_categories = Counter()
    table = pq.read_table(source, columns=["url", "html", "label"])
    for item in table.to_pylist():
        try:
            evidence = extract(item["url"], item["html"])
        except ValueError:
            continue
        identity = hashlib.sha256(evidence["url"].encode()).hexdigest()
        membership_row = by_id[identity]
        before = time.perf_counter()
        scores = detector.scores(evidence)
        latencies["combined_linear_inference_ms"].append((time.perf_counter()-before)*1000)
        paired = evidence["html_status"] == "AVAILABLE" and bool(evidence["text"])
        row = {**membership_row, "label": item["label"], "paired": paired}
        for name in ("D1", "D2", "D4"):
            row[name] = ("ABSTAIN" if name != "D1" and not paired else
                         "PHISH" if scores[name] >= detector.selected[name]["threshold"] else "BENIGN")
            row[f"{name}_score"] = scores[name] if name == "D1" or paired else None
        row["D8"] = ("ABSTAIN" if not paired else row["D4"] if row["D4"] == "PHISH" else
                     "ABSTAIN" if scores["D4"] >= min(0.2, detector.selected["D4"]["threshold"]) else "BENIGN")
        row["D8_score"] = row["D4_score"]
        lex, _ = baseline.lexical(urlsplit(item["url"]).hostname)
        html = baseline.html_features(item["html"])
        html_decision = ("ABSTAIN" if html["status"] in ("UNAVAILABLE", "BLOCKED")
                         else "PHISH" if html["credential_form_count"] else "BENIGN")
        row["D0"] = "PHISH" if lex >= 70 or html_decision == "PHISH" else html_decision
        row["D0_score"] = lex + 20*html["credential_form_count"]
        if row["partition"] == "validation":
            if row["label"] == "benign" and row["D4"] == "PHISH":
                error_categories["false_positive"] += 1
                error_categories["false_positive_with_password"] += int(evidence["html_features"].get("password_inputs", 0) > 0)
            if row["label"] == "phish" and row["D4"] != "PHISH":
                error_categories["undetected_positive"] += 1
                error_categories["undetected_without_password"] += int(evidence["html_features"].get("password_inputs", 0) == 0)
        predictions.append(row)
    assert len(predictions) == len(membership)
    output = {"bundle_sha256": bundle_hash, "frozen_model_parameters_modified": False,
              "all_eligible": {}, "paired": {}, "operational_burden": {},
              "validation_error_categories": dict(error_categories),
              "final_test_access": False, "final_test_predictions": 0}
    for split in ("training", "validation", "calibration"):
        rows = [r for r in predictions if r["partition"] == split]
        output["all_eligible"][split] = {config: summarize(rows, config) for config in CONFIGS}
        paired_rows = [r for r in rows if r["paired"]]
        output["paired"][split] = {config: summarize(paired_rows, config) for config in CONFIGS}
    validation = [r for r in predictions if r["partition"] == "validation" and r["paired"]]
    output["group_paired_comparison"] = paired_bootstrap(validation)
    for config, stats in output["all_eligible"]["validation"].items():
        scenarios = []
        for prevalence in (0.001, 0.01, 0.05, 0.1):
            for count in (1000, 10000):
                true = count*prevalence*stats["recall"]
                false = count*(1-prevalence)*stats["false_positive_rate"]
                abstain = count*(prevalence*stats["positive_abstentions"]/stats["positive_denominator"]
                                 +(1-prevalence)*stats["negative_abstentions"]/stats["negative_denominator"])
                scenarios.append({"prevalence": prevalence, "candidates": count,
                                  "true_alerts": true, "false_alerts": false, "alerts": true+false,
                                  "abstentions_requiring_separate_policy": abstain,
                                  "precision": true/(true+false) if true+false else None})
        output["operational_burden"][config] = scenarios
    output["resources"] = {"wall_seconds": time.perf_counter()-start,
                           "process_cpu_seconds": time.process_time()-cpu_start,
                           "inference_latency": {key: {"n": len(values), "median": statistics.median(values),
                                                      "p95": sorted(values)[int(len(values)*.95)]}
                                                 for key, values in latencies.items()}}
    write(args.artifacts / "predictions.json", predictions)
    write(args.artifacts / "evaluation.json", output)
    print(json.dumps({"paired_validation": output["paired"]["validation"],
                      "group_paired_comparison": output["group_paired_comparison"],
                      "resources": output["resources"], "bundle_sha256": bundle_hash}, indent=2))


if __name__ == "__main__":
    main()
