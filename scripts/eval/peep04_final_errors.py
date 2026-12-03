"""Descriptive false-positive categories; never modifies thresholds or models."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import pyarrow.parquet as pq

from core.experimental.detection_features import extract
from scripts.eval.peep04_final_refine import decision


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data-root", type=Path, required=True)
    p.add_argument("--artifacts", type=Path, required=True)
    p.add_argument("--results", type=Path, required=True)
    args = p.parse_args()
    source = args.data_root/"die16b2-phreshphish-train-001.parquet"
    with source.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != "260cb9c93299f6b244d48321fe115523159770f4e73446b382473628c6e81d74":
            raise ValueError("training_source_mismatch")
    results = json.loads(args.results.read_text())
    chosen = results["selection"]
    predictions = json.loads((args.artifacts/"predictions.json").read_text())
    false_positives = {r["sample_id"] for r in predictions if r["partition"] == "validation"
        and r["label"] == "benign" and decision(r, chosen["family"], chosen["threshold"])[0] == "PHISH"}
    counts = Counter()
    rows = (row for batch in pq.ParquetFile(source).iter_batches(batch_size=32, columns=["url", "html", "label"])
            for row in batch.to_pylist())
    for row in rows:
        if not isinstance(row["url"], str) or hashlib.sha256(row["url"].lower().encode()).hexdigest() not in false_positives:
            continue
        evidence = extract(row["url"], row["html"])
        text = evidence["text"]
        counts["matched_false_positives"] += 1
        counts["authentication_form"] += bool(evidence["html_features"].get("password_inputs"))
        counts["payment_vocabulary"] += bool(re.search(r"\b(payment|checkout|invoice|wallet)\b", text))
        counts["authentication_vocabulary"] += bool(re.search(r"\b(login|sign in|password|account)\b", text))
        counts["suspicious_url_terminology"] += any(evidence["url_features"].get("term_"+t) for t in
                                                  ("login", "verify", "secure", "account", "update"))
        counts["common_word_brand_vocabulary"] += bool(re.search(r"\b(apple|orange|box|square)\b", text))
        counts["missing_html"] += evidence["html_status"] != "AVAILABLE"
    results["false_positive_analysis"] = {
        "population": "development-exposed validation, independently supplied benign dataset labels",
        "counts": dict(counts), "categories_overlap": True,
        "authorized_third_party_services": "NOT_ESTABLISHED_WITHOUT_AUTHORIZATION_LABELS",
        "shared_infrastructure_causality": "NOT_ESTABLISHED; infrastructure is not a classifier feature",
        "policy": "No domain exclusions or authorization assumptions introduced"}
    args.results.write_text(json.dumps(results, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(results["false_positive_analysis"], indent=2))


if __name__ == "__main__":
    main()
