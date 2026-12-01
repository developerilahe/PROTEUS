"""Consolidated CP9.1 detection-quality benchmark.

Run from the repository root:

    python -m tests.cp91e.benchmark --out tests/cp91e/data/benchmark_results.json

Combines the CP9.1A/C-1/C-2/D deterministic suites and adds cross-layer
consistency measurements. All data is synthetic; no provider is contacted.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from core.exporters import CSV_COLUMNS, export_csv, export_json
from core.schemas import FindingSchema, ScanResults
from tests.cp91a import benchmark as cp91a_benchmark
from tests.cp91c1 import benchmark as cp91c1_benchmark
from tests.cp91c2 import benchmark as cp91c2_benchmark
from tests.cp91d import benchmark as cp91d_benchmark
from tests.cp91e import consistency

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"


def run() -> dict:
    started = time.perf_counter()
    baseline = cp91a_benchmark.run()
    generation = cp91c1_benchmark.run()
    enrichment = cp91c2_benchmark.run()
    scoring = cp91d_benchmark.run()

    consistency_report = consistency.check()
    workload = consistency.sample_findings()
    json_payload = json.loads(export_json(workload, brand="acmecorp.com"))
    csv_header = export_csv(workload).splitlines()[0].split(",")

    api_export_parity = all(
        field in json_payload["findings"][0]
        for field in ("verification", "threat_assessment", "primary_threat_tier",
                      "assessment_basis", "evidence_observations")
    ) and set(csv_header) == set(CSV_COLUMNS)

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    return {
        "schema_version": "cp91e-benchmark-1",
        "checkpoint": "CP9.1E",
        "mode": "offline-synthetic-only",
        "stages": {
            "cp91a_baseline": {
                "metrics": baseline["metrics"],
            },
            "cp91c1_generation": {
                "total_per_brand": {
                    name: data["upgraded"]["count"]
                    for name, data in generation["brands"].items()
                },
                "invalid_rejected_per_brand": {
                    name: data["invalid_rejected"]
                    for name, data in generation["brands"].items()
                },
            },
            "cp91c2_enrichment": {"metrics": enrichment["metrics"]},
            "cp91d_scoring": {
                "legacy_tier_counts": scoring["legacy_tier_counts"],
                "new_tier_counts": scoring["new_tier_counts"],
                "confidence_level_counts": scoring["confidence_level_counts"],
                "unsupported_positive_risk_claims": scoring["unsupported_positive_risk_claims"],
            },
        },
        "consistency": consistency_report,
        "api_export_parity": api_export_parity,
        "schema_fields": {
            "finding_field_count": len(FindingSchema.model_fields),
            "scan_results_field_count": len(ScanResults.model_fields),
        },
        "performance": {
            "consolidated_processing_ms": elapsed_ms,
            "note": "local synthetic measurement; not production latency",
        },
        "claims": {
            "statistical_calibration": "not performed",
            "real_world_precision": "not measured (no approved labeled dataset)",
            "real_world_recall": "not measured (no approved labeled dataset)",
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        "consistency": payload["consistency"],
        "api_export_parity": payload["api_export_parity"],
        "schema_fields": payload["schema_fields"],
        "performance": payload["performance"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
