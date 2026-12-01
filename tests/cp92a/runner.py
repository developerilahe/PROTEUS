"""Reproducible CP9.2A benchmark runner.

Run from the repository root:

    python -m tests.cp92a.runner \
        --data-dir C:\\path\\to\\approved-snapshot \
        --out tests/cp92a/data/baseline_results.json

Network access is blocked for the duration of the run. No database, credential
or provider API is used.
"""
from __future__ import annotations

import argparse
import json
import socket
import time
from pathlib import Path
from typing import Any

from . import candidate_eval, dataset, evidence_eval, manifest, metrics

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "baseline_results.json"
SCHEMA_VERSION = "cp92a-benchmark-1"


class OfflineViolation(RuntimeError):
    pass


def _blocked_connect(*args: Any, **kwargs: Any) -> None:
    raise OfflineViolation("CP9.2A benchmark must not open network connections")


def run_offline(data_dir: Path) -> dict:
    """Execute the benchmark with sockets disabled."""
    original_connect = socket.socket.connect
    original_create = socket.create_connection
    socket.socket.connect = _blocked_connect  # type: ignore[assignment]
    socket.create_connection = _blocked_connect  # type: ignore[assignment]
    started = time.perf_counter()
    try:
        loaded = dataset.load_samples(data_dir)
        candidate = candidate_eval.evaluate(loaded["samples"])
        classification = evidence_eval.evaluate(loaded["samples"])
    finally:
        socket.socket.connect = original_connect  # type: ignore[assignment]
        socket.create_connection = original_create  # type: ignore[assignment]
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    loaded.pop("samples", None)
    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint": "CP9.2A",
        "mode": "offline-approved-historical-dataset",
        "evaluation_cutoff": manifest.EVALUATION_CUTOFF,
        "license_manifest": [
            {
                "source_id": source.source_id,
                "name": source.name,
                "url": source.url,
                "license": source.license,
                "license_evidence": source.license_evidence,
                "decision": source.decision,
                "decision_reason": source.decision_reason,
            }
            for source in manifest.SOURCES
        ],
        "dataset": loaded,
        "tasks": {
            "A": candidate,
            "B_C_D": classification,
        },
        "claims": {
            "real_world_candidate_discovery": "measured on approved labeled dataset",
            "real_world_maliciousness_precision": "not measured: no reputation/"
                "behaviour evidence in the approved dataset",
            "statistical_calibration": "not performed",
            "production_latency": "not measured",
            "trained_or_tuned_on_this_dataset": False,
        },
        "performance": {
            "benchmark_wall_ms": elapsed_ms,
            "note": "local offline measurement, not production latency",
        },
    }


def run(data_dir: Path | None = None) -> dict:
    return run_offline(data_dir or dataset.DEFAULT_DATA_DIR)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=dataset.DEFAULT_DATA_DIR)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run(args.data_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "dataset": {
            "accepted_count": payload["dataset"]["accepted_count"],
            "snapshot_sha256": payload["dataset"]["snapshot_sha256"],
        },
        "task_a": {
            "scope": payload["tasks"]["A"]["eligibility"]["counts"],
            "recall_at_250": payload["tasks"]["A"]["recall_at_250"]["recall"],
            "recall_at_2000": payload["tasks"]["A"]["recall_at_2000"]["recall"],
            "failure_categories": payload["tasks"]["A"]["failure_categories"],
        },
        "task_c": {
            "selection": payload["tasks"]["B_C_D"]["selection"],
            "tier_by_label": payload["tasks"]["B_C_D"]["task_c_classification"][
                "primary_tier_by_label"
            ],
            "escalation_confusion": payload["tasks"]["B_C_D"][
                "task_c_classification"
            ]["escalation_confusion"],
        },
        "task_d": payload["tasks"]["B_C_D"]["task_d_stage_attribution"],
        "performance": payload["performance"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
