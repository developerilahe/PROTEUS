"""DIE-02 authoritative historical baseline reproduction.

Read-only: approved snapshots must be supplied outside the repository. Sockets
are blocked by the existing runners; no dataset is copied into Git.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tests.cp92a.runner import run_offline as run_a  # noqa: E402
from tests.cp92b.benchmark import run_offline as run_b  # noqa: E402
from tests.cp92c.benchmark import run_offline as run_c  # noqa: E402


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cp92a-data", required=True, type=Path)
    parser.add_argument("--cp92c-data", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    a = run_a(args.cp92a_data)
    b = run_b(args.cp92a_data)
    c = run_c(args.cp92c_data, args.cp92a_data)

    task_a = a["tasks"]["A"]
    escalation = a["tasks"]["B_C_D"]["task_c_classification"]["escalation_confusion"]
    strict = c["cohorts"]["strict_lookalikes"]["variants"]["A_production"]["summary"]

    artifact = {
        "checkpoint": "DIE-02",
        "artifact": "baseline_historical_reproduction",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "repository_sha": None,
            "offline": True,
            "database": None,
        },
        "snapshots": {
            "zenodo_8041387": {
                "path": str(args.cp92a_data),
                "sha256": {
                    name: digest(args.cp92a_data / name)
                    for name in ("brands.csv", "phishing.csv", "not-phishing.csv")
                },
            },
            "phreshphish": {
                "path": str(args.cp92c_data),
                "sha256": digest(args.cp92c_data / "independent_snapshot.json"),
            },
        },
        "cp92a": {
            "accepted_count": a["dataset"]["accepted_count"],
            "eligible_positives": task_a["recall_at_250"]["eligible"],
            "generation_recall_at_250": task_a["recall_at_250"]["recall"],
            "hits_at_250": task_a["recall_at_250"]["hits"],
            "generation_recall_at_2000": task_a["recall_at_2000"]["recall"],
            "mrr": task_a["recall_at_250"]["mean_reciprocal_rank"],
            "classification": {
                "tp": escalation["tp"], "fp": escalation["fp"],
                "tn": escalation["tn"], "fn": escalation["fn"],
                "abstentions": escalation["abstentions"],
                "recall": escalation["recall"],
            },
        },
        "cp92b": {
            "development_recall_at_250": b["by_partition"]["development"]["A_production"]["recall_at_250"]["recall"],
            "evaluation_recall_at_250": b["by_partition"]["evaluation"]["A_production"]["recall_at_250"]["recall"],
            "status": "historical development data; not held-out acceptance",
        },
        "cp92c": {
            "strict_eligible": strict["recall_at_250"]["eligible"],
            "production_strict_hits": strict["recall_at_250"]["hits"],
            "production_strict_recall_at_250": strict["recall_at_250"]["recall"],
            "accepted_before_exclusion": c["dataset"]["eligibility"]["accepted_before_leakage_exclusion"],
            "accepted_after_exclusion": c["dataset"]["eligibility"]["accepted"],
            "excluded_domains": c["dataset"]["leakage"]["excluded_domains"],
        },
        "limitations": [
            "Generation recall is not independent discovery",
            "No reputation or inspected page behavior labels: maliciousness precision undefined",
            "CP9.2A/B datasets are development data, not fresh held-out acceptance data",
            "CP9.2C strict cohort has one brand",
        ],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(artifact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
