#!/usr/bin/env python
"""PEEP-02-CGO2-A: Failure analysis benchmark runner."""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from evaluation.generation_failure_tracer import run_failure_analysis, FailureReason
from evaluation.generation_reachability import run_reachability_analysis

DATA_DIR = Path(os.environ.get("PEEP_DATA_DIR", "C:/Users/hm/AppData/Local/Temp/opencode"))
OUT_DIR = Path("docs/peep/manifests")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def load_eligible_positives() -> list[dict]:
    """Load eligible development positives (phishing domains with brand targets)."""
    import pyarrow.parquet as pq
    path = DATA_DIR / "die16b2-phreshphish-train-001.parquet"
    t = pq.read_table(path, columns=["url", "label", "target"])
    # Filter test domains
    test_domains = set()
    for shard in ["die16b2-phreshphish-test-001.parquet", "die16b2-phreshphish-test-002.parquet"]:
        tt = pq.read_table(DATA_DIR / shard, columns=["url"])
        for i in range(tt.num_rows):
            url = tt.column("url")[i].as_py()
            domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
            test_domains.add(domain.lower())

    positives = []
    for i in range(t.num_rows):
        if t.column("label")[i].as_py() != "phish":
            continue
        url = t.column("url")[i].as_py()
        domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
        if domain.lower() in test_domains:
            continue
        target = t.column("target")[i].as_py()
        if not target:
            continue
        # Canonicalize
        domain = domain.lower().split("/")[0].split(":")[0].rstrip(".")
        positives.append({"domain": domain, "brand": target})

    # Deduplicate brand-domain pairs
    seen = set()
    unique = []
    for p in positives:
        key = (p["brand"], p["domain"])
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def main():
    print("Loading eligible positives...")
    positives = load_eligible_positives()
    print(f"Total eligible brand-domain pairs: {len(positives)}")

    # Run failure analysis
    print("Running failure analysis...")
    t0 = time.time()
    failure_result = run_failure_analysis(positives)
    t1 = time.time()
    print(f"Failure analysis: {t1-t0:.2f}s")

    # Run reachability analysis
    print("Running reachability analysis...")
    t0 = time.time()
    reach_result = run_reachability_analysis(positives)
    t1 = time.time()
    print(f"Reachability analysis: {t1-t0:.2f}s")

    # Combine
    result = {
        "total_eligible_positives": len(positives),
        "failure_analysis": {k: v for k, v in failure_result.items() if k != "traces"},
        "reachability": {k: v for k, v in reach_result.items() if k != "results"},
        "reconciliation": {
            "sum_of_failure_counts": sum(failure_result["failure_counts"].values()),
            "matches_total": sum(failure_result["failure_counts"].values()) == len(positives),
        },
    }

    # Write results
    out = OUT_DIR / "peep02_cgo2a_failure_analysis.json"
    with open(out, "w") as f:
        json.dump(result, f, indent=2)

    # Write traces separately (not committed if restricted)
    traces_out = OUT_DIR / "peep02_cgo2a_traces.json"
    with open(traces_out, "w") as f:
        json.dump(failure_result.get("traces", []), f, indent=2)

    # Print summary
    print(f"\n=== FAILURE ANALYSIS ===")
    print(f"Total eligible positives: {len(positives)}")
    fc = failure_result["failure_counts"]
    print(f"\n{'Primary failure reason':<40} {'Count':>8} {'%':>8}")
    for reason in FailureReason:
        count = fc.get(reason.value, 0)
        pct = round(100 * count / len(positives), 2) if positives else 0
        print(f"{reason.value:<40} {count:>8} {pct:>8.2f}")

    print(f"\n=== REACHABILITY ===")
    for bkey, info in reach_result["budget_summary"].items():
        print(f"Budget {bkey}: total={info['total']}, reachable={info['reachable_and_generated']}, "
              f"omitted={info['reachable_omitted_by_budget']}, not_reachable={info['not_reachable']}")

    print(f"\nReconciliation: sum={result['reconciliation']['sum_of_failure_counts']}, "
          f"matches={result['reconciliation']['matches_total']}")
    print(f"\nResults written to {out}")


if __name__ == "__main__":
    main()
