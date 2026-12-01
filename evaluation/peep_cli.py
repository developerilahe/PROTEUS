#!/usr/bin/env python
"""PEEP-01 benchmark evaluation CLI.

Usage:
  python evaluation/peep_cli.py validate --manifest <path>
  python evaluation/peep_cli.py overlap --shards <shard1> <shard2>
  python evaluation/peep_cli.py readiness --manifest <path>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from evaluation.peep_datasets import (
    sha256_file, verify_integrity, overlap_audit, feature_availability,
)


def cmd_validate(args):
    manifest_path = Path(args.manifest)
    if not manifest_path.exists():
        print(f"FAIL: manifest not found: {manifest_path}")
        return 1
    with open(manifest_path) as f:
        m = json.load(f)
    print(f"Manifest version: {m.get('version', 'unknown')}")
    print(f"Partitions: {list(m.get('partitions', {}).keys())}")
    la = m.get("leakage_audit", {})
    print(f"Leakage audit: dev-test domain overlap={la.get('dev_test_domain_overlap', 'N/A')}, "
          f"dev-test URL overlap={la.get('dev_test_url_overlap', 'N/A')}")
    lc = m.get("label_counts", {})
    for k, v in lc.items():
        print(f"  {k}: {v}")
    if la.get("dev_test_url_overlap", 0) > 0:
        print("FAIL: URL overlap between dev and test")
        return 1
    if la.get("dev_test_domain_overlap", 0) > 0:
        print("WARN: domain overlap between dev and test")
    print("PASS: manifest validated")
    return 0


def cmd_overlap(args):
    import pyarrow.parquet as pq
    rows_a = []
    rows_b = []
    for i, shard in enumerate(args.shards):
        t = pq.read_table(shard, columns=["url"])
        rows = [{"url": t.column("url")[j].as_py()} for j in range(t.num_rows)]
        if i == 0:
            rows_a = rows
        else:
            rows_b = rows
    result = overlap_audit(rows_a, rows_b)
    print(json.dumps(result, indent=2))
    return 0


def cmd_readiness(args):
    manifest_path = Path(args.manifest)
    if not manifest_path.exists():
        print("FAIL: manifest not found")
        return 1
    with open(manifest_path) as f:
        m = json.load(f)
    lc = m.get("label_counts", {})
    test_lc = lc.get("untouched_test", {})
    test_n = test_lc.get("phish", 0) + test_lc.get("benign", 0)
    dev_lc = lc.get("development", {})
    dev_n = dev_lc.get("phish", 0) + dev_lc.get("benign", 0)
    print(f"Untouched test samples: {test_n}")
    print(f"Development samples: {dev_n}")
    print(f"PEEP-02 discovery ready: NO (no independent discovery labels)")
    print(f"PEEP-03 multimodal ready: PARTIAL (URL-level only, no visual evidence)")
    if test_n >= 1000:
        print("PASS: sufficient untouched test samples")
    else:
        print("FAIL: insufficient untouched test samples")
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description="PEEP-01 benchmark CLI")
    sub = parser.add_subparsers(dest="command")
    v = sub.add_parser("validate")
    v.add_argument("--manifest", required=True)
    o = sub.add_parser("overlap")
    o.add_argument("--shards", nargs=2, required=True)
    r = sub.add_parser("readiness")
    r.add_argument("--manifest", required=True)
    args = parser.parse_args()
    if args.command == "validate":
        sys.exit(cmd_validate(args))
    elif args.command == "overlap":
        sys.exit(cmd_overlap(args))
    elif args.command == "readiness":
        sys.exit(cmd_readiness(args))
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
