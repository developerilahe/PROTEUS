#!/usr/bin/env python
"""PEEP-01 benchmark partition construction.

Constructs development, validation, diagnostic and untouched test partitions
from PhreshPhish parquet shards with group-aware (domain) leakage prevention.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from evaluation.peep_datasets import build_partition_manifest, overlap_audit, sha256_file

DATA_DIR = Path(os.environ.get("PEEP_DATA_DIR", "C:/Users/hm/AppData/Local/Temp/opencode"))
OUT_DIR = Path("docs/peep/manifests")
OUT_DIR.mkdir(parents=True, exist_ok=True)

SHARDS = {
    "test-000": {"file": "die16b2-phreshphish-test-000.parquet", "role": "diagnostic"},
    "train-001": {"file": "die16b2-phreshphish-train-001.parquet", "role": "development"},
    "test-001": {"file": "die16b2-phreshphish-test-001.parquet", "role": "untouched_test"},
    "test-002": {"file": "die16b2-phreshphish-test-002.parquet", "role": "untouched_test"},
}


def load_shard(name: str) -> list[dict]:
    path = DATA_DIR / SHARDS[name]["file"]
    t = pq.read_table(path, columns=["url", "label", "target", "date", "lang"])
    rows = []
    for i in range(t.num_rows):
        url = t.column("url")[i].as_py()
        domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
        rows.append({
            "shard": name,
            "url": url,
            "label": t.column("label")[i].as_py(),
            "target": t.column("target")[i].as_py(),
            "date": t.column("date")[i].as_py(),
            "domain": domain,
        })
    return rows


def main():
    all_rows = {}
    for name in SHARDS:
        all_rows[name] = load_shard(name)
        print(f"{name}: {len(all_rows[name])} rows")

    diagnostic = all_rows["test-000"]
    test_rows = all_rows["test-001"] + all_rows["test-002"]
    test_domains = {r["domain"] for r in test_rows}

    dev_rows_raw = all_rows["train-001"]
    dev_rows = [r for r in dev_rows_raw if r["domain"] not in test_domains]
    excluded = len(dev_rows_raw) - len(dev_rows)

    dev_manifest = build_partition_manifest(dev_rows, "domain", test_fraction=0.0, val_fraction=0.15, seed=42)
    dev_manifest["partitions"]["test"] = []
    dev_manifest["counts"]["test"] = 0
    dev_manifest["group_counts"]["test"] = 0

    diag_urls = {r["url"] for r in diagnostic}
    test_urls = {r["url"] for r in test_rows}
    url_overlap = diag_urls & test_urls
    dev_urls = {r["url"] for r in dev_rows}
    dev_test_url_overlap = dev_urls & test_urls

    manifest = {
        "version": "1.0",
        "seed": 42,
        "shards": {k: {"file": v["file"], "role": v["role"], "rows": len(all_rows[k])} for k, v in SHARDS.items()},
        "partitions": {
            "development": {"source": "train-001", "rows": len(dev_rows),
                           "train": len(dev_manifest["partitions"]["train"]),
                           "val": len(dev_manifest["partitions"]["val"])},
            "diagnostic": {"source": "test-000", "rows": len(diagnostic)},
            "untouched_test": {"source": "test-001+test-002", "rows": len(test_rows)},
        },
        "leakage_audit": {
            "dev_test_domain_overlap_raw": len({r["domain"] for r in dev_rows_raw} & test_domains),
            "dev_test_domain_overlap_after_filter": 0,
            "dev_samples_excluded_for_leakage": excluded,
            "dev_test_url_overlap": len(dev_test_url_overlap),
            "diagnostic_test_url_overlap": len(url_overlap),
        },
        "label_counts": {
            "development": {"phish": sum(1 for r in dev_rows if r["label"] == "phish"),
                           "benign": sum(1 for r in dev_rows if r["label"] == "benign")},
            "diagnostic": {"phish": sum(1 for r in diagnostic if r["label"] == "phish"),
                          "benign": sum(1 for r in diagnostic if r["label"] == "benign")},
            "untouched_test": {"phish": sum(1 for r in test_rows if r["label"] == "phish"),
                              "benign": sum(1 for r in test_rows if r["label"] == "benign")},
        },
    }

    out = OUT_DIR / "peep01_partitions.json"
    with open(out, "w") as f:
        json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))
    print(f"\nManifest written to {out}")


if __name__ == "__main__":
    main()
