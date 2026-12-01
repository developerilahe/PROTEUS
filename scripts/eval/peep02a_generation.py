#!/usr/bin/env python
"""PEEP-02A: Candidate-generation effectiveness evaluation.

Runs the production candidate generator against protected brands derived from
PhreshPhish development data, then measures recall against known phishing domains.
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from core.permutations import generate, GLOBAL_CANDIDATE_CAP

DATA_DIR = Path(os.environ.get("PEEP_DATA_DIR", "C:/Users/hm/AppData/Local/Temp/opencode"))
OUT_DIR = Path("docs/peep/manifests")
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Use development shard only (train-001, domain-filtered)
SHARD = "die16b2-phreshphish-train-001.parquet"


def load_dev_data() -> list[dict]:
    path = DATA_DIR / SHARD
    t = pq.read_table(path, columns=["url", "label", "target", "date"])
    rows = []
    for i in range(t.num_rows):
        url = t.column("url")[i].as_py()
        domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
        rows.append({
            "url": url,
            "label": t.column("label")[i].as_py(),
            "target": t.column("target")[i].as_py(),
            "date": t.column("date")[i].as_py(),
            "domain": domain,
        })
    return rows


def extract_brands(rows: list[dict]) -> dict[str, list[str]]:
    """Extract brand -> list of phishing domains from dev data."""
    brand_domains: dict[str, set[str]] = {}
    for r in rows:
        if r["label"] != "phish":
            continue
        target = r.get("target")
        if not target:
            continue
        brand_domains.setdefault(target, set()).add(r["domain"])
    return {k: sorted(v) for k, v in brand_domains.items()}


def main():
    rows = load_dev_data()
    print(f"Loaded {len(rows)} dev rows")

    # Filter to non-test domains (already done in partition, but verify)
    test_domains = set()
    for shard in ["die16b2-phreshphish-test-001.parquet", "die16b2-phreshphish-test-002.parquet"]:
        t = pq.read_table(DATA_DIR / shard, columns=["url"])
        for i in range(t.num_rows):
            url = t.column("url")[i].as_py()
            domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
            test_domains.add(domain)
    dev_rows = [r for r in rows if r["domain"] not in test_domains]
    print(f"After leakage filter: {len(dev_rows)} rows")

    brands = extract_brands(dev_rows)
    print(f"Distinct brands with phishing domains: {len(brands)}")

    # Limit to top 50 brands by domain count
    sorted_brands = sorted(brands.items(), key=lambda x: -len(x[1]))[:50]
    print(f"Selected top 50 brands")

    # Run candidate generation for each brand
    results = {}
    all_candidates = set()
    total_time = 0
    for brand, domains in sorted_brands:
        # Use brand name as input (not domain)
        brand_name = brand.split()[0].lower() if " " in brand else brand.lower()
        # Clean brand name for generator (remove special chars)
        brand_clean = "".join(c for c in brand_name if c.isalnum() or c in "-.")
        if not brand_clean or len(brand_clean) < 2:
            continue

        t0 = time.time()
        try:
            cands = generate(brand_clean, max_candidates=GLOBAL_CANDIDATE_CAP)
        except Exception as e:
            print(f"  {brand}: ERROR {e}")
            continue
        elapsed = time.time() - t0
        total_time += elapsed

        cand_domains = {c.domain for c in cands}
        all_candidates.update(cand_domains)

        # Match against known phishing domains for this brand
        known = set(domains)
        hits = known & cand_domains
        recall = len(hits) / len(known) if known else 0

        results[brand] = {
            "brand_input": brand_clean,
            "original_brand": brand,
            "candidates_generated": len(cands),
            "known_phishing_domains": len(known),
            "hits": len(hits),
            "recall": round(recall, 4),
            "time_seconds": round(elapsed, 3),
        }

    # Aggregate metrics
    total_known = sum(r["known_phishing_domains"] for r in results.values())
    total_hits = sum(r["hits"] for r in results.values())
    overall_recall = total_hits / total_known if total_known else 0

    summary = {
        "brands_evaluated": len(results),
        "total_candidates_unique": len(all_candidates),
        "total_known_phishing_domains": total_known,
        "total_hits": total_hits,
        "overall_recall": round(overall_recall, 4),
        "total_time_seconds": round(total_time, 2),
        "avg_time_per_brand": round(total_time / len(results), 3) if results else 0,
        "per_brand": results,
    }

    out = OUT_DIR / "peep02a_generation.json"
    with open(out, "w") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps({k: v for k, v in summary.items() if k != "per_brand"}, indent=2))
    print(f"\nManifest written to {out}")


if __name__ == "__main__":
    main()
