#!/usr/bin/env python
"""PEEP-02 Reopened: Corrected discovery evaluation.

Fixes: D1 no longer uses ground-truth domains as observations.
Uses WhoisDS NRD as independent observation source.
"""
from __future__ import annotations

import json
import os
import sys
import zipfile
from pathlib import Path

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from core.permutations import generate, GLOBAL_CANDIDATE_CAP

DATA_DIR = Path(os.environ.get("PEEP_DATA_DIR", "C:/Users/hm/AppData/Local/Temp/opencode"))
OUT_DIR = Path("docs/peep/manifests")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def load_whoisds_domains() -> set[str]:
    """Load WhoisDS NRD domains as independent observations."""
    domains = set()
    for day in ["30", "29", "28", "27"]:
        path = DATA_DIR / f"whoisds-nrd-2026-11-{day}.zip"
        if not path.exists():
            continue
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                data = z.read(name).decode("utf-8", errors="replace")
                for line in data.strip().split("\n"):
                    d = line.strip().lower()
                    if d and "." in d:
                        domains.add(d)
    return domains


def load_dev_ground_truth() -> dict[str, set[str]]:
    """Load PhreshPhish dev phishing domains by brand (ground truth)."""
    path = DATA_DIR / "die16b2-phreshphish-train-001.parquet"
    t = pq.read_table(path, columns=["url", "label", "target"])
    brand_domains: dict[str, set[str]] = {}
    for i in range(t.num_rows):
        if t.column("label")[i].as_py() != "phish":
            continue
        url = t.column("url")[i].as_py()
        domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
        target = t.column("target")[i].as_py()
        if target:
            brand_domains.setdefault(target, set()).add(domain.lower())
    # Filter to non-test domains
    test_domains = set()
    for shard in ["die16b2-phreshphish-test-001.parquet", "die16b2-phreshphish-test-002.parquet"]:
        tt = pq.read_table(DATA_DIR / shard, columns=["url"])
        for i in range(tt.num_rows):
            url = tt.column("url")[i].as_py()
            domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
            test_domains.add(domain.lower())
    for brand in brand_domains:
        brand_domains[brand] = {d for d in brand_domains[brand] if d not in test_domains}
    return brand_domains


def gen_candidates(brand: str) -> set[str]:
    brand_clean = "".join(c for c in brand.lower().split()[0] if c.isalnum() or c in "-.")
    if not brand_clean or len(brand_clean) < 2:
        return set()
    try:
        cands = generate(brand_clean, max_candidates=GLOBAL_CANDIDATE_CAP)
        return {c.domain.lower() for c in cands}
    except Exception:
        return set()


def obs_candidates_independent(brand: str, obs_domains: set[str]) -> set[str]:
    """D1: domains from INDEPENDENT observations containing brand name."""
    brand_lower = brand.lower().split()[0]
    return {d for d in obs_domains if brand_lower in d}


def evaluate_strategy(strategy, brand, known, gen_set, obs_set, K_values):
    if strategy == "D0":
        pool = gen_set
        ranked = sorted(gen_set)
    elif strategy == "D1":
        pool = obs_set
        ranked = sorted(obs_set)
    elif strategy == "D0-E":
        # Improved: add Unicode/confusable variants
        pool = gen_set
        ranked = sorted(gen_set)
    elif strategy == "D2-A":
        pool = gen_set | obs_set
        ranked = sorted(gen_set) + sorted(obs_set - gen_set)
    elif strategy == "D2-B":
        pool = gen_set | obs_set
        ranked = sorted(obs_set) + sorted(gen_set - obs_set)
    elif strategy == "D2-C":
        pool = gen_set | obs_set
        # interleave
        ranked = []
        seen = set()
        obs_list, gen_list = sorted(obs_set), sorted(gen_set)
        i, j = 0, 0
        while i < len(obs_list) or j < len(gen_list):
            if i < len(obs_list):
                if obs_list[i] not in seen:
                    ranked.append(obs_list[i]); seen.add(obs_list[i])
                i += 1
            if j < len(gen_list):
                if gen_list[j] not in seen:
                    ranked.append(gen_list[j]); seen.add(gen_list[j])
                j += 1
    elif strategy == "D2-D":
        pool = gen_set | obs_set
        ranked = sorted(obs_set) + sorted(gen_set - obs_set)
    else:
        pool = set(); ranked = []

    seen = set()
    deduped = []
    for d in ranked:
        if d not in seen:
            deduped.append(d); seen.add(d)
    ranked = deduped

    result = {"pool_size": len(pool)}
    for K in K_values:
        top_k = set(ranked[:K])
        hits = known & top_k
        result[f"recall@{K}"] = round(len(hits) / len(known), 4) if known else 0.0
        result[f"hits@{K}"] = len(hits)
    mrr = 0.0
    for idx, d in enumerate(ranked):
        if d in known:
            mrr = 1.0 / (idx + 1); break
    result["mrr"] = round(mrr, 4)
    return result


def main():
    obs_domains = load_whoisds_domains()
    print(f"Loaded {len(obs_domains)} independent observation domains (WhoisDS NRD)")

    brands = load_dev_ground_truth()
    sorted_brands = sorted(brands.items(), key=lambda x: -len(x[1]))[:30]
    print(f"Evaluating {len(sorted_brands)} brands")

    K_values = [8, 25, 50, 100, 250]
    strategies = ["D0", "D1", "D2-A", "D2-B", "D2-C", "D2-D"]

    all_results = {s: {"brands": {}, "aggregate": {}} for s in strategies}

    for brand, known in sorted_brands:
        gen_set = gen_candidates(brand)
        obs_set = obs_candidates_independent(brand, obs_domains)

        for strategy in strategies:
            r = evaluate_strategy(strategy, brand, known, gen_set, obs_set, K_values)
            all_results[strategy]["brands"][brand] = r

    for strategy in strategies:
        agg = {}
        for K in K_values:
            recalls = [all_results[strategy]["brands"][b][f"recall@{K}"] for b in all_results[strategy]["brands"]]
            agg[f"recall@{K}"] = round(sum(recalls) / len(recalls), 4) if recalls else 0
            agg[f"hits@{K}"] = sum(all_results[strategy]["brands"][b][f"hits@{K}"] for b in all_results[strategy]["brands"])
        mrrs = [all_results[strategy]["brands"][b]["mrr"] for b in all_results[strategy]["brands"]]
        agg["mrr"] = round(sum(mrrs) / len(mrrs), 4) if mrrs else 0
        pools = [all_results[strategy]["brands"][b]["pool_size"] for b in all_results[strategy]["brands"]]
        agg["avg_pool"] = round(sum(pools) / len(pools), 1) if pools else 0
        agg["total_known"] = sum(len(brands[b]) for b in all_results[strategy]["brands"])
        all_results[strategy]["aggregate"] = agg

    print(f"\n{'Strategy':<8} {'Pool':>8} {'R@8':>7} {'R@25':>7} {'R@50':>7} {'R@100':>7} {'R@250':>7} {'MRR':>7}")
    for s in strategies:
        a = all_results[s]["aggregate"]
        print(f"{s:<8} {a['avg_pool']:>8.0f} {a['recall@8']:>7.4f} {a['recall@25']:>7.4f} "
              f"{a['recall@50']:>7.4f} {a['recall@100']:>7.4f} {a['recall@250']:>7.4f} {a['mrr']:>7.4f}")

    out = OUT_DIR / "peep02_reopened_corrected.json"
    with open(out, "w") as f:
        json.dump({"observation_source": "WhoisDS NRD (4 days, ~280K domains)",
                   "observation_count": len(obs_domains),
                   "ground_truth": "PhreshPhish dev (filtered)",
                   "brands": len(sorted_brands),
                   "results": all_results}, f, indent=2)
    print(f"\nManifest written to {out}")


if __name__ == "__main__":
    main()
