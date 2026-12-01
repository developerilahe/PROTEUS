#!/usr/bin/env python
"""PEEP-02C: Comparative discovery strategy evaluation.

Compares D0 (generation only), D1 (observation only), D2-A (gen-first),
D2-B (obs-first), D2-C (evidence-based), D2-D (hybrid reserved-budget).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from core.permutations import generate, GLOBAL_CANDIDATE_CAP

DATA_DIR = Path(os.environ.get("PEEP_DATA_DIR", "C:/Users/hm/AppData/Local/Temp/opencode"))
OUT_DIR = Path("docs/peep/manifests")
OUT_DIR.mkdir(parents=True, exist_ok=True)

SHARDS = ["die16b2-phreshphish-train-001.parquet",
          "die16b2-phreshphish-test-001.parquet",
          "die16b2-phreshphish-test-002.parquet"]


def load_all() -> list[dict]:
    rows = []
    for shard in SHARDS:
        t = pq.read_table(DATA_DIR / shard, columns=["url", "label", "target"])
        for i in range(t.num_rows):
            url = t.column("url")[i].as_py()
            domain = url.split("//")[-1].split("/")[0].split(":")[0] if "//" in url else url.split("/")[0]
            rows.append({
                "url": url, "label": t.column("label")[i].as_py(),
                "target": t.column("target")[i].as_py(), "domain": domain,
                "shard": shard,
            })
    return rows


def extract_brands(rows: list[dict]) -> dict[str, set[str]]:
    brand_domains: dict[str, set[str]] = {}
    for r in rows:
        if r["label"] != "phish" or not r["target"]:
            continue
        brand_domains.setdefault(r["target"], set()).add(r["domain"])
    return brand_domains


def gen_candidates(brand: str) -> set[str]:
    brand_clean = "".join(c for c in brand.lower().split()[0] if c.isalnum() or c in "-.")
    if not brand_clean or len(brand_clean) < 2:
        return set()
    try:
        cands = generate(brand_clean, max_candidates=GLOBAL_CANDIDATE_CAP)
        return {c.domain for c in cands}
    except Exception:
        return set()


def obs_candidates(brand: str, obs_rows: list[dict]) -> set[str]:
    """D1: domains from observations that contain brand name."""
    brand_lower = brand.lower().split()[0]
    result = set()
    for r in obs_rows:
        if brand_lower in r["domain"].lower():
            result.add(r["domain"])
    return result


def rank_by_weight(cands: set[str], brand: str) -> list[str]:
    """Rank candidates by generator weight (default order)."""
    brand_clean = "".join(c for c in brand.lower().split()[0] if c.isalnum() or c in "-.")
    if not brand_clean:
        return sorted(cands)
    try:
        gen_cands = generate(brand_clean, max_candidates=GLOBAL_CANDIDATE_CAP)
        weight_map = {c.domain: c.weight for c in gen_cands}
        return sorted(cands, key=lambda d: (-weight_map.get(d, 0), d))
    except Exception:
        return sorted(cands)


def evaluate_strategy(strategy: str, brand: str, known: set[str],
                     gen_set: set[str], obs_set: set[str], K_values: list[int]) -> dict:
    if strategy == "D0":
        pool = gen_set
        ranked = rank_by_weight(pool, brand)
    elif strategy == "D1":
        pool = obs_set
        ranked = sorted(pool)  # alphabetical for obs-only
    elif strategy == "D2-A":
        # gen-first: gen candidates first, then obs
        pool = gen_set | obs_set
        gen_ranked = rank_by_weight(gen_set, brand)
        obs_only = obs_set - gen_set
        ranked = gen_ranked + sorted(obs_only)
    elif strategy == "D2-B":
        # obs-first: obs candidates first, then gen
        pool = gen_set | obs_set
        obs_ranked = sorted(obs_set)
        gen_only = gen_set - obs_set
        gen_ranked = rank_by_weight(gen_only, brand)
        ranked = obs_ranked + gen_ranked
    elif strategy == "D2-C":
        # evidence-based: interleave by source, dedup
        pool = gen_set | obs_set
        ranked = []
        seen = set()
        # Alternate: obs, gen, obs, gen...
        obs_list = sorted(obs_set)
        gen_list = rank_by_weight(gen_set, brand)
        i, j = 0, 0
        while i < len(obs_list) or j < len(gen_list):
            if i < len(obs_list):
                if obs_list[i] not in seen:
                    ranked.append(obs_list[i])
                    seen.add(obs_list[i])
                i += 1
            if j < len(gen_list):
                if gen_list[j] not in seen:
                    ranked.append(gen_list[j])
                    seen.add(gen_list[j])
                j += 1
    elif strategy == "D2-D":
        # hybrid reserved-budget: 50% gen, 50% obs
        pool = gen_set | obs_set
        gen_budget = len(pool) // 2
        gen_ranked = rank_by_weight(gen_set, brand)[:gen_budget]
        obs_ranked = sorted(obs_set)[:len(pool) - gen_budget]
        ranked = gen_ranked + [d for d in obs_ranked if d not in set(gen_ranked)]
    else:
        pool = set()
        ranked = []

    # Dedup ranked
    seen = set()
    deduped = []
    for d in ranked:
        if d not in seen:
            deduped.append(d)
            seen.add(d)
    ranked = deduped

    # Compute recall@K
    result = {"pool_size": len(pool), "ranked_count": len(ranked)}
    for K in K_values:
        top_k = set(ranked[:K])
        hits = known & top_k
        result[f"recall@{K}"] = round(len(hits) / len(known), 4) if known else 0.0
        result[f"hits@{K}"] = len(hits)

    # MRR
    mrr = 0.0
    for idx, d in enumerate(ranked):
        if d in known:
            mrr = 1.0 / (idx + 1)
            break
    result["mrr"] = round(mrr, 4)

    return result


def main():
    rows = load_all()
    print(f"Loaded {len(rows)} total rows")

    brands = extract_brands(rows)
    sorted_brands = sorted(brands.items(), key=lambda x: -len(x[1]))[:30]
    print(f"Evaluating {len(sorted_brands)} brands")

    K_values = [8, 25, 50, 100, 250]
    strategies = ["D0", "D1", "D2-A", "D2-B", "D2-C", "D2-D"]

    # Build observation rows (all rows as "observations")
    obs_rows = rows

    all_results = {s: {"brands": {}, "aggregate": {}} for s in strategies}

    for brand, known in sorted_brands:
        gen_set = gen_candidates(brand)
        obs_set = obs_candidates(brand, obs_rows)

        for strategy in strategies:
            r = evaluate_strategy(strategy, brand, known, gen_set, obs_set, K_values)
            all_results[strategy]["brands"][brand] = r

    # Aggregate across brands
    for strategy in strategies:
        agg = {}
        for K in K_values:
            recalls = [all_results[strategy]["brands"][b][f"recall@{K}"]
                       for b in all_results[strategy]["brands"]]
            agg[f"recall@{K}"] = round(sum(recalls) / len(recalls), 4) if recalls else 0
            agg[f"hits@{K}"] = sum(all_results[strategy]["brands"][b][f"hits@{K}"]
                                   for b in all_results[strategy]["brands"])
        mrrs = [all_results[strategy]["brands"][b]["mrr"]
                for b in all_results[strategy]["brands"]]
        agg["mrr"] = round(sum(mrrs) / len(mrrs), 4) if mrrs else 0
        pools = [all_results[strategy]["brands"][b]["pool_size"]
                 for b in all_results[strategy]["brands"]]
        agg["avg_pool"] = round(sum(pools) / len(pools), 1) if pools else 0
        total_known = sum(len(brands[b]) for b in all_results[strategy]["brands"])
        agg["total_known"] = total_known
        agg["total_hits@250"] = agg.get("hits@250", 0)
        all_results[strategy]["aggregate"] = agg

    # Print summary table
    print(f"\n{'Strategy':<8} {'Pool':>8} {'R@8':>7} {'R@25':>7} {'R@50':>7} {'R@100':>7} {'R@250':>7} {'MRR':>7}")
    for s in strategies:
        a = all_results[s]["aggregate"]
        print(f"{s:<8} {a['avg_pool']:>8.0f} {a['recall@8']:>7.4f} {a['recall@25']:>7.4f} "
              f"{a['recall@50']:>7.4f} {a['recall@100']:>7.4f} {a['recall@250']:>7.4f} {a['mrr']:>7.4f}")

    out = OUT_DIR / "peep02c_comparison.json"
    with open(out, "w") as f:
        json.dump(all_results, f, indent=2)
    print(f"\nManifest written to {out}")


if __name__ == "__main__":
    main()
