"""Post-run aggregate diagnostics. No selection or tuning from validation."""
import argparse
from collections import Counter
import json
import math
import statistics
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evaluation.generation_partitions import digest
from evaluation.generation_patterns import fit, normalize_alias, scope, rank_features
from scripts.eval.peep02_cgo2_research import candidates


def wilson(hits, total):
    if not total:
        return None
    z = 1.96
    p = hits / total
    center = (p + z*z / (2*total)) / (1 + z*z / total)
    margin = z * math.sqrt(p*(1-p)/total + z*z/(4*total*total)) / (1+z*z/total)
    return [max(0, center-margin), min(1, center+margin)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--directory", required=True)
    parser.add_argument("--results", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    root = Path(args.directory)
    records = json.loads((root / "records.json").read_text())
    result = json.loads(Path(args.results).read_text())
    if digest(records) != result["partition"]["records_sha256"]:
        raise ValueError("record integrity mismatch")
    selections = json.loads((root / "results/ordered_candidates.json").read_text())
    profiles = {b: normalize_alias(b) for b in selections["R0:2000"]["pools"]}
    dev = [r for r in records if r["partition"] == "development" and r["brand"] in profiles]
    population = {}
    for p in ("development", "validation"):
        cohort = [r for r in records if r["partition"] == p]
        evaluated = [r for r in cohort if r["brand"] in profiles]
        population[p] = {
            "included_rows": len(cohort), "evaluated_rows": len(evaluated),
            "excluded_profile_rows": len(cohort) - len(evaluated),
            "unique_urls": len({r["url"] for r in evaluated}),
            "unique_hosts": len({r["hostname"] for r in evaluated}),
            "unique_domains": len({r["domain"] for r in evaluated}),
            "brand_host_pairs": len({(r["brand"], r["hostname"]) for r in evaluated}),
            "brand_domain_pairs": len({(r["brand"], r["domain"]) for r in evaluated}),
            "scope_rows": dict(Counter(scope(r["hostname"], profiles[r["brand"]]) for r in evaluated)),
        }
    allocation = []
    for budget in (500, 1000, 2000, 5000):
        uniform = selections[f"R4:{budget}"]
        fixed = selections[f"R5:{budget}"]
        adaptive = selections[f"R6:{budget}"]
        allocation.append({
            "budget": budget,
            "uniform_vs_fixed_changed_pools": sum(set(uniform["pools"][b]) != set(fixed["pools"][b]) for b in profiles),
            "fixed_vs_adaptive_changed_pools": sum(set(fixed["pools"][b]) != set(adaptive["pools"][b]) for b in profiles),
            "uniform_accepted": dict(sum((Counter(t["accepted"]) for t in uniform["traces"].values()), Counter())),
            "fixed_accepted": dict(sum((Counter(t["accepted"]) for t in fixed["traces"].values()), Counter())),
            "adaptive_accepted": dict(sum((Counter(t["accepted"]) for t in adaptive["traces"].values()), Counter())),
        })
    # Three brand-held-out development folds. No validation records enter fit.
    folds = []
    for fold in range(3):
        held = {b for b in profiles if int(digest(["brand-fold-v1", b]), 16) % 3 == fold}
        model = fit([r for r in dev if r["brand"] not in held])
        hits = total = 0
        for b in sorted(held):
            pool, _ = candidates("R9", profiles[b], 2000, model)
            known = {r["hostname"] for r in dev if r["brand"] == b}
            total += len(known)
            hits += len(known & set(pool[:250]))
        folds.append({"fold": fold, "held_out_brands": len(held),
                      "positive_pairs": total, "hits_at_250": hits})
    uncertainty = []
    for r in result["results"]:
        if r["configuration"] in {"R0", "R9"} and r["budget"] == 2000:
            uncertainty.append({
                "configuration": r["configuration"], "partition": r["partition"],
                "hits": r["hits_at_k"]["250"], "total": r["positive_pairs"],
                "wilson95_descriptive_only": wilson(r["hits_at_k"]["250"], r["positive_pairs"]),
            })
    ledger = [{"trial": i, "configuration": r["configuration"], "capacity": r["budget"],
               "partition": r["partition"], "k": [8, 25, 50, 100, 250],
               "purpose": "diagnostic_only" if r["budget"] == 5000 else "bounded_research"}
              for i, r in enumerate(result["results"], 1)]
    model = result["model"]
    pools = selections["R6:2000"]["pools"]
    def ranking_only():
        return {b: sorted(pool, key=lambda d: (-rank_features(d, profiles[b], model)[0], d))
                for b, pool in pools.items()}
    expected = ranking_only()
    assert expected == selections["R9:2000"]["pools"]
    timings = []
    for _ in range(5):
        start = time.perf_counter()
        assert ranking_only() == expected
        timings.append(time.perf_counter() - start)
    historical = {}
    for name in ("twint", "rakuten"):
        historical[name] = {
            "evaluated": name in profiles,
            "by_partition": {
                p: {"positive_pairs": len({r["hostname"] for r in records
                                          if r["brand"] == name and r["partition"] == p}),
                    "R0_pool_hits": next(r["per_brand"].get(name, {}).get("hits", 0)
                                         for r in result["results"] if r["configuration"] == "R0"
                                         and r["budget"] == 2000 and r["partition"] == p),
                    "R9_pool_hits": next(r["per_brand"].get(name, {}).get("hits", 0)
                                         for r in result["results"] if r["configuration"] == "R9"
                                         and r["budget"] == 2000 and r["partition"] == p)}
                for p in ("development", "validation")},
        }
    output = {
        "population": population, "allocation_differences": allocation,
        "development_brand_held_out_folds": folds,
        "rare_hit_intervals": uncertainty,
        "interval_limit": "Binomial descriptive intervals ignore domain/brand dependence; not an acceptance or superiority test.",
        "trial_ledger": ledger,
        "historical_hits": historical,
        "ranking_only_performance": {"warmups": 1, "repetitions": 5,
                                     "median_seconds": statistics.median(timings),
                                     "range_seconds": [min(timings), max(timings)]},
        "validation_reuse": "New internal split from historically inspected development; not an untouched benchmark.",
    }
    Path(args.output).write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"population": population, "allocation": allocation, "folds": folds}, indent=2))


if __name__ == "__main__":
    main()
