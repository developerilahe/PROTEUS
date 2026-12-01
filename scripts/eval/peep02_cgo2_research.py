"""Offline CGO2 internal diagnostics; consumes reconstructed training records only."""
import argparse
from collections import Counter
import json
from pathlib import Path
import statistics
import sys
import time
import tracemalloc

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.permutations import generate
from evaluation.generation_partitions import digest
from evaluation.generation_patterns import expand, fit, normalize_alias, scope, rank_features
from scripts.eval.peep02_cgo_ablation import gen_combined, CONFIGS

KS = (8, 25, 50, 100, 250)


def candidates(config, alias, budget, model):
    if config.startswith("CG"):
        from core.normalize import to_ascii, is_valid_domain
        return sorted({to_ascii(x) for x in CONFIGS[config](alias)
                       if is_valid_domain(to_ascii(x))})[:budget], {"order": "canonical lexical"}
    if config == "R7":
        pool = [c.ascii_form for c in generate(alias, max_candidates=budget)]
        return sorted(pool, key=lambda d: (-rank_features(d, alias, model)[0], d)), {}
    if config == "R0":
        return [c.ascii_form for c in generate(alias, max_candidates=budget)], {}
    if config == "R1":
        # Preserve old set-based expansion; enforce common budget after sorting.
        from core.normalize import to_ascii, is_valid_domain
        pool = {to_ascii(x) for x in gen_combined(alias, budget) if is_valid_domain(x)}
        return sorted(pool)[:budget], {"legacy_pool_before_common_cap": len(pool)}
    options = {
        "R3": dict(model=None, uniform=True, rerank=False),
        "R4": dict(model=model, uniform=True, rerank=False),
        "R5": dict(model=model, rerank=False),
        "R6": dict(model=model, adaptive=True, rerank=False),
        "R8": dict(model=model, rerank=True),
        "R9": dict(model=model, adaptive=True, rerank=True),
    }
    rows, trace = expand(alias, budget, **options[config])
    return [r["identity"] for r in rows], trace


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--records", required=True)
    parser.add_argument("--partition-manifest", required=True)
    parser.add_argument("--local-output", required=True)
    parser.add_argument("--aggregate", required=True)
    args = parser.parse_args()
    records = json.loads(Path(args.records).read_text())
    manifest = json.loads(Path(args.partition_manifest).read_text())
    if digest(records) != manifest["records_sha256"]:
        raise ValueError("record integrity mismatch")
    membership = [{"id": r["id"], "partition": r["partition"],
                   "group_hash": digest(r["domain"])} for r in records]
    if digest(membership) != manifest["membership_sha256"]:
        raise ValueError("membership integrity mismatch")
    train = [r for r in records if r["partition"] == "development"]
    counts = Counter(r["brand"] for r in train)
    profiles, excluded = {}, []
    for name in sorted(counts, key=lambda b: (-counts[b], b)):
        try:
            profiles[name] = normalize_alias(name)
        except ValueError:
            excluded.append(name)
        if len(profiles) == 30:
            break
    model = fit([r for r in train if r["brand"] in profiles])
    results, selections = [], {}
    configs = ("R0", "R1", "R3", "R4", "R5", "R6", "R7", "R8", "R9",
               *CONFIGS)
    # Validation is a single frozen R0/R9 comparison at the operational budget.
    for budget in (500, 1000, 2000, 5000):
        for config in configs:
            pools, traces = {}, {}
            start = time.perf_counter()
            for name, alias in profiles.items():
                pools[name], traces[name] = candidates(config, alias, budget, model)
                assert len(pools[name]) <= budget
                assert len(pools[name]) == len(set(pools[name]))
            elapsed = time.perf_counter() - start
            selections[f"{config}:{budget}"] = {"pools": pools, "traces": traces}
            for partition in ("development", "validation"):
                if partition == "validation" and (config not in {"R0", "R9"} or budget != 2000):
                    continue
                known = {b: {r["hostname"] for r in records
                             if r["brand"] == b and r["partition"] == partition}
                         for b in profiles}
                denominator = sum(map(len, known.values()))
                hits = Counter()
                reciprocal, scope_count, scoped_hits = 0.0, 0, Counter()
                per_brand = {}
                funnel = Counter()
                for name, pool in pools.items():
                    ranks = {d: i + 1 for i, d in enumerate(pool)}
                    scoped = {d for d in known[name] if scope(d, profiles[name]) in {"context", "lexical"}}
                    scope_count += len(scoped)
                    for d in known[name]:
                        rank = ranks.get(d)
                        funnel["not_generated_under_this_budget" if rank is None else
                               "ranked_below_250" if rank > 250 else "selected_at_250"] += 1
                        reciprocal += 1 / rank if rank else 0
                    for k in KS:
                        hits[k] += len(known[name] & set(pool[:k]))
                        scoped_hits[k] += len(scoped & set(pool[:k]))
                    per_brand[name] = {"positives": len(known[name]),
                                       "hits": len(known[name] & set(pool))}
                results.append({
                    "configuration": config, "budget": budget, "partition": partition,
                    "pool_pairs": sum(map(len, pools.values())),
                    "positive_pairs": denominator, "scope_pairs": scope_count,
                    "hits_before_ranking": sum(v["hits"] for v in per_brand.values()),
                    "hits_at_k": dict(hits),
                    "recall_at_k": {k: hits[k] / denominator if denominator else None for k in KS},
                    "scope_recall_at_k": {k: scoped_hits[k] / scope_count if scope_count else None for k in KS},
                    "mean_reciprocal_positive_rank": reciprocal / denominator if denominator else None,
                    "generation_and_ranking_seconds": elapsed, "failure_counts": dict(funnel),
                    "per_brand": per_brand,
                })
    # Frozen operational R9 performance; one warm-up, five measured repeats.
    def repeat():
        return {b: candidates("R9", a, 2000, model)[0] for b, a in profiles.items()}
    expected = repeat()
    timings = []
    for _ in range(5):
        start = time.perf_counter()
        actual = repeat()
        timings.append(time.perf_counter() - start)
        assert actual == expected
    tracemalloc.start()
    repeat()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    output = Path(args.local_output).resolve()
    if output.is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError("sensitive selections must stay outside Git")
    output.mkdir(parents=True, exist_ok=True)
    (output / "ordered_candidates.json").write_text(json.dumps(selections), encoding="utf-8")
    aggregate = {
        "status": "INTERNAL_TARGET_CONDITIONED_DIAGNOSTIC_NOT_ACCEPTANCE",
        "profile_limitation": "publisher target strings, not independently verified protected-brand profiles",
        "partition": {k: v for k, v in manifest.items() if k != "membership"},
        "profiles_hash": digest(profiles),
        "model": model, "model_fit_partition": "development",
        "brands": len(profiles), "excluded_ambiguous_or_punctuation_count": len(excluded),
        "scope": "frozen literal brand resemblance in registrable label; no compromised-domain inference",
        "missing_configurations": {"R2": "independent official-domain profiles unresolved"},
        "validation_policy": "preselected R0/R9 only at 2000; no tuning after validation",
        "results": results,
        "performance": {"warmups": 1, "repetitions": 5,
                        "median_seconds": statistics.median(timings),
                        "range_seconds": [min(timings), max(timings)],
                        "peak_python_allocated_bytes_separate_run": peak,
                        "ordered_output_bytes": (output / "ordered_candidates.json").stat().st_size},
        "final_test_access": 0, "final_test_predictions": 0,
    }
    Path(args.aggregate).write_text(json.dumps(aggregate, indent=2) + "\n", encoding="utf-8")
    for r in results:
        if r["budget"] == 2000:
            print(r["configuration"], r["partition"], r["positive_pairs"],
                  r["pool_pairs"], r["hits_before_ranking"], r["hits_at_k"])
    print(json.dumps(aggregate["performance"]))


if __name__ == "__main__":
    main()
