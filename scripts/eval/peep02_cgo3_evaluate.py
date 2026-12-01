"""Frozen CGO3 offline experiments. Acceptance is not an accepted input."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import random
import statistics
import sys
import time
import tracemalloc

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.identity import parse_domain_identity
from core.lures import RISKY_TLDS, TYPO_TLDS
from core.permutations import generate, SUBDOMAIN_PARENTS
from evaluation.generation_allocation_guarded import allocate_guarded
from evaluation.generation_benchmark import load_partition, digest, load_broad_records
from evaluation.generation_learning import fit_patterns
from evaluation.generation_patterns import expand, normalize_alias, TLDS
from scripts.eval.peep02_cgo3_profiles import validate_registry

KS = (8, 25, 50, 100, 250)
CAPS = (500, 1000, 2000, 5000)
CONFIGS = tuple(f"B{i}" for i in range(8))


def technique(hostname, profile):
    identity = parse_domain_identity(hostname)
    if identity.registrable_domain != hostname:
        return "subdomain"
    if hostname == profile["official_primary_domain"]:
        return "official_domain"
    label = hostname.split(".")[0]
    if label.startswith("xn--"):
        return "idn"
    for alias in profile["dns_representations"]:
        if label == alias:
            return "tld"
        if alias in label:
            return "composition"
        # One-character edit relation is a naming descriptor, not a malicious label.
        if len(label) == len(alias) and sum(a != b for a, b in zip(label, alias)) <= 1:
            return "single_edit"
        short, long = sorted((label, alias), key=len)
        if len(long) - len(short) == 1 and any(long[:i] + long[i+1:] == short for i in range(len(long))):
            return "single_edit"
    return "unattributable_by_name"


def measure(rows, pools, profiles, baseline):
    known = defaultdict(set)
    benign = {r["hostname"] for r in rows if r["label"] == "benign"}
    for r in rows:
        if r["label"] == "phish" and r["brand"] in profiles:
            known[r["brand"]].add(r["hostname"])
    denominator = sum(map(len, known.values()))
    hits = Counter()
    per_brand, per_technique = {}, defaultdict(lambda: {"positive_pairs": 0, "hits_at_250": 0})
    scoped = scope_hits = pool_hits = incremental = displaced = 0
    reciprocal = 0.0
    paired = {}
    for brand, identities in known.items():
        pool = pools.get(brand, [])
        ranks = {d: i+1 for i, d in enumerate(pool)}
        selected = identities & set(pool[:250])
        previous = identities & set(baseline.get(brand, [])[:250])
        incremental += len(selected-previous)
        displaced += len(previous-selected)
        pool_hits += len(identities & ranks.keys())
        per_brand[brand] = {"positive_pairs": len(identities), "hits_at_250": len(selected),
                            "recall_at_250": len(selected)/len(identities)}
        paired[brand] = (len(selected)-len(previous), len(identities))
        for k in KS:
            hits[k] += len(identities & set(pool[:k]))
        for identity in identities:
            rank = ranks.get(identity)
            reciprocal += 1/rank if rank else 0
            category = technique(identity, profiles[brand])
            per_technique[category]["positive_pairs"] += 1
            per_technique[category]["hits_at_250"] += int(identity in selected)
            if category in {"tld", "composition", "single_edit", "idn"}:
                scoped += 1
                scope_hits += int(identity in selected)
    interval = None
    if len(paired) >= 2:
        rng, values = random.Random(42), list(paired.values())
        samples = []
        for _ in range(500):
            sample = rng.choices(values, k=len(values))
            samples.append(sum(v[0] for v in sample)/sum(v[1] for v in sample))
        samples.sort()
        interval = [samples[12], samples[487]]
    return {
        "positive_pairs": denominator, "scope_positive_pairs": scoped,
        "scope_hits_at_250": scope_hits, "scope_recall_at_250": scope_hits/scoped if scoped else None,
        "pool_hits": pool_hits, "pool_coverage": pool_hits/denominator if denominator else None,
        "hits_at_k": {str(k): hits[k] for k in KS},
        "recall_at_k": {str(k): hits[k]/denominator if denominator else None for k in KS},
        "mrr": reciprocal/denominator if denominator else None,
        "macro_recall_at_250": statistics.mean(v["recall_at_250"] for v in per_brand.values()) if per_brand else None,
        "per_brand": per_brand, "per_technique": dict(per_technique),
        "incremental_at_250": incremental, "displaced_at_250": displaced,
        "paired_brand_bootstrap_delta95": interval, "bootstrap_repetitions": 500,
        "uncertainty_limit": "resampling brands; sparse/connected groups limit inferential independence",
        "candidate_count": sum(map(len, pools.values())),
        "publisher_benign_pool_intersections": sum(len(set(pool) & benign) for pool in pools.values()),
        "official_domain_pool_intersections": sum(
            profiles[b]["official_primary_domain"] in pool for b, pool in pools.items()),
        "precision": "NOT_COMPUTABLE: unmatched candidates are unlabelled",
    }


def make_candidates(config, brand, target, profile, budget, old_model, learned, rerank=True):
    def eligible(pool, trace):
        retained = [d for d in pool if d != profile["official_primary_domain"]]
        trace["official_domain_rejected"] = len(pool)-len(retained)
        trace["allocated_before_eligibility"] = len(pool)
        return retained, trace
    if config in {"B0", "B2"}:
        try:
            alias = normalize_alias(target)
        except ValueError:
            return [], {"invalid_brand_representation": 1}
    else:
        alias = profile["dns_representations"][0]
    if config in {"B0", "B1"}:
        domain = alias if config == "B0" else profile["official_primary_domain"]
        return eligible([c.ascii_form for c in generate(domain, max_candidates=budget)], {})
    model = learned if config in {"B4", "B6", "B7"} else old_model
    options = {"model": model, "adaptive": config in {"B2", "B3", "B4"}, "rerank": rerank}
    if config != "B2":
        options.update(verified_alias=True, base_domain=profile["official_primary_domain"])
    if config in {"B5", "B7"}:
        options["allocator"] = allocate_guarded
    candidates, trace = expand(alias, budget, **options)
    return eligible([r["identity"] for r in candidates], trace)


def failure_funnel(rows, profiles, pools, diagnostic):
    reasons = Counter({k: 0 for k in (
        "MISSING_BRAND_PROFILE", "INVALID_BRAND_REPRESENTATION",
        "UNSUPPORTED_TRANSFORMATION_GRAMMAR", "UNSUPPORTED_TLD",
        "GENERATION_BUDGET_EXHAUSTED", "CANONICALIZATION_REJECTION",
        "ELIGIBILITY_REJECTION", "RANKING_EXCLUSION", "UNSUPPORTED_IDENTITY_SCOPE",
        "UNKNOWN", "SELECTED_AT_250")})
    local = []
    for brand, hostname in sorted({(r["brand"], r["hostname"]) for r in rows if r["label"] == "phish"}):
        profile = profiles.get(brand)
        pool = pools.get(brand, [])
        rank = pool.index(hostname)+1 if hostname in pool else None
        identity = parse_domain_identity(hostname)
        if profile is None:
            reason = "MISSING_BRAND_PROFILE"
        elif not identity.registrable_domain:
            reason = "CANONICALIZATION_REJECTION"
        elif hostname == profile["official_primary_domain"]:
            reason = "ELIGIBILITY_REJECTION"
        elif rank is not None:
            reason = "SELECTED_AT_250" if rank <= 250 else "RANKING_EXCLUSION"
        elif hostname in diagnostic.get(brand, []):
            reason = "GENERATION_BUDGET_EXHAUSTED"
        elif hostname != identity.registrable_domain and not any(
            hostname.endswith("." + parent) for parent in SUBDOMAIN_PARENTS
        ):
            reason = "UNSUPPORTED_IDENTITY_SCOPE"
        elif identity.public_suffix not in (
            set(TLDS) | set(RISKY_TLDS) | set(TYPO_TLDS) | {"com", "net", "org", "info", "biz", "io", "co", "tr", "az"}
            | {parse_domain_identity(profile["official_primary_domain"]).public_suffix}
        ):
            reason = "UNSUPPORTED_TLD"
        else:
            reason = "UNKNOWN"
        reasons[reason] += 1
        local.append({"brand": brand, "hostname": hostname, "rank": rank, "reason": reason,
                      "diagnostic_ceiling": 5000})
    assert sum(reasons.values()) == len(local)
    return {"positive_pairs": len(local), "counts": dict(reasons),
            "reachability_limit": "5000-candidate diagnostic only; UNKNOWN does not prove grammar impossibility"}, local


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--external", required=True)
    parser.add_argument("--profiles", required=True)
    parser.add_argument("--benchmark", required=True)
    parser.add_argument("--broad", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--frozen-selection", choices=("B1", "B3", "B4", "B5", "B6", "B7"))
    args = parser.parse_args()
    external = Path(args.external).resolve()
    if external.is_relative_to(Path(__file__).resolve().parents[2]):
        raise ValueError("candidate evidence must remain outside Git")
    manifest = json.loads(Path(args.benchmark).read_text())
    profile_raw = Path(args.profiles).read_bytes()
    if hashlib.sha256(profile_raw).hexdigest() != manifest["profiles_sha256"]:
        raise ValueError("profile freeze mismatch")
    profiles = {p["id"]: p for p in validate_registry(json.loads(profile_raw))["profiles"]}
    dedicated = {p: load_partition(external / "partitions" / (p+".json"), manifest["partition_sha256"])
                 for p in ("development", "validation")}
    old_result = json.loads(Path("docs/peep/manifests/peep02_cgo2_research_v1.json").read_text())
    broad_raw = load_broad_records(args.broad, old_result["partition"]["records_sha256"])
    broad = {p: [{**r, "label": "phish"} for r in broad_raw if r["partition"] == p]
             for p in ("development", "validation")}
    cohorts = {"A_broad": broad, "B_dedicated": dedicated}
    learned = fit_patterns(dedicated["development"], profiles)
    old_model = old_result["model"]
    results, caches, populations = [], {}, {}
    names_by_benchmark, targets_by_benchmark = {}, {}
    for name, partitions in cohorts.items():
        names = sorted({r["brand"] for rows in partitions.values() for r in rows
                        if r["label"] == "phish" and r["brand"] in profiles})
        names_by_benchmark[name] = names
        targets = {b: sorted({r.get("published_target", b) for rows in partitions.values()
                             for r in rows if r["brand"] == b})[0] for b in names}
        targets_by_benchmark[name] = targets
        populations[name] = {p: {
            "all_positive_pairs": len({(r["brand"], r["hostname"]) for r in rows if r["label"] == "phish"}),
            "profiled_positive_pairs": len({(r["brand"], r["hostname"]) for r in rows
                                           if r["label"] == "phish" and r["brand"] in profiles}),
            "profiled_brands": len({r["brand"] for r in rows if r["label"] == "phish" and r["brand"] in profiles}),
            "benign_rows": sum(r["label"] == "benign" for r in rows),
        } for p, rows in partitions.items()}
        for budget in CAPS:
            for config in CONFIGS:
                start = time.perf_counter()
                pools, traces = {}, {}
                for b in names:
                    pools[b], traces[b] = make_candidates(config, b, targets[b], profiles[b],
                                                         budget, old_model, learned)
                    assert len(pools[b]) <= budget and len(set(pools[b])) == len(pools[b])
                elapsed = time.perf_counter()-start
                caches[name, config, budget] = {"pools": pools, "traces": traces}
                baseline = caches[name, "B0", budget]["pools"]
                measurement = measure(partitions["development"], pools, profiles, baseline)
                measurement.update(benchmark=name, partition="development", configuration=config,
                                   budget=budget, seconds=elapsed,
                                   invalid_candidates=sum(t.get("invalid", 0) for t in traces.values()),
                                   official_domain_rejections=sum(t.get("official_domain_rejected", 0) for t in traces.values()),
                                   duplicate_attempts=sum(t.get("duplicates", 0) for t in traces.values()),
                                   allocation=dict(sum((Counter(t.get("accepted", {})) for t in traces.values()), Counter())))
                results.append(measurement)
    choices = [r for r in results if r["benchmark"] == "B_dedicated" and r["budget"] == 2000
               and r["configuration"] in {"B1", "B3", "B4", "B5", "B6", "B7"}]
    selected = args.frozen_selection or max(choices, key=lambda r: (r["recall_at_k"]["250"] or 0,
                                          r["macro_recall_at_250"] or 0,
                                          -r["candidate_count"], r["configuration"]))["configuration"]
    # B8 is a fresh execution of the development-selected configuration.
    for name, partitions in cohorts.items():
        names, targets = names_by_benchmark[name], targets_by_benchmark[name]
        for budget in CAPS:
            start = time.perf_counter()
            pools = {b: make_candidates(selected, b, targets[b], profiles[b], budget, old_model, learned)[0]
                     for b in names}
            elapsed = time.perf_counter()-start
            assert pools == caches[name, selected, budget]["pools"]
            caches[name, "B8", budget] = {"pools": pools}
            m = measure(partitions["development"], pools, profiles, caches[name, "B0", budget]["pools"])
            m.update(benchmark=name, partition="development", configuration="B8", budget=budget, seconds=elapsed)
            results.append(m)
        for config in ("B0", "B1", "B8"):
            m = measure(partitions["validation"], caches[name, config, 2000]["pools"], profiles,
                        caches[name, "B0", 2000]["pools"])
            m.update(benchmark=name, partition="validation", configuration=config, budget=2000)
            results.append(m)
    # Ranking ablations use fresh generation, with the same model/allocation.
    ranking = []
    for name, partitions in cohorts.items():
        for config in ("B3", "B5", "B6", "B7"):
            pools = {b: make_candidates(config, b, targets_by_benchmark[name][b], profiles[b],
                                       2000, old_model, learned, rerank=False)[0]
                     for b in names_by_benchmark[name]}
            assert all(set(pool) == set(caches[name, config, 2000]["pools"][b]) for b, pool in pools.items())
            m = measure(partitions["development"], pools, profiles, caches[name, "B0", 2000]["pools"])
            ranking.append({"benchmark": name, "configuration": config, "ranking": "disabled", **m})
    funnels = {}
    for name, partitions in cohorts.items():
        summary, local = failure_funnel(partitions["development"], profiles,
                                       caches[name, "B7", 2000]["pools"], caches[name, "B7", 5000]["pools"])
        funnels[name] = summary
        (external / (name+"-failure-traces.json")).write_text(json.dumps(local))
    # Cross-brand checks within dedicated development never fit their held-out brands.
    folds = []
    dev = dedicated["development"]
    for fold in range(3):
        held = {b for b in names_by_benchmark["B_dedicated"] if int(digest(["fold-v1", b]), 16) % 3 == fold}
        model = fit_patterns([r for r in dev if r["brand"] not in held], profiles)
        rows = [r for r in dev if r["brand"] in held]
        pools = {b: make_candidates("B7", b, targets_by_benchmark["B_dedicated"][b],
                                   profiles[b], 2000, old_model, model)[0] for b in held}
        folds.append({"fold": fold, **measure(rows, pools, profiles, {})})
    performance = {}
    for config in ("B1", "B3", "B5", "B7"):
        names = names_by_benchmark["B_dedicated"]
        def repeat():
            return {b: make_candidates(config, b, targets_by_benchmark["B_dedicated"][b],
                                       profiles[b], 2000, old_model, learned)[0] for b in names}
        expected, timings = repeat(), []
        for _ in range(5):
            start = time.perf_counter()
            assert repeat() == expected
            timings.append(time.perf_counter()-start)
        tracemalloc.start()
        repeat()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        performance[config] = {"warmups": 1, "repetitions": 5, "median_seconds": statistics.median(timings),
                               "range_seconds": [min(timings), max(timings)], "peak_python_bytes": peak}
    allocations = {}
    for name in cohorts:
        allocations[name] = {}
        for budget in CAPS:
            old = caches[name, "B3", budget]
            fixed = caches[name, "B5", budget]
            allocations[name][budget] = {
                "changed_pools": sum(set(old["pools"][b]) != set(fixed["pools"][b]) for b in old["pools"]),
                "old_tld_accepted": sum(t.get("accepted", {}).get("tld", 0) for t in old["traces"].values()),
                "reserved_tld_accepted": sum(t.get("accepted", {}).get("tld", 0) for t in fixed["traces"].values()),
                "reservation_shortfalls": sum(sum(t.get("reservation_shortfall", {}).values()) for t in fixed["traces"].values()),
                "concentration_relaxations": sum(t.get("concentration_relaxed", False) for t in fixed["traces"].values()),
            }
    raw = {f"{name}:{config}:{budget}": value for (name, config, budget), value in caches.items()}
    (external / "cgo3-ordered-candidates.json").write_text(json.dumps(raw))
    output = {
        "schema": "cgo3-results-v2-owned-domain-guard", "status": "RESEARCH_ONLY_NO_PROMOTION",
        "profiles_count": len(profiles), "profiles_sha256": manifest["profiles_sha256"],
        "population": populations, "learned_model": learned, "results": results,
        "B8_selection": {"configuration": selected, "partition": "dedicated development",
                         "rule": "Recall250, macro Recall250, fewer candidates, deterministic configuration tie-break"},
        "validation_policy": "frozen B0/B1/B8 at 2000; pre/post ownership-guard executions recorded separately; no validation-driven selection",
        "selection_frozen_from_prior_run": args.frozen_selection,
        "ranking_ablations": ranking, "allocation_differences": allocations,
        "failure_funnels": funnels, "brand_held_out_folds": folds, "performance": performance,
        "trial_count": len(results), "diagnostic_capacity": 5000,
        "scope_rule": "frozen official-alias composition/single-edit/TLD/IDN naming descriptors; not maliciousness labels",
        "budget_violations": 0, "original_final_test_access": False,
        "acceptance_predictions": 0, "final_test_predictions": 0,
    }
    Path(args.output).write_text(json.dumps(output, indent=2) + "\n")
    for r in results:
        if r["budget"] == 2000:
            print(r["benchmark"], r["partition"], r["configuration"], r["positive_pairs"],
                  r["scope_positive_pairs"], r["pool_hits"], r["hits_at_k"], flush=True)
    print("B8 selected:", selected)
    print("Pattern support:", json.dumps(learned))
    print("Allocation:", json.dumps(allocations))


if __name__ == "__main__":
    main()
