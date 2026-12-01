"""Aggregate audits over permitted development/validation and frozen outputs."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from core.identity import parse_domain_identity
from evaluation.generation_benchmark import load_partition, load_broad_records
from evaluation.generation_patterns import normalize_alias
from scripts.eval.peep02_cgo3_evaluate import technique, KS


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--external", required=True)
    parser.add_argument("--results", required=True)
    parser.add_argument("--benchmark", required=True)
    parser.add_argument("--profiles", required=True)
    parser.add_argument("--broad", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    external = Path(args.external)
    results = json.loads(Path(args.results).read_text())
    benchmark = json.loads(Path(args.benchmark).read_text())
    profile_bytes = Path(args.profiles).read_bytes()
    assert hashlib.sha256(profile_bytes).hexdigest() == benchmark["profiles_sha256"]
    profiles = {p["id"]: p for p in json.loads(profile_bytes)["profiles"]}
    pools = json.loads((external / "cgo3-ordered-candidates.json").read_text())
    dedicated = load_partition(external / "partitions/development.json", benchmark["partition_sha256"])
    expected = json.loads(Path("docs/peep/manifests/peep02_cgo2_partition_v1.json").read_text())
    all_broad = [{**r, "label": "phish"} for r in load_broad_records(args.broad, expected["records_sha256"])]
    broad = [r for r in all_broad if r["partition"] == "development"]
    cohort_rows = {
        ("A_broad", p): [r for r in all_broad if r["partition"] == p]
        for p in ("development", "validation")
    }
    cohort_rows["B_dedicated", "development"] = dedicated
    cohort_rows["B_dedicated", "validation"] = load_partition(
        external / "partitions/validation.json", benchmark["partition_sha256"])
    known, scoped = {}, {}
    for key, rows in cohort_rows.items():
        known[key], scoped[key] = defaultdict(set), defaultdict(set)
        for r in rows:
            if r["label"] == "phish" and r["brand"] in profiles:
                known[key][r["brand"]].add(r["hostname"])
                if technique(r["hostname"], profiles[r["brand"]]) in {"tld", "composition", "single_edit", "idn"}:
                    scoped[key][r["brand"]].add(r["hostname"])
    rank_metrics = []
    for trial in results["results"]:
        key = trial["benchmark"], trial["partition"]
        frozen = pools[f"{trial['benchmark']}:{trial['configuration']}:{trial['budget']}"]["pools"]
        scope_total = sum(map(len, scoped[key].values()))
        scope_hits = {str(k): sum(len(identities & set(frozen.get(b, [])[:k]))
                                  for b, identities in scoped[key].items()) for k in KS}
        reciprocal = 0
        for b, identities in known[key].items():
            ranks = {host: i+1 for i, host in enumerate(frozen.get(b, []))}
            first = min((ranks[h] for h in identities if h in ranks), default=None)
            reciprocal += 1/first if first else 0
        rank_metrics.append({
            **{k: trial[k] for k in ("benchmark", "partition", "configuration", "budget")},
            "scope_positive_pairs": scope_total, "scope_hits_at_k": scope_hits,
            "scope_recall_at_k": {k: v/scope_total if scope_total else None for k, v in scope_hits.items()},
            "query_level_brand_mrr": reciprocal/len(known[key]) if known[key] else None,
            "positive_level_reciprocal_rank": trial["mrr"],
            "per_technique_recall_at_250": {
                k: v["hits_at_250"]/v["positive_pairs"] for k, v in trial["per_technique"].items()},
        })
    changes = {}
    for name, rows in (("A_broad", broad), ("B_dedicated", dedicated)):
        changes[name] = []
        b0, b1 = pools[f"{name}:B0:2000"]["pools"], pools[f"{name}:B1:2000"]["pools"]
        for brand in sorted(b0):
            known = {r["hostname"] for r in rows if r["brand"] == brand and r["label"] == "phish"}
            target = next((r.get("published_target", brand) for r in rows if r["brand"] == brand), brand)
            try:
                original = normalize_alias(target)
            except ValueError:
                original = "INVALID_UNVERIFIED_REPRESENTATION"
            changes[name].append({
                "brand": brand, "target_conditioned_input": original,
                "official_input": profiles[brand]["official_primary_domain"], "positive_pairs": len(known),
                "R0_pool_hits": len(known & set(b0[brand])), "R2_pool_hits": len(known & set(b1[brand])),
                "R0_hits_at_250": len(known & set(b0[brand][:250])),
                "R2_hits_at_250": len(known & set(b1[brand][:250])),
                "R0_candidates": len(b0[brand]), "R2_candidates": len(b1[brand]),
            })
    components = defaultdict(set)
    for r in dedicated:
        if r["label"] == "phish" and r["brand"] in profiles:
            components[r["group_hash"]].add((r["brand"], r["hostname"]))
    zero = pools["B_dedicated:B0:2000"]["pools"]
    chosen = pools["B_dedicated:B8:2000"]["pools"]
    component_values = [
        (sum(int(h in chosen.get(b, [])[:250])-int(h in zero.get(b, [])[:250]) for b, h in pairs), len(pairs))
        for pairs in components.values()
    ]
    uncertainty = {"connected_components": len(components), "interval95": None}
    if len(components) < 5:
        uncertainty["status"] = "NOT_COMPUTABLE: fewer than five independent brand/domain components"
    else:
        rng, estimates = random.Random(42), []
        for _ in range(1000):
            sample = rng.choices(component_values, k=len(component_values))
            estimates.append(sum(n for n, d in sample)/sum(d for n, d in sample))
        estimates.sort()
        uncertainty.update(status="descriptive paired connected-component bootstrap",
                           interval95=[estimates[25], estimates[974]], repetitions=1000)
    benign = json.loads((external / "cesnet-benign-projection.json").read_text())
    benign_hosts = {identity.canonical_hostname for r in benign if r["hostname"]
                    and (identity := parse_domain_identity(r["hostname"])).registrable_domain}
    safeguards = {}
    for config in (f"B{i}" for i in range(9)):
        config_pools = pools[f"B_dedicated:{config}:2000"]["pools"]
        safeguards[config] = {
            "supplemental_publisher_benign_hostnames": len(benign_hosts),
            "benign_candidate_intersections": sum(len(set(v) & benign_hosts) for v in config_pools.values()),
            "official_primary_domain_intersections": sum(
                profiles[b]["official_primary_domain"] in v for b, v in config_pools.items()),
        }
        assert safeguards[config]["official_primary_domain_intersections"] == 0
    allocation = {}
    for name in ("A_broad", "B_dedicated"):
        traces = pools[f"{name}:B5:2000"]["traces"]
        allocation[name] = {
            "brands": len(traces),
            "tld_starved_brands": sum(t["accepted"]["tld"] == 0 for t in traces.values()),
            "minimum_tld_accepted_lower_bound_after_guard": min(
                t["accepted"]["tld"]-t["official_domain_rejected"] for t in traces.values()),
            "tld_reservation_shortfalls": sum(t["reservation_shortfall"]["tld"] for t in traces.values()),
            "all_family_reservation_shortfalls": sum(sum(t["reservation_shortfall"].values()) for t in traces.values()),
            "shortfall_policy": "bounded exhausted streams do not fabricate candidates; capacity is redistributed",
            "concentration_policy": "50% of requested budget slots; explicit relaxation on bounded exhaustion",
        }
    prior = json.loads(Path("docs/peep/manifests/peep02_cgo3_pre_guard_results.json").read_text())
    ledger = []
    for phase, run in (("pre_guard", prior), ("ownership_guard", results)):
        for item in run["results"]:
            ledger.append({k: item[k] for k in ("benchmark", "partition", "configuration", "budget")} | {"phase": phase})
        for item in run["ranking_ablations"]:
            ledger.append({"phase": phase, "kind": "ranking_disabled", "benchmark": item["benchmark"],
                           "configuration": item["configuration"], "budget": 2000})
        for item in run["brand_held_out_folds"]:
            ledger.append({"phase": phase, "kind": "brand_held_out", "fold": item["fold"], "budget": 2000})
    output = {
        "schema": "cgo3-audit-v1", "profile_changes": changes,
        "rank_metrics": rank_metrics,
        "mrr_definitions": {
            "results_mrr": "mean reciprocal positive rank, each missed positive contributes zero",
            "query_level_brand_mrr": "mean reciprocal first-positive rank over brands, missed brands contribute zero"},
        "observation_dates": {
            f"{key[0]}:{key[1]}": {"earliest": min((r["date"] for r in rows if r.get("date")), default=None),
                                  "latest": max((r["date"] for r in rows if r.get("date")), default=None)}
            for key, rows in cohort_rows.items()},
        "connected_component_uncertainty": uncertainty, "safeguards": safeguards,
        "allocation": allocation, "trial_ledger": ledger,
        "counter_scope": "invalid/duplicate counts cover experimental expansion only; production-internal pre-dedup counters unavailable",
        "pattern_gain_attribution": {
            "supported_compositions": len(results["learned_model"]["compositions"]),
            "same_B5_B7_pool_count": sum(set(pools["B_dedicated:B5:2000"]["pools"][b]) ==
                                       set(pools["B_dedicated:B7:2000"]["pools"][b])
                                       for b in pools["B_dedicated:B5:2000"]["pools"]),
            "interpretation": "No supported patterns: any B5/B7 selection difference is removal of the old prior in ranking, not learned naming effectiveness."
        },
        "artifact_integrity": {
            "DIE05D": "CRLF in experiment script and WhoisDS adapter",
            "DIE08": "43 HTML fixtures CRLF; all 172 fixture hashes match either original bytes or LF restoration",
            "DIE10": "CRLF in experiment script AND core.assessment.__init__ source hash",
            "DIE11": "CRLF in experiment script",
            "additional_identity_failure": "CRLF in vendored PSL/confusables; LF hashes exactly match manifest",
            "expected_hashes_changed": False, "line_ending_only_files": 50,
        },
        "label_limit": "Publisher-curated phishing URL/brand labels, not independently re-adjudicated attacker-owned registrations.",
    }
    Path(args.output).write_text(json.dumps(output, indent=2) + "\n")
    print(json.dumps({"uncertainty": uncertainty, "allocation": allocation, "safeguards": safeguards,
                      "trial_count_including_ablations": len(ledger)}, indent=2))


if __name__ == "__main__":
    main()
