"""H0-H8 equal-budget source-assisted discovery comparison.

No phishing recall is computed: live provider observations (2026-12) and the
retained benchmark labels have no compatible temporal basis. Reported
"relevance" is transparent brand resemblance only.
"""
from __future__ import annotations

import statistics
import time
import tracemalloc
from collections import Counter
from typing import Any, Mapping, Sequence

from core.permutations import generate
from experiments.discovery.contracts import BrandProfile

from .discovery import (
    OBSERVED_DOMAIN,
    PREDICTIVE_GENERATION,
    RELATED_DOMAIN,
    Attribution,
    Registry,
    generate_assisted,
    match_observations,
    observation_attributions,
    related_expansion,
    eligible_terms,
)
from .registry import (
    NRD_OBSERVATION, THREAT_INDICATOR, rank, source_neutral_score,
)

KS = (8, 25, 50, 100, 250)
CAPACITY = 2000
STRATEGIES = tuple(f"H{i}" for i in range(9))


def _generated_pool(
    profiles: Sequence[BrandProfile], *, assisted: Mapping[str, Any] | None = None,
    capacity: int = CAPACITY,
) -> tuple[Registry, dict[str, int]]:
    registry = Registry()
    counts: dict[str, int] = {}
    for profile in profiles:
        if assisted is None:
            identities = [c.ascii_form for c in generate(
                profile.primary_domain, max_candidates=capacity)]
            method = "production_predictive_generator"
        else:
            identities = generate_assisted(profile, assisted, capacity)
            method = "observation_assisted_predictive_generator"
        added = 0
        for hostname in identities:
            if registry.add(profile.brand_id, hostname, Attribution(
                source_id="predictive_generation", source_category=PREDICTIVE_GENERATION,
                source_record_id="", observed_at=None, acquired_at="",
                match_method=method, match_explanation="score=0.50 reason=predictive_hypothesis",
                evidence_ref="core.permutations.generate", source_permissions="EXPERIMENTAL",
                freshness="NOT_APPLICABLE",
            )):
                added += 1
        counts[profile.brand_id] = added
    return registry, counts


def _observed_registry(
    matched: Mapping[str, list[tuple[str, Any, str]]], source_category: str,
    source_permissions: str,
) -> Registry:
    registry = Registry()
    for brand_id, hostname, attribution in observation_attributions(
        matched, source_category, source_permissions):
        registry.add(brand_id, hostname, attribution)
    return registry


def _merge(*registries: Registry) -> Registry:
    result = Registry()
    for registry in registries:
        for candidate in registry.candidates():
            for attribution in candidate.attributions:
                result.add(candidate.brand_id, candidate.canonical_hostname, attribution)
        result.rejected.update(registry.rejected)
    return result


def strategy_pools(
    profiles: Sequence[BrandProfile],
    baseline: Registry,
    dnsniffer_matched: Mapping[str, list[tuple[str, Any, str]]],
    nrd_matched: Mapping[str, list[tuple[str, Any, str]]],
    patterns: Mapping[str, Any],
    related: Sequence[Any],
    *,
    reverse_matched: Mapping[str, list[tuple[str, Any, str]]] | None = None,
    threat_matched: Mapping[str, list[tuple[str, Any, str]]] | None = None,
) -> dict[str, Registry]:
    dnsniffer = _observed_registry(dnsniffer_matched, OBSERVED_DOMAIN,
                                   "DNSNIFFER_PUBLIC_READ_ONLY")
    nrd = _observed_registry(nrd_matched, NRD_OBSERVATION,
                             "WHOISDS_FREE_NRD_DOMAIN_ONLY")
    assisted_registry, _ = _generated_pool(profiles, assisted=patterns)
    related_registry = _observed_registry(
        match_observations(related, profiles), RELATED_DOMAIN, "PROVIDER_NAMED_RELATION")
    reverse = _observed_registry(reverse_matched or {}, OBSERVED_DOMAIN, "WHOISFREAKS_RESEARCH")
    threat = _observed_registry(threat_matched or {}, THREAT_INDICATOR, "RESEARCH_ONLY")
    observations = _merge(dnsniffer, reverse, nrd, threat)
    return {
        "H0": baseline,
        "H1": dnsniffer,
        "H2": reverse,
        "H3": nrd,
        "H4": threat,
        "H5": observations,
        "H6": _merge(baseline, observations),
        "H7": _merge(assisted_registry, dnsniffer),
        "H8": _merge(observations, assisted_registry, related_registry),
    }


def _snapshot(registry: Registry, baseline: Registry) -> dict[str, Any]:
    baseline_identities = baseline.identities()
    all_candidates = registry.candidates()
    new_identities = {c.canonical_hostname for c in all_candidates} - baseline_identities
    ranked = rank(all_candidates, k=250)
    selected = {str(k): [c.canonical_hostname for c in ranked[:k]] for k in KS}
    selected_candidates = {str(k): [c.as_dict() for c in ranked[:k]] for k in KS}
    source_counts = Counter()
    observed_ids = {c.canonical_hostname for c in all_candidates if c.observed}
    predicted_ids = {c.canonical_hostname for c in all_candidates
                     if PREDICTIVE_GENERATION in c.source_categories}
    for candidate in all_candidates:
        for category in candidate.source_categories:
            source_counts[category] += 1
    return {
        "pool": len(all_candidates),
        "raw_observations": sum(len(c.attributions) for c in all_candidates),
        "brand_matched": sum(c.observed for c in all_candidates),
        "new_vs_baseline": len(new_identities),
        "selected_at_k": {k: len(v) for k, v in selected.items()},
        "selected_candidates_at_k": selected_candidates,
        "source_contributions": dict(source_counts),
        "multiple_source_candidates": sum(
            len(c.source_ids - {"predictive_generation"}) > 1 for c in all_candidates),
        "independently_supported_brand_relevant": 0,
        "unique_identity_count": len(registry.identities()),
        "observed_identities": len(observed_ids),
        "predictive_membership_identities": len(predicted_ids),
        "predictive_only_identities": len(predicted_ids - observed_ids),
        "identity_union_check": len(observed_ids | predicted_ids) == len(registry.identities()),
        "selection_budget_scope": "GLOBAL across brand-candidate pairs",
        "per_brand_selected_at_k": {
            brand: {str(k): len(rank(registry.candidates(brand), k=k)) for k in KS}
            for brand in sorted({c.brand_id for c in all_candidates})
        },
        "provider_reported_associations": sum(c.reported_by_provider for c in all_candidates),
        "unknown_label": sum(not c.reported_by_provider for c in all_candidates),
        "ambiguous": sum(c.ambiguous for c in all_candidates),
        "corroboration_note": "multiple attributions are not independent confirmation",
        "relevance_definition": "transparent brand resemblance from M4 matcher; not maliciousness",
    }


def evaluate(
    profiles: Sequence[BrandProfile],
    dnsniffer_matched: Mapping[str, list[tuple[str, Any, str]]],
    nrd_matched: Mapping[str, list[tuple[str, Any, str]]],
    patterns: Mapping[str, Any],
    related: Sequence[Any],
) -> dict[str, Any]:
    tracemalloc.start()
    start = time.perf_counter()
    baseline, counts = _generated_pool(profiles)
    pools = strategy_pools(profiles, baseline, dnsniffer_matched, nrd_matched, patterns, related)
    results: dict[str, Any] = {}
    for name in STRATEGIES:
        strategy_start = time.perf_counter()
        results[name] = _snapshot(pools[name], baseline)
        results[name]["generation_by_brand"] = counts if name == "H0" else {}
        results[name]["seconds"] = round(time.perf_counter() - strategy_start, 6)
    elapsed = time.perf_counter() - start
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "schema": "hcd-results-v1",
        "capacity": CAPACITY,
        "k_values": list(KS),
        "profiles": len(profiles),
        "strategies": results,
        "runtime_seconds": round(elapsed, 6),
        "median_strategy_seconds": round(statistics.median(
            r["seconds"] for r in results.values()), 6),
        "peak_python_bytes": peak,
        "memory_scope": "tracemalloc Python allocations; not RSS",
        "incremental_coverage": {
            name: {
                "new_vs_baseline": results[name]["new_vs_baseline"],
                "selected_new_at_50": sum(
                    c.canonical_hostname not in baseline.identities()
                    for c in rank(pools[name].candidates(), k=50)),
                "selected_new_at_250": sum(
                    c.canonical_hostname not in baseline.identities()
                    for c in rank(pools[name].candidates(), k=250)),
            } for name in STRATEGIES
        },
        "label_policy": "no phishing recall/precision claim: provider observations are contemporaneous and benchmark labels are historical",
        "threat_verdict": "NO_THREAT_VERDICT",
        "production_change": False,
    }
