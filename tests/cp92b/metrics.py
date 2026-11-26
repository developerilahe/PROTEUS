"""CP9.2B comparison metrics. Candidate overlap is a workload measure, not a
maliciousness false-positive rate: generated domains are hypotheses only."""
from __future__ import annotations

from collections import Counter

from core.models import Candidate
from core.normalize import is_valid_domain

from tests.cp92a import metrics as base_metrics

RANK_CUTOFFS = (50, 100, 250, 500, 1000, 2000)


def evaluate_pool(
    pool: list[Candidate],
    official: str,
    positives: list[str],
    benign_domains: list[str],
) -> dict:
    domains = [item.domain for item in pool]
    index = {domain: rank for rank, domain in enumerate(domains)}
    ranks = [index.get(domain) for domain in positives]
    recall = {
        f"recall_at_{k}": base_metrics.recall_at(ranks, k)["recall"]
        for k in RANK_CUTOFFS
    }
    hits = [rank for rank in ranks if rank is not None]
    mrr = (
        sum(1.0 / (rank + 1) for rank in hits) / len(hits) if hits else None
    )
    overlap = [
        {"domain": domain, "rank": index[domain]}
        for domain in benign_domains if domain in index
    ]
    technique_hits = Counter(
        item.technique
        for item in pool
        if item.domain in set(positives)
    )
    return {
        "official_domain": official,
        "candidate_count": len(pool),
        "invalid_candidates": sum(1 for item in pool if not is_valid_domain(item.domain)),
        "duplicate_candidates": len(domains) - len(set(domains)),
        "technique_diversity": len({item.technique for item in pool}),
        "technique_counts": dict(sorted(Counter(item.technique for item in pool).items())),
        "positives": len(positives),
        "generated_positives": len(hits),
        "hit_techniques": dict(sorted(technique_hits.items())),
        "ranks": ranks,
        "mrr": mrr,
        "benign_overlap": overlap,
        **recall,
    }


def aggregate(pools: list[dict]) -> dict:
    """Aggregate per-brand evaluation pools with pooled recall@K."""
    totals: dict[str, dict] = {
        f"recall_at_{k}": {"hits": 0, "eligible": 0} for k in RANK_CUTOFFS
    }
    for pool in pools:
        for key, values in totals.items():
            recall = pool[key]
            if recall is None:
                continue
            values["eligible"] += pool["positives"]
            values["hits"] += round(recall * pool["positives"])
    result = {
        key: {
            "hits": values["hits"],
            "eligible": values["eligible"],
            "recall": base_metrics.safe_ratio(values["hits"], values["eligible"]),
            "ci95": base_metrics.wilson_interval(values["hits"], values["eligible"]),
        }
        for key, values in totals.items()
    }
    reciprocal = [
        1.0 / (rank + 1)
        for pool in pools for rank in pool["ranks"] if rank is not None
    ]
    result["mrr"] = sum(reciprocal) / len(reciprocal) if reciprocal else None
    result["candidate_count"] = sum(pool["candidate_count"] for pool in pools)
    result["invalid_candidates"] = sum(pool["invalid_candidates"] for pool in pools)
    result["duplicate_candidates"] = sum(pool["duplicate_candidates"] for pool in pools)
    result["generated_positives"] = sum(pool["generated_positives"] for pool in pools)
    result["benign_overlap"] = sum(len(pool["benign_overlap"]) for pool in pools)
    result["benign_overlap_best_rank"] = min(
        (item["rank"] for pool in pools for item in pool["benign_overlap"]),
        default=None,
    )
    technique_counts: Counter[str] = Counter()
    hit_techniques: Counter[str] = Counter()
    for pool in pools:
        technique_counts.update(pool["technique_counts"])
        hit_techniques.update(pool["hit_techniques"])
    result["technique_counts"] = dict(sorted(technique_counts.items()))
    result["hit_techniques"] = dict(sorted(hit_techniques.items()))
    result["brands"] = len(pools)
    return result
