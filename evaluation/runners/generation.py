"""B1 — generation Recall@K, MRR, volume, technique contribution and runtime.

All ranked lists come from the production generator through BaselineAdapter.
Every metric is emitted with its explicit numerator and denominator; Recall@K
denominator is the full positive set, never K.
"""
from __future__ import annotations

import itertools
import json
import time
from collections import Counter
from typing import Any, Iterable, Mapping

from ..adapters.baseline import BaselineAdapter, GLOBAL_CANDIDATE_CAP, to_ascii
from ..contracts import EvaluationRecord
from ..metrics import (
    RankedQuery,
    hit_rank_stats,
    macro_average,
    macro_average_v2,
    mean_reciprocal_rank,
    micro_average,
    mrr_v1_legacy,
    mrr_v2_query_level,
    recall_at_k,
)

DEFAULT_KS: tuple[int, ...] = (8, 20, 25, 50, 100, 250, 500, 1000, 2000)


def prepare_cases(
    cases: Iterable[EvaluationRecord | tuple[str, Iterable[str]]],
    brand_of: Mapping[str, str] | None = None,
) -> list[tuple[str, list[str]]]:
    """Accept EvaluationRecords or simple (brand, positive_domains) pairs."""
    brand_of = dict(brand_of or {})
    by_brand: dict[str, set[str]] = {}
    for item in cases:
        if isinstance(item, EvaluationRecord):
            key = item.brand_id or item.entity
            brand = brand_of.get(key, brand_of.get(item.entity, key))
            by_brand.setdefault(brand, set())
            if item.is_positive:
                entity = item.canonical_entity or item.entity
                by_brand[brand].add(to_ascii(entity).lower())
        else:
            brand, positives = item
            by_brand.setdefault(brand, set())
            by_brand[brand].update(to_ascii(value).lower() for value in positives)
    return [(brand, sorted(values)) for brand, values in sorted(by_brand.items())]


def run_generation_suite(
    cases: Iterable[EvaluationRecord | tuple[str, Iterable[str]]],
    *,
    adapter: BaselineAdapter | None = None,
    ks: Iterable[int] = DEFAULT_KS,
    brand_of: Mapping[str, str] | None = None,
    cap: int | None = None,
) -> dict:
    """Run B1 offline and return a JSON-serializable report."""
    adapter = adapter or BaselineAdapter()
    ks = tuple(ks)
    if not ks:
        raise ValueError("ks must not be empty")
    cap = cap or max(max(ks), GLOBAL_CANDIDATE_CAP)
    prepared = prepare_cases(cases, brand_of=brand_of)

    per_brand: list[dict] = []
    recall_rows: dict[int, list] = {k: [] for k in ks}
    mrr_rows: list[dict] = []
    query_list: list[RankedQuery] = []
    canonical_counts: Counter = Counter()
    contribution_counts: Counter = Counter()
    overlap_pairs: Counter = Counter()
    total_runtime_ms = 0.0
    total_ranking_ms = 0.0
    total_candidates = 0

    for brand, positives in prepared:
        positive_set = set(positives)
        started = time.perf_counter()
        candidates = adapter.generate(brand, cap=cap, rank=True)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        rank_started = time.perf_counter()
        adapter.rank(list(candidates), brand)
        ranking_ms = (time.perf_counter() - rank_started) * 1000.0

        ranked_ids = [to_ascii(candidate.domain).lower() for candidate in candidates]
        unique_ids = set(ranked_ids)
        brand_recall = {}
        for k in ks:
            result = recall_at_k(ranked_ids, positive_set, k).as_dict()
            brand_recall[f"recall@{k}"] = result
            recall_rows[k].append(result)
        brand_mrr = mean_reciprocal_rank(ranked_ids, positive_set).as_dict()
        # DIE-04: query-level MRR is the meaningful effectiveness statistic.
        # Legacy v1 (sum of retrieved reciprocal ranks) is kept only as a
        # separately labelled historical value; it is not used for tuning.
        query = RankedQuery(brand, tuple(ranked_ids), frozenset(positive_set))
        query_mrr = mrr_v2_query_level([query]).as_dict()
        legacy_mrr = mrr_v1_legacy(ranked_ids, positive_set).as_dict()
        mrr_rows.append(query_mrr)
        query_list.append(query)

        canonical: Counter = Counter()
        contributing: Counter = Counter()
        multi_technique = 0
        for candidate in candidates:
            canonical[candidate.technique] += 1
            techniques = adapter.contributing_techniques(candidate)
            contributing.update(techniques)
            if len(techniques) > 1:
                multi_technique += 1
            overlap_pairs.update(
                tuple(sorted(pair))
                for pair in itertools.combinations(sorted(techniques), 2)
            )
        canonical_counts.update(canonical)
        contribution_counts.update(contributing)
        total_runtime_ms += elapsed_ms
        total_ranking_ms += ranking_ms
        total_candidates += len(candidates)

        per_brand.append({
            "brand": brand,
            "positive_count": len(positive_set),
            "candidate_count": len(candidates),
            "unique_candidate_count": len(unique_ids),
            "global_cap_reached": len(candidates) >= cap,
            "recall": brand_recall,
            # metrics.mean_reciprocal_rank returns the SUM of reciprocal ranks.
            "mrr": brand_mrr,
            "mrr_v1_legacy": legacy_mrr,
            "mrr_v2_query_level": query_mrr,
            "runtime_ms": elapsed_ms,
            "ranking_ms": ranking_ms,
            "canonical_technique_counts": dict(sorted(canonical.items())),
            "contributing_technique_counts": dict(sorted(contributing.items())),
            "multi_technique_candidate_count": multi_technique,
        })

    micro = {
        f"recall@{k}": micro_average(
            [row["numerator"] for row in recall_rows[k]],
            [row["denominator"] for row in recall_rows[k]],
        ).as_dict()
        for k in ks
    }
    macro = {
        f"recall@{k}": macro_average(
            [row["value"] for row in recall_rows[k]]
        ).as_dict()
        for k in ks
    }
    report = {
        "suite": "B1",
        "status": "MEASURED_SYNTHETIC",
        "empirical_status": "NOT_CLAIMED",
        "kind": "generation_recall_not_detection_recall",
        "ks": list(ks),
        "cap": cap,
        "denominator_policy": (
            "Recall@K = distinct positives in ranked[:K] / all positives; "
            "Precision@K = hits / K; MRR value is the sum of reciprocal ranks "
            "as implemented in evaluation.metrics."
        ),
        "per_brand": per_brand,
        "micro_recall": micro,
        "macro_recall": macro,
        "mrr_v2": {
            "query_level": mrr_v2_query_level(query_list).as_dict(),
            "macro_over_queries": macro_average_v2(
                [row["value"] for row in mrr_rows], unit="query"
            ).as_dict(),
            "hit_rank_stats": hit_rank_stats(query_list),
            "comparability_note": (
                "v2 query-level MRR is not comparable with the v1 legacy sum of "
                "reciprocal ranks; no generation/scheduler setting is tuned "
                "against an individual rank-49 hit."
            ),
        },
        "budgets": {"generation_candidate_cap": cap},
        "data_kind": "controlled-fixture",
        "technique_contribution": {
            "canonical_counts": dict(sorted(canonical_counts.items())),
            "contributing_counts": dict(sorted(contribution_counts.items())),
            "overlap_pairs": [
                {"pair": list(pair), "count": count}
                for pair, count in sorted(overlap_pairs.items())
            ],
        },
        "volume": {
            "total_candidates": total_candidates,
            "max_per_brand": max((row["candidate_count"] for row in per_brand), default=0),
            "brands": len(per_brand),
        },
        "runtime_ms": {
            "generation_and_ranking_total": total_runtime_ms,
            "ranking_only_total": total_ranking_ms,
        },
    }
    # Fail loudly if a future edit introduces a non-JSON-serializable value.
    json.dumps(report)
    return report


def run_v2(cases: Any, *args: Any, **kwargs: Any) -> dict:
    """DIE-04 entry point: B1 with labelled query-level MRR v2 metrics."""
    return run_generation_suite(cases, *args, **kwargs)


__all__ = ["DEFAULT_KS", "prepare_cases", "run_generation_suite", "run_v2"]
