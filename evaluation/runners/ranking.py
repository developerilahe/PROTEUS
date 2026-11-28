"""B6 — ranking-strategy comparison at EQUAL verification budgets.

Every strategy is evaluated through the real VerificationScheduler. A strategy
that consumes more requests is never reported as strictly superior: comparisons
are suppressed unless budgets and actual requests used are identical.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Mapping

from ..adapters.baseline import (
    BaselineAdapter,
    GLOBAL_CANDIDATE_CAP,
    VERIFICATION_REQUEST_CAP,
    to_ascii,
)
from ..metrics import (
    RankedQuery,
    macro_average_v2,
    mean_reciprocal_rank,
    mrr_v1_legacy,
    mrr_v2_query_level,
    precision_at_k,
    precision_at_k_v2,
    recall_at_k,
)
from .generation import prepare_cases

# Both strategies are existing production orderings. No experimental ranker.
STRATEGIES: tuple[tuple[str, bool], ...] = (
    ("production_similarity", True),
    ("production_weight_order", False),
)
SELECTED_ACTIONS = frozenset({"reuse_evidence", "verify", "inspect"})


def _selected_ids(plan) -> list[str]:
    return [
        to_ascii(decision.domain).lower()
        for decision in plan.decisions
        if decision.action in SELECTED_ACTIONS
    ]


def run_ranking_suite(
    cases: Iterable,
    *,
    adapter: BaselineAdapter | None = None,
    budgets: Iterable[int] = (VERIFICATION_REQUEST_CAP,),
    brand_of: Mapping[str, str] | None = None,
    cap: int | None = None,
    ks: Iterable[int] | None = None,
) -> dict:
    """Run B6 offline; all strategies share the same candidate cap and budget."""
    adapter = adapter or BaselineAdapter()
    budgets = tuple(budgets)
    if not budgets:
        raise ValueError("at least one budget is required")
    cap = cap or GLOBAL_CANDIDATE_CAP
    ks = tuple(ks or (VERIFICATION_REQUEST_CAP, 20, 25, 50))
    prepared = prepare_cases(cases, brand_of=brand_of)
    per_budget: dict[str, dict] = {}

    for budget in budgets:
        per_brand: list[dict] = []
        query_mrr_values: dict[str, list] = {name: [] for name, _ in STRATEGIES}
        for brand, positives in prepared:
            positive_set = set(positives)
            brand_results = {}
            for strategy_name, rank_by_similarity in STRATEGIES:
                candidates = adapter.generate(
                    brand, cap=cap, rank=rank_by_similarity
                )
                generated_ids = {to_ascii(c.domain).lower() for c in candidates}
                plan = adapter.plan(candidates, max_requests=budget)
                selected = _selected_ids(plan)
                decisions = {
                    to_ascii(decision.domain).lower(): decision
                    for decision in plan.decisions
                }
                lost = []
                for positive in sorted(positive_set):
                    if positive not in generated_ids:
                        lost.append({"domain": positive, "reason": "NOT_GENERATED"})
                    elif positive not in selected:
                        decision = decisions.get(positive)
                        reason = (
                            "BUDGET_EXHAUSTED"
                            if decision is not None
                            and decision.action == "unverified_budget"
                            else "NOT_SELECTED"
                        )
                        lost.append({"domain": positive, "reason": reason})

                metrics = {
                    f"recall@{k}": recall_at_k(selected, positive_set, k).as_dict()
                    for k in ks
                }
                metrics.update({
                    f"precision@{k}": precision_at_k(selected, positive_set, k).as_dict()
                    for k in ks
                })
                metrics["mrr"] = mean_reciprocal_rank(selected, positive_set).as_dict()
                # DIE-04: query-level MRR counts zero-hit queries as 0. It is
                # reported separately from the legacy sum of reciprocal ranks
                # and never used to justify scheduling an individual rank-49 hit.
                rank_v2_query = [RankedQuery(brand, tuple(selected), frozenset(positive_set))]
                query_mrr = mrr_v2_query_level(rank_v2_query).as_dict()
                metrics["mrr_v2_query_level"] = query_mrr
                metrics["mrr_v1_legacy"] = mrr_v1_legacy(selected, positive_set).as_dict()
                query_mrr_values[strategy_name].append(query_mrr["value"])
                for k in ks:
                    for policy in ("requested_k", "returned"):
                        metrics[f"precision@{k}_v2_{policy}"] = precision_at_k_v2(
                            selected, positive_set, k, denominator_policy=policy
                        ).as_dict()
                counters = plan.counters.to_dict()
                brand_results[strategy_name] = {
                    "strategy": strategy_name,
                    "rank_by_similarity": rank_by_similarity,
                    "budget": budget,
                    "requests_used": counters["requests"],
                    "budget_exhausted": counters["budget_exhausted"],
                    "selected_count": len(selected),
                    "generated_count": len(candidates),
                    "metrics": metrics,
                    "counters": counters,
                    "relevant_lost_before_collection": lost,
                }
            per_brand.append({"brand": brand, "strategies": brand_results})

        # Suppress superiority claims unless every strategy used the same number
        # of requests at the same budget.
        request_counts = {
            name: {
                row["strategies"][name]["requests_used"]
                for row in per_brand
            }
            for name, _ in STRATEGIES
        }
        comparable = all(
            len(values) == 1 for values in request_counts.values()
        ) and len({
            next(iter(values)) for values in request_counts.values()
        }) == 1
        per_budget[str(budget)] = {
            "budget": budget,
            "equal_budget_across_strategies": True,
            "candidate_cap": cap,
            "requests_used": {
                name: sorted(values) for name, values in request_counts.items()
            },
            "comparable": comparable,
            "strictly_superior": {
                name: False for name, _ in STRATEGIES
            },
            "mrr_v2_macro_by_strategy": {
                name: macro_average_v2(values, unit="query").as_dict()
                for name, values in query_mrr_values.items()
            },
            "mrr_policy_note": (
                "Query-level MRR is descriptive only; no strategy is tuned or "
                "declared superior on the basis of a single rank-49 hit."
            ),
            "comparison_note": (
                "Strategies compared only at identical budgets and identical "
                "actual request counts; no strategy is presented as strictly "
                "superior on the basis of additional requests."
            ),
            "per_brand": per_brand,
        }

    report = {
        "suite": "B6",
        "status": "MEASURED_SYNTHETIC",
        "empirical_status": "NOT_CLAIMED",
        "strategies": [name for name, _ in STRATEGIES],
        "per_budget": per_budget,
        "budgets": {
            "configured": list(budgets),
            "candidate_cap": cap,
            "verification_request_cap": VERIFICATION_REQUEST_CAP,
        },
        "data_kind": "controlled-fixture",
    }
    json.dumps(report)
    return report


def run_v2(cases: Any, *args: Any, **kwargs: Any) -> dict:
    """DIE-04 entry point: B6 with separately labelled query-level MRR v2."""
    return run_ranking_suite(cases, *args, **kwargs)


__all__ = ["STRATEGIES", "SELECTED_ACTIONS", "run_ranking_suite", "run_v2"]
