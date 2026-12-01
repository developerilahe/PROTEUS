#!/usr/bin/env python
"""PEEP-02-CGO2-A: Bounded Reachability Analyzer.

Determines whether eligible positives are reachable under the existing
transformation grammar at various generation budgets. Bounded search
does not prove mathematical impossibility.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from core.permutations import generate
from evaluation.generation_failure_tracer import canonicalize_hostname, normalize_brand

BUDGETS = [0, 500, 1000, 2000, 5000]  # 0 = production default (2000)


def analyze_reachability(positive: dict, brands: list[str], budgets: list[int] = BUDGETS) -> dict:
    """Analyze reachability of one positive at various budgets.

    known_domain used ONLY in isolated attribution after generation.
    """
    known_domain = canonicalize_hostname(positive.get("domain", "")).rstrip(".")
    brand = positive.get("brand", "")
    brand_input = normalize_brand(brand)

    if not brand_input or not known_domain:
        return {"known_domain": known_domain, "brand": brand,
                "reachability": "unknown", "reason": "missing brand or domain"}

    results = {}
    for budget in budgets:
        max_cands = 2000 if budget == 0 else budget
        try:
            cands = [c.domain.lower().rstrip(".") for c in generate(brand_input, max_candidates=max_cands)]
        except Exception:
            cands = []
        generated = len(cands)
        is_reachable = known_domain in cands
        # Check if reachable but omitted by budget
        try:
            unlimited = [c.domain.lower().rstrip(".") for c in generate(brand_input, max_candidates=999999)]
        except Exception:
            unlimited = cands
        reachable_unlimited = known_domain in unlimited

        if is_reachable:
            status = "reachable_and_generated"
        elif reachable_unlimited and not is_reachable:
            status = "reachable_omitted_by_budget"
        elif not reachable_unlimited:
            status = "not_reachable_under_tested_grammar"
        else:
            status = "unknown"

        results[str(budget if budget != 0 else "production")] = {
            "budget": max_cands,
            "generated_candidates": generated,
            "reachable": is_reachable,
            "reachable_unlimited": reachable_unlimited,
            "status": status,
        }

    return {
        "known_domain": known_domain,
        "brand": brand,
        "brand_input": brand_input,
        "per_budget": results,
    }


def run_reachability_analysis(positives: list[dict], budgets: list[int] = BUDGETS) -> dict:
    """Run reachability analysis on all positives."""
    results = []
    budget_summary = {str(b if b != 0 else "production"): {
        "total": 0, "reachable_and_generated": 0, "reachable_omitted_by_budget": 0,
        "not_reachable": 0, "unknown": 0, "actual_hits": 0
    } for b in budgets}

    for p in positives:
        r = analyze_reachability(p, [], budgets)
        results.append(r)
        for bkey, info in r.get("per_budget", {}).items():
            if bkey not in budget_summary:
                continue
            budget_summary[bkey]["total"] += 1
            status = info["status"]
            if status == "reachable_and_generated":
                budget_summary[bkey]["reachable_and_generated"] += 1
                budget_summary[bkey]["actual_hits"] += 1
            elif status == "reachable_omitted_by_budget":
                budget_summary[bkey]["reachable_omitted_by_budget"] += 1
            elif status == "not_reachable_under_tested_grammar":
                budget_summary[bkey]["not_reachable"] += 1
            else:
                budget_summary[bkey]["unknown"] += 1

    return {
        "total_positives": len(positives),
        "budgets": budgets,
        "budget_summary": budget_summary,
        "results": results,
        "note": "Bounded search does not prove mathematical impossibility. 'not_reachable_under_tested_grammar' means not found within tested bounds.",
    }
