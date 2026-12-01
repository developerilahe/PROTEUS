"""B9 - operational efficiency measured only for in-process synthetic work.

Runtime and memory come from ``time.perf_counter`` and ``tracemalloc``. Request
and cache counters must be supplied explicitly (or come from controlled
scenario fixtures). No live provider latency or cost is claimed.
"""
from __future__ import annotations

import time
import tracemalloc
from typing import Any, Callable, Mapping

from ..contracts import EvaluationRecord
from ..metrics import MetricResult
from ..scenarios import inputs_for

suite_id = "B9"

COUNTER_KEYS = (
    "provider_requests", "cache_hits", "cache_misses", "timeouts",
    "budget_limit", "budget_used", "candidate_count",
)


def _metric(name: str, numerator: int, denominator: int) -> dict[str, Any]:
    return MetricResult(
        name,
        None if denominator == 0 else numerator / denominator,
        numerator,
        denominator,
        "zero_denominator" if denominator == 0 else "",
    ).as_dict()


def _fixture_counters(records: list[EvaluationRecord]) -> dict[str, int]:
    totals = {key: 0 for key in COUNTER_KEYS}
    for record in records:
        fixture = inputs_for(record).get("counters", {}) or {}
        for key in COUNTER_KEYS:
            totals[key] += int(fixture.get(key, 0))
    return totals


def run(records: list[EvaluationRecord], **kwargs: Any) -> dict[str, Any]:
    counters = dict(_fixture_counters(records))
    supplied: Mapping[str, Any] = kwargs.get("counters", {}) or {}
    for key in COUNTER_KEYS:
        if key in supplied:
            counters[key] = int(supplied[key])
    if "candidate_count" not in supplied and not any(
        "counters" in inputs_for(record) for record in records
    ):
        counters["candidate_count"] = len(records)

    workload: Callable[[], Any] | None = kwargs.get("workload")
    started_here = not tracemalloc.is_tracing()
    if started_here:
        tracemalloc.start()
    before_current, _ = tracemalloc.get_traced_memory()
    started_at = time.perf_counter()
    if workload is not None:
        workload()
    elapsed = time.perf_counter() - started_at
    after_current, after_peak = tracemalloc.get_traced_memory()
    if started_here:
        tracemalloc.stop()

    requests = counters["provider_requests"]
    budget_used = counters["budget_used"] or requests
    budget_limit = counters["budget_limit"]
    cache_total = counters["cache_hits"] + counters["cache_misses"]
    assumed_costs = dict(kwargs.get("assumed_costs", {}) or {})
    assumed_requests = kwargs.get("assumed_provider_requests")

    return {
        "suite_id": suite_id,
        "status": "MEASURED_OFFLINE",
        "empirical_status": "NOT_CLAIMED",
        "measurement_scope": (
            "In-process synthetic workload only. Elapsed time is local execution "
            "time, not provider or production scan latency."
        ),
        "live_latency_claimed": False,
        "live_collection_claimed": False,
        "runtime": {
            "elapsed_seconds_local_workload": elapsed,
            "live_provider_latency_seconds": None,
            "reason": "No live provider request was made by this suite.",
        },
        "memory": {
            "tracemalloc_current_bytes": max(0, after_current - before_current),
            "tracemalloc_peak_bytes": max(0, after_peak - before_current),
            "tracing_started_by_suite": started_here,
        },
        "candidates": {
            "candidate_count": counters["candidate_count"],
            "denominator": len(records),
        },
        "provider_requests": {
            "measured": requests,
            "assumed": None if assumed_requests is None else int(assumed_requests),
            "source": "explicit controlled fixture counters only",
        },
        "cache": {
            "hits": counters["cache_hits"],
            "misses": counters["cache_misses"],
            "hit_rate": _metric("cache_hit_rate", counters["cache_hits"], cache_total),
        },
        "timeouts": {
            "count": counters["timeouts"],
            "rate_of_requests": _metric("timeout_rate", counters["timeouts"], requests),
        },
        "budget": {
            "limit": budget_limit,
            "used": budget_used,
            "utilization": _metric("budget_utilization", budget_used, budget_limit),
        },
        "costs": {
            "measured": {
                "basis": "in-process counters; no monetary inference",
                "provider_requests": requests,
                "timeouts": counters["timeouts"],
                "budget_used": budget_used,
            },
            "assumed": {
                "basis": "caller-supplied assumption; never merged with measured values",
                "values": assumed_costs,
            },
        },
        "metrics": {
            "cache_hit_rate": _metric("cache_hit_rate", counters["cache_hits"], cache_total),
            "timeout_rate": _metric("timeout_rate", counters["timeouts"], requests),
            "budget_utilization": _metric("budget_utilization", budget_used, budget_limit),
        },
    }
