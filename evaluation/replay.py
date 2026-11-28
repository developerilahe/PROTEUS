"""Deterministic 19-stage funnel replay attribution (DIE-02).

Stage and reason-code vocabulary is evaluation-only. One trace has exactly one
mutually-exclusive primary loss: the first terminal event (rejected/failed/
skipped). Later terminal events, if supplied by an external adapter, are kept
only as optional secondary reasons. ``not_applicable`` is never a loss.

The vocabulary was derived from the production scan path documented in
``docs/intelligence/DIE_01_DETECTION_BASELINE_AND_FUNNEL_ANALYSIS.md`` and the
actual call sequence in ``app.py``. No new detection behavior is introduced.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Callable, Iterable, Mapping

from .contracts import EntityTrace, TraceEvent

STAGES: tuple[str, ...] = (
    "input",
    "normalize",
    "brand_association",
    "generation",
    "validation",
    "technique_cap",
    "dedup",
    "allowlist_gate",
    "ranking",
    "global_cap",
    "scheduler_plan",
    "budget_selection",
    "verification_attempt",
    "evidence_collection",
    "evidence_eligibility",
    "heuristic_finding",
    "classification",
    "persistence",
    "output",
)

REASON_CODES: frozenset[str] = frozenset({
    "UNKNOWN_REASON",
    "INPUT_ACCEPTED", "INPUT_REJECTED",
    "NORMALIZED", "NORMALIZATION_REJECTED",
    "BRAND_ASSOCIATED", "BRAND_MAPPING_UNAVAILABLE",
    "GENERATED", "NOT_GENERATED",
    "DOMAIN_VALID", "DOMAIN_INVALID",
    "TECHNIQUE_CAP_NOT_REACHED", "TECHNIQUE_CAP_EXCLUDED",
    "DEDUP_UNIQUE", "DEDUP_MERGED",
    "ALLOWLIST_CLEAR", "ALLOWLIST_SUPPRESSED",
    "RANKED", "RANK_UNAVAILABLE",
    "WITHIN_GLOBAL_CAP", "GLOBAL_CAP_EXCLUDED",
    "SCHEDULE_PLANNED", "SCHEDULE_UNAVAILABLE",
    "VERIFY_SELECTED", "NOT_SELECTED", "BUDGET_EXHAUSTED",
    "VERIFICATION_PLANNED", "EVIDENCE_REUSED", "VERIFICATION_SKIPPED",
    "EVIDENCE_OBSERVED", "EVIDENCE_UNOBSERVED", "EVIDENCE_INCONCLUSIVE",
    "EVIDENCE_UNAVAILABLE",
    "ELIGIBLE", "INELIGIBLE",
    "HEURISTIC_FINDING", "NO_HEURISTIC_FINDING",
    "CLASSIFIED_ESCALATED", "NOT_ESCALATED",
    "PERSISTED", "PERSISTENCE_CAP_DROPPED",
    "OUTPUT_EMITTED", "OUTPUT_SUPPRESSED",
    "UPSTREAM_LOSS",
})

TERMINAL_STATUSES: frozenset[str] = frozenset({"rejected", "failed", "skipped"})

# Reason codes that are losses, independent of the status an adapter chose.
LOSS_REASONS: frozenset[str] = frozenset({
    "INPUT_REJECTED", "NORMALIZATION_REJECTED", "BRAND_MAPPING_UNAVAILABLE",
    "NOT_GENERATED", "DOMAIN_INVALID", "TECHNIQUE_CAP_EXCLUDED",
    "ALLOWLIST_SUPPRESSED", "GLOBAL_CAP_EXCLUDED", "SCHEDULE_UNAVAILABLE",
    "NOT_SELECTED", "BUDGET_EXHAUSTED", "VERIFICATION_SKIPPED",
    "EVIDENCE_UNAVAILABLE", "EVIDENCE_INCONCLUSIVE", "EVIDENCE_UNOBSERVED",
    "INELIGIBLE", "NO_HEURISTIC_FINDING", "NOT_ESCALATED",
    "PERSISTENCE_CAP_DROPPED", "OUTPUT_SUPPRESSED",
})


def event_for_stage(
    stage: str, status: str, reason_code: str = "UNKNOWN_REASON", detail: str = ""
) -> TraceEvent:
    """Create a validated TraceEvent for one of the 19 canonical stages."""
    if stage not in STAGES:
        raise ValueError(f"unknown DIE stage: {stage}")
    if reason_code not in REASON_CODES:
        raise ValueError(f"unknown DIE reason code: {reason_code}")
    if status not in {
        "reached", "passed", "rejected", "skipped", "failed",
        "not_applicable", "not_observable",
    }:
        raise ValueError(f"unknown trace status: {status}")
    return TraceEvent(stage=stage, status=status, reason_code=reason_code, detail=detail)


def is_loss(event: TraceEvent) -> bool:
    """A terminal event is a loss only if its reason code is a loss code."""
    return event.status in TERMINAL_STATUSES and event.reason_code in LOSS_REASONS


def attribute_loss(trace: EntityTrace) -> dict:
    """Return the single primary loss and any optional secondary reasons.

    Primary = first terminal loss in stage order. Later losses are secondary
    only; they are never counted as separate primary attributions.
    """
    losses = [event for event in trace.events if is_loss(event)]
    if not losses:
        return {
            "entity_id": trace.entity_id,
            "primary_stage": None,
            "primary_reason": None,
            "secondary_reasons": [],
            "terminal": "passed",
        }
    primary = losses[0]
    return {
        "entity_id": trace.entity_id,
        "primary_stage": primary.stage,
        "primary_reason": primary.reason_code,
        "secondary_reasons": [event.reason_code for event in losses[1:]],
        "terminal": "lost",
    }


def _stage_index(trace: EntityTrace) -> dict[str, TraceEvent]:
    return {event.stage: event for event in trace.events}


def stage_aggregate(traces: Iterable[EntityTrace]) -> dict:
    """Per-stage reached/passed/terminal counts, retention and primary losses."""
    traces = list(traces)
    total = len(traces)
    status_counts: dict[str, Counter] = defaultdict(Counter)
    loss_at: Counter = Counter()
    for trace in traces:
        attribution = attribute_loss(trace)
        for event in trace.events:
            status_counts[event.stage][event.status] += 1
        if attribution["primary_stage"]:
            loss_at[attribution["primary_stage"]] += 1
    stages = []
    for stage in STAGES:
        counts = status_counts[stage]
        reached = counts["reached"] + sum(
            count for status, count in counts.items()
            if status not in {"not_applicable", "not_observable"}
        )
        stages.append({
            "stage": stage,
            "counts": dict(sorted(counts.items())),
            "reached": reached,
            "retained": counts["passed"] + counts["reached"],
            "retention": (counts["passed"] + counts["reached"]) / total if total else None,
            "primary_losses": loss_at[stage],
        })
    return {
        "total_traces": total,
        "stages": stages,
        "primary_loss_total": sum(loss_at.values()),
        "terminal_pass_total": total - sum(loss_at.values()),
    }


def grouped_report(
    traces: Iterable[EntityTrace],
    key_of: Callable[[EntityTrace], str],
) -> dict:
    """Aggregate stage retention/loss by an arbitrary group key."""
    groups: dict[str, list[EntityTrace]] = defaultdict(list)
    for trace in traces:
        groups[str(key_of(trace))].append(trace)
    return {
        group: stage_aggregate(group_traces)
        for group, group_traces in sorted(groups.items())
    }


def per_brand_report(
    traces: Iterable[EntityTrace], brand_of: Mapping[str, str]
) -> dict:
    return grouped_report(traces, lambda trace: brand_of.get(trace.entity_id, "UNKNOWN"))


def per_technique_report(
    traces: Iterable[EntityTrace], technique_of: Mapping[str, str]
) -> dict:
    return grouped_report(traces, lambda trace: technique_of.get(trace.entity_id, "UNKNOWN"))


def per_budget_report(
    traces: Iterable[EntityTrace], budget_of: Mapping[str, int]
) -> dict:
    return grouped_report(traces, lambda trace: str(budget_of.get(trace.entity_id, "UNKNOWN")))


def funnel_report(
    traces: Iterable[EntityTrace],
    *,
    brand_of: Mapping[str, str] | None = None,
    technique_of: Mapping[str, str] | None = None,
    budget_of: Mapping[str, int] | None = None,
) -> dict:
    """Full replay report; sum-to-total invariant is checked explicitly."""
    traces = list(traces)
    aggregate = stage_aggregate(traces)
    attributions = [attribute_loss(trace) for trace in traces]
    reason_counts: Counter = Counter(
        item["primary_reason"] for item in attributions if item["primary_reason"]
    )
    report = {
        "stage_aggregate": aggregate,
        "primary_reason_counts": dict(sorted(reason_counts.items())),
        "sum_to_total_pass": (
            aggregate["primary_loss_total"] + aggregate["terminal_pass_total"]
            == aggregate["total_traces"]
        ),
        "attributions": attributions,
    }
    if brand_of is not None:
        report["per_brand"] = per_brand_report(traces, brand_of)
    if technique_of is not None:
        report["per_technique"] = per_technique_report(traces, technique_of)
    if budget_of is not None:
        report["per_budget"] = per_budget_report(traces, budget_of)
    return report


__all__ = [
    "STAGES", "REASON_CODES", "TERMINAL_STATUSES", "LOSS_REASONS",
    "event_for_stage", "is_loss", "attribute_loss", "stage_aggregate",
    "grouped_report", "per_brand_report", "per_technique_report",
    "per_budget_report", "funnel_report", "EntityTrace",
]
