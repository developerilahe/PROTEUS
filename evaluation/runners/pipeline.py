"""B8 — offline replay of the production scan sequence with full stage tracing.

The replay runs inside ``offline_boundary()``. It calls production functions for
normalization, generation/dedup/ranking, scheduling, verification assessment and
heuristic finding generation. Missing provider evidence is explicitly declared
as a difference; production equivalence is never claimed while differences exist.
"""
from __future__ import annotations

import json
from collections import Counter
from typing import Any, Iterable, Mapping

from ..adapters.baseline import (
    BaselineAdapter,
    DISCOVERY_CANDIDATE_CAP,
    GLOBAL_CANDIDATE_CAP,
    VERIFICATION_REQUEST_CAP,
    should_emit_finding,
    to_ascii,
)
from ..offline import assert_no_live_collection, offline_boundary
from ..replay import STAGES, attribute_loss, funnel_report, is_loss
from .generation import prepare_cases

DIFFERENCES: tuple[str, ...] = (
    "No provider collection: facts, enrichment, threat-intel and inspection "
    "are unavailable offline, so eligibility is assessed with no observations.",
    "Ownership inventory is not consulted; only the caller-supplied allowlist "
    "is applied, matching app.py but not the domain_ownership service.",
    "Persistence is modeled as a boolean finding-emission decision; the 250 "
    "discovery-candidate retention cap is reported as a counter, not written.",
    "Brand-to-official mapping is the supplied brand string; dataset brand ids "
    "are not resolved through tests/cp92a/dataset.py.",
    "HTTP progress callbacks, caching and UI rendering are not replayed.",
    "app.py is never imported: its 250 retention constant is read from source "
    "via AST to avoid import-time side effects.",
    "Classification is reported as the production heuristic tier; escalation "
    "is not an emission gate in app.py and is not treated as one here.",
    "DIE-04 ownership integration is exercised separately by B7 through "
    "domain_ownership.integration; this B8 replay does not wire it into the "
    "funnel, so ownership-driven skips remain unrepresented here.",
    "Controlled observations are read from real production trace events; no "
    "provider response, inspection page or persistence write is created.",
)


OBSERVATION_KINDS: tuple[str, ...] = (
    "success", "failure", "ownership", "inspection",
    "findings", "persistence", "budget",
)

_KIND_STAGES: dict[str, tuple[str, ...]] = {
    "ownership": ("allowlist_gate",),
    "inspection": ("evidence_collection", "evidence_eligibility"),
    "findings": ("heuristic_finding", "classification"),
    "persistence": ("persistence", "output"),
    "budget": ("scheduler_plan", "budget_selection"),
}


def _controlled_observations(traces: Any) -> list[dict[str, Any]]:
    """Derive controlled observations from the real 19-stage trace events."""
    observations: list[dict[str, Any]] = []
    for trace in traces:
        for event in trace.events:
            kind: str | None = None
            if event.status == "passed" and event.reason_code in {
                "EVIDENCE_OBSERVED", "HEURISTIC_FINDING", "PERSISTED", "OUTPUT_EMITTED",
            }:
                kind = "success"
            elif is_loss(event):
                kind = "failure"
            else:
                for candidate, stages in _KIND_STAGES.items():
                    if event.stage in stages:
                        kind = candidate
                        break
            if kind is None:
                continue
            observations.append({
                "kind": kind,
                "entity_id": trace.entity_id,
                "stage": event.stage,
                "status": event.status,
                "reason_code": event.reason_code,
                "source": "controlled-production-trace-event",
                "controlled": True,
            })
    return observations


def stage_reconciliation(traces: Any) -> dict[str, Any]:
    """Reconcile stage counts against the total number of traced entities."""
    aggregate = {
        stage: sum(1 for trace in traces if any(e.stage == stage for e in trace.events))
        for stage in STAGES
    }
    total = len(traces)
    return {
        "stage_presence": aggregate,
        "stage_presence_total": sum(aggregate.values()),
        "expected_stage_presence_total": total * len(STAGES),
        "per_stage_reconciles": all(value == total for value in aggregate.values()),
        "traced_entities": total,
        "observation_kinds": list(OBSERVATION_KINDS),
        "note": (
            "Every traced entity has exactly one event per canonical stage; "
            "primary losses and terminal passes are mutually exclusive."
        ),
    }


def run_pipeline(
    cases: Iterable,
    *,
    adapter: BaselineAdapter | None = None,
    allowlist: Iterable[str] = (),
    brand_of: Mapping[str, str] | None = None,
    max_requests: int | None = None,
    cap: int | None = None,
) -> dict:
    """Replay the 19-stage funnel offline and return a JSON-serializable report."""
    assert_no_live_collection()
    adapter = adapter or BaselineAdapter()
    max_requests = VERIFICATION_REQUEST_CAP if max_requests is None else max_requests
    cap = cap or GLOBAL_CANDIDATE_CAP
    prepared = prepare_cases(cases, brand_of=brand_of)

    with offline_boundary():
        per_brand: list[dict] = []
        traces = []
        brand_of_entity: dict[str, str] = {}
        technique_of_entity: dict[str, str] = {}
        budget_of_entity: dict[str, int] = {}
        total_discovery_candidates = 0
        total_findings = 0

        for brand, positives in prepared:
            normalized = adapter.normalize_brand(brand)
            candidates = adapter.generate(normalized, cap=cap, rank=True)
            # Production ranking is already applied inside generate(); re-running
            # the same function verifies order stability without changing it.
            reranked_ids = [
                to_ascii(c.domain).lower()
                for c in adapter.rank(list(candidates), normalized)
            ]
            generated_ids = [to_ascii(c.domain).lower() for c in candidates]
            plan = adapter.plan(candidates, max_requests=max_requests)
            decisions = {
                to_ascii(decision.domain).lower(): decision
                for decision in plan.decisions
            }
            allowed = {to_ascii(name).lower() for name in allowlist}
            allowed.add(to_ascii(normalized).lower())

            brand_findings = 0
            brand_discovery = 0
            brand_traces = []
            for index, candidate in enumerate(candidates):
                entity_id = to_ascii(candidate.domain).lower()
                decision = decisions.get(entity_id)
                assessment = adapter.assess_selected(normalized, candidate, decision)
                selected = decision is not None and decision.action in {
                    "reuse_evidence", "verify", "inspect",
                }
                finding = (
                    adapter.heuristic(normalized, candidate, allowed)
                    if selected else None
                )
                emitted = (
                    finding is not None
                    and should_emit_finding(True, assessment)
                )
                if emitted:
                    brand_findings += 1
                else:
                    brand_discovery += 1

                trace = adapter.trace_candidate(
                    candidate,
                    brand=normalized,
                    rank=index,
                    total_generated=len(candidates),
                    decision=decision,
                    assessment=assessment,
                    finding=finding,
                    allowlist=allowed,
                    emitted=emitted,
                    cap=cap,
                    dedup_collision=len(adapter.contributing_techniques(candidate)) > 1,
                )
                traces.append(trace)
                brand_traces.append(trace)
                brand_of_entity[entity_id] = brand
                technique_of_entity[entity_id] = candidate.technique
                budget_of_entity[entity_id] = max_requests

            total_findings += brand_findings
            total_discovery_candidates += brand_discovery
            per_brand.append({
                "brand": brand,
                "normalized_brand": normalized,
                "positive_count": len(set(positives)),
                "generated_count": len(candidates),
                "rank_order_stable": generated_ids == reranked_ids,
                "findings_emitted": brand_findings,
                "discovery_candidates": brand_discovery,
                "requests_used": plan.counters.requests,
                "budget_exhausted": plan.counters.budget_exhausted,
                "primary_losses": {
                    stage: sum(
                        1 for trace in brand_traces
                        if attribute_loss(trace)["primary_stage"] == stage
                    )
                    for stage in (
                        "allowlist_gate", "global_cap", "budget_selection",
                        "evidence_eligibility", "classification", "output",
                    )
                },
            })

        observations = _controlled_observations(traces)
        report = {
            "suite": "B8",
            "status": "MEASURED_NOT_PRODUCTION_EQUIVALENT",
            "empirical_status": "NOT_CLAIMED",
            "production_equivalent": False,
            "differences": list(DIFFERENCES),
            "offline_boundary": "enforced",
            "constants": {
                "generation_cap": cap,
                "verification_requests": max_requests,
                "discovery_candidate_retention_cap": DISCOVERY_CANDIDATE_CAP,
            },
            "per_brand": per_brand,
            "totals": {
                "findings_emitted": total_findings,
                "discovery_candidates": total_discovery_candidates,
                "traces": len(traces),
            },
            "controlled_observations": observations,
            "controlled_observation_counts": {
                kind: sum(1 for item in observations if item["kind"] == kind)
                for kind in OBSERVATION_KINDS
            },
            "stage_reconciliation": stage_reconciliation(traces),
            "budgets": {
                "generation_cap": cap,
                "verification_requests": max_requests,
                "discovery_candidate_retention_cap": DISCOVERY_CANDIDATE_CAP,
            },
            "data_kind": "controlled-fixture",
            "replay": funnel_report(
                traces,
                brand_of=brand_of_entity,
                technique_of=technique_of_entity,
                budget_of=budget_of_entity,
            ),
        }
    json.dumps(report)
    return report


def run_v2(cases: Any, *args: Any, **kwargs: Any) -> dict:
    """DIE-04 entry point: B8 replay with controlled observations and reconciliation."""
    return run_pipeline(cases, *args, **kwargs)


__all__ = [
    "DIFFERENCES", "run_pipeline", "run_v2",
    "OBSERVATION_KINDS", "stage_reconciliation",
]
