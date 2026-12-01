"""Build a finding from evidence collected after the initial eligibility gate.

DIE-04/GAP-002: website inspection may change finding eligibility. This helper
uses ONLY signals already produced by the authoritative assess_domain path;
it introduces no new weights or thresholds.
"""
from __future__ import annotations

from typing import Any, Mapping

from ..models import Candidate, DnsFacts, Finding, Signal


def finding_from_evidence_assessment(
    *,
    brand: str,
    candidate: Candidate,
    facts: DnsFacts | None,
    assessment: Mapping[str, Any],
) -> Finding | None:
    """Return a Finding when the evidence assessment has actionable signals."""
    raw = assessment.get("signals") or []
    signals: list[Signal] = []
    for item in raw:
        if isinstance(item, Signal):
            signals.append(item)
            continue
        if not isinstance(item, Mapping):
            continue
        signals.append(
            Signal(
                key=str(item.get("key") or "evidence_signal"),
                label=str(item.get("label") or "Observed evidence"),
                points=int(item.get("points") or 0),
                evidence=str(item.get("evidence") or ""),
                provenance=str(item.get("provenance") or "observed"),
            )
        )
    if not signals or sum(signal.points for signal in signals) <= 0:
        return None
    tier = str(assessment.get("severity") or "LOW")
    return Finding(
        brand=brand,
        candidate=candidate,
        facts=facts,
        signals=tuple(signals),
        tier=tier,
        similarity_pct=int(assessment.get("similarity_pct") or 0),
        mutation_type=str(candidate.rule or candidate.technique),
    )
