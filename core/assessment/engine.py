"""Offline, deterministic unified assessment engine (DIE-10)."""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from .contract import UnifiedAssessment
from .correlation import group_observations
from .eligibility import EligibilityDecision, EvidenceEligibilityGate, _upper, _value
from .policy import AssessmentPolicy


class UnifiedAssessmentEngine:
    """Gate, correlate and assess supplied observations without any I/O."""

    def __init__(self, policy: AssessmentPolicy | None = None) -> None:
        self.policy = policy or AssessmentPolicy()

    def assess(
        self,
        observations: Iterable[Any],
        *,
        context: Mapping[str, Any],
    ) -> UnifiedAssessment:
        ctx = dict(context or {})
        supplied = tuple(observations or ())
        gate = EvidenceEligibilityGate()
        decisions = tuple(gate.evaluate(observation, context=ctx) for observation in supplied)
        eligible = tuple(decision for decision in decisions if decision.eligible)
        groups = group_observations(eligible)

        ctx["excluded_evidence"] = tuple(sorted(
            decision.observation_id for decision in decisions if not decision.eligible
        ))
        ctx["unavailable_evidence"] = tuple(sorted(
            decision.observation_id for decision in decisions
            if decision.use.value == "UNAVAILABLE"
        ))
        ctx["eligibility_reasons"] = {
            decision.observation_id: decision.reason_codes for decision in decisions
        }
        ctx.setdefault("current_observation_available", any(
            decision.eligible
            and (
                _upper(_value(decision.observation, "observation_freshness")) == "CURRENT"
                or _upper(_value(decision.observation, "freshness")) == "CURRENT"
            )
            for decision in decisions
        ))
        if not (ctx.get("entity") or ctx.get("canonical_entity") or ctx.get("domain")) and supplied:
            first = _value(supplied[0], "domain") or _value(supplied[0], "entity")
            if first:
                ctx["entity"] = str(first)
        ctx.setdefault("evaluated_at", "UNKNOWN")
        return self.policy.evaluate(eligible, groups, ctx)


__all__ = ["UnifiedAssessmentEngine"]
