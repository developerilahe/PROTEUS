"""Ownership-aware investigation eligibility. Never a threat scoring layer."""
from __future__ import annotations

from dataclasses import dataclass, replace

from tests.cp92e import brand, models

from . import ownership

ASSOCIATION_RANK = {"STRONG": 3, "MODERATE": 2, "WEAK": 1, "NONE": 0}
INVESTIGABLE_ASSOCIATION = frozenset({"STRONG", "MODERATE"})


@dataclass(frozen=True)
class SafetyDecision:
    domain: str
    lexical_association: str
    ownership_state: str
    reserved_name: bool
    investigation_eligible: bool
    conflict_flagged: bool
    threat_points: int
    reasons: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "domain": self.domain,
            "lexical_association": self.lexical_association,
            "ownership_state": self.ownership_state,
            "reserved_name": self.reserved_name,
            "investigation_eligible": self.investigation_eligible,
            "conflict_flagged": self.conflict_flagged,
            "threat_points": self.threat_points,
            "reasons": list(self.reasons),
        }


def assess(observation: models.CandidateObservation,
           official_domain: str,
           *,
           ownership_result: dict,
           independent_suspicious_evidence: bool = False) -> SafetyDecision:
    """Separate association, ownership, source and investigation eligibility."""
    association = brand.associate(observation, official_domain)
    state = ownership_result["state"]
    reserved = bool(ownership_result["reserved_name"])
    reasons: list[str] = []

    if state == ownership.CONFLICTED:
        return SafetyDecision(
            observation.domain, association, state, reserved,
            investigation_eligible=False, conflict_flagged=True,
            threat_points=0,
            reasons=("conflicting ownership evidence; not silently resolved",),
        )
    if state in {ownership.VERIFIED_OWNED, ownership.VERIFIED_AUTHORIZED}:
        reasons.append("verified owned or authorized; similarity is not unauthorized")
        eligible = False
    elif reserved:
        reasons.append("reserved/special-use name is not ownership evidence")
        eligible = False
    elif state == ownership.VERIFIED_NOT_OWNED:
        eligible = association in INVESTIGABLE_ASSOCIATION
        reasons.append(
            "verified not owned; lexical association alone permits investigation only"
            if eligible else "weak lexical association; not eligible from lexical alone"
        )
    else:
        eligible = False
        reasons.append("ownership unknown; retain as unverified candidate")

    if independent_suspicious_evidence and not eligible:
        eligible = True
        reasons.append("independent behavior/abuse evidence overrides ownership uncertainty")

    return SafetyDecision(
        domain=observation.domain,
        lexical_association=association,
        ownership_state=state,
        reserved_name=reserved,
        investigation_eligible=eligible,
        conflict_flagged=False,
        threat_points=0,
        reasons=tuple(reasons),
    )


def apply_batch(batch: models.DiscoveryBatch, official_domain: str,
                *, evidence: tuple[ownership.OwnershipEvidence, ...],
                now: str,
                suspicious_domains: frozenset[str] = frozenset()) -> dict:
    """Assess every observation with explicit ownership evidence."""
    results = []
    for item in batch.observations:
        result = ownership.classify(item.domain, evidence, now=now)
        decision = assess(
            item, official_domain, ownership_result=result,
            independent_suspicious_evidence=(
                item.domain in suspicious_domains
            ),
        )
        results.append({
            "observation": item.to_dict(),
            "ownership": result,
            "decision": decision.to_dict(),
        })
    return {
        "source_id": batch.source_id,
        "protected_domain": batch.protected_domain,
        "assessments": results,
        "calls_for_investigation": sum(
            1 for row in results if row["decision"]["investigation_eligible"]
        ),
        "automatic_threat_points": 0,
    }
