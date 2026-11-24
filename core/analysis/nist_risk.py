"""Standalone qualitative assessment of a brand-impersonation scenario."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from core.models import Finding


class Level(str, Enum):
    UNKNOWN = "unknown"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"


class ObservationKind(str, Enum):
    BENIGN_USE = "benign_use"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    HARMFUL_ACTIVITY = "harmful_activity"


@dataclass(frozen=True)
class Observation:
    kind: ObservationKind
    source: str
    detail: str

    def __post_init__(self) -> None:
        if not self.source.strip() or not self.detail.strip():
            raise ValueError("An observation requires a source and detail")


@dataclass(frozen=True)
class Judgment:
    level: Level
    rationale: str

    def __post_init__(self) -> None:
        if not self.rationale.strip():
            raise ValueError("A judgment requires a rationale")


@dataclass(frozen=True)
class Assessment:
    domain: str
    similarity_pct: int
    observations: tuple[Observation, ...]
    initiation: Judgment
    conditional_harm: Judgment
    likelihood: Judgment
    potential_impact: Judgment
    evidence_confidence: Judgment
    risk: Judgment
    priority: str
    uncertainties: tuple[str, ...]


_LEVELS = (Level.LOW, Level.MODERATE, Level.HIGH)
_MATRIX = (
    (Level.LOW, Level.LOW, Level.MODERATE),
    (Level.LOW, Level.MODERATE, Level.HIGH),
    (Level.MODERATE, Level.HIGH, Level.HIGH),
)
_UNASSESSED = Judgment(Level.UNKNOWN, "No organization-specific judgment supplied.")


def assess_nist_risk(
    finding: Finding,
    *,
    observations: tuple[Observation, ...] = (),
    conditional_harm: Judgment = _UNASSESSED,
    potential_impact: Judgment = _UNASSESSED,
) -> Assessment:
    """Assess one candidate using reviewed, current, subject-matched observations."""
    kinds = {item.kind for item in observations}
    adverse = kinds & {ObservationKind.SUSPICIOUS_ACTIVITY, ObservationKind.HARMFUL_ACTIVITY}
    conflict = bool(adverse and ObservationKind.BENIGN_USE in kinds)
    uncertainties = []
    if conflict:
        initiation = Judgment(Level.UNKNOWN, "Benign and adverse observations conflict.")
        uncertainties.append("Reconcile conflicting observations for the same scenario.")
    elif ObservationKind.HARMFUL_ACTIVITY in kinds:
        initiation = Judgment(Level.HIGH, "Reviewed evidence documents harmful activity.")
    elif adverse:
        initiation = Judgment(Level.MODERATE, "Reviewed evidence indicates suspicious activity.")
    elif ObservationKind.BENIGN_USE in kinds:
        initiation = Judgment(Level.LOW, "Reviewed evidence supports benign use.")
    else:
        initiation = Judgment(Level.UNKNOWN, "No reviewed observation establishes activity.")
        uncertainties.append("Initiation is unresolved. Similarity provides lexical context.")

    sources = {item.source.strip().casefold() for item in observations}
    if conflict or not sources:
        confidence = Judgment(Level.LOW, "Activity evidence is missing or conflicting.")
    elif any(
        len({item.source.strip().casefold() for item in observations if item.kind == kind}) >= 2
        for kind in kinds
    ):
        confidence = Judgment(Level.HIGH, "Multiple sources support the same observation category.")
    else:
        confidence = Judgment(Level.MODERATE, "No observation category has independent corroboration.")
        uncertainties.append("Seek independent corroboration of the observed activity.")

    if conditional_harm.level == Level.UNKNOWN:
        uncertainties.append("Exposure or safeguard effectiveness is unresolved.")
    if potential_impact.level == Level.UNKNOWN:
        uncertainties.append("Potential organizational consequences are unassessed.")

    if Level.UNKNOWN in (initiation.level, conditional_harm.level):
        likelihood = Judgment(Level.UNKNOWN, "Both initiation and conditional harm need ratings.")
    else:
        level = min((initiation.level, conditional_harm.level), key=_LEVELS.index)
        likelihood = Judgment(level, "Overall likelihood takes the lower of initiation and conditional harm.")

    if Level.UNKNOWN in (likelihood.level, potential_impact.level):
        risk = Judgment(Level.UNKNOWN, "Both overall likelihood and potential impact need ratings.")
        priority = "review"
    else:
        level = _MATRIX[_LEVELS.index(likelihood.level)][_LEVELS.index(potential_impact.level)]
        risk = Judgment(level, f"Risk matrix combines {likelihood.level.value} likelihood with "
                               f"{potential_impact.level.value} potential impact.")
        priority = {Level.LOW: "monitor", Level.MODERATE: "investigate", Level.HIGH: "urgent"}[level]

    return Assessment(
        domain=finding.candidate.domain,
        similarity_pct=finding.similarity_pct,
        observations=observations,
        initiation=initiation,
        conditional_harm=conditional_harm,
        likelihood=likelihood,
        potential_impact=potential_impact,
        evidence_confidence=confidence,
        risk=risk,
        priority=priority,
        uncertainties=tuple(uncertainties),
    )
