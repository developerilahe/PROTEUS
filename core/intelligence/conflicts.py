"""Explicit conflict handling for evidence observations (DIE-03).

Contradictions and temporal evolution are recorded separately, with each
source's value and time preserved. Unresolved contradictions are never collapsed
into a favorable result; they surface as required uncertainty.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from enum import Enum
from typing import Any, Iterable

from .evidence import (
    CONTRADICTION_WINDOW_HOURS,
    ContradictionKind,
    EvidenceObservation,
    VerificationDimension,
    _parse_timestamp,
)
from .provenance import normalize_scope_key, usable_evidence


class ConflictResolution(str, Enum):
    UNRESOLVED = "UNRESOLVED"
    TEMPORAL_EVOLUTION = "TEMPORAL_EVOLUTION"
    NON_COMPARABLE = "NON_COMPARABLE"


@dataclass(frozen=True)
class ConflictRecord:
    left: str
    right: str
    kind: ContradictionKind
    dimension: VerificationDimension
    reason: str
    resolution: ConflictResolution
    left_source: str
    right_source: str
    left_observed_at: str | None
    right_observed_at: str | None
    left_value: str | None
    right_value: str | None
    left_polarity: str
    right_polarity: str
    left_negative_kind: str | None
    right_negative_kind: str | None
    tenant_id: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "left": self.left,
            "right": self.right,
            "kind": self.kind.value,
            "dimension": self.dimension.value,
            "reason": self.reason,
            "resolution": self.resolution.value,
            "left_source": self.left_source,
            "right_source": self.right_source,
            "left_observed_at": self.left_observed_at,
            "right_observed_at": self.right_observed_at,
            "left_value": self.left_value,
            "right_value": self.right_value,
            "left_polarity": self.left_polarity,
            "right_polarity": self.right_polarity,
            "left_negative_kind": self.left_negative_kind,
            "right_negative_kind": self.right_negative_kind,
            "tenant_id": self.tenant_id,
        }


@dataclass(frozen=True)
class ConflictAnalysis:
    contradictions: tuple[ConflictRecord, ...]
    temporal_evolutions: tuple[ConflictRecord, ...]
    non_comparable_pairs: int
    unresolved_observation_ids: tuple[str, ...]

    @property
    def all_records(self) -> tuple[ConflictRecord, ...]:
        return self.contradictions + self.temporal_evolutions

    @property
    def uncertainty_required(self) -> bool:
        return bool(self.contradictions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contradictions": [item.to_dict() for item in self.contradictions],
            "temporal_evolutions": [item.to_dict() for item in self.temporal_evolutions],
            "non_comparable_pairs": self.non_comparable_pairs,
            "unresolved_observation_ids": list(self.unresolved_observation_ids),
            "uncertainty_required": self.uncertainty_required,
        }


def _pair_record(
    left: EvidenceObservation,
    right: EvidenceObservation,
    *,
    kind: ContradictionKind,
    reason: str,
    resolution: ConflictResolution,
) -> ConflictRecord:
    return ConflictRecord(
        left=left.observation_id,
        right=right.observation_id,
        kind=kind,
        dimension=left.dimension,
        reason=reason,
        resolution=resolution,
        left_source=left.upstream_source,
        right_source=right.upstream_source,
        left_observed_at=left.observed_at,
        right_observed_at=right.observed_at,
        left_value=left.value,
        right_value=right.value,
        left_polarity=left.evidence_polarity.value,
        right_polarity=right.evidence_polarity.value,
        left_negative_kind=(
            left.negative_kind.value if left.negative_kind else None
        ),
        right_negative_kind=(
            right.negative_kind.value if right.negative_kind else None
        ),
        tenant_id=left.tenant_id,
    )


def analyze_conflicts(
    observations: Iterable[EvidenceObservation],
    *,
    contradiction_window_hours: float = CONTRADICTION_WINDOW_HOURS,
) -> ConflictAnalysis:
    """Compare same-dimension observations without discarding either source."""
    ordered = tuple(observations)
    contradictions: list[ConflictRecord] = []
    temporal: list[ConflictRecord] = []
    unresolved: list[str] = []
    non_comparable = 0
    by_dimension: dict[VerificationDimension, list[EvidenceObservation]] = {}
    for obs in ordered:
        by_dimension.setdefault(obs.dimension, []).append(obs)
    # PIC-07: cache per-observation usability + normalized scope key once.
    # Pairwise scope normalization (IDNA encodes) dominated batch correlation
    # (measured 98% of pure processing at 500 records); semantics unchanged.
    _usable: dict[int, bool] = {}
    _scope_keys: dict[int, str] = {}
    for obs in ordered:
        _usable[id(obs)] = usable_evidence(obs)
        _scope_keys[id(obs)] = normalize_scope_key(
            obs.entity_scope, obs.scope_key, fallback_domain=obs.domain)

    def _same_scope_cached(left, right) -> bool:
        return bool(left.tenant_id == right.tenant_id
                    and left.entity_scope is right.entity_scope
                    and _scope_keys[id(left)] == _scope_keys[id(right)])

    for group in by_dimension.values():
        for index, left in enumerate(group):
            for right in group[index + 1:]:
                if not _usable[id(left)] or not _usable[id(right)]:
                    non_comparable += 1
                    continue
                if not _same_scope_cached(left, right):
                    non_comparable += 1
                    continue
                if left.evidence_type is not right.evidence_type:
                    continue
                if left.fingerprint == right.fingerprint:
                    continue
                if left.value == right.value and left.evidence_polarity is right.evidence_polarity:
                    continue
                left_at = _parse_timestamp(left.observed_at)
                right_at = _parse_timestamp(right.observed_at)
                if left_at is not None and right_at is not None:
                    delta = abs(left_at - right_at)
                    if delta > timedelta(hours=contradiction_window_hours):
                        temporal.append(_pair_record(
                            left, right,
                            kind=ContradictionKind.TEMPORAL_EVOLUTION,
                            reason="observations separated in time; may reflect change",
                            resolution=ConflictResolution.TEMPORAL_EVOLUTION,
                        ))
                        continue
                contradictions.append(_pair_record(
                    left, right,
                    kind=ContradictionKind.CONTRADICTORY,
                    reason="conflicting values or polarity from distinct upstream records",
                    resolution=ConflictResolution.UNRESOLVED,
                ))
                unresolved.extend((left.observation_id, right.observation_id))
    return ConflictAnalysis(
        contradictions=tuple(contradictions),
        temporal_evolutions=tuple(temporal),
        non_comparable_pairs=non_comparable,
        unresolved_observation_ids=tuple(dict.fromkeys(unresolved)),
    )
