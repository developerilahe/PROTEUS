"""Conservative relationship evidence correlation (DIE-11).

Correlation prevents duplicate evidence from strengthening an edge. It never
merges contradictions, never averages values and never turns shared upstream
observations or repeated history persistence into independent corroboration.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable

from .contract import _tuple, _upper, _value
from .eligibility import RelationshipEligibilityDecision

CONTRIBUTION_PER_GROUP = 1


@dataclass(frozen=True)
class CorrelationGroup:
    """One upstream/capture group contributing at most one evidence unit."""

    group_id: str
    observation_ids: tuple[str, ...]
    upstream_source: str = "UNATTRIBUTED"
    signals: tuple[str, ...] = ()
    relationship_hints: tuple[str, ...] = ()
    independence: str = "SHARED_OR_UNKNOWN"
    contradictions: tuple[tuple[str, str], ...] = ()
    derived_from: tuple[str, ...] = ()
    contribution_count: int = CONTRIBUTION_PER_GROUP

    def __post_init__(self) -> None:
        object.__setattr__(self, "observation_ids", tuple(sorted(set(self.observation_ids))))
        object.__setattr__(self, "signals", tuple(sorted(set(self.signals))))
        object.__setattr__(self, "relationship_hints", tuple(sorted(set(self.relationship_hints))))
        object.__setattr__(self, "contradictions", tuple(sorted(set(self.contradictions))))
        object.__setattr__(self, "derived_from", tuple(sorted(set(self.derived_from))))
        object.__setattr__(self, "contribution_count", CONTRIBUTION_PER_GROUP)

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "observation_ids": list(self.observation_ids),
            "upstream_source": self.upstream_source,
            "signals": list(self.signals),
            "relationship_hints": list(self.relationship_hints),
            "independence": self.independence,
            "contradictions": [list(pair) for pair in self.contradictions],
            "derived_from": list(self.derived_from),
            "contribution_count": self.contribution_count,
        }


def _as_observation(item: Any) -> Any:
    return item.observation if isinstance(item, RelationshipEligibilityDecision) else item


def _observation_id(item: Any, index: int) -> str:
    if isinstance(item, RelationshipEligibilityDecision) and item.observation_id != "unknown":
        return item.observation_id
    found = _value(item, "observation_id") or _value(item, "fingerprint")
    return str(found) if found else f"unidentified-{index:04d}"


def _entity(observation: Any) -> str:
    return str(
        _value(observation, "canonical_entity") or _value(observation, "entity")
        or _value(observation, "domain") or _value(observation, "scope_key") or ""
    ).strip().lower().rstrip(".")


def _source(observation: Any) -> str:
    return str(
        _value(observation, "upstream_source") or _value(observation, "provider_id") or "UNATTRIBUTED"
    ).strip().lower()


def _polarity(observation: Any) -> str:
    return _upper(_value(observation, "evidence_polarity") or _value(observation, "polarity"))


def detect_contradictions(items: Iterable[Any]) -> tuple[tuple[str, str], ...]:
    observations = [_as_observation(item) for item in items]
    ids = [_observation_id(item, index) for index, item in enumerate(items)]
    by_claim: dict[tuple[str, str], list[int]] = {}
    for index, observation in enumerate(observations):
        by_claim.setdefault((_upper(_value(observation, "signal")), _entity(observation)), []).append(index)
    pairs: set[tuple[str, str]] = set()
    for indexes in by_claim.values():
        for position, left in enumerate(indexes):
            for right in indexes[position + 1:]:
                a, b = _polarity(observations[left]), _polarity(observations[right])
                if a != b and {a, b} <= {"POSITIVE", "NEGATIVE"}:
                    pairs.add(tuple(sorted((ids[left], ids[right]))))
    return tuple(sorted(pairs))


def group_observations(observations: Iterable[Any]) -> tuple[CorrelationGroup, ...]:
    """Collapse duplicate/co-captured evidence into deterministic groups."""
    items = tuple(observations)
    raw = [_as_observation(item) for item in items]
    ids = [_observation_id(item, index) for index, item in enumerate(items)]
    index_by_id: dict[str, int] = {}
    for index, observation_id in enumerate(ids):
        index_by_id.setdefault(observation_id, index)
    parent = list(range(len(items)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parent[max(left_root, right_root)] = min(left_root, right_root)

    by_source_group: dict[str, list[int]] = {}
    by_fingerprint: dict[str, list[int]] = {}
    by_certificate: dict[str, list[int]] = {}
    by_capture: dict[str, list[int]] = {}
    by_lineage: dict[str, list[int]] = {}
    by_signature: dict[tuple[str, ...], list[int]] = {}
    for index, observation in enumerate(raw):
        source_group = _upper(_value(observation, "observation_source_group"))
        if source_group:
            by_source_group.setdefault(source_group, []).append(index)
        fingerprint = _value(observation, "fingerprint")
        if fingerprint:
            by_fingerprint.setdefault(str(fingerprint), []).append(index)
        certificate = _value(observation, "certificate_fingerprint") or _value(observation, "cert_fingerprint")
        if certificate:
            by_certificate.setdefault(str(certificate), []).append(index)
        # SAN observations carry the certificate fingerprint they are listed in.
        san_cert = _value(observation, "san_of_certificate")
        if san_cert:
            by_certificate.setdefault(str(san_cert), []).append(index)
        capture = _value(observation, "capture_id") or _value(observation, "observation_group_id")
        if capture:
            by_capture.setdefault(str(capture), []).append(index)
        # Repeated persistence of one historical observation is not new evidence.
        lineage = _value(observation, "lineage_id") or _value(observation, "change_lineage_id")
        if lineage:
            by_lineage.setdefault(str(lineage), []).append(index)
        # IP + ASN from the same source/capture are one relationship.
        resource_group = _value(observation, "resource_group_id")
        if resource_group:
            by_capture.setdefault(str(resource_group), []).append(index)
        by_signature.setdefault(("SOURCE", _source(observation), _entity(observation)), []).append(index)
        for linked in _tuple(_value(observation, "correlated_with")):
            linked_index = index_by_id.get(linked)
            if linked_index is not None:
                union(index, linked_index)
        for derived in _tuple(_value(observation, "derived_from")):
            derived_index = index_by_id.get(derived)
            if derived_index is not None:
                union(index, derived_index)
    for indexes in (
        list(by_source_group.values()) + list(by_fingerprint.values())
        + list(by_certificate.values()) + list(by_capture.values())
        + list(by_lineage.values()) + list(by_signature.values())
    ):
        for index in indexes[1:]:
            union(indexes[0], index)

    components: dict[int, list[int]] = {}
    for index in range(len(items)):
        components.setdefault(find(index), []).append(index)

    contradictions = detect_contradictions(items)
    groups: list[CorrelationGroup] = []
    for indexes in components.values():
        member_ids = tuple(sorted({ids[index] for index in indexes}))
        member_observations = [raw[index] for index in indexes]
        signals = tuple(sorted({
            _upper(_value(observation, "signal")) or _upper(_value(observation, "evidence_type")) or "CONTEXT"
            for observation in member_observations
        } - {""}))
        hints = tuple(sorted({
            _upper(_value(observation, "relationship_type"))
            for observation in member_observations
            if _value(observation, "relationship_type")
        }))
        historical = any(
            _upper(_value(observation, "observation_freshness")) == "HISTORICAL"
            or _upper(_value(observation, "freshness")) == "HISTORICAL"
            for observation in member_observations
        )
        shared_group = any(
            _value(observation, "observation_source_group") for observation in member_observations
        )
        # Independence within a group would be self-contradictory; attribution
        # across *distinct* groups is what the engine counts as corroboration.
        independent = (
            not historical
            and not shared_group
            and any(
                _upper(_value(observation, "independence")) == "INDEPENDENT"
                for observation in member_observations
            )
        )
        independence = "INDEPENDENT" if independent else "SHARED_OR_UNKNOWN"
        within = tuple(sorted(pair for pair in contradictions if set(pair) <= set(member_ids)))
        derived = tuple(sorted({
            linked for observation in member_observations
            for linked in _tuple(_value(observation, "derived_from"))
        }))
        digest = hashlib.sha256("|".join(member_ids).encode("utf-8")).hexdigest()[:16]
        groups.append(CorrelationGroup(
            group_id="cg-" + digest,
            observation_ids=member_ids,
            upstream_source=sorted({_source(observation) for observation in member_observations})[0],
            signals=signals,
            relationship_hints=hints,
            independence=independence,
            contradictions=within,
            derived_from=derived,
        ))
    return tuple(sorted(groups, key=lambda group: (group.group_id, group.upstream_source)))


__all__ = [
    "CorrelationGroup",
    "CONTRIBUTION_PER_GROUP",
    "group_observations",
    "detect_contradictions",
]
