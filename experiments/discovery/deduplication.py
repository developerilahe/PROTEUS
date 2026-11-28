"""Experimental deduplication and lineage for DIE-05A.

The five distinct cases are kept apart:

* ``DUPLICATE_RECORD`` - the exact same source record repeated.
* ``DUPLICATE_CANONICAL_ENTITY`` - different records that resolve to one
  canonical identity (a separate boolean dimension, not a merger of history).
* ``MULTIPLE_OBSERVATIONS`` - several records from one source/lineage.
* ``SHARED_UPSTREAM`` - different sources that trace to one upstream lineage.
* ``INDEPENDENT_SOURCES`` - several distinct upstream lineages.

All observations (including duplicates) stay in the group so temporal history
and source lineage are never discarded. Grouping uses only core.identity via
``normalization``; there is no second normalizer and no network access.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Iterable

from .contracts import DiscoveryObservation
from .normalization import normalize_observation

__all__ = [
    "DedupRelation", "ObservationGroup", "record_key", "is_duplicate_record",
    "is_duplicate_canonical", "classify", "group_observations", "independent_lineages",
]


class DedupRelation(str, Enum):
    SINGLE_OBSERVATION = "SINGLE_OBSERVATION"
    DUPLICATE_RECORD = "DUPLICATE_RECORD"
    DUPLICATE_CANONICAL_ENTITY = "DUPLICATE_CANONICAL_ENTITY"
    MULTIPLE_OBSERVATIONS = "MULTIPLE_OBSERVATIONS"
    SHARED_UPSTREAM = "SHARED_UPSTREAM"
    INDEPENDENT_SOURCES = "INDEPENDENT_SOURCES"


def record_key(observation: DiscoveryObservation) -> tuple[str, ...]:
    """Exact source-record identity; unrelated observations never collide."""
    return (
        observation.source_id,
        observation.source_record_id or "",
        observation.content_fingerprint or "",
        observation.snapshot_id or "",
        observation.observed_at or "",
        observation.availability_at or "",
        observation.collected_at or "",
        observation.observation_type.value,
        observation.outcome.value,
        observation.original_entity,
        observation.canonical_entity,
    )


def is_duplicate_record(
    left: DiscoveryObservation, right: DiscoveryObservation
) -> bool:
    return record_key(left) == record_key(right)


def is_duplicate_canonical(
    left: DiscoveryObservation, right: DiscoveryObservation
) -> bool:
    return _identity_key(left) == _identity_key(right)


def _identity_key(observation: DiscoveryObservation) -> tuple[Any, ...]:
    normalized = normalize_observation(observation)
    return normalized.identity_key or (
        "raw", normalized.canonical_entity or normalized.original
    )


def _timeline_key(observation: DiscoveryObservation) -> tuple[str, str, str, str]:
    return (
        _observed_time(observation) or "",
        observation.source_id,
        observation.source_record_id or "",
        observation.original_entity,
    )


def _observed_time(observation: DiscoveryObservation) -> str | None:
    for value in (
        observation.observed_at,
        observation.availability_at,
        observation.collected_at,
    ):
        if value:
            return value
    return None


def independent_lineages(group: "ObservationGroup") -> frozenset[str]:
    """Distinct upstream roots; an absent upstream means the source itself."""
    return frozenset(
        observation.upstream_source_id or observation.source_id
        for observation in group.observations
    )


def classify(observations: Iterable[DiscoveryObservation]) -> DedupRelation:
    """Classify one already-canonical group by its record/lineage shape."""
    items = tuple(observations)
    if not items:
        raise ValueError("cannot classify an empty observation group")
    if len(items) == 1:
        return DedupRelation.SINGLE_OBSERVATION
    if len({record_key(item) for item in items}) == 1:
        return DedupRelation.DUPLICATE_RECORD

    lineages = frozenset(
        item.upstream_source_id or item.source_id for item in items
    )
    sources = frozenset(item.source_id for item in items)
    if len(lineages) == 1:
        return (
            DedupRelation.MULTIPLE_OBSERVATIONS if len(sources) == 1
            else DedupRelation.SHARED_UPSTREAM
        )
    if len(sources) > 1:
        return DedupRelation.INDEPENDENT_SOURCES
    return DedupRelation.MULTIPLE_OBSERVATIONS


class ObservationGroup:
    """One canonical entity with its full, ordered observation history."""

    __slots__ = (
        "canonical_key", "identity_key", "observations", "relation",
        "duplicate_canonical_entity", "duplicate_record_keys", "source_ids",
        "upstream_source_ids", "source_record_ids", "first_seen", "last_seen",
    )

    def __init__(
        self,
        *,
        canonical_key: str,
        identity_key: tuple[Any, ...],
        observations: tuple[DiscoveryObservation, ...],
        relation: DedupRelation,
        duplicate_canonical_entity: bool,
        duplicate_record_keys: frozenset[tuple[str, ...]],
        source_ids: frozenset[str],
        upstream_source_ids: frozenset[str],
        source_record_ids: frozenset[str],
        first_seen: str | None,
        last_seen: str | None,
    ) -> None:
        self.canonical_key = canonical_key
        self.identity_key = identity_key
        self.observations = observations
        self.relation = relation
        self.duplicate_canonical_entity = duplicate_canonical_entity
        self.duplicate_record_keys = duplicate_record_keys
        self.source_ids = source_ids
        self.upstream_source_ids = upstream_source_ids
        self.source_record_ids = source_record_ids
        self.first_seen = first_seen
        self.last_seen = last_seen

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ObservationGroup):
            return NotImplemented
        return self.as_tuple() == other.as_tuple()

    def as_tuple(self) -> tuple[Any, ...]:
        return (
            self.canonical_key, self.identity_key, self.observations,
            self.relation, self.duplicate_canonical_entity,
            self.duplicate_record_keys, self.source_ids,
            self.upstream_source_ids, self.source_record_ids,
            self.first_seen, self.last_seen,
        )

    def __repr__(self) -> str:
        return (
            f"ObservationGroup(canonical_key={self.canonical_key!r}, "
            f"relation={self.relation.value}, observations={len(self.observations)})"
        )


def group_observations(
    observations: Iterable[DiscoveryObservation], *, private: bool = False
) -> tuple[ObservationGroup, ...]:
    """Group by canonical identity, preserving every record and its timeline."""
    buckets: dict[tuple[Any, ...], list[DiscoveryObservation]] = {}
    keys: dict[tuple[Any, ...], str] = {}
    for observation in observations:
        key = _identity_key(observation)
        buckets.setdefault(key, []).append(observation)
        if key not in keys:
            normalized = normalize_observation(observation, private=private)
            keys[key] = (
                normalized.canonical_hostname
                or normalized.canonical_entity
                or normalized.original
            )

    groups: list[ObservationGroup] = []
    for key, items in buckets.items():
        ordered = tuple(sorted(items, key=_timeline_key))
        times = [value for value in map(_observed_time, ordered) if value]
        seen_counts: dict[tuple[str, ...], int] = {}
        for item in ordered:
            seen_counts[record_key(item)] = seen_counts.get(record_key(item), 0) + 1
        duplicate_keys = frozenset(
            key for key, count in seen_counts.items() if count > 1
        )
        groups.append(ObservationGroup(
            canonical_key=keys[key],
            identity_key=key,
            observations=ordered,
            relation=classify(ordered),
            duplicate_canonical_entity=len(ordered) > 1,
            duplicate_record_keys=duplicate_keys,
            source_ids=frozenset(item.source_id for item in ordered),
            upstream_source_ids=frozenset(
                item.upstream_source_id or item.source_id for item in ordered
            ),
            source_record_ids=frozenset(
                item.source_record_id for item in ordered if item.source_record_id
            ),
            first_seen=min(times) if times else None,
            last_seen=max(times) if times else None,
        ))
    return tuple(sorted(groups, key=lambda group: (group.canonical_key, repr(group.identity_key))))
