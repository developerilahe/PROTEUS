"""Experimental candidate attribution for DIE-05A.

Candidates are built only from typed observations plus an explicitly generated
set. Origin sets are unions, but they are *not* a vote count: generated,
user-supplied, ground-truth-seeded and unknown origins can never make a
candidate independently observed. Explicit negatives and failures never
introduce positive discovery. Ownership is carried as a separate, supplied
state and is never inferred from relevance, origin or threat data.

No network access, no production imports and no migrations are involved.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping

from .contracts import (
    EXPERIMENTAL_MODE,
    NON_DISCOVERY_ORIGINS,
    THREAT_VERDICT,
    DiscoveryCandidate,
    DiscoveryObservation,
    DiscoveryOrigin,
)
from .deduplication import ObservationGroup, group_observations
from .normalization import normalize_entity

__all__ = [
    "OWNERSHIP_STATES", "OBSERVED_STATUS", "GENERATED_ONLY_STATUS",
    "NO_POSITIVE_DISCOVERY_STATUS", "THREAT_VERDICT", "build_candidates",
    "classify_discovery",
]

OWNERSHIP_STATES: frozenset[str] = frozenset({
    "VERIFIED_OWNED", "VERIFIED_AUTHORIZED", "VERIFIED_NOT_OWNED",
    "CONFLICTED", "UNKNOWN",
})
OBSERVED_STATUS = "OBSERVED_CANDIDATE"
GENERATED_ONLY_STATUS = "GENERATED_ONLY"
NO_POSITIVE_DISCOVERY_STATUS = "NO_POSITIVE_DISCOVERY"


def _key_for_entity(value: str) -> tuple[Any, ...]:
    normalized = normalize_entity(value)
    return normalized.identity_key or ("raw", value)


def _canonical_for_generated(value: str) -> str:
    normalized = normalize_entity(value)
    return normalized.canonical_hostname or normalized.original


def _origins_for(group: ObservationGroup, generated: bool) -> frozenset[DiscoveryOrigin]:
    origins: set[DiscoveryOrigin] = set()
    for observation in group.observations:
        if observation.is_positive_observation:
            origins.add(observation.origin)
        elif observation.origin in NON_DISCOVERY_ORIGINS:
            # Provenance is retained for lineage, but this branch never adds a
            # positive discovery origin for negatives/failures.
            origins.add(observation.origin)
    if generated:
        origins.add(DiscoveryOrigin.GENERATED_HYPOTHESIS)
    return frozenset(origins)


def _status_for(
    origins: frozenset[DiscoveryOrigin],
    generated: bool,
    has_observations: bool,
    observations: tuple[DiscoveryObservation, ...] = (),
    mode: str = EXPERIMENTAL_MODE,
) -> str:
    # An origin union is lineage, not a vote: eligibility is decided per
    # observation, including validation, traceability, scope and temporality.
    if any(not item.eligibility_reasons(mode=mode) for item in observations):
        return OBSERVED_STATUS
    if generated:
        return GENERATED_ONLY_STATUS
    if has_observations:
        return NO_POSITIVE_DISCOVERY_STATUS
    return GENERATED_ONLY_STATUS


def classify_discovery(
    candidate: DiscoveryCandidate,
    *,
    generated_entities: Iterable[str] = (),
    prior_entities: Iterable[str] | None = None,
    mode: str | None = None,
) -> dict[str, Any]:
    """Return population-relative discovery labels, never global novelty."""
    return candidate.discovery_classification(
        generated_entities=frozenset(generated_entities),
        prior_entities=None if prior_entities is None else frozenset(prior_entities),
        mode=mode,
    )


def build_candidates(
    observations: Iterable[DiscoveryObservation],
    generated_entities: Iterable[str] = (),
    *,
    ownership_states: Mapping[str, str] | None = None,
    brand_matches: Mapping[str, Mapping[str, float]] | None = None,
) -> tuple[DiscoveryCandidate, ...]:
    """Build deterministic candidates from observations and a generated set."""
    groups = group_observations(observations)
    generated_values = tuple(generated_entities)
    known_keys = {group.identity_key for group in groups}
    generated_keys = {
        _key_for_entity(value) for value in generated_values
    }
    ownership_states = dict(ownership_states or {})
    brand_matches = dict(brand_matches or {})

    for entity, state in ownership_states.items():
        if state not in OWNERSHIP_STATES:
            raise ValueError(f"unknown ownership state for {entity!r}: {state!r}")

    specs: list[tuple[str, str, ObservationGroup | None, bool]] = []
    for group in groups:
        specs.append((
            group.canonical_key, group.canonical_key, group,
            group.identity_key in generated_keys,
        ))
    for key in generated_keys:
        if key in known_keys:
            continue
        canonical = _canonical_for_generated(next(
            value for value in generated_values if _key_for_entity(value) == key
        ))
        specs.append((canonical, canonical, None, True))

    candidates: list[DiscoveryCandidate] = []
    for canonical_entity, lookup_key, group, generated in specs:
        observations_for_entity = group.observations if group is not None else ()
        origins = _origins_for(group, generated) if group is not None else frozenset({
            DiscoveryOrigin.GENERATED_HYPOTHESIS
        })
        scores = dict(brand_matches.get(lookup_key, {}))
        brand_ids = frozenset(
            brand_id for brand_id, score in scores.items() if score > 0.0
        )
        ownership_state = ownership_states.get(lookup_key, "UNKNOWN")
        candidates.append(DiscoveryCandidate(
            canonical_entity=canonical_entity,
            registrable_domain=normalize_entity(canonical_entity).registrable_domain,
            origins=origins,
            source_ids=frozenset(
                observation.source_id for observation in observations_for_entity
            ),
            source_record_ids=frozenset(
                observation.source_record_id for observation in observations_for_entity
                if observation.source_record_id
            ),
            brand_ids=brand_ids,
            relevance_scores=scores,
            observations=tuple(observations_for_entity),
            ownership_state=ownership_state,
            status=_status_for(
                origins, generated, bool(observations_for_entity),
                tuple(observations_for_entity),
            ),
        ))
    return tuple(sorted(candidates, key=lambda candidate: candidate.canonical_entity))
