"""Conservative evidence correlation (DIE-10).

Correlation only prevents duplicate credit. It never merges contradictions,
never averages values and never promotes shared upstream observations into
independent corroboration. Each upstream source group contributes exactly one
evidence contribution.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .eligibility import EligibilityDecision, _tuple, _upper, _value

CONTRIBUTION_PER_GROUP = 1


@dataclass(frozen=True)
class CorrelationGroup:
    """One upstream source group with at most one evidence contribution."""

    group_id: str
    upstream_source: str
    observation_ids: tuple[str, ...]
    signals: tuple[str, ...]
    dimensions: tuple[str, ...]
    independence: str
    contradictions: tuple[tuple[str, str], ...] = ()
    derived_from: tuple[str, ...] = ()
    contribution_count: int = CONTRIBUTION_PER_GROUP

    def __post_init__(self) -> None:
        object.__setattr__(self, "observation_ids", tuple(sorted(self.observation_ids)))
        object.__setattr__(self, "signals", tuple(sorted(set(self.signals))))
        object.__setattr__(self, "dimensions", tuple(sorted(set(self.dimensions))))
        object.__setattr__(self, "contradictions", tuple(sorted(self.contradictions)))
        object.__setattr__(self, "derived_from", tuple(sorted(set(self.derived_from))))
        object.__setattr__(self, "contribution_count", CONTRIBUTION_PER_GROUP)


def _as_observation(item: Any) -> Any:
    if isinstance(item, EligibilityDecision):
        return item.observation
    return item


def _observation_id(item: Any, index: int) -> str:
    if isinstance(item, EligibilityDecision) and item.observation_id != "unknown":
        return item.observation_id
    found = _value(item, "observation_id") or _value(item, "fingerprint")
    return str(found) if found else f"unidentified-{index:04d}"


def _entity(observation: Any) -> str:
    value = (
        _value(observation, "canonical_entity")
        or _value(observation, "entity")
        or _value(observation, "domain")
        or _value(observation, "scope_key")
        or ""
    )
    return str(value).strip().lower().rstrip(".")


def _source(observation: Any) -> str:
    return str(_value(observation, "upstream_source") or _value(observation, "provider_id") or "UNATTRIBUTED").strip().lower()


def _signature(observation: Any) -> tuple[str, ...]:
    """Source-level identity: every observation from one upstream source group
    contributes at most one piece of evidence, regardless of family or order."""
    return ("UPSTREAM", _source(observation))


def _polarity(observation: Any) -> str:
    value = _value(observation, "evidence_polarity") or _value(observation, "polarity")
    return _upper(value)


def detect_contradictions(items: Iterable[Any]) -> tuple[tuple[str, str], ...]:
    """Return stable id pairs whose observations disagree on the same claim."""
    observations = [_as_observation(item) for item in items]
    ids = [_observation_id(item, index) for index, item in enumerate(observations)]
    by_claim: dict[tuple[str, str], list[int]] = {}
    for index, observation in enumerate(observations):
        signal = _upper(_value(observation, "signal"))
        by_claim.setdefault((signal, _entity(observation)), []).append(index)
    pairs: set[tuple[str, str]] = set()
    for indexes in by_claim.values():
        for position, left in enumerate(indexes):
            for right in indexes[position + 1:]:
                left_obs, right_obs = observations[left], observations[right]
                left_polarity, right_polarity = _polarity(left_obs), _polarity(right_obs)
                if left_polarity != right_polarity and {left_polarity, right_polarity} <= {
                    "POSITIVE", "NEGATIVE"
                }:
                    pair = (ids[left], ids[right])
                    pairs.add(tuple(sorted(pair)))
    return tuple(sorted(pairs))


def group_observations(observations: Iterable[Any]) -> tuple[CorrelationGroup, ...]:
    """Collapse duplicate upstream evidence into deterministic source groups."""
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

    shared_groups: dict[str, list[int]] = {}
    fingerprints: dict[str, list[int]] = {}
    signatures: dict[tuple[str, ...], list[int]] = {}
    certificate_hosts: dict[str, list[int]] = {}
    for index, observation in enumerate(raw):
        source_group = _upper(_value(observation, "observation_source_group"))
        if source_group:
            shared_groups.setdefault(source_group, []).append(index)
        fingerprint = _value(observation, "fingerprint")
        if fingerprint:
            fingerprints.setdefault(str(fingerprint), []).append(index)
        signatures.setdefault(_signature(observation), []).append(index)
        if (
            _upper(_value(observation, "evidence_type")) == "CERTIFICATE_OBSERVATION"
            or _upper(_value(observation, "signal")) == "VALID_TLS"
        ):
            # Several certificates for one hostname are one relationship, even
            # when more than one certificate source reports them.
            certificate_hosts.setdefault(_entity(observation), []).append(index)
        for linked in _tuple(_value(observation, "correlated_with")):
            linked_index = index_by_id.get(linked)
            if linked_index is not None:
                union(index, linked_index)
        for derived in _tuple(_value(observation, "derived_from")):
            derived_index = index_by_id.get(derived)
            if derived_index is not None:
                union(index, derived_index)
    for indexes in (
        list(shared_groups.values()) + list(fingerprints.values())
        + list(signatures.values()) + list(certificate_hosts.values())
    ):
        for index in indexes[1:]:
            union(indexes[0], index)

    components: dict[int, list[int]] = {}
    for index in range(len(items)):
        components.setdefault(find(index), []).append(index)

    contradictions = detect_contradictions(items)
    contradiction_ids = {pair for pair in contradictions}
    groups: list[CorrelationGroup] = []
    for indexes in components.values():
        member_ids = tuple(sorted({ids[index] for index in indexes}))
        member_observations = [raw[index] for index in indexes]
        source = sorted({_source(observation) for observation in member_observations})[0]
        signals = tuple(sorted({
            _upper(_value(observation, "signal")) or "CONTEXT"
            for observation in member_observations
        }))
        dimensions = tuple(sorted({
            _upper(_value(items[index], "dimension")) for index in indexes
        } - {""}))
        independence = "INDEPENDENT" if all(
            _upper(_value(observation, "independence")) == "INDEPENDENT"
            for observation in member_observations
        ) else "SHARED_OR_UNKNOWN"
        within = tuple(
            sorted(pair for pair in contradictions if set(pair) <= set(member_ids))
        )
        derived = tuple(sorted({
            linked for observation in member_observations
            for linked in _tuple(_value(observation, "derived_from"))
        }))
        digest = hashlib.sha256("|".join(member_ids).encode("utf-8")).hexdigest()[:16]
        groups.append(CorrelationGroup(
            group_id="cg-" + digest,
            upstream_source=source,
            observation_ids=member_ids,
            signals=tuple(signal for signal in signals if signal),
            dimensions=dimensions,
            independence=independence,
            contradictions=within,
            derived_from=derived,
        ))
    return tuple(sorted(groups, key=lambda group: (group.group_id, group.upstream_source)))


__all__ = ["CorrelationGroup", "CONTRIBUTION_PER_GROUP", "group_observations", "detect_contradictions"]
