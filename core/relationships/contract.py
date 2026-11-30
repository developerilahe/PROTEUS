"""Versioned, evidence-backed relationship contract (DIE-11).

Nothing in this module is a score, a probability, a threat verdict or a
common-control claim. Edges and clusters are descriptive associations with
explicit provenance, strength *categories* and machine-readable restrictions.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

RELATIONSHIP_ALGORITHM_VERSION = "die11-relationships-v1"
ALGORITHM_VERSION = RELATIONSHIP_ALGORITHM_VERSION
# Associations only: no campaign, no promotion, no calibration.
ENFORCEMENT = "SHADOW_EXPERIMENTAL"


def _value(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _upper(value: Any) -> str:
    return _text(value).upper()


def _norm(value: Any) -> str:
    return _text(value).lower().rstrip(".")


def _tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value else ()
    try:
        return tuple(_text(item) for item in value if _text(item))
    except TypeError:
        return (_text(value),) if _text(value) else ()


def _enum(enum_type: type[Enum], value: Any, default: Any) -> Enum:
    if isinstance(value, enum_type):
        return value
    text = _upper(str(getattr(value, "value", value)).split(".")[-1])
    try:
        return enum_type(text)
    except ValueError:
        return default


def _digest(prefix: str, parts: Any) -> str:
    raw = "\x1f".join(_text(part) for part in parts)
    return prefix + "-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


class EntityKind(str, Enum):
    DOMAIN = "DOMAIN"
    HOST = "HOST"
    IP = "IP"
    ASN = "ASN"
    CERTIFICATE = "CERTIFICATE"
    SAN = "SAN"
    NAMESERVER = "NAMESERVER"
    MAILSERVER = "MAILSERVER"
    FAVICON = "FAVICON"
    ASSET = "ASSET"
    DOM_SIGNATURE = "DOM_SIGNATURE"
    OCR_TEXT = "OCR_TEXT"
    URL = "URL"
    DESTINATION = "DESTINATION"
    CANONICAL_ENTITY = "CANONICAL_ENTITY"
    RESOURCE = "RESOURCE"


class Direction(str, Enum):
    FORWARD = "FORWARD"
    REVERSE = "REVERSE"
    BIDIRECTIONAL = "BIDIRECTIONAL"


class EdgeStatus(str, Enum):
    OBSERVED = "OBSERVED"
    HISTORICAL = "HISTORICAL"
    CONFLICTED = "CONFLICTED"
    UNKNOWN = "UNKNOWN"


class Strength(str, Enum):
    CONTEXTUAL_ASSOCIATION = "CONTEXTUAL_ASSOCIATION"
    LIMITED_ASSOCIATION = "LIMITED_ASSOCIATION"
    CORROBORATED_ASSOCIATION = "CORROBORATED_ASSOCIATION"
    DISTINCTIVE_TECHNICAL_ASSOCIATION = "DISTINCTIVE_TECHNICAL_ASSOCIATION"
    INDEPENDENTLY_DOCUMENTED_RELATIONSHIP = "INDEPENDENTLY_DOCUMENTED_RELATIONSHIP"
    UNKNOWN_OR_CONFLICTED = "UNKNOWN_OR_CONFLICTED"


STRENGTH_ORDER: tuple[Strength, ...] = (
    Strength.CONTEXTUAL_ASSOCIATION,
    Strength.LIMITED_ASSOCIATION,
    Strength.CORROBORATED_ASSOCIATION,
    Strength.DISTINCTIVE_TECHNICAL_ASSOCIATION,
    Strength.INDEPENDENTLY_DOCUMENTED_RELATIONSHIP,
)


def strength_rank(strength: Any) -> int:
    """Ordinal rank of a strength category; never a numeric risk score."""
    value = _enum(Strength, strength, Strength.UNKNOWN_OR_CONFLICTED)
    return STRENGTH_ORDER.index(value) if value in STRENGTH_ORDER else -1


def bounded_strength(*candidates: Any) -> Strength:
    """Weakest of the supplied ceilings, preserving UNKNOWN as weakest."""
    ranks = [strength_rank(item) for item in candidates]
    if not ranks or min(ranks) < 0:
        return Strength.UNKNOWN_OR_CONFLICTED
    return STRENGTH_ORDER[min(ranks)]


class ClusterCategory(str, Enum):
    INFRASTRUCTURE = "infrastructure"
    VISUAL_ASSET = "visual_asset"
    BEHAVIORAL = "behavioral"
    CORROBORATED_INVESTIGATION = "corroborated_investigation"
    INDEPENDENTLY_DOCUMENTED_CAMPAIGN = "independently_documented_campaign"


NON_CAMPAIGN_CATEGORIES = frozenset(
    item.value for item in ClusterCategory if item is not ClusterCategory.INDEPENDENTLY_DOCUMENTED_CAMPAIGN
)


class ClusterStatus(str, Enum):
    PROVISIONAL = "PROVISIONAL"
    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    HISTORICAL = "HISTORICAL"


def _enum_text(value: Any) -> str:
    return str(getattr(value, "value", value))


@dataclass(frozen=True)
class EntityRef:
    """Canonical, tenant-scoped reference to one entity or resource node."""

    kind: Any
    value: str
    canonical_scope: str = ""
    tenant_id: str = ""
    source: str = ""
    provenance: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", _enum(EntityKind, self.kind, EntityKind.RESOURCE))
        object.__setattr__(self, "value", _norm(self.value))
        object.__setattr__(self, "canonical_scope", _norm(self.canonical_scope))
        object.__setattr__(self, "tenant_id", _text(self.tenant_id))
        object.__setattr__(self, "source", _upper(self.source))
        object.__setattr__(self, "provenance", _upper(self.provenance))

    @property
    def key(self) -> str:
        """Stable identity: tenant + kind + canonical value (not source)."""
        return "|".join(
            (self.tenant_id, _enum_text(self.kind), self.value, self.canonical_scope)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": _enum_text(self.kind),
            "value": self.value,
            "canonical_scope": self.canonical_scope,
            "tenant_id": self.tenant_id,
            "source": self.source,
            "provenance": self.provenance,
            "key": self.key,
        }


@dataclass(frozen=True)
class RelationshipEdge:
    """One typed, evidence-backed association between two canonical refs."""

    relationship_id: str
    tenant_id: str
    source_entity: EntityRef
    target_entity: EntityRef
    relationship_type: Any
    direction: Any = Direction.FORWARD
    supporting_observation_ids: tuple[str, ...] = ()
    provenance: str = ""
    first_observed_at: str = "UNKNOWN"
    last_observed_at: str = "UNKNOWN"
    valid_from: str = "UNKNOWN"
    valid_to: str = "UNKNOWN"
    status: Any = EdgeStatus.OBSERVED
    strength: Any = Strength.UNKNOWN_OR_CONFLICTED
    correlation_group: tuple[str, ...] = ()
    contradictions: tuple[str, ...] = ()
    restrictions: tuple[str, ...] = ()
    algorithm_version: str = RELATIONSHIP_ALGORITHM_VERSION
    explanation: str = ""

    def __post_init__(self) -> None:
        from .taxonomy import RelationshipType  # local import: taxonomy imports contract

        object.__setattr__(self, "tenant_id", _text(self.tenant_id))
        object.__setattr__(
            self,
            "relationship_type",
            _enum(RelationshipType, self.relationship_type, RelationshipType.TEMPORALLY_ASSOCIATED),
        )
        object.__setattr__(self, "direction", _enum(Direction, self.direction, Direction.FORWARD))
        object.__setattr__(self, "status", _enum(EdgeStatus, self.status, EdgeStatus.UNKNOWN))
        object.__setattr__(
            self, "strength", _enum(Strength, self.strength, Strength.UNKNOWN_OR_CONFLICTED)
        )
        object.__setattr__(self, "supporting_observation_ids", tuple(sorted(set(_tuple(self.supporting_observation_ids)))))
        object.__setattr__(self, "correlation_group", tuple(sorted(set(_tuple(self.correlation_group)))))
        object.__setattr__(self, "contradictions", tuple(sorted(set(_tuple(self.contradictions)))))
        object.__setattr__(self, "restrictions", tuple(sorted(set(_tuple(self.restrictions)))))
        object.__setattr__(self, "provenance", _upper(self.provenance))
        for field in ("first_observed_at", "last_observed_at", "valid_from", "valid_to"):
            object.__setattr__(self, field, _text(getattr(self, field)) or "UNKNOWN")
        if not _text(self.relationship_id):
            object.__setattr__(self, "relationship_id", edge_id(
                tenant_id=self.tenant_id,
                source=self.source_entity,
                target=self.target_entity,
                relationship_type=self.relationship_type,
                direction=self.direction,
            ))

    def to_dict(self) -> dict[str, Any]:
        return {
            "relationship_id": self.relationship_id,
            "tenant_id": self.tenant_id,
            "source_entity": self.source_entity.to_dict(),
            "target_entity": self.target_entity.to_dict(),
            "relationship_type": _enum_text(self.relationship_type),
            "direction": _enum_text(self.direction),
            "supporting_observation_ids": list(self.supporting_observation_ids),
            "provenance": self.provenance,
            "first_observed_at": self.first_observed_at,
            "last_observed_at": self.last_observed_at,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "status": _enum_text(self.status),
            "strength": _enum_text(self.strength),
            "correlation_group": list(self.correlation_group),
            "contradictions": list(self.contradictions),
            "restrictions": list(self.restrictions),
            "algorithm_version": self.algorithm_version,
            "explanation": self.explanation,
        }


def edge_id(
    *,
    tenant_id: str,
    source: EntityRef,
    target: EntityRef,
    relationship_type: Any,
    direction: Any,
) -> str:
    """Stable identity of an edge, independent of mutable evidence/strength."""
    return _digest("rel", (
        _text(tenant_id),
        source.key,
        target.key,
        _enum_text(getattr(relationship_type, "value", relationship_type)),
        _enum_text(getattr(direction, "value", direction)),
    ))


@dataclass(frozen=True)
class ClusterRecord:
    """A bounded association cluster; identity survives membership changes."""

    cluster_id: str
    version: int
    tenant_id: str
    category: Any
    members: tuple[str, ...]
    edges: tuple[str, ...]
    status: Any = ClusterStatus.PROVISIONAL
    algorithm_version: str = RELATIONSHIP_ALGORITHM_VERSION
    created_at: str = "UNKNOWN"
    updated_at: str = "UNKNOWN"
    previous_version: int | None = None
    lineage: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "tenant_id", _text(self.tenant_id))
        object.__setattr__(
            self, "category", _enum(ClusterCategory, self.category, ClusterCategory.INFRASTRUCTURE)
        )
        object.__setattr__(self, "status", _enum(ClusterStatus, self.status, ClusterStatus.PROVISIONAL))
        object.__setattr__(self, "version", max(1, int(self.version or 1)))
        object.__setattr__(self, "members", tuple(sorted(set(_tuple(self.members)))))
        object.__setattr__(self, "edges", tuple(sorted(set(_tuple(self.edges)))))
        object.__setattr__(self, "lineage", tuple(sorted(set(_tuple(self.lineage)))))
        for field in ("created_at", "updated_at"):
            object.__setattr__(self, field, _text(getattr(self, field)) or "UNKNOWN")
        if not _text(self.cluster_id):
            object.__setattr__(self, "cluster_id", _digest("clu", (
                self.tenant_id, _enum_text(self.category), "|".join(self.members)
            )))

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "version": self.version,
            "tenant_id": self.tenant_id,
            "category": _enum_text(self.category),
            "members": list(self.members),
            "edges": list(self.edges),
            "status": _enum_text(self.status),
            "algorithm_version": self.algorithm_version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "previous_version": self.previous_version,
            "lineage": list(self.lineage),
        }


__all__ = [
    "RELATIONSHIP_ALGORITHM_VERSION",
    "ALGORITHM_VERSION",
    "ENFORCEMENT",
    "STRENGTH_ORDER",
    "EntityKind",
    "Direction",
    "EdgeStatus",
    "Strength",
    "ClusterCategory",
    "ClusterStatus",
    "NON_CAMPAIGN_CATEGORIES",
    "EntityRef",
    "RelationshipEdge",
    "ClusterRecord",
    "edge_id",
    "strength_rank",
    "bounded_strength",
    "_value",
    "_text",
    "_upper",
    "_norm",
    "_tuple",
]
