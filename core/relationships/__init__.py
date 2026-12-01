"""DIE-11 relationship and clustering engine.

Offline, deterministic and shadow-only. Import the public API from the
individual modules (or here); no network, provider activation, scoring
promotion, migration or campaign conclusion is performed.
"""
from __future__ import annotations

from .contract import (
    ALGORITHM_VERSION,
    RELATIONSHIP_ALGORITHM_VERSION,
    ClusterCategory,
    ClusterRecord,
    ClusterStatus,
    Direction,
    EdgeStatus,
    EntityKind,
    EntityRef,
    RelationshipEdge,
    Strength,
    edge_id,
)
from .taxonomy import RelationshipType, SEMANTICS, FORBIDDEN_CLAIMS, semantics_for
from .eligibility import (
    EligibilityOutcome,
    RelationshipEligibilityDecision,
    RelationshipEligibilityGate,
)
from .correlation import CorrelationGroup, group_observations
from .graph import ResourceIndex, ResourceNode, build_resource_index, extract_entity_refs
from .cluster import RelationshipClusterer
from .engine import RelationshipEngine, RelationshipObservationResult

__all__ = [
    "ALGORITHM_VERSION",
    "RELATIONSHIP_ALGORITHM_VERSION",
    "EntityRef",
    "RelationshipEdge",
    "ClusterRecord",
    "EntityKind",
    "Direction",
    "EdgeStatus",
    "Strength",
    "ClusterCategory",
    "ClusterStatus",
    "RelationshipType",
    "SEMANTICS",
    "FORBIDDEN_CLAIMS",
    "semantics_for",
    "edge_id",
    "RelationshipEligibilityGate",
    "RelationshipEligibilityDecision",
    "EligibilityOutcome",
    "group_observations",
    "CorrelationGroup",
    "build_resource_index",
    "extract_entity_refs",
    "ResourceIndex",
    "ResourceNode",
    "RelationshipClusterer",
    "RelationshipEngine",
    "RelationshipObservationResult",
]
