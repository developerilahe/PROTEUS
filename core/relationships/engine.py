"""Offline, deterministic relationship engine (DIE-11).

No network, no provider activation, no scoring promotion, no migrations and no
persistence. Observations are gated, correlated, typed into bounded resource
edges and clustered into *associations*. Cluster size never implies impact and
membership never inherits another member's threat verdict.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .cluster import RelationshipClusterer
from .contract import (
    ALGORITHM_VERSION,
    ClusterRecord,
    Direction,
    EdgeStatus,
    EntityKind,
    EntityRef,
    RelationshipEdge,
    Strength,
    _text,
    _upper,
    _value,
    bounded_strength,
    edge_id,
    strength_rank,
)
from .correlation import CorrelationGroup, group_observations
from .eligibility import EligibilityOutcome, RelationshipEligibilityDecision, RelationshipEligibilityGate
from .graph import ResourceIndex, build_resource_index, extract_entity_refs
from .taxonomy import RelationshipType, semantics_for

BASE_RESTRICTIONS = (
    "ASSOCIATION_ONLY_NO_COMMON_CONTROL",
    "NO_THREAT_VERDICT_INHERITANCE",
    "SHADOW_EXPERIMENTAL",
)

_KIND_TYPE = {
    EntityKind.IP: RelationshipType.RESOLVES_TO,
    EntityKind.ASN: RelationshipType.ROUTED_VIA_ASN,
    EntityKind.NAMESERVER: RelationshipType.USES_NAMESERVER,
    EntityKind.MAILSERVER: RelationshipType.USES_MAILSERVER,
    EntityKind.CERTIFICATE: RelationshipType.PRESENTS_CERTIFICATE,
    EntityKind.FAVICON: RelationshipType.SHARES_FAVICON,
    EntityKind.ASSET: RelationshipType.SHARES_SIMILAR_ASSET,
    EntityKind.DOM_SIGNATURE: RelationshipType.STRUCTURAL_RESEMBLANCE,
    EntityKind.OCR_TEXT: RelationshipType.STRUCTURAL_RESEMBLANCE,
    EntityKind.DESTINATION: RelationshipType.FORM_REFERENCES_DESTINATION,
}

_SIGNAL_TYPE = {
    "DNS_RESOLUTION": RelationshipType.RESOLVES_TO,
    "MX_RECORD": RelationshipType.USES_MAILSERVER,
    "ASN": RelationshipType.ROUTED_VIA_ASN,
    "VALID_TLS": RelationshipType.PRESENTS_CERTIFICATE,
    "SHARED_CERTIFICATE": RelationshipType.LISTED_IN_CERTIFICATE,
    "LOGO_FAVICON": RelationshipType.SHARES_FAVICON,
    "SCREENSHOT_SIMILARITY": RelationshipType.SHARES_SIMILAR_ASSET,
    "SHARED_ASSET": RelationshipType.SHARES_SIMILAR_ASSET,
    "STRUCTURAL_RESEMBLANCE": RelationshipType.STRUCTURAL_RESEMBLANCE,
    "REDIRECT": RelationshipType.REDIRECTS_TO,
    "FORM_DESTINATION": RelationshipType.FORM_REFERENCES_DESTINATION,
    "TEMPORAL_CHANGE": RelationshipType.TEMPORALLY_ASSOCIATED,
    "DOCUMENTED_RELATIONSHIP": RelationshipType.DOCUMENTED_RELATIONSHIP,
}


@dataclass(frozen=True)
class RelationshipObservationResult:
    """Deterministic output of one observe() call."""

    tenant_id: str
    edges: tuple[RelationshipEdge, ...] = ()
    clusters: tuple[ClusterRecord, ...] = ()
    excluded_evidence: tuple[str, ...] = ()
    decisions: tuple[RelationshipEligibilityDecision, ...] = ()
    correlation_groups: tuple[CorrelationGroup, ...] = ()
    algorithm_version: str = ALGORITHM_VERSION
    enforcement: str = "SHADOW_EXPERIMENTAL"

    def __iter__(self):
        """Support ``edges, clusters = engine.observe(...)``."""
        yield self.edges
        yield self.clusters

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "edges": [edge.to_dict() for edge in self.edges],
            "clusters": [cluster.to_dict() for cluster in self.clusters],
            "excluded_evidence": list(self.excluded_evidence),
            "decisions": [decision.to_dict() for decision in self.decisions],
            "correlation_groups": [group.to_dict() for group in self.correlation_groups],
            "algorithm_version": self.algorithm_version,
            "enforcement": self.enforcement,
        }


@dataclass
class _Draft:
    source: EntityRef
    target: EntityRef
    relationship_type: RelationshipType
    direction: Direction
    ceiling: Strength
    observation_id: str
    group_id: str
    independent: bool
    source_key: str
    provenance: str
    first: str
    last: str
    valid_from: str
    valid_to: str
    status: EdgeStatus
    restrictions: set[str] = field(default_factory=set)
    contradictions: set[str] = field(default_factory=set)


class RelationshipEngine:
    """Gate, correlate, type and cluster observations without any I/O."""

    def __init__(
        self,
        tenant_id: str,
        *,
        algorithm_version: str = ALGORITHM_VERSION,
        now: str = "UNKNOWN",
    ) -> None:
        self.tenant_id = _text(tenant_id)
        self.algorithm_version = algorithm_version
        self.now = _text(now) or "UNKNOWN"
        self._edges: tuple[RelationshipEdge, ...] = ()
        self._clusters: tuple[ClusterRecord, ...] = ()

    def observe(
        self,
        observations: Iterable[Any],
        *,
        context: Mapping[str, Any],
    ) -> RelationshipObservationResult:
        ctx = dict(context or {})
        ctx.setdefault("tenant_id", self.tenant_id)
        now = _text(ctx.get("evaluated_at") or ctx.get("now") or self.now) or "UNKNOWN"
        supplied = tuple(observations or ())
        gate = RelationshipEligibilityGate()
        decisions = tuple(gate.evaluate(observation, context=ctx) for observation in supplied)
        admitted = tuple(
            (decision, decision.observation)
            for decision in decisions
            if decision.eligible
            and _text(_value(decision.observation, "tenant_id") or ctx.get("tenant_id")) == self.tenant_id
        )
        groups = group_observations(decision for decision, _ in admitted)
        group_by_observation: dict[str, CorrelationGroup] = {}
        for group in groups:
            for observation_id in group.observation_ids:
                group_by_observation.setdefault(observation_id, group)

        index = build_resource_index(
            (observation for _, observation in admitted),
            prevalence=ctx.get("prevalence"),
        )
        drafts: list[_Draft] = []
        for decision, observation in admitted:
            drafts.extend(self._drafts_for(decision, observation, index, group_by_observation))
        edges = tuple(sorted(self._materialize(drafts), key=lambda edge: edge.relationship_id))
        clusters = tuple(RelationshipClusterer().cluster(
            edges, tenant_id=self.tenant_id,
            previous=ctx.get("previous_clusters"), now=now,
        ))
        self._edges, self._clusters = edges, clusters
        return RelationshipObservationResult(
            tenant_id=self.tenant_id,
            edges=edges,
            clusters=clusters,
            excluded_evidence=tuple(sorted(
                decision.observation_id for decision in decisions if not decision.eligible
            )),
            decisions=decisions,
            correlation_groups=groups,
            algorithm_version=self.algorithm_version,
        )

    def recompute(
        self,
        previous_clusters: Iterable[ClusterRecord] | None,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> list[ClusterRecord]:
        """Re-cluster the last observe() edges with supplied prior clusters."""
        ctx = dict(context or {})
        now = _text(ctx.get("evaluated_at") or ctx.get("now") or self.now) or "UNKNOWN"
        clusters = RelationshipClusterer().cluster(
            self._edges, tenant_id=self.tenant_id,
            previous=previous_clusters, now=now,
        )
        self._clusters = tuple(clusters)
        return clusters

    def _drafts_for(
        self,
        decision: RelationshipEligibilityDecision,
        observation: Any,
        index: ResourceIndex,
        group_by_observation: dict[str, CorrelationGroup],
    ) -> list[_Draft]:
        refs = extract_entity_refs(observation, context={"tenant_id": self.tenant_id})
        primary = next((ref for ref in refs if ref.kind == EntityKind.CANONICAL_ENTITY), None)
        if primary is None:
            return []
        group = group_by_observation.get(decision.observation_id)
        group_id = group.group_id if group else "cg-unknown"
        contradictions = tuple(sorted(
            item for pair in (group.contradictions if group else ()) for item in pair
        ))
        signal = decision.signal or _upper(_value(observation, "signal"))
        first = _text(_value(observation, "first_observed_at") or _value(observation, "observed_at")) or "UNKNOWN"
        last = _text(_value(observation, "last_observed_at") or _value(observation, "observed_at")) or "UNKNOWN"
        valid_from = _text(_value(observation, "valid_from") or first)
        valid_to = _text(_value(observation, "valid_to") or last)
        status = EdgeStatus.HISTORICAL if decision.outcome is EligibilityOutcome.HISTORICAL_ONLY else EdgeStatus.OBSERVED
        restrictions = set(BASE_RESTRICTIONS)
        if decision.outcome is EligibilityOutcome.BRAND_ONLY:
            restrictions.add("VISUAL_SUPPORTING_ONLY")
        if decision.outcome is EligibilityOutcome.CONTEXT_ONLY:
            restrictions.add("CONTEXT_ONLY_NO_MALICIOUSNESS")
        if signal == "VERIFIED_OWNERSHIP":
            restrictions.add("OWNERSHIP_CONTEXT_ONLY_NOT_UNAUTHORIZED")

        explicit_type = _value(observation, "relationship_type")
        pairs: list[tuple[EntityRef, EntityRef, RelationshipType]] = []
        if explicit_type:
            try:
                rel_type = RelationshipType(_upper(explicit_type))
                source = _ref_or_none(observation, "source_entity", "source_value", refs)
                target = _ref_or_none(observation, "target_entity", "target_value", refs)
                if source and target:
                    pairs.append((source, target, rel_type))
            except ValueError:
                pass
        if not pairs:
            pairs = self._pairs_from_signals(signal, primary, refs, observation)
        direction = Direction.BIDIRECTIONAL if signal in {
            "TEMPORAL_CHANGE", "DOCUMENTED_RELATIONSHIP", "LOGO_FAVICON", "SCREENSHOT_SIMILARITY", "SHARED_ASSET"
        } else Direction.FORWARD

        drafts: list[_Draft] = []
        for source, target, rel_type in pairs:
            semantics = semantics_for(rel_type)
            ceiling = bounded_strength(decision.strength_ceiling, semantics.ceiling)
            if contradictions:
                ceiling = Strength.UNKNOWN_OR_CONFLICTED
            if semantics.hub_prone or index.is_hub(target) or index.is_hub(source):
                ceiling = bounded_strength(ceiling, Strength.CONTEXTUAL_ASSOCIATION)
                restrictions.update({
                    "SHARED_RESOURCE_NO_COMMON_CONTROL",
                    "TENANT_LOCAL_FREQUENCY_ONLY",
                })
            if status is EdgeStatus.HISTORICAL:
                ceiling = bounded_strength(ceiling, Strength.LIMITED_ASSOCIATION)
                if semantics.requires_overlap or _value(observation, "non_overlapping") is True:
                    restrictions.add("NON_OVERLAPPING_TEMPORAL_EVIDENCE")
            if decision.outcome is EligibilityOutcome.CONTEXT_ONLY:
                ceiling = bounded_strength(ceiling, Strength.CONTEXTUAL_ASSOCIATION)
            if rel_type is RelationshipType.DOCUMENTED_RELATIONSHIP and decision.outcome is EligibilityOutcome.ELIGIBLE:
                ceiling = Strength.INDEPENDENTLY_DOCUMENTED_RELATIONSHIP
            drafts.append(_Draft(
                source=source, target=target, relationship_type=rel_type,
                direction=semantics.direction if direction is Direction.FORWARD else direction,
                ceiling=ceiling, observation_id=decision.observation_id, group_id=group_id,
                independent=bool(group and group.independence == "INDEPENDENT"),
                source_key=group.upstream_source if group else "UNATTRIBUTED",
                provenance=_upper(_value(observation, "provenance")),
                first=first, last=last, valid_from=valid_from, valid_to=valid_to,
                status=status, restrictions=set(restrictions),
                contradictions=set(contradictions),
            ))
        return drafts

    @staticmethod
    def _pairs_from_signals(
        signal: str,
        primary: EntityRef,
        refs: tuple[EntityRef, ...],
        observation: Any,
    ) -> list[tuple[EntityRef, EntityRef, RelationshipType]]:
        pairs: list[tuple[EntityRef, EntityRef, RelationshipType]] = []
        by_kind: dict[EntityKind, list[EntityRef]] = {}
        for ref in refs:
            by_kind.setdefault(ref.kind, []).append(ref)
        typed = _SIGNAL_TYPE.get(signal)
        if typed is not None:
            kind_targets = {
                RelationshipType.RESOLVES_TO: (EntityKind.IP,),
                RelationshipType.USES_NAMESERVER: (EntityKind.NAMESERVER,),
                RelationshipType.USES_MAILSERVER: (EntityKind.MAILSERVER,),
                RelationshipType.ROUTED_VIA_ASN: (EntityKind.ASN,),
                RelationshipType.PRESENTS_CERTIFICATE: (EntityKind.CERTIFICATE,),
                RelationshipType.LISTED_IN_CERTIFICATE: (EntityKind.SAN,),
                RelationshipType.SHARES_FAVICON: (EntityKind.FAVICON,),
                RelationshipType.SHARES_SIMILAR_ASSET: (EntityKind.ASSET, EntityKind.DOM_SIGNATURE),
                RelationshipType.STRUCTURAL_RESEMBLANCE: (EntityKind.DOM_SIGNATURE, EntityKind.OCR_TEXT),
                RelationshipType.REDIRECTS_TO: (EntityKind.DESTINATION,),
                RelationshipType.FORM_REFERENCES_DESTINATION: (EntityKind.DESTINATION,),
                RelationshipType.TEMPORALLY_ASSOCIATED: (EntityKind.CANONICAL_ENTITY,),
                RelationshipType.DOCUMENTED_RELATIONSHIP: (EntityKind.CANONICAL_ENTITY,),
            }[typed]
            for kind in kind_targets:
                for target in by_kind.get(kind, ()):
                    if target.key == primary.key:
                        continue
                    source = primary
                    if typed is RelationshipType.ROUTED_VIA_ASN and by_kind.get(EntityKind.IP):
                        source = by_kind[EntityKind.IP][0]
                    if typed is RelationshipType.LISTED_IN_CERTIFICATE and by_kind.get(EntityKind.CERTIFICATE):
                        source = by_kind[EntityKind.CERTIFICATE][0]
                    pairs.append((source, target, typed))
        if signal in {"SHARED_ASSET", "SCREENSHOT_SIMILARITY"} and _value(observation, "exact_match") is True:
            pairs = [
                (source, target, RelationshipType.SHARES_EXACT_ASSET)
                for source, target, _ in pairs
            ]
        if pairs:
            return pairs
        for kind, rel_type in _KIND_TYPE.items():
            for target in by_kind.get(kind, ()):
                if target.key == primary.key:
                    continue
                if rel_type is RelationshipType.TEMPORALLY_ASSOCIATED:
                    continue
                pairs.append((primary, target, rel_type))
        return pairs

    @staticmethod
    def _materialize(drafts: list[_Draft]) -> list[RelationshipEdge]:
        grouped: dict[str, list[_Draft]] = {}
        for draft in drafts:
            key = edge_id(
                tenant_id=draft.source.tenant_id,
                source=draft.source, target=draft.target,
                relationship_type=draft.relationship_type, direction=draft.direction,
            )
            grouped.setdefault(key, []).append(draft)
        edges: list[RelationshipEdge] = []
        for relationship_id, items in grouped.items():
            ceilings = [item.ceiling for item in items]
            strength = bounded_strength(*ceilings)
            # One upstream source may contribute at most one independent unit.
            independent_groups = {
                item.source_key for item in items if item.independent
            }
            semantics = semantics_for(items[0].relationship_type)
            if (
                len(independent_groups) >= 2
                and strength_rank(strength) >= strength_rank(Strength.LIMITED_ASSOCIATION)
                and strength_rank(semantics.ceiling) >= strength_rank(Strength.CORROBORATED_ASSOCIATION)
            ):
                next_rank = min(strength_rank(strength) + 1, strength_rank(semantics.ceiling))
                strength = (
                    (Strength.CONTEXTUAL_ASSOCIATION, Strength.LIMITED_ASSOCIATION,
                     Strength.CORROBORATED_ASSOCIATION, Strength.DISTINCTIVE_TECHNICAL_ASSOCIATION,
                     Strength.INDEPENDENTLY_DOCUMENTED_RELATIONSHIP)[next_rank]
                )
            status = EdgeStatus.OBSERVED if all(item.status is EdgeStatus.OBSERVED for item in items) else EdgeStatus.HISTORICAL
            restrictions = set().union(*(item.restrictions for item in items))
            if any(item.observation_id in item2.contradictions for item in items for item2 in items):
                strength = Strength.UNKNOWN_OR_CONFLICTED
                status = EdgeStatus.CONFLICTED
            first = min((item.first for item in items), default="UNKNOWN")
            last = max((item.last for item in items), default="UNKNOWN")
            valid_from = min((item.valid_from for item in items), default="UNKNOWN")
            valid_to = max((item.valid_to for item in items), default="UNKNOWN")
            if len({(item.valid_from, item.valid_to) for item in items}) > 1:
                # Non-overlapping windows cannot establish simultaneous co-location.
                windows = [(item.valid_from, item.valid_to) for item in items]
                lower = max(window[0] for window in windows)
                upper = min(window[1] for window in windows)
                if lower > upper:
                    restrictions.add("NON_OVERLAPPING_TEMPORAL_EVIDENCE")
                    status = EdgeStatus.HISTORICAL
                    strength = bounded_strength(strength, Strength.LIMITED_ASSOCIATION)
            explanation = (
                f"{items[0].relationship_type.value}: {strength.value}. Association only; "
                "no common control, ownership, maliciousness or takedown conclusion. "
                f"{len({item.group_id for item in items})} correlation group(s); "
                "tenant-local frequency is not global rarity; cluster size is not impact."
            )
            edges.append(RelationshipEdge(
                relationship_id=relationship_id,
                tenant_id=items[0].source.tenant_id,
                source_entity=items[0].source,
                target_entity=items[0].target,
                relationship_type=items[0].relationship_type,
                direction=items[0].direction,
                supporting_observation_ids=tuple(sorted({item.observation_id for item in items})),
                provenance="|".join(sorted({item.provenance for item in items})),
                first_observed_at=first, last_observed_at=last,
                valid_from=valid_from, valid_to=valid_to,
                status=status, strength=strength,
                correlation_group=tuple(sorted({item.group_id for item in items})),
                contradictions=tuple(sorted(set().union(*(item.contradictions for item in items)))),
                restrictions=tuple(sorted(restrictions)),
                algorithm_version=ALGORITHM_VERSION,
                explanation=explanation,
            ))
        return edges


def _ref_or_none(
    observation: Any,
    nested_key: str,
    value_key: str,
    refs: tuple[EntityRef, ...],
) -> EntityRef | None:
    ref = EntityRef(
        kind=_value(observation, f"{nested_key.split('_')[0]}_kind") or EntityKind.RESOURCE,
        value=str(_value(observation, value_key) or ""),
        tenant_id=str(_value(observation, "tenant_id") or ""),
    )
    if not ref.value:
        return None
    for candidate in refs:
        if candidate.key == ref.key:
            return candidate
    return ref


__all__ = [
    "RelationshipEngine",
    "RelationshipObservationResult",
    "BASE_RESTRICTIONS",
]
