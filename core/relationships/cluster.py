"""Bounded relationship clustering with stable identity and lineage (DIE-11).

Clusters are associations, never campaign findings. Weak bridges (shared IP,
ASN, certificate, nameserver, favicon, generic framework, non-overlapping time)
do not join components. Membership changes preserve identity through lineage;
merges and splits are recorded rather than silently replacing cluster ids.
"""
from __future__ import annotations

from typing import Any, Iterable

from .contract import (
    ClusterCategory,
    ClusterRecord,
    ClusterStatus,
    EdgeStatus,
    RelationshipEdge,
    Strength,
    _digest,
    _text,
    strength_rank,
)
from .graph import MAX_CLUSTER_MEMBERS
from .taxonomy import RelationshipType, semantics_for

MIN_OVERLAP = 0.5
# A single low-strength edge must not join two already-formed groups.
WEAK_BRIDGE_RANK = 1


def _member_keys(edge: RelationshipEdge) -> tuple[str, str]:
    return edge.source_entity.key, edge.target_entity.key


class RelationshipClusterer:
    """Deterministic, bounded clusterer over typed relationship edges."""

    def cluster(
        self,
        edges: Iterable[RelationshipEdge],
        *,
        tenant_id: str,
        previous: Iterable[ClusterRecord] | None = None,
        now: str | None = None,
    ) -> list[ClusterRecord]:
        supplied = tuple(edges or ())
        prior = tuple(previous or ())
        relevant = tuple(sorted(
            (
                edge for edge in supplied
                if edge.tenant_id == tenant_id
                and edge.status is EdgeStatus.OBSERVED
                and edge.strength is not Strength.UNKNOWN_OR_CONFLICTED
                and not edge.contradictions
            ),
            key=lambda edge: edge.relationship_id,
        ))

        node_index: dict[str, int] = {}
        for edge in relevant:
            for key in _member_keys(edge):
                node_index.setdefault(key, len(node_index))
        parent = list(range(len(node_index)))
        members: list[set[str]] = [{key} for key in node_index]

        def find(index: int) -> int:
            while parent[index] != index:
                parent[index] = parent[parent[index]]
                index = parent[index]
            return index

        def union(left: int, right: int) -> None:
            a, b = find(left), find(right)
            if a == b:
                return
            keep, drop = (a, b) if a < b else (b, a)
            parent[drop] = keep
            members[keep].update(members[drop])

        for edge in relevant:
            semantics = semantics_for(edge.relationship_type)
            if (
                semantics.hub_prone
                or semantics.requires_overlap
                or "SHARED_RESOURCE_NO_COMMON_CONTROL" in edge.restrictions
                or "NON_OVERLAPPING_TEMPORAL_EVIDENCE" in edge.restrictions
            ):
                continue
            left, right = (node_index[key] for key in _member_keys(edge))
            a, b = find(left), find(right)
            if a == b:
                continue
            weak_bridge = (
                strength_rank(edge.strength) <= WEAK_BRIDGE_RANK
                and len(members[a]) >= 2
                and len(members[b]) >= 2
            )
            if weak_bridge or len(members[a]) + len(members[b]) > MAX_CLUSTER_MEMBERS:
                continue
            union(a, b)

        components: dict[int, set[str]] = {}
        for key, index in node_index.items():
            components.setdefault(find(index), set()).add(key)
        groups: list[dict[str, Any]] = []
        for root, component_members in components.items():
            if len(component_members) < 2:
                continue
            edge_ids = tuple(sorted(
                edge.relationship_id for edge in relevant
                if find(node_index[edge.source_entity.key]) == root
            ))
            members_tuple = tuple(sorted(component_members))
            category = self._category(tuple(
                edge for edge in relevant if edge.relationship_id in edge_ids
            ))
            created = min(
                (_text(edge.first_observed_at) for edge in relevant if edge.relationship_id in edge_ids),
                default="UNKNOWN",
            ) or "UNKNOWN"
            groups.append({
                "members": members_tuple,
                "edges": edge_ids,
                "category": category,
                "created": created,
            })
        groups.sort(key=lambda item: (item["members"], item["edges"]))
        updated = _text(now) or max(
            (_text(edge.last_observed_at) for edge in relevant),
            default="UNKNOWN",
        ) or "UNKNOWN"
        return self._resolve_identity(groups, prior, tenant_id, updated)

    @staticmethod
    def _category(edges: tuple[RelationshipEdge, ...]) -> ClusterCategory:
        types = {edge.relationship_type for edge in edges}
        if (
            RelationshipType.DOCUMENTED_RELATIONSHIP in types
            and any(
                edge.strength is Strength.INDEPENDENTLY_DOCUMENTED_RELATIONSHIP
                for edge in edges
            )
        ):
            return ClusterCategory.INDEPENDENTLY_DOCUMENTED_CAMPAIGN
        groups = {group for edge in edges for group in edge.correlation_group}
        non_infrastructure = any(
            semantics_for(edge.relationship_type).category is not ClusterCategory.INFRASTRUCTURE
            for edge in edges
        )
        if len(groups) >= 2 and non_infrastructure and any(
            strength_rank(edge.strength) >= strength_rank(Strength.LIMITED_ASSOCIATION)
            for edge in edges
        ):
            return ClusterCategory.CORROBORATED_INVESTIGATION
        counts: dict[ClusterCategory, int] = {}
        for edge in edges:
            category = semantics_for(edge.relationship_type).category
            counts[category] = counts.get(category, 0) + 1
        return sorted(counts.items(), key=lambda item: (-item[1], item[0].value))[0][0]

    @staticmethod
    def _resolve_identity(
        groups: list[dict[str, Any]],
        prior: tuple[ClusterRecord, ...],
        tenant_id: str,
        updated: str,
    ) -> list[ClusterRecord]:
        matches: list[list[tuple[float, ClusterRecord]]] = []
        for item in groups:
            members = set(item["members"])
            scored: list[tuple[float, ClusterRecord]] = []
            for record in prior:
                union_size = len(members | set(record.members))
                overlap = len(members & set(record.members)) / union_size if union_size else 0.0
                if overlap >= MIN_OVERLAP:
                    scored.append((overlap, record))
            scored.sort(key=lambda entry: (-entry[0], entry[1].cluster_id))
            matches.append(scored)

        # Each parent may be inherited by only one child; other children are
        # explicit splits with lineage back to the parent.
        inherited: dict[str, int] = {}
        for position, scored in enumerate(matches):
            if scored:
                inherited.setdefault(scored[0][1].cluster_id, position)

        records: list[ClusterRecord] = []
        for position, (item, scored) in enumerate(zip(groups, matches)):
            members, edge_ids = item["members"], item["edges"]
            category, created = item["category"], item["created"]
            if not scored:
                records.append(ClusterRecord(
                    cluster_id=_digest("clu", (tenant_id, category.value, "|".join(members))),
                    version=1, tenant_id=tenant_id, category=category,
                    members=members, edges=edge_ids, status=ClusterStatus.PROVISIONAL,
                    created_at=created, updated_at=updated,
                ))
                continue
            best = scored[0][1]
            changed = set(members) != set(best.members) or set(edge_ids) != set(best.edges)
            merged = len(scored) > 1
            if inherited[best.cluster_id] != position:
                cluster_id = _digest("clu", (best.cluster_id, "|".join(members)))
                version, previous_version = best.version + 1, best.version
                lineage = tuple(best.lineage) + (f"{best.cluster_id}@{best.version}:SPLIT_FROM",)
                created_at = updated
            else:
                cluster_id = best.cluster_id
                version = max(record.version for _, record in scored) + (1 if (changed or merged) else 0)
                previous_version = best.version if (changed or merged) else best.previous_version
                lineage_items = set(best.lineage)
                if merged:
                    lineage_items.update(
                        f"{record.cluster_id}@{record.version}:MERGED" for _, record in scored
                    )
                if changed:
                    lineage_items.add(f"{best.cluster_id}@{best.version}:MEMBERSHIP_CHANGED")
                lineage = tuple(sorted(lineage_items))
                created_at = best.created_at
            records.append(ClusterRecord(
                cluster_id=cluster_id, version=version, tenant_id=tenant_id,
                category=category, members=members, edges=edge_ids,
                status=ClusterStatus.PROVISIONAL, created_at=created_at,
                updated_at=updated, previous_version=previous_version, lineage=lineage,
            ))

        # Two parents merging into the same child share the anchor id; resolve
        # the collision deterministically while retaining both lineages.
        by_id: dict[str, list[int]] = {}
        for position, record in enumerate(records):
            by_id.setdefault(record.cluster_id, []).append(position)
        for positions in by_id.values():
            for extra in sorted(positions)[1:]:
                record = records[extra]
                object.__setattr__(record, "cluster_id", _digest(
                    "clu", (record.cluster_id, "|".join(record.members))
                ))
        return sorted(records, key=lambda record: (record.cluster_id, record.version))


__all__ = ["RelationshipClusterer", "MIN_OVERLAP"]
