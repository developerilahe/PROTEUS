"""DIE-14 regression tests for the relationship closure seams.

Offline: these tests use only the deterministic core engines. They lock in
per-edge safeguard isolation and stable cluster identity across membership
changes, which are the two defects behind the DIE-13 UNAVAILABLE assertions.
"""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.relationships import RelationshipEngine
from core.relationships.cluster import MIN_OVERLAP
from core.relationships.taxonomy import RelationshipType


TENANT = "die14-tenant"


def _observation(observation_id: str, domain: str, destination: str,
                 *, asn: str = "AS64500") -> dict:
    return {
        "observation_id": observation_id,
        "tenant_id": TENANT,
        "canonical_entity": domain,
        "entity_scope": "DOMAIN",
        "provenance": "DIRECT_OBSERVATION",
        "status": "OBSERVED",
        "collection_outcome": "SUCCESS_WITH_VALUE",
        "observation_freshness": "CURRENT",
        "provider_id": "browser",
        "upstream_source": "local-inspection",
        "signal": "LOGIN_FORM",
        "first_observed_at": "2026-11-29T00:00:00+00:00",
        "observed_at": "2026-11-30T00:00:00+00:00",
        "form_destination": destination,
        "asn": asn,
        "favicon_hash": "a" * 64,
        "relationship_type": "FORM_REFERENCES_DESTINATION",
        "source_entity": domain,
        "target_entity": destination,
        "source_value": domain,
        "target_value": destination,
    }


def test_explicit_form_edge_is_not_mislabelled_as_shared_control():
    observations = [_observation("o1", "a.example", "javascript:void(0)")]
    result = RelationshipEngine(TENANT, now="2026-11-30T00:00:00+00:00").observe(
        observations, context={"tenant_id": TENANT, "evaluated_at": "2026-11-30T00:00:00+00:00"})
    edges = list(result.edges)
    assert len(edges) == 1
    edge = edges[0]
    assert edge.relationship_type is RelationshipType.FORM_REFERENCES_DESTINATION
    assert "SHARED_RESOURCE_NO_COMMON_CONTROL" not in edge.restrictions
    assert "ASSOCIATION_ONLY_NO_COMMON_CONTROL" in edge.restrictions


def test_destination_edge_survives_clustering():
    observations = [
        _observation("o1", "a.example", "javascript:void(0)"),
        _observation("o2", "b.example", "javascript:void(0)"),
    ]
    result = RelationshipEngine(TENANT, now="2026-11-30T00:00:00+00:00").observe(
        observations, context={"tenant_id": TENANT, "evaluated_at": "2026-11-30T00:00:00+00:00"})
    assert result.clusters
    assert any(len(cluster.members) >= 2 for cluster in result.clusters)
    assert all(cluster.version >= 1 for cluster in result.clusters)


def test_stable_identity_survives_membership_change():
    first = RelationshipEngine(TENANT, now="2026-11-29T00:00:00+00:00").observe(
        [_observation("o1", "a.example", "javascript:void(0)"),
         _observation("o2", "b.example", "javascript:void(0)")],
        context={"tenant_id": TENANT, "evaluated_at": "2026-11-29T00:00:00+00:00"})
    second = RelationshipEngine(TENANT, now="2026-11-30T00:00:00+00:00").observe(
        [_observation("o3", "a.example", "https://controlled.example/v2-login"),
         _observation("o4", "b.example", "javascript:void(0)")],
        context={"tenant_id": TENANT, "evaluated_at": "2026-11-30T00:00:00+00:00",
                 "previous_clusters": first.clusters})
    assert first.clusters and second.clusters
    assert MIN_OVERLAP > 0
    assert any(item.cluster_id in {prior.cluster_id for prior in first.clusters}
               and item.version > 1 for item in second.clusters)


def test_engine_edges_are_descriptive_and_bounded():
    result = RelationshipEngine(TENANT, now="2026-11-30T00:00:00+00:00").observe(
        [_observation("o1", "a.example", "javascript:void(0)")],
        context={"tenant_id": TENANT, "evaluated_at": "2026-11-30T00:00:00+00:00"})
    assert result.algorithm_version
    assert result.enforcement == "SHADOW_EXPERIMENTAL"
    for edge in result.edges:
        assert "Association only" in edge.explanation
        assert "ASSOCIATION_ONLY_NO_COMMON_CONTROL" in edge.restrictions
        assert "SHADOW_EXPERIMENTAL" in edge.restrictions
