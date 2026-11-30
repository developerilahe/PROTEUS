"""DIE-11 relationship/clustering engine tests.

Offline and deterministic: no network, provider activation, scoring promotion,
migration or campaign conclusion. Only controlled observations are supplied.
"""
from __future__ import annotations

from core.relationships import (
    RELATIONSHIP_ALGORITHM_VERSION,
    ClusterCategory,
    ClusterRecord,
    Direction,
    EdgeStatus,
    EligibilityOutcome,
    EntityKind,
    RelationshipClusterer,
    RelationshipEngine,
    RelationshipType,
    Strength,
    build_resource_index,
    group_observations,
)
from core.relationships.contract import EntityRef
from core.relationships.eligibility import RelationshipEligibilityGate
from core.relationships.taxonomy import FORBIDDEN_CLAIMS

TENANT = "11111111-1111-1111-1111-111111111111"
OTHER = "22222222-2222-2222-2222-222222222222"
NOW = "2026-11-30T00:00:00Z"


def obs(observation_id: str, domain: str = "alpha.example.test", **overrides):
    record = {
        "observation_id": observation_id,
        "tenant_id": TENANT,
        "domain": domain,
        "entity_scope": "DOMAIN",
        "provenance": "OBSERVED",
        "observation_freshness": "CURRENT",
        "collection_outcome": "SUCCESS_WITH_VALUE",
        "status": "OBSERVED",
        "upstream_source": "controlled-source",
        "provider_id": "controlled-source",
        "signal": "DNS_RESOLUTION",
        "evidence_type": "DNS_A",
        "observed_at": "2026-01-01T00:00:00Z",
    }
    record.update(overrides)
    return record


def observe(items, *, engine=None, **context):
    engine = engine or RelationshipEngine(TENANT, now=NOW)
    ctx = {"evaluated_at": NOW}
    ctx.update(context)
    return engine.observe(items, context=ctx)


def test_typed_extraction_and_strength_categories():
    assert len(RelationshipType) == 14
    results = observe([
        obs("dns-1", ip="203.0.113.7"),
        obs(
            "cert-1", signal="VALID_TLS", evidence_type="CERTIFICATE_OBSERVATION",
            certificate_fingerprint="deadbeef",
        ),
        obs(
            "san-1", signal="SHARED_CERTIFICATE",
            relationship_type="LISTED_IN_CERTIFICATE",
            source_kind="CERTIFICATE", source_value="deadbeef",
            target_kind="SAN", target_value="beta.example.test",
        ),
        obs(
            "asset-1", signal="SHARED_ASSET", upstream_source="visual-source",
            asset_hash="aaaa1111", exact_match=True,
        ),
    ])
    by_type = {edge.relationship_type: edge for edge in results.edges}
    assert set(by_type) >= {
        RelationshipType.RESOLVES_TO,
        RelationshipType.PRESENTS_CERTIFICATE,
        RelationshipType.LISTED_IN_CERTIFICATE,
        RelationshipType.SHARES_EXACT_ASSET,
    }
    dns = by_type[RelationshipType.RESOLVES_TO]
    assert dns.source_entity.kind is EntityKind.CANONICAL_ENTITY
    assert dns.target_entity.kind is EntityKind.IP
    assert dns.direction is Direction.FORWARD
    assert dns.strength is Strength.LIMITED_ASSOCIATION
    assert by_type[RelationshipType.LISTED_IN_CERTIFICATE].source_entity.kind is EntityKind.CERTIFICATE
    assert by_type[RelationshipType.SHARES_EXACT_ASSET].direction is Direction.BIDIRECTIONAL
    allowed = {item.value for item in Strength}
    assert all(edge.strength.value in allowed for edge in results.edges)
    assert all("%" not in edge.explanation for edge in results.edges)


def test_high_degree_hub_is_context_only_and_no_entity_clique():
    records = [
        obs(
            f"ns-{index}", domain=f"host-{index}.example.test",
            signal="DNS_RESOLUTION", nameserver="ns1.public-dns.test",
            upstream_source=f"source-{index}", provider_id=f"source-{index}",
        )
        for index in range(7)
    ]
    results = observe(records)
    assert results.edges
    assert all(
        edge.relationship_type is RelationshipType.USES_NAMESERVER for edge in results.edges
    )
    assert all(edge.strength is Strength.CONTEXTUAL_ASSOCIATION for edge in results.edges)
    assert all(
        {"SHARED_RESOURCE_NO_COMMON_CONTROL", "TENANT_LOCAL_FREQUENCY_ONLY"} <= set(edge.restrictions)
        for edge in results.edges
    )
    assert not any(
        edge.source_entity.kind is EntityKind.CANONICAL_ENTITY
        and edge.target_entity.kind is EntityKind.CANONICAL_ENTITY
        for edge in results.edges
    )
    assert results.clusters == ()
    index = build_resource_index(records, prevalence={"tenant_id": TENANT})
    hubs = [node for node in index.resources.values() if node.hub]
    assert any(node.ref.value == "ns1.public-dns.test" for node in hubs)
    assert all(node.degree <= len(index.entities) for node in hubs)


def test_explicit_hub_keys_and_bounded_neighbors():
    records = [
        obs(f"asset-{index}", domain=f"d{index}.example.test",
            signal="SHARED_ASSET", asset_hash="common-favicon", exact_match=True)
        for index in range(4)
    ]
    index = build_resource_index(
        records,
        prevalence={"hub_keys": ["|".join((
            TENANT, EntityKind.ASSET.value, "common-favicon", ""
        ))]},
    )
    hub = next(node for node in index.resources.values() if node.ref.value == "common-favicon")
    assert hub.hub is True
    assert len(index.neighbors_for(hub.ref)) <= 16
    assert all(len(keys) <= 16 for keys in index.neighbors.values())


def test_correlation_dedupe_replay_and_no_strength_inflation():
    single = obs("dup-1", ip="198.51.100.4")
    one = observe([single])
    three = observe([single, dict(single), dict(single)])
    assert len(one.edges) == len(three.edges) == 1
    assert one.edges[0].relationship_id == three.edges[0].relationship_id
    assert len(three.edges[0].supporting_observation_ids) == 1
    assert three.edges[0].strength == one.edges[0].strength
    assert len(three.correlation_groups) == 1
    replay = observe([dict(single), dict(single), dict(single)])
    assert three.to_dict() == replay.to_dict()


def test_cross_tenant_evidence_is_excluded():
    foreign = obs("foreign-1", tenant_id=OTHER, ip="203.0.113.9")
    results = observe([foreign])
    assert results.edges == ()
    assert "foreign-1" in results.excluded_evidence
    decision = results.decisions[0]
    assert decision.outcome is EligibilityOutcome.INELIGIBLE
    assert "TENANT_MISMATCH" in decision.reason_codes
    # Context cannot override a cross-tenant observation into the live tenant.
    assert observe([foreign], tenant_id=OTHER).edges == ()


def test_stale_prohibited_failure_and_unattributed_evidence():
    records = [
        obs("stale-1", observation_freshness="STALE"),
        obs("restricted-1", data_use_restrictions=["RESEARCH_ONLY"]),
        obs("fixture-1", provenance="FIXTURE"),
        obs("caller-1", provenance="CALLER_SUPPLIED"),
        obs("timeout-1", status="TIMEOUT", collection_outcome="FAILED"),
        obs("ocr-1", signal="OCR_UNAVAILABLE", transform_id="VISUAL_OCR", ocr_unavailable=True),
        obs("comparator-1", comparator_kind="UNSUPPORTED_KIND"),
        obs("attributed-1", ip="192.0.2.5", provider_id="", upstream_source=""),
    ]
    results = observe(records)
    excluded = set(results.excluded_evidence)
    assert {"stale-1", "restricted-1", "fixture-1", "caller-1", "timeout-1", "ocr-1", "comparator-1"} <= excluded
    by_id = {decision.observation_id: decision for decision in results.decisions}
    assert "FRESHNESS_STALE" in by_id["stale-1"].reason_codes
    assert "RESTRICTION_RESEARCH_ONLY" in by_id["restricted-1"].reason_codes
    assert "PROVENANCE_FIXTURE" in by_id["fixture-1"].reason_codes
    assert "TIMEOUT_IS_NOT_REMOVAL" in by_id["timeout-1"].reason_codes
    assert by_id["timeout-1"].outcome is EligibilityOutcome.UNAVAILABLE
    assert by_id["ocr-1"].outcome is EligibilityOutcome.UNAVAILABLE
    assert by_id["attributed-1"].outcome is EligibilityOutcome.CONTEXT_ONLY
    assert "UNATTRIBUTED_PROVIDER_VALUE" in by_id["attributed-1"].reason_codes
    assert not any(edge.status.value == "REMOVED" for edge in results.edges)


def test_ownership_and_shared_certificate_never_become_strong_campaign():
    records = [
        obs("own-a", domain="owned-a.example.test", signal="VERIFIED_OWNERSHIP",
            evidence_type="OWNERSHIP_VERIFICATION", verified_ownership=True),
        obs("own-b", domain="owned-b.example.test", signal="VERIFIED_OWNERSHIP",
            evidence_type="OWNERSHIP_VERIFICATION", verified_ownership=True),
        obs("cert-a", domain="owned-a.example.test", signal="VALID_TLS",
            certificate_fingerprint="shared-cert"),
        obs("cert-b", domain="owned-b.example.test", signal="VALID_TLS",
            certificate_fingerprint="shared-cert"),
    ]
    results = observe(records)
    assert all(
        cluster.category is not ClusterCategory.INDEPENDENTLY_DOCUMENTED_CAMPAIGN
        for cluster in results.clusters
    )
    assert all(
        edge.strength is not Strength.INDEPENDENTLY_DOCUMENTED_RELATIONSHIP
        for edge in results.edges
    )
    assert "SHARED_CERTIFICATE_OR_LARGE_SAN_IS_NOT_OWNERSHIP" in FORBIDDEN_CLAIMS
    assert "UNKNOWN_OWNERSHIP_IS_NOT_UNAUTHORIZED" in FORBIDDEN_CLAIMS
    ownership_decisions = [
        decision for decision in results.decisions if decision.signal == "VERIFIED_OWNERSHIP"
    ]
    assert len(ownership_decisions) == 2
    assert all(
        decision.outcome is EligibilityOutcome.CONTEXT_ONLY
        and "OWNERSHIP_CONTEXT_ONLY_NOT_UNAUTHORIZED" in decision.reason_codes
        for decision in ownership_decisions
    )


def test_temporal_non_overlap_is_not_co_location_and_timeout_is_not_removal():
    records = [
        obs(
            "temp-a", signal="TEMPORAL_CHANGE",
            relationship_type="TEMPORALLY_ASSOCIATED",
            source_kind="CANONICAL_ENTITY", source_value="early.example.test",
            target_kind="CANONICAL_ENTITY", target_value="later.example.test",
            valid_from="2026-01-01T00:00:00Z", valid_to="2026-01-02T00:00:00Z",
            non_overlapping=True,
        ),
        obs(
            "temp-b", signal="TEMPORAL_CHANGE",
            relationship_type="TEMPORALLY_ASSOCIATED",
            source_kind="CANONICAL_ENTITY", source_value="early.example.test",
            target_kind="CANONICAL_ENTITY", target_value="later.example.test",
            valid_from="2026-02-01T00:00:00Z", valid_to="2026-02-02T00:00:00Z",
            non_overlapping=True,
        ),
    ]
    results = observe(records)
    assert len(results.edges) == 1
    edge = results.edges[0]
    assert edge.status is EdgeStatus.HISTORICAL
    assert "NON_OVERLAPPING_TEMPORAL_EVIDENCE" in edge.restrictions
    assert results.clusters == ()
    assert edge.strength is not Strength.INDEPENDENTLY_DOCUMENTED_RELATIONSHIP
    decision = RelationshipEligibilityGate().evaluate(obs("bad-compare", comparator_kind="ASTROLOGY"), context={"tenant_id": TENANT})
    assert decision.outcome is EligibilityOutcome.INELIGIBLE


def test_cluster_identity_survives_added_member_and_records_lineage():
    # A separate asset shared by alpha and beta gives them a joining edge.
    shared = observe([
        obs("join-ab", domain="alpha.example.test", signal="SHARED_ASSET",
            asset_hash="shared-1", exact_match=True),
        obs("join-ba", domain="beta.example.test", signal="SHARED_ASSET",
            asset_hash="shared-1", exact_match=True),
    ])
    prior = shared.clusters
    assert len(prior) == 1
    original = prior[0]
    expanded = observe([
        obs("join-ab", domain="alpha.example.test", signal="SHARED_ASSET",
            asset_hash="shared-1", exact_match=True),
        obs("join-ba", domain="beta.example.test", signal="SHARED_ASSET",
            asset_hash="shared-1", exact_match=True),
        obs("join-ca", domain="gamma.example.test", signal="SHARED_ASSET",
            asset_hash="shared-1", exact_match=True),
    ], previous_clusters=prior)
    assert len(expanded.clusters) == 1
    updated = expanded.clusters[0]
    assert updated.cluster_id == original.cluster_id
    assert updated.version > original.version
    assert any("MEMBERSHIP_CHANGED" in line for line in updated.lineage)
    assert set(original.members) < set(updated.members)


def test_merge_and_split_lineage():
    def doc_edge(observation_id, source, target, domain):
        return obs(
            observation_id, domain=domain, signal="DOCUMENTED_RELATIONSHIP",
            relationship_type="DOCUMENTED_RELATIONSHIP",
            source_kind="CANONICAL_ENTITY", source_value=source,
            target_kind="CANONICAL_ENTITY", target_value=target,
            documented_by="controlled-record", provider_record_id="PR-1",
            attribution="attributed-analyst",
        )

    first = observe([
        doc_edge("d-ab", "a.example.test", "b.example.test", "a.example.test"),
        doc_edge("d-cd", "c.example.test", "d.example.test", "c.example.test"),
    ])
    assert len(first.clusters) == 2
    merged = observe([
        doc_edge("d-ab", "a.example.test", "b.example.test", "a.example.test"),
        doc_edge("d-cd", "c.example.test", "d.example.test", "c.example.test"),
        doc_edge("d-bc", "b.example.test", "c.example.test", "b.example.test"),
    ], previous_clusters=first.clusters)
    assert len(merged.clusters) == 1
    assert any("MERGED" in line for line in merged.clusters[0].lineage)
    assert merged.clusters[0].cluster_id in {c.cluster_id for c in first.clusters}

    parent = ClusterRecord(
        cluster_id="clu-parent", version=1, tenant_id=TENANT,
        category=ClusterCategory.INFRASTRUCTURE,
        members=tuple(
            EntityRef(kind="CANONICAL_ENTITY", value=f"{name}.example.test", tenant_id=TENANT).key
            for name in "abcdef"
        ),
        edges=(), created_at=NOW, updated_at=NOW,
    )
    split = observe([
        doc_edge("s-ab", "a.example.test", "b.example.test", "a.example.test"),
        doc_edge("s-bc", "b.example.test", "c.example.test", "b.example.test"),
        doc_edge("s-de", "d.example.test", "e.example.test", "d.example.test"),
        doc_edge("s-ef", "e.example.test", "f.example.test", "e.example.test"),
    ], previous_clusters=(parent,))
    assert len(split.clusters) == 2
    ids = {cluster.cluster_id for cluster in split.clusters}
    assert "clu-parent" in ids
    assert len(ids) == 2
    assert any("SPLIT_FROM" in line for cluster in split.clusters for line in cluster.lineage)


def test_correlation_groups_for_ip_asn_cert_san_visual_ocr_dom_and_history():
    def record(observation_id, domain, **overrides):
        return obs(observation_id, domain=domain, **overrides)

    items = [
        record("ip-1", "a.example.test", resource_group_id="rg-1", ip="203.0.113.1",
               upstream_source="source-a", provider_id="source-a"),
        record("asn-1", "a.example.test", resource_group_id="rg-1", asn="AS64500",
               upstream_source="source-a", provider_id="source-a", signal="ASN"),
        record("cert-1", "b.example.test", certificate_fingerprint="fp-1",
               upstream_source="source-b", provider_id="source-b", signal="VALID_TLS"),
        record("san-1", "b.example.test", san_of_certificate="fp-1", san=["c.example.test"],
               upstream_source="source-b", provider_id="source-b", signal="SHARED_CERTIFICATE"),
        record("vis-1", "d.example.test", capture_id="cap-1", transform_id="VISUAL_SCREENSHOT_HASH",
               signal="SCREENSHOT_SIMILARITY", upstream_source="source-c", provider_id="source-c"),
        record("vis-2", "d.example.test", capture_id="cap-1", transform_id="VISUAL_PERCEPTUAL_HASH",
               signal="SCREENSHOT_SIMILARITY", upstream_source="source-c", provider_id="source-c"),
        record("ocr-1", "e.example.test", capture_id="cap-2", transform_id="VISUAL_OCR",
               signal="VISUAL_OCR", upstream_source="source-d", provider_id="source-d"),
        record("dom-1", "e.example.test", capture_id="cap-2", transform_id="VISUAL_DOM",
               signal="VISUAL_DOM", upstream_source="source-d", provider_id="source-d"),
        record("hist-1", "f.example.test", lineage_id="lineage-1", signal="TEMPORAL_CHANGE",
               observation_freshness="HISTORICAL", upstream_source="source-e", provider_id="source-e"),
        record("hist-2", "f.example.test", lineage_id="lineage-1", signal="TEMPORAL_CHANGE",
               observation_freshness="HISTORICAL", upstream_source="source-e", provider_id="source-e"),
    ]
    groups = group_observations(items)
    by_id = {oid: next(g for g in groups if oid in g.observation_ids) for oid in [
        "ip-1", "cert-1", "vis-1", "ocr-1", "hist-1",
    ]}
    assert set(by_id["ip-1"].observation_ids) == {"ip-1", "asn-1"}
    assert set(by_id["cert-1"].observation_ids) == {"cert-1", "san-1"}
    assert set(by_id["vis-1"].observation_ids) == {"vis-1", "vis-2"}
    assert set(by_id["ocr-1"].observation_ids) == {"ocr-1", "dom-1"}
    assert set(by_id["hist-1"].observation_ids) == {"hist-1", "hist-2"}
    assert all(group.contribution_count == 1 for group in groups)
    assert by_id["hist-1"].independence == "SHARED_OR_UNKNOWN"


def test_cluster_categories_are_associations_not_campaigns():
    infra = observe([
        obs("net-1", domain="j.example.test", ip="192.0.2.10"),
        obs("net-2", domain="k.example.test", ip="192.0.2.10"),
    ])
    assert infra.clusters
    assert infra.clusters[0].category is ClusterCategory.INFRASTRUCTURE
    assert infra.clusters[0].category is not ClusterCategory.INDEPENDENTLY_DOCUMENTED_CAMPAIGN

    corroborated = observe([
        obs("exact-1", domain="x.example.test", signal="SHARED_ASSET",
            asset_hash="rare-asset", exact_match=True, upstream_source="source-one",
            provider_id="source-one", independence="INDEPENDENT", capture_id="cap-x"),
        obs("exact-2", domain="y.example.test", signal="SHARED_ASSET",
            asset_hash="rare-asset", exact_match=True, upstream_source="source-two",
            provider_id="source-two", independence="INDEPENDENT", capture_id="cap-y"),
    ])
    assert corroborated.clusters
    assert corroborated.clusters[0].category is ClusterCategory.CORROBORATED_INVESTIGATION
    assert corroborated.clusters[0].category is not ClusterCategory.INDEPENDENTLY_DOCUMENTED_CAMPAIGN


def test_determinism_and_no_score_probability_or_verdict_fields():
    records = [
        obs("det-1", domain="p.example.test", ip="203.0.113.20", observed_at="2026-01-01T00:00:00Z"),
        obs("det-2", domain="q.example.test", ip="203.0.113.20", observed_at="2026-01-02T00:00:00Z"),
    ]
    first = observe(records)
    replay = observe([dict(item) for item in records])
    assert first.to_dict() == replay.to_dict()
    assert first.algorithm_version == RELATIONSHIP_ALGORITHM_VERSION
    later = observe(records, evaluated_at="2026-12-01T00:00:00Z")
    assert [edge.to_dict() for edge in later.edges] == [edge.to_dict() for edge in first.edges]
    assert all(
        cluster.updated_at == "2026-12-01T00:00:00Z" for cluster in later.clusters
    )
    forbidden_tokens = ("score", "probability", "risk", "verdict", "impact", "confidence_pct")
    for payload in [edge.to_dict() for edge in first.edges] + [cluster.to_dict() for cluster in first.clusters]:
        assert not any(token in key for key in payload for token in forbidden_tokens)
    assert "CLUSTER_SIZE_IS_NOT_IMPACT" in FORBIDDEN_CLAIMS
    assert "MEMBERSHIP_DOES_NOT_INHERIT_A_THREAT_VERDICT" in FORBIDDEN_CLAIMS


def test_recompute_preserves_edge_identity_and_reclusters_with_prior():
    engine = RelationshipEngine(TENANT, now=NOW)
    first = observe([
        obs("rc-1", domain="m.example.test", ip="203.0.113.30"),
        obs("rc-2", domain="n.example.test", ip="203.0.113.30"),
    ], engine=engine)
    recomputed = engine.recompute(first.clusters, context={"evaluated_at": NOW})
    assert [edge.relationship_id for edge in engine._edges] == [edge.relationship_id for edge in first.edges]
    assert [cluster.cluster_id for cluster in recomputed] == [cluster.cluster_id for cluster in first.clusters]
    assert all(cluster.version == prior.version for cluster, prior in zip(recomputed, first.clusters))
