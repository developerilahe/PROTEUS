"""Exact deduplication and attribution outcomes for DIE-05A (offline)."""
from __future__ import annotations

import pytest

from core.identity import parse_domain_identity
from experiments.discovery.attribution import (
    GENERATED_ONLY_STATUS,
    NO_POSITIVE_DISCOVERY_STATUS,
    OBSERVED_STATUS,
    build_candidates,
)
from experiments.discovery.contracts import (
    CollectionOutcome,
    DiscoveryObservation,
    DiscoveryOrigin,
    ObservationType,
)
from experiments.discovery.deduplication import (
    DedupRelation,
    classify,
    group_observations,
    independent_lineages,
    is_duplicate_canonical,
    is_duplicate_record,
    record_key,
)


def _obs(
    entity: str = "acme-example.com",
    *,
    source_id: str = "ct_observation",
    record: str = "r1",
    upstream: str | None = None,
    origin: DiscoveryOrigin = DiscoveryOrigin.INDEPENDENT_OBSERVATION,
    observed_at: str | None = None,
    observation_type: ObservationType = ObservationType.CERTIFICATE,
    outcome: CollectionOutcome = CollectionOutcome.SUCCESS_WITH_VALUE,
) -> DiscoveryObservation:
    return DiscoveryObservation(
        source_id=source_id,
        observation_type=observation_type,
        original_entity=entity,
        canonical_entity=entity,
        origin=origin,
        upstream_source_id=upstream,
        source_record_id=record,
        observed_at=observed_at,
        outcome=outcome,
    )


def test_duplicate_records_keep_every_record_and_lineage() -> None:
    first = _obs(observed_at="2026-01-01T00:00:00Z")
    second = _obs(observed_at="2026-01-01T00:00:00Z")
    assert is_duplicate_record(first, second) is True
    assert record_key(first) == record_key(second)

    groups = group_observations([first, second])
    assert len(groups) == 1
    group = groups[0]
    assert group.canonical_key == "acme-example.com"
    assert group.relation is DedupRelation.DUPLICATE_RECORD
    assert group.duplicate_canonical_entity is True
    assert group.observations == (first, second)
    assert group.duplicate_record_keys == frozenset({record_key(first)})
    assert group.source_ids == frozenset({"ct_observation"})
    assert group.source_record_ids == frozenset({"r1"})
    assert group.first_seen == group.last_seen == "2026-01-01T00:00:00Z"


def test_multiple_observations_preserve_temporal_order() -> None:
    later = _obs(record="r2", observed_at="2026-02-01T00:00:00Z")
    earlier = _obs(record="r1", observed_at="2026-01-01T00:00:00Z")
    group = group_observations([later, earlier])[0]
    assert group.relation is DedupRelation.MULTIPLE_OBSERVATIONS
    assert group.observations == (earlier, later)
    assert group.first_seen == "2026-01-01T00:00:00Z"
    assert group.last_seen == "2026-02-01T00:00:00Z"
    assert group.source_record_ids == frozenset({"r1", "r2"})
    assert classify(group.observations) is DedupRelation.MULTIPLE_OBSERVATIONS


def test_shared_upstream_and_independent_sources_are_distinct() -> None:
    root = _obs(source_id="ct_observation", record="a", upstream="ct-root",
                observed_at="2026-01-01T00:00:00Z")
    mirror = _obs(source_id="dns_observation", record="b", upstream="ct-root",
                  observed_at="2026-02-01T00:00:00Z")
    shared = group_observations([mirror, root])[0]
    assert shared.relation is DedupRelation.SHARED_UPSTREAM
    assert shared.source_ids == frozenset({"ct_observation", "dns_observation"})
    assert shared.upstream_source_ids == frozenset({"ct-root"})
    assert independent_lineages(shared) == frozenset({"ct-root"})

    independent = _obs(source_id="feed_observation", record="c", upstream="feed-root",
                       observed_at="2026-03-01T00:00:00Z")
    group = group_observations([root, independent])[0]
    assert group.relation is DedupRelation.INDEPENDENT_SOURCES
    assert independent_lineages(group) == frozenset({"ct-root", "feed-root"})
    assert classify(group.observations) is DedupRelation.INDEPENDENT_SOURCES


def test_duplicate_canonical_entities_from_different_spellings() -> None:
    upper = _obs("ACME-EXAMPLE.COM.", record="r1",
                 observed_at="2026-01-01T00:00:00Z")
    lower = _obs("acme-example.com", record="r2",
                 observed_at="2026-02-01T00:00:00Z")
    assert is_duplicate_canonical(upper, lower) is True
    assert is_duplicate_record(upper, lower) is False
    group = group_observations([upper, lower])[0]
    assert group.canonical_key == "acme-example.com"
    assert group.identity_key == parse_domain_identity(
        "acme-example.com"
    ).identity_key
    assert group.duplicate_canonical_entity is True
    assert group.relation is DedupRelation.MULTIPLE_OBSERVATIONS
    assert group.observations[0].original_entity == "ACME-EXAMPLE.COM."
    assert group.observations[1].original_entity == "acme-example.com"


def test_origin_union_is_not_an_independence_vote() -> None:
    positive = _obs(record="r1", observed_at="2026-01-01T00:00:00Z")
    generated = _obs(
        "generated-only.example", source_id="generator", record="g1",
        origin=DiscoveryOrigin.GENERATED_HYPOTHESIS,
    )
    candidates = build_candidates(
        [positive, generated],
        ["acme-example.com", "generated-only.example"],
        ownership_states={"acme-example.com": "VERIFIED_AUTHORIZED"},
        brand_matches={"acme-example.com": {"acme": 1.0}},
    )
    by_entity = {candidate.canonical_entity: candidate for candidate in candidates}
    assert tuple(sorted(by_entity)) == ("acme-example.com", "generated-only.example")

    observed = by_entity["acme-example.com"]
    assert observed.status == OBSERVED_STATUS
    assert observed.origins == frozenset({
        DiscoveryOrigin.INDEPENDENT_OBSERVATION,
        DiscoveryOrigin.GENERATED_HYPOTHESIS,
    })
    assert observed.independently_observed is True
    assert observed.source_ids == frozenset({"ct_observation"})
    assert observed.source_record_ids == frozenset({"r1"})
    assert observed.brand_ids == frozenset({"acme"})
    assert observed.relevance_scores == {"acme": 1.0}
    assert observed.ownership_state == "VERIFIED_AUTHORIZED"
    assert observed.is_malicious is False
    assert len(observed.observations) == 1

    generated_only = by_entity["generated-only.example"]
    assert generated_only.status == GENERATED_ONLY_STATUS
    assert generated_only.origins == frozenset({
        DiscoveryOrigin.GENERATED_HYPOTHESIS
    })
    assert generated_only.independently_observed is False
    assert generated_only.brand_ids == frozenset()
    assert generated_only.ownership_state == "UNKNOWN"


def test_negatives_failures_supplied_and_seeded_are_not_discovery() -> None:
    negative = _obs(
        "blocked.example", record="n1",
        observation_type=ObservationType.EXPLICIT_NEGATIVE,
    )
    failure = _obs(
        "failed.example", source_id="feed_observation", record="f1",
        origin=DiscoveryOrigin.EXTERNAL_THREAT_REPORT,
        observation_type=ObservationType.FAILURE,
        outcome=CollectionOutcome.FAILED,
    )
    supplied = _obs(
        "supplied.example", source_id="user", record="s1",
        origin=DiscoveryOrigin.USER_SUPPLIED,
    )
    seeded = _obs(
        "seeded.example", source_id="ground_truth", record="t1",
        origin=DiscoveryOrigin.GROUND_TRUTH_SUPPLIED,
    )
    candidates = build_candidates([negative, failure, supplied, seeded])
    by_entity = {candidate.canonical_entity: candidate for candidate in candidates}
    assert tuple(sorted(by_entity)) == (
        "blocked.example", "failed.example", "seeded.example", "supplied.example"
    )
    for candidate in candidates:
        assert candidate.status == NO_POSITIVE_DISCOVERY_STATUS
        assert candidate.independently_observed is False
        assert candidate.brand_ids == frozenset()
        assert candidate.ownership_state == "UNKNOWN"
        assert len(candidate.observations) == 1

    assert by_entity["blocked.example"].origins == frozenset()
    assert by_entity["failed.example"].origins == frozenset()
    assert by_entity["supplied.example"].origins == frozenset({
        DiscoveryOrigin.USER_SUPPLIED
    })
    assert by_entity["seeded.example"].origins == frozenset({
        DiscoveryOrigin.GROUND_TRUTH_SUPPLIED
    })
    assert by_entity["blocked.example"].source_record_ids == frozenset({"n1"})


def test_ownership_state_is_supplied_separately() -> None:
    observation = _obs(record="r1", observed_at="2026-01-01T00:00:00Z")
    matches = {"acme-example.com": {"acme": 0.9}}
    plain = build_candidates([observation], brand_matches=matches)[0]
    owned = build_candidates(
        [observation], brand_matches=matches,
        ownership_states={"acme-example.com": "VERIFIED_NOT_OWNED"},
    )[0]
    assert plain.ownership_state == "UNKNOWN"
    assert owned.ownership_state == "VERIFIED_NOT_OWNED"
    assert plain.brand_ids == owned.brand_ids == frozenset({"acme"})
    assert plain.relevance_scores == owned.relevance_scores == {"acme": 0.9}
    with pytest.raises(ValueError, match="unknown ownership state"):
        build_candidates(
            [observation], ownership_states={"acme-example.com": "MALICIOUS"}
        )


def test_candidate_order_and_lineage_are_deterministic() -> None:
    observations = [
        _obs(record="r2", observed_at="2026-02-01T00:00:00Z"),
        _obs("other.example", source_id="feed", record="o1",
             observed_at="2026-01-01T00:00:00Z"),
        _obs(record="r1", observed_at="2026-01-01T00:00:00Z"),
    ]
    first = build_candidates(observations, ["third.example", "fourth.example"])
    second = build_candidates(
        list(reversed(observations)), ["fourth.example", "third.example"]
    )
    assert first == second
    assert tuple(c.canonical_entity for c in first) == (
        "acme-example.com", "fourth.example", "other.example", "third.example"
    )
    assert first[0].source_record_ids == frozenset({"r1", "r2"})
