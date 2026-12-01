"""Exact-outcome and equivalence tests for the DIE-05B matching optimization.

All fixtures are synthetic and offline.  The exhaustive matcher
(``match_reference``) is the oracle; ``match`` uses the versioned frozen index
and the sound prefilter.  This module also builds the measured equivalence
artifact when run as a script (``python tests/discovery/test_matching_optimization.py``).
"""
from __future__ import annotations

import json
import random
import time
import tracemalloc
from collections import Counter
from pathlib import Path
from typing import Any
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import pytest

from core.identity import POLICY_VERSION as IDENTITY_VERSION
from core.identity import confusable_skeleton
from core.similarity import similarity_ratio
from experiments.discovery.brand_matching import (
    M1, M2, M3, M4, MATCHING_ALGORITHM_FINGERPRINT, MATCHING_VERSION,
    STRATEGIES, explain, explain_optimized, match, match_reference,
)
from experiments.discovery.contracts import (
    BrandProfile, DiscoveryObservation, ObservationType, Provenance,
)
from experiments.discovery.deduplication import group_observations
from experiments.discovery.normalization import normalize_entity, normalize_observation
from experiments.discovery.prefilter import (
    FROZEN_SCHEMA_VERSION, PREFILTER_SCHEMA_VERSION, bounds_allow,
    brand_fingerprint, freeze_asset, freeze_brands,
)

ARTIFACT = (
    REPO_ROOT / "docs/intelligence/benchmarks/artifacts"
    / "die05b_matching_equivalence.json"
)

# Captured with the pre-optimization code, same venv and controlled fixture.
# Kept here so the artifact is reproducible without git history.
BASELINE_MEASURED = {
    "2000": {
        "records": 2000,
        "brands": 16,
        "matched": 680,
        "match_rate": 0.34,
        "duplicates": 1029,
        "stages_seconds": {
            "parsing_normalize_entity": 2.1978,
            "identity_normalization_observations": 2.3243,
            "confusable_analysis_isolated": 0.0784,
            "similarity_isolated_all_pairs": 0.9737,
            "brand_matching_match_M4": 35.0657,
            "deduplication": 4.6164,
            "serialization": 0.0134,
        },
        "wall_seconds": 45.3238,
        "cpu_seconds": 41.9062,
        "peak_memory_bytes": 9913042,
        "records_per_second": 44.1,
        "groups": 971,
        "serialized_bytes": 78306,
    },
    "10000": {
        "records": 10000,
        "brands": 16,
        "matched": 3318,
        "match_rate": 0.3318,
        "duplicates": 5322,
        "stages_seconds": {
            "parsing_normalize_entity": 12.2147,
            "identity_normalization_observations": 13.3437,
            "confusable_analysis_isolated": 0.4788,
            "similarity_isolated_all_pairs": 4.7894,
            "brand_matching_match_M4": 161.2552,
            "deduplication": 21.6027,
            "serialization": 0.0743,
        },
        "wall_seconds": 213.9799,
        "cpu_seconds": 204.4688,
        "peak_memory_bytes": 38030167,
        "records_per_second": 46.7,
        "groups": 4678,
        "serialized_bytes": 393344,
        "prior_die05a_scaling_reference": {
            "wall_seconds": 166.1057,
            "records_per_second": 60.2,
            "source": "docs/intelligence/benchmarks/artifacts/die05a_scaling_metrics.json",
        },
    },
    "cprofile_top": [
        {"function": "_brand_terms", "cumulative_seconds": 25.281,
         "share": 0.916, "calls": 32000},
        {"function": "parse_domain_identity", "cumulative_seconds": 24.158,
         "share": 0.875, "calls": 66000},
        {"function": "confusable_skeleton", "cumulative_seconds": 3.491,
         "share": 0.126, "calls": 64000},
        {"function": "similarity_ratio", "cumulative_seconds": 1.543,
         "share": 0.056, "calls": 54994},
        {"function": "_components", "cumulative_seconds": 1.989,
         "share": 0.072, "calls": 32000},
    ],
    "cprofile_total_seconds": 27.605,
    "conclusion": (
        "Brand-derived identity work, not lexical similarity, dominates: "
        "_brand_terms + parse_domain_identity account for >90% of cumulative "
        "time because each brand is re-parsed once per record."
    ),
}

BENCH_BRANDS: tuple[BrandProfile, ...] = (
    BrandProfile("bank", "Acme Bank", "acme-bank.com"),
    BrandProfile("courier", "Курьер", "kurer.com", aliases=("kurer",)),
    BrandProfile("ace", "Ace", "ace.com"),
    BrandProfile("vertex", "Vertex", "vertex.com"),
    BrandProfile("vortex", "Vortex", "vortex.com"),
) + tuple(
    BrandProfile(f"brand_{i}", f"Brand{i}", f"brand{i}.example.com")
    for i in range(11)
)

ACME = BrandProfile("acme", "Acme Example", "acme-example.com")
NORTH = BrandProfile("north", "North Star", "north-star.com")
OTHER_NORTH = BrandProfile("other-north", "North Star", "north-star.org")
SOLARA = BrandProfile("solara", "Solara", "solara.com")
SOLARA_LABS = BrandProfile("solara-labs", "Solara", "solara-labs.com")
ACE = BrandProfile("ace", "Ace", "ace.com")
BANK = BrandProfile("bank", "Acme Bank", "acme-bank.com")
COURIER = BrandProfile("courier", "Курьер", "kurer.com", aliases=("kurer",))
EXCLUDED = BrandProfile(
    "excluded", "Acme Example", "acme-example.com",
    known_exclusions=("acme-example.net",),
)
AUTHORIZED = BrandProfile(
    "authorized", "Acme Example", "acme-example.com",
    approved_assets=("secure.acme-example.com",),
)
REGIONAL = BrandProfile(
    "regional", "Banco Regional", "banco-regional.com",
    aliases=("banco regional", "bancoregional"),
)
VERTEX = BrandProfile("vertex", "Vertex", "vertex.com")
VORTEX = BrandProfile("vortex", "Vortex", "vortex.com")
HOMOGLYPH = "аcme-bank.com"  # Cyrillic 'a'


def build_corpus(count: int) -> tuple[list[str], list[str]]:
    """Controlled fixture: fixed buckets, duplicates, Unicode and lengths."""
    rng = random.Random(20261129)
    entities: list[str] = []
    categories: list[str] = []
    for index in range(count):
        bucket = rng.randrange(10)
        if bucket in (0, 1):
            idx = rng.randrange(11)
            entities.append(f"brand{idx}-login{index}.example.com")
            categories.append("positive_alias")
        elif bucket == 2:
            entities.append(HOMOGLYPH)
            categories.append("unicode_confusable")
        elif bucket == 3:
            entities.append("kurer.example")
            categories.append("regional_alias")
        elif bucket == 4:
            entities.append("ace.info")
            categories.append("short_generic")
        elif bucket == 5:
            entities.append(
                f"deep.long.{rng.randrange(1000)}.acme-bank.example.co.uk"
            )
            categories.append("long_domain")
        elif bucket == 6:
            entities.append(f"*.pages.client{index}.github.io")
            categories.append("private_suffix")
        elif bucket == 7:
            entities.append(f"unrelated{index}.example.org")
            categories.append("unrelated")
        elif bucket == 8:
            entities.append("vertex.example" if index % 2 else "vortex.example")
            categories.append("similar_unrelated")
        else:
            entities.append(entities[-1] if entities else "acme-bank.example.com")
            categories.append("duplicate")
    return entities, categories


def build_observations(entities: list[str]) -> list[DiscoveryObservation]:
    return [
        DiscoveryObservation(
            source_id="ct_observation",
            observation_type=ObservationType.CERTIFICATE,
            original_entity=entity,
            canonical_entity=entity,
            provenance=Provenance.PROVIDER_REPORTED,
            source_record_id=f"ct-{index:06d}",
        )
        for index, entity in enumerate(entities)
    ]


def _frozen_index(brands: tuple[BrandProfile, ...] = BENCH_BRANDS) -> Any:
    return freeze_brands(
        brands,
        policy_version=MATCHING_VERSION,
        algorithm_fingerprint=MATCHING_ALGORITHM_FINGERPRINT,
    )


def _reference_asset_match(value: str, subject: Any) -> bool:
    """Faithful pre-DIE-05B ``_matches_asset`` used as an oracle."""
    normalized = normalize_entity(value)
    if not normalized.canonical_hostname:
        return normalized.original.casefold() == subject.original.casefold()
    if normalized.canonical_hostname == subject.canonical_hostname:
        return True
    if (
        normalized.registrable_domain
        and normalized.registrable_domain == subject.registrable_domain
    ):
        return True
    if normalized.wildcard_input and subject.canonical_hostname.endswith(
        "." + normalized.canonical_hostname
    ):
        return True
    return False


# ---------------------------------------------------------------------------
# Exact-outcome tests
# ---------------------------------------------------------------------------


def test_frozen_index_is_versioned_hashed_and_reused() -> None:
    first = _frozen_index()
    assert _frozen_index() is first
    assert first.schema_version == FROZEN_SCHEMA_VERSION
    assert len(first.brands) == 16
    assert first.brands[0].fingerprint == brand_fingerprint(
        BENCH_BRANDS[0], policy_version=MATCHING_VERSION,
        algorithm_fingerprint=MATCHING_ALGORITHM_FINGERPRINT,
    )
    metadata_only = BENCH_BRANDS[:-1] + (
        BrandProfile(
            BENCH_BRANDS[-1].brand_id, BENCH_BRANDS[-1].primary_name,
            BENCH_BRANDS[-1].primary_domain, metadata={"ignored": True},
        ),
    )
    assert _frozen_index(metadata_only).cache_key == first.cache_key
    renamed = BENCH_BRANDS[:-1] + (
        BrandProfile("brand_10", "Different Name", "brand10.example.com"),
    )
    assert _frozen_index(renamed).cache_key != first.cache_key


def test_frozen_brand_values_equal_reference_derivation() -> None:
    brand = _frozen_index().brands[5]
    assert brand.brand_id == "brand_0"
    # The vendored PSL lists example.com as a public suffix, so the ICANN
    # registrable domain is example.com and its first label is "example".
    assert brand.domain_full == "example.com"
    assert brand.domain_core == "example"
    assert "example" in brand.exact_terms
    assert "Brand0".casefold() in brand.exact_terms
    assert "brand0" in brand.lexical_terms
    assert 6 in brand.term_lengths
    assert brand.alias_skeletons == ()


@pytest.mark.parametrize(
    "value,entity",
    [
        ("acme-example.net", "acme-example.net"),
        ("acme-example.com", "login.acme-example.com"),
        ("*.acme-example.com", "x.y.acme-example.com"),
        ("ACME-EXAMPLE.COM.", "acme-example.com"),
        ("not-a-domain!", "not-a-domain!"),
        ("acme-example.net", "unrelated.example.org"),
    ],
)
def test_frozen_asset_replays_reference_matching(value: str, entity: str) -> None:
    frozen = freeze_asset(value)
    subject = normalize_entity(entity)
    assert frozen.matches(subject) is _reference_asset_match(value, subject)


def test_similarity_bounds_never_drop_a_real_match() -> None:
    samples = (
        "acme-bank", "acmebank", "brand0", "brand1", "vertex", "vortex",
        "kurer", "курьер", "аcme-bank", "abcdef", "abdcfe", "a", "",
        "very-long-regional-brand-name",
    )
    for left in samples:
        for right in samples:
            allowed = bounds_allow(
                left, right, threshold=0.80,
                core_bag=Counter(left), term_bag=Counter(right),
            )
            if similarity_ratio(left, right) >= 0.80:
                assert allowed is True, (left, right)


@pytest.mark.parametrize(
    "entity,brands,strategy,expected",
    [
        ("acme-example.com", (ACME,), M4, {"acme": 1.0}),
        ("login.acme-example.com", (ACME,), M1, {"acme": 1.0}),
        ("acme-example.net", (ACME,), M4, {"acme": 0.9}),
        ("unrelated-example.com", (ACME,), M1, {}),
        ("solara.example", (SOLARA, SOLARA_LABS), M4, {}),
        ("north-star.net", (NORTH, OTHER_NORTH), M4, {}),
        ("ace.info", (ACE,), M4, {}),
        ("ace.com", (ACE,), M4, {"ace": 1.0}),
        ("acme-example.myhosting.com", (ACME,), M4, {}),
        ("acme-example.net", (EXCLUDED,), M4, {}),
        ("secure.acme-example.com", (AUTHORIZED,), M4, {"authorized": 1.0}),
        (HOMOGLYPH, (BANK,), M3, {"bank": 0.6}),
        (HOMOGLYPH, (BANK,), M4, {"bank": 0.6}),
        ("kurer.example", (COURIER,), M4, {"courier": 0.9}),
        ("bancoregional.com", (REGIONAL,), M4, {"regional": 0.9}),
        ("vertex.com", (VERTEX, VORTEX), M4, {
            "vertex": 1.0, "vortex": 0.8333333333333334,
        }),
        ("pages.example.github.io", (ACME,), M4, {}),
    ],
)
def test_exact_outcomes_match_exhaustive_oracle(
    entity: str, brands: tuple[BrandProfile, ...], strategy: str,
    expected: dict[str, float],
) -> None:
    assert match(entity, brands, strategy) == expected
    assert match_reference(entity, brands, strategy) == expected
    assert explain(entity, brands, strategy)["scores"] == expected
    assert explain_optimized(entity, brands, strategy)["scores"] == expected


@pytest.mark.parametrize(
    "entity,brands,strategy,reason",
    [
        ("ace.info", (ACE,), M4, "generic_or_short_term"),
        ("acme-example.myhosting.com", (ACME,), M4, "hosted_subdomain_ambiguous"),
        ("acme-example.net", (EXCLUDED,), M4, "known_exclusion"),
        ("solara.example", (SOLARA, SOLARA_LABS), M4, "multiple_possible_brands"),
    ],
)
def test_abstention_reasons_are_identical(
    entity: str, brands: tuple[BrandProfile, ...], strategy: str, reason: str,
) -> None:
    assert explain(entity, brands, strategy)["abstention_reasons"] == [reason]
    assert explain_optimized(entity, brands, strategy)["abstention_reasons"] == [reason]


def test_duplicate_brand_ids_and_invalid_strategy_are_preserved() -> None:
    assert match("acme-example.com", (ACME, ACME), M4) == {}
    assert match_reference("acme-example.com", (ACME, ACME), M4) == {}
    with pytest.raises(ValueError, match="unknown brand matching strategy"):
        match("acme-example.com", (ACME,), "AI_VERDICT")


def test_authorized_context_forces_full_brand_evaluation() -> None:
    observation = DiscoveryObservation(
        source_id="ct_observation",
        observation_type=ObservationType.CERTIFICATE,
        original_entity="acme-bank.com",
        canonical_entity="acme-bank.com",
        source_metadata={"authorized_context": True},
    )
    optimized = explain_optimized(observation, BENCH_BRANDS, M4)
    assert optimized["prefilter"]["brands_evaluated"] == len(BENCH_BRANDS)
    assert match(observation, BENCH_BRANDS, M4) == match_reference(
        observation, BENCH_BRANDS, M4
    )


def test_prefilter_drops_unrelated_brands_without_losing_matches() -> None:
    for entity in (
        "zzz-unrelated.test", "random-987.co.uk", "x.unrelated.internal",
    ):
        details = explain_optimized(entity, BENCH_BRANDS, M4)
        assert details["prefilter"]["brands_evaluated"] == 0
        assert details["scores"] == {}
        assert details["scores"] == match_reference(entity, BENCH_BRANDS, M4)


def test_prefilter_is_a_sound_superset_on_controlled_corpus() -> None:
    entities, _ = build_corpus(200)
    for strategy in sorted(STRATEGIES):
        for entity in entities:
            reference = explain(entity, BENCH_BRANDS, strategy)
            optimized = explain_optimized(entity, BENCH_BRANDS, strategy)
            assert match(entity, BENCH_BRANDS, strategy) == match_reference(
                entity, BENCH_BRANDS, strategy
            )
            assert optimized["scores"] == reference["scores"]
            assert optimized["abstained"] == reference["abstained"]
            assert optimized["abstention_reasons"] == reference["abstention_reasons"]
            candidates = set(optimized["prefilter"]["evaluated_brand_ids"])
            for brand_id, info in reference["brands"].items():
                if info["score"] > 0.0 or info["reason"] in {
                    "known_exclusion", "hosted_subdomain_ambiguous",
                }:
                    assert brand_id in candidates, (entity, strategy, brand_id)


def test_dedup_group_count_is_stable() -> None:
    entities, _ = build_corpus(200)
    observations = build_observations(entities)
    groups = group_observations(observations)
    assert len(groups) == len({e for e in entities if e})
    assert groups == group_observations(observations)


# ---------------------------------------------------------------------------
# Measurement / artifact generation (not collected as tests)
# ---------------------------------------------------------------------------


def measure_current(count: int) -> dict[str, Any]:
    """Same stage breakdown as the captured baseline, on the optimized code."""
    entities, _ = build_corpus(count)
    observations = build_observations(entities)

    started = time.perf_counter()
    parsed = [normalize_entity(entity) for entity in entities]
    parsing = time.perf_counter() - started

    started = time.perf_counter()
    normalized = [normalize_observation(obs) for obs in observations]
    normalization = time.perf_counter() - started

    started = time.perf_counter()
    for item in normalized:
        confusable_skeleton(item.unicode_hostname)
    confusable = time.perf_counter() - started

    cores = [
        (item.registrable_domain or item.canonical_hostname).split(".", 1)[0]
        for item in normalized
    ]
    terms = [brand.domain_core for brand in _frozen_index().brands]
    started = time.perf_counter()
    for core in cores:
        if core:
            for term in terms:
                similarity_ratio(core, term)
    similarity = time.perf_counter() - started

    started = time.perf_counter()
    results = [match(item, BENCH_BRANDS, M4) for item in normalized]
    matching = time.perf_counter() - started

    started = time.perf_counter()
    groups = group_observations(observations)
    dedup = time.perf_counter() - started

    started = time.perf_counter()
    blob = json.dumps(
        [(entity, result) for entity, result in zip(entities, results)],
        ensure_ascii=False,
    )
    serialization = time.perf_counter() - started

    return {
        "records": count,
        "brands": len(BENCH_BRANDS),
        "matched": sum(bool(result) for result in results),
        "duplicates": count - len(set(entities)),
        "stages_seconds": {
            "parsing_normalize_entity": round(parsing, 4),
            "identity_normalization_observations": round(normalization, 4),
            "confusable_analysis_isolated": round(confusable, 4),
            "similarity_isolated_all_pairs": round(similarity, 4),
            "brand_matching_match_M4": round(matching, 4),
            "deduplication": round(dedup, 4),
            "serialization": round(serialization, 4),
        },
        "groups": len(groups),
        "serialized_bytes": len(blob.encode("utf-8")),
    }


def equivalence_report(count: int) -> dict[str, Any]:
    entities, categories = build_corpus(count)
    overall: dict[str, Any] = {}
    per_category: dict[str, Any] = {}
    for strategy in sorted(STRATEGIES):
        identical = additional = lost = 0
        abstention_changes = rank_changes = prefilter_false_negatives = 0
        candidates_total = 0
        for entity, category in zip(entities, categories):
            reference = match_reference(entity, BENCH_BRANDS, strategy)
            optimized = match(entity, BENCH_BRANDS, strategy)
            details = explain_optimized(entity, BENCH_BRANDS, strategy)
            exhaustive = explain(entity, BENCH_BRANDS, strategy)
            candidates = set(details["prefilter"]["evaluated_brand_ids"])
            candidates_total += len(candidates)
            if optimized == reference:
                identical += 1
            else:
                lost += len(set(reference) - set(optimized))
                additional += len(set(optimized) - set(reference))
            if details["abstention_reasons"] != exhaustive["abstention_reasons"]:
                abstention_changes += 1
            ref_order = [key for key, _ in sorted(
                reference.items(), key=lambda item: (-item[1], item[0])
            )]
            opt_order = [key for key, _ in sorted(
                optimized.items(), key=lambda item: (-item[1], item[0])
            )]
            if ref_order != opt_order:
                rank_changes += 1
            for brand_id, info in exhaustive["brands"].items():
                if info["score"] > 0.0 and brand_id not in candidates:
                    prefilter_false_negatives += 1
            bucket = per_category.setdefault(category, {
                "records": 0, "identical": 0, "lost": 0, "additional": 0,
            })
            bucket["records"] += 1
            bucket["identical" if optimized == reference else (
                "lost" if set(reference) - set(optimized) else "additional"
            )] += 1
        overall[strategy] = {
            "records": count,
            "identical": identical,
            "additional": additional,
            "lost": lost,
            "abstention_changes": abstention_changes,
            "rank_changes": rank_changes,
            "prefilter_false_negatives": prefilter_false_negatives,
            "prefilter_candidates_total": candidates_total,
            "average_brands_evaluated": round(candidates_total / count, 4),
        }
    return {"overall": overall, "per_category": per_category}


def build_equivalence_artifact() -> dict[str, Any]:
    tracemalloc.start()
    started = time.perf_counter()
    cpu_started = time.process_time()
    after = measure_current(2000)
    after["wall_seconds"] = round(time.perf_counter() - started, 4)
    after["cpu_seconds"] = round(time.process_time() - cpu_started, 4)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    after["peak_memory_bytes"] = peak
    after["records_per_second"] = round(2000 / after["wall_seconds"], 1)

    equivalence = equivalence_report(400)
    before = BASELINE_MEASURED["2000"]
    before_match = before["stages_seconds"]["brand_matching_match_M4"]
    after_match = after["stages_seconds"]["brand_matching_match_M4"]
    return {
        "schema": "die05b-matching-equivalence-v1",
        "checkpoint": "DIE-05B",
        "result_kind": "synthetic_controlled",
        "offline": True,
        "empirical_status": "NOT_CLAIMED",
        "versions": {
            "matching_version": MATCHING_VERSION,
            "matching_algorithm_fingerprint": MATCHING_ALGORITHM_FINGERPRINT,
            "frozen_schema_version": FROZEN_SCHEMA_VERSION,
            "prefilter_schema_version": PREFILTER_SCHEMA_VERSION,
            "identity_version": IDENTITY_VERSION,
            "fixture_seed": 20261129,
        },
        "fixtures": {
            "records_for_timing": 2000,
            "records_for_equivalence": 400,
            "brand_count": 16,
            "match_rate_before": before["match_rate"],
            "match_rate_after": after["matched"] / 2000,
            "duplicates": before["duplicates"],
            "categories": [
                "positive_alias", "unicode_confusable", "regional_alias",
                "short_generic", "long_domain", "private_suffix",
                "unrelated", "similar_unrelated", "duplicate",
            ],
        },
        "before": BASELINE_MEASURED,
        "after": after,
        "speedup": {
            "brand_matching_stage": round(before_match / after_match, 2),
            "wall": round(before["wall_seconds"] / after["wall_seconds"], 2),
            "records_per_second_before": before["records_per_second"],
            "records_per_second_after": after["records_per_second"],
        },
        "bottlenecks": {
            "evidence": BASELINE_MEASURED["cprofile_top"],
            "total_seconds": BASELINE_MEASURED["cprofile_total_seconds"],
            "conclusion": BASELINE_MEASURED["conclusion"],
        },
        "prefilter": {
            "exact": True,
            "approximate": False,
            "precomputed_representations": [
                "canonical domain tokens (domain_full / domain_core)",
                "name and alias exact + lexical terms",
                "confusable skeletons (domain and aliases)",
                "pre-normalized exclusions and approved assets",
                "script sets for domain and names",
                "per-term lengths and character multisets",
                "shared exact-term index encoding multi-brand ambiguity potential",
            ],
            "ambiguity": (
                "Pairwise multi-brand ambiguity is resolved at evaluation time "
                "from the shared exact-term index and the subject's score vector; "
                "it is not frozen per brand because it depends on every candidate."
            ),
            "sound_indexes": [
                "exact token / registrable domain / label",
                "confusable skeleton",
                "pre-normalized exclusions and approved assets",
                "wildcard hostname suffix (exact string check)",
            ],
            "sound_bounds": [
                "length: min(len_a, len_b) >= T * max(len_a, len_b)",
                "character multiset: dist >= max_c |count_a-count_b|",
                "character multiset: dist >= ceil(sum_c |count_a-count_b| / 2)",
            ],
            "not_used": [
                "prefix/suffix and higher n-gram pruning (unsound for edit distance)",
            ],
            "early_caching": [
                "per-record similarity memoization",
                "per-record core character-bag memoization",
            ],
        },
        "equivalence": equivalence,
        "budgets": {
            "experimental_max_records": 10000,
            "experimental_max_brands": 64,
            "experimental_max_runtime_seconds": 30.0,
            "production_verification_cap": 8,
            "measurement_is_offline_only": True,
        },
        "limitations": [
            "Synthetic controlled fixtures only; no licensed feed, live network, "
            "provider activation, database or Neon connection was used.",
            "No production module imports this experiment; no production change.",
            "Timing is machine-dependent; equivalence counts are deterministic.",
            "Fingerprints exclude BrandProfile.metadata because the matcher never reads it.",
            "The isolated stage timers overlap the whole-pipeline timer; they are "
            "diagnostic breakdowns, not additive accounting.",
            "The exhaustive reference remains available for validation.",
        ],
        "live_network": False,
        "provider_activation": False,
        "neon": False,
        "production_change": False,
        "rank_49_tuning": False,
        "deterministic_except_timing": True,
    }


if __name__ == "__main__":
    artifact = build_equivalence_artifact()
    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT.write_text(
        json.dumps(artifact, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {ARTIFACT}")
