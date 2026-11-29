#!/usr/bin/env python3
"""DIE-05D real-data discovery experiment (already-acquired snapshot only).

Usage:
  PYTHONDONTWRITEBYTECODE=1 python scripts/eval/die05d_experiment.py \
      --output-dir docs/intelligence/benchmarks/artifacts

This is an offline read of the already-acquired, safety-checked WhoisDS free
domain-only NRD snapshot. There is no acquisition, provider call, DNS query,
live verification of a selection, Neon, credential or production integration.
Raw domain strings never enter Git or an artifact: only counts, hashes and
identifiers are written. Label-dependent metrics are UNKNOWN, never zero.

The frozen configuration hash is computed BEFORE evaluation; recomputation is
required for every evaluation. Results emit no threat verdict.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import time
import tracemalloc
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import identity as identity_mod  # noqa: E402
from core.discovery.similarity import rank_candidates as production_rank  # noqa: E402
from core.permutations import generate as production_generate  # noqa: E402
from experiments.discovery import brand_matching as bm  # noqa: E402
from experiments.discovery import die05c_metrics as cm  # noqa: E402
from experiments.discovery import die05c_scheduler as sch  # noqa: E402
from experiments.discovery import whoisds as w  # noqa: E402
from experiments.discovery.contracts import BrandProfile, THREAT_VERDICT  # noqa: E402
from experiments.discovery.normalization import normalize_entity  # noqa: E402

POLICY_VERSION = "die05d-experiment-v1"
SCHEMA_MANIFEST = "die05d-real-observation-manifest-v1"
SCHEMA_PER_BRAND = "die05d-per-brand-results-v1"
SCHEMA_P0 = "die05d-p0-production-reference-v1"
SCHEMA_SCHEDULER = "die05d-scheduler-results-v1"
SCHEMA_PERFORMANCE = "die05d-performance-v1"

ARTIFACT_NAMES = (
    "die05d_real_observation_manifest",
    "die05d_per_brand_results",
    "die05d_p0_production_reference",
    "die05d_scheduler_results",
    "die05d_performance",
)

RAW_DIR = Path("C:/Users/hm/AppData/Local/Temp/opencode/die05d/raw")
ZIP_PATH = RAW_DIR / "nrd_2026-11-28.zip"
TEXT_PATH = RAW_DIR / "extracted" / "domain-names.txt"
ZIP_SHA256 = "f81c61c6f000d523858c74c2a736ffa1643d5b340e839389c9f314aa65adac14"
TEXT_SHA256 = "7ba337a75343dd748a74d1e96e1086caa00d5c20cfea30de22f5b2b41e681cd0"
DEFAULT_OUTPUT = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
ACQUISITION_MANIFEST = DEFAULT_OUTPUT / "die05d_acquisition_manifest.json"
BRAND_PROFILES = DEFAULT_OUTPUT / "die05d_brand_profiles.json"
APPROVED_TEMP = Path("C:/Users/hm/AppData/Local/Temp/opencode")

K_VALUES: tuple[int, ...] = (8, 20, 50, 100, 250)
PRODUCTION_K = 8
BUDGETS: dict[str, int] = {
    "generation": 2000,
    "retention": 250,
    "investigation_selection": 8,
}
SOURCE_ARMS: tuple[str, ...] = (
    "D0_GENERATION_ONLY", "D1_OBSERVATION_ONLY", "D2_UNION",
)
SCHEDULER_ARMS: tuple[str, ...] = (
    "D2_BASELINE", "D3_SOURCE_DIVERSE", "D4_EVIDENCE_AWARE", "D5_HYBRID",
)
P0_ARM = "P0_PRODUCTION_BASELINE"
LABEL_DEPENDENT_METRICS: tuple[str, ...] = (
    "independent_label_precision", "independent_label_recall",
    "incremental_labelled_coverage", "cost_per_labelled_true_positive",
    "false_positive_burden", "novel_brand_count",
)
DENOMINATORS: dict[str, str] = {
    "duplicate_rate": "lines read from the frozen snapshot",
    "source_coverage": "distinct source-population entities of this arm",
    "overlap_jaccard": "union of the two compared retained sets at this K",
    "retention_rate": "distinct M4-matched and deduplicated candidates before ranking",
    "displacement": "entities retained by the comparison arm at this K",
    "abstention": "distinct candidates offered to the frozen M4 matcher",
    "unfilled_slots": "requested offline ranking depth",
    "observed_not_generated": "count; no ratio denominator",
    "matcher_selected": "count; no ratio denominator",
    "selected": "count; no ratio denominator",
    "candidate_volume": "count; no ratio denominator",
}


def _canonical(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sha(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@lru_cache(maxsize=None)
def _norm(value: str):
    """Cached core.identity projection (values are frozen, keys are strings)."""
    return normalize_entity(value)


def _digest(entities: Sequence[str]) -> str:
    return hashlib.sha256("\n".join(sorted(entities)).encode("utf-8")).hexdigest()


def _ratio(name: str, numerator: int, denominator: int, *, extra: Mapping[str, Any] | None = None):
    return cm.measured_ratio(
        name, numerator, denominator, unit="entity",
        denominator_policy=DENOMINATORS.get(name, "explicit entity count"),
        extra=extra,
    )


def _count(name: str, value: int, *, extra: Mapping[str, Any] | None = None):
    return cm.measured_count(name, value, unit="entity", extra=extra)


def _unknown_block(*, brand_id: str | None = None, k: int | None = None) -> dict[str, Any]:
    extra: dict[str, Any] = {}
    if brand_id is not None:
        extra["brand_id"] = brand_id
    if k is not None:
        extra["k"] = k
    return {
        name: cm.unknown_metric(name, extra=extra, reason="independent_labels_blocked")
        for name in LABEL_DEPENDENT_METRICS
    }


def load_frozen_inputs() -> tuple[dict[str, Any], dict[str, Any]]:
    """Read and verify the already-frozen acquisition manifest and brand set."""
    manifest_raw = ACQUISITION_MANIFEST.read_bytes()
    manifest = json.loads(manifest_raw)
    if _sha({key: value for key, value in manifest.items() if key != "sha256"}) != manifest["sha256"]:
        raise ValueError("DIE-05D acquisition manifest hash mismatch")
    brands_raw = BRAND_PROFILES.read_bytes()
    brands = json.loads(brands_raw)
    if _sha({key: value for key, value in brands.items() if key != "sha256"}) != brands["sha256"]:
        raise ValueError("DIE-05D frozen brand profile hash mismatch")
    if manifest["brand_profiles_sha256"] != brands["sha256"]:
        raise ValueError("acquisition manifest and brand profile hashes disagree")
    if len(brands["brand_profiles"]) != 5:
        raise ValueError("expected exactly five frozen research brands")
    if _sha_bytes(ZIP_PATH.read_bytes()) != ZIP_SHA256:
        raise ValueError("frozen NRD ZIP hash mismatch")
    if _sha_bytes(TEXT_PATH.read_bytes()) != TEXT_SHA256:
        raise ValueError("frozen extracted domain list hash mismatch")
    return manifest, brands


@lru_cache(maxsize=1)
def freeze_config() -> dict[str, Any]:
    """Freeze every comparison input before evaluation (deterministic)."""
    manifest, brands = load_frozen_inputs()
    config: dict[str, Any] = {
        "schema": "die05d-frozen-config-v1",
        "policy_version": POLICY_VERSION,
        "freeze_precedes_evaluation": True,
        "freeze_order": ["freeze_config", "assert_frozen_hash", "evaluate", "write_artifacts"],
        "checkpoint": "DIE-05D",
        "versions": {
            "experiment": POLICY_VERSION,
            "whoisds_adapter": w.POLICY_VERSION,
            "identity": identity_mod.POLICY_VERSION,
            "idna_policy": identity_mod.IDNA_POLICY,
            "matching": bm.MATCHING_VERSION,
            "matching_fingerprint": bm.MATCHING_ALGORITHM_FINGERPRINT,
            "scheduler": sch.POLICY_VERSION,
            "label_free_metrics": cm.POLICY_VERSION,
        },
        "data": {
            "data_classification": w.DATA_CLASSIFICATION,
            "permission_scope": w.PERMISSION_SCOPE,
            "source_id": w.SOURCE_ID,
            "source_product": manifest["product"],
            "snapshot_id": w.DEFAULT_SNAPSHOT_ID,
            "list_creation_date": w.LIST_CREATION_DATE,
            "observation_date_source": "LIST_CREATION_DATE",
            "registration_timestamp_used": False,
            "collection_timestamp": w.COLLECTED_AT,
            "snapshot_cutoff": w.SNAPSHOT_CUTOFF,
            "transformation_version": w.TRANSFORMATION_VERSION,
            "license_ref": w.DEFAULT_LICENSE_REF,
            "raw_zip_sha256": ZIP_SHA256,
            "extracted_text_sha256": TEXT_SHA256,
            "acquisition_manifest_sha256": manifest["sha256"],
            "brand_profiles_sha256": brands["sha256"],
            "raw_domains_in_artifacts": False,
        },
        "scope": manifest["scope"],
        "brands": {
            "count": len(brands["brand_profiles"]),
            "brand_ids": [item["id"] for item in brands["brand_profiles"]],
        },
        "budgets": dict(sorted(BUDGETS.items())),
        "arms": {
            "source_contribution": list(SOURCE_ARMS),
            "scheduler": list(SCHEDULER_ARMS),
            "p0_reference": P0_ARM,
            "source_neutral_key": "(-M4 relevance, canonical_hostname)",
            "tie_break": "canonical_hostname ascending",
        },
        "k_values": list(K_VALUES),
        "production_relevant_k": PRODUCTION_K,
        "diagnostic_k_values": [k for k in K_VALUES if k != PRODUCTION_K],
        "metric_definitions": {
            "measured": [
                "generated", "observed", "overlap", "observed_not_generated",
                "matcher_selected", "retained", "selected", "displaced",
                "abstentions", "unfilled_slots", "duplicate_rate",
                "hostname_accounting", "registrable_domain_accounting",
            ],
            "label_dependent": list(LABEL_DEPENDENT_METRICS),
            "denominators": dict(sorted(DENOMINATORS.items())),
        },
        "restrictions": {
            "live_acquisition": False,
            "provider_calls": False,
            "neon": False,
            "production_integration": False,
            "live_verification_of_selections": False,
            "label_based_tuning": False,
            "raw_redistribution": False,
            "personal_whois_data": False,
        },
        "classification": THREAT_VERDICT,
    }
    config["sha256"] = _sha(config)
    return config


def config_sha256(config: Mapping[str, Any]) -> str:
    return _sha({key: value for key, value in config.items() if key != "sha256"})


def assert_frozen_hash(config: Mapping[str, Any], expected: str) -> None:
    actual = config_sha256(config)
    if actual != expected:
        raise ValueError(f"DIE-05D frozen config mismatch: expected {expected}, got {actual}")


@lru_cache(maxsize=1)
def _matching_brands() -> tuple[BrandProfile, ...]:
    return build_brands(load_frozen_inputs()[1])


@lru_cache(maxsize=None)
def _m4_scores(host: str) -> dict[str, float]:
    """Frozen M4 decision for one canonical hostname, source-neutrally."""
    return bm.match(_norm(host), _matching_brands(), bm.M4)


def build_brands(brands_payload: Mapping[str, Any]) -> tuple[BrandProfile, ...]:
    return tuple(
        BrandProfile(
            brand_id=item["id"],
            primary_name=item["name"],
            primary_domain=item["official_domain"],
            aliases=tuple(item.get("aliases", ())),
            approved_assets=(),
            known_exclusions=tuple(item.get("exclusions", ())),
            scripts=(),
        )
        for item in brands_payload["brand_profiles"]
    )


@lru_cache(maxsize=16)
def _generated_candidates(official_domain: str) -> tuple[Any, ...]:
    """Actual production generation, then actual production ranking (P0)."""
    generated = production_generate(
        official_domain, max_candidates=BUDGETS["generation"], rank_by_similarity=True
    )
    ranked = production_rank(list(generated), official_domain)
    return tuple(ranked)


@lru_cache(maxsize=1)
def _observed_index() -> dict[str, Any]:
    """One bounded pass over the frozen snapshot: identities + M4 scores."""
    from experiments.discovery.normalization import NormalizedObservation

    score_cache: dict[str, dict[str, float]] = {}
    norm_cache: dict[str, NormalizedObservation] = {}
    output = _temp_path("die05d-observed-")
    stream = w.stream_snapshot(TEXT_PATH, output, limits=w.WhoisDSLimits())
    if stream.status.value != "COMPLETE" or not stream.source_complete:
        raise ValueError(f"DIE-05D stream not complete: {stream.status.value}")
    stream_output_bytes = output.stat().st_size
    for line in output.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        host = row["canonical_hostname"]
        if host not in norm_cache:
            norm_cache[host] = _norm(host)
        if host not in score_cache:
            score_cache[host] = _m4_scores(host)
    output.unlink(missing_ok=True)
    counts = dict(stream.counts)
    return {
        "hostname_scores": score_cache,
        "norm": norm_cache,
        "stream_counts": counts,
        "stats": {
            "lines_read": counts["lines"],
            "lines_rejected": counts["lines_rejected"],
            "duplicates_dropped": counts["duplicates_dropped"],
            "ineligible_dropped": counts["ineligible_dropped"],
            "observations_emitted": counts["observations_written"],
        },
        "final_input_sha256": stream.final_input_sha256,
        "stream_output_bytes": stream_output_bytes,
    }


def _temp_path(prefix: str) -> Path:
    """Process-local, approved-temp NDJSON path (never inside the repository)."""
    return APPROVED_TEMP / f"{prefix}{_sha({'prefix': prefix})[:12]}-{os.getpid()}.jsonl"


class _LazyScores(Mapping[str, dict[str, float]]):
    """Observed score cache with lazy, frozen fallback for generated entities."""

    def __init__(self, known: Mapping[str, dict[str, float]]) -> None:
        self._known = dict(known)

    def __getitem__(self, key: str) -> dict[str, float]:
        if key not in self._known:
            self._known[key] = _m4_scores(key)
        return self._known[key]

    def __iter__(self):
        return iter(self._known)

    def __len__(self) -> int:
        return len(self._known)


@dataclass(frozen=True, slots=True)
class ArmResult:
    arm: str
    strategy: str
    source_entities: frozenset[str]
    matched: frozenset[str]
    ranked: tuple[str, ...]
    abstentions: int
    views: tuple[Any, ...]


def _views_for(
    entities: Sequence[str],
    *,
    scores: Mapping[str, Mapping[str, float]],
    brand_id: str,
    source_for: Mapping[str, str],
) -> list[Any]:
    views: list[Any] = []
    for entity in sorted(entities):
        score = float(scores.get(entity, {}).get(brand_id, 0.0))
        source_id = source_for.get(entity, "unknown")
        origin = (
            "INDEPENDENT_OBSERVATION"
            if source_id == w.SOURCE_ID or source_id == "union:generated+observed"
            else "GENERATED_HYPOTHESIS"
        )
        evidence = 1 if "observed" in source_id else 0
        views.append(sch.build_view(entity, source_id, origin, score, evidence))
    return views


def _build_arm(
    arm: str,
    *,
    matched: Sequence[str],
    scores: Mapping[str, Mapping[str, float]],
    brand_id: str,
    source_for: Mapping[str, str],
    source_entities: frozenset[str],
    strategy: str = sch.SOURCE_NEUTRAL,
) -> ArmResult:
    matched_set = frozenset(matched)
    views = _views_for(sorted(matched_set), scores=scores, brand_id=brand_id, source_for=source_for)
    ranked = tuple(sch.rank_views(views, strategy))
    abstentions = sum(1 for entity in source_entities if not scores.get(entity))
    return ArmResult(
        arm=arm, strategy=strategy, source_entities=source_entities,
        matched=matched_set, ranked=ranked, abstentions=abstentions,
        views=tuple(views),
    )


def _identity_counts(entities: Sequence[str]) -> dict[str, int]:
    hostnames = set()
    registrable = set()
    tenants = set()
    urls = set()
    for entity in entities:
        normalized = _norm(entity)
        if normalized.canonical_hostname:
            hostnames.add(normalized.canonical_hostname)
        if normalized.registrable_domain:
            registrable.add(normalized.registrable_domain)
        if (
            normalized.private_registrable_domain
            and normalized.private_registrable_domain != normalized.registrable_domain
        ):
            tenants.add(normalized.private_registrable_domain)
        if normalized.url_scope is not None:
            urls.add(normalized.url_scope.display_url)
    return {
        "canonical_hostnames": len(hostnames),
        "icann_registrable_domains": len(registrable),
        "hosted_tenants": len(tenants),
        "urls": len(urls),
    }


def _k_diagnostics(
    arm: ArmResult,
    comparison: ArmResult | None,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in K_VALUES:
        top = frozenset(arm.ranked[:k])
        compared = frozenset(comparison.ranked[:k]) if comparison else frozenset()
        union = top | compared
        out[str(k)] = {
            "production_relevant": k == PRODUCTION_K,
            "retained": len(top),
            "unfilled_slots": max(0, k - len(top)),
            "selection_digest": _digest(arm.ranked[:k]),
            "overlap_jaccard": _ratio(
                "overlap_jaccard", len(top & compared), len(union),
                extra={"k": k, "comparison": comparison.arm if comparison else None},
            ),
            "displacement": _ratio(
                "displacement", len(compared - top), len(compared),
                extra={"k": k, "comparison": comparison.arm if comparison else None},
            ) if comparison else None,
            "label_dependent_metrics": _unknown_block(k=k),
        }
    return out


@lru_cache(maxsize=1)
def _build_deterministic_artifacts() -> tuple[dict[str, Any], ...]:
    """Rebuild every deterministic artifact from frozen inputs (no timing)."""
    config = freeze_config()
    assert_frozen_hash(config, config["sha256"])
    manifest, brands_payload = load_frozen_inputs()
    brands = build_brands(brands_payload)
    index = _observed_index()
    scores = _LazyScores(index["hostname_scores"])
    stats: dict[str, int] = index["stats"]

    per_brand: dict[str, Any] = {}
    p0_brands: dict[str, Any] = {}
    scheduler_brands: dict[str, Any] = {}
    brand_volumes: dict[str, Any] = {}

    for brand in brands:
        candidates = list(_generated_candidates(brand.primary_domain))
        generated_hostnames = sorted({
            _norm(candidate.domain).canonical_hostname
            for candidate in candidates
            if _norm(candidate.domain).canonical_hostname
        })
        generated = frozenset(generated_hostnames)
        observed = frozenset(
            host for host, brand_scores in scores.items()
            if brand_scores.get(brand.brand_id, 0.0) > 0.0
        )
        overlap = generated & observed
        observed_not_generated = observed - generated
        union = generated | observed
        source_for: dict[str, str] = {}
        for host in generated:
            source_for[host] = "production_generate"
        for host in observed:
            source_for[host] = (
                "union:generated+observed" if host in generated else w.SOURCE_ID
            )
        # A candidate matching a different brand or abstaining is not selected
        # for this brand; restrict the matched sets to positive M4 scores.
        d0 = _build_arm(
            "D0_GENERATION_ONLY",
            matched=sorted(host for host in generated if scores.get(host, {}).get(brand.brand_id, 0) > 0),
            scores=scores, brand_id=brand.brand_id, source_for=source_for, source_entities=generated,
        )
        d1 = _build_arm(
            "D1_OBSERVATION_ONLY", matched=sorted(observed), scores=scores,
            brand_id=brand.brand_id, source_for=source_for, source_entities=observed,
        )
        d2 = _build_arm(
            "D2_UNION",
            matched=sorted(host for host in union if scores.get(host, {}).get(brand.brand_id, 0) > 0),
            scores=scores, brand_id=brand.brand_id, source_for=source_for, source_entities=union,
        )
        arms = {
            "D0_GENERATION_ONLY": d0,
            "D1_OBSERVATION_ONLY": d1,
            "D2_UNION": d2,
        }
        comparison = {
            "D0_GENERATION_ONLY": d1,
            "D1_OBSERVATION_ONLY": d0,
            "D2_UNION": d0,
        }
        brand_volumes[brand.brand_id] = {
            "generated_entities": len(generated),
            "observed_entities": len(observed),
            "overlap_entities": len(overlap),
            "observed_not_generated_entities": len(observed_not_generated),
            "union_entities": len(union),
            "union_digest": _digest(union),
            "identity_layers": _identity_counts(sorted(union)),
            "generated_identity_layers": _identity_counts(sorted(generated)),
            "observed_identity_layers": _identity_counts(sorted(observed)),
            "duplicate_rate": _ratio(
                "duplicate_rate", stats["duplicates_dropped"], stats["lines_read"]
            ),
        }

        per_brand[brand.brand_id] = {
            "brand_profile_sha256": _sha({
                "id": brand.brand_id, "name": brand.primary_name,
                "official_domain": brand.primary_domain,
                "aliases": list(brand.aliases),
            }),
            "budgets": dict(BUDGETS),
            "source_arms": {
                name: {
                    "scheduler": arm.strategy,
                    "generated": len(generated) if name == "D0_GENERATION_ONLY" else 0,
                    "observed": len(observed) if name == "D1_OBSERVATION_ONLY" else 0,
                    "source_population": len(arm.source_entities),
                    "matcher_selected": _count("matcher_selected", len(arm.matched)),
                    "retained": _count(
                        "retained", min(len(arm.matched), BUDGETS["retention"])
                    ),
                    "selected": _count(
                        "selected", len(arm.ranked[:PRODUCTION_K])
                    ),
                    "selection_digest": _digest(arm.ranked[:PRODUCTION_K]),
                    "abstentions": _ratio(
                        "abstention", arm.abstentions, len(arm.source_entities)
                    ),
                    "unfilled_slots": _count(
                        "unfilled_slots", max(0, PRODUCTION_K - len(arm.ranked[:PRODUCTION_K]))
                    ),
                    "source_coverage": _ratio(
                        "source_coverage",
                        len(frozenset(arm.ranked[:PRODUCTION_K]) & arm.source_entities),
                        len(arm.source_entities),
                    ),
                    "displaced": _ratio(
                        "displacement",
                        len(frozenset(comparison[name].ranked[:PRODUCTION_K])
                            - frozenset(arm.ranked[:PRODUCTION_K])),
                        len(comparison[name].ranked[:PRODUCTION_K]),
                    ),
                    "comparison_arm": comparison[name].arm,
                    "hostname_accounting": _identity_counts(sorted(arm.ranked[:PRODUCTION_K])),
                    "at_k": _k_diagnostics(arm, comparison[name]),
                }
                for name, arm in arms.items()
            },
            "overlap": _count("overlap", len(overlap)),
            "observed_not_generated": _count(
                "observed_not_generated", len(observed_not_generated)
            ),
            "label_dependent_metrics": _unknown_block(brand_id=brand.brand_id),
            "classification": THREAT_VERDICT,
            "no_live_verification": True,
        }

        p0_ranked = [candidate.domain for candidate in candidates]
        p0_brands[brand.brand_id] = {
            "official_domain": brand.primary_domain,
            "generated": len(p0_ranked),
            "ranked": len(p0_ranked),
            "retained": min(len(p0_ranked), BUDGETS["retention"]),
            "selected": len(p0_ranked[:PRODUCTION_K]),
            "selection_digest": _digest(p0_ranked[:PRODUCTION_K]),
            "selection_source": "core.permutations.generate + core.discovery.similarity.rank_candidates",
            "identity_layers": _identity_counts(p0_ranked[:PRODUCTION_K]),
            "label_dependent_metrics": _unknown_block(brand_id=brand.brand_id),
            "no_live_verification": True,
            "classification": THREAT_VERDICT,
        }

        union_matched = sorted(
            host for host in union if scores.get(host, {}).get(brand.brand_id, 0) > 0
        )
        scheduler_arms_out: dict[str, Any] = {}
        baseline = d2.ranked
        scheduler_views = _views_for(
            sorted(union_matched), scores=scores, brand_id=brand.brand_id,
            source_for=source_for,
        )
        for strategy in SCHEDULER_ARMS:
            ranked = tuple(sch.rank_views(scheduler_views, strategy))
            scheduler_arms_out[strategy] = {
                "scheduler": strategy,
                "definition": sch.STRATEGY_DEFINITIONS[strategy],
                "union_digest": _digest(union),
                "union_entities": len(union),
                "matched": len(union_matched),
                "retained": min(len(ranked), BUDGETS["retention"]),
                "selected": len(ranked[:PRODUCTION_K]),
                "selection_digest": _digest(ranked[:PRODUCTION_K]),
                "displacement_at_8": _ratio(
                    "displacement",
                    len(frozenset(baseline[:PRODUCTION_K]) - frozenset(ranked[:PRODUCTION_K])),
                    len(frozenset(baseline[:PRODUCTION_K])),
                    extra={"k": PRODUCTION_K},
                ),
                "at_k": {
                    str(k): {
                        "retained": len(ranked[:k]),
                        "unfilled_slots": max(0, k - len(ranked[:k])),
                        "displacement_vs_baseline": _ratio(
                            "displacement",
                            len(frozenset(baseline[:k]) - frozenset(ranked[:k])),
                            len(frozenset(baseline[:k])),
                            extra={"k": k},
                        ),
                    }
                    for k in K_VALUES
                },
                "label_dependent_metrics": _unknown_block(brand_id=brand.brand_id),
            }
        scheduler_brands[brand.brand_id] = {
            "union_digest": _digest(union),
            "same_frozen_union": True,
            "equal_budgets": dict(BUDGETS),
            "held_out_labels_used_in_selection": False,
            "label_based_tuning": False,
            "arms": scheduler_arms_out,
            "classification": THREAT_VERDICT,
        }

    manifest_artifact = {
        "schema": SCHEMA_MANIFEST,
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config["sha256"],
        "execution_payload_sha256": _sha({
            "config": config["sha256"],
            "adapter": _sha_bytes(Path(w.__file__).read_bytes()),
            "script": _sha_bytes(Path(__file__).read_bytes()),
        }),
        "component_sha256": {
            "whoisds_adapter": _sha_bytes(Path(w.__file__).read_bytes()),
            "experiment_script": _sha_bytes(Path(__file__).read_bytes()),
            "frozen_config": config["sha256"],
            "acquisition_manifest": manifest["sha256"],
            "brand_profiles": brands_payload["sha256"],
        },
        "source": {
            "source_id": w.SOURCE_ID,
            "product": manifest["product"],
            "official_pages": manifest["official_pages"],
            "snapshot_id": w.DEFAULT_SNAPSHOT_ID,
            "zip_path_outside_git": str(ZIP_PATH),
            "zip_sha256": ZIP_SHA256,
            "extracted_text_sha256": TEXT_SHA256,
            "final_input_sha256": index["final_input_sha256"],
            "source_record_identity": f"{w.DEFAULT_SNAPSHOT_ID}:L<zero-based-line-index>",
            "raw_domains_in_artifacts": False,
        },
        "counts": dict(index["stats"]),
        "duplicate_rate": _ratio(
            "duplicate_rate", stats["duplicates_dropped"], stats["lines_read"]
        ),
        "identity": {
            "canonical_hostname_from": "core.identity via normalization.normalize_entity",
            "icann_registrable_domain": "core.identity ICANN PSL view",
            "hosted_tenant_scope": "core.identity private PSL view where it differs",
            "idna_policy": identity_mod.IDNA_POLICY,
        },
        "temporal": {
            "observation_date": w.OBSERVED_AT,
            "observation_date_source": "LIST_CREATION_DATE",
            "registration_timestamp_used": False,
            "collection_timestamp": w.COLLECTED_AT,
            "snapshot_cutoff": w.SNAPSHOT_CUTOFF,
        },
        "observation": {
            "type": w.WhoisDSObservationType.NRD_LISTING.value,
            "origin": "INDEPENDENT_OBSERVATION",
            "provenance": "PROVIDER_REPORTED",
            "transformation_version": w.TRANSFORMATION_VERSION,
            "license_ref": w.DEFAULT_LICENSE_REF,
            "license_status": w.LICENSE_STATUS,
        },
        "data_classification": w.DATA_CLASSIFICATION,
        "permission_scope": w.PERMISSION_SCOPE,
        "denominators": dict(sorted(DENOMINATORS.items())),
        "per_brand_candidate_volume": brand_volumes,
        "classification": THREAT_VERDICT,
        "label_dependent_metrics": _unknown_block(),
        "live_acquisition": False,
        "provider_calls": False,
        "neon": False,
        "production_integration": False,
        "live_verification_of_selections": False,
    }

    per_brand_artifact = {
        "schema": SCHEMA_PER_BRAND,
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config["sha256"],
        "result_kind": "real_observation",
        "empirical_status": "MEASURED_ON_FROZEN_SNAPSHOT",
        "data_classification": w.DATA_CLASSIFICATION,
        "permission_scope": w.PERMISSION_SCOPE,
        "budgets": dict(BUDGETS),
        "source_neutral_representation": "(-M4 relevance, canonical_hostname) for every source",
        "production_relevant_k": PRODUCTION_K,
        "diagnostic_k_values": [k for k in K_VALUES if k != PRODUCTION_K],
        "ranking_depths_do_not_raise_budgets": True,
        "unfilled_slots_are_false_positives": False,
        "brands": per_brand,
        "denominators": dict(sorted(DENOMINATORS.items())),
        "raw_domains_in_artifacts": False,
        "classification": THREAT_VERDICT,
        "live_verification_of_selections": False,
    }
    p0_artifact = {
        "schema": SCHEMA_P0,
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config["sha256"],
        "generation": {
            "function": "core.permutations.generate",
            "max_candidates_requested": BUDGETS["generation"],
            "rank_by_similarity": True,
            "source_sha256": _sha_bytes(
                (ROOT / "core" / "permutations.py").read_bytes().replace(b"\r\n", b"\n")
            ),
        },
        "ranking": {
            "function": "core.discovery.similarity.rank_candidates",
            "source_sha256": _sha_bytes(
                (ROOT / "core" / "discovery" / "similarity.py").read_bytes().replace(b"\r\n", b"\n")
            ),
        },
        "budgets": dict(BUDGETS),
        "brands": p0_brands,
        "data_classification": w.DATA_CLASSIFICATION,
        "permission_scope": w.PERMISSION_SCOPE,
        "raw_domains_in_artifacts": False,
        "classification": THREAT_VERDICT,
        "live_verification_of_selections": False,
    }
    scheduler_artifact = {
        "schema": SCHEMA_SCHEDULER,
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config["sha256"],
        "baseline": "D2_BASELINE",
        "schedulers": list(SCHEDULER_ARMS),
        "selection_projection": "entity, source_id, origin, M4 relevance, evidence lineage count",
        "held_out_labels_used_in_selection": False,
        "label_based_tuning": False,
        "same_frozen_union_per_brand": True,
        "budgets": dict(BUDGETS),
        "brands": scheduler_brands,
        "data_classification": w.DATA_CLASSIFICATION,
        "permission_scope": w.PERMISSION_SCOPE,
        "raw_domains_in_artifacts": False,
        "classification": THREAT_VERDICT,
    }
    return manifest_artifact, per_brand_artifact, p0_artifact, scheduler_artifact


def _resume_check() -> dict[str, Any]:
    """Bounded synthetic fixture proving exact replay/resume (no raw data)."""
    approved = APPROVED_TEMP if APPROVED_TEMP.is_dir() else Path(tempfile.gettempdir())
    records = [
        f"die05d-resume-{index}.example.com" if index % 3 else f"die05d-resume-{index - 1}.example.com"
        for index in range(9)
    ]
    limits = w.WhoisDSLimits(max_total_lines=9, max_batch_lines=3)
    with tempfile.TemporaryDirectory(prefix="die05d-resume-", dir=approved) as folder:
        root = Path(folder)
        source = root / "domains.txt"
        source.write_text("\n".join(records) + "\n", encoding="utf-8")
        full = w.stream_snapshot(source, root / "full.jsonl", limits=limits)
        checkpoint = dict(full.checkpoint["batch_checkpoints"][1])
        resumed = w.stream_snapshot(source, root / "resumed.jsonl", limits=limits, resume_from=checkpoint)
        bad = w.stream_snapshot(
            source, root / "bad.jsonl", limits=limits,
            resume_from=dict(checkpoint, input_sha256="0" * 64),
        )
        combined = (root / "full.jsonl").read_text(encoding="utf-8").splitlines()
        suffix = (root / "resumed.jsonl").read_text(encoding="utf-8").splitlines()
        tail_equal = combined[-len(suffix):] == suffix if suffix else True
        return {
            "data_kind": "SYNTHETIC_CONTROLLED",
            "input_lines": len(records),
            "full_status": full.status.value,
            "resumed_status": resumed.status.value,
            "resumed_lines": len(suffix),
            "bad_checkpoint_status": bad.status.value,
            "tail_equal": tail_equal,
            "pass": bool(
                full.status.value == "COMPLETE"
                and resumed.status.value == "COMPLETE"
                and tail_equal
                and bad.status.value == "FAILED"
            ),
        }


def performance_artifact(
    config: Mapping[str, Any], peak_memory_bytes: int, wall_seconds: float | None = None
) -> dict[str, Any]:
    """Local measurements only; no extrapolation or production claim."""
    index = _observed_index()
    brands = _matching_brands()
    hostnames = sorted(index["hostname_scores"])
    norm = index["norm"]

    start = time.perf_counter()
    _ = [normalize_entity(host) for host in hostnames]
    canonicalize_seconds = time.perf_counter() - start

    start = time.perf_counter()
    _ = [bm.match(norm[host], brands, bm.M4) for host in hostnames]
    match_seconds = time.perf_counter() - start

    start = time.perf_counter()
    rank_count = 0
    for brand in brands:
        generated = {
            _norm(candidate.domain).canonical_hostname
            for candidate in _generated_candidates(brand.primary_domain)
        }
        union = sorted(set(hostnames) | {host for host in generated if host})
        matched = [
            host for host in union
            if _m4_scores(host).get(brand.brand_id, 0) > 0
        ]
        views = [
            sch.build_view(host, w.SOURCE_ID, "INDEPENDENT_OBSERVATION", 0.5, 1)
            for host in matched
        ]
        for strategy in sch.STRATEGIES:
            sch.rank_views(views, strategy)
            rank_count += len(views)
    rank_seconds = time.perf_counter() - start

    stream_counts = index["stream_counts"]
    output_bytes = index["stream_output_bytes"]
    raw_bytes = TEXT_PATH.stat().st_size

    def throughput(count: int, seconds: float) -> dict[str, Any]:
        return {
            "records": count,
            "seconds_local": round(seconds, 6),
            "records_per_second_local": round(count / seconds, 3) if seconds > 0 else None,
        }

    resume = _resume_check()
    return {
        "schema": SCHEMA_PERFORMANCE,
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config["sha256"],
        "data_classification": w.DATA_CLASSIFICATION,
        "permission_scope": w.PERMISSION_SCOPE,
        "measured_local": {
            "parse_stream": {
                **throughput(stream_counts["lines"], float(stream_counts["runtime_seconds"])),
                "note": (
                    "one full bounded WhoisDS stream; includes canonicalize, dedup, "
                    "eligibility; measured with peak-memory tracing active, while "
                    "canonicalize/match/rank are untraced micro-benchmarks"
                ),
            },
            "canonicalize": throughput(len(hostnames), canonicalize_seconds),
            "match": throughput(len(hostnames), match_seconds),
            "rank": {**throughput(rank_count, rank_seconds),
                     "note": "all scheduler strategies over the frozen union per brand"},
            "wall_seconds_local": round(wall_seconds, 6) if wall_seconds is not None else None,
            "peak_memory_bytes_local": max(0, peak_memory_bytes),
            "input_bytes": raw_bytes,
            "observation_output_bytes": output_bytes,
            "storage_amplification": round(output_bytes / raw_bytes, 3) if raw_bytes else None,
            "duplicate_rate": _ratio(
                "duplicate_rate", stream_counts["duplicates_dropped"], stream_counts["lines"]
            ),
            "resume_correctness": resume,
        },
        "deterministic_view": {
            "parse_stream": "normalized:platform-dependent",
            "canonicalize": "normalized:platform-dependent",
            "match": "normalized:platform-dependent",
            "rank": "normalized:platform-dependent",
            "wall_seconds_local": "normalized:platform-dependent",
            "peak_memory_bytes_local": "normalized:platform-dependent",
            "storage_amplification": "measured on this run; not extrapolated",
        },
        "extrapolation": "NOT_PERFORMED",
        "runs_complete": True,
        "incomplete_runs": [],
        "classification": THREAT_VERDICT,
        "no_live_verification_of_selections": True,
    }


def run_evaluation(expected_sha256: str | None = None) -> dict[str, dict[str, Any]]:
    config = freeze_config()
    assert_frozen_hash(config, expected_sha256 or config["sha256"])
    started = time.perf_counter()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    baseline = tracemalloc.get_traced_memory()[0] if tracing else 0
    deterministic = _build_deterministic_artifacts()
    _, peak = tracemalloc.get_traced_memory()
    if not tracing:
        tracemalloc.stop()
    performance = performance_artifact(config, max(0, peak - baseline))
    performance["measured_local"]["wall_seconds_local"] = round(time.perf_counter() - started, 6)
    return dict(zip(ARTIFACT_NAMES, (*deterministic, performance)))


def write_artifacts(destination: Path, artifacts: Mapping[str, Mapping[str, Any]]) -> list[Path]:
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name in ARTIFACT_NAMES:
        path = destination / f"{name}.json"
        path.write_text(
            json.dumps(artifacts[name], indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    config = freeze_config()
    artifacts = run_evaluation(config["sha256"])
    written = write_artifacts(args.output_dir, artifacts)
    summary = {
        "frozen_config_sha256": config["sha256"],
        "artifacts": [path.name for path in written],
        "data_classification": w.DATA_CLASSIFICATION,
        "permission_scope": w.PERMISSION_SCOPE,
        "duplicate_rate": artifacts["die05d_real_observation_manifest"]["duplicate_rate"]["value"],
        "brands": sorted(artifacts["die05d_per_brand_results"]["brands"]),
        "performance_complete": artifacts["die05d_performance"]["runs_complete"],
        "resume_pass": artifacts["die05d_performance"]["measured_local"]["resume_correctness"]["pass"],
        "live_network": False,
        "live_verification_of_selections": False,
        "classification": THREAT_VERDICT,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
