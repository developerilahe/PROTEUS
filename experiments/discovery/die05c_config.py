"""DIE-05C frozen configuration, recorded BEFORE any evaluation.

This module is additive and experimental. It never imports a live provider,
Neon, DNSniffer raw data or production generation/scoring code paths that can
perform I/O. It reads the already frozen DIE-05B synthetic corpus and the
read-only generator configuration used by the existing offline runner.

The freeze is deterministic: no wall-clock value is part of the hashed payload,
so an artifact can be reproduced and checked against its recorded SHA-256. The
runner refuses to evaluate unless the hash it was given matches the hash it
recomputes from this module.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from . import brand_matching as bm
from . import budgets as b
from . import corpus as dc
from . import metrics as m
from . import runner as rn

POLICY_VERSION = "die05c-config-v1"
SCHEMA = "die05c-frozen-config-v1"

# Only K=8 is production relevant. Larger depths are offline diagnostics and
# never authorize additional live requests, inspections or observations.
K_VALUES: tuple[int, ...] = (8, 20, 50, 100, 250)
PRODUCTION_RELEVANT_K = 8
DIAGNOSTIC_K_VALUES: tuple[int, ...] = tuple(k for k in K_VALUES if k != PRODUCTION_RELEVANT_K)

# Identical effective budgets for every arm. These mirror readonly production
# caps; the experiment never raises them. IP is an inspection-enrichment cap and
# is reported but never consumed by an offline arm.
EFFECTIVE_BUDGETS: dict[str, int] = {
    "generation": 2000,
    "retention": 250,
    "verification": 8,
    "inspection": 20,
    "observation": 20,
    "ip": 4,
}

# Deterministic, in-repo partition salt. It partitions only the synthetic
# controlled corpus; it is NOT a held-out label set and grants no access to any
# external or restricted cohort.
PARTITION_SALT = "die05c-synthetic-partition-v1"

SOURCE_CONTRIBUTION_ARMS: tuple[str, ...] = (
    "D0_GENERATION_ONLY", "D1_OBSERVATION_ONLY", "D2_UNION",
)
SCHEDULER_ARMS: tuple[str, ...] = (
    "D2_BASELINE", "D3_SOURCE_DIVERSE", "D4_EVIDENCE_AWARE", "D5_HYBRID",
)
IDENTITY_LAYERS: tuple[str, ...] = (
    "raw_records", "observations", "canonical_hostnames",
    "icann_registrable_domains", "hosted_tenants", "urls",
)
DATA_KINDS: tuple[str, ...] = ("SYNTHETIC_CONTROLLED", "PERMITTED_HISTORICAL_REGRESSION")

# The source-contribution arms must not be given a scheduler that can exploit a
# source-specific signal. Every entity, regardless of origin, is scored by the
# same frozen M4 matcher and ranked by the same deterministic key.
SOURCE_NEUTRAL_REPRESENTATION = (
    "All candidates, generated or observed, are scored by the frozen M4 matcher "
    "on their canonical entity and ranked by (-score, canonical_entity). "
    "Generator weights, observation-origin bonuses, relevance labels and held-out "
    "data are never ranking inputs. A scheduler that cannot rank a source type "
    "uses this same key for that type; no arm receives a stronger scheduler."
)

# Metric definitions are frozen by name and denominator policy. Label-dependent
# precision/recall are deliberately absent: they remain UNKNOWN, never zero.
LABEL_DEPENDENT_METRICS: tuple[str, ...] = (
    "independent_label_precision", "independent_label_recall",
    "incremental_labelled_coverage", "cost_per_labelled_true_positive",
    "false_positive_burden", "novel_brand_count",
)
MEASURED_METRICS: tuple[str, ...] = (
    "source_coverage", "overlap_jaccard", "volume", "retention_rate",
    "displacement", "abstention", "unfilled_slots", "incremental_volume",
    "duplicate_inflation",
)
DENOMINATOR_POLICIES: dict[str, str] = {
    "source_coverage": "distinct source-population entities of the arm at this K",
    "overlap_jaccard": "union of the two compared retained sets at this K",
    "volume": "count; no ratio denominator",
    "retention_rate": "distinct matched and deduplicated candidates before ranking",
    "displacement": "entities retained by the comparison arm at this K",
    "abstention": "distinct candidates considered by the frozen matcher",
    "unfilled_slots": "requested offline ranking depth K",
    "incremental_volume": "entities retained by the comparison arm at this K",
    "duplicate_inflation": "raw source records for the arm",
}


def _canonical(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sha(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def _brand_payload() -> list[dict[str, Any]]:
    return [
        {
            "brand_id": brand.brand_id,
            "primary_name": brand.primary_name,
            "primary_domain": brand.primary_domain,
            "aliases": list(brand.aliases),
            "approved_assets": list(brand.approved_assets),
            "known_exclusions": list(brand.known_exclusions),
            "scripts": list(brand.scripts),
        }
        for brand in dc.BRANDS
    ]


def _observation_payload() -> list[dict[str, Any]]:
    return [dict(record) for record in dc.OBSERVATION_RECORDS]


def _generated_payload() -> list[str]:
    return sorted(rn.generated_entities())


def freeze_config() -> dict[str, Any]:
    """Freeze every comparison input. Called once, before evaluation starts."""
    generated = _generated_payload()
    config: dict[str, Any] = {
        "schema": SCHEMA,
        "policy_version": POLICY_VERSION,
        "freeze_precedes_evaluation": True,
        "freeze_order": ["freeze_config", "assert_frozen_hash", "evaluate", "write_artifacts"],
        "versions": {
            "corpus_policy_version": dc.POLICY_VERSION,
            "budget_policy_version": b.POLICY_VERSION,
            "metric_version": m.POLICY_VERSION,
            "runner_policy_version": rn.POLICY_VERSION,
            "matching_version": bm.MATCHING_VERSION,
            "matching_algorithm_fingerprint": bm.MATCHING_ALGORITHM_FINGERPRINT,
            "generation": rn.frozen_generation_config(),
        },
        "brand_profiles": {
            "count": len(dc.BRANDS),
            "sha256": _sha({"brands": _brand_payload()}),
            "brand_ids": [brand.brand_id for brand in dc.BRANDS],
        },
        "generator": {
            "max_candidates": EFFECTIVE_BUDGETS["generation"],
            "population_count": len(generated),
            "population_sha256": hashlib.sha256("\n".join(generated).encode("utf-8")).hexdigest(),
        },
        "matcher": {
            "strategy": bm.M4,
            "strategies": sorted(bm.STRATEGIES),
            "fingerprint": bm.MATCHING_ALGORITHM_FINGERPRINT,
            "path": "experiments.discovery.brand_matching.match (sound prefilter)",
            "reference_cross_check": "experiments.discovery.brand_matching.match_reference",
        },
        "scheduler": {
            "source_contribution_arms": list(SOURCE_CONTRIBUTION_ARMS),
            "scheduling_arms": list(SCHEDULER_ARMS),
            "source_neutral_representation": SOURCE_NEUTRAL_REPRESENTATION,
            "tie_break": "canonical_entity ascending",
            "use_held_out_labels_in_selection": False,
        },
        "dataset_versions": {
            "corpus_sha256": dc.CORPUS_SHA256,
            "observation_records": len(dc.OBSERVATION_RECORDS),
            "observation_records_sha256": _sha({"records": _observation_payload()}),
            "unique_observed_entities": len(dc.CATEGORY_BY_ENTITY),
            "data_kind": "SYNTHETIC_CONTROLLED",
        },
        "cutoffs": {
            "window_start": dc.WINDOW_START,
            "snapshot_cutoff": dc.SNAPSHOT_CUTOFF,
            "future_timestamp": dc.FUTURE_TIMESTAMP,
        },
        "partition": {
            "salt": PARTITION_SALT,
            "scope": "synthetic controlled corpus only; no external cohort",
            "held_out_labels_present": False,
        },
        "metric_definitions": {
            "measured": list(MEASURED_METRICS),
            "label_dependent": list(LABEL_DEPENDENT_METRICS),
            "denominator_policies": dict(sorted(DENOMINATOR_POLICIES.items())),
            "k_values": list(K_VALUES),
            "production_relevant_k": PRODUCTION_RELEVANT_K,
            "diagnostic_k_values": list(DIAGNOSTIC_K_VALUES),
            "unfilled_slots_are_false_positives": False,
        },
        "budgets": {
            "effective": dict(sorted(EFFECTIVE_BUDGETS.items())),
            "budget_limits": b.BudgetLimits().as_dict(),
            "ranking_depths_do_not_raise_budgets": True,
        },
        "identity_layers": list(IDENTITY_LAYERS),
        "data_kinds": list(DATA_KINDS),
        "restrictions": {
            "live_provider_acquisition": False,
            "dnsniffer_raw_data_reuse": False,
            "neon": False,
            "production_integration": False,
            "scoring_or_weight_changes": False,
            "credential_use": False,
        },
    }
    config["sha256"] = _sha(config)
    return config


def config_sha256(config: Mapping[str, Any]) -> str:
    """Recompute the hash of a config payload with its self-hash removed."""
    payload = {key: value for key, value in config.items() if key != "sha256"}
    return _sha(payload)


def assert_frozen_hash(config: Mapping[str, Any], expected_sha256: str) -> None:
    """Refuse to evaluate when the frozen config changed after recording."""
    actual = config_sha256(config)
    if actual != expected_sha256:
        raise ValueError(
            f"DIE-05C frozen config mismatch: expected {expected_sha256}, got {actual}"
        )


__all__ = [
    "POLICY_VERSION", "SCHEMA", "K_VALUES", "PRODUCTION_RELEVANT_K",
    "DIAGNOSTIC_K_VALUES", "EFFECTIVE_BUDGETS", "PARTITION_SALT",
    "SOURCE_CONTRIBUTION_ARMS", "SCHEDULER_ARMS", "IDENTITY_LAYERS", "DATA_KINDS",
    "SOURCE_NEUTRAL_REPRESENTATION", "LABEL_DEPENDENT_METRICS", "MEASURED_METRICS",
    "DENOMINATOR_POLICIES", "freeze_config", "config_sha256", "assert_frozen_hash",
]
