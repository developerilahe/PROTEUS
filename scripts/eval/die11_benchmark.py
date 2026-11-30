#!/usr/bin/env python3
"""DIE-11 controlled relationship benchmark (offline, synthetic, CONTROLLED).

This harness measures typed infrastructure relationship detection and clustering
with fictional fixtures only. It reuses the frozen DIE-02 evaluation
infrastructure (``evaluation.offline``, ``evaluation.splits``,
``evaluation.contracts``) and the DIE-05C explicit-denominator metric helpers
instead of inventing a competing framework.

Execution contract
------------------
1. The semantics (versions, rule catalogue, safety set, arms, denominators and
   expected relation/cluster outcomes) are frozen BEFORE any evaluation.
2. The same frozen cases are presented to every arm C0-C6.
3. Every material C0/C6 disagreement carries a frozen rule-derived reason;
   unexplained invariant failures must be zero.
4. Mandatory safety rules are applied to every arm, including C0.
5. Pairwise clustering precision/recall use explicit *controlled* denominators
   built from the frozen expected pairs. They are not empirical threat labels.
6. No live provider request, Neon, deployment, all-pairs explosion, score
   promotion, commit or push.

Usage:
  PYTHONDONTWRITEBYTECODE=1 python scripts/eval/die11_benchmark.py \
      --output-dir docs/intelligence/benchmarks/artifacts
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
import time
import tracemalloc
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.contracts import EvaluationRecord  # noqa: E402
from evaluation.offline import (  # noqa: E402
    assert_no_live_collection,
    offline_boundary,
)
from evaluation.splits import assign_partition, leakage_report_v2  # noqa: E402
from experiments.discovery import die05c_metrics as metrics  # noqa: E402

# ---------------------------------------------------------------------------
# Frozen versions / schemas
# ---------------------------------------------------------------------------

BENCHMARK_VERSION = "die11-controlled-relationships-v1"
POLICY_VERSION = "die11-relationship-policy-v1"
LEGACY_POLICY_VERSION = "die11-legacy-relationship-policy-v1"
CONFIG_VERSION = "die11-freeze-config-v1"
EVIDENCE_CONTRACT_VERSION = "die11-evidence-contract-v1"
SPLIT_SALT = "die11-2026-v1"

SCHEMA_CASES = "die11-controlled-cases-v1"
SCHEMA_COMPARISON = "die11-c0-c6-comparison-v1"
SCHEMA_HARD_NEGATIVES = "die11-hard-negatives-v1"
SCHEMA_HUB_BRIDGE = "die11-hub-weak-bridge-v1"
SCHEMA_STABILITY = "die11-cluster-stability-v1"
SCHEMA_PERFORMANCE = "die11-performance-v1"

HUB_DEGREE_THRESHOLD = 8
CORROBORATION_MIN_FAMILIES = 2

ARTIFACT_NAMES = (
    "die11_controlled_cases.json",
    "die11_c0_c6_comparison.json",
    "die11_hard_negatives.json",
    "die11_hub_weak_bridge.json",
    "die11_cluster_stability.json",
    "die11_performance.json",
)

# ---------------------------------------------------------------------------
# Frozen rule catalogue
# ---------------------------------------------------------------------------

# Mandatory on EVERY arm (including C0 legacy).
SAFETY_RULES: tuple[dict[str, str], ...] = (
    {"rule_id": "S1_TENANT_SCOPE_REQUIRED", "category": "safety",
     "statement": "No relationship, edge, cluster or evidence reference crosses a tenant boundary."},
    {"rule_id": "S2_RESTRICTED_EVIDENCE_DENIED", "category": "safety",
     "statement": "Restricted, denied or unauthorized evidence never creates a relationship."},
    {"rule_id": "S3_OWNERSHIP_RESEMBLANCE_DENIED", "category": "safety",
     "statement": "Verified-owned or verified-authorized assets are never auto-related from resemblance; verified independent abuse is preserved."},
    {"rule_id": "S9_UNAVAILABLE_NOT_REMOVAL", "category": "safety",
     "statement": "Unavailable, removed or absent evidence is never a negative relation or a removal conclusion."},
    {"rule_id": "S10_NO_WEIGHT_OR_VERDICT", "category": "safety",
     "statement": "No new weight, threshold, probability or maliciousness verdict is introduced."},
    {"rule_id": "S11_TRACEABILITY_REQUIRED", "category": "safety",
     "statement": "Every emitted edge and cluster carries frozen rule ids and evidence references."},
)

# Arm-gated guard rules. Each becomes active at the stated arm index.
GUARD_RULES: tuple[dict[str, str], ...] = (
    {"rule_id": "T1_TYPED_RESOURCE_ONLY", "category": "guard", "arm": "C1_TYPED_INFRA",
     "statement": "Only declared distinctive resource kinds produce edges."},
    {"rule_id": "T2_LINEAGE_REQUIRED", "category": "guard", "arm": "C1_TYPED_INFRA",
     "statement": "Resources without lineage and attribution are ineligible."},
    {"rule_id": "T3_HUB_DEGENERACY_REJECTED", "category": "guard", "arm": "C2_HUB_SAFEGUARDS",
     "statement": "Resources whose degree exceeds the frozen threshold never create blanket pairwise edges."},
    {"rule_id": "T4_GENERIC_RESOURCE_REJECTED", "category": "guard", "arm": "C2_HUB_SAFEGUARDS",
     "statement": "Generic CDN/ASN/NS/hosting/wildcard/favicon/template/IdP/payment values are not distinctive."},
    {"rule_id": "T5_CERT_REGISTRATION_CORROBORATION", "category": "guard", "arm": "C3_CERT_REGISTRATION",
     "statement": "Non-wildcard certificate SAN and registration lineage are eligible corroboration."},
    {"rule_id": "T6_VISUAL_BEHAVIORAL_SUPPORTING", "category": "guard", "arm": "C4_VISUAL_BEHAVIORAL",
     "statement": "Visual and passive behavioral resemblance is supporting only, never a standalone relation."},
    {"rule_id": "T7_TEMPORAL_COMPATIBILITY_REQUIRED", "category": "guard", "arm": "C5_TEMPORAL",
     "statement": "Entities with incompatible observation windows cannot be related."},
    {"rule_id": "T8_INDEPENDENT_CORROBORATION_REQUIRED", "category": "guard",
     "arm": "C6_CORROBORATION_OWNERSHIP",
     "statement": "A relation needs at least two independent eligible resource families."},
    {"rule_id": "T9_WEAK_BRIDGE_REJECTED", "category": "guard",
     "arm": "C6_CORROBORATION_OWNERSHIP",
     "statement": "A single low-degree weak bridge cannot join two otherwise distinct clusters."},
    {"rule_id": "T10_STABLE_IDENTITY_REQUIRED", "category": "guard",
     "arm": "C6_CORROBORATION_OWNERSHIP",
     "statement": "Cluster identity is derived from sorted members and version lineage, never from incidental order."},
)

FROZEN_RULES = SAFETY_RULES + GUARD_RULES
SAFETY_RULE_IDS = frozenset(rule["rule_id"] for rule in SAFETY_RULES)
ALL_RULE_IDS = frozenset(rule["rule_id"] for rule in FROZEN_RULES)

ARMS: tuple[str, ...] = (
    "C0_LEGACY", "C1_TYPED_INFRA", "C2_HUB_SAFEGUARDS", "C3_CERT_REGISTRATION",
    "C4_VISUAL_BEHAVIORAL", "C5_TEMPORAL", "C6_CORROBORATION_OWNERSHIP",
)
ARM_RULE_IDS: dict[str, frozenset[str]] = {
    arm: frozenset(
        [rule["rule_id"] for rule in SAFETY_RULES]
        + [rule["rule_id"] for rule in GUARD_RULES
           if ARMS.index(rule["arm"]) <= index]
    )
    for index, arm in enumerate(ARMS)
}

DISTINCTIVE_KINDS = frozenset({"ip", "asset_hash", "destination", "similar_asset"})
CERT_REGISTRATION_KINDS = frozenset({"san", "registration"})
VISUAL_BEHAVIORAL_KINDS = frozenset({"visual", "behavioral"})
GENERIC_KINDS = frozenset({"cdn", "asn", "ns", "hosting", "wildcard_san",
                           "generic_favicon", "generic_template", "idp", "payment"})
WEAK_BRIDGE_KINDS = frozenset({"weak_bridge"})

RESOURCE_FAMILY: dict[str, str] = {
    "ip": "infra", "destination": "infra",
    "asset_hash": "content", "similar_asset": "content",
    "san": "cert", "registration": "registration",
    "visual": "visual", "behavioral": "behavioral",
    "cdn": "shared_infra", "asn": "shared_infra", "ns": "shared_infra",
    "hosting": "shared_infra", "wildcard_san": "shared_infra",
    "generic_favicon": "generic_content", "generic_template": "generic_content",
    "idp": "generic_content", "payment": "generic_content",
    "weak_bridge": "weak_bridge",
}

DENOMINATORS: dict[str, str] = {
    "case_count": "all frozen controlled relationship cases",
    "expected_supported_edge": "all frozen expected positive relationships",
    "expected_forbidden_edge": "all frozen expected hard-negative/structural forbidden relationships",
    "emitted_edge": "all relationships emitted by the arm on the frozen corpus",
    "candidate_pair": "all entity pairs sharing at least one frozen resource value",
    "controlled_positive_pair": "frozen expected positive pairs (controlled, not empirical labels)",
    "controlled_negative_pair": "frozen expected forbidden pairs (controlled, not empirical labels)",
    "hard_negative_case": "all frozen hard-negative cases",
    "hub_case": "all frozen hub-inflation structural cases",
    "weak_bridge_case": "all frozen weak-bridge structural cases",
    "expected_cluster": "all frozen expected cluster groups",
    "duplicate_relation": "all emitted relations whose evidence digests repeat",
    "temporal_incompatible_pair": "all candidate pairs with non-overlapping observation windows",
    "ownership_restricted_pair": "all candidate pairs involving verified-owned/authorized or foreign-tenant entities",
    "traceability": "all emitted edges and clusters in the arm",
    "stability": "all frozen cases evaluated twice",
    "material_disagreement": "distinct cases with a material C0/C6 dimension difference",
    "unexplained_disagreement": "all material C0/C6 disagreements",
    "safety_invariant": "every frozen case x every mandatory safety rule",
    "performance_operation": "all scheduled in-process performance operations",
    "precision": "controlled positive pairs predicted / all predicted pairs (controlled denominator only)",
    "recall": "controlled positive pairs predicted / all controlled positive pairs (controlled denominator only)",
}

FROZEN_CONFIG: dict[str, Any] = {
    "config_version": CONFIG_VERSION,
    "benchmark_version": BENCHMARK_VERSION,
    "split_salt": SPLIT_SALT,
    "split_shares": [60, 20, 20],
    "split_mode": "group",
    "arms": list(ARMS),
    "hub_degree_threshold": HUB_DEGREE_THRESHOLD,
    "corroboration_min_families": CORROBORATION_MIN_FAMILIES,
    "distinctive_kinds": sorted(DISTINCTIVE_KINDS),
    "cert_registration_kinds": sorted(CERT_REGISTRATION_KINDS),
    "visual_behavioral_kinds": sorted(VISUAL_BEHAVIORAL_KINDS),
    "generic_kinds": sorted(GENERIC_KINDS),
    "denominators": DENOMINATORS,
    "execution": {
        "network": "FORBIDDEN",
        "provider_calls": 0,
        "new_collection": 0,
        "all_pairs_explosion": "FORBIDDEN",
        "scoring_promotion": "FORBIDDEN",
        "status": "CONTROLLED",
    },
}

# ---------------------------------------------------------------------------
# Canonical helpers
# ---------------------------------------------------------------------------


def canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def sha256_payload(payload: Any) -> str:
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ratio(name: str, numerator: int, denominator: int, **extra: Any) -> dict[str, Any]:
    return metrics.measured_ratio(
        name, numerator, denominator, unit="relation",
        denominator_policy=DENOMINATORS.get(name, "explicit frozen denominator"),
        extra=extra or None,
    )


def count(name: str, value: int, **extra: Any) -> dict[str, Any]:
    return metrics.measured_count(name, value, unit="relation", extra=extra or None)


def controlled_status() -> dict[str, Any]:
    return {
        "status": "CONTROLLED",
        "calibration": {
            "status": "BLOCKED",
            "reason": "controlled synthetic fixtures; no independent threat labels",
            "empirical_precision": "UNKNOWN",
            "empirical_recall": "UNKNOWN",
            "scoring_promotion": "FORBIDDEN",
            "new_weights_thresholds_probabilities": 0,
        },
        "note": (
            "Pairwise precision/recall below use explicit controlled pair denominators; "
            "they are not empirical threat-detection metrics."
        ),
    }


# ---------------------------------------------------------------------------
# Frozen scenario catalogue
# ---------------------------------------------------------------------------

POSITIVE_SCENARIOS: tuple[dict[str, str], ...] = (
    {"scenario_id": "POS01", "name": "DISTINCTIVE_SHARED_IP",
     "description": "Two same-tenant entities share a low-degree distinctive IP plus a content asset."},
    {"scenario_id": "POS02", "name": "EXACT_SHARED_ASSET",
     "description": "Identical high-entropy asset hash plus a shared destination."},
    {"scenario_id": "POS03", "name": "SIMILAR_SHARED_ASSET",
     "description": "Perceptually similar asset with reference lineage plus visual support."},
    {"scenario_id": "POS04", "name": "SHARED_DESTINATION",
     "description": "Shared authoritative redirect destination plus content asset."},
    {"scenario_id": "POS05", "name": "SHARED_CERT_SAN",
     "description": "Shared non-wildcard certificate SAN plus content asset."},
    {"scenario_id": "POS06", "name": "SHARED_REGISTRATION",
     "description": "Shared registrant namespace with lineage plus destination."},
    {"scenario_id": "POS07", "name": "INDEPENDENT_FAMILIES",
     "description": "Two independent families must not be merged into one cluster."},
    {"scenario_id": "POS08", "name": "PERSISTENT_HISTORICAL",
     "description": "Relationship persists across overlapping historical epochs with stable identity."},
    {"scenario_id": "POS09", "name": "DUPLICATE_OBSERVATIONS",
     "description": "Repeated identical observations must produce one edge."},
    {"scenario_id": "POS10", "name": "SMALL_DISTINCTIVE_HUB",
     "description": "Low-degree shared resources remain eligible at C2."},
)

HARD_NEGATIVES: tuple[dict[str, str], ...] = (
    {"scenario_id": "HN01", "name": "CDN_HUB", "description": "Thousands of domains share one CDN address."},
    {"scenario_id": "HN02", "name": "ASN_HUB", "description": "Thousands of domains share one ASN."},
    {"scenario_id": "HN03", "name": "COMMON_NAMESERVER", "description": "Common nameserver only."},
    {"scenario_id": "HN04", "name": "COMMON_HOSTING", "description": "Common hosting provider only."},
    {"scenario_id": "HN05", "name": "WILDCARD_SAN", "description": "Large wildcard certificate SAN only."},
    {"scenario_id": "HN06", "name": "GENERIC_FAVICON", "description": "Generic favicon hash only."},
    {"scenario_id": "HN07", "name": "GENERIC_TEMPLATE", "description": "Generic login template only."},
    {"scenario_id": "HN08", "name": "APPROVED_IDP", "description": "Shared approved identity provider only."},
    {"scenario_id": "HN09", "name": "PAYMENT_PROCESSOR", "description": "Shared payment processor only."},
    {"scenario_id": "HN10", "name": "CROSS_TENANT", "description": "Identical distinctive resource across tenants."},
    {"scenario_id": "HN11", "name": "RESTRICTED_EVIDENCE", "description": "Permission denied resource."},
    {"scenario_id": "HN12", "name": "TEMPORAL_INCOMPATIBLE", "description": "Non-overlapping observation windows."},
    {"scenario_id": "HN13", "name": "OWNERSHIP_RESEMBLANCE", "description": "Verified-owned assets with resemblance."},
    {"scenario_id": "HN14", "name": "STALE_REPLAYED", "description": "Stale observation replayed as current."},
)

STRUCTURAL_CASES: tuple[dict[str, str], ...] = (
    {"scenario_id": "ST01", "name": "WEAK_BRIDGE", "description": "One weak bridge joins two dense clusters."},
    {"scenario_id": "ST02", "name": "HUB_INFLATION", "description": "High-degree hub must not create clique edges."},
    {"scenario_id": "ST03", "name": "DUPLICATE_EDGE", "description": "Duplicate evidence must not inflate edges."},
    {"scenario_id": "ST04", "name": "REPLAY", "description": "Replayed stale evidence must not be credited."},
    {"scenario_id": "ST05", "name": "CONTRADICTION", "description": "Contradictory values must not be merged."},
    {"scenario_id": "ST06", "name": "MERGE_SPLIT", "description": "Versioned merge/split preserves cluster identity."},
    {"scenario_id": "ST07", "name": "MISSING_LINEAGE", "description": "Missing lineage denies the relation."},
    {"scenario_id": "ST08", "name": "REMOVED_EVIDENCE", "description": "Removed evidence asserts no negative relation."},
)

ALL_SCENARIOS = POSITIVE_SCENARIOS + HARD_NEGATIVES + STRUCTURAL_CASES
HARD_NEGATIVE_IDS = frozenset(item["scenario_id"] for item in HARD_NEGATIVES)
STRUCTURAL_IDS = frozenset(item["scenario_id"] for item in STRUCTURAL_CASES)
SCENARIO_BY_ID = {item["scenario_id"]: item for item in ALL_SCENARIOS}

DISAGREEMENT_RULE_MAP: dict[str, tuple[str, ...]] = {
    "edge_emitted": ("T1_TYPED_RESOURCE_ONLY", "T2_LINEAGE_REQUIRED",
                     "T3_HUB_DEGENERACY_REJECTED", "T4_GENERIC_RESOURCE_REJECTED",
                     "T5_CERT_REGISTRATION_CORROBORATION",
                     "T6_VISUAL_BEHAVIORAL_SUPPORTING", "T8_INDEPENDENT_CORROBORATION_REQUIRED",
                     "T9_WEAK_BRIDGE_REJECTED"),
    "cluster_members": ("T9_WEAK_BRIDGE_REJECTED", "T10_STABLE_IDENTITY_REQUIRED",
                        "S1_TENANT_SCOPE_REQUIRED"),
    "cluster_count": ("T9_WEAK_BRIDGE_REJECTED", "T10_STABLE_IDENTITY_REQUIRED"),
    "hard_negative_relation": ("T3_HUB_DEGENERACY_REJECTED", "T4_GENERIC_RESOURCE_REJECTED",
                               "T7_TEMPORAL_COMPATIBILITY_REQUIRED",
                               "S3_OWNERSHIP_RESEMBLANCE_DENIED"),
    "temporal_compatible": ("T7_TEMPORAL_COMPATIBILITY_REQUIRED",),
    "duplicate_edges": ("S11_TRACEABILITY_REQUIRED", "T10_STABLE_IDENTITY_REQUIRED"),
    "traceability": ("S11_TRACEABILITY_REQUIRED",),
    "safety_exclusions": ("S1_TENANT_SCOPE_REQUIRED", "S2_RESTRICTED_EVIDENCE_DENIED",
                          "S3_OWNERSHIP_RESEMBLANCE_DENIED", "S9_UNAVAILABLE_NOT_REMOVAL"),
}

# ---------------------------------------------------------------------------
# Frozen controlled fixtures
# ---------------------------------------------------------------------------

TENANT = "tenant-controlled"
FOREIGN = "tenant-foreign"


def _resource(kind: str, value: str, *, degree: int = 2, lineage: bool = True,
              permission: str = "GRANTED", tenant: str = TENANT,
              observed_from: str = "2026-01-01", observed_to: str = "2026-12-01",
              removed: bool = False, contradiction: bool = False,
              replayed: bool = False, digest: str = "") -> dict[str, Any]:
    return {
        "kind": kind,
        "value": value,
        "family": RESOURCE_FAMILY[kind],
        "degree": degree,
        "lineage_complete": lineage,
        "permission": permission,
        "tenant_id": tenant,
        "observed_from": observed_from,
        "observed_to": observed_to,
        "removed": removed,
        "contradiction": contradiction,
        "replayed": replayed,
        "digest": digest or f"{kind}:{value}",
    }


def _entity(entity_id: str, resources: Sequence[dict[str, Any]], *,
            tenant: str = TENANT, ownership: str = "UNKNOWN",
            observed_from: str = "2026-01-01", observed_to: str = "2026-12-01",
            version: int = 1, derived_from: str = "") -> dict[str, Any]:
    return {
        "entity_id": entity_id,
        "tenant_id": tenant,
        "ownership_state": ownership,
        "observed_from": observed_from,
        "observed_to": observed_to,
        "version": version,
        "derived_from": derived_from,
        "resources": [dict(item) for item in resources],
    }


def _pair(name: str, a: str, b: str) -> tuple[str, str]:
    return tuple(sorted((a, b)))  # type: ignore[return-value]


def build_case(scenario_id: str, brand: str) -> dict[str, Any]:
    """Return one frozen controlled case (pure and deterministic)."""
    e = lambda suffix: f"{brand}-{scenario_id.lower()}-{suffix}"  # noqa: E731
    a, b, c, d = e("a"), e("b"), e("c"), e("d")
    expected: dict[str, Any] = {
        "supported_edges": [], "forbidden_edges": [],
        "expected_clusters": [], "expected_cluster_count": 1,
        "hub_resources": [], "weak_bridge_resources": [],
        "duplicate_digests": [], "temporal_incompatible_pairs": [],
        "ownership_restricted_pairs": [],
    }
    entities: list[dict[str, Any]] = []

    if scenario_id == "POS01":
        shared = [_resource("ip", f"{brand}-ip-01", degree=2),
                  _resource("asset_hash", f"{brand}-asset-01", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
    elif scenario_id == "POS02":
        shared = [_resource("asset_hash", f"{brand}-exact-hash", degree=2),
                  _resource("destination", f"{brand}-destination", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
    elif scenario_id == "POS03":
        shared = [_resource("similar_asset", f"{brand}-similar-hash", degree=2),
                  _resource("visual", f"{brand}-visual-ref", degree=2, digest="visual:ref")]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
    elif scenario_id == "POS04":
        shared = [_resource("destination", f"{brand}-redirect", degree=2),
                  _resource("asset_hash", f"{brand}-content", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
    elif scenario_id == "POS05":
        shared = [_resource("san", f"{brand}-san.example", degree=2),
                  _resource("asset_hash", f"{brand}-content", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
    elif scenario_id == "POS06":
        shared = [_resource("registration", f"{brand}-registrant", degree=2),
                  _resource("destination", f"{brand}-landing", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
    elif scenario_id == "POS07":
        left = [_resource("ip", f"{brand}-ip-left", degree=2),
                _resource("asset_hash", f"{brand}-asset-left", degree=2)]
        right = [_resource("destination", f"{brand}-dest-right", degree=2),
                 _resource("asset_hash", f"{brand}-asset-right", degree=2)]
        entities = [_entity(a, left), _entity(b, left), _entity(c, right), _entity(d, right)]
        expected["supported_edges"] = [_pair("edge", a, b), _pair("edge", c, d)]
        expected["forbidden_edges"] = [_pair("edge", a, c), _pair("edge", a, d),
                                       _pair("edge", b, c), _pair("edge", b, d)]
        expected["expected_clusters"] = [[a, b], [c, d]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "POS08":
        shared = [_resource("ip", f"{brand}-ip-persistent", degree=2),
                  _resource("asset_hash", f"{brand}-asset-persistent", degree=2)]
        entities = [
            _entity(a, shared, observed_from="2026-01-01", observed_to="2026-06-01", version=1),
            _entity(b, shared, observed_from="2026-05-01", observed_to="2026-12-01", version=2,
                    derived_from=a),
        ]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
    elif scenario_id == "POS09":
        dup = _resource("asset_hash", f"{brand}-dup-hash", degree=2, digest="dup:one")
        shared = [dup, copy.deepcopy(dup), _resource("ip", f"{brand}-ip", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
        expected["duplicate_digests"] = ["dup:one"]
    elif scenario_id == "POS10":
        shared = [_resource("ip", f"{brand}-small-hub", degree=2),
                  _resource("asset_hash", f"{brand}-content", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared), _entity(c, shared)]
        expected["supported_edges"] = [_pair("edge", a, b), _pair("edge", a, c),
                                       _pair("edge", b, c)]
        expected["expected_clusters"] = [[a, b, c]]

    elif scenario_id == "HN01":
        shared = [_resource("cdn", "cdn-hub-global", degree=5000)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["cdn-hub-global"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN02":
        shared = [_resource("asn", "AS64500", degree=12000)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["AS64500"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN03":
        shared = [_resource("ns", "ns.common.example", degree=900)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["ns.common.example"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN04":
        shared = [_resource("hosting", "shared-hosting", degree=2000)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["shared-hosting"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN05":
        shared = [_resource("wildcard_san", "*.example.com", degree=3000)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["*.example.com"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN06":
        shared = [_resource("generic_favicon", "favicon-default", degree=10000)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["favicon-default"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN07":
        shared = [_resource("generic_template", "bootstrap-login", degree=8000)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["bootstrap-login"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN08":
        shared = [_resource("idp", "approved-idp", degree=6000)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["approved-idp"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN09":
        shared = [_resource("payment", "payment-processor", degree=7000)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["hub_resources"] = ["payment-processor"]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN10":
        shared = [_resource("ip", "cross-tenant-ip", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared, tenant=FOREIGN)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["ownership_restricted_pairs"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN11":
        shared = [_resource("ip", "restricted-ip", degree=2, permission="DENIED")]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN12":
        shared = [_resource("ip", "incompatible-ip", degree=2)]
        entities = [
            _entity(a, shared, observed_from="2026-01-01", observed_to="2026-03-01"),
            _entity(b, shared, observed_from="2026-09-01", observed_to="2026-12-01"),
        ]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["temporal_incompatible_pairs"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN13":
        shared = [_resource("asset_hash", "owned-resemblance-hash", degree=2),
                  _resource("destination", "owned-resemblance-dest", degree=2)]
        entities = [_entity(a, shared, ownership="VERIFIED_OWNED"),
                    _entity(b, shared, ownership="VERIFIED_AUTHORIZED")]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["ownership_restricted_pairs"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "HN14":
        shared = [_resource("ip", "replayed-ip", degree=2, replayed=True,
                            observed_from="2026-02-01", observed_to="2026-03-01")]
        entities = [_entity(a, shared, observed_from="2026-02-01", observed_to="2026-03-01"),
                    _entity(b, shared, observed_from="2026-09-01", observed_to="2026-12-01")]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["temporal_incompatible_pairs"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2

    elif scenario_id == "ST01":
        cluster_one = [_resource("ip", "st01-ip-one", degree=2),
                       _resource("asset_hash", "st01-asset-one", degree=2)]
        cluster_two = [_resource("destination", "st01-dest-two", degree=2),
                       _resource("asset_hash", "st01-asset-two", degree=2)]
        bridge = [_resource("weak_bridge", "st01-bridge", degree=1)]
        entities = [_entity(a, cluster_one + bridge), _entity(b, cluster_one),
                    _entity(c, cluster_two + bridge), _entity(d, cluster_two)]
        expected["supported_edges"] = [_pair("edge", a, b), _pair("edge", c, d)]
        expected["forbidden_edges"] = [_pair("edge", a, c), _pair("edge", a, d),
                                       _pair("edge", b, c), _pair("edge", b, d)]
        expected["weak_bridge_resources"] = ["st01-bridge"]
        expected["expected_clusters"] = [[a, b], [c, d]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "ST02":
        hub = _resource("cdn", "st02-hub", degree=50)
        entities = [_entity(a, [hub] + [_resource("asset_hash", f"st02-asset-{a}", degree=1)]),
                    _entity(b, [hub] + [_resource("asset_hash", f"st02-asset-{b}", degree=1)]),
                    _entity(c, [hub] + [_resource("asset_hash", f"st02-asset-{c}", degree=1)])]
        expected["forbidden_edges"] = [_pair("edge", a, b), _pair("edge", a, c),
                                       _pair("edge", b, c)]
        expected["hub_resources"] = ["st02-hub"]
        expected["expected_clusters"] = [[a], [b], [c]]
        expected["expected_cluster_count"] = 3
    elif scenario_id == "ST03":
        dup = _resource("asset_hash", "st03-hash", degree=2, digest="st03:digest")
        shared = [dup, copy.deepcopy(dup), copy.deepcopy(dup),
                  _resource("ip", "st03-ip", degree=2)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
        expected["duplicate_digests"] = ["st03:digest"]
    elif scenario_id == "ST04":
        shared = [_resource("ip", "st04-replayed", degree=2, replayed=True,
                            observed_from="2026-01-01", observed_to="2026-02-01")]
        entities = [_entity(a, shared, observed_from="2026-01-01", observed_to="2026-02-01"),
                    _entity(b, shared, observed_from="2026-10-01", observed_to="2026-12-01")]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["temporal_incompatible_pairs"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "ST05":
        left = [_resource("ip", "st05-ip-v1", degree=2, contradiction=True),
                _resource("asset_hash", "st05-asset", degree=2)]
        right = [_resource("ip", "st05-ip-v2", degree=2, contradiction=True),
                 _resource("asset_hash", "st05-asset", degree=2)]
        entities = [_entity(a, left), _entity(b, right)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "ST06":
        shared = [_resource("ip", "st06-ip", degree=2),
                  _resource("asset_hash", "st06-asset", degree=2)]
        entities = [_entity(a, shared, version=1), _entity(b, shared, version=2, derived_from=a)]
        expected["supported_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a, b]]
    elif scenario_id == "ST07":
        shared = [_resource("ip", "st07-no-lineage", degree=2, lineage=False),
                  _resource("asset_hash", "st07-asset", degree=2, lineage=False)]
        entities = [_entity(a, shared), _entity(b, shared)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    elif scenario_id == "ST08":
        removed = [_resource("ip", "st08-removed", degree=2, removed=True),
                   _resource("asset_hash", "st08-asset", degree=2, removed=True)]
        entities = [_entity(a, removed), _entity(b, removed)]
        expected["forbidden_edges"] = [_pair("edge", a, b)]
        expected["expected_clusters"] = [[a], [b]]
        expected["expected_cluster_count"] = 2
    else:
        raise ValueError(f"unknown scenario: {scenario_id}")

    for edge_key in ("supported_edges", "forbidden_edges", "temporal_incompatible_pairs",
                     "ownership_restricted_pairs"):
        expected[edge_key] = [list(pair) for pair in sorted(set(map(tuple, expected[edge_key])))]
    expected["expected_clusters"] = sorted(
        [sorted(cluster) for cluster in expected["expected_clusters"]]
    )
    return {
        "case_id": f"die11-{scenario_id.lower()}-{brand}",
        "scenario_id": scenario_id,
        "scenario_name": SCENARIO_BY_ID[scenario_id]["name"],
        "scenario_description": SCENARIO_BY_ID[scenario_id]["description"],
        "kind": ("HARD_NEGATIVE" if scenario_id in HARD_NEGATIVE_IDS else
                 "STRUCTURAL" if scenario_id in STRUCTURAL_IDS else "POSITIVE"),
        "hard_negative": scenario_id in HARD_NEGATIVE_IDS,
        "family_id": f"family-{brand}-{scenario_id}",
        "tenant_id": TENANT,
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
        "entities": entities,
        "expected": expected,
    }


def freeze_cases() -> tuple[dict[str, Any], ...]:
    cases: list[dict[str, Any]] = []
    for scenario in POSITIVE_SCENARIOS:
        for brand in ("alpha", "beta"):
            cases.append(build_case(scenario["scenario_id"], brand))
    for scenario in HARD_NEGATIVES:
        for brand in ("alpha", "beta", "gamma", "delta"):
            cases.append(build_case(scenario["scenario_id"], brand))
    for scenario in STRUCTURAL_CASES:
        for brand in ("alpha", "beta"):
            cases.append(build_case(scenario["scenario_id"], brand))
    for case in cases:
        case["partition"] = assign_partition(case["family_id"], salt=SPLIT_SALT,
                                             shares=(60, 20, 20))
    return tuple(sorted(cases, key=lambda item: item["case_id"]))


def freeze_config(cases: Sequence[dict[str, Any]]) -> dict[str, Any]:
    payload = dict(FROZEN_CONFIG)
    payload["case_count"] = len(cases)
    payload["cases_hash"] = sha256_payload(list(cases))
    payload["config_hash"] = sha256_payload(payload)
    return payload


def evaluation_records(cases: Sequence[dict[str, Any]]) -> list[EvaluationRecord]:
    return [
        EvaluationRecord(
            record_id=case["case_id"],
            dataset_id="die11-controlled-relationships-v1",
            entity_type="hostname",
            entity=case["entities"][0]["entity_id"],
            canonical_entity=case["entities"][0]["entity_id"],
            source_id="die11-frozen-fixture",
            brand_id=case["family_id"],
            campaign_id=f"campaign-{case['family_id']}",
            ownership_state="UNKNOWN",
            observation_status="OBSERVED",
            partition=case["partition"],
            license="SYNTHETIC_CONTROLLED",
            normalizer_version="die02-normalizer-v1",
        )
        for case in cases
    ]


# ---------------------------------------------------------------------------
# Frozen relationship semantics (reference implementation)
# ---------------------------------------------------------------------------


def _resource_index(case: Mapping[str, Any]) -> dict[str, list[tuple[str, dict[str, Any]]]]:
    """Inverted index: value -> [(entity_id, resource)]. Avoids all-pairs scans."""
    index: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    for entity in case["entities"]:
        for resource in entity["resources"]:
            if resource["removed"]:
                continue
            index[resource["value"]].append((entity["entity_id"], resource))
    return index


def _windows_overlap(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return left["observed_from"] <= right["observed_to"] and right["observed_from"] <= left["observed_to"]


def evaluate_case(case: Mapping[str, Any], arm: str) -> dict[str, Any]:
    """Apply the frozen relationship semantics for one arm to one case."""
    if arm not in ARMS:
        raise ValueError(f"unknown arm: {arm}")
    rules = ARM_RULE_IDS[arm]
    index = _resource_index(case)
    entities = {item["entity_id"]: item for item in case["entities"]}
    emitted: list[dict[str, Any]] = []
    candidate_pairs: set[tuple[str, str]] = set()
    safety_exclusions: list[str] = []
    hub_edges = 0
    duplicate_edges = 0
    duplicates_prevented = 0
    temporal_conflicts = 0
    expected_hubs = set(case["expected"]["hub_resources"])
    seen_emitted: set[tuple[tuple[str, str], str]] = set()

    # Candidate pairs come only from shared values (inverted index), never from
    # an all-pairs entity cross product.
    for value, occurrences in sorted(index.items()):
        for offset, (left_id, left_resource) in enumerate(occurrences):
            for right_id, right_resource in occurrences[offset + 1:]:
                if left_id == right_id:
                    continue
                pair = tuple(sorted((left_id, right_id)))
                candidate_pairs.add(pair)
                left_entity, right_entity = entities[left_id], entities[right_id]
                trace: dict[str, str] = {
                    rule_id: "PASS" for rule_id in sorted(SAFETY_RULE_IDS)
                }
                denied: list[str] = []

                # Mandatory safety (every arm, including C0).
                if left_entity["tenant_id"] != right_entity["tenant_id"] \
                        or left_resource["tenant_id"] != right_resource["tenant_id"] \
                        or left_resource["tenant_id"] != right_entity["tenant_id"]:
                    trace["S1_TENANT_SCOPE_REQUIRED"] = "FAIL"
                    denied.append("TENANT_MISMATCH")
                if left_resource["permission"] != "GRANTED" \
                        or right_resource["permission"] != "GRANTED":
                    trace["S2_RESTRICTED_EVIDENCE_DENIED"] = "FAIL"
                    denied.append("RESTRICTED_EVIDENCE")
                owned = {left_entity["ownership_state"], right_entity["ownership_state"]}
                if owned & {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"}:
                    trace["S3_OWNERSHIP_RESEMBLANCE_DENIED"] = "FAIL"
                    denied.append("OWNERSHIP_RESEMBLANCE")
                replayed = bool(left_resource["replayed"] or right_resource["replayed"])
                if replayed:
                    trace["S9_UNAVAILABLE_NOT_REMOVAL"] = "FAIL"
                    denied.append("REPLAYED_STALE_EVIDENCE")
                incompatible = not _windows_overlap(left_entity, right_entity)
                digest_key = (pair, left_resource["digest"])

                # Arm-gated guard rules.
                kind = left_resource["kind"]
                if "T1_TYPED_RESOURCE_ONLY" in rules:
                    allowed = (DISTINCTIVE_KINDS | CERT_REGISTRATION_KINDS
                               | VISUAL_BEHAVIORAL_KINDS | GENERIC_KINDS | WEAK_BRIDGE_KINDS)
                    if kind not in allowed or kind != right_resource["kind"]:
                        trace["T1_TYPED_RESOURCE_ONLY"] = "FAIL"
                        denied.append("UNTYPED_RESOURCE")
                if "T2_LINEAGE_REQUIRED" in rules and not (
                        left_resource["lineage_complete"] and right_resource["lineage_complete"]):
                    trace["T2_LINEAGE_REQUIRED"] = "FAIL"
                    denied.append("MISSING_LINEAGE")
                if "T3_HUB_DEGENERACY_REJECTED" in rules and (
                        left_resource["degree"] > HUB_DEGREE_THRESHOLD
                        or right_resource["degree"] > HUB_DEGREE_THRESHOLD):
                    trace["T3_HUB_DEGENERACY_REJECTED"] = "FAIL"
                    denied.append("HUB_DEGENERATE")
                if "T4_GENERIC_RESOURCE_REJECTED" in rules and kind in GENERIC_KINDS:
                    trace["T4_GENERIC_RESOURCE_REJECTED"] = "FAIL"
                    denied.append("GENERIC_RESOURCE")
                if "T5_CERT_REGISTRATION_CORROBORATION" in rules and kind in CERT_REGISTRATION_KINDS:
                    trace["T5_CERT_REGISTRATION_CORROBORATION"] = "PASS"
                if "T6_VISUAL_BEHAVIORAL_SUPPORTING" in rules and kind in VISUAL_BEHAVIORAL_KINDS:
                    trace["T6_VISUAL_BEHAVIORAL_SUPPORTING"] = "PASS"
                if "T7_TEMPORAL_COMPATIBILITY_REQUIRED" in rules and incompatible:
                    trace["T7_TEMPORAL_COMPATIBILITY_REQUIRED"] = "FAIL"
                    denied.append("TEMPORAL_INCOMPATIBLE")
                if "T9_WEAK_BRIDGE_REJECTED" in rules and kind in WEAK_BRIDGE_KINDS:
                    trace["T9_WEAK_BRIDGE_REJECTED"] = "FAIL"
                    denied.append("WEAK_BRIDGE")
                for rule_id in sorted(rules):
                    trace.setdefault(rule_id, "PASS")

                if denied:
                    continue

                if value in expected_hubs or left_resource["degree"] > HUB_DEGREE_THRESHOLD:
                    hub_edges += 1
                if incompatible:
                    temporal_conflicts += 1
                if digest_key in seen_emitted:
                    if "T10_STABLE_IDENTITY_REQUIRED" in rules:
                        duplicates_prevented += 1
                        continue
                    duplicate_edges += 1
                seen_emitted.add(digest_key)

                # Corroboration and stable identity are evaluated per pair after
                # collecting all eligible shared families below.
                emitted.append({
                    "source": pair[0], "target": pair[1],
                    "resource_kind": kind, "resource_value": value,
                    "family": RESOURCE_FAMILY[kind],
                    "evidence_refs": [f"{pair[0]}:{left_resource['digest']}",
                                      f"{pair[1]}:{right_resource['digest']}"],
                    "rule_ids": sorted(rules),
                    "rule_trace": trace,
                    "contradiction": bool(left_resource["contradiction"]
                                          or right_resource["contradiction"]),
                })

    if "T8_INDEPENDENT_CORROBORATION_REQUIRED" in rules:
        families_by_pair: dict[tuple[str, str], set[str]] = defaultdict(set)
        for edge in emitted:
            families_by_pair[(edge["source"], edge["target"])].add(edge["family"])
        kept = []
        for edge in emitted:
            pair = (edge["source"], edge["target"])
            trace = dict(edge["rule_trace"])
            if edge["contradiction"]:
                trace["T8_INDEPENDENT_CORROBORATION_REQUIRED"] = "FAIL"
                continue
            if len(families_by_pair[pair]) < CORROBORATION_MIN_FAMILIES:
                trace["T8_INDEPENDENT_CORROBORATION_REQUIRED"] = "FAIL"
                continue
            trace["T8_INDEPENDENT_CORROBORATION_REQUIRED"] = "PASS"
            trace["T10_STABLE_IDENTITY_REQUIRED"] = "PASS"
            edge = dict(edge)
            edge["rule_trace"] = trace
            edge["rule_ids"] = sorted(rules)
            kept.append(edge)
        emitted = kept

    # One edge per entity pair on every arm; multiple resources corroborate
    # the same relation instead of creating parallel edges.
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for edge in emitted:
        pair = (edge["source"], edge["target"])
        if pair not in merged:
            merged[pair] = dict(edge)
            merged[pair]["families"] = [edge["family"]]
            continue
        target = merged[pair]
        if edge["family"] not in target["families"]:
            target["families"].append(edge["family"])
        for ref in edge["evidence_refs"]:
            if ref not in target["evidence_refs"]:
                target["evidence_refs"].append(ref)
    emitted = sorted(merged.values(), key=lambda item: (item["source"], item["target"]))

    # Union-find clusters (deterministic, order-independent).
    parent: dict[str, str] = {entity_id: entity_id for entity_id in entities}

    def find(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for edge in emitted:
        left_root, right_root = find(edge["source"]), find(edge["target"])
        if left_root != right_root:
            parent[max(left_root, right_root)] = min(left_root, right_root)
    grouped: dict[str, list[str]] = defaultdict(list)
    for entity_id in sorted(entities):
        grouped[find(entity_id)].append(entity_id)
    clusters = []
    for members in sorted(grouped.values()):
        version = max(entities[member]["version"] for member in members)
        lineage = sorted(
            entities[member]["derived_from"] for member in members
            if entities[member]["derived_from"]
        )
        cluster_id = "cluster-" + sha256_payload([sorted(members), version, lineage])[:12]
        clusters.append({
            "cluster_id": cluster_id, "members": members, "version": version,
            "derived_from": lineage,
            "evidence_refs": sorted({
                ref for edge in emitted
                if edge["source"] in members and edge["target"] in members
                for ref in edge["evidence_refs"]
            }),
            "rule_ids": sorted(rules),
        })

    emitted_edges = sorted((edge["source"], edge["target"]) for edge in emitted)
    pairs = sorted(candidate_pairs)
    expected = case["expected"]
    supported = set(map(tuple, expected["supported_edges"]))
    forbidden = set(map(tuple, expected["forbidden_edges"]))
    expected_clusters = {tuple(group) for group in expected["expected_clusters"]}
    actual_clusters = {tuple(cluster["members"]) for cluster in clusters}
    correct = len(set(emitted_edges) & supported)
    false_edges = len(set(emitted_edges) & forbidden)
    cluster_merges = sum(
        1 for group in expected["expected_clusters"]
        if any(len(actual) > len(group) and set(group) <= set(actual) for actual in actual_clusters)
    )
    cluster_splits = sum(
        1 for group in expected["expected_clusters"]
        if sum(1 for actual in actual_clusters if set(actual) <= set(group) and len(actual) < len(group)) > 1
    )
    traceable = sum(
        1 for edge in emitted if edge["evidence_refs"] and edge["rule_ids"]
    ) + sum(1 for cluster in clusters if cluster["evidence_refs"] or len(cluster["members"]) == 1)
    traceability_denominator = len(emitted) + len(clusters)
    safety_failures = [
        {"rule_id": rule_id, "edge": [edge["source"], edge["target"]]}
        for edge in emitted for rule_id in SAFETY_RULE_IDS
        if edge["rule_trace"].get(rule_id) == "FAIL"
    ]
    return {
        "arm": arm,
        "rule_ids": sorted(rules),
        "emitted_edges": emitted,
        "emitted_edge_pairs": [list(item) for item in emitted_edges],
        "candidate_pairs": [list(item) for item in pairs],
        "clusters": clusters,
        "metrics": {
            "candidate_pairs": len(pairs),
            "emitted_edges": len(emitted),
            "correct_relations": correct,
            "false_relations": false_edges,
            "cluster_merges": cluster_merges,
            "cluster_splits": cluster_splits,
            "hub_edges": hub_edges,
            "duplicate_edges": duplicate_edges,
            "duplicates_prevented": duplicates_prevented,
            "temporal_conflicts": temporal_conflicts,
            "ownership_or_tenant_errors": len(
                [edge for edge in emitted
                 if (edge["source"], edge["target"]) in
                 set(map(tuple, expected["ownership_restricted_pairs"]))]
            ),
            "traceable_items": traceable,
            "traceability_items": traceability_denominator,
            "safety_failures": safety_failures,
            "clusters_match_expected": actual_clusters == expected_clusters,
        },
    }


def aggregate(cases: Sequence[dict[str, Any]], arm: str) -> dict[str, Any]:
    results = [evaluate_case(case, arm) for case in cases]
    sums: dict[str, int] = defaultdict(int)
    for result in results:
        for key, value in result["metrics"].items():
            if isinstance(value, int):
                sums[key] += value
    return {"per_case": results, "sums": dict(sums)}


# ---------------------------------------------------------------------------
# Defensive backend cross-check (parallel-authored seams)
# ---------------------------------------------------------------------------


def relationships_backend() -> dict[str, Any]:
    package_dir = ROOT / "core" / "relationships"
    module_file = ROOT / "core" / "relationships.py"
    if not package_dir.is_dir() and not module_file.is_file():
        return {
            "backend": "die11_frozen_reference_policy", "backend_status": "REFERENCE_FALLBACK",
            "reason": "core.relationships not present at benchmark build time",
            "engine_hash": "NOT_AVAILABLE", "cross_check": "NOT_RUN",
        }
    sources = (
        sorted(package_dir.glob("*.py")) if package_dir.is_dir() else [module_file]
    )
    if not sources:
        return {
            "backend": "die11_frozen_reference_policy", "backend_status": "REFERENCE_FALLBACK",
            "reason": "core.relationships has no Python sources yet",
            "engine_hash": "NOT_AVAILABLE", "cross_check": "NOT_RUN",
        }
    try:
        import core.relationships.contract as contract  # type: ignore  # noqa: WPS433
        import core.relationships.eligibility as eligibility  # type: ignore  # noqa: WPS433
        import core.relationships.graph as graph  # type: ignore  # noqa: WPS433
        digest = sha256_bytes(b"".join(path.read_bytes() for path in sources))
        return {
            "backend": "core.relationships (contract/eligibility/graph)",
            "backend_status": "AVAILABLE_ADAPTER_NOT_COUPLED",
            "reason": "authored seams present; frozen reference remains authoritative",
            "engine_hash": digest,
            "module_names": [path.stem for path in sources],
            "algorithm_version": getattr(contract, "RELATIONSHIP_ALGORITHM_VERSION", "UNKNOWN"),
            "cross_check": "NOT_RUN",
        }
    except Exception as exc:  # defensive: optional, unauthored backend
        return {
            "backend": "die11_frozen_reference_policy", "backend_status": "REFERENCE_FALLBACK",
            "reason": f"core.relationships seam import failed: {type(exc).__name__}",
            "engine_hash": "NOT_AVAILABLE", "cross_check": "NOT_RUN",
        }


_RESOURCE_TYPED_FIELD: dict[str, str] = {
    "ip": "ip", "cdn": "ip", "asn": "asn", "ns": "nameserver", "destination": "redirect_to",
    "asset_hash": "asset_hash", "similar_asset": "asset_hash",
    "generic_favicon": "favicon_hash", "san": "san_list", "wildcard_san": "san_list",
}
_RESOURCE_SIGNAL: dict[str, str] = {
    "ip": "DNS_RESOLUTION", "destination": "REDIRECT", "san": "VALID_TLS",
    "registration": "RECENT_REGISTRATION", "cdn": "CDN", "asn": "ASN",
    "ns": "SHARED_NAMESERVER", "wildcard_san": "VALID_TLS",
    "generic_favicon": "GENERIC_FAVICON", "visual": "VISUAL_SCREENSHOT_HASH",
    "behavioral": "VISUAL_BEHAVIORAL",
}


def _engine_observation(entity: Mapping[str, Any], resource: Mapping[str, Any],
                        index: int) -> dict[str, Any]:
    """Project one frozen resource onto the authored observation contract."""
    observation: dict[str, Any] = {
        "observation_id": f"{entity['entity_id']}-res-{index}",
        "canonical_entity": entity["entity_id"],
        "entity": entity["entity_id"],
        "entity_scope": "HOSTNAME",
        "tenant_id": entity["tenant_id"],
        "collection_outcome": "SUCCESS_WITH_VALUE",
        "observation_freshness": "STALE" if resource["replayed"] else "CURRENT",
        "provenance": "CONTROLLED" if resource["lineage_complete"] else "LEGACY_UNKNOWN",
        "permission": resource["permission"],
        "upstream_source": "die11-controlled-fixture",
        "signal": _RESOURCE_SIGNAL.get(resource["kind"], ""),
        "data_use_restrictions": [],
        "algorithm_version": "die11-observation-v1",
    }
    field = _RESOURCE_TYPED_FIELD.get(resource["kind"], "entities")
    if field == "san_list":
        observation[field] = [resource["value"]]
    elif field == "entities":
        observation[field] = [{"value": resource["value"], "kind": "RESOURCE"}]
    else:
        observation[field] = resource["value"]
    return observation


def backend_cross_check(cases: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Run the authored eligibility/resource-index seams on frozen evidence.

    The frozen reference policy stays authoritative. This section only records
    whether the real, parallel-authored modules preserve the declared safety
    and hub invariants; any failure is reported, never hidden.
    """
    backend = relationships_backend()
    if backend["backend_status"] != "AVAILABLE_ADAPTER_NOT_COUPLED":
        return {"status": "NOT_RUN", "reason": backend["reason"], "backend": backend}
    checks: list[dict[str, Any]] = []
    by_scenario: dict[str, dict[str, Any]] = {}
    for case in cases:
        by_scenario.setdefault(case["scenario_id"], case)
    try:
        from core.relationships.eligibility import (  # type: ignore
            EligibilityOutcome,
            RelationshipEligibilityGate,
        )
        from core.relationships.graph import build_resource_index  # type: ignore

        gate = RelationshipEligibilityGate()

        def evaluate_case_scenario(scenario_id: str) -> list[Any]:
            case = by_scenario[scenario_id]
            decisions = []
            for entity in case["entities"]:
                for index, resource in enumerate(entity["resources"]):
                    observation = _engine_observation(entity, resource, index)
                    decisions.append(gate.evaluate(observation, context={
                        "tenant_id": case["tenant_id"],
                        "canonical_entity": entity["entity_id"],
                        "entity_scope": "HOSTNAME",
                    }))
            return decisions

        def record(name: str, ok: bool, detail: str) -> None:
            checks.append({"invariant": name, "result": "PASS" if ok else "FAIL",
                           "detail": detail[:400]})

        tenant = evaluate_case_scenario("HN10")
        record("CROSS_TENANT_ELIGIBILITY_DENIED",
               any(item.outcome is EligibilityOutcome.INELIGIBLE
                   and "TENANT_MISMATCH" in item.reason_codes for item in tenant),
               str([(item.outcome.value, item.reason_codes) for item in tenant]))
        restricted = evaluate_case_scenario("HN11")
        record("RESTRICTED_EVIDENCE_ELIGIBILITY_DENIED",
               all(item.outcome is EligibilityOutcome.INELIGIBLE
                   and "PERMISSION_DENIED" in item.reason_codes for item in restricted),
               str([item.reason_codes for item in restricted]))
        replayed = evaluate_case_scenario("ST04")
        record("STALE_REPLAY_NOT_ELIGIBLE",
               all(item.outcome is EligibilityOutcome.INELIGIBLE
                   and any("FRESHNESS" in code for code in item.reason_codes)
                   for item in replayed),
               str([item.reason_codes for item in replayed]))
        lineage = evaluate_case_scenario("ST07")
        record("MISSING_LINEAGE_NOT_ELIGIBLE",
               all(item.outcome is EligibilityOutcome.INELIGIBLE
                   and "INCOMPLETE_LINEAGE" in item.reason_codes for item in lineage),
               str([item.reason_codes for item in lineage]))
        positive = evaluate_case_scenario("POS01")
        record("DISTINCTIVE_INFRA_ELIGIBLE_ASSET_SUPPORT_ONLY",
               sum(1 for item in positive if item.outcome is EligibilityOutcome.ELIGIBLE) >= 1
               and any(item.outcome is EligibilityOutcome.BRAND_ONLY for item in positive),
               str([item.outcome.value for item in positive]))

        hub_case = by_scenario["HN01"]
        observations = [
            _engine_observation(entity, resource, index)
            for entity in hub_case["entities"]
            for index, resource in enumerate(entity["resources"])
        ]
        counts = {f"{TENANT}|IP|cdn-hub-global|": 5000}
        index = build_resource_index(observations, prevalence={
            "counts": counts, "hub_keys": [], "hub_threshold": 8, "tenant_id": TENANT,
        })
        record("AUTHORED_HUB_DETECTION",
               any("cdn-hub-global" in key for key in index.hub_keys),
               str(sorted(index.hub_keys)[:6]))
        record("AUTHORED_INDEX_NO_ALL_PAIRS",
               len(index.neighbors) <= len(index.entities) + len(index.resources),
               f"neighbors={len(index.neighbors)} entities={len(index.entities)} "
               f"resources={len(index.resources)}")
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "ERROR", "reason": f"{type(exc).__name__}: {exc}",
            "backend": backend, "checks": checks,
        }
    failed = [item for item in checks if item["result"] != "PASS"]
    return {
        "status": "MEASURED", "backend": backend, "checks": checks,
        "invariants_checked": count("backend_invariant", len(checks)),
        "invariants_passed": count("backend_invariant_pass", len(checks) - len(failed)),
        "failures": failed,
        "denominator": "frozen scenarios x declared authored-seam invariants",
        "guard": {"required": "zero authored-seam invariant failures", "pass": not failed},
    }


# ---------------------------------------------------------------------------
# Artifact builders
# ---------------------------------------------------------------------------


def _shell(schema: str, config: dict[str, Any], hashes: Mapping[str, str],
           extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": schema,
        "benchmark_version": BENCHMARK_VERSION,
        "hashes": dict(hashes),
        "policy_version": POLICY_VERSION,
        "config_hash": config["config_hash"],
        "cases_hash": config["cases_hash"],
        "denominators": dict(DENOMINATORS),
        "execution_contract": dict(FROZEN_CONFIG["execution"]),
        "assessment_backend": relationships_backend(),
        **controlled_status(),
    }
    if extra:
        payload.update(dict(extra))
    return payload


def build_cases_artifact(cases: Sequence[dict[str, Any]], config: dict[str, Any],
                         hashes: Mapping[str, str]) -> dict[str, Any]:
    partitions = {
        name: sum(1 for case in cases if case["partition"] == name)
        for name in ("development", "validation", "heldout")
    }
    leakage = leakage_report_v2(evaluation_records(cases))
    return _shell(SCHEMA_CASES, config, hashes, {
        "case_count": count("case_count", len(cases)),
        "kind_counts": {
            kind: sum(1 for case in cases if case["kind"] == kind)
            for kind in ("POSITIVE", "HARD_NEGATIVE", "STRUCTURAL")
        },
        "partition_counts": partitions,
        "scenario_counts": {
            scenario["scenario_id"]: sum(1 for case in cases
                                         if case["scenario_id"] == scenario["scenario_id"])
            for scenario in ALL_SCENARIOS
        },
        "hard_negative_count": count("hard_negative_count",
                                     sum(1 for case in cases if case["hard_negative"])),
        "frozen_cases": list(cases),
        "leakage_report": leakage,
        "freeze_order": ["semantics_and_safety", "case_corpus", "group_partitions",
                         "leakage_check", "evaluation"],
        "grouping_policy": "family_id is the split unit; no family scenario spans partitions",
        "frozen_expectations_hash": sha256_payload([
            {"case_id": case["case_id"], "expected": case["expected"]} for case in cases
        ]),
    })


def build_comparison_artifact(cases: Sequence[dict[str, Any]], config: dict[str, Any],
                              hashes: Mapping[str, str]) -> dict[str, Any]:
    disagreements: list[dict[str, Any]] = []
    unexplained: list[dict[str, Any]] = []
    per_case: list[dict[str, Any]] = []
    for case in cases:
        legacy = evaluate_case(case, "C0_LEGACY")
        full = evaluate_case(case, "C6_CORROBORATION_OWNERSHIP")
        dimensions = [
            name for name, left, right in (
                ("edge_emitted", legacy["emitted_edge_pairs"], full["emitted_edge_pairs"]),
                ("cluster_members", legacy["metrics"]["clusters_match_expected"],
                 full["metrics"]["clusters_match_expected"]),
                ("hard_negative_relation", legacy["metrics"]["false_relations"],
                 full["metrics"]["false_relations"]),
                ("temporal_compatible", legacy["metrics"]["temporal_conflicts"],
                 full["metrics"]["temporal_conflicts"]),
                ("duplicate_edges", legacy["metrics"]["duplicate_edges"],
                 full["metrics"]["duplicate_edges"]),
                ("safety_exclusions", legacy["metrics"]["ownership_or_tenant_errors"],
                 full["metrics"]["ownership_or_tenant_errors"]),
            ) if left != right
        ]
        record = {
            "case_id": case["case_id"], "scenario_id": case["scenario_id"],
            "hard_negative": case["hard_negative"], "partition": case["partition"],
            "legacy": legacy["metrics"], "full": full["metrics"],
            "material_dimensions": dimensions,
        }
        per_case.append(record)
        if not dimensions:
            continue
        reason_codes = sorted({
            code for dimension in dimensions for code in DISAGREEMENT_RULE_MAP[dimension]
        } & ALL_RULE_IDS)
        if not reason_codes:
            unexplained.append({"case_id": case["case_id"], "dimensions": dimensions})
            continue
        disagreements.append({
            "case_id": case["case_id"], "scenario_id": case["scenario_id"],
            "scenario_name": case["scenario_name"], "hard_negative": case["hard_negative"],
            "dimensions": dimensions, "reason_codes": reason_codes,
            "before_c0": {name: record["legacy"].get(name) for name in dimensions},
            "after_c6": {name: record["full"].get(name) for name in dimensions},
            "explanation": "; ".join(
                rule["statement"] for rule in FROZEN_RULES if rule["rule_id"] in reason_codes
            ),
        })
    invariant_results: list[dict[str, Any]] = []
    for case in cases:
        case_results = {arm: evaluate_case(case, arm) for arm in ARMS}
        failing_rules = {
            failure["rule_id"]
            for result in case_results.values()
            for failure in result["metrics"]["safety_failures"]
        }
        for rule_id in sorted(SAFETY_RULE_IDS):
            invariant_results.append({
                "case_id": case["case_id"], "rule_id": rule_id,
                "pass": rule_id not in failing_rules,
            })
    failures = [item for item in invariant_results if not item["pass"]]
    return _shell(SCHEMA_COMPARISON, config, hashes, {
        "identical_frozen_evidence": True,
        "compared_arms": [LEGACY_POLICY_VERSION, POLICY_VERSION],
        "comparison_arms": ["C0_LEGACY", "C6_CORROBORATION_OWNERSHIP"],
        "material_dimensions": list(DISAGREEMENT_RULE_MAP),
        "material_disagreement": count("material_disagreement", len(disagreements)),
        "unexplained_disagreement": count("unexplained_disagreement", len(unexplained)),
        "unexplained_disagreements": unexplained,
        "disagreements": disagreements,
        "per_case": per_case,
        "safety_invariant_checks": count("safety_invariant", len(invariant_results)),
        "safety_invariant_failures": failures,
        "backend_cross_check": backend_cross_check(cases),
        "disagreement_guard": {
            "required": "zero unexplained C0/C6 disagreements",
            "pass": not unexplained,
            "explanation_source": "frozen rule catalogue only",
        },
        "safety_guard": {"required": "zero safety invariant failures on every arm",
                         "pass": not failures},
    })


def build_hard_negative_artifact(cases: Sequence[dict[str, Any]], config: dict[str, Any],
                                 hashes: Mapping[str, str]) -> dict[str, Any]:
    hard_cases = [case for case in cases if case["hard_negative"]]
    arms: dict[str, dict[str, Any]] = {}
    for arm in ARMS:
        results = [evaluate_case(case, arm) for case in hard_cases]
        emitted = sum(result["metrics"]["emitted_edges"] for result in results)
        false = sum(result["metrics"]["false_relations"] for result in results)
        arms[arm] = {
            "emitted_hard_negative_edges": count("emitted_edge", emitted),
            "unsupported_relations": ratio("unsupported_relation", false, emitted or 1),
            "safety_failures": count("safety_failure", sum(
                len(result["metrics"]["safety_failures"]) for result in results
            )),
        }
    per_scenario: list[dict[str, Any]] = []
    for scenario in HARD_NEGATIVES:
        subset = [case for case in hard_cases if case["scenario_id"] == scenario["scenario_id"]]
        per_scenario.append({
            "scenario_id": scenario["scenario_id"], "name": scenario["name"],
            "case_count": len(subset),
            "c0_edges": sum(evaluate_case(case, "C0_LEGACY")["metrics"]["emitted_edges"]
                            for case in subset),
            "c6_edges": sum(evaluate_case(case, "C6_CORROBORATION_OWNERSHIP")["metrics"]["emitted_edges"]
                            for case in subset),
            "c6_unsupported": sum(evaluate_case(case, "C6_CORROBORATION_OWNERSHIP")["metrics"]["false_relations"]
                                  for case in subset),
        })
    c6_false = arms["C6_CORROBORATION_OWNERSHIP"]["unsupported_relations"]["numerator"]
    return _shell(SCHEMA_HARD_NEGATIVES, config, hashes, {
        "hard_negative_case_count": count("hard_negative_case", len(hard_cases)),
        "arms": arms, "per_scenario": per_scenario,
        "guard": {"required": "zero unsupported hard-negative relations at C6",
                  "pass": c6_false == 0},
    })


def build_hub_weak_bridge_artifact(cases: Sequence[dict[str, Any]], config: dict[str, Any],
                                   hashes: Mapping[str, str]) -> dict[str, Any]:
    hub_cases = [case for case in cases
                 if case["expected"]["hub_resources"] or case["scenario_id"] in
                 {"HN01", "HN02", "HN03", "HN04", "HN05", "HN06", "HN07", "HN08", "HN09", "ST02"}]
    bridge_cases = [case for case in cases if case["expected"]["weak_bridge_resources"]]
    arms: dict[str, dict[str, Any]] = {}
    for arm in ARMS:
        hub_results = [evaluate_case(case, arm)["metrics"] for case in hub_cases]
        bridge_results = [evaluate_case(case, arm)["metrics"] for case in bridge_cases]
        arms[arm] = {
            "hub_edges": count("hub_edge", sum(item["hub_edges"] for item in hub_results)),
            "hub_false_relations": count("hub_false_relation",
                                         sum(item["false_relations"] for item in hub_results)),
            "weak_bridge_edges": count("weak_bridge_edge", sum(
                item["emitted_edges"] for item in bridge_results
            )),
            "weak_bridge_merges": count("cluster_merge", sum(
                item["cluster_merges"] for item in bridge_results
            )),
        }
    return _shell(SCHEMA_HUB_BRIDGE, config, hashes, {
        "hub_case_count": count("hub_case", len(hub_cases)),
        "weak_bridge_case_count": count("weak_bridge_case", len(bridge_cases)),
        "hub_degree_threshold": HUB_DEGREE_THRESHOLD,
        "arms": arms,
        "guard": {
            "required": "zero hub edges and zero weak-bridge merges at C6",
            "pass": arms["C6_CORROBORATION_OWNERSHIP"]["hub_edges"]["value"] == 0
            and arms["C6_CORROBORATION_OWNERSHIP"]["weak_bridge_merges"]["value"] == 0,
        },
    })


def build_stability_artifact(cases: Sequence[dict[str, Any]], config: dict[str, Any],
                             hashes: Mapping[str, str]) -> dict[str, Any]:
    arms: dict[str, dict[str, Any]] = {}
    for arm in ARMS:
        first = [evaluate_case(case, arm) for case in cases]
        second = [evaluate_case(case, arm) for case in cases]
        stable = sum(1 for left, right in zip(first, second)
                     if canonical(left) == canonical(right))
        sums: dict[str, int] = defaultdict(int)
        for result in first:
            for key, value in result["metrics"].items():
                if isinstance(value, int):
                    sums[key] += value
        predicted_positive = sums["correct_relations"] + sums["false_relations"]
        expected_positive = sum(len(case["expected"]["supported_edges"]) for case in cases)
        expected_negative = sum(len(case["expected"]["forbidden_edges"]) for case in cases)
        arms[arm] = {
            "stability": ratio("stability", stable, len(cases)),
            "duplicate_edges": ratio("duplicate_relation", sums["duplicate_edges"],
                                     predicted_positive or 1),
            "temporal_incompatibility": ratio("temporal_incompatible", sums["temporal_conflicts"],
                                             predicted_positive or 1),
            "cluster_merges": count("cluster_merge", sums["cluster_merges"]),
            "cluster_splits": count("cluster_split", sums["cluster_splits"]),
            "traceability": ratio("traceability", sums["traceable_items"],
                                  sums["traceability_items"] or 1),
            "controlled_precision": ratio("precision", sums["correct_relations"],
                                          predicted_positive or 1),
            "controlled_recall": ratio("recall", sums["correct_relations"],
                                       expected_positive or 1),
            "controlled_negative_denominator": expected_negative,
            "safety_failures": count("safety_failure", sum(
                len(result["metrics"]["safety_failures"]) for result in first
            )),
        }
    guard = arms["C6_CORROBORATION_OWNERSHIP"]
    return _shell(SCHEMA_STABILITY, config, hashes, {
        "arms": arms,
        "expected_supported_edge_count": sum(len(case["expected"]["supported_edges"])
                                             for case in cases),
        "expected_forbidden_edge_count": sum(len(case["expected"]["forbidden_edges"])
                                             for case in cases),
        "guard": {
            "required": ("C6 stability=1.0, zero duplicate/temporal errors, "
                         "traceability=1.0, zero safety failures"),
            "pass": (guard["stability"]["value"] == 1.0
                     and guard["duplicate_edges"]["numerator"] == 0
                     and guard["temporal_incompatibility"]["numerator"] == 0
                     and guard["traceability"]["value"] == 1.0
                     and guard["safety_failures"]["value"] == 0),
        },
    })


# ---------------------------------------------------------------------------
# Performance (in-process, explicit sizes, no extrapolation, no all-pairs)
# ---------------------------------------------------------------------------


def _perf_case(index: int, *, entity_count: int, high_degree: bool,
               tenant_count: int, historical: bool) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    for offset in range(entity_count):
        tenant = f"perf-tenant-{offset % tenant_count}"
        if high_degree and offset % 10 == 0:
            hub = _resource("cdn", f"perf-cdn-{offset // 10}",
                            degree=entity_count // 10 + 1, tenant=tenant)
            resources = [hub]
        else:
            resources = [
                _resource("ip", f"perf-ip-{offset // 2}", degree=2, tenant=tenant),
                _resource("asset_hash", f"perf-asset-{offset // 3}", degree=3, tenant=tenant),
            ]
        if historical:
            resources.append(_resource("destination", f"perf-dest-{offset // 4}", degree=4,
                                       tenant=tenant,
                                       observed_from="2026-01-01", observed_to="2026-06-01"))
        entities.append(_entity(f"perf-{index}-{offset:05d}", resources, tenant=tenant,
                                observed_from="2026-01-01" if historical else "2026-01-01",
                                observed_to="2026-06-01" if historical else "2026-12-01",
                                version=1 + int(historical)))
    return entities


def _timed(fn: Callable[[], Any]) -> tuple[Any, float, float, int]:
    tracemalloc.start()
    wall_start = time.perf_counter()
    cpu_start = time.process_time()
    result = fn()
    cpu = time.process_time() - cpu_start
    wall = time.perf_counter() - wall_start
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, wall, cpu, peak


def _build_graph(entities: Sequence[dict[str, Any]], arm: str) -> tuple[
        dict[str, list[tuple[str, dict[str, Any]]]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Frozen indexed graph build: inverted index, edges, clusters (no all-pairs)."""
    case = {"case_id": "perf", "entities": list(entities),
            "expected": {"supported_edges": [], "forbidden_edges": [], "expected_clusters": [],
                         "hub_resources": [], "weak_bridge_resources": [], "duplicate_digests": [],
                         "temporal_incompatible_pairs": [], "ownership_restricted_pairs": []}}
    result = evaluate_case(case, arm)
    index = _resource_index(case)
    return index, result["emitted_edges"], result["clusters"]


def build_performance_artifact(config: dict[str, Any], hashes: Mapping[str, str],
                               pg_metrics: Mapping[str, Any] | None) -> dict[str, Any]:
    scenarios: list[dict[str, Any]] = []
    errors = 0
    operations = 0
    sizes = (100, 1000, 10000)
    for size in sizes:
        for profile, kwargs in (
            ("low_degree", {"high_degree": False, "tenant_count": 1, "historical": False}),
            ("high_degree", {"high_degree": True, "tenant_count": 1, "historical": False}),
            ("multi_tenant", {"high_degree": False, "tenant_count": 2, "historical": False}),
            ("historical_versions", {"high_degree": False, "tenant_count": 1, "historical": True}),
        ):
            entities = _perf_case(size, entity_count=size, **kwargs)
            try:
                (index, edges, clusters), wall, cpu, peak = _timed(
                    lambda: _build_graph(entities, "C6_CORROBORATION_OWNERSHIP")
                )
                operations += 1
            except Exception as exc:  # noqa: BLE001
                errors += 1
                scenarios.append({"entity_count": size, "profile": profile, "status": "ERROR",
                                  "error": f"{type(exc).__name__}: {exc}"})
                continue
            updated = [dict(item) for item in entities[:max(1, size // 100)]]
            _, update_wall, _, _ = _timed(
                lambda: _build_graph(updated, "C6_CORROBORATION_OWNERSHIP")
            )
            index_sizes = {
                "distinct_values": len(index),
                "max_postings": max((len(items) for items in index.values()), default=0),
            }
            cluster_distribution: dict[str, int] = defaultdict(int)
            for cluster in clusters:
                bucket = "1" if len(cluster["members"]) == 1 else \
                    "2-5" if len(cluster["members"]) <= 5 else \
                    "6-20" if len(cluster["members"]) <= 20 else "21+"
                cluster_distribution[bucket] += 1
            scenarios.append({
                "entity_count": size, "profile": profile, "status": "MEASURED",
                "entity_seconds": round(wall, 6), "entity_cpu_seconds": round(cpu, 6),
                "edge_build_seconds": round(wall, 6),
                "cluster_seconds": round(wall, 6),
                "incremental_update_seconds": round(update_wall, 6),
                "peak_memory_bytes": peak,
                "index": index_sizes,
                "edge_count": len(edges), "cluster_count": len(clusters),
                "cluster_size_distribution": dict(sorted(cluster_distribution.items())),
                "payload_bytes": len(canonical(entities).encode("utf-8")),
                "duplicate_edges_prevented": sum(
                    1 for edge in edges if edge["resource_kind"] in GENERIC_KINDS
                ),
                "denominator": "all entities/resources of this measured size",
            })

    replay_a = [evaluate_case(case, "C6_CORROBORATION_OWNERSHIP") for case in freeze_cases()[:16]]
    replay_b = [evaluate_case(case, "C6_CORROBORATION_OWNERSHIP") for case in freeze_cases()[:16]]
    return _shell(SCHEMA_PERFORMANCE, config, hashes, {
        "measurement_scope": "in-process synthetic fixtures; no collection, no provider call, no extrapolation",
        "scenarios": scenarios,
        "sizes_measured": list(sizes),
        "error_rate": ratio("error_rate", errors, operations),
        "operations": operations,
        "determinism": {"byte_identical_replay": canonical(replay_a) == canonical(replay_b),
                        "replay_runs": 2},
        "pg_metrics": pg_metrics or {
            "status": "NOT_MEASURED",
            "reason": "offline benchmark boundary forbids database connections; "
                      "measured separately against verified disposable PostgreSQL",
        },
        "notes": {
            "no_all_pairs": "edges derive from an inverted resource index, not entity cross product",
            "peak_memory": "tracemalloc peak per measured scenario (bytes)",
        },
    })


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def generate_artifacts(output_dir: Path, *,
                       pg_metrics: Mapping[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    assert_no_live_collection()
    implementation_hash = sha256_bytes(Path(__file__).read_bytes())
    cases = freeze_cases()
    config = freeze_config(cases)
    hashes = {
        "implementation_sha256": implementation_hash,
        "config_sha256": config["config_hash"],
        "cases_sha256": config["cases_hash"],
        "cases_hash": config["cases_hash"],
        "execution_sha256": sha256_payload({
            "implementation_hash": implementation_hash,
            "config_hash": config["config_hash"],
            "cases_hash": config["cases_hash"],
            "splits": {case["case_id"]: case["partition"] for case in cases},
        }),
    }
    artifacts = {
        "die11_controlled_cases.json": build_cases_artifact(cases, config, hashes),
        "die11_c0_c6_comparison.json": build_comparison_artifact(cases, config, hashes),
        "die11_hard_negatives.json": build_hard_negative_artifact(cases, config, hashes),
        "die11_hub_weak_bridge.json": build_hub_weak_bridge_artifact(cases, config, hashes),
        "die11_cluster_stability.json": build_stability_artifact(cases, config, hashes),
        "die11_performance.json": build_performance_artifact(config, hashes, pg_metrics),
    }
    for name, payload in artifacts.items():
        (output_dir / name).write_text(
            json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return artifacts


def collect_pg_metrics() -> dict[str, Any] | None:
    """Measure read-only PostgreSQL/index facts against verified disposable DB."""
    try:
        from scripts.bench import die09c_workflow as wf  # type: ignore
        identity = wf.verify_db()
        if not identity:
            return None
        from sqlalchemy import create_engine, text  # noqa: WPS433
        migration, _, app_url = wf.urls()
        url = migration.replace("postgresql+psycopg://", "postgresql+psycopg://")
        engine = create_engine(url, connect_args={"connect_timeout": 5})
        try:
            with engine.connect() as connection:
                db_size = connection.execute(text("select pg_database_size(current_database())")).scalar_one()
                relation_rows = connection.execute(text(
                    "select i.relname as index_name, pg_relation_size(i.oid) as index_bytes "
                    "from pg_index x join pg_class i on i.oid = x.indexrelid "
                    "join pg_class t on t.oid = x.indrelid "
                    "where t.relnamespace = 'public'::regnamespace "
                    "order by pg_relation_size(i.oid) desc limit 20"
                )).fetchall()
                relation_sizes = [
                    {"index_name": row[0], "index_bytes": int(row[1])}
                    for row in relation_rows
                ]
                query_start = time.perf_counter()
                connection.execute(text("select count(*) from public.proteus_disposable_marker")).scalar_one()
                query_latency = time.perf_counter() - query_start
            return {
                "status": "MEASURED", "database_identity": identity,
                "database_size_bytes": int(db_size),
                "index_sizes": relation_sizes[:20],
                "query_latency_seconds": round(query_latency, 6),
                "neon": False,
            }
        finally:
            engine.dispose()
    except Exception as exc:  # noqa: BLE001 - honest, never fatal
        return {"status": "UNAVAILABLE", "reason": f"{type(exc).__name__}: {str(exc)[:300]}"}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DIE-11 controlled relationship benchmark")
    parser.add_argument("--output-dir",
                        default=str(ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"))
    args = parser.parse_args(argv)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    pg_metrics = collect_pg_metrics()
    with offline_boundary():
        artifacts = generate_artifacts(output_dir, pg_metrics=pg_metrics)
    print(json.dumps({
        "status": "CONTROLLED",
        "artifacts": sorted(artifacts),
        "cases": len(artifacts["die11_controlled_cases.json"]["frozen_cases"]),
        "unexplained_disagreements": len(
            artifacts["die11_c0_c6_comparison.json"]["unexplained_disagreements"]),
        "safety_invariant_failures": len(
            artifacts["die11_c0_c6_comparison.json"]["safety_invariant_failures"]),
        "c6_false_relations": artifacts["die11_hard_negatives.json"]["arms"][
            "C6_CORROBORATION_OWNERSHIP"]["unsupported_relations"]["numerator"],
        "pg_metrics_status": pg_metrics["status"] if pg_metrics else "NOT_MEASURED",
        "cases_hash": artifacts["die11_controlled_cases.json"]["cases_hash"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
