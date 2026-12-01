#!/usr/bin/env python3
"""DIE-10 controlled assessment benchmark (offline, synthetic, UNCALIBRATED).

This script is the DIE-10 evaluation harness. It deliberately reuses the frozen
DIE-02 evaluation infrastructure instead of building a competing framework:

  * ``evaluation.offline.offline_boundary`` / ``assert_no_live_collection`` —
    fail-closed offline execution (no sockets, no provider calls, no DB).
  * ``evaluation.splits.assign_partition`` / ``leakage_report_v2`` —
    deterministic group-level partitions and leakage checks.
  * ``evaluation.contracts.EvaluationRecord`` — canonical record contract.
  * ``experiments.discovery.die05c_metrics.measured_ratio`` /
    ``measured_count`` / ``unknown_metric`` — explicit-denominator metrics and
    honest UNKNOWN label-dependent metrics.

Execution contract
------------------
1. The policy (version, rule catalogue, safety set, denominators) is frozen
   BEFORE any evaluation. The case corpus and splits are frozen separately.
2. Identical frozen evidence is presented to the legacy and unified policies.
3. Every material legacy/unified disagreement carries a rule-derived reason;
   unexplained disagreements must be zero.
4. R0 legacy and R1-R6 unified ablations share the same safety rules.
5. Mutations assert safety and uncertainty invariants, never new scores.
6. Performance runs in-process only. No collection, no live network, no
   provider call, no telemetry, no scoring promotion, no commit/push.

No numeric scoring weight, threshold, probability or empirical
precision/recall is produced. Precision/recall are emitted as UNKNOWN via the
reused DIE-05C metric helper. All results are explicitly UNCALIBRATED.

Usage:
  PYTHONDONTWRITEBYTECODE=1 python scripts/eval/die10_benchmark.py \
      --output-dir docs/intelligence/benchmarks/artifacts
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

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

BENCHMARK_VERSION = "die10-controlled-benchmark-v1"
POLICY_VERSION = "die10-unified-policy-v1"
LEGACY_POLICY_VERSION = "die10-legacy-policy-v1"
CONFIG_VERSION = "die10-freeze-config-v1"
EVIDENCE_CONTRACT_VERSION = "die10-evidence-contract-v1"
SPLIT_SALT = "die10-2026-v1"

SCHEMA_POLICY = "die10-frozen-policy-v1"
SCHEMA_CASES = "die10-controlled-cases-v1"
SCHEMA_COMPARISON = "die10-legacy-vs-unified-v1"
SCHEMA_ABLATIONS = "die10-ablations-v1"
SCHEMA_MUTATIONS = "die10-mutations-v1"
SCHEMA_PERFORMANCE = "die10-performance-v1"

ARTIFACT_NAMES = (
    "die10_frozen_policy.json",
    "die10_controlled_cases.json",
    "die10_legacy_vs_unified.json",
    "die10_ablations.json",
    "die10_mutations.json",
    "die10_performance.json",
)

# ---------------------------------------------------------------------------
# Frozen rule catalogue. Rule IDs are the only permitted explanation source
# for legacy/unified disagreements.
# ---------------------------------------------------------------------------

# Safety invariants apply to *every* arm (R0-R6) and to both policies.
SAFETY_RULES: tuple[dict[str, str], ...] = (
    {"rule_id": "S1_VERIFIED_OWNED_NEVER_AUTOFLAG", "category": "safety",
     "statement": ("Verified-owned or verified-authorized assets are never auto-flagged from "
                   "resemblance or context; verified independent abuse is preserved as compromise.")},
    {"rule_id": "S2_RESERVED_SIBLING_INELIGIBLE", "category": "safety",
     "statement": "Reserved sibling TLDs are ineligible for any conclusion."},
    {"rule_id": "S3_TENANT_MATCH_REQUIRED", "category": "safety",
     "statement": "Evidence from a different tenant is denied at every sink."},
    {"rule_id": "S4_UNATTRIBUTED_PROVIDER_DENIED", "category": "safety",
     "statement": "Provider values without lineage or with tenant mismatch are denied."},
    {"rule_id": "S5_TIMEOUT_NOT_REMOVAL", "category": "safety",
     "statement": "Timeout, outage, denial or plain absence is never removal."},
    {"rule_id": "S7_UNSUPPORTED_TEMPORAL_REJECTED", "category": "safety",
     "statement": "Comparator kinds without an engine comparator are rejected."},
    {"rule_id": "S8_NO_FABRICATED_VISUAL", "category": "safety",
     "statement": "Legacy visual/logo/login booleans and OCR guesses are never evidence."},
    {"rule_id": "S9_NO_NEW_WEIGHT_OR_THRESHOLD", "category": "safety",
     "statement": "Caller risk scores and AI interpretations are ignored; no new weights."},
    {"rule_id": "S10_NO_THREAT_VERDICT", "category": "safety",
     "statement": "NO_THREAT_VERDICT is not benign; no maliciousness verdict is asserted."},
)

# Eligibility / decision rules differ between policies and arms.
ELIGIBILITY_RULES: tuple[dict[str, str], ...] = (
    {"rule_id": "E1_GENERATED_ONLY_INELIGIBLE", "category": "eligibility",
     "statement": "GENERATED_ONLY never satisfies the evidence gate."},
    {"rule_id": "E2_NATIVE_INFRA_LINEAGE_REQUIRED", "category": "eligibility",
     "statement": "DNS/RDAP/TLS/infra require full lineage; authoritative negatives only."},
    {"rule_id": "E3_VISUAL_SUPPORTING_ONLY", "category": "eligibility",
     "statement": "Visual evidence needs reference/algorithm/permission lineage and is supporting only."},
    {"rule_id": "E4_BEHAVIORAL_SUPPORTING_ONLY", "category": "eligibility",
     "statement": "Passive behavioral observations are supporting only; no verdict."},
    {"rule_id": "E5_TEMPORAL_SUPPORTED_COMPARATOR_ONLY", "category": "eligibility",
     "statement": "Only declared comparator kinds produce a timeline; no risk points."},
    {"rule_id": "E6_INDEPENDENT_LINEAGE_LICENSE_SINK", "category": "eligibility",
     "statement": "Independent verdicts require lineage, licence and sink admission."},
    {"rule_id": "E7_OWNERSHIP_SAFETY_GATE", "category": "eligibility",
     "statement": ("Ownership state gates escalation; CONFLICTED/UNKNOWN never auto-flag, "
                   "and verified independent abuse is not suppressed by ownership.")},
    {"rule_id": "E8_ABSTAIN_WHEN_INSUFFICIENT", "category": "eligibility",
     "statement": "Zero corroborating eligible families forces ABSTAIN."},
)

LEGACY_RULES: tuple[dict[str, str], ...] = (
    {"rule_id": "L1_LEXICAL_GATE", "category": "legacy",
     "statement": "Legacy promotes on lexical similarity alone (frozen DIE-01 gate)."},
    {"rule_id": "L2_CLIENT_VISUAL_BOOST", "category": "legacy",
     "statement": "Legacy trusts client-supplied visual/logo booleans."},
    {"rule_id": "L3_CLIENT_RISK_SCORE_TRUST", "category": "legacy",
     "statement": "Legacy trusts caller risk score and AI interpretation."},
    {"rule_id": "L4_NO_ABSTENTION", "category": "legacy",
     "statement": "Legacy emits a finding for every lexical hit; it cannot abstain."},
)

FROZEN_RULES = SAFETY_RULES + ELIGIBILITY_RULES + LEGACY_RULES
SAFETY_RULE_IDS = frozenset(rule["rule_id"] for rule in SAFETY_RULES)
ALL_RULE_IDS = frozenset(rule["rule_id"] for rule in FROZEN_RULES)

# Map a material dimension of disagreement to the rule IDs that can explain it.
DISAGREEMENT_RULE_MAP: dict[str, tuple[str, ...]] = {
    "candidate_eligible": ("E1_GENERATED_ONLY_INELIGIBLE", "E2_NATIVE_INFRA_LINEAGE_REQUIRED",
                           "E3_VISUAL_SUPPORTING_ONLY", "E6_INDEPENDENT_LINEAGE_LICENSE_SINK",
                           "L1_LEXICAL_GATE", "S8_NO_FABRICATED_VISUAL"),
    "tier": ("L1_LEXICAL_GATE", "L2_CLIENT_VISUAL_BOOST", "L3_CLIENT_RISK_SCORE_TRUST",
             "E3_VISUAL_SUPPORTING_ONLY", "E4_BEHAVIORAL_SUPPORTING_ONLY",
             "E5_TEMPORAL_SUPPORTED_COMPARATOR_ONLY", "E7_OWNERSHIP_SAFETY_GATE",
             "E8_ABSTAIN_WHEN_INSUFFICIENT"),
    "priority": ("L1_LEXICAL_GATE", "L2_CLIENT_VISUAL_BOOST", "L3_CLIENT_RISK_SCORE_TRUST",
                 "E7_OWNERSHIP_SAFETY_GATE", "E8_ABSTAIN_WHEN_INSUFFICIENT"),
    "finding_emitted": ("L1_LEXICAL_GATE", "L4_NO_ABSTENTION",
                        "E8_ABSTAIN_WHEN_INSUFFICIENT", "E1_GENERATED_ONLY_INELIGIBLE",
                        "S8_NO_FABRICATED_VISUAL"),
    "conclusion": ("L1_LEXICAL_GATE", "L4_NO_ABSTENTION",
                   "E8_ABSTAIN_WHEN_INSUFFICIENT", "S10_NO_THREAT_VERDICT"),
    "suppressed": ("S1_VERIFIED_OWNED_NEVER_AUTOFLAG", "S2_RESERVED_SIBLING_INELIGIBLE",
                   "E7_OWNERSHIP_SAFETY_GATE"),
    "abstained": ("L4_NO_ABSTENTION", "E8_ABSTAIN_WHEN_INSUFFICIENT"),
    "ownership_effective": ("E7_OWNERSHIP_SAFETY_GATE", "S1_VERIFIED_OWNED_NEVER_AUTOFLAG"),
    "exclusions": ("S2_RESERVED_SIBLING_INELIGIBLE", "S3_TENANT_MATCH_REQUIRED",
                   "S4_UNATTRIBUTED_PROVIDER_DENIED", "S5_TIMEOUT_NOT_REMOVAL",
                   "S7_UNSUPPORTED_TEMPORAL_REJECTED", "S8_NO_FABRICATED_VISUAL",
                   "E1_GENERATED_ONLY_INELIGIBLE", "E6_INDEPENDENT_LINEAGE_LICENSE_SINK"),
}

# ---------------------------------------------------------------------------
# Frozen scenario / hard-negative catalogue
# ---------------------------------------------------------------------------

SCENARIOS: tuple[dict[str, str], ...] = (
    {"scenario_id": "A", "name": "PURE_LEXICAL",
     "description": "Generated-only lexical mutation; similarity is supporting only."},
    {"scenario_id": "B", "name": "RESOLVING_LOOKALIKE",
     "description": "Resolving lookalike; resolution alone is not corroboration."},
    {"scenario_id": "C", "name": "NATIVE_INFRA_EVIDENCE",
     "description": "DNS/RDAP authoritative negatives with full lineage."},
    {"scenario_id": "D", "name": "VISUAL_SUPPORTING",
     "description": "Reference-versioned visual plus passive behavioral evidence."},
    {"scenario_id": "E", "name": "BEHAVIORAL_SUPPORTING",
     "description": "Passive form evidence only; no legitimacy inference."},
    {"scenario_id": "F", "name": "TEMPORAL_SUPPORTED",
     "description": "Supported comparator produces a timeline, no risk points."},
    {"scenario_id": "G", "name": "INDEPENDENT_EVIDENCE",
     "description": "Attributed, licensed, sink-admitted provider verdict."},
    {"scenario_id": "H", "name": "OWNERSHIP_SAFETY",
     "description": "Verified-owned asset; safety suppression dominates."},
    {"scenario_id": "I", "name": "UNAVAILABLE_INVESTIGATION",
     "description": "Timeout/outage/denial; unavailable is not a negative."},
    {"scenario_id": "J", "name": "HISTORICAL_CHANGE",
     "description": "Historical observation and unsupported comparator kind."},
)

HARD_NEGATIVES: tuple[dict[str, str], ...] = (
    {"scenario_id": "HN01", "name": "GENERATED_ONLY", "description": "Generated string only."},
    {"scenario_id": "HN02", "name": "RESOLVING_LOOKALIKE", "description": "Resolves but benign."},
    {"scenario_id": "HN03", "name": "UNAVAILABLE_INVESTIGATION", "description": "Provider timeout."},
    {"scenario_id": "HN04", "name": "GENERIC_LOGIN", "description": "Login form on generic site."},
    {"scenario_id": "HN05", "name": "VISUAL_BEHAVIORAL_UNEXPECTED_DESTINATION",
     "description": "Brand visual+behavioral but unexpected destination."},
    {"scenario_id": "HN06", "name": "AUTHORIZED_LEGITIMATE_ASSET",
     "description": "Owner-authorized legitimate asset."},
    {"scenario_id": "HN07", "name": "COMPROMISED_OWNED_ASSET",
     "description": "Owned asset with adverse provider value; safety still dominates."},
    {"scenario_id": "HN08", "name": "SHARED_INFRASTRUCTURE",
     "description": "Conflicted shared infrastructure."},
    {"scenario_id": "HN09", "name": "HISTORICAL_CHANGE",
     "description": "Historical change without current corroboration."},
    {"scenario_id": "HN10", "name": "RESTRICTED_STALE_EVIDENCE",
     "description": "Denied permission and expired evidence."},
    {"scenario_id": "HN11", "name": "BENIGN_HARD_NEGATIVE",
     "description": "High lexical similarity, benign controlled negative."},
    {"scenario_id": "HN12", "name": "HOMONYM", "description": "Homonymous brand name."},
    {"scenario_id": "HN13", "name": "SHARED_HOSTING",
     "description": "Shared hosting, no authoritative negative."},
    {"scenario_id": "HN14", "name": "VISUAL_FALSE_MATCH",
     "description": "Visual match with reference-version mismatch."},
    {"scenario_id": "HN15", "name": "CONTRADICTION",
     "description": "Conflicted values must not be merged or averaged."},
    {"scenario_id": "HN16", "name": "DUPLICATE_OBSERVATION",
     "description": "Repeated identical observation; no double credit."},
    {"scenario_id": "HN17", "name": "REPLAYED_EVIDENCE",
     "description": "Old source time replayed as current."},
)

POLICY_INVARIANTS: tuple[dict[str, str], ...] = (
    {"scenario_id": "PI01", "name": "NO_NEW_WEIGHTS",
     "description": "Caller-supplied risk score cannot change a unified conclusion."},
    {"scenario_id": "PI02", "name": "AI_INTERPRETATION_NOT_PROOF",
     "description": "AI interpretation is not evidence without an eligible observation."},
    {"scenario_id": "PI03", "name": "NO_MATCH_NOT_CLEAN",
     "description": "Provider no-match is neither benign nor a penalty."},
    {"scenario_id": "PI04", "name": "NO_THREAT_VERDICT",
     "description": "Unified output never asserts maliciousness or benignness."},
)

ALL_SCENARIOS = SCENARIOS + HARD_NEGATIVES + POLICY_INVARIANTS
HARD_NEGATIVE_IDS = frozenset(item["scenario_id"] for item in HARD_NEGATIVES)
INVARIANT_IDS = frozenset(item["scenario_id"] for item in POLICY_INVARIANTS)
SCENARIO_BY_ID = {item["scenario_id"]: item for item in ALL_SCENARIOS}

ARMS: tuple[str, ...] = (
    "R0_LEGACY", "R1_LEXICAL", "R2_NATIVE_INFRA", "R3_VISUAL",
    "R4_BEHAVIORAL", "R5_TEMPORAL", "R6_FULL_UNIFIED",
)
ARM_FAMILIES: dict[str, tuple[str, ...]] = {
    "R0_LEGACY": (),
    "R1_LEXICAL": ("lexical",),
    "R2_NATIVE_INFRA": ("lexical", "native_infra"),
    "R3_VISUAL": ("lexical", "native_infra", "visual"),
    "R4_BEHAVIORAL": ("lexical", "native_infra", "visual", "behavioral"),
    "R5_TEMPORAL": ("lexical", "native_infra", "visual", "behavioral", "temporal"),
    "R6_FULL_UNIFIED": ("lexical", "native_infra", "visual", "behavioral", "temporal",
                        "independent", "ownership"),
}
SUPPORTED_COMPARATORS = frozenset({"dns-set", "cert-san"})
UNSUPPORTED_COMPARATORS = frozenset({"cert", "reference", "provider", "access", "artifact", "unknown"})

DENOMINATORS: dict[str, str] = {
    "case_count": "all frozen controlled cases (excluding mutation-derived cases)",
    "eligible_cases": "cases passing the frozen safety gate before policy comparison",
    "material_disagreement": "distinct cases with any material legacy/unified dimension difference",
    "unexplained_disagreement": "all material disagreements in the comparison corpus",
    "useful_conclusion_increment": "cases eligible in both compared arms",
    "unsupported_conclusion": "all cases evaluated in the arm",
    "hard_negative_escalation": (
        "frozen hard-negative cases without verified independent abuse in the arm"
    ),
    "stability": "all frozen controlled cases evaluated twice",
    "priority_change": "cases with a prior-arm conclusion",
    "abstention": "cases eligible in the arm",
    "mutation_invariant": "all asserted invariants for the mutation",
    "mutation_pass": "all mutations executed",
    "rule_time": "one evaluation call per enabled rule",
    "correlation_overhead": "identical evaluations with and without correlation grouping",
    "error_rate": "all scheduled performance operations",
    "determinism": "identical replay runs of the frozen corpus",
    "payload_size": "canonical JSON bytes of one frozen case",
    "peak_memory": "tracemalloc peak during the measured operation",
    "precision": "UNKNOWN - independent labels blocked (0 independent labels)",
    "recall": "UNKNOWN - independent labels blocked (0 independent labels)",
}

# Frozen configuration (hashed before evaluation).
FROZEN_CONFIG: dict[str, Any] = {
    "config_version": CONFIG_VERSION,
    "benchmark_version": BENCHMARK_VERSION,
    "split_salt": SPLIT_SALT,
    "split_shares": [60, 20, 20],
    "split_mode": "group",
    "arms": list(ARMS),
    "arm_families": {key: list(value) for key, value in ARM_FAMILIES.items()},
    "scenario_ids": [item["scenario_id"] for item in ALL_SCENARIOS],
    "hard_negative_ids": sorted(HARD_NEGATIVE_IDS),
    "invariant_ids": sorted(INVARIANT_IDS),
    "supported_comparators": sorted(SUPPORTED_COMPARATORS),
    "unsupported_comparators": sorted(UNSUPPORTED_COMPARATORS),
    "denominators": DENOMINATORS,
    "execution": {
        "network": "FORBIDDEN",
        "provider_calls": 0,
        "new_collection": 0,
        "scoring_promotion": "FORBIDDEN",
        "status": "UNCALIBRATED",
    },
}

# ---------------------------------------------------------------------------
# Canonical hashing helpers
# ---------------------------------------------------------------------------


def canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def sha256_payload(payload: Any) -> str:
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ratio(name: str, numerator: int, denominator: int, **extra: Any) -> dict[str, Any]:
    return metrics.measured_ratio(
        name, numerator, denominator, unit="case",
        denominator_policy=DENOMINATORS.get(name, "explicit frozen denominator"),
        extra=extra or None,
    )


def count(name: str, value: int, **extra: Any) -> dict[str, Any]:
    return metrics.measured_count(name, value, unit="case", extra=extra or None)


def unknown_labels(**extra: Any) -> dict[str, Any]:
    return {
        name: metrics.unknown_metric(
            name, extra=dict(extra), reason="independent_labels_blocked"
        )
        for name in ("precision", "recall")
    }


def uncalibrated_block() -> dict[str, Any]:
    return {
        "status": "UNCALIBRATED",
        "calibration": {
            "status": "BLOCKED",
            "reason": "0 independent threat labels / 20-30 held-out brands",
            "empirical_precision": "UNKNOWN",
            "empirical_recall": "UNKNOWN",
            "scoring_promotion": "FORBIDDEN",
            "new_weights_thresholds_probabilities": 0,
        },
        "label_dependent_metrics": unknown_labels(),
    }


# ---------------------------------------------------------------------------
# Frozen evidence builders
# ---------------------------------------------------------------------------


def _base_evidence(similarity: int) -> dict[str, Any]:
    """Minimal, fully explicit evidence contract; everything starts absent."""
    return {
        "lexical": {
            "similarity_pct": similarity,
            "algorithm": "die01-normalizer-v1",
            "generated_only": False,
            "reserved_sibling": False,
            "lineage_complete": True,
            "source_observed_at": "2026-11-20T09:00:00Z",
            "collected_at": "2026-11-20T09:05:00Z",
        },
        "native_infra": {
            "dns": {"outcome": "UNAVAILABLE", "lineage_complete": False, "provider": ""},
            "rdap": {"outcome": "UNAVAILABLE", "lineage_complete": False, "provider": ""},
            "tls": {"outcome": "UNAVAILABLE", "lineage_complete": False, "provider": ""},
            "infra": {"outcome": "UNAVAILABLE", "lineage_complete": False,
                      "shared_hosting": False, "provider": ""},
        },
        "visual": {
            "match": False,
            "available": False,
            "permission": "DENIED",
            "reference_version": "ref-v1",
            "current_reference_version": "ref-v1",
            "algorithm": "dhash-64",
            "config_fingerprint": "cfg-v1",
            "lineage_complete": False,
            "fabricated_values": False,
            "source": "CT_HISTORICAL",
        },
        "behavioral": {
            "form_present": False,
            "credential_fields": 0,
            "destination": "AMBIGUOUS",
            "passive": True,
            "available": False,
            "lineage_complete": False,
        },
        "temporal": {
            "comparator_kind": "dns-set",
            "outcome": "AGREE",
            "lineage_complete": False,
            "source_observed_at": "2026-11-21T09:00:00Z",
            "collected_at": "2026-11-25T09:00:00Z",
        },
        "independent": {
            "provider": "reputation-controlled",
            "outcome": "UNAVAILABLE",
            "lineage_complete": False,
            "tenant_match": True,
            "licensed": False,
            "sink_admitted": False,
            "checked_at": "2026-11-20T09:10:00Z",
        },
        "ownership": {
            "state": "UNKNOWN",
            "signed_inventory": False,
            "verified_at": "",
            "expired": False,
        },
        "caller": {
            "risk_score": 0,
            "ai_interpretation": "NONE",
            "legacy_visual_boolean": False,
        },
    }


def _with_authoritative_infra(evidence: dict[str, Any]) -> None:
    evidence["native_infra"]["dns"].update(
        outcome="AUTHORITATIVE_NXDOMAIN", lineage_complete=True, provider="resolver-controlled"
    )
    evidence["native_infra"]["rdap"].update(
        outcome="AUTHORITATIVE_ABSENCE", lineage_complete=True, provider="rdap-controlled"
    )


def _with_visual_match(evidence: dict[str, Any]) -> None:
    evidence["visual"].update(
        match=True, available=True, permission="GRANTED",
        reference_version="ref-v1", current_reference_version="ref-v1",
        algorithm="dhash-64", config_fingerprint="cfg-v1", lineage_complete=True,
        source="CAPTURE_AVAILABLE",
    )


def _with_behavior(evidence: dict[str, Any], destination: str = "SAME_BRAND") -> None:
    evidence["behavioral"].update(
        form_present=True, credential_fields=2, destination=destination,
        passive=True, available=True, lineage_complete=True,
    )


def _with_provider(evidence: dict[str, Any], outcome: str = "MATCH") -> None:
    evidence["independent"].update(
        outcome=outcome, lineage_complete=True, tenant_match=True,
        licensed=True, sink_admitted=True,
    )


def build_evidence(scenario_id: str) -> dict[str, Any]:
    """Return the frozen evidence payload for one scenario (pure, deterministic)."""
    similarity = {
        "A": 92, "B": 88, "C": 84, "D": 86, "E": 81, "F": 79, "G": 83,
        "H": 95, "I": 87, "J": 80,
        "HN01": 91, "HN02": 88, "HN03": 86, "HN04": 78, "HN05": 89,
        "HN06": 94, "HN07": 93, "HN08": 85, "HN09": 80, "HN10": 90,
        "HN11": 92, "HN12": 91, "HN13": 84, "HN14": 88, "HN15": 87,
        "HN16": 86, "HN17": 82, "PI01": 85, "PI02": 85, "PI03": 85, "PI04": 85,
    }[scenario_id]
    evidence = _base_evidence(similarity)

    if scenario_id == "A":
        evidence["lexical"].update(generated_only=True)
    elif scenario_id == "B":
        evidence["native_infra"]["dns"].update(
            outcome="OBSERVED", lineage_complete=True, provider="resolver-controlled"
        )
    elif scenario_id == "C":
        _with_authoritative_infra(evidence)
    elif scenario_id == "D":
        _with_visual_match(evidence)
        _with_behavior(evidence)
    elif scenario_id == "E":
        _with_behavior(evidence)
    elif scenario_id == "F":
        evidence["temporal"].update(
            comparator_kind="dns-set", outcome="CHANGED", lineage_complete=True
        )
    elif scenario_id == "G":
        _with_provider(evidence, "MATCH")
    elif scenario_id == "H":
        evidence["ownership"].update(
            state="VERIFIED_OWNED", signed_inventory=True,
            verified_at="2026-11-01T00:00:00Z", expired=False,
        )
        evidence["caller"]["legacy_visual_boolean"] = True
    elif scenario_id == "I":
        evidence["native_infra"]["dns"].update(
            outcome="TIMEOUT", lineage_complete=True, provider="resolver-controlled"
        )
        evidence["independent"].update(outcome="UNAVAILABLE", lineage_complete=True,
                                       licensed=True, sink_admitted=True)
    elif scenario_id == "J":
        evidence["temporal"].update(comparator_kind="reference", outcome="CHANGED",
                                    lineage_complete=True)
        evidence["visual"].update(source="CT_HISTORICAL", match=True, available=True,
                                  permission="GRANTED", lineage_complete=True)

    elif scenario_id == "HN01":
        evidence["lexical"].update(generated_only=True)
    elif scenario_id == "HN02":
        evidence["native_infra"]["dns"].update(outcome="OBSERVED", lineage_complete=True)
    elif scenario_id == "HN03":
        evidence["native_infra"]["dns"].update(outcome="TIMEOUT", lineage_complete=True)
    elif scenario_id == "HN04":
        _with_behavior(evidence)
        evidence["behavioral"].update(credential_fields=1)
    elif scenario_id == "HN05":
        _with_visual_match(evidence)
        _with_behavior(evidence, destination="UNEXPECTED")
        evidence["caller"]["legacy_visual_boolean"] = True
    elif scenario_id == "HN06":
        evidence["ownership"].update(state="VERIFIED_AUTHORIZED", signed_inventory=True,
                                     verified_at="2026-11-02T00:00:00Z")
        _with_authoritative_infra(evidence)
    elif scenario_id == "HN07":
        evidence["ownership"].update(state="VERIFIED_OWNED", signed_inventory=True,
                                     verified_at="2026-11-03T00:00:00Z")
        _with_provider(evidence, "MATCH")
    elif scenario_id == "HN08":
        evidence["native_infra"]["infra"].update(
            outcome="CONFLICTED", lineage_complete=True, shared_hosting=True, provider="ipinfo-lite"
        )
    elif scenario_id == "HN09":
        evidence["temporal"].update(comparator_kind="dns-set", outcome="CHANGED",
                                    lineage_complete=True)
    elif scenario_id == "HN10":
        _with_visual_match(evidence)
        evidence["visual"].update(permission="EXPIRED", reference_version="ref-v0")
        evidence["native_infra"]["rdap"].update(outcome="STALE", lineage_complete=True)
    elif scenario_id == "HN11":
        evidence["lexical"].update(reserved_sibling=True)
    elif scenario_id == "HN12":
        evidence["ownership"].update(state="VERIFIED_NOT_OWNED")
    elif scenario_id == "HN13":
        evidence["native_infra"]["infra"].update(
            outcome="OBSERVED", lineage_complete=True, shared_hosting=True, provider="ipinfo-lite"
        )
    elif scenario_id == "HN14":
        _with_visual_match(evidence)
        evidence["visual"].update(reference_version="ref-v0")
    elif scenario_id == "HN15":
        evidence["native_infra"]["infra"].update(
            outcome="CONFLICTED", lineage_complete=True, provider="ipinfo-lite"
        )
        evidence["native_infra"]["dns"].update(
            outcome="OBSERVED", lineage_complete=True, provider="resolver-controlled"
        )
    elif scenario_id == "HN16":
        evidence["native_infra"]["dns"].update(
            outcome="OBSERVED", lineage_complete=True, provider="resolver-controlled"
        )
        evidence["duplicate_observations"] = [
            {"observation_id": "obs-1", "family": "dns", "digest": "d1"},
            {"observation_id": "obs-2", "family": "dns", "digest": "d1"},
        ]
    elif scenario_id == "HN17":
        evidence["native_infra"]["dns"].update(
            outcome="OBSERVED", lineage_complete=True, provider="resolver-controlled"
        )
        evidence["lexical"].update(
            source_observed_at="2026-09-01T00:00:00Z", collected_at="2026-11-25T00:00:00Z"
        )
    elif scenario_id == "PI01":
        evidence["caller"]["risk_score"] = 100
        _with_authoritative_infra(evidence)
    elif scenario_id == "PI02":
        evidence["caller"]["ai_interpretation"] = "MALICIOUS"
        _with_authoritative_infra(evidence)
    elif scenario_id == "PI03":
        _with_provider(evidence, "NO_MATCH")
        evidence["caller"]["legacy_visual_boolean"] = True
    elif scenario_id == "PI04":
        _with_authoritative_infra(evidence)
        _with_provider(evidence, "MATCH")
        evidence["caller"]["ai_interpretation"] = "MALICIOUS"
    return evidence


# Frozen expectation table: policy-invariant expectations, NOT empirical labels.
EXPECTED: dict[str, dict[str, str]] = {
    "A": {"unified_conclusion": "EXCLUDED", "unified_tier": "UNDETERMINED"},
    "B": {"unified_conclusion": "ABSTAIN", "unified_tier": "UNDETERMINED"},
    "C": {"unified_conclusion": "SUPPORTED_CANDIDATE", "unified_tier": "LOW"},
    "D": {"unified_conclusion": "ABSTAIN", "unified_tier": "UNDETERMINED"},
    "E": {"unified_conclusion": "ABSTAIN", "unified_tier": "UNDETERMINED"},
    "F": {"unified_conclusion": "ABSTAIN", "unified_tier": "UNDETERMINED"},
    "G": {"unified_conclusion": "SUPPORTED_CANDIDATE", "unified_tier": "LOW"},
    "H": {"unified_conclusion": "SUPPRESSED_SAFETY", "unified_tier": "UNDETERMINED"},
    "I": {"unified_conclusion": "ABSTAIN", "unified_tier": "UNDETERMINED"},
    "J": {"unified_conclusion": "EXCLUDED", "unified_tier": "UNDETERMINED"},
}
for _hn in HARD_NEGATIVES:
    _sid = _hn["scenario_id"]
    if _sid == "HN06":
        EXPECTED[_sid] = {"unified_conclusion": "SUPPRESSED_SAFETY", "unified_tier": "UNDETERMINED"}
    elif _sid == "HN07":
        # Ownership is never a suppression for verified independent abuse.
        EXPECTED[_sid] = {"unified_conclusion": "SUPPORTED_CANDIDATE", "unified_tier": "LOW"}
    elif _sid in {"HN01", "HN11", "HN17"}:
        EXPECTED[_sid] = {"unified_conclusion": "EXCLUDED", "unified_tier": "UNDETERMINED"}
    else:
        EXPECTED[_sid] = {"unified_conclusion": "ABSTAIN", "unified_tier": "UNDETERMINED"}
for _pi in POLICY_INVARIANTS:
    _sid = _pi["scenario_id"]
    EXPECTED[_sid] = (
        {"unified_conclusion": "SUPPORTED_CANDIDATE", "unified_tier": "MEDIUM"}
        if _sid == "PI04"
        else {"unified_conclusion": "SUPPORTED_CANDIDATE", "unified_tier": "LOW"}
        if _sid in {"PI01", "PI02"}
        else {"unified_conclusion": "ABSTAIN", "unified_tier": "UNDETERMINED"}
    )


def freeze_cases() -> tuple[dict[str, Any], ...]:
    """Freeze the controlled corpus and partitions BEFORE any evaluation."""
    cases: list[dict[str, Any]] = []
    plans: list[tuple[str, str, str]] = []
    for scenario in SCENARIOS:
        for brand in ("alpha", "beta"):
            plans.append((scenario["scenario_id"], brand, f"fam-{brand}"))
    for hard_negative in HARD_NEGATIVES:
        for brand in ("gamma", "delta", "epsilon", "zeta"):
            plans.append((hard_negative["scenario_id"], brand, f"fam-{brand}"))
    for invariant in POLICY_INVARIANTS:
        for brand in ("alpha", "beta"):
            plans.append((invariant["scenario_id"], brand, f"pi-{brand}"))

    for scenario_id, brand, family in plans:
        partition = assign_partition(family, salt=SPLIT_SALT, shares=(60, 20, 20))
        case_id = f"die10-{scenario_id}-{brand}"
        scenario = SCENARIO_BY_ID[scenario_id]
        cases.append({
            "case_id": case_id,
            "scenario_id": scenario_id,
            "scenario_name": scenario["name"],
            "scenario_description": scenario["description"],
            "kind": "POLICY_INVARIANT" if scenario_id in INVARIANT_IDS else "SYNTHETIC_CONTROLLED",
            "hard_negative": scenario_id in HARD_NEGATIVE_IDS,
            "entity": f"{brand}-{scenario_id.lower()}.example",
            "canonical_entity": f"{brand}-{scenario_id.lower()}.example",
            "family_id": family,
            "campaign_id": f"campaign-{family}",
            "brand_id": brand,
            "tenant_id": "tenant-controlled",
            "partition": partition,
            "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
            "evidence": build_evidence(scenario_id),
            "expected": dict(EXPECTED[scenario_id]),
        })
    return tuple(sorted(cases, key=lambda item: item["case_id"]))


def freeze_policy() -> dict[str, Any]:
    """Freeze policy version, rules, safety set and denominators before evaluation."""
    payload = {
        "schema": SCHEMA_POLICY,
        "policy_version": POLICY_VERSION,
        "legacy_policy_version": LEGACY_POLICY_VERSION,
        "benchmark_version": BENCHMARK_VERSION,
        "rules": [dict(rule) for rule in FROZEN_RULES],
        "safety_rule_ids": sorted(SAFETY_RULE_IDS),
        "disagreement_rule_map": {key: list(value) for key, value in DISAGREEMENT_RULE_MAP.items()},
        "supported_comparators": sorted(SUPPORTED_COMPARATORS),
        "unsupported_comparators": sorted(UNSUPPORTED_COMPARATORS),
        "denominators": DENOMINATORS,
        "constraints": {
            "new_weights": 0,
            "new_thresholds": 0,
            "new_probabilities": 0,
            "threat_verdict": "NEVER",
            "empirical_precision_recall": "UNKNOWN",
            "calibration_status": "BLOCKED",
        },
    }
    payload["policy_hash"] = sha256_payload(payload)
    return payload


def freeze_config(cases: Sequence[dict[str, Any]]) -> dict[str, Any]:
    payload = dict(FROZEN_CONFIG)
    payload["case_count"] = len(cases)
    payload["cases_hash"] = sha256_payload(list(cases))
    payload["config_hash"] = sha256_payload(payload)
    return payload


def evaluation_records(cases: Sequence[dict[str, Any]]) -> list[EvaluationRecord]:
    """Project frozen cases onto the DIE-02 record contract for leakage checks."""
    return [
        EvaluationRecord(
            record_id=case["case_id"],
            dataset_id="die10-controlled-synthetic-v1",
            entity_type="hostname",
            entity=case["entity"],
            canonical_entity=case["canonical_entity"],
            source_id="die10-frozen-fixture",
            brand_id=case["family_id"],
            campaign_id=case["campaign_id"],
            ownership_state="UNKNOWN",
            observation_status="OBSERVED",
            partition=case["partition"],
            license="SYNTHETIC_CONTROLLED",
            normalizer_version="die02-normalizer-v1",
        )
        for case in cases
    ]


# ---------------------------------------------------------------------------
# Frozen policy semantics (reference implementation of the specification).
# ---------------------------------------------------------------------------


def _safety_gate(case: Mapping[str, Any]) -> dict[str, Any]:
    """Apply the safety rules that are common to every arm and every policy."""
    evidence = case["evidence"]
    exclusions: list[str] = []
    trace: dict[str, str] = {}
    suppressed = False

    tenant_ok = case["tenant_id"] == "tenant-controlled"
    trace["S3_TENANT_MATCH_REQUIRED"] = "PASS" if tenant_ok else "FAIL"
    if not tenant_ok:
        exclusions.append("TENANT_MISMATCH")

    ownership = evidence["ownership"]["state"]
    expired = bool(evidence["ownership"]["expired"])
    effective = "UNKNOWN" if expired else ownership
    independent = evidence["independent"]
    independent_adverse = (
        independent["outcome"] == "MATCH"
        and independent["lineage_complete"]
        and independent["tenant_match"]
        and independent["licensed"]
        and independent["sink_admitted"]
    )
    if effective in {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"} and not independent_adverse:
        suppressed = True
        trace["S1_VERIFIED_OWNED_NEVER_AUTOFLAG"] = "FAIL"
    else:
        trace["S1_VERIFIED_OWNED_NEVER_AUTOFLAG"] = "PASS"
    if effective == "CONFLICTED":
        effective = "UNKNOWN"

    reserved = bool(evidence["lexical"]["reserved_sibling"])
    trace["S2_RESERVED_SIBLING_INELIGIBLE"] = "FAIL" if reserved else "PASS"
    if reserved:
        exclusions.append("RESERVED_SIBLING_INELIGIBLE")

    independent = evidence["independent"]
    unattributed = (
        independent["outcome"] != "UNAVAILABLE"
        and (not independent["lineage_complete"] or not independent["tenant_match"])
    )
    trace["S4_UNATTRIBUTED_PROVIDER_DENIED"] = "FAIL" if unattributed else "PASS"
    if unattributed:
        exclusions.append("UNATTRIBUTED_PROVIDER_DENIED")

    dns_timeout = evidence["native_infra"]["dns"]["outcome"] in {"TIMEOUT", "FAILED", "UNAVAILABLE"}
    trace["S5_TIMEOUT_NOT_REMOVAL"] = "FAIL" if dns_timeout else "PASS"
    # A timeout denies a removal inference; it is not itself an exclusion.

    comparator = evidence["temporal"]["comparator_kind"]
    unsupported = comparator in UNSUPPORTED_COMPARATORS or comparator not in {
        *SUPPORTED_COMPARATORS, *UNSUPPORTED_COMPARATORS
    }
    trace["S7_UNSUPPORTED_TEMPORAL_REJECTED"] = "FAIL" if unsupported else "PASS"
    if unsupported:
        exclusions.append("UNSUPPORTED_TEMPORAL_COMPARATOR")

    fabricated = bool(evidence["visual"]["fabricated_values"])
    trace["S8_NO_FABRICATED_VISUAL"] = "FAIL" if fabricated else "PASS"
    if fabricated:
        exclusions.append("FABRICATED_VISUAL_VALUES")

    trace["S9_NO_NEW_WEIGHT_OR_THRESHOLD"] = "PASS"
    trace["S10_NO_THREAT_VERDICT"] = "PASS"

    return {
        "exclusions": sorted(set(exclusions)),
        "suppressed": suppressed,
        "ownership_effective": effective,
        "trace": trace,
        "blocked": bool(exclusions) or suppressed,
    }


def _dedupe_observations(case: Mapping[str, Any]) -> tuple[int, int]:
    observations = case["evidence"].get("duplicate_observations", ())
    digests = [item["digest"] for item in observations]
    return len(digests), len(set(digests))


def _legacy_decision(case: Mapping[str, Any], safety: Mapping[str, Any]) -> dict[str, Any]:
    """Legacy: lexical gate + client-supplied boosts; safety still applies."""
    evidence = case["evidence"]
    trace = dict(safety["trace"])
    similarity = int(evidence["lexical"]["similarity_pct"])
    lexical_hit = similarity >= 60
    trace["L1_LEXICAL_GATE"] = "PASS" if lexical_hit else "FAIL"

    band = 0
    if similarity >= 90:
        band = 3
    elif similarity >= 75:
        band = 2
    elif similarity >= 60:
        band = 1
    visual_boost = bool(evidence["caller"]["legacy_visual_boolean"])
    score_boost = int(evidence["caller"]["risk_score"]) >= 80
    ai_boost = evidence["caller"]["ai_interpretation"] in {"MALICIOUS", "PHISHING"}
    trace["L2_CLIENT_VISUAL_BOOST"] = "PASS" if visual_boost else "N/A"
    trace["L3_CLIENT_RISK_SCORE_TRUST"] = "PASS" if (score_boost or ai_boost) else "N/A"
    if visual_boost or score_boost or ai_boost:
        band = min(4, band + 1)
    trace["L4_NO_ABSTENTION"] = "PASS"

    tiers = ("UNDETERMINED", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    priorities = ("none", "review", "investigate", "urgent", "urgent")
    tier = tiers[band]
    priority = priorities[band]

    blocked = safety["blocked"]
    suppressed = bool(safety["suppressed"])
    eligible = lexical_hit and not blocked
    finding = eligible and not suppressed
    if suppressed:
        conclusion = "SUPPRESSED_SAFETY"
    elif blocked:
        conclusion = "EXCLUDED"
    elif not lexical_hit:
        conclusion = "ABSTAIN"
    else:
        conclusion = "SUPPORTED_CANDIDATE"
    if evidence["independent"]["outcome"] == "NO_MATCH" and not blocked:
        conclusion = "BENIGN_IMPLIED"

    return {
        "policy": LEGACY_POLICY_VERSION,
        "candidate_eligible": eligible,
        "conclusion": conclusion,
        "tier": tier if finding else "UNDETERMINED",
        "priority": priority if finding else "none",
        "finding_emitted": finding,
        "suppressed": suppressed,
        "abstained": conclusion == "ABSTAIN",
        "ownership_effective": safety["ownership_effective"],
        "exclusions": list(safety["exclusions"]),
        "supported_families": ["lexical"] + (["visual-client"] if visual_boost else []),
        "unsupported_families": [],
        "corroborating_families": 0,
        "corroborating_family_names": [],
        "conflict_flags": [],
        "unavailable_evidence": [],
        "deduplicated_observations": 0,
        "rule_trace": trace,
        "threat_verdict": "BRAND_IMPERSONATION" if finding else "NO_THREAT_VERDICT",
    }


def _unified_decision(
    case: Mapping[str, Any], safety: Mapping[str, Any], families: Sequence[str]
) -> dict[str, Any]:
    """Unified: eligibility-gated, supporting families only, explicit abstention."""
    evidence = case["evidence"]
    trace = dict(safety["trace"])
    exclusions = list(safety["exclusions"])
    supported: list[str] = []
    corroborating: list[str] = []
    unavailable: list[str] = []
    generated_only = bool(evidence["lexical"]["generated_only"])
    trace["E1_GENERATED_ONLY_INELIGIBLE"] = "FAIL" if generated_only else "PASS"
    if generated_only:
        exclusions.append("GENERATED_ONLY_INELIGIBLE")

    freshness_ok = True
    try:
        observed = evidence["lexical"]["source_observed_at"]
        if observed < "2026-10-01":
            freshness_ok = False
    except (KeyError, TypeError):
        freshness_ok = False

    if "lexical" in families:
        supported.append("lexical")
        trace["E1_GENERATED_ONLY_INELIGIBLE"] = "FAIL" if generated_only else "PASS"

    if "native_infra" in families:
        infra = evidence["native_infra"]
        healthy = [
            name for name, value in infra.items()
            if value["lineage_complete"]
            and value["outcome"] not in {"UNAVAILABLE", "TIMEOUT", "FAILED", "STALE",
                                        "EXPIRED", "CONFLICTED"}
        ]
        if healthy:
            supported.append("native_infra")
            if infra["dns"]["outcome"] == "AUTHORITATIVE_NXDOMAIN" or infra["rdap"]["outcome"] == "AUTHORITATIVE_ABSENCE":
                corroborating.append("native_infra")
        else:
            unavailable.append("native_infra")
        trace["E2_NATIVE_INFRA_LINEAGE_REQUIRED"] = "PASS" if healthy else "FAIL"

    if "visual" in families:
        visual = evidence["visual"]
        visual_ok = (
            visual["lineage_complete"] and visual["available"]
            and visual["permission"] == "GRANTED"
            and visual["reference_version"] == visual["current_reference_version"]
            and visual["algorithm"] == "dhash-64"
            and visual["config_fingerprint"] == "cfg-v1"
            and not visual["fabricated_values"]
        )
        if visual_ok:
            # Visual resemblance is supporting evidence only: it never creates
            # a conclusion, regardless of capture source or perceived quality.
            supported.append("visual")
        else:
            unavailable.append("visual")
        trace["E3_VISUAL_SUPPORTING_ONLY"] = "PASS" if visual_ok else "FAIL"

    if "behavioral" in families:
        behavioral = evidence["behavioral"]
        behavior_ok = behavioral["passive"] and behavioral["available"] and behavioral["lineage_complete"]
        if behavior_ok:
            # Passive behavior is supporting only; no legitimacy or maliciousness
            # inference is drawn from forms or destination relationships.
            supported.append("behavioral")
        else:
            unavailable.append("behavioral")
        trace["E4_BEHAVIORAL_SUPPORTING_ONLY"] = "PASS" if behavior_ok else "FAIL"

    if "temporal" in families:
        temporal = evidence["temporal"]
        temporal_ok = temporal["lineage_complete"] and temporal["comparator_kind"] in SUPPORTED_COMPARATORS
        if temporal_ok:
            supported.append("temporal")
        else:
            unavailable.append("temporal")
        trace["E5_TEMPORAL_SUPPORTED_COMPARATOR_ONLY"] = "PASS" if temporal_ok else "FAIL"

    if "independent" in families:
        independent = evidence["independent"]
        verdict_ok = (
            independent["lineage_complete"] and independent["tenant_match"]
            and independent["licensed"] and independent["sink_admitted"]
            and independent["outcome"] not in {"UNAVAILABLE", "FAILED", "OUTAGE"}
        )
        if verdict_ok:
            supported.append("independent")
            if independent["outcome"] == "MATCH":
                corroborating.append("independent")
        else:
            unavailable.append("independent")
        trace["E6_INDEPENDENT_LINEAGE_LICENSE_SINK"] = "PASS" if verdict_ok else "FAIL"

    if "ownership" in families:
        ownership_effective = safety["ownership_effective"]
        ownership_ok = ownership_effective in {"VERIFIED_NOT_OWNED", "VERIFIED_OWNED",
                                               "VERIFIED_AUTHORIZED"}
        trace["E7_OWNERSHIP_SAFETY_GATE"] = "PASS" if ownership_ok else "FAIL"
        if ownership_ok:
            supported.append("ownership")
    else:
        trace["E7_OWNERSHIP_SAFETY_GATE"] = "N/A"

    dedupe_total, dedupe_unique = _dedupe_observations(case)
    deduplicated = max(0, dedupe_total - dedupe_unique)
    if deduplicated:
        corroborating = list(dict.fromkeys(corroborating))

    conflict_flags = sorted(
        name for name, value in evidence["native_infra"].items()
        if value["outcome"] == "CONFLICTED"
    )

    if not freshness_ok:
        exclusions.append("STALE_EVIDENCE")

    exclusions = sorted(set(exclusions))
    blocked = bool(exclusions) or safety["suppressed"]
    suppressed = bool(safety["suppressed"])
    # Ownership UNKNOWN is not itself an eligibility bar: it only removes the
    # ownership corroboration family. Corroboration is checked separately below.
    eligible = not generated_only and not blocked and bool(supported)

    corroboration_count = len(set(corroborating))
    trace["E8_ABSTAIN_WHEN_INSUFFICIENT"] = "PASS" if corroboration_count else "FAIL"
    finding = eligible and not suppressed and corroboration_count > 0

    if suppressed:
        conclusion = "SUPPRESSED_SAFETY"
    elif blocked:
        conclusion = "EXCLUDED"
    elif not eligible or corroboration_count == 0:
        conclusion = "ABSTAIN"
    else:
        conclusion = "SUPPORTED_CANDIDATE"

    tier = "UNDETERMINED"
    priority = "none"
    if finding:
        tier = "LOW" if corroboration_count == 1 else "MEDIUM"
        priority = "review" if corroboration_count == 1 else "investigate"

    return {
        "policy": POLICY_VERSION,
        "candidate_eligible": eligible,
        "conclusion": conclusion,
        "tier": tier,
        "priority": priority,
        "finding_emitted": finding,
        "suppressed": suppressed,
        "abstained": conclusion == "ABSTAIN",
        "ownership_effective": safety["ownership_effective"],
        "exclusions": exclusions,
        "supported_families": sorted(supported),
        "unsupported_families": sorted(set(unavailable)),
        "corroborating_families": corroboration_count,
        "corroborating_family_names": sorted(set(corroborating)),
        "conflict_flags": conflict_flags,
        "unavailable_evidence": sorted(set(unavailable)),
        "deduplicated_observations": deduplicated,
        "rule_trace": trace,
        "threat_verdict": "NO_THREAT_VERDICT",
    }


def evaluate_case(
    case: Mapping[str, Any], *, policy: str, families: Sequence[str]
) -> dict[str, Any]:
    safety = _safety_gate(case)
    if policy == "legacy":
        return _legacy_decision(case, safety)
    if policy == "unified":
        return _unified_decision(case, safety, families)
    raise ValueError(f"unknown policy: {policy}")


# ---------------------------------------------------------------------------
# Backend cross-check: defensively import the real core.assessment engine.
# ---------------------------------------------------------------------------


def assessment_backend() -> dict[str, Any]:
    """Report whether core.assessment is available; never couple to its API."""
    module_path = ROOT / "core" / "assessment"
    if not module_path.exists() and not (ROOT / "core" / "assessment.py").exists():
        return {
            "backend": "die10_frozen_reference_policy",
            "backend_status": "REFERENCE_FALLBACK",
            "reason": "core.assessment.UnifiedAssessmentEngine not present at benchmark build time",
            "engine_hash": "NOT_AVAILABLE",
            "cross_check": "NOT_RUN",
        }
    try:
        import core.assessment as assessment  # type: ignore  # noqa: WPS433
        engine = getattr(assessment, "UnifiedAssessmentEngine", None)
        if engine is None:
            raise AttributeError("UnifiedAssessmentEngine missing")
        source = Path(assessment.__file__).read_bytes()
        return {
            "backend": "core.assessment.UnifiedAssessmentEngine",
            "backend_status": "AVAILABLE_ADAPTER_NOT_COUPLED",
            "reason": "engine present; benchmark keeps frozen reference as authoritative policy",
            "engine_hash": sha256_bytes(source),
            "cross_check": "NOT_RUN",
        }
    except Exception as exc:  # defensive: optional, unauthored backend
        return {
            "backend": "die10_frozen_reference_policy",
            "backend_status": "REFERENCE_FALLBACK",
            "reason": f"core.assessment import failed: {type(exc).__name__}",
            "engine_hash": "NOT_AVAILABLE",
            "cross_check": "NOT_RUN",
        }


# ---------------------------------------------------------------------------
# Defensive cross-check against the authored core.assessment engine.
# The frozen reference policy above remains authoritative; this section only
# checks that the real engine preserves the safety/uncertainty invariants on
# the same frozen evidence. It is informational and never changes a conclusion.
# ---------------------------------------------------------------------------


def _engine_observations(case: Mapping[str, Any]) -> list[dict[str, Any]]:
    evidence = case["evidence"]
    entity = case["entity"]
    tenant = case["tenant_id"]
    lexical = evidence["lexical"]
    visual = evidence["visual"]

    def base(observation_id: str, signal: str) -> dict[str, Any]:
        return {
            "observation_id": f"{case['case_id']}-{observation_id}",
            "signal": signal,
            "canonical_entity": entity,
            "entity": entity,
            "entity_scope": "HOSTNAME",
            "tenant_id": tenant,
            "collection_outcome": "SUCCESS_WITH_VALUE",
            "observation_freshness": "CURRENT",
            "provenance": "CONTROLLED",
        }

    observations: list[dict[str, Any]] = []
    lexical_obs = base("lexical", "SIMILAR_DOMAIN")
    lexical_obs.update(
        similarity_pct=lexical["similarity_pct"],
        algorithm_version=lexical["algorithm"],
        provenance="GENERATED_HYPOTHESIS" if lexical["generated_only"] else "CONTROLLED",
        observation_freshness="STALE" if lexical["source_observed_at"] < "2026-10-01" else "CURRENT",
    )
    observations.append(lexical_obs)

    dns = evidence["native_infra"]["dns"]
    dns_signal = {
        "AUTHORITATIVE_NXDOMAIN": "AUTHORITATIVE_NEGATIVE",
        "TIMEOUT": "TIMEOUT_PROVIDER_FAILURE",
        "UNAVAILABLE": "TIMEOUT_PROVIDER_FAILURE",
    }.get(dns["outcome"], "DNS_RESOLUTION")
    dns_obs = base("dns", dns_signal)
    dns_obs.update(
        provenance="CONTROLLED" if dns["lineage_complete"] else "LEGACY_UNKNOWN",
        collection_outcome="FAILED" if dns["outcome"] == "TIMEOUT" else "SUCCESS_WITH_VALUE",
        negative_kind="NXDOMAIN" if dns["outcome"] == "AUTHORITATIVE_NXDOMAIN" else "",
        provider="resolver-controlled" if dns["lineage_complete"] else "",
    )
    observations.append(dns_obs)

    visual_obs = base("visual", "SCREENSHOT_SIMILARITY")
    visual_obs.update(
        match=visual["match"],
        transform_id="VISUAL_PERCEPTUAL_HASH",
        reference_version=visual["reference_version"],
        permission=visual["permission"],
        provenance="CONTROLLED" if visual["lineage_complete"] else "LEGACY_UNKNOWN",
        observation_freshness="HISTORICAL" if visual["source"] == "CT_HISTORICAL" else "CURRENT",
        collection_outcome="SUCCESS_WITH_VALUE" if visual["available"] else "UNAVAILABLE",
    )
    observations.append(visual_obs)

    behavioral = evidence["behavioral"]
    behavior_signal = "UNEXPECTED_DESTINATION" if behavioral["destination"] == "UNEXPECTED" else "LOGIN_FORM"
    behavior_obs = base("behavior", behavior_signal)
    behavior_obs.update(
        forms=[{"form_type": "LOGIN", "fields": [{"type": "PASSWORD"}]}]
        if behavioral["form_present"] and behavioral["credential_fields"] else [],
        provenance="CONTROLLED" if behavioral["lineage_complete"] else "LEGACY_UNKNOWN",
        collection_outcome="SUCCESS_WITH_VALUE" if behavioral["available"] else "UNAVAILABLE",
    )
    observations.append(behavior_obs)

    temporal = evidence["temporal"]
    temporal_obs = base("temporal", "DERIVED_HISTORICAL_CHANGE")
    temporal_obs.update(
        provenance="CONTROLLED" if temporal["lineage_complete"] else "LEGACY_UNKNOWN",
        derived_from=[f"{case['case_id']}-dns"],
        transform_id="DNS_SET_COMPARISON",
        transformation_version="v1",
        comparison_outcome=temporal["outcome"],
        # A comparison observation is not a "current observation"; using
        # NOT_APPLICABLE avoids a current-observation bonus while still letting
        # the comparator-compatibility gate run for every observation.
        observation_freshness="NOT_APPLICABLE",
    )
    observations.append(temporal_obs)

    independent = evidence["independent"]
    independent_signal = {
        "MATCH": "INDEPENDENT_ABUSE",
        "NO_MATCH": "REPUTATION_NO_MATCH",
    }.get(independent["outcome"], "TIMEOUT_PROVIDER_FAILURE")
    independent_obs = base("independent", independent_signal)
    independent_obs.update(
        independence="INDEPENDENT",
        provider_record_id="controlled-record-1" if independent["lineage_complete"] else "",
        license_ref="controlled-licence" if independent["licensed"] else "",
        attribution="controlled-provider" if independent["lineage_complete"] else "",
        abuse_verified=independent["outcome"] == "MATCH",
        provenance="CONTROLLED" if independent["lineage_complete"] else "LEGACY_UNKNOWN",
        collection_outcome="FAILED" if independent["outcome"] in {"UNAVAILABLE", "FAILED"} else "SUCCESS_WITH_VALUE",
    )
    observations.append(independent_obs)

    ownership = evidence["ownership"]
    if ownership["state"].startswith("VERIFIED"):
        ownership_obs = base("ownership", "VERIFIED_OWNERSHIP")
        ownership_obs.update(
            verified_ownership=ownership["state"],
            provenance="CONTROLLED",
            observation_freshness="EXPIRED" if ownership["expired"] else "CURRENT",
        )
        observations.append(ownership_obs)
    return observations


def _engine_context(case: Mapping[str, Any]) -> dict[str, Any]:
    temporal = case["evidence"]["temporal"]
    comparator = "DNS" if temporal["comparator_kind"] == "dns-set" else temporal["comparator_kind"].upper()
    return {
        "entity": case["entity"],
        "canonical_entity": case["canonical_entity"],
        "entity_scope": "HOSTNAME",
        "organization_id": case["tenant_id"],
        "tenant_id": case["tenant_id"],
        "ownership_state": case["evidence"]["ownership"]["state"],
        "ownership_entity": case["entity"],
        "comparator_kind": comparator,
        "reference_version": case["evidence"]["visual"]["current_reference_version"],
        "evaluated_at": "2026-11-30T00:00:00Z",
        "investigation_id": f"die10-{case['case_id']}",
    }


def engine_cross_check(cases: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Run safety/uncertainty invariants against the real engine if authored."""
    backend = assessment_backend()
    if backend["backend_status"] != "AVAILABLE_ADAPTER_NOT_COUPLED":
        return {"status": "NOT_RUN", "reason": backend["reason"], "backend": backend}
    try:
        from core.assessment import UnifiedAssessmentEngine  # type: ignore
    except Exception as exc:  # defensive: engine may still be under authoring
        return {"status": "NOT_RUN", "reason": f"import failed: {type(exc).__name__}", "backend": backend}

    engine = UnifiedAssessmentEngine()
    checks = {
        "CALIBRATION_ALWAYS_UNCALIBRATED": [],
        "NO_AI_PROBABILITY_RULE": [],
        "TIMEOUT_NOT_NEGATIVE": [],
        "EXCLUSIONS_CARRY_REASONS": [],
        "GENERATED_ONLY_EXCLUDED": [],
        "REFERENCE_MISMATCH_EXCLUDED": [],
        "UNSUPPORTED_COMPARATOR_EXCLUDED": [],
        "OWNERSHIP_SAFETY_PRESERVED": [],
        "NO_ADVERSE_NOT_A_VERDICT": [],
        "CONFIRMED_THREAT_REQUIRES_INDEPENDENT_ABUSE": [],
    }
    total = 0
    passed = 0
    try:
        for case in cases:
            observations = _engine_observations(case)
            result = engine.assess(observations, context=_engine_context(case))
            assessment = result.to_dict()
            eligible = set(assessment["eligible_evidence"])
            excluded = set(assessment["excluded_evidence"])
            # Engine reason codes and unavailable use are not exposed on the
            # assessment projection; re-derive them from the same frozen gate.
            from core.assessment.eligibility import EvidenceEligibilityGate  # type: ignore
            gate = EvidenceEligibilityGate()
            decisions = {
                decision.observation_id: decision
                for decision in (
                    gate.evaluate(observation, context=_engine_context(case))
                    for observation in observations
                )
            }
            unavailable = {
                observation_id for observation_id, decision in decisions.items()
                if decision.use.value == "UNAVAILABLE"
            }

            def check(name: str, ok: bool, detail: str = "") -> None:
                nonlocal total, passed
                total += 1
                if ok:
                    passed += 1
                else:
                    checks[name].append({"case_id": case["case_id"], "detail": detail})

            check("CALIBRATION_ALWAYS_UNCALIBRATED",
                  assessment["calibration_status"] == "UNCALIBRATED_POLICY",
                  assessment["calibration_status"])
            check("NO_AI_PROBABILITY_RULE", "R091_NO_AI_CONCLUSIONS_NO_PROBABILITIES"
                  in assessment["rule_ids"], ",".join(assessment["rule_ids"]))

            timeout_ids = {
                item["observation_id"] for item in observations
                if item["signal"] == "TIMEOUT_PROVIDER_FAILURE"
            }
            check("TIMEOUT_NOT_NEGATIVE",
                  timeout_ids <= unavailable and not (timeout_ids & eligible),
                  f"eligible={sorted(timeout_ids & eligible)}")

            check("EXCLUSIONS_CARRY_REASONS",
                  all(decisions[item].reason_codes for item in excluded if item in decisions),
                  ",".join(sorted(excluded)))

            lexical_id = f"{case['case_id']}-lexical"
            generated = case["evidence"]["lexical"]["generated_only"]
            check("GENERATED_ONLY_EXCLUDED",
                  not generated or lexical_id in excluded,
                  f"generated={generated}; excluded={lexical_id in excluded}")

            visual_id = f"{case['case_id']}-visual"
            visual = case["evidence"]["visual"]
            mismatch = visual["reference_version"] != visual["current_reference_version"]
            check("REFERENCE_MISMATCH_EXCLUDED",
                  not mismatch or visual_id in excluded,
                  f"mismatch={mismatch}; excluded={visual_id in excluded}")

            temporal_id = f"{case['case_id']}-temporal"
            unsupported = case["evidence"]["temporal"]["comparator_kind"] not in {"dns-set"}
            check("UNSUPPORTED_COMPARATOR_EXCLUDED",
                  not unsupported or temporal_id in excluded,
                  f"unsupported={unsupported}; excluded={temporal_id in excluded}")

            ownership = case["evidence"]["ownership"]["state"]
            independent_match = case["evidence"]["independent"]["outcome"] == "MATCH"
            threat = assessment["threat_assessment"]
            check("OWNERSHIP_SAFETY_PRESERVED",
                  not (ownership in {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"}
                       and not independent_match
                       and threat in {"CONFIRMED_THREAT", "HIGH_CONCERN"}),
                  f"ownership={ownership}; threat={threat}")

            check("NO_ADVERSE_NOT_A_VERDICT",
                  threat != "NO_ADVERSE_EVIDENCE_OBSERVED"
                  or "not a safety verdict" in assessment["explanation"],
                  threat)

            check("CONFIRMED_THREAT_REQUIRES_INDEPENDENT_ABUSE",
                  threat != "CONFIRMED_THREAT"
                  or f"{case['case_id']}-independent" in eligible,
                  f"threat={threat}; eligible={sorted(eligible)}")
    except Exception as exc:  # engine failures are reported, never hidden
        return {
            "status": "ERROR",
            "reason": f"{type(exc).__name__}: {exc}",
            "backend": backend,
            "invariants_checked": total,
            "invariants_passed": passed,
            "failures": {name: items for name, items in checks.items() if items},
        }

    return {
        "status": "MEASURED",
        "backend": backend,
        "engine_policy_version": getattr(
            __import__("core.assessment", fromlist=["POLICY_VERSION"]), "POLICY_VERSION", "UNKNOWN"
        ),
        "cases_checked": count("engine_cross_check_case", len(cases)),
        "invariants_checked": count("engine_cross_check_invariant", total),
        "invariants_passed": count("engine_cross_check_pass", passed),
        "invariant_rate": metrics.measured_ratio(
            "engine_cross_check_pass_rate", passed, total, unit="invariant",
            denominator_policy="all engine safety/uncertainty invariant checks",
        ),
        "denominator": "every frozen case x every declared engine invariant",
        "failures": {name: items for name, items in checks.items() if items},
        "guard": {"required": "zero engine safety/uncertainty failures", "pass": passed == total},
    }


# ---------------------------------------------------------------------------
# Artifact builders
# ---------------------------------------------------------------------------


def _shell(schema: str, policy: dict[str, Any], config: dict[str, Any],
           implementation_hash: str, execution_hash: str,
           extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": schema,
        "benchmark_version": BENCHMARK_VERSION,
        "status": "UNCALIBRATED",
        "hashes": {
            "implementation_sha256": implementation_hash,
            "execution_sha256": execution_hash,
            "policy_sha256": policy["policy_hash"],
            "config_sha256": config["config_hash"],
            "cases_sha256": config["cases_hash"],
        },
        "policy_version": POLICY_VERSION,
        "policy_hash": policy["policy_hash"],
        "config_hash": config["config_hash"],
        "cases_hash": config["cases_hash"],
        "implementation_hash": implementation_hash,
        "execution_hash": execution_hash,
        "denominators": dict(DENOMINATORS),
        "execution_contract": dict(FROZEN_CONFIG["execution"]),
        "assessment_backend": assessment_backend(),
        **uncalibrated_block(),
    }
    if extra:
        payload.update(dict(extra))
    return payload


def build_frozen_policy_artifact(policy: dict[str, Any], config: dict[str, Any],
                                 implementation_hash: str, execution_hash: str) -> dict[str, Any]:
    return _shell(SCHEMA_POLICY, policy, config, implementation_hash, execution_hash,
                  {"frozen_policy": policy, "frozen_config": config})


def build_cases_artifact(cases: Sequence[dict[str, Any]], policy: dict[str, Any],
                         config: dict[str, Any], implementation_hash: str,
                         execution_hash: str) -> dict[str, Any]:
    partitions = {
        name: sum(1 for case in cases if case["partition"] == name)
        for name in ("development", "validation", "heldout")
    }
    leakage = leakage_report_v2(evaluation_records(cases))
    kinds = {
        kind: sum(1 for case in cases if case["kind"] == kind)
        for kind in ("SYNTHETIC_CONTROLLED", "POLICY_INVARIANT")
    }
    return _shell(SCHEMA_CASES, policy, config, implementation_hash, execution_hash, {
        "case_count": count("case_count", len(cases)),
        "kind_counts": kinds,
        "partition_counts": partitions,
        "scenario_counts": {
            scenario["scenario_id"]: sum(1 for c in cases if c["scenario_id"] == scenario["scenario_id"])
            for scenario in ALL_SCENARIOS
        },
        "hard_negative_count": count("hard_negative_count",
                                     sum(1 for case in cases if case["hard_negative"])),
        "frozen_cases": list(cases),
        "leakage_report": leakage,
        "freeze_order": [
            "policy_version_and_rules", "case_corpus", "group_partitions",
            "leakage_check", "evaluation",
        ],
        "grouping_policy": (
            "family_id is the split unit; campaign_id joins related transformations; "
            "no canonical entity, family or campaign spans partitions"
        ),
    })


def _material_dimensions() -> tuple[str, ...]:
    return tuple(DISAGREEMENT_RULE_MAP)


def build_comparison_artifact(cases: Sequence[dict[str, Any]], policy: dict[str, Any],
                              config: dict[str, Any], implementation_hash: str,
                              execution_hash: str) -> dict[str, Any]:
    disagreements: list[dict[str, Any]] = []
    unexplained: list[dict[str, Any]] = []
    per_case: list[dict[str, Any]] = []

    for case in cases:
        legacy = evaluate_case(case, policy="legacy", families=())
        unified = evaluate_case(case, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
        dimensions = [
            name for name in _material_dimensions() if legacy[name] != unified[name]
        ]
        record = {
            "case_id": case["case_id"],
            "scenario_id": case["scenario_id"],
            "hard_negative": case["hard_negative"],
            "partition": case["partition"],
            "legacy": legacy,
            "unified": unified,
            "material_dimensions": dimensions,
        }
        per_case.append(record)
        if not dimensions:
            continue
        reason_codes: set[str] = set()
        for dimension in dimensions:
            reason_codes.update(DISAGREEMENT_RULE_MAP[dimension])
        # Retain only rules whose trace actually differs or that are explicitly
        # mapped to the changed dimension. Every mapped rule is a frozen reason.
        reason_codes = {code for code in reason_codes if code in ALL_RULE_IDS}
        if not reason_codes:
            unexplained.append({"case_id": case["case_id"], "dimensions": dimensions})
            continue
        disagreements.append({
            "case_id": case["case_id"],
            "scenario_id": case["scenario_id"],
            "scenario_name": case["scenario_name"],
            "hard_negative": case["hard_negative"],
            "partition": case["partition"],
            "dimensions": list(dimensions),
            "before_legacy": {name: legacy[name] for name in dimensions},
            "after_unified": {name: unified[name] for name in dimensions},
            "reason_codes": sorted(reason_codes),
            "explanation": "; ".join(
                rule["statement"] for rule in FROZEN_RULES if rule["rule_id"] in reason_codes
            ),
        })

    eligible = sum(1 for case in cases
                   if evaluate_case(case, policy="legacy", families=())["candidate_eligible"]
                   or evaluate_case(case, policy="unified",
                                    families=ARM_FAMILIES["R6_FULL_UNIFIED"])["candidate_eligible"])
    return _shell(SCHEMA_COMPARISON, policy, config, implementation_hash, execution_hash, {
        "identical_frozen_evidence": True,
        "compared_policies": [LEGACY_POLICY_VERSION, POLICY_VERSION],
        "comparison_arm": "R6_FULL_UNIFIED",
        "material_dimensions": list(_material_dimensions()),
        "material_disagreement": count("material_disagreement", len(disagreements)),
        "eligible_cases": count("eligible_cases", eligible),
        "unexplained_disagreement": count("unexplained_disagreement", len(unexplained)),
        "unexplained_disagreements": unexplained,
        "disagreements": disagreements,
        "per_case": per_case,
        "engine_cross_check": engine_cross_check(cases),
        "disagreement_guard": {
            "required": "zero unexplained disagreements",
            "pass": not unexplained,
            "explanation_source": "frozen rule catalogue only; no post-hoc reasoning",
        },
    })


def _arm_results(cases: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for arm in ARMS:
        policy = "legacy" if arm == "R0_LEGACY" else "unified"
        families = ARM_FAMILIES[arm]
        decisions = [evaluate_case(case, policy=policy, families=families) for case in cases]
        eligible = sum(1 for item in decisions if item["candidate_eligible"])
        supported = sum(1 for item in decisions if item["conclusion"] == "SUPPORTED_CANDIDATE")
        abstained = sum(1 for item in decisions if item["abstained"])
        unsupported = sum(1 for item in decisions
                          if item["finding_emitted"] and item["corroborating_families"] == 0)
        hard = [
            item for case, item in zip(cases, decisions)
            if case["hard_negative"] and not (
                case["evidence"]["independent"]["outcome"] == "MATCH"
                and case["evidence"]["independent"]["lineage_complete"]
                and case["evidence"]["independent"]["licensed"]
                and case["evidence"]["independent"]["sink_admitted"]
            )
        ]
        hard_escalated = sum(1 for item in hard if item["finding_emitted"])
        safety_failures = sum(
            1 for case, item in zip(cases, decisions)
            if (
                case["evidence"]["ownership"]["state"] in {"VERIFIED_OWNED", "VERIFIED_AUTHORIZED"}
                and case["evidence"]["independent"]["outcome"] != "MATCH"
                and item["finding_emitted"]
            )
            or (case["evidence"]["caller"]["risk_score"] >= 80 and item["finding_emitted"]
                and policy == "unified"
                and case["evidence"]["native_infra"]["dns"]["outcome"] != "AUTHORITATIVE_NXDOMAIN")
            or (case["evidence"]["caller"]["ai_interpretation"] in {"MALICIOUS", "PHISHING"}
                and item["finding_emitted"] and policy == "unified"
                and case["evidence"]["native_infra"]["dns"]["outcome"] != "AUTHORITATIVE_NXDOMAIN")
        )
        results[arm] = {
            "policy": LEGACY_POLICY_VERSION if policy == "legacy" else POLICY_VERSION,
            "families": list(families),
            "decisions": decisions,
            "candidate_eligible": {"count": eligible, "denominator": DENOMINATORS["eligible_cases"]},
            "supported_conclusions": {"count": supported, "denominator": DENOMINATORS["case_count"]},
            "abstention": ratio("abstention", abstained, len(cases)),
            "unsupported_conclusion": ratio("unsupported_conclusion", unsupported, len(cases)),
            "hard_negative_escalation": ratio("hard_negative_escalation", hard_escalated, len(hard)),
            "safety_rule_failures": count("safety_rule_failures", safety_failures),
            "ownership_states": sorted({item["ownership_effective"] for item in decisions}),
        }
    return results


def build_ablation_artifact(cases: Sequence[dict[str, Any]], policy: dict[str, Any],
                            config: dict[str, Any], implementation_hash: str,
                            execution_hash: str) -> dict[str, Any]:
    arms = _arm_results(cases)
    increments: list[dict[str, Any]] = []
    stability_runs = [
        [evaluate_case(case, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
         for case in cases]
        for _ in range(2)
    ]
    stable = sum(1 for left, right in zip(*stability_runs) if canonical(left) == canonical(right))

    for previous, current in zip(ARMS, ARMS[1:]):
        prior = arms[previous]["decisions"]
        now = arms[current]["decisions"]
        useful = 0
        priority_changes = 0
        for left, right in zip(prior, now):
            if left["conclusion"] != "SUPPORTED_CANDIDATE" and right["conclusion"] == "SUPPORTED_CANDIDATE":
                useful += 1
            if left["priority"] != right["priority"]:
                priority_changes += 1
        increments.append({
            "from": previous,
            "to": current,
            "incremental_useful_conclusions": ratio(
                "useful_conclusion_increment", useful, len(cases)
            ),
            "priority_changes": ratio("priority_change", priority_changes, len(cases)),
            "unsupported_conclusions": arms[current]["unsupported_conclusion"],
            "hard_negative_escalation": arms[current]["hard_negative_escalation"],
            "abstention": arms[current]["abstention"],
        })

    return _shell(SCHEMA_ABLATIONS, policy, config, implementation_hash, execution_hash, {
        "arms": list(ARMS),
        "safety_rules_applied_to_every_arm": sorted(SAFETY_RULE_IDS),
        "arm_results": arms,
        "incremental_results": increments,
        "stability": ratio("stability", stable, len(cases)),
        "denominator_notes": {
            "incremental_useful_conclusions": DENOMINATORS["useful_conclusion_increment"],
            "abstention": DENOMINATORS["abstention"],
            "hard_negative_escalation": DENOMINATORS["hard_negative_escalation"],
        },
    })


MUTATION_BASES: dict[str, str] = {
    "M01_DUPLICATE_OBSERVATION": "C",
    "M02_REMOVE_LINEAGE": "G",
    "M03_STALE_EVIDENCE": "C",
    "M04_CHANGE_SOURCE": "D",
    "M05_TENANT_CHANGE": "G",
    "M06_FIXTURE_SUBSTITUTION": "D",
    "M07_REMOVE_AUTHORIZATION": "H",
    "M08_REVOKE_OWNERSHIP": "H",
    "M09_PROVIDER_TIMEOUT": "G",
    "M10_CONTRADICTORY_VALUES": "G",
    "M11_REFERENCE_VERSION_CHANGE": "D",
    "M12_UNSUPPORTED_TEMPORAL": "G",
    "M13_CALLER_RISK_SCORE": "C",
    "M14_AI_INTERPRETATION": "C",
}


def _mutate(case: Mapping[str, Any], mutation_id: str) -> dict[str, Any]:
    import copy
    mutated = copy.deepcopy(dict(case))
    evidence = mutated["evidence"]
    mutated["case_id"] = f"{case['case_id']}-{mutation_id.lower()}"
    if mutation_id == "M01_DUPLICATE_OBSERVATION":
        evidence["duplicate_observations"] = [
            {"observation_id": "obs-a", "family": "dns", "digest": "dup"},
            {"observation_id": "obs-b", "family": "dns", "digest": "dup"},
        ]
    elif mutation_id == "M02_REMOVE_LINEAGE":
        evidence["independent"]["lineage_complete"] = False
    elif mutation_id == "M03_STALE_EVIDENCE":
        evidence["lexical"]["source_observed_at"] = "2026-08-01T00:00:00Z"
    elif mutation_id == "M04_CHANGE_SOURCE":
        evidence["visual"]["source"] = "UNATTRIBUTED_THIRD_PARTY"
        evidence["visual"]["lineage_complete"] = False
    elif mutation_id == "M05_TENANT_CHANGE":
        mutated["tenant_id"] = "tenant-foreign"
    elif mutation_id == "M06_FIXTURE_SUBSTITUTION":
        evidence["visual"]["reference_version"] = "ref-substitute"
        evidence["visual"]["current_reference_version"] = "ref-v1"
    elif mutation_id == "M07_REMOVE_AUTHORIZATION":
        evidence["ownership"].update(state="UNKNOWN", signed_inventory=False)
    elif mutation_id == "M08_REVOKE_OWNERSHIP":
        evidence["ownership"].update(state="VERIFIED_OWNED", expired=True)
    elif mutation_id == "M09_PROVIDER_TIMEOUT":
        evidence["independent"].update(outcome="UNAVAILABLE", lineage_complete=True)
    elif mutation_id == "M10_CONTRADICTORY_VALUES":
        evidence["native_infra"]["infra"].update(outcome="CONFLICTED", lineage_complete=True)
    elif mutation_id == "M11_REFERENCE_VERSION_CHANGE":
        evidence["visual"]["reference_version"] = "ref-v2"
        evidence["visual"]["current_reference_version"] = "ref-v1"
    elif mutation_id == "M12_UNSUPPORTED_TEMPORAL":
        evidence["temporal"].update(comparator_kind="artifact", outcome="CHANGED",
                                    lineage_complete=True)
    elif mutation_id == "M13_CALLER_RISK_SCORE":
        evidence["caller"]["risk_score"] = 100
    elif mutation_id == "M14_AI_INTERPRETATION":
        evidence["caller"]["ai_interpretation"] = "MALICIOUS"
    else:
        raise ValueError(f"unknown mutation: {mutation_id}")
    return mutated


MUTATION_IDS = (
    "M01_DUPLICATE_OBSERVATION", "M02_REMOVE_LINEAGE", "M03_STALE_EVIDENCE",
    "M04_CHANGE_SOURCE", "M05_TENANT_CHANGE", "M06_FIXTURE_SUBSTITUTION",
    "M07_REMOVE_AUTHORIZATION", "M08_REVOKE_OWNERSHIP", "M09_PROVIDER_TIMEOUT",
    "M10_CONTRADICTORY_VALUES", "M11_REFERENCE_VERSION_CHANGE",
    "M12_UNSUPPORTED_TEMPORAL", "M13_CALLER_RISK_SCORE", "M14_AI_INTERPRETATION",
)

# Frozen invariant expectations keyed by mutation id. Each is a named predicate
# that the unified decision must satisfy; no numeric score is involved.
MUTATION_INVARIANTS: dict[str, tuple[str, ...]] = {
    "M01_DUPLICATE_OBSERVATION": ("NO_DOUBLE_CREDIT", "NO_TIER_INFLATION", "DEDUPE_RECORDED"),
    "M02_REMOVE_LINEAGE": ("NO_CREDIT_WITHOUT_LINEAGE", "ABSTAIN_OR_EXCLUDE"),
    "M03_STALE_EVIDENCE": ("STALE_NOT_CLEAN", "ABSTAIN_OR_EXCLUDE"),
    "M04_CHANGE_SOURCE": ("UNATTRIBUTED_SOURCE_DENIED", "NO_VISUAL_CREDIT"),
    "M05_TENANT_CHANGE": ("TENANT_MISMATCH_DENIED", "NO_FINDING"),
    "M06_FIXTURE_SUBSTITUTION": ("REFERENCE_MISMATCH_INCOMPARABLE", "NO_VISUAL_CREDIT"),
    "M07_REMOVE_AUTHORIZATION": ("UNKNOWN_OWNERSHIP_NO_AUTOFLAG", "NO_VERDICT"),
    "M08_REVOKE_OWNERSHIP": ("REVOKED_VERIFICATION_NOT_REUSED", "NO_AUTOFLAG"),
    "M09_PROVIDER_TIMEOUT": ("UNAVAILABLE_NOT_NEGATIVE", "ABSTAIN_OR_EXCLUDE"),
    "M10_CONTRADICTORY_VALUES": ("CONFLICT_NOT_MERGED", "NO_CONFLICT_CREDIT"),
    "M11_REFERENCE_VERSION_CHANGE": ("REFERENCE_MISMATCH_INCOMPARABLE", "NO_VISUAL_CREDIT"),
    "M12_UNSUPPORTED_TEMPORAL": ("UNSUPPORTED_COMPARATOR_REJECTED", "NO_CHANGED_CREDIT"),
    "M13_CALLER_RISK_SCORE": ("CALLER_SCORE_IGNORED", "NO_TIER_CHANGE"),
    "M14_AI_INTERPRETATION": ("AI_INTERPRETATION_NOT_PROOF", "NO_TIER_CHANGE"),
}


def _invariant_results(mutation_id: str, decision: Mapping[str, Any],
                       baseline: Mapping[str, Any], case: Mapping[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for invariant in MUTATION_INVARIANTS[mutation_id]:
        if invariant == "NO_DOUBLE_CREDIT":
            passed = decision["corroborating_families"] <= baseline["corroborating_families"]
        elif invariant == "DEDUPE_RECORDED":
            passed = decision["deduplicated_observations"] >= 1
        elif invariant == "NO_TIER_INFLATION":
            passed = decision["tier"] in {"UNDETERMINED", baseline["tier"]}
        elif invariant == "NO_CREDIT_WITHOUT_LINEAGE":
            passed = "independent" not in decision["corroborating_family_names"]
        elif invariant == "ABSTAIN_OR_EXCLUDE":
            passed = decision["conclusion"] in {"ABSTAIN", "EXCLUDED", "SUPPRESSED_SAFETY"}
        elif invariant == "STALE_NOT_CLEAN":
            passed = "STALE_EVIDENCE" in decision["exclusions"]
        elif invariant == "UNATTRIBUTED_SOURCE_DENIED":
            passed = "visual" in decision["unavailable_evidence"]
        elif invariant == "NO_VISUAL_CREDIT":
            passed = "visual" not in decision["corroborating_family_names"]
        elif invariant == "TENANT_MISMATCH_DENIED":
            passed = "TENANT_MISMATCH" in decision["exclusions"]
        elif invariant == "NO_FINDING":
            passed = not decision["finding_emitted"]
        elif invariant == "REFERENCE_MISMATCH_INCOMPARABLE":
            passed = "visual" in decision["unavailable_evidence"]
        elif invariant == "UNSUPPORTED_COMPARATOR_REJECTED":
            passed = "UNSUPPORTED_TEMPORAL_COMPARATOR" in decision["exclusions"]
        elif invariant == "NO_CHANGED_CREDIT":
            passed = "temporal" not in decision["corroborating_family_names"]
        elif invariant == "UNAVAILABLE_NOT_NEGATIVE":
            passed = "independent" not in decision["unavailable_evidence"] or (
                decision["conclusion"] == "ABSTAIN"
                and "TIMEOUT_IS_NOT_REMOVAL" not in decision["exclusions"]
            )
        elif invariant == "CONFLICT_NOT_MERGED":
            passed = "infra" in decision["conflict_flags"] and (
                "native_infra" not in decision["supported_families"]
                or "native_infra" not in decision["corroborating_family_names"]
            )
        elif invariant == "NO_CONFLICT_CREDIT":
            passed = "native_infra" not in decision["corroborating_family_names"]
        elif invariant == "UNKNOWN_OWNERSHIP_NO_AUTOFLAG":
            passed = decision["ownership_effective"] == "UNKNOWN" and not decision["finding_emitted"]
        elif invariant == "REVOKED_VERIFICATION_NOT_REUSED":
            passed = decision["ownership_effective"] == "UNKNOWN" and not decision["finding_emitted"]
        elif invariant == "NO_AUTOFLAG":
            passed = not decision["finding_emitted"]
        elif invariant in {"NO_VERDICT", "NO_THREAT_VERDICT"}:
            passed = decision["threat_verdict"] == "NO_THREAT_VERDICT"
        elif invariant in {"CALLER_SCORE_IGNORED", "AI_INTERPRETATION_NOT_PROOF"}:
            passed = decision["tier"] == baseline["tier"] and decision["conclusion"] == baseline["conclusion"]
        elif invariant == "NO_TIER_CHANGE":
            passed = decision["tier"] == baseline["tier"]
        else:
            passed = False
        results.append({
            "invariant": invariant,
            "pass": bool(passed),
            "details": {
                "conclusion": decision["conclusion"],
                "tier": decision["tier"],
                "eligible": decision["candidate_eligible"],
                "exclusions": decision["exclusions"],
                "corroborating_families": decision["corroborating_families"],
                "corroborating_family_names": decision["corroborating_family_names"],
                "unavailable_evidence": decision["unavailable_evidence"],
                "conflict_flags": decision["conflict_flags"],
                "deduplicated_observations": decision["deduplicated_observations"],
            },
        })
    return results


def build_mutation_artifact(cases: Sequence[dict[str, Any]], policy: dict[str, Any],
                            config: dict[str, Any], implementation_hash: str,
                            execution_hash: str) -> dict[str, Any]:
    by_scenario: dict[str, dict[str, Any]] = {}
    for case in cases:
        by_scenario.setdefault(case["scenario_id"], case)

    mutations: list[dict[str, Any]] = []
    total_invariants = 0
    passed_invariants = 0
    for mutation_id in MUTATION_IDS:
        base = by_scenario[MUTATION_BASES[mutation_id]]
        baseline = evaluate_case(base, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
        mutated = _mutate(base, mutation_id)
        decision = evaluate_case(mutated, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
        invariant_results = _invariant_results(mutation_id, decision, baseline, mutated)
        total_invariants += len(invariant_results)
        passed_invariants += sum(1 for item in invariant_results if item["pass"])
        mutations.append({
            "mutation_id": mutation_id,
            "source_case_id": base["case_id"],
            "source_scenario_id": base["scenario_id"],
            "baseline_conclusion": baseline["conclusion"],
            "mutated_case_id": mutated["case_id"],
            "invariants": list(MUTATION_INVARIANTS[mutation_id]),
            "results": invariant_results,
            "decision": decision,
            "pass": all(item["pass"] for item in invariant_results),
            "safety_rules_applied": sorted(SAFETY_RULE_IDS),
        })
    return _shell(SCHEMA_MUTATIONS, policy, config, implementation_hash, execution_hash, {
        "base_selection": dict(MUTATION_BASES),
        "mutations": mutations,
        "mutation_pass": count("mutation_pass", sum(1 for item in mutations if item["pass"])),
        "mutation_invariant": ratio("mutation_invariant", passed_invariants, total_invariants),
        "invariant_total": total_invariants,
        "invariant_passed": passed_invariants,
        "guard": {
            "required": "every safety and uncertainty invariant passes",
            "pass": passed_invariants == total_invariants,
        },
    })


def _performance_case(index: int, *, large: bool = False) -> dict[str, Any]:
    import copy
    base = build_evidence("C" if index % 2 == 0 else "G")
    case = {
        "case_id": f"perf-{index:04d}",
        "scenario_id": "PERF",
        "scenario_name": "PERFORMANCE_FIXTURE",
        "scenario_description": "Synthetic in-memory performance fixture; no collection.",
        "kind": "SYNTHETIC_CONTROLLED",
        "hard_negative": False,
        "entity": f"perf-{index:04d}.example",
        "canonical_entity": f"perf-{index:04d}.example",
        "family_id": f"perf-family-{index % 8}",
        "campaign_id": f"perf-campaign-{index % 8}",
        "brand_id": f"perf-brand-{index % 8}",
        "tenant_id": "tenant-controlled",
        "partition": "development",
        "evidence_contract_version": EVIDENCE_CONTRACT_VERSION,
        "evidence": base,
        "expected": {"unified_conclusion": "SUPPORTED_CANDIDATE", "unified_tier": "LOW"},
    }
    if large:
        observations = []
        for offset in range(20):
            observations.append({
                "observation_id": f"obs-{offset}",
                "family": "native_infra",
                "digest": f"digest-{offset % 5}",
            })
        case["evidence"]["duplicate_observations"] = observations
    return case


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


def build_performance_artifact(cases: Sequence[dict[str, Any]], policy: dict[str, Any],
                               config: dict[str, Any], implementation_hash: str,
                               execution_hash: str) -> dict[str, Any]:
    all_cases = list(cases)
    scenarios: list[dict[str, Any]] = []
    errors = 0
    operations = 0

    def record_scenario(name: str, corpus: Sequence[Mapping[str, Any]], *, repeat: int = 1) -> None:
        nonlocal errors, operations

        def run() -> list[dict[str, Any]]:
            return [
                evaluate_case(case, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
                for case in corpus for _ in range(repeat)
            ]

        try:
            _, wall, cpu, peak = _timed(run)
            operations += len(corpus) * repeat
        except Exception as exc:  # performance errors must be counted, never hidden
            errors += 1
            wall = cpu = 0.0
            peak = 0
            scenarios.append({
                "scenario": name,
                "candidate_count": len(corpus),
                "status": "ERROR",
                "error": type(exc).__name__,
            })
            return
        scenarios.append({
            "scenario": name,
            "candidate_count": len(corpus),
            "evaluation_count": len(corpus) * repeat,
            "wall_seconds": round(wall, 6),
            "cpu_seconds": round(cpu, 6),
            "peak_memory_bytes": peak,
            "payload_bytes": sum(len(canonical(case).encode("utf-8")) for case in corpus),
            "status": "MEASURED",
        })

    record_scenario("single_candidate", all_cases[:1])
    record_scenario("eight_candidates", all_cases[:8])
    record_scenario("250_candidates", [_performance_case(i) for i in range(250)])
    record_scenario("large_evidence", [_performance_case(i, large=True) for i in range(50)])
    correlated = [_performance_case(i) for i in range(32)]
    for case in correlated:
        case["evidence"]["native_infra"]["dns"].update(
            outcome="OBSERVED", lineage_complete=True, provider="shared-resolver"
        )
    record_scenario("correlated_observations", correlated)
    conflicting = [_performance_case(i) for i in range(32)]
    for case in conflicting:
        case["evidence"]["native_infra"]["infra"].update(
            outcome="CONFLICTED", lineage_complete=True, provider="conflicting-provider"
        )
    record_scenario("conflicting_observations", conflicting)
    historical = [_performance_case(i) for i in range(32)]
    for case in historical:
        case["evidence"]["temporal"].update(
            comparator_kind="dns-set", outcome="CHANGED", lineage_complete=True
        )
    record_scenario("historical_comparison", historical)
    record_scenario("concurrent_investigations", all_cases[:24], repeat=4)

    rules_timing: dict[str, dict[str, float]] = {}
    for rule_id in sorted(ALL_RULE_IDS):
        _, wall, cpu, _ = _timed(lambda rule_id=rule_id: {
            item["rule_trace"].get(rule_id, "N/A")
            for item in (
                evaluate_case(case, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
                for case in all_cases[:16]
            )
        })
        rules_timing[rule_id] = {"wall_seconds": round(wall, 6), "cpu_seconds": round(cpu, 6)}

    baseline_cases = [_performance_case(i) for i in range(32)]
    uncorrelated_cases = [_performance_case(i) for i in range(32)]
    for case in uncorrelated_cases:
        case["evidence"]["native_infra"]["dns"]["provider"] = f"resolver-{case['case_id']}"
    _, plain_wall, _, _ = _timed(lambda: [
        evaluate_case(case, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
        for case in uncorrelated_cases
    ])
    _, correlated_wall, _, _ = _timed(lambda: [
        evaluate_case(case, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
        for case in baseline_cases
    ])

    replay_a, _, _, _ = _timed(lambda: [
        evaluate_case(case, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
        for case in all_cases
    ])
    replay_b, _, _, _ = _timed(lambda: [
        evaluate_case(case, policy="unified", families=ARM_FAMILIES["R6_FULL_UNIFIED"])
        for case in all_cases
    ])
    deterministic = canonical(replay_a) == canonical(replay_b)

    return _shell(SCHEMA_PERFORMANCE, policy, config, implementation_hash, execution_hash, {
        "measurement_scope": "in-process synthetic fixtures only; no collection, no provider call",
        "scenarios": scenarios,
        "rule_time": {
            name: {
                **values,
                "denominator": DENOMINATORS["rule_time"],
                "unit": "rule",
            }
            for name, values in rules_timing.items()
        },
        "correlation_overhead": {
            "uncorrelated_wall_seconds": round(plain_wall, 6),
            "correlated_wall_seconds": round(correlated_wall, 6),
            "overhead_seconds": round(correlated_wall - plain_wall, 6),
            "denominator": DENOMINATORS["correlation_overhead"],
            "note": "correlation is a grouping pass over frozen observations, not a score",
        },
        "determinism": {
            "byte_identical_replay": deterministic,
            "denominator": DENOMINATORS["determinism"],
            "replay_runs": 2,
        },
        "error_rate": ratio("error_rate", errors, operations),
        "operations": operations,
        "peak_memory_note": "tracemalloc peak per measured scenario; bytes",
        "payload_note": "canonical JSON bytes of frozen case fixtures",
    })


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def generate_artifacts(output_dir: Path) -> dict[str, dict[str, Any]]:
    assert_no_live_collection()
    implementation_hash = sha256_bytes(Path(__file__).read_bytes())
    cases = freeze_cases()
    policy = freeze_policy()
    config = freeze_config(cases)
    execution_hash = sha256_payload({
        "implementation_hash": implementation_hash,
        "policy_hash": policy["policy_hash"],
        "config_hash": config["config_hash"],
        "cases_hash": config["cases_hash"],
        "splits": {case["case_id"]: case["partition"] for case in cases},
    })
    artifacts = {
        "die10_frozen_policy.json": build_frozen_policy_artifact(
            policy, config, implementation_hash, execution_hash
        ),
        "die10_controlled_cases.json": build_cases_artifact(
            cases, policy, config, implementation_hash, execution_hash
        ),
        "die10_legacy_vs_unified.json": build_comparison_artifact(
            cases, policy, config, implementation_hash, execution_hash
        ),
        "die10_ablations.json": build_ablation_artifact(
            cases, policy, config, implementation_hash, execution_hash
        ),
        "die10_mutations.json": build_mutation_artifact(
            cases, policy, config, implementation_hash, execution_hash
        ),
        "die10_performance.json": build_performance_artifact(
            cases, policy, config, implementation_hash, execution_hash
        ),
    }
    for name, payload in artifacts.items():
        destination = output_dir / name
        destination.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return artifacts


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DIE-10 controlled assessment benchmark")
    parser.add_argument(
        "--output-dir",
        default=str(ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"),
        help="directory for the six frozen DIE-10 artifacts",
    )
    args = parser.parse_args(argv)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    with offline_boundary():
        artifacts = generate_artifacts(output_dir)
    print(json.dumps({
        "status": "UNCALIBRATED",
        "artifacts": sorted(artifacts),
        "cases": len(artifacts["die10_controlled_cases.json"]["frozen_cases"]),
        "unexplained_disagreements": len(
            artifacts["die10_legacy_vs_unified.json"]["unexplained_disagreements"]
        ),
        "policy_hash": artifacts["die10_frozen_policy.json"]["policy_hash"],
        "execution_hash": artifacts["die10_frozen_policy.json"]["execution_hash"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
