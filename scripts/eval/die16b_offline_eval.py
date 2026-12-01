"""DIE-16B: maximum defensible offline discovery evaluation.

No network, no provider, no new dataset. Reuses the frozen B2 contract fixtures
and the authoritative DIE-02 historical numbers. Independent labels are absent,
so only descriptive retrieval results are reported; no precision/recall on
malicious domains is computed from unknown cases.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from evaluation.contracts import EvaluationRecord
from evaluation.runners.discovery import (
    INTRODUCING_SOURCE_PREFIX,
    select_independent_discoveries,
)
from evaluation.scenarios import DATASET_ID, GENERATION_SOURCE, OBSERVATION_SOURCE, SUPPLIED_SOURCE

KS = (8, 25, 50, 100, 250)


def rec(rid, entity, source, status, source_record_id):
    return EvaluationRecord(
        record_id=rid, dataset_id=DATASET_ID, entity_type="hostname",
        entity=entity, canonical_entity=entity, source_id=source,
        source_record_id=source_record_id, observation_status=status,
    )


def fixtures():
    """Frozen B2 contract fixtures (hand-built; no provider adapter)."""
    return {
        "observation_introduced": [rec("c1", "independent.example.test", OBSERVATION_SOURCE, "OBSERVED", "sr-1")],
        "historical_observation_introduced": [rec("c12", "historical.example.test", OBSERVATION_SOURCE, "HISTORICAL_OBSERVATION", "sr-13")],
        "generated_only": [rec("c2", "generated.example.test", GENERATION_SOURCE, "GENERATED_ONLY", "sr-2")],
        "ground_truth_supplied": [rec("c3", "seed.example.test", SUPPLIED_SOURCE, "OBSERVED", "sr-3")],
        "mixed_provenance": [
            rec("c4a", "mixed.example.test", OBSERVATION_SOURCE, "OBSERVED", "sr-4"),
            rec("c4b", "mixed.example.test", GENERATION_SOURCE, "GENERATED_ONLY", "sr-5"),
        ],
        "failed_observation": [rec("c5", "failed.example.test", OBSERVATION_SOURCE, "UNAVAILABLE", "sr-6")],
        "duplicate_observation": [
            rec("c6a", "dup.example.test", OBSERVATION_SOURCE, "OBSERVED", "sr-7"),
            rec("c6b", "dup.example.test", OBSERVATION_SOURCE, "HISTORICAL_OBSERVATION", "sr-8"),
        ],
        "no_source_record": [rec("c7", "untraceable.example.test", OBSERVATION_SOURCE, "OBSERVED", None)],
        "explicit_negative_not_introduced": [rec("c8", "nx.example.test", OBSERVATION_SOURCE, "EXPLICIT_NEGATIVE", "sr-9")],
        "external_mention_not_introduced": [rec("c9", "mentioned.example.test", "external:ct-mention", "OBSERVED", "sr-10")],
        "label_seeded_not_introduced": [rec("c10", "label-seed.example.test", "label:fixture", "OBSERVED", "sr-11")],
    }


def main():
    t0 = time.perf_counter()
    groups = fixtures()
    funnel = {}
    all_records = []
    for name, records in groups.items():
        result = select_independent_discoveries(records, introducing_prefix=INTRODUCING_SOURCE_PREFIX)
        roles = {}
        for decision in result["decisions"]:
            roles[decision["role"]] = roles.get(decision["role"], 0) + 1
        funnel[name] = {
            "input_records": len(records),
            "candidate_entities": len(result["candidate_entities"]),
            "independent_entities": len(result["independent_entities"]),
            "reasons": roles,
        }
        all_records.extend(records)
    combined = select_independent_discoveries(all_records, introducing_prefix=INTRODUCING_SOURCE_PREFIX)
    elapsed = time.perf_counter() - t0
    out = {
        "artifact": "die16b_offline_eval",
        "baseline_sha": "fa139297105970c6a40dfebfc16f8cea2fc12ebf",
        "label": "FROZEN_CONTRACT_FIXTURES",
        "network_requests": 0, "live_ai_requests": 0, "new_dataset_acquisitions": 0,
        "funnel": funnel,
        "combined": {
            "input_records": len(all_records),
            "candidate_entities": len(combined["candidate_entities"]),
            "independent_entities": sorted(combined["independent_entities"]),
            "independent_count": len(combined["independent_entities"]),
            "reasons": {role: sum(1 for d in combined["decisions"] if d["role"] == role)
                        for role in sorted({d["role"] for d in combined["decisions"]})},
        },
        "d0_historical": {
            "source": "docs/intelligence/DIE_02_BASELINE_RESULTS.md",
            "eligible_positives": 44,
            "recall_at_250": 1 / 44,
            "hits_at_250": 1,
            "accepted_samples": 7289,
            "strict_production_recall_at_250": 0 / 22,
        },
        "d0_d1_d2": {
            "D0_generation_only": {"status": "DESCRIPTIVE_ONLY", "recall_at_250": 1/44,
                                   "basis": "historical frozen DIE-02 regeneration (not independent discovery)"},
            "D1_independent_observations_only": {"status": "NOT MEASURABLE",
                                                 "reason": "no licensed independent observation source; B2 BLOCKED; contract fixtures are hand-built, not observed data"},
            "D2_combined": {"status": "NOT MEASURABLE",
                            "reason": "D1 input unavailable; no independently labelled positives; no equal-budget replay possible"},
            "ks": list(KS),
            "precision_or_recall_from_unknown_labels": "NOT COMPUTED",
        },
        "hard_negatives": ["legitimate resellers/partners", "unrelated lexical collisions",
                           "shared infrastructure", "CDN-hosted domains",
                           "legitimate authentication services", "authorized brand domains",
                           "benign newly registered domains"],
        "completed_independent_labels": 0,
        "performance": {"elapsed_seconds": round(elapsed, 6), "input_records": len(all_records)},
    }
    path = ROOT / "docs/intelligence/benchmarks/artifacts/die16b_offline_eval.json"
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
