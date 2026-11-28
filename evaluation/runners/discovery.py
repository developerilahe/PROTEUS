"""B2 - independent discovery contract suite.

A domain is an independent discovery only when an observation source positively
observes its existence (OBSERVED/HISTORICAL_OBSERVATION, with a traceable source
record) and no generation/supply/label-seeding path exists for the same canonical
entity. A negative answer, a failure, a name merely mentioned by an external
source, or a generated/supplied/label-seeded entity never introduces discovery.
Ground-truth positives are never handed to provider adapters; there is no
licensed discovery source to measure, so real-world effectiveness remains
BLOCKED.
"""
from __future__ import annotations

from typing import Any, Iterable

from ..contracts import EvaluationRecord
from ..metrics import MetricResult
from ..offline import assert_no_live_collection
from ..scenarios import (
    DATASET_ID,
    GENERATION_SOURCE,
    OBSERVATION_SOURCE,
    SUPPLIED_SOURCE,
)

suite_id = "B2"

BLOCK_REASON = (
    "No licensed independent discovery source is integrated. Unknown-domain "
    "provider adapters were not activated and ground-truth positives were not "
    "passed to them; real discovery coverage is not measurable."
)

INTRODUCING_SOURCE_PREFIX = "obs:"
# A negative answer confirms absence, not existence; it cannot introduce an entity.
INTRODUCING_STATES = frozenset({"OBSERVED", "HISTORICAL_OBSERVATION"})
NEGATIVE_STATES = frozenset({"EXPLICIT_NEGATIVE"})
NON_INDEPENDENT_PREFIXES = (
    "gen:", "generated:", "supplied:", "seed:", "ground_truth:", "label:",
)
# A name appearing in an external feed/report is a mention, not a positive
# observation that the entity exists. Such mentions are tracked separately from
# generic unknown provenance so the distinction is auditable.
MENTION_ONLY_PREFIXES = (
    "mention:", "external:", "feed:", "reported:", "reputation:",
)

REASON_INTRODUCED = "OBSERVATION_INTRODUCED"
REASON_GENERATED = "GENERATED_ONLY"
REASON_SUPPLIED = "GROUND_TRUTH_SUPPLIED"
REASON_NO_SOURCE_RECORD = "NO_TRACEABLE_SOURCE_RECORD"
REASON_FAILED_OBSERVATION = "FAILED_OBSERVATION"
REASON_NEGATIVE = "NEGATIVE_NOT_DISCOVERY"
REASON_EXTERNAL_MENTION = "EXTERNAL_MENTION_NOT_OBSERVATION"
REASON_UNKNOWN_PROVENANCE = "UNKNOWN_PROVENANCE"
REASON_MIXED_PROVENANCE = "MIXED_GENERATION_AND_OBSERVATION"


def _source_role(record: EvaluationRecord, *, introducing_prefix: str) -> str:
    source = record.source_id.lower()
    if any(source.startswith(prefix) for prefix in NON_INDEPENDENT_PREFIXES):
        return REASON_SUPPLIED
    if record.observation_status == "GENERATED_ONLY":
        return REASON_GENERATED
    if "mention" in source or any(
        source.startswith(prefix) for prefix in MENTION_ONLY_PREFIXES
    ):
        return REASON_EXTERNAL_MENTION
    if not source.startswith(introducing_prefix):
        return REASON_UNKNOWN_PROVENANCE
    if not record.source_record_id:
        return REASON_NO_SOURCE_RECORD
    if record.observation_status in NEGATIVE_STATES:
        return REASON_NEGATIVE
    if record.observation_status not in INTRODUCING_STATES:
        return REASON_FAILED_OBSERVATION
    return REASON_INTRODUCED


def select_independent_discoveries(
    records: Iterable[EvaluationRecord], *, introducing_prefix: str = INTRODUCING_SOURCE_PREFIX
) -> dict[str, Any]:
    """Explicit, deduplicated selection with per-record rejection reasons."""
    roles: dict[str, str] = {}
    decisions: list[dict[str, str]] = []
    supplied_entities: set[str] = set()
    candidate_entities: set[str] = {r.canonical_entity for r in records}

    for record in records:
        role = _source_role(record, introducing_prefix=introducing_prefix)
        roles[record.record_id] = role
        if role in {REASON_GENERATED, REASON_SUPPLIED}:
            supplied_entities.add(record.canonical_entity)
        decisions.append(
            {
                "record_id": record.record_id,
                "canonical_entity": record.canonical_entity,
                "role": role,
            }
        )

    independent: set[str] = set()
    for decision in decisions:
        if decision["role"] == REASON_INTRODUCED:
            entity = decision["canonical_entity"]
            if entity in supplied_entities:
                decision["role"] = REASON_MIXED_PROVENANCE
            else:
                independent.add(entity)

    return {
        "candidate_entities": candidate_entities,
        "independent_entities": independent,
        "decisions": decisions,
    }


def _metric(name: str, numerator: int, denominator: int) -> dict[str, Any]:
    return MetricResult(name, None, numerator, denominator).as_dict() if denominator == 0 else MetricResult(
        name, numerator / denominator, numerator, denominator
    ).as_dict()


def _contract_records() -> dict[str, list[EvaluationRecord]]:
    """Hand-built fixtures; no provider adapter or production matcher is used."""

    def record(
        rid: str, entity: str, source: str, status: str, source_record_id: str | None
    ) -> EvaluationRecord:
        return EvaluationRecord(
            record_id=rid,
            dataset_id=DATASET_ID,
            entity_type="hostname",
            entity=entity,
            canonical_entity=entity,
            source_id=source,
            source_record_id=source_record_id,
            observation_status=status,
        )

    return {
        "observation_introduced": [
            record("c1", "independent.example.test", OBSERVATION_SOURCE, "OBSERVED", "sr-1")
        ],
        "generated_only": [
            record("c2", "generated.example.test", GENERATION_SOURCE, "GENERATED_ONLY", "sr-2")
        ],
        "ground_truth_supplied": [
            record("c3", "seed.example.test", SUPPLIED_SOURCE, "OBSERVED", "sr-3")
        ],
        "mixed_provenance": [
            record("c4a", "mixed.example.test", OBSERVATION_SOURCE, "OBSERVED", "sr-4"),
            record("c4b", "mixed.example.test", GENERATION_SOURCE, "GENERATED_ONLY", "sr-5"),
        ],
        "failed_observation": [
            record("c5", "failed.example.test", OBSERVATION_SOURCE, "UNAVAILABLE", "sr-6")
        ],
        "duplicate_observation": [
            record("c6a", "dup.example.test", OBSERVATION_SOURCE, "OBSERVED", "sr-7"),
            record("c6b", "dup.example.test", OBSERVATION_SOURCE, "HISTORICAL_OBSERVATION", "sr-8"),
        ],
        "no_source_record": [
            record("c7", "untraceable.example.test", OBSERVATION_SOURCE, "OBSERVED", None)
        ],
        "explicit_negative_not_introduced": [
            record("c8", "nx.example.test", OBSERVATION_SOURCE, "EXPLICIT_NEGATIVE", "sr-9")
        ],
        "external_mention_not_introduced": [
            record("c9", "mentioned.example.test", "external:ct-mention", "OBSERVED", "sr-10")
        ],
        "obs_prefixed_mention_not_introduced": [
            record("c9b", "observed-mention.example.test", "obs:ct-mention", "OBSERVED", "sr-14")
        ],
        "label_seeded_not_introduced": [
            record("c10", "label-seed.example.test", "label:fixture", "OBSERVED", "sr-11")
        ],
        "generated_source_with_observed_status": [
            record("c11", "gen-labeled.example.test", GENERATION_SOURCE, "OBSERVED", "sr-12")
        ],
        "historical_observation_introduced": [
            record("c12", "historic.example.test", OBSERVATION_SOURCE,
                   "HISTORICAL_OBSERVATION", "sr-13")
        ],
        "empty_input": [],
    }


_CONTRACT_EXPECTED: dict[str, list[str]] = {
    "observation_introduced": ["independent.example.test"],
    "generated_only": [],
    "ground_truth_supplied": [],
    "mixed_provenance": [],
    "failed_observation": [],
    "duplicate_observation": ["dup.example.test"],
    "no_source_record": [],
    "explicit_negative_not_introduced": [],
    "external_mention_not_introduced": [],
    "obs_prefixed_mention_not_introduced": [],
    "label_seeded_not_introduced": [],
    "generated_source_with_observed_status": [],
    "historical_observation_introduced": ["historic.example.test"],
    "empty_input": [],
}


def _contract_tests(introducing_prefix: str) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for name, fixtures in _contract_records().items():
        selected = select_independent_discoveries(fixtures, introducing_prefix=introducing_prefix)
        actual = sorted(selected["independent_entities"])
        expected = sorted(_CONTRACT_EXPECTED[name])
        cases.append(
            {
                "case_id": name,
                "expected": expected,
                "actual": actual,
                "pass": actual == expected,
            }
        )
    return cases


def run(records: list[EvaluationRecord], **kwargs: Any) -> dict[str, Any]:
    """Evaluate the discovery contract; never claim empirical effectiveness."""
    assert_no_live_collection()
    introducing_prefix = kwargs.get("introducing_source_prefix", INTRODUCING_SOURCE_PREFIX)
    selected = select_independent_discoveries(records, introducing_prefix=introducing_prefix)
    cases = _contract_tests(introducing_prefix)
    total = len(selected["candidate_entities"])
    independent = len(selected["independent_entities"])
    roles: dict[str, int] = {}
    for decision in selected["decisions"]:
        roles[decision["role"]] = roles.get(decision["role"], 0) + 1

    generated_count = sum(
        1 for r in records
        if r.observation_status == "GENERATED_ONLY" or r.source_id.lower().startswith("gen:")
    )
    supplied_prefixes = tuple(
        p for p in NON_INDEPENDENT_PREFIXES if not p.startswith("gen")
    )
    supplied_count = sum(
        1 for r in records
        if any(r.source_id.lower().startswith(p) for p in supplied_prefixes)
    )
    return {
        "suite_id": suite_id,
        "status": "BLOCKED",
        "empirical_status": "BLOCKED",
        "reason": BLOCK_REASON,
        "synthetic_status": "PASS" if all(case["pass"] for case in cases) else "FAIL",
        "contract": {
            "introducing_source_prefix": introducing_prefix,
            "introducing_states": sorted(INTRODUCING_STATES),
            "negative_states": sorted(NEGATIVE_STATES),
            "non_independent_prefixes": list(NON_INDEPENDENT_PREFIXES),
            "mention_only_prefixes": list(MENTION_ONLY_PREFIXES),
            "requires_source_record_id": True,
            "deduplicate_by": "canonical_entity",
        },
        "metrics": {
            "independent_discovery_share": _metric("independent_discovery_share", independent, total),
            "candidate_entities": total,
            "independent_entities": independent,
            "generated_only_records": generated_count,
            "ground_truth_supplied_records": supplied_count,
            "rejection_reasons": roles,
        },
        "decisions": selected["decisions"],
        "synthetic_contract_tests": cases,
        "provider_adapter_calls": 0,
        "ground_truth_passed_to_adapter": False,
        "live_discovery_claimed": False,
        "live_collection_claimed": False,
    }
