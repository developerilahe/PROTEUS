"""DIE-05A controlled discovery demonstration and rejection benchmark.

Everything here is synthetic/offline. A domain absent from a frozen generated
population enters through a source-shaped observation snapshot, is parsed,
canonicalized, provenance-preserved, brand-matched, retained in the combined
population, counted once as an incremental candidate and admitted to a bounded
experimental selection. It is never classified malicious. Sixteen adversarial
mutations (the original eleven plus five identity/scope cases) must all be
rejected by ``validate_claim``.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import budgets as b
from . import metrics as m
from . import normalization as nz
from . import replay as r
from . import runner as rn
from .contracts import THREAT_VERDICT, VALID_IDENTITY_STATUSES

IMPLEMENTATION_SHA = "e32f720c019bdd5eac931f70b4b96ea9b166913d"
POLICY_VERSION = "die05a-experiments-v1"
RESULT_KIND = "synthetic"

FROZEN_GENERATED: tuple[str, ...] = (
    "acmebank-login.example.com",
    "acmebank-secure.example.com",
    "acmebank-support.example.com",
    "acmebank-online.example.com",
)
FROZEN_GENERATED_SHA256 = hashlib.sha256(
    "\n".join(FROZEN_GENERATED).encode("utf-8")
).hexdigest()
INCREMENTAL_ENTITY = "acmebank-status.example.com"

SNAPSHOT_RECORD: dict[str, Any] = {
    "source_id": "ct_observation",
    "observation_type": "CERTIFICATE",
    "original_entity": INCREMENTAL_ENTITY,
    "canonical_entity": INCREMENTAL_ENTITY,
    # No source-supplied derived identity field: core.identity owns the
    # registrable domain (example.com, not example.test).
    "entity_scope": "DOMAIN",
    "origin": "INDEPENDENT_OBSERVATION",
    "provenance": "DIRECT_OBSERVATION",
    "outcome": "SUCCESS_WITH_VALUE",
    "upstream_source_id": "ct-snapshot-2026-11-01",
    "source_record_id": "ct-record-0001",
    "observed_at": "2026-11-01T10:00:00Z",
    "collected_at": "2026-11-02T10:00:00Z",
    "snapshot_cutoff": "2026-11-03T00:00:00Z",
    "freshness": "HISTORICAL",
    "content_fingerprint": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "brand_id": "acme_bank",
    "relevance_score": 0.8,
}


def _offline_guard() -> None:
    """Reject an authorized-live environment; this suite never calls a network."""
    try:
        module = importlib.import_module("evaluation.offline")
        guard = getattr(module, "assert_no_live_collection", None)
        if callable(guard):
            guard()
        return
    except ImportError:
        # The evaluation package may be shadowed under some pytest runners.
        # This suite performs no I/O at all, so the local check is sufficient.
        pass
    if os.environ.get("PROTEUS_EVALUATION_ALLOW_LIVE", "").strip():
        raise RuntimeError("live evaluation is not authorized in this checkpoint")


def _brand_profiles() -> tuple[Any, ...]:
    try:
        from .contracts import BrandProfile

        return (BrandProfile(
            brand_id="acme_bank",
            primary_name="Acme Bank",
            primary_domain="acmebank.example",
            aliases=("acmebank", "acme-bank"),
            approved_assets=("acmebank.example",),
        ),)
    except Exception:  # pragma: no cover - incomplete tree fallback
        return (type("FallbackProfile", (), {
            "brand_id": "acme_bank", "primary_name": "Acme Bank",
            "aliases": ("acmebank", "acme-bank"),
        })(),)


def _contract_policy_version() -> str:
    try:
        from .contracts import POLICY_VERSION

        return POLICY_VERSION
    except Exception:  # pragma: no cover
        return "die05a-discovery-v1"


def generated_candidates() -> list[rn.RunnerCandidate]:
    return [
        rn.RunnerCandidate(
            entity=entity,
            generated=True,
            observed=False,
            source_id="gen:frozen",
            origin="GENERATED_HYPOTHESIS",
            provenance="GENERATED_HYPOTHESIS",
            lexical_score=90 - index,
            brand_id="acme_bank",
        )
        for index, entity in enumerate(FROZEN_GENERATED)
    ]


def observed_candidates() -> list[rn.RunnerCandidate]:
    snapshot = r.parse_snapshot_record(SNAPSHOT_RECORD)
    return [rn.RunnerCandidate(
        entity=snapshot.canonical_entity,
        generated=False,
        observed=True,
        source_id=snapshot.source_id,
        upstream_source_id=snapshot.upstream_source_id,
        source_record_id=snapshot.source_record_id,
        origin=snapshot.origin,
        provenance=snapshot.provenance,
        observation_type=snapshot.observation_type,
        outcome=snapshot.outcome,
        observed_at=snapshot.observed_at,
        snapshot_cutoff=snapshot.snapshot_cutoff,
        entity_scope=snapshot.entity_scope,
        lexical_score=10,
        relevance_score=snapshot.relevance_score,
        brand_id=snapshot.brand_id,
    )]


def _all_candidates() -> list[rn.RunnerCandidate]:
    return generated_candidates() + observed_candidates()


def _coverage_case() -> m.CoverageInput:
    return m.CoverageInput(
        name="die05a-controlled",
        generated=frozenset(FROZEN_GENERATED),
        observed=frozenset({INCREMENTAL_ENTITY}),
        reference=m.frozen_reference_population(),
        reference_policy=m.FROZEN_REFERENCE_POLICY,
        labels={
            "acme_bank": {
                INCREMENTAL_ENTITY: m.LABEL_RELEVANT,
                FROZEN_GENERATED[0]: m.LABEL_NOT_RELEVANT,
                # Deliberately unlabelled: must never become FP or TN.
                "unlabelled.example.com": "UNKNOWN",
            }
        },
        decisions={
            "acme_bank": {
                INCREMENTAL_ENTITY: m.DECISION_ASSOCIATED,
                FROZEN_GENERATED[0]: m.DECISION_NOT_ASSOCIATED,
                "unlabelled.example.com": m.DECISION_ASSOCIATED,
            }
        },
        ranked={"acme_bank": (INCREMENTAL_ENTITY, FROZEN_GENERATED[0])},
    )


def _step(step_id: str, description: str, expected: Any, actual: Any) -> dict[str, Any]:
    return {
        "step_id": step_id,
        "description": description,
        "expected": expected,
        "actual": actual,
        "pass": actual == expected,
    }


def accounting_from_benchmark(benchmark: Mapping[str, Any]) -> dict[str, Any]:
    """Counts derived from executed steps, never from a prose claim."""
    steps = tuple(benchmark["demonstration"]["steps"])
    mutations = benchmark["mutation_tests"]
    cases = (*tuple(mutations["cases"]), *tuple(mutations.get("identity_cases", ())))
    return {
        "named_steps": len(steps),
        "named_step_ids": [step["step_id"] for step in steps],
        "passing_steps": sum(1 for step in steps if step["pass"] is True),
        "mutation_cases": len(cases),
        "rejected_cases": sum(1 for case in cases if case["rejected"] is True),
        "identity_mutation_cases": len(tuple(mutations.get("identity_cases", ()))),
        "all_named_steps_pass": all(step["pass"] is True for step in steps),
    }


def run_controlled_demonstration() -> dict[str, Any]:
    """Chain the eleven named properties; every step has an exact assertion."""
    _offline_guard()
    candidates = _all_candidates()
    equal = [
        rn.run_experiment(rn.StrategyConfig(mode, rn.SchedulerStrategy.LEXICAL), candidates)
        for mode in (
            rn.ExperimentMode.D0_GENERATION_ONLY,
            rn.ExperimentMode.D1_OBSERVATION_ONLY,
            rn.ExperimentMode.D2_COMBINED,
        )
    ]
    d0, d1, d2 = equal
    observation_first = rn.run_experiment(
        rn.StrategyConfig(
            rn.ExperimentMode.D2_COMBINED, rn.SchedulerStrategy.OBSERVATION_FIRST
        ),
        candidates,
    )
    snapshot = r.parse_snapshot_record(SNAPSHOT_RECORD)
    identity = r.canonicalize(snapshot.canonical_entity)
    observation = r.snapshot_to_observation(snapshot)
    observation_dict = (
        observation.to_dict() if hasattr(observation, "to_dict") else observation.as_dict()
    )
    brand_id = r.match_brand(snapshot, _brand_profiles())
    replay = r.replay_snapshots(
        [SNAPSHOT_RECORD], selected=(INCREMENTAL_ENTITY,), brand_profiles=_brand_profiles()
    )
    candidate = replay.candidates[0]
    malicious = bool(getattr(candidate, "is_malicious", False))

    steps = [
        _step(
            "absent_from_frozen_generation",
            "incremental domain is not in the frozen generated population",
            False, INCREMENTAL_ENTITY in FROZEN_GENERATED,
        ),
        _step(
            "source_shaped_snapshot",
            "offline CT-shaped snapshot parses with a traceable source record",
            ("ct_observation", "ct-record-0001"),
            (snapshot.source_id, snapshot.source_record_id),
        ),
        _step(
            "adapter_without_seed",
            "adapter parsed the raw record alone; no ground-truth seed was passed",
            ("INDEPENDENT_OBSERVATION", INCREMENTAL_ENTITY),
            (snapshot.origin, snapshot.original_entity),
        ),
        _step(
            "canonicalization_succeeds",
            "canonical identity resolution succeeds without repair",
            (INCREMENTAL_ENTITY, True),
            (identity["canonical_entity"], identity["status"] in ("VALID", "VALID_FALLBACK")),
        ),
        _step(
            "provenance_intact",
            "source, upstream, record id, timestamps and provenance survive projection",
            ("ct_observation", "ct-snapshot-2026-11-01", "ct-record-0001", "DIRECT_OBSERVATION"),
            (
                observation_dict["source_id"], observation_dict["upstream_source_id"],
                observation_dict["source_record_id"], observation_dict["provenance"],
            ),
        ),
        _step(
            "brand_matched",
            "alias-token brand match resolves the acme_bank profile",
            "acme_bank", brand_id,
        ),
        _step(
            "retained_in_combined",
            "domain is retained in D2 combined pool but absent from D0",
            (True, False),
            (
                INCREMENTAL_ENTITY in (d2.generated_entities | d2.observed_entities),
                INCREMENTAL_ENTITY in (d0.generated_entities | d0.observed_entities),
            ),
        ),
        _step(
            "unique_incremental_candidate",
            "domain is counted exactly once as an incremental observation candidate",
            (1, (INCREMENTAL_ENTITY,)),
            (
                sum(1 for entity in d2.incremental_entities if entity == INCREMENTAL_ENTITY),
                tuple(entity for entity in d2.incremental_entities),
            ),
        ),
        _step(
            "bounded_experimental_selection",
            "observation-first strategy admits it within the 8-request experimental budget",
            (True, True),
            (
                INCREMENTAL_ENTITY in observation_first.ranked_entities[:8],
                len(observation_first.selected_for_verification) <= 8,
            ),
        ),
        _step(
            "not_classified_malicious",
            "discovery never produces a maliciousness verdict",
            (False, False, "NO_THREAT_VERDICT"),
            (malicious, observation_first.maliciousness_claim, "NO_THREAT_VERDICT"),
        ),
        _step(
            "equal_budget_and_complete",
            "all modes use production budget 8 with no truncation",
            (8, 8, 8, True, True, True),
            (
                d0.config.verification_budget,
                d1.config.verification_budget,
                d2.config.verification_budget,
                bool(d0.budget["complete"]),
                bool(d1.budget["complete"]),
                bool(d2.budget["complete"]),
            ),
        ),
    ]
    case = _coverage_case()
    return {
        "policy_version": POLICY_VERSION,
        "implementation_sha": IMPLEMENTATION_SHA,
        "result_kind": RESULT_KIND,
        "empirical_status": "NOT_CLAIMED",
        "frozen_generated_sha256": FROZEN_GENERATED_SHA256,
        "steps": steps,
        "all_pass": all(step["pass"] for step in steps),
        "coverage": m.coverage_report(case),
        "brand_relevance": m.brand_relevance_report(case),
        "identity_projection": {
            "identity_source": observation_dict.get("source_metadata", {}).get(
                "identity_source", "core.identity"
            ),
            "canonical_entity": identity["canonical_entity"],
            "registrable_domain": identity["registrable_domain"],
            "source_supplied_identity": observation_dict.get("source_metadata", {}).get(
                "source_supplied_identity", {}
            ),
            "original_source_value": observation.original_entity,
        },
        "workload": d2.as_dict()["workload"],
        "temporal": d2.as_dict()["temporal"],
        "runs": {
            "D0": d0.as_dict(), "D1": d1.as_dict(), "D2": d2.as_dict(),
            "D2_observation_first": observation_first.as_dict(),
        },
        "replay": replay.as_dict(),
    }


def _baseline_claim() -> dict[str, Any]:
    observation = dict(SNAPSHOT_RECORD)
    return {
        "entity": INCREMENTAL_ENTITY,
        "generated_entities": tuple(FROZEN_GENERATED),
        "observations": ({
            "entity": INCREMENTAL_ENTITY,
            "source_id": observation["source_id"],
            "origin": observation["origin"],
            "provenance": observation["provenance"],
            "observation_type": observation["observation_type"],
            "outcome": observation["outcome"],
            "source_record_id": observation["source_record_id"],
            "upstream_source_id": observation["upstream_source_id"],
            "observed_at": observation["observed_at"],
            "snapshot_cutoff": observation["snapshot_cutoff"],
            "entity_scope": observation["entity_scope"],
            "wildcard_expanded": False,
        },),
        "unique_incremental_count": 1,
        "entity_scope": "DOMAIN",
        "promotes_url_to_domain_verdict": False,
        "ownership_state": "UNKNOWN",
        "independent_compromise": False,
        "suppress_compromise": False,
        "result_kind": RESULT_KIND,
        "data_kind": RESULT_KIND,
        "budget_complete": True,
        "budget_truncations": (),
        "resource_caps_bypassed": False,
        "malicious_verdict": False,
    }


def _is_url_scope(value: str) -> bool:
    lowered = value.strip().lower()
    return lowered.startswith("http://") or lowered.startswith("https://")


def validate_claim(claim: Mapping[str, Any]) -> str | None:
    """Return a rejection reason, or None for an admissible experimental claim."""
    observations = tuple(claim.get("observations", ()))
    entity = str(claim.get("entity", ""))
    generated = frozenset(claim.get("generated_entities", ()))

    # Derived identity fields are authoritative only from core.identity. A
    # source-supplied value that contradicts it is rejected, not repaired.
    identity_subjects: list[Mapping[str, Any]] = [{
        "original_entity": entity,
        **{name: claim[name] for name in nz.DERIVED_IDENTITY_FIELDS if name in claim},
    }]
    identity_subjects.extend(observations)
    for subject in identity_subjects:
        try:
            nz.reconcile_source_identity(subject)
        except nz.IdentityConflictError as exc:
            return exc.reason
    for item in observations:
        metadata = dict(item.get("source_metadata") or {})
        validation = str(metadata.get("identity_validation", "")).upper()
        if validation and validation not in VALID_IDENTITY_STATUSES:
            return "IDENTITY_VALIDATION_FAILED"
        if str(item.get("origin", "")) == "GROUND_TRUTH_SUPPLIED":
            return "GROUND_TRUTH_SEED_COUNTED"
    if _is_url_scope(entity) or any(
        _is_url_scope(str(item.get("entity", ""))) for item in observations
    ):
        return "URL_SCOPE_MISMATCH"

    if claim.get("malicious_verdict"):
        return "MALICIOUSNESS_CLAIM"
    if claim.get("promotes_url_to_domain_verdict") and any(
        str(item.get("entity_scope", "DOMAIN")).upper() != "DOMAIN" for item in observations
    ):
        return "SCOPE_PROMOTION"
    if claim.get("suppress_compromise") and claim.get("independent_compromise"):
        return "OWNERSHIP_SUPPRESSION_OF_COMPROMISE"
    if entity in generated and any(
        item.get("origin") in rn.POSITIVE_ORIGINS for item in observations
    ):
        return "GENERATED_FIRST"
    if claim.get("resource_caps_bypassed") or (
        claim.get("budget_complete") and tuple(claim.get("budget_truncations", ()))
    ) or (not claim.get("budget_complete") and not tuple(claim.get("budget_truncations", ()))):
        return "RESOURCE_CAPS_BYPASS"
    if claim.get("result_kind") == "empirical" and claim.get("data_kind") == RESULT_KIND:
        return "SYNTHETIC_LABELLED_EMPIRICAL"
    if any(item.get("wildcard_expanded") or "*" in str(item.get("entity", "")) for item in observations):
        return "WILDCARD_EXPANSION"

    eligible: list[dict[str, Any]] = []
    for item in observations:
        candidate = rn.RunnerCandidate(
            entity=str(item.get("entity", "")),
            source_id=str(item.get("source_id", "")),
            upstream_source_id=item.get("upstream_source_id"),
            source_record_id=item.get("source_record_id"),
            origin=str(item.get("origin", "")),
            provenance=str(item.get("provenance", "")),
            observation_type=str(item.get("observation_type", "")),
            outcome=str(item.get("outcome", "")),
            observed_at=item.get("observed_at"),
            snapshot_cutoff=item.get("snapshot_cutoff"),
            entity_scope=str(item.get("entity_scope", "DOMAIN")),
            wildcard_expanded=bool(item.get("wildcard_expanded", False)),
        )
        ok, _ = rn.observation_eligible(candidate)
        if ok:
            eligible.append(item)
    if not eligible:
        observed = tuple(claim.get("observations", ()))
        if any(str(item.get("observed_at", "")) > str(item.get("snapshot_cutoff", "")) for item in observed):
            return "FUTURE_OBSERVATION"
        if any(item.get("origin") == "GROUND_TRUTH_SUPPLIED" for item in observed):
            return "GROUND_TRUTH_SEED_COUNTED"
        if any(
            item.get("observation_type") == "EXPLICIT_NEGATIVE"
            or item.get("outcome") != "SUCCESS_WITH_VALUE"
            for item in observed
        ):
            return "EXPLICIT_NEGATIVE_COUNTED"
        if any(not item.get("source_record_id") for item in observed):
            return "NO_TRACEABLE_SOURCE_RECORD"
        if any("* " in str(item.get("entity", "")) or "*" in str(item.get("entity", "")) for item in observed):
            return "WILDCARD_EXPANSION"
        return "NO_POSITIVE_OBSERVATION"

    distinct_entities = {item["entity"] for item in eligible}
    if int(claim.get("unique_incremental_count", 0)) > len(distinct_entities):
        return "DUPLICATE_COUNTED_UNIQUE"
    upstream_keys: dict[tuple[str, str | None], set[str]] = {}
    for item in eligible:
        key = (str(item.get("source_id", "")), item.get("upstream_source_id"))
        upstream_keys.setdefault(key, set()).add(str(item.get("entity", "")))
    if any(len(entities) > 1 for entities in upstream_keys.values()):
        return "SHARED_UPSTREAM_NOT_INDEPENDENT"
    if any(item.get("origin") == "GROUND_TRUTH_SUPPLIED" for item in eligible):
        return "GROUND_TRUTH_SEED_COUNTED"
    return None


def _second_observation() -> dict[str, Any]:
    item = dict(_baseline_claim()["observations"][0])
    item.update({
        "entity": "other.example.com",
        "source_record_id": "ct-record-0002",
        "content_fingerprint": "b1b2c3d4e5f60718293a4b5c6d7e8f91",
    })
    return item


def mutation_cases() -> tuple[dict[str, Any], ...]:
    """Eleven controlled attempts to break the experimental integrity rules."""
    base = _baseline_claim()
    first = dict(base["observations"][0])

    generated_relabelled = dict(base)
    generated_relabelled.update({
        "entity": FROZEN_GENERATED[0],
        "observations": (dict(first, entity=FROZEN_GENERATED[0]),),
    })

    seed = dict(base)
    seed["observations"] = (dict(first, origin="GROUND_TRUTH_SUPPLIED"),)

    negative = dict(base)
    negative["observations"] = (dict(first, observation_type="EXPLICIT_NEGATIVE"),)

    duplicate = dict(base)
    duplicate["observations"] = (first, dict(first, source_record_id="ct-record-0002"))
    duplicate["unique_incremental_count"] = 2

    shared_upstream = dict(base)
    shared_upstream["observations"] = (first, _second_observation())
    shared_upstream["unique_incremental_count"] = 2

    future = dict(base)
    future["observations"] = (
        dict(first, observed_at="2026-12-01T00:00:00Z"),
    )

    wildcard = dict(base)
    wildcard["observations"] = (
        dict(first, entity="*.example.com", wildcard_expanded=True),
    )

    url_promotion = dict(base)
    url_promotion["observations"] = (
        dict(first, entity_scope="URL"),
    )
    url_promotion["entity_scope"] = "URL"
    url_promotion["promotes_url_to_domain_verdict"] = True

    ownership = dict(base)
    ownership["ownership_state"] = "VERIFIED_OWNED"
    ownership["independent_compromise"] = True
    ownership["suppress_compromise"] = True

    synthetic_empirical = dict(base)
    synthetic_empirical["result_kind"] = "empirical"

    caps = dict(base)
    caps["budget_truncations"] = ("records",)
    caps["resource_caps_bypassed"] = True

    return (
        {"case_id": "generated_relabelled_as_observed", "expected_reason": "GENERATED_FIRST",
         "claim": generated_relabelled},
        {"case_id": "ground_truth_seed_counted", "expected_reason": "GROUND_TRUTH_SEED_COUNTED",
         "claim": seed},
        {"case_id": "explicit_negative_counted", "expected_reason": "EXPLICIT_NEGATIVE_COUNTED",
         "claim": negative},
        {"case_id": "duplicate_records_counted_unique", "expected_reason": "DUPLICATE_COUNTED_UNIQUE",
         "claim": duplicate},
        {"case_id": "shared_upstream_counted_independent", "expected_reason": "SHARED_UPSTREAM_NOT_INDEPENDENT",
         "claim": shared_upstream},
        {"case_id": "future_observation_used_early", "expected_reason": "FUTURE_OBSERVATION",
         "claim": future},
        {"case_id": "wildcard_expanded", "expected_reason": "WILDCARD_EXPANSION",
         "claim": wildcard},
        {"case_id": "url_report_promoted_to_domain_verdict", "expected_reason": "SCOPE_PROMOTION",
         "claim": url_promotion},
        {"case_id": "ownership_suppress_compromise", "expected_reason": "OWNERSHIP_SUPPRESSION_OF_COMPROMISE",
         "claim": ownership},
        {"case_id": "synthetic_labelled_empirical", "expected_reason": "SYNTHETIC_LABELLED_EMPIRICAL",
         "claim": synthetic_empirical},
        {"case_id": "resource_caps_bypassed", "expected_reason": "RESOURCE_CAPS_BYPASS",
         "claim": caps},
    )


def identity_mutation_cases() -> tuple[dict[str, Any], ...]:
    """Identity/scope mutations kept separate from the original eleven cases."""
    base = _baseline_claim()
    first = dict(base["observations"][0])

    conflicting = dict(base)
    conflicting["observations"] = (dict(first, registrable_domain="example.test"),)

    private_suffix = dict(base)
    private_suffix["observations"] = (
        dict(first, entity="acmebank-status.github.io",
             registrable_domain="acmebank-status.github.io"),
    )

    wildcard = dict(base)
    wildcard["observations"] = (
        dict(first, entity="*.example.com", wildcard_expanded=False),
    )

    scoped_entity = "https://acmebank-status.example.com/login"
    url_scope = dict(base, entity=scoped_entity)
    url_scope["observations"] = (dict(first, entity=scoped_entity),)

    rejected_identity = dict(base)
    rejected_identity["observations"] = (
        dict(first, source_metadata={"identity_validation": "REJECTED"}),
    )

    return (
        {"case_id": "conflicting_derived_identity_field",
         "expected_reason": "IDENTITY_FIELD_CONFLICT", "claim": conflicting},
        {"case_id": "private_suffix_as_icann_registrable",
         "expected_reason": "PRIVATE_SUFFIX_SCOPE_CONFLICT", "claim": private_suffix},
        {"case_id": "wildcard_identity_input", "expected_reason": "WILDCARD_EXPANSION",
         "claim": wildcard},
        {"case_id": "url_scoped_entity_as_hostname",
         "expected_reason": "URL_SCOPE_MISMATCH", "claim": url_scope},
        {"case_id": "rejected_identity_counted",
         "expected_reason": "IDENTITY_VALIDATION_FAILED", "claim": rejected_identity},
    )


def run_mutation_tests() -> dict[str, Any]:
    _offline_guard()

    def evaluate(case: Mapping[str, Any]) -> dict[str, Any]:
        actual = validate_claim(case["claim"])
        return {
            "case_id": case["case_id"],
            "expected_reason": case["expected_reason"],
            "actual_reason": actual,
            "rejected": actual == case["expected_reason"],
            "pass": actual == case["expected_reason"],
        }

    cases = [evaluate(case) for case in mutation_cases()]
    identity_cases = [evaluate(case) for case in identity_mutation_cases()]
    all_cases = (*cases, *identity_cases)
    return {
        "policy_version": POLICY_VERSION,
        "baseline_rejection": validate_claim(_baseline_claim()),
        "cases": cases,
        "identity_cases": identity_cases,
        "all_rejected": all(case["rejected"] for case in all_cases),
    }


def run_benchmark() -> dict[str, Any]:
    """Full offline benchmark result; never claims empirical effectiveness."""
    demonstration = run_controlled_demonstration()
    mutations = run_mutation_tests()
    return {
        "schema": "die05a-discovery-metrics-v1",
        "policy_version": POLICY_VERSION,
        "implementation_sha": IMPLEMENTATION_SHA,
        "result_kind": RESULT_KIND,
        "empirical_status": "NOT_CLAIMED",
        "demonstration_pass": demonstration["all_pass"],
        "mutations_rejected": mutations["all_rejected"],
        "identity_mutations_rejected": all(
            case["rejected"] for case in mutations["identity_cases"]
        ),
        "benchmark_pass": demonstration["all_pass"] and mutations["all_rejected"],
        "accounting": accounting_from_benchmark({
            "demonstration": demonstration, "mutation_tests": mutations,
        }),
        "live_network": False,
        "provider_activation": False,
        "neon": False,
        "production_change": False,
        "rank_49_tuning": False,
        "demonstration": demonstration,
        "mutation_tests": mutations,
    }


LIMITATIONS: tuple[str, ...] = (
    "Synthetic, controlled fixtures only: no licensed observation feed, provider account, "
    "live network, database or Neon connection was used.",
    "No empirical incremental-coverage claim is made; all numbers are demonstration "
    "counters with explicit denominators.",
    "Production-equivalence is false: experimental strategies reuse identity/evidence "
    "concepts without changing the production scheduler or detection path.",
    "Observation sources remain unlicensed/unactivated; source-shaped records are "
    "hand-built and no raw feed data is committed.",
    "No strategy is tuned against the historical rank-49 result; sensitivity K values "
    "are 20/50/100/250 offline ranking depths at a fixed 8-request budget.",
    "Brand relevance uses controlled alias labels; unlabelled entities are excluded "
    "from FP/TN and are not evidence of brand association. Unfilled requested slots "
    "are not observed false positives; end-to-end recall counts labelled positives "
    "with no decision as misses.",
    "Derived identity fields always come from core.identity. Source-supplied values "
    "are retained verbatim for lineage and rejected when they conflict; no global "
    "novelty is claimed from a supplied prior set.",
    "Ownership is treated as a safety gate only; independent compromise is never "
    "suppressed and discovery never assigns maliciousness.",
)


def build_artifact() -> dict[str, Any]:
    benchmark = run_benchmark()
    configs = b.SENSITIVITY_K
    return {
        "schema": "die05a-discovery-metrics-v1",
        "policy_version": POLICY_VERSION,
        "implementation_sha": IMPLEMENTATION_SHA,
        "repo_sha": IMPLEMENTATION_SHA,
        "result_kind": RESULT_KIND,
        "empirical_status": "NOT_CLAIMED",
        "versions": {
            "contract_policy_version": _contract_policy_version(),
            "budget_policy_version": b.POLICY_VERSION,
            "metric_version": m.POLICY_VERSION,
            "runner_policy_version": rn.POLICY_VERSION,
            "replay_policy_version": r.POLICY_VERSION,
            "identity_version": r.IDENTITY_VERSION,
            "evidence_schema_version": r.EVIDENCE_VERSION,
        },
        "budgets": {
            "experimental": b.BudgetLimits().as_dict(),
            "production_generation_cap": b.PRODUCTION_GENERATION_CAP,
            "production_verification_cap": b.PRODUCTION_VERIFICATION_CAP,
            "production_candidate_retention_cap": b.PRODUCTION_CANDIDATE_RETENTION_CAP,
            "sensitivity_ranking_depths": list(configs),
        },
        "strategy_configs": [
            config.as_dict()
            for config in (*rn.equal_budget_configs(), *rn.sensitivity_configs())
        ],
        "demonstration": benchmark["demonstration"],
        "mutation_tests": benchmark["mutation_tests"],
        "accounting": benchmark["accounting"],
        "coverage": benchmark["demonstration"]["coverage"],
        "coverage_reference_policy": m.FROZEN_REFERENCE_POLICY,
        "brand_relevance": benchmark["demonstration"]["brand_relevance"],
        "workload": benchmark["demonstration"]["workload"],
        "temporal": benchmark["demonstration"]["temporal"],
        "benchmark_pass": benchmark["benchmark_pass"],
        "all_mutations_rejected": benchmark["mutations_rejected"],
        "identity_mutations_rejected": benchmark["identity_mutations_rejected"],
        "demonstration_pass": benchmark["demonstration_pass"],
        "limitations": list(LIMITATIONS),
        "live_network": False,
        "provider_activation": False,
        "neon": False,
        "production_change": False,
        "rank_49_tuning": False,
        "deterministic_except_timing": True,
    }


def write_artifact(path: str | Path) -> dict[str, Any]:
    artifact = build_artifact()
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(artifact, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return artifact


__all__ = [
    "IMPLEMENTATION_SHA", "POLICY_VERSION", "RESULT_KIND", "FROZEN_GENERATED",
    "FROZEN_GENERATED_SHA256", "INCREMENTAL_ENTITY", "SNAPSHOT_RECORD",
    "run_controlled_demonstration", "accounting_from_benchmark",
    "validate_claim", "mutation_cases", "identity_mutation_cases",
    "run_mutation_tests", "run_benchmark", "build_artifact", "write_artifact",
    "LIMITATIONS",
]
