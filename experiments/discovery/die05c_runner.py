"""DIE-05C comparative discovery experiment (offline, additive).

Executes source contribution (D0/D1/D2 at one shared scheduler and identical
effective budgets) and scheduler ablations (D2 baseline, D3 source-diverse,
D4 evidence-aware, D5 hybrid on the identical frozen union). No live provider,
DNSniffer raw data, Neon, credential, production integration or scoring change
is involved. Label-dependent precision/recall stay UNKNOWN.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import time
import tracemalloc
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import brand_matching as bm
from . import corpus as dc
from . import die05c_config as cfg
from . import die05c_metrics as cm
from . import die05c_scheduler as sch
from . import normalization as nz
from . import replay as rp
from . import runner as rn

POLICY_VERSION = "die05c-runner-v1"
SCHEMA_RESULTS = "die05c-results-v1"
ARTIFACT_NAMES = (
    "die05c_frozen_config", "die05c_candidate_funnel",
    "die05c_per_brand_metrics", "die05c_source_ablations",
    "die05c_scheduler_ablations", "die05c_performance",
    "die05c_source_selection",
)


@lru_cache(maxsize=None)
def match_score(entity: str) -> tuple[float, bool]:
    """Frozen M4 decision for one canonical entity: (score, abstained)."""
    scores = bm.match(entity, dc.BRANDS, bm.M4)
    return (max(scores.values()) if scores else 0.0, not bool(scores))


@lru_cache(maxsize=1)
def _observation_rows() -> tuple[tuple[dict[str, Any], Any, bool, str], ...]:
    """Raw record, candidate, gate result and reject reason for every record."""
    rows: list[tuple[dict[str, Any], Any, bool, str]] = []
    for record, candidate in rn.observed_rows():
        ok, reason = rn.observation_gate(candidate, record)
        rows.append((record, candidate, ok, reason))
    return tuple(rows)


@lru_cache(maxsize=1)
def _generated() -> tuple[Any, ...]:
    return rn.generated_population()


@dataclass(frozen=True, slots=True)
class ArmData:
    arm: str
    strategy: str
    candidates: tuple[Any, ...]
    ranked: tuple[str, ...]
    source_entities: frozenset[str]
    raw_records: int
    parsed_records: int
    observation_records: int
    eligible_observations: int
    deduplicated_candidates: int
    matched_candidates: int
    abstained_candidates: int
    duplicate_records: int
    layers: Mapping[str, Any]
    gate_rejections: Mapping[str, int]

    @property
    def considered_candidates(self) -> int:
        return self.deduplicated_candidates


def _views(candidates: Sequence[Any], evidence: Mapping[str, int]) -> list[Any]:
    views = []
    for candidate in candidates:
        entity = candidate.entity
        score, _ = match_score(entity)
        views.append(sch.build_view(
            entity=entity,
            source_id=candidate.source_id,
            origin=candidate.origin,
            relevance_score=score,
            evidence_count=evidence.get(entity, 0),
        ))
    return views


def build_arm(
    arm: str,
    strategy: str,
    *,
    generated: Sequence[Any],
    eligible_observed: Mapping[str, Any],
    evidence: Mapping[str, int],
    raw_records: int,
    parse_failures: int,
    observation_records: int,
    gate_rejections: Mapping[str, int],
) -> ArmData:
    if arm == "D0_GENERATION_ONLY":
        pool_entities = {item.entity for item in generated}
        source_entities = frozenset(pool_entities)
    elif arm == "D1_OBSERVATION_ONLY":
        pool_entities = set(eligible_observed)
        source_entities = frozenset(eligible_observed)
    else:
        pool_entities = {item.entity for item in generated} | set(eligible_observed)
        source_entities = frozenset(pool_entities)

    deduplicated = sorted(pool_entities)
    matched = [entity for entity in deduplicated if match_score(entity)[0] > 0.0]
    abstained = len(deduplicated) - len(matched)
    candidates_by_entity = {
        item.entity: item for item in generated
    }
    candidates_by_entity.update(eligible_observed)
    matched_candidates = tuple(candidates_by_entity[entity] for entity in matched)
    ranked = tuple(sch.rank_views(_views(matched_candidates, evidence), strategy))

    normalized = [nz.normalize_entity(entity) for entity in deduplicated]
    layers = cm.identity_layers(raw_records, observation_records, normalized)
    duplicate_records = max(0, raw_records - len(pool_entities))
    return ArmData(
        arm=arm,
        strategy=strategy,
        candidates=tuple(matched_candidates),
        ranked=ranked,
        source_entities=source_entities,
        raw_records=raw_records,
        parsed_records=raw_records - parse_failures,
        observation_records=observation_records,
        eligible_observations=0 if arm == "D0_GENERATION_ONLY" else len(eligible_observed),
        deduplicated_candidates=len(deduplicated),
        matched_candidates=len(matched),
        abstained_candidates=abstained,
        duplicate_records=duplicate_records,
        layers=layers,
        gate_rejections=dict(sorted(gate_rejections.items())),
    )


def build_arms() -> dict[str, ArmData]:
    """Build all five arms from one frozen corpus and one frozen union."""
    generated = _generated()
    rows = _observation_rows()
    eligible: dict[str, Any] = {}
    evidence: dict[str, int] = {}
    gate_rejections: Counter[str] = Counter()
    for record, candidate, ok, reason in rows:
        if ok:
            eligible.setdefault(candidate.entity, candidate)
            lineage = str(record.get("upstream_source_id") or record.get("source_id") or "")
            evidence.setdefault(candidate.entity, set()).add(lineage)  # type: ignore[assignment]
        else:
            gate_rejections[reason] += 1
    lineages: dict[str, int] = {
        entity: len(group) for entity, group in evidence.items()  # type: ignore[union-attr]
    }
    parse_failures = sum(1 for _record, candidate, _ok, _reason in rows
                         if getattr(candidate, "malformed", False))
    observation_records = len(rows)
    generated_count = len(generated)
    arms: dict[str, ArmData] = {}
    for arm in cfg.SOURCE_CONTRIBUTION_ARMS:
        if arm == "D0_GENERATION_ONLY":
            raw = generated_count
            obs_records = 0
        elif arm == "D1_OBSERVATION_ONLY":
            raw = observation_records
            obs_records = observation_records
        else:
            raw = generated_count + observation_records
            obs_records = observation_records
        arms[arm] = build_arm(
            arm, sch.SOURCE_NEUTRAL, generated=generated,
            eligible_observed=eligible, evidence=lineages,
            raw_records=raw, parse_failures=parse_failures,
            observation_records=obs_records, gate_rejections=gate_rejections,
        )
    for arm, strategy in (
        ("D2_BASELINE", sch.D2_BASELINE),
        ("D3_SOURCE_DIVERSE", sch.D3_SOURCE_DIVERSE),
        ("D4_EVIDENCE_AWARE", sch.D4_EVIDENCE_AWARE),
        ("D5_HYBRID", sch.D5_HYBRID),
    ):
        arms[arm] = build_arm(
            arm, strategy, generated=generated,
            eligible_observed=eligible, evidence=lineages,
            raw_records=generated_count + observation_records,
            parse_failures=parse_failures,
            observation_records=observation_records,
            gate_rejections=gate_rejections,
        )
    return arms


def _comparison(arms: Mapping[str, ArmData], arm: str) -> tuple[str, tuple[str, ...]]:
    """Return the comparison arm name and its full deterministic ranking.

    Each K slices this ranking to that depth before computing overlap or
    displacement; a deeper ranking is never used as the K comparison set.
    """
    if arm == "D0_GENERATION_ONLY":
        return "D1_OBSERVATION_ONLY@K", arms["D1_OBSERVATION_ONLY"].ranked
    if arm == "D1_OBSERVATION_ONLY":
        return "D0_GENERATION_ONLY@K", arms["D0_GENERATION_ONLY"].ranked
    if arm == "D2_UNION":
        return "D0_GENERATION_ONLY@K", arms["D0_GENERATION_ONLY"].ranked
    return "D2_BASELINE@K", arms["D2_BASELINE"].ranked


def _arm_report(arms: Mapping[str, ArmData], arm: str) -> dict[str, Any]:
    data = arms[arm]
    comparison_name, comparison_ranked = _comparison(arms, arm)
    per_k: dict[str, Any] = {}
    for k in cfg.K_VALUES:
        top_k = data.ranked[:k]
        hostnames = set()
        for entity in top_k:
            canonical = nz.normalize_entity(entity).canonical_hostname
            if canonical:
                hostnames.add(canonical)
        per_k[str(k)] = {
            "funnel": cm.k_funnel(
                raw_records=data.raw_records,
                parsed_records=data.parsed_records,
                observation_records=data.observation_records,
                eligible_observations=data.eligible_observations,
                canonical_hostnames=len(hostnames),
                matched_candidates=data.matched_candidates,
                deduplicated_candidates=data.deduplicated_candidates,
                top_k=top_k, k=k,
                verification_slots=cfg.EFFECTIVE_BUDGETS["verification"],
            ),
            "metrics": cm.k_metrics(
                top_k=top_k, source_entities=data.source_entities,
                comparison_top_k=frozenset(comparison_ranked[:k]),
                matched_candidates=data.matched_candidates,
                considered_candidates=data.considered_candidates,
                abstained_candidates=data.abstained_candidates,
                k=k, duplicate_records=data.duplicate_records,
                raw_records=data.raw_records,
            ),
        }
    return {
        "arm": arm,
        "scheduler": data.strategy,
        "scheduler_definition": sch.STRATEGY_DEFINITIONS[data.strategy],
        "budgets": dict(cfg.EFFECTIVE_BUDGETS),
        "counts": {
            "raw_records": data.raw_records,
            "parsed_records": data.parsed_records,
            "observation_records": data.observation_records,
            "eligible_observations": data.eligible_observations,
            "deduplicated_candidates": data.deduplicated_candidates,
            "matched_candidates": data.matched_candidates,
            "abstained_candidates": data.abstained_candidates,
            "retained_at_250": len(data.ranked[:250]),
            "selected_for_verification": len(data.ranked[:8]),
            "duplicate_records": data.duplicate_records,
        },
        "gate_rejections": data.gate_rejections,
        "identity_layers": data.layers,
        "comparison_set": comparison_name,
        "selected_for_verification": list(data.ranked[:8]),
        "at_k": per_k,
        "classification": "NO_THREAT_VERDICT",
        "label_dependent_metrics_status": "UNKNOWN",
    }


def candidate_funnel_artifact(arms: Mapping[str, ArmData], config_hash: str,
                              reports: Mapping[str, Mapping[str, Any]] | None = None) -> dict[str, Any]:
    reports = reports or {arm: _arm_report(arms, arm) for arm in sorted(arms)}
    return {
        "schema": "die05c-candidate-funnel-v1",
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config_hash,
        "result_kind": "synthetic",
        "empirical_status": "NOT_CLAIMED",
        "production_relevant_k": cfg.PRODUCTION_RELEVANT_K,
        "diagnostic_k_values": list(cfg.DIAGNOSTIC_K_VALUES),
        "unfilled_slots_counted_as_false_positives": False,
        "known_limitations": [
            "The inherited DIE-05B M4 matcher scores authorized_context assets at 1.0; "
            "they can occupy top-K slots. Matching is not ownership, discovery "
            "authorization or maliciousness; no matcher weight was changed.",
            "Only K=8 is production relevant. K=20/50/100/250 are offline diagnostic "
            "ranking depths and never raise requests, inspections, observations or IP caps.",
            "All retained sets are synthetic-controlled; independent labels are absent "
            "and all label-dependent metrics are UNKNOWN, never zero.",
            "Source contribution is measured with one source-neutral scheduler so no arm "
            "receives a source-specific ranking advantage.",
        ],
        "arms": {arm: reports[arm] for arm in sorted(arms)},
        "live_network": False,
        "provider_activation": False,
        "neon": False,
        "production_change": False,
        "rank_49_tuning": False,
        "classification": "NO_THREAT_VERDICT",
    }


def source_ablations_artifact(arms: Mapping[str, ArmData], config_hash: str,
                              reports: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    d0 = arms["D0_GENERATION_ONLY"]
    d1 = arms["D1_OBSERVATION_ONLY"]
    d2 = arms["D2_UNION"]
    union = d0.source_entities | d1.source_entities
    overlap = d0.source_entities & d1.source_entities
    return {
        "schema": "die05c-source-ablations-v1",
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config_hash,
        "shared_scheduler": sch.SOURCE_NEUTRAL,
        "source_neutral_representation": cfg.SOURCE_NEUTRAL_REPRESENTATION,
        "identical_effective_budgets": all(
            len(arms[arm].ranked[:cfg.EFFECTIVE_BUDGETS["verification"]]) == 8
            and reports[arm]["counts"]["retained_at_250"] <= cfg.EFFECTIVE_BUDGETS["retention"]
            for arm in cfg.SOURCE_CONTRIBUTION_ARMS
        ),
        "effective_budgets": dict(cfg.EFFECTIVE_BUDGETS),
        "generation_budget_note": (
            "generation=2000 is the per-brand frozen generator cap already used by "
            "core.permutations.generate; the six frozen brand profiles yield "
            f"{len(d0.source_entities)} distinct generated entities in total"
        ),
        "arms": [arm for arm in cfg.SOURCE_CONTRIBUTION_ARMS],
        "source_population": {
            "d0_entities": len(d0.source_entities),
            "d1_entities": len(d1.source_entities),
            "union_entities": len(union),
            "overlap_entities": len(overlap),
            "overlap_jaccard": cm.measured_ratio(
                "source_overlap_jaccard", len(overlap), len(union),
                unit="candidate-entity",
                denominator_policy="union of distinct D0 and D1 entities",
            ),
            "incremental_d1_not_d0": len(d1.source_entities - d0.source_entities),
        },
        "volume_deltas": {
            "d2_minus_d0_matched": len(d2.candidates) - len(d0.candidates),
            "d2_minus_d1_matched": len(d2.candidates) - len(d1.candidates),
            "denominator_policy": "distinct matched candidates before ranking",
        },
        "displacement_at_8": cm.measured_ratio(
            "d0_displaced_by_d2_at_8",
            len(set(d0.ranked[:8]) - set(d2.ranked[:8])), len(d0.ranked[:8]),
            unit="candidate-entity", denominator_policy="D0 entities retained at K=8",
        ),
        "at_k": {
            arm: {
                str(k): {
                    "retained": len(arms[arm].ranked[:k]),
                    "verification_slots": len(arms[arm].ranked[:8]),
                    "metrics": reports[arm]["at_k"][str(k)]["metrics"],
                }
                for k in cfg.K_VALUES
            }
            for arm in cfg.SOURCE_CONTRIBUTION_ARMS
        },
        "label_dependent_metrics": cm.label_dependent_block(),
        "classification": "NO_THREAT_VERDICT",
        "data_kind": "SYNTHETIC_CONTROLLED",
    }


def scheduler_ablations_artifact(arms: Mapping[str, ArmData], config_hash: str,
                                 reports: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    union_sha = hashlib.sha256(
        "\n".join(sorted(arms["D2_BASELINE"].source_entities)).encode("utf-8")
    ).hexdigest()
    arms_report: dict[str, Any] = {}
    for arm in cfg.SCHEDULER_ARMS:
        ranked = arms[arm].ranked
        arms_report[arm] = {
            "scheduler": arms[arm].strategy,
            "definition": sch.STRATEGY_DEFINITIONS[arms[arm].strategy],
            "identical_union_sha256": union_sha,
            "identical_effective_budgets": dict(cfg.EFFECTIVE_BUDGETS),
            "selected_for_verification": list(ranked[:8]),
            "at_k": {
                str(k): {
                    "retained": len(ranked[:k]),
                    "verification_slots": len(ranked[:8]),
                    "displacement_vs_baseline": cm.measured_ratio(
                        "displacement_vs_baseline",
                        len(set(arms["D2_BASELINE"].ranked[:k]) - set(ranked[:k])),
                        len(set(arms["D2_BASELINE"].ranked[:k])),
                        unit="candidate-entity",
                        denominator_policy="D2 baseline entities retained at this K",
                        extra={"k": k},
                    ),
                    "metrics": reports[arm]["at_k"][str(k)]["metrics"],
                }
                for k in cfg.K_VALUES
            },
        }
    return {
        "schema": "die05c-scheduler-ablations-v1",
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config_hash,
        "union_sha256": union_sha,
        "union_entities": len(arms["D2_BASELINE"].source_entities),
        "held_out_labels_used_in_selection": False,
        "selection_projection": "entity, source_id, origin, M4 relevance, evidence lineage count",
        "arms": arms_report,
        "label_dependent_metrics": cm.label_dependent_block(),
        "classification": "NO_THREAT_VERDICT",
        "data_kind": "SYNTHETIC_CONTROLLED",
    }


def per_brand_metrics_artifact(arms: Mapping[str, ArmData], config_hash: str) -> dict[str, Any]:
    brands: dict[str, Any] = {}
    for brand in dc.BRANDS:
        brand_id = brand.brand_id
        relevant_entities = {
            entity for entity, label in dc.REFERENCE_LABELS.get(brand_id, {}).items()
            if label == dc.LABEL_RELEVANT
        }
        considered = {
            entity for entity in arms["D2_UNION"].source_entities
            if entity.startswith(brand.primary_domain.split(".", 1)[0])
        }
        retained_8 = set(arms["D2_UNION"].ranked[:8]) & considered
        brands[brand_id] = {
            "brand_profile_sha256": hashlib.sha256(
                json.dumps({
                    "brand_id": brand.brand_id,
                    "primary_name": brand.primary_name,
                    "primary_domain": brand.primary_domain,
                    "aliases": list(brand.aliases),
                }, sort_keys=True).encode("utf-8")
            ).hexdigest(),
            "candidate_volume": len(considered),
            "source_coverage_at_8": cm.measured_ratio(
                "source_coverage_at_8", len(retained_8), len(considered),
                unit="candidate-entity",
                denominator_policy="distinct D2 candidates attributed to this brand core",
            ),
            "abstention": cm.measured_ratio(
                "abstention", sum(1 for entity in considered if match_score(entity)[1]),
                len(considered), unit="candidate-entity",
                denominator_policy="distinct D2 candidates attributed to this brand core",
            ),
            "relevant_fixture_entities": len(relevant_entities),
            "label_dependent_metrics": cm.label_dependent_block(brand_id=brand_id),
            "note": (
                "relevant_fixture_entities are synthetic controlled reference labels "
                "from the frozen corpus, NOT independent held-out labels; they are "
                "never used for precision/recall or selection"
            ),
        }
    return {
        "schema": "die05c-per-brand-metrics-v1",
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config_hash,
        "brands": brands,
        "label_dependent_metrics": cm.label_dependent_block(),
        "classification": "NO_THREAT_VERDICT",
        "data_kind": "SYNTHETIC_CONTROLLED",
    }


def _timed(fn: Any, *, cache_clear: Any | None = None) -> dict[str, Any]:
    if cache_clear is not None:
        cache_clear()
    started = time.perf_counter()
    result = fn()
    seconds = time.perf_counter() - started
    return {"seconds": seconds, "result": result}


def _resume_check() -> dict[str, Any]:
    """Real, bounded streaming resume on a synthetic NRD-shaped fixture."""
    from experiments.discovery.adapters import RunStatus, StreamLimits
    from experiments.discovery.adapters import nrd_sample as nrd

    approved = Path("C:/Users/hm/AppData/Local/Temp/opencode")
    if not approved.is_dir():
        approved = Path(tempfile.gettempdir())
    records = [
        {
            "domain": f"die05c{i}.example.com",
            "source_record_id": f"die05c-{i:06d}",
            "snapshot_date": dc.SNAPSHOT_CUTOFF,
            "registration_date": "2026-11-28T09:00:00Z",
            "tld": "com",
        }
        for i in range(7)
    ]
    with tempfile.TemporaryDirectory(prefix="die05c-", dir=approved) as folder:
        root = Path(folder)
        source = root / "source.json"
        source.write_text(json.dumps(records), encoding="utf-8")
        full_out = root / "full.jsonl"
        full = nrd.stream_snapshot(
            source, full_out, limits=StreamLimits(max_records_per_batch=3)
        )
        boundary = full.batches[1]
        checkpoint = {
            "policy_version": full.checkpoint["policy_version"],
            "records_consumed": boundary.end_record,
            "input_sha256": boundary.input_sha256,
        }
        resumed_out = root / "resumed.jsonl"
        resumed = nrd.stream_snapshot(source, resumed_out, resume_from=checkpoint)
        bad_out = root / "bad.jsonl"
        bad = nrd.stream_snapshot(
            source, bad_out, resume_from=dict(checkpoint, input_sha256="0" * 64)
        )
        return {
            "data_kind": "SYNTHETIC_CONTROLLED",
            "input_records": len(records),
            "full_status": full.status.value,
            "full_candidates": full.counts["candidates"],
            "resumed_status": resumed.status.value,
            "resumed_records_consumed": resumed.checkpoint["records_consumed"],
            "resumed_lines": len(resumed_out.read_text(encoding="utf-8").splitlines()),
            "bad_checkpoint_status": bad.status.value,
            "pass": bool(
                full.status is RunStatus.COMPLETE
                and resumed.status is RunStatus.COMPLETE
                and resumed.checkpoint["records_consumed"] == len(records)
                and resumed_lines_equal(full_out, resumed_out)
                and bad.status is RunStatus.FAILED
            ),
        }


def resumed_lines_equal(first: Path, second: Path) -> bool:
    combined = first.read_text(encoding="utf-8").splitlines()
    suffix = second.read_text(encoding="utf-8").splitlines()
    return combined[-len(suffix):] == suffix if suffix else True


def performance_artifact(arms: Mapping[str, ArmData], config_hash: str,
                         reports: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Measured on the available synthetic corpus; no extrapolation."""
    union_entities = sorted(arms["D2_BASELINE"].source_entities)
    rows = _observation_rows()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    baseline = tracemalloc.get_traced_memory()[0] if tracing else 0

    parse = _timed(lambda: [rp.parse_snapshot_record(record) for record, *_ in rows])
    canonicalize = _timed(lambda: [nz.normalize_entity(entity) for entity in union_entities])
    match = _timed(
        lambda: [match_score(entity) for entity in union_entities],
        cache_clear=match_score.cache_clear,
    )
    rank = _timed(lambda: [
        sch.rank_views(_views(tuple(arms[arm].candidates), {}), arms[arm].strategy)
        for arm in cfg.SCHEDULER_ARMS
    ])
    _, peak = tracemalloc.get_traced_memory()
    if not tracing:
        tracemalloc.stop()

    def throughput(measured: dict[str, Any], count: int) -> dict[str, Any]:
        seconds = float(measured["seconds"])
        return {
            "records": count,
            "seconds_local": round(seconds, 6),
            "records_per_second_local": round(count / seconds, 3) if seconds > 0 else None,
            "cache_state": "cold" if measured is match else "as-executed",
        }

    input_bytes = sum(
        len(json.dumps(record, sort_keys=True, ensure_ascii=True).encode("utf-8"))
        for record, *_ in rows
    ) + sum(len(entity.encode("utf-8")) for entity in union_entities)
    output_bytes = len(json.dumps(candidate_funnel_artifact(arms, config_hash, reports),
                                  sort_keys=True, ensure_ascii=True).encode("utf-8"))
    resume = _resume_check()

    from . import experiments as die05a

    replay_report = rp.replay_snapshots(
        [die05a.SNAPSHOT_RECORD], selected=(die05a.INCREMENTAL_ENTITY,)
    )
    replay_check = {
        "data_kind": "PERMITTED_HISTORICAL_REGRESSION",
        "fixture": "committed DIE-05A snapshot and frozen generated regression cohort",
        "source_records": replay_report.counts["snapshot_input"],
        "candidates": replay_report.counts["combined_population"],
        "classification": "NO_THREAT_VERDICT",
        "pass": bool(
            replay_report.counts["snapshot_input"] == 1
            and replay_report.counts["combined_population"] == 1
            and replay_report.classifications[0]["threat_verdict"] == "NO_THREAT_VERDICT"
        ),
    }
    measured = {
        "parse": throughput(parse, len(rows)),
        "canonicalize": throughput(canonicalize, len(union_entities)),
        "match": throughput(match, len(union_entities)),
        "rank": {**throughput(rank, len(cfg.SCHEDULER_ARMS)),
                 "note": "one ranking pass per scheduling arm including label-free view construction"},
        "peak_memory_bytes_local": max(0, peak - baseline),
        "input_bytes": input_bytes,
        "output_bytes": output_bytes,
        "data_sizes": {
            "observation_records": len(rows),
            "generated_entities": len(_generated()),
            "union_entities": len(union_entities),
        },
        "resume_correctness": resume,
        "historical_regression_replay": replay_check,
    }
    normalized = dict(measured)
    normalized["parse"] = {**measured["parse"], "seconds_local": "normalized:platform-dependent",
                           "records_per_second_local": "normalized:platform-dependent"}
    normalized["canonicalize"] = {**measured["canonicalize"],
                                  "seconds_local": "normalized:platform-dependent",
                                  "records_per_second_local": "normalized:platform-dependent"}
    normalized["match"] = {**measured["match"], "seconds_local": "normalized:platform-dependent",
                           "records_per_second_local": "normalized:platform-dependent"}
    normalized["rank"] = {**measured["rank"], "seconds_local": "normalized:platform-dependent",
                          "records_per_second_local": "normalized:platform-dependent"}
    normalized["peak_memory_bytes_local"] = "normalized:platform-dependent"
    return {
        "schema": "die05c-performance-v1",
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config_hash,
        "data_classification": {
            "primary_corpus": "SYNTHETIC_CONTROLLED",
            "resume_fixture": "SYNTHETIC_CONTROLLED",
            "historical_regression_cohort": "PERMITTED_HISTORICAL_REGRESSION",
            "dnsniffer_raw_data_reused": False,
        },
        "measured_local": measured,
        "deterministic_view": normalized,
        "runs_complete": True,
        "incomplete_runs": [],
        "extrapolation": "NOT_PERFORMED",
        "note": (
            "Timings and peak memory are local measurements on the available "
            "synthetic corpus only; no production volume, provider latency or "
            "cost is inferred. Resume correctness is measured on a bounded "
            "synthetic NRD-shaped fixture."
        ),
    }


GATE_MEANINGS = {
    "G3-B": "source/license approval (licensed source and exact permission cell)",
    "G3-C": "incremental coverage measured with independent labels",
    "G4": "equal-budget production improvement (and lineage/idempotency)",
}


def source_selection_artifact(config_hash: str, config: Mapping[str, Any]) -> dict[str, Any]:
    from .source_registry import SOURCES

    candidates = [
        {
            "source_id": spec.source_id,
            "category": spec.category,
            "offline_only": spec.offline_only,
            "license_status": spec.license_status,
            "status": "CANDIDATE_ONLY",
        }
        for spec in sorted(SOURCES.values(), key=lambda item: item.source_id)
    ]
    return {
        "schema": "die05c-source-selection-v1",
        "policy_version": POLICY_VERSION,
        "frozen_config_sha256": config_hash,
        "decision": "NO_SELECTION",
        "decision_reasons": [
            "no licensed source for the exact intended use (G3-B not passed)",
            "no independent label set; precision/recall and incremental labelled coverage UNKNOWN",
            "equal-budget comparison is synthetic-controlled only, not a production improvement",
            "no production discovery integration and no lineage/idempotency gate evidence",
            "DNSniffer raw data reuse not permitted and not used",
        ],
        "gates": {
            "G3-B": {
                "meaning": GATE_MEANINGS["G3-B"],
                "status": "NOT_PASSED",
                "reason": "all source rights UNRESOLVED; no written exact-use permission",
            },
            "G3-C": {
                "meaning": GATE_MEANINGS["G3-C"],
                "status": "NOT_PASSED",
                "reason": "independent labels blocked; unknown metrics never reported as zero",
            },
            "G4": {
                "meaning": GATE_MEANINGS["G4"],
                "status": "NOT_PASSED",
                "reason": "synthetic equal-budget ablation only; no production improvement measured",
            },
        },
        "candidate_sources": candidates,
        "evidence_artifacts": list(ARTIFACT_NAMES),
        "owner_decisions": "PENDING",
        "data_restrictions": dict(config["restrictions"]),
        "classification": "NO_THREAT_VERDICT",
        "result_kind": "synthetic",
        "empirical_status": "BLOCKED",
    }


def run_evaluation(expected_sha256: str) -> dict[str, dict[str, Any]]:
    """Freeze-check first, then evaluate; artifacts are built once."""
    config = cfg.freeze_config()
    cfg.assert_frozen_hash(config, expected_sha256)
    config_hash = config["sha256"]
    arms = build_arms()
    reports = {arm: _arm_report(arms, arm) for arm in sorted(arms)}
    return {
        "die05c_frozen_config": config,
        "die05c_candidate_funnel": candidate_funnel_artifact(arms, config_hash, reports),
        "die05c_per_brand_metrics": per_brand_metrics_artifact(arms, config_hash),
        "die05c_source_ablations": source_ablations_artifact(arms, config_hash, reports),
        "die05c_scheduler_ablations": scheduler_ablations_artifact(arms, config_hash, reports),
        "die05c_performance": performance_artifact(arms, config_hash, reports),
        "die05c_source_selection": source_selection_artifact(config_hash, config),
    }


def write_artifacts(destination: Path, artifacts: Mapping[str, Mapping[str, Any]]) -> list[Path]:
    destination.mkdir(parents=True, exist_ok=True)
    written = []
    for name in ARTIFACT_NAMES:
        path = destination / f"{name}.json"
        path.write_text(
            json.dumps(artifacts[name], indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        written.append(path)
    return written


__all__ = [
    "POLICY_VERSION", "SCHEMA_RESULTS", "ARTIFACT_NAMES", "match_score",
    "build_arms", "ArmData", "candidate_funnel_artifact", "source_ablations_artifact",
    "scheduler_ablations_artifact", "per_brand_metrics_artifact", "performance_artifact",
    "source_selection_artifact", "run_evaluation", "write_artifacts", "GATE_MEANINGS",
]
