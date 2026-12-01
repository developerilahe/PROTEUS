"""Independent frozen-generator comparison.

Variants:
  A production generator + production ranking
  B frozen CP9.2B generator + frozen selected (token_aware) ranking
  C frozen CP9.2B generator + production ranking
  D production generator + frozen selected ranking

Promotion gates are fixed here before any independent result is computed.
"""
from __future__ import annotations

import argparse
import json
import random
import socket
import statistics
import time
import tracemalloc
from pathlib import Path
from typing import Any

from core import permutations as production

from tests.cp92a import dataset as a_dataset
from tests.cp92b import experimental_generator, metrics as b_metrics, ranking

from . import failure, freeze, snapshot

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
DEFAULT_SNAPSHOT = Path(
    __import__("os").environ.get(
        "PROTEUS_CP92C_SNAPSHOT_DIR",
        str(Path(__file__).resolve().parents[2] / "data" / "cp92c" / "raw"),
    )
)
SCHEMA_VERSION = "cp92c-benchmark-1"
REPEATS = 5
BOOTSTRAP_RESAMPLES = 2000
SEED = 42

PROMOTION_GATES = {
    "recall_at_250_improves": True,
    "recall_at_2000_improves": True,
    "ranking_no_unjustified_regression": True,
    "candidate_volume_max_increase_pct": 25,
    "benign_overlap_increase_must_be_explained": True,
    "runtime_max_ratio_vs_production": 2.0,
    "idna_dns_validity_regressions_allowed": 0,
    "determinism_required": True,
    "verification_budget_change_allowed": False,
    "production_scoring_change_allowed": False,
}


class OfflineViolation(RuntimeError):
    pass


def _blocked_connect(*args: Any, **kwargs: Any) -> None:
    raise OfflineViolation("CP9.2C benchmark must not open network connections")


def _pools(samples: list[dict]) -> dict[str, dict]:
    grouped: dict[str, list[str]] = {}
    for item in samples:
        grouped.setdefault(item["official_domain"], []).append(item["domain"])
    return {
        official: {"positives": domains}
        for official, domains in grouped.items()
    }


def _evaluate(
    pools: dict, benign: list[str], generator: str, strategy: str
) -> dict:
    per_brand: list[dict] = []
    for official, data in sorted(pools.items()):
        if generator == "production":
            pool = production.generate(
                official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                rank_by_similarity=True,
            )
        else:
            pool = experimental_generator.generate_experimental(
                official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                rank_by_similarity=False,
            )
        ranked = ranking.apply(pool, official, strategy)
        row = b_metrics.evaluate_pool(ranked, official, data["positives"], benign)
        ranks = [rank for rank in row["ranks"] if rank is not None]
        row["median_rank_of_recovered"] = statistics.median(ranks) if ranks else None
        per_brand.append(row)
    return {"summary": b_metrics.aggregate(per_brand), "per_brand": per_brand}


def _paired_difference(baseline: dict, experimental: dict, metric: str) -> dict:
    """Brand-clustered bootstrap of paired per-brand differences."""
    base_by_brand = {
        row["official_domain"]: row["summary"] if "summary" in row else row
        for row in baseline["per_brand"]
    }
    exp_by_brand = {
        row["official_domain"]: row["summary"] if "summary" in row else row
        for row in experimental["per_brand"]
    }
    brands = sorted(set(base_by_brand) & set(exp_by_brand))
    deltas = []
    for brand in brands:
        a = base_by_brand[brand].get(metric)
        b = exp_by_brand[brand].get(metric)
        if a is not None and b is not None:
            deltas.append((brand, b - a))
    if not deltas:
        return {"brands": 0, "mean_delta": None, "ci95": None}
    rng = random.Random(SEED)
    values = [value for _, value in deltas]
    draws = []
    for _ in range(BOOTSTRAP_RESAMPLES):
        sample = [values[rng.randrange(len(values))] for _ in values]
        draws.append(sum(sample) / len(sample))
    draws.sort()
    return {
        "brands": len(values),
        "mean_delta": sum(values) / len(values),
        "ci95": [draws[int(0.025 * len(draws))], draws[int(0.975 * len(draws)) - 1]],
        "note": "brand-clustered bootstrap; domains from one brand are not "
                "treated as independent observations",
    }


def _performance(pools: dict) -> dict:
    production_times: list[float] = []
    experimental_times: list[float] = []
    ranking_times: list[float] = []
    tracemalloc.start()
    for official in sorted(pools):
        for _ in range(REPEATS):
            start = time.perf_counter()
            production.generate(
                official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                rank_by_similarity=True,
            )
            production_times.append((time.perf_counter() - start) * 1000)
            start = time.perf_counter()
            experimental_generator.generate_experimental(
                official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                rank_by_similarity=False,
            )
            experimental_times.append((time.perf_counter() - start) * 1000)
            pool = experimental_generator.generate_experimental(
                official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                rank_by_similarity=False,
            )
            start = time.perf_counter()
            ranking.apply(pool, official, "token_aware")
            ranking_times.append((time.perf_counter() - start) * 1000)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    def stats(values: list[float]) -> dict:
        ordered = sorted(values)
        return {
            "runs": len(values),
            "median_ms": round(statistics.median(ordered), 3),
            "p95_ms": round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], 3),
        }

    return {
        "repeats_per_brand": REPEATS,
        "production": stats(production_times),
        "experimental": stats(experimental_times),
        "ranking_overhead": stats(ranking_times),
        "peak_memory_kib": round(peak / 1024, 1),
        "note": "local offline measurement, not production latency",
    }


def _gate_assessment(cohorts: dict, performance: dict) -> dict:
    strict = cohorts["strict_lookalikes"]["variants"]
    broader = cohorts["broader_brand_targeted"]["variants"]
    base_strict = strict["A_production"]["summary"]
    exp_strict = strict["B_frozen_full"]["summary"]
    base_broad = broader["A_production"]["summary"]
    exp_broad = broader["B_frozen_full"]["summary"]

    def increase(base: int, experimental: int) -> float | None:
        return ((experimental - base) / base) if base else None

    strict_volume = increase(base_strict["candidate_count"], exp_strict["candidate_count"])
    broad_volume = increase(base_broad["candidate_count"], exp_broad["candidate_count"])
    runtime_ratio = (
        performance["experimental"]["median_ms"] / performance["production"]["median_ms"]
    )
    checks = {
        "recall_at_250_improves": (
            (exp_strict["recall_at_250"]["recall"] or 0)
            > (base_strict["recall_at_250"]["recall"] or 0)
        ),
        "recall_at_2000_improves": (
            (exp_strict["recall_at_2000"]["recall"] or 0)
            > (base_strict["recall_at_2000"]["recall"] or 0)
        ),
        "candidate_volume_strict_within_25pct": (
            strict_volume is not None
            and strict_volume * 100 <= PROMOTION_GATES["candidate_volume_max_increase_pct"]
        ),
        "candidate_volume_broad_within_25pct": (
            broad_volume is not None
            and broad_volume * 100 <= PROMOTION_GATES["candidate_volume_max_increase_pct"]
        ),
        "benign_overlap_no_unexplained_increase": (
            exp_broad["benign_overlap"] <= base_broad["benign_overlap"]
        ),
        "runtime_ratio_ok": runtime_ratio <= PROMOTION_GATES["runtime_max_ratio_vs_production"],
        "validity_no_regression": (
            exp_broad["invalid_candidates"] <= base_broad["invalid_candidates"]
            and exp_broad["duplicate_candidates"] <= base_broad["duplicate_candidates"]
        ),
    }
    passed = [name for name, ok in checks.items() if ok]
    failed = [name for name, ok in checks.items() if not ok]
    return {
        "checks": checks,
        "strict_candidate_volume_increase_pct": strict_volume,
        "broad_candidate_volume_increase_pct": broad_volume,
        "runtime_ratio": runtime_ratio,
        "passed": passed,
        "failed": failed,
        "recommendation": (
            "READY FOR OWNER REVIEW" if not failed else "REQUIRES FURTHER IMPROVEMENT"
        ),
        "note": "provisional engineering gates, not owner-approved production "
                "acceptance criteria",
    }


def run_offline(snapshot_dir: Path, cp92a_data_dir: Path) -> dict:
    verification = freeze.verify()
    original_connect = socket.socket.connect
    original_create = socket.create_connection
    socket.socket.connect = _blocked_connect  # type: ignore[assignment]
    socket.create_connection = _blocked_connect  # type: ignore[assignment]
    try:
        loaded = snapshot.load(
            snapshot_dir / "independent_snapshot.json",
            cp92a_data_dir=cp92a_data_dir,
        )
        cohorts = {
            "strict_lookalikes": loaded["strict_samples"],
            "broader_brand_targeted": loaded["samples"],
        }
        results: dict[str, dict] = {}
        for name, samples in cohorts.items():
            pools = _pools(samples)
            variants = {
                "A_production": _evaluate(pools, loaded["benign_domains"],
                                          "production", "production"),
                "B_frozen_full": _evaluate(pools, loaded["benign_domains"],
                                           "experimental", "token_aware"),
                "C_frozen_generation": _evaluate(pools, loaded["benign_domains"],
                                                 "experimental", "production"),
                "D_frozen_ranking": _evaluate(pools, loaded["benign_domains"],
                                              "production", "token_aware"),
            }
            results[name] = {
                "positive_samples": len(samples),
                "brands": len(pools),
                "variants": variants,
                "paired_differences": {
                    "recall_at_250": _paired_difference(
                        variants["A_production"], variants["B_frozen_full"],
                        "recall_at_250",
                    ),
                    "recall_at_2000": _paired_difference(
                        variants["A_production"], variants["B_frozen_full"],
                        "recall_at_2000",
                    ),
                },
            }
        strict_pools = _pools(loaded["strict_samples"])
        experimental_domains = {
            official: {
                item.domain for item in experimental_generator.generate_experimental(
                    official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                    rank_by_similarity=False,
                )
            }
            for official in strict_pools
        }
        failures = failure.analyse(
            loaded["strict_samples"], experimental_domains, cohort="strict_lookalikes"
        )
        performance = _performance(_pools(loaded["samples"]))
        gates = _gate_assessment(results, performance)
    finally:
        socket.socket.connect = original_connect  # type: ignore[assignment]
        socket.create_connection = original_create  # type: ignore[assignment]

    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint": "CP9.2C",
        "mode": "offline-independent-approved-dataset",
        "freeze": verification,
        "dataset": {
            key: value for key, value in loaded.items()
            if key not in {"samples", "strict_samples", "benign_domains"}
        },
        "promotion_gates": PROMOTION_GATES,
        "gate_assessment": gates,
        "cohorts": results,
        "failure_analysis": failures,
        "performance": performance,
        "claims": {
            "generator_tuned_on_independent_data": False,
            "independent_held_out": False,
            "reason_not_held_out": "brand reference and eligibility were defined "
                                   "after dataset discovery; single frozen "
                                   "dataset and small strict cohort",
            "production_generator_changed": False,
            "production_scoring_changed": False,
        },
    }


def run(snapshot_dir: Path | None = None, cp92a_data_dir: Path | None = None) -> dict:
    return run_offline(
        snapshot_dir or DEFAULT_SNAPSHOT,
        cp92a_data_dir or a_dataset.DEFAULT_DATA_DIR,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-dir", type=Path, default=DEFAULT_SNAPSHOT)
    parser.add_argument("--cp92a-data-dir", type=Path,
                        default=a_dataset.DEFAULT_DATA_DIR)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run_offline(args.snapshot_dir, args.cp92a_data_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    summary = {
        name: {
            variant: {
                "recall_at_250": value["summary"]["recall_at_250"]["recall"],
                "recall_at_2000": value["summary"]["recall_at_2000"]["recall"],
                "mrr": value["summary"]["mrr"],
                "candidates": value["summary"]["candidate_count"],
                "benign_overlap": value["summary"]["benign_overlap"],
            }
            for variant, value in cohort["variants"].items()
        }
        for name, cohort in payload["cohorts"].items()
    }
    print(json.dumps({
        "freeze": payload["freeze"],
        "dataset": {
            "accepted": payload["dataset"]["eligibility"]["accepted"],
            "strict": payload["dataset"]["eligibility"]["strict_lookalikes"],
            "brands": payload["dataset"]["eligibility"]["brand_count"],
            "snapshot_sha256": payload["dataset"]["file_sha256"],
        },
        "cohorts": summary,
        "performance": payload["performance"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
