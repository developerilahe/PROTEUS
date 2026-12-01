"""Controlled CP9.2B comparison runner.

Variants:
  A production generator + production ranking
  B experimental generator + production ranking
  C production candidate pool + best experimental ranking
  D experimental generator + best experimental ranking

All runs are offline. The ranking choice is made on development brands only;
the evaluation-brand partition is reported separately and remains exploratory
because CP9.2A already inspected the same positive cohort.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import socket
import statistics
import time
import tracemalloc
from pathlib import Path
from typing import Any

from core import permutations as production

from tests.cp92a import candidate_eval, dataset, evidence_eval

from . import experimental_generator, failure_analysis, metrics, ranking

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
SCHEMA_VERSION = "cp92b-benchmark-1"
REPEATS = 10


class OfflineViolation(RuntimeError):
    pass


def _blocked_connect(*args: Any, **kwargs: Any) -> None:
    raise OfflineViolation("CP9.2B benchmark must not open network connections")


def _split(official: str) -> str:
    digest = hashlib.sha256(official.encode("utf-8")).hexdigest()
    return "evaluation" if int(digest[:8], 16) % 4 == 0 else "development"


def _build_pools(brands: dict[str, list[str]], benign: dict[str, list[str]]) -> dict:
    pools: dict[str, dict[str, list]] = {}
    for official in sorted(brands):
        prod = production.generate(
            official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
            rank_by_similarity=True,
        )
        experimental = experimental_generator.generate_experimental(
            official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
            rank_by_similarity=False,
        )
        pools[official] = {
            "production": prod,
            "experimental": experimental,
            "positives": brands[official],
            "benign": benign.get(official, []),
        }
    return pools


def _measure(pools: dict, strategy: str, generator: str, positive_cohort: dict) -> dict:
    per_brand = []
    for official, data in pools.items():
        if official not in positive_cohort:
            continue
        if generator == "production":
            pool = data["production"]
        elif generator == "experimental":
            pool = data["experimental"]
        else:
            raise ValueError(generator)
        ranked = ranking.apply(pool, official, strategy)
        per_brand.append(metrics.evaluate_pool(
            ranked, official, data["positives"], data["benign"]
        ))
    summary = metrics.aggregate(per_brand)
    summary["positive_samples"] = sum(len(items) for items in positive_cohort.values())
    return {"summary": summary, "per_brand": per_brand}


def _select_ranking(pools: dict, development: dict) -> dict:
    scores = {}
    for strategy in ranking.STRATEGIES:
        result = _measure(pools, strategy, "production", development)
        scores[strategy] = {
            "recall_at_250": result["summary"]["recall_at_250"]["recall"],
            "mrr": result["summary"]["mrr"],
            "candidate_count": result["summary"]["candidate_count"],
        }
    best = sorted(
        scores,
        key=lambda name: (
            -(scores[name]["recall_at_250"] or 0),
            -(scores[name]["mrr"] or 0),
            name,
        ),
    )[0]
    return {"development_scores": scores, "selected": best,
            "selection_rule": "max development recall@250, tie-break MRR then name"}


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

            pool = pools[official]["experimental"]
            start = time.perf_counter()
            ranking.apply(pool, official, "balanced")
            ranking_times.append((time.perf_counter() - start) * 1000)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    def stats(values: list[float]) -> dict:
        ordered = sorted(values)
        return {
            "runs": len(values),
            "median_ms": round(statistics.median(ordered), 3),
            "p95_ms": round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], 3),
            "max_ms": round(max(ordered), 3),
        }

    return {
        "repeats_per_brand": REPEATS,
        "production_generation": stats(production_times),
        "experimental_generation": stats(experimental_times),
        "ranking_overhead": stats(ranking_times),
        "peak_memory_kib": round(peak / 1024, 1),
        "note": "local offline measurement; not production latency",
    }


def run_offline(data_dir: Path) -> dict:
    original_connect = socket.socket.connect
    original_create = socket.create_connection
    socket.socket.connect = _blocked_connect  # type: ignore[assignment]
    socket.create_connection = _blocked_connect  # type: ignore[assignment]
    started = time.perf_counter()
    try:
        analysis = failure_analysis.analyze(data_dir)
        loaded = dataset.load_samples(data_dir)
        scoped, counts = candidate_eval.scope_samples(loaded["samples"])
        benign_rows = evidence_eval.select_replay_samples(
            loaded["samples"]
        )["benign_hard_negative"]

        brands: dict[str, list[str]] = {}
        for item in scoped:
            official = item.sample.official_domain or ""
            brands.setdefault(official, []).append(item.sample.domain)
        benign: dict[str, list[str]] = {}
        for sample in benign_rows:
            if sample.official_domain:
                benign.setdefault(sample.official_domain, []).append(sample.domain)

        partition = {
            "development": {
                official: domains for official, domains in brands.items()
                if _split(official) == "development"
            },
            "evaluation": {
                official: domains for official, domains in brands.items()
                if _split(official) == "evaluation"
            },
            "all": brands,
        }
        pools = _build_pools(brands, benign)
        selection = _select_ranking(pools, partition["development"])
        chosen = selection["selected"]
        variants = {
            "A_production": _measure(pools, "production", "production", brands),
            "B_experimental_generation": _measure(
                pools, "production", "experimental", brands
            ),
            "C_experimental_ranking": _measure(
                pools, chosen, "production", brands
            ),
            "D_combined": _measure(pools, chosen, "experimental", brands),
        }
        by_partition = {
            name: {
                variant: _measure(pools, strategy, generator, partition[name])["summary"]
                for variant, (strategy, generator) in {
                    "A_production": ("production", "production"),
                    "B_experimental_generation": ("production", "experimental"),
                    "C_experimental_ranking": (chosen, "production"),
                    "D_combined": (chosen, "experimental"),
                }.items()
            }
            for name in ("development", "evaluation")
        }
        performance = _performance(pools)
    finally:
        socket.socket.connect = original_connect  # type: ignore[assignment]
        socket.create_connection = original_create  # type: ignore[assignment]
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint": "CP9.2B",
        "mode": "offline-experimental",
        "source_id": loaded["source_id"],
        "snapshot_sha256": loaded["snapshot_sha256"],
        "cutoff": loaded["cutoff"],
        "baseline_scope": counts,
        "split": {
            "seed_rule": "sha256(official_domain)[:8] mod 4 == 0 -> evaluation",
            "development_brands": sorted(partition["development"]),
            "evaluation_brands": sorted(partition["evaluation"]),
            "brand_level": True,
            "same_registrable_domain_across_partitions": False,
        },
        "ranking_selection": selection,
        "variants": variants,
        "by_partition": by_partition,
        "performance": performance,
        "failure_analysis": {
            "miss_count": analysis["miss_count"],
            "root_cause_counts": analysis["root_cause_counts"],
        },
        "benchmark_wall_ms": elapsed_ms,
        "claims": {
            "generalization": "not established; 44 positives were inspected in CP9.2A",
            "production_generator_changed": False,
            "production_scoring_changed": False,
            "label_used_in_ranking": False,
        },
    }


DEFAULT_DATA_DIR = dataset.DEFAULT_DATA_DIR


def run(data_dir: Path | None = None) -> dict:
    return run_offline(data_dir or DEFAULT_DATA_DIR)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run_offline(args.data_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "snapshot_sha256": payload["snapshot_sha256"],
        "split": {
            "development_brands": len(payload["split"]["development_brands"]),
            "evaluation_brands": len(payload["split"]["evaluation_brands"]),
        },
        "ranking_selected": payload["ranking_selection"]["selected"],
        "variants": {
            name: {
                "recall_at_250": value["summary"]["recall_at_250"]["recall"],
                "recall_at_2000": value["summary"]["recall_at_2000"]["recall"],
                "mrr": value["summary"]["mrr"],
                "candidate_count": value["summary"]["candidate_count"],
                "benign_overlap": value["summary"]["benign_overlap"],
            }
            for name, value in payload["variants"].items()
        },
        "performance": payload["performance"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
