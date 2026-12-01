"""CP9.2D comparative candidate-efficiency benchmark (offline)."""
from __future__ import annotations

import argparse
import json
import socket
import statistics
import time
import tracemalloc
from pathlib import Path
from typing import Any

from core import permutations as production

from tests.cp92a import candidate_eval as a_candidate_eval
from tests.cp92a import dataset as a_dataset
from tests.cp92a import evidence_eval as a_evidence_eval
from tests.cp92b import experimental_generator, metrics as b_metrics, ranking
from tests.cp92c import snapshot as c_snapshot

from . import freeze, optimization, taxonomy

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
DEFAULT_FREEZE = Path(__file__).resolve().parent / "data" / "frozen_config.json"
SCHEMA_VERSION = "cp92d-benchmark-1"
REPEATS = 5


class OfflineViolation(RuntimeError):
    pass


def _blocked_connect(*args: Any, **kwargs: Any) -> None:
    raise OfflineViolation("CP9.2D benchmark must not open network connections")


def _cohorts(a_dir: Path, c_dir: Path) -> tuple[dict[str, list[dict]], dict[str, list[str]]]:
    a = a_dataset.load_samples(a_dir)
    scoped, _ = a_candidate_eval.scope_samples(a["samples"])
    a_benign = {
        sample.domain for sample in
        a_evidence_eval.select_replay_samples(a["samples"])["benign_hard_negative"]
    }
    c = c_snapshot.load(c_dir / "independent_snapshot.json", cp92a_data_dir=a_dir)
    return (
        {
            "cp92a_strict": [
                {
                    "domain": item.sample.domain,
                    "official_domain": item.sample.official_domain or "",
                    "brand": item.sample.brand_id,
                }
                for item in scoped
            ],
            "cp92c_strict": [
                {
                    "domain": item["domain"],
                    "official_domain": item["official_domain"],
                    "brand": item["brand"],
                }
                for item in c["strict_samples"]
            ],
            "cp92c_broader": [
                {
                    "domain": item["domain"],
                    "official_domain": item["official_domain"],
                    "brand": item["brand"],
                }
                for item in c["samples"]
            ],
        },
        {
            "cp92a_strict": sorted(a_benign),
            "cp92c": sorted(c["benign_domains"]),
        },
    )


def _evaluate(
    samples: list[dict], benign: list[str], strategy: str
) -> dict:
    grouped: dict[str, list[str]] = {}
    for item in samples:
        grouped.setdefault(item["official_domain"], []).append(item["domain"])
    per_brand: list[dict] = []
    for official, positives in sorted(grouped.items()):
        if strategy == "A_production":
            pool = production.generate(
                official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                rank_by_similarity=True,
            )
        elif strategy == "B_experimental":
            pool = experimental_generator.generate_experimental(
                official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                rank_by_similarity=False,
            )
            pool = ranking.apply(pool, official, "token_aware")
        elif strategy == "C_optimized":
            pool = optimization.generate_efficient(
                official, max_candidates=production.GLOBAL_CANDIDATE_CAP
            )
        else:
            raise ValueError(strategy)
        row = b_metrics.evaluate_pool(pool, official, positives, benign)
        ranks = [rank for rank in row["ranks"] if rank is not None]
        row["median_rank_of_recovered"] = statistics.median(ranks) if ranks else None
        per_brand.append(row)
    return {"summary": b_metrics.aggregate(per_brand), "per_brand": per_brand}


def _performance(brands: list[str]) -> dict:
    times: dict[str, list[float]] = {
        "A_production": [], "B_experimental": [], "C_optimized": [],
    }
    tracemalloc.start()
    for brand in brands:
        for _ in range(REPEATS):
            for name in times:
                start = time.perf_counter()
                if name == "A_production":
                    production.generate(brand, max_candidates=2000,
                                        rank_by_similarity=True)
                elif name == "B_experimental":
                    pool = experimental_generator.generate_experimental(
                        brand, max_candidates=2000, rank_by_similarity=False
                    )
                    ranking.apply(pool, brand, "token_aware")
                else:
                    optimization.generate_efficient(brand, max_candidates=2000)
                times[name].append((time.perf_counter() - start) * 1000)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    summary: dict[str, dict] = {}
    for name, values in times.items():
        ordered = sorted(values)
        summary[name] = {
            "runs": len(ordered),
            "median_ms": round(statistics.median(ordered), 3),
            "p95_ms": round(ordered[int(0.95 * (len(ordered) - 1))], 3),
        }
    summary["peak_memory_kib"] = round(peak / 1024, 1)
    summary["note"] = "local offline measurement, not production latency"
    return summary


def run_offline(a_dir: Path, c_dir: Path) -> dict:
    expected = json.loads(DEFAULT_FREEZE.read_text(encoding="utf-8"))
    verification = freeze.verify(expected["file_hashes"])
    original_connect = socket.socket.connect
    original_create = socket.create_connection
    socket.socket.connect = _blocked_connect  # type: ignore[assignment]
    socket.create_connection = _blocked_connect  # type: ignore[assignment]
    try:
        cohorts, benign = _cohorts(a_dir, c_dir)
        results: dict[str, dict] = {}
        for name, samples in cohorts.items():
            benign_domains = benign["cp92a_strict"] if name == "cp92a_strict" else benign["cp92c"]
            results[name] = {
                "positive_samples": len(samples),
                "brands": len({item["official_domain"] for item in samples}),
                "strategies": {
                    strategy: _evaluate(samples, benign_domains, strategy)
                    for strategy in ("A_production", "B_experimental", "C_optimized")
                },
                "D_source_assisted": {
                    "status": "NOT MEASURABLE",
                    "reason": "No approved retained CT/passive-DNS/registration "
                              "observation can be reconstructed without using "
                              "dataset malicious labels as the discovery source.",
                },
            }
        brands = sorted({
            item["official_domain"]
            for group in cohorts.values() for item in group
        })
        performance = _performance(brands)
        taxonomy_result = taxonomy.analyse(a_dir, c_dir)
    finally:
        socket.socket.connect = original_connect  # type: ignore[assignment]
        socket.create_connection = original_create  # type: ignore[assignment]

    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint": "CP9.2D",
        "mode": "offline-experimental",
        "freeze": verification,
        "frozen_config": expected,
        "taxonomy": taxonomy_result,
        "cohorts": results,
        "performance": performance,
        "claims": {
            "production_generator_changed": False,
            "production_scoring_changed": False,
            "new_provider_enabled": False,
            "network_requests": 0,
            "exploratory_only": True,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cp92a-data-dir", type=Path, default=a_dataset.DEFAULT_DATA_DIR)
    parser.add_argument("--cp92c-snapshot-dir", type=Path, default=c_snapshot.DEFAULT_SNAPSHOT if hasattr(c_snapshot, "DEFAULT_SNAPSHOT") else Path("tests/cp92c/data/raw"))
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run_offline(args.cp92a_data_dir, args.cp92c_snapshot_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "freeze": payload["freeze"],
        "taxonomy": {
            name: value["category_counts"] for name, value in
            payload["taxonomy"]["cohorts"].items()
        },
        "cohorts": {
            name: {
                strategy: {
                    "recall_at_250": value["summary"]["recall_at_250"]["recall"],
                    "recall_at_2000": value["summary"]["recall_at_2000"]["recall"],
                    "mrr": value["summary"]["mrr"],
                    "candidates": value["summary"]["candidate_count"],
                    "benign_overlap": value["summary"]["benign_overlap"],
                }
                for strategy, value in cohort["strategies"].items()
            }
            for name, cohort in payload["cohorts"].items()
        },
        "performance": payload["performance"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
