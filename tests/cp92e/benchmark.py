"""CP9.2E offline hybrid-discovery benchmark (no network, no label leakage)."""
from __future__ import annotations

import argparse
import json
import os
import socket
import statistics
import time
import tracemalloc
from pathlib import Path
from typing import Any

from core import permutations as production

from tests.cp92a import candidate_eval as a_candidate_eval
from tests.cp92a import dataset as a_dataset
from tests.cp92c import snapshot as c_snapshot

from . import brand, fixtures, hybrid, models

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
DEFAULT_A = Path(
    os.environ.get("PROTEUS_CP92A_DATA_DIR", str(a_dataset.DEFAULT_DATA_DIR))
)
DEFAULT_C = Path(
    os.environ.get("PROTEUS_CP92C_SNAPSHOT_DIR", str(Path("tests/cp92c/data/raw")))
)
SCHEMA_VERSION = "cp92e-benchmark-1"
REPEATS = 5


class OfflineViolation(RuntimeError):
    pass


def _blocked_connect(*args: Any, **kwargs: Any) -> None:
    raise OfflineViolation("CP9.2E benchmark must not open network connections")


def _cohorts(a_dir: Path, c_dir: Path) -> dict[str, list[dict]]:
    a = a_dataset.load_samples(a_dir)
    scoped, _ = a_candidate_eval.scope_samples(a["samples"])
    cohorts: dict[str, list[dict]] = {
        "cp92a_strict": [
            {"domain": item.sample.domain,
             "official_domain": item.sample.official_domain or ""}
            for item in scoped
        ],
    }
    snapshot_path = c_dir / "independent_snapshot.json"
    if snapshot_path.exists():
        c = c_snapshot.load(snapshot_path, cp92a_data_dir=a_dir)
        cohorts["cp92c_strict"] = [
            {"domain": item["domain"],
             "official_domain": item["official_domain"]}
            for item in c["strict_samples"]
        ]
        cohorts["cp92c_broader"] = [
            {"domain": item["domain"],
             "official_domain": item["official_domain"]}
            for item in c["samples"]
        ]
    return cohorts


def _evaluate_cohort(samples: list[dict]) -> dict:
    positives_by_brand: dict[str, set[str]] = {}
    for item in samples:
        positives_by_brand.setdefault(item["official_domain"], set()).add(item["domain"])

    results: dict[str, dict] = {}
    for official in sorted(positives_by_brand):
        permutations = production.generate(
            official, max_candidates=production.GLOBAL_CANDIDATE_CAP,
            rank_by_similarity=True,
        )
        relevant_passive = tuple(
            item for item in fixtures.PASSIVE if item.protected_domain == official
        )
        passive = brand.apply_association(
            models.DiscoveryBatch(
                protected_domain=official,
                observations=relevant_passive,
                source_id="offline-fixture",
                requested_at=fixtures.COLLECTED_AT,
                completed_at=fixtures.COLLECTED_AT,
                request_count=1,
            ),
            official,
        )
        merged = hybrid.merge(permutations, passive.observations,
                              official_domain=official)
        positives = positives_by_brand[official]
        for strategy in hybrid.STRATEGIES:
            ordered = hybrid.prioritize(merged, strategy, official)
            domains = [item.domain for item in ordered]
            ranks = [
                domains.index(domain) if domain in domains else None
                for domain in sorted(positives)
            ]
            hits = [rank for rank in ranks if rank is not None]
            selection = hybrid.schedule(ordered, max_requests=8)
            result = results.setdefault(strategy, {
                "brands": 0, "positives": 0, "hits_at_250": 0,
                "hits_at_2000": 0, "reciprocal": 0.0,
                "candidate_count": 0, "passive_only": 0, "overlap": 0,
                "selected": 0, "passive_selected": 0,
                "requests": 0, "source_diversity": 0,
            })
            result["brands"] += 1
            result["positives"] += len(positives)
            result["hits_at_250"] += sum(1 for rank in hits if rank < 250)
            result["hits_at_2000"] += len(hits)
            result["reciprocal"] += sum(1.0 / (rank + 1) for rank in hits)
            result["candidate_count"] += len(ordered)
            result["passive_only"] += sum(1 for item in ordered if item.passive_only)
            result["overlap"] += sum(
                1 for item in ordered
                if item.permutation is not None and item.observations
            )
            result["selected"] += selection["selected"]
            result["passive_selected"] += selection["passive_only_selected"]
            result["requests"] += selection["requests"]
            result["source_diversity"] += selection["source_diversity"]

    summary: dict[str, dict] = {}
    for strategy, item in results.items():
        summary[strategy] = {
            **item,
            "recall_at_250": (
                item["hits_at_250"] / item["positives"] if item["positives"] else None
            ),
            "recall_at_2000": (
                item["hits_at_2000"] / item["positives"] if item["positives"] else None
            ),
            "mrr": item["reciprocal"] / item["positives"] if item["positives"] else None,
        }
        summary[strategy].pop("reciprocal")
    return summary


def _performance(brands: list[str]) -> dict:
    times: dict[str, list[float]] = {name: [] for name in hybrid.STRATEGIES}
    tracemalloc.start()
    for brand_domain in brands:
        for _ in range(REPEATS):
            permutations = production.generate(
                brand_domain, max_candidates=production.GLOBAL_CANDIDATE_CAP,
                rank_by_similarity=True,
            )
            observations = fixtures.PASSIVE
            merged = hybrid.merge(permutations, observations,
                                  official_domain=brand_domain)
            for strategy in hybrid.STRATEGIES:
                start = time.perf_counter()
                ordered = hybrid.prioritize(merged, strategy, brand_domain)
                hybrid.schedule(ordered, max_requests=8)
                times[strategy].append((time.perf_counter() - start) * 1000)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    result: dict[str, Any] = {}
    for strategy, values in times.items():
        ordered = sorted(values)
        result[strategy] = {
            "median_ms": round(statistics.median(ordered), 3),
            "p95_ms": round(ordered[int(0.95 * (len(ordered) - 1))], 3),
        }
    result["peak_memory_kib"] = round(peak / 1024, 1)
    return result


def run_offline(a_dir: Path = DEFAULT_A, c_dir: Path = DEFAULT_C) -> dict:
    original_connect = socket.socket.connect
    original_create = socket.create_connection
    socket.socket.connect = _blocked_connect  # type: ignore[assignment]
    socket.create_connection = _blocked_connect  # type: ignore[assignment]
    try:
        cohorts = _cohorts(a_dir, c_dir)
        results = {
            name: _evaluate_cohort(samples) for name, samples in cohorts.items()
        }
        brands = sorted({
            item["official_domain"] for group in cohorts.values() for item in group
        })
        performance = _performance(brands)
    finally:
        socket.socket.connect = original_connect  # type: ignore[assignment]
        socket.create_connection = original_create  # type: ignore[assignment]
    return {
        "schema_version": SCHEMA_VERSION,
        "checkpoint": "CP9.2E",
        "mode": "offline-fixture-passive-observations",
        "provider_live_queried": False,
        "label_leakage_control": "synthetic passive domains are fixed generic "
                                 "fixtures, never derived from malicious labels",
        "incremental_real_coverage": "NOT MEASURABLE",
        "cohorts": results,
        "performance": performance,
        "claims": {
            "production_generator_changed": False,
            "production_scoring_changed": False,
            "network_requests": 0,
            "synthetic_metrics_are_not_real_world": True,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cp92a-data-dir", type=Path, default=DEFAULT_A)
    parser.add_argument("--cp92c-snapshot-dir", type=Path, default=DEFAULT_C)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run_offline(args.cp92a_data_dir, args.cp92c_snapshot_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "cohorts": {
            name: {
                strategy: {
                    "recall_at_250": item["recall_at_250"],
                    "mrr": item["mrr"],
                    "candidates": item["candidate_count"],
                    "passive_only": item["passive_only"],
                    "overlap": item["overlap"],
                    "passive_selected": item["passive_selected"],
                    "requests": item["requests"],
                }
                for strategy, item in cohort.items()
            }
            for name, cohort in payload["cohorts"].items()
        },
        "performance": payload["performance"],
        "incremental_real_coverage": payload["incremental_real_coverage"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
