"""Final CP9.1F consistency benchmark (extends CP9.1E).

Run: python -m tests.cp91f.benchmark --out tests/cp91f/data/benchmark_results.json
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from core.intel import build_geo_data
from core.intelligence.freshness import classify_freshness
from tests.cp91e import benchmark as cp91e_benchmark, consistency as cp91e_consistency

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
NOW = "2026-06-01T00:00:00+00:00"


def run() -> dict:
    started = time.perf_counter()
    previous = cp91e_benchmark.run()
    base = cp91e_consistency.check()

    findings = cp91e_consistency.sample_findings()
    geo = build_geo_data(
        findings,
        {finding.candidate.domain: finding.primary_threat_tier for finding in findings},
    )
    geo_mismatches = sum(
        1 for point in geo
        if point["evidence_aware_highest_severity"]
        and point["evidence_aware_highest_severity"] not in {
            finding.primary_threat_tier for finding in findings
        }
    )

    freshness_cases = {
        "current": classify_freshness(observed_at=NOW, ttl_seconds=300, now=NOW).value,
        "stale": classify_freshness(observed_at="2026-05-01T00:00:00+00:00", ttl_seconds=300, now=NOW).value,
        "expired": classify_freshness(observed_at=NOW, expires_at="2026-05-31T00:00:00+00:00", now=NOW).value,
        "future": classify_freshness(observed_at="2026-07-01T00:00:00+00:00", ttl_seconds=300, now=NOW).value,
        "unknown": classify_freshness(observed_at=None, now=NOW).value,
    }
    incorrect_freshness = sum(
        1 for expected, actual in (
            ("CURRENT", freshness_cases["current"]),
            ("STALE", freshness_cases["stale"]),
            ("EXPIRED", freshness_cases["expired"]),
            ("FUTURE", freshness_cases["future"]),
            ("UNKNOWN", freshness_cases["unknown"]),
        ) if expected != actual
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    return {
        "schema_version": "cp91f-benchmark-1",
        "checkpoint": "CP9.1F",
        "mode": "offline-synthetic-only",
        "before": {
            "cluster_basis_mismatches": base["cluster_basis_mismatches"],
            "map_threat_tier_mismatches": "not represented (legacy geo.threats only)",
            "candidate_total_after_reload": "lost: capped sample length",
            "freshness_source": "adapter flags",
            "frontend_classification": "partially modern (React), legacy elsewhere",
        },
        "after": {
            "cluster_basis_mismatches": base["cluster_basis_mismatches"],
            "map_threat_tier_mismatches": geo_mismatches,
            "candidate_total_after_reload": "preserved with exactness flag; old scans bounded",
            "freshness_source": "timestamps + source TTL + explicit expiry",
            "frontend_classification": "primary helpers across React and static surfaces",
            "incorrect_stale_current_classifications": incorrect_freshness,
            "generated_only_findings_exposed": base["generated_only_exposed_as_findings"],
            "unsupported_positive_claims": previous["stages"]["cp91d_scoring"]["unsupported_positive_risk_claims"],
            "api_export_parity": previous["api_export_parity"],
        },
        "freshness_states": freshness_cases,
        "performance": {
            "consolidated_processing_ms": elapsed_ms,
            "note": "local synthetic measurement; not production latency",
        },
        "claims": {
            "statistical_calibration": "not performed",
            "real_world_precision": "not measured (no approved labeled dataset)",
            "real_world_recall": "not measured (no approved labeled dataset)",
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"before": payload["before"], "after": payload["after"]}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
