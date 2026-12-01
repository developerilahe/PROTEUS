"""Offline, deterministic CP9.1C-1 permutation benchmark.

Run from the repository root:

    python -m tests.cp91c1.benchmark --out tests/cp91c1/data/benchmark_results.json

No network, credentials or real domains are used. Coverage figures are label
counts over synthetic patterns, not real-world precision or recall.
"""
from __future__ import annotations

import argparse
import json
import time
import tracemalloc
from pathlib import Path

from core.discovery.deduplication import deduplicate_candidates
from core.normalize import is_valid_domain
from core.permutations import (
    CONTEXT_TOKENS,
    GLOBAL_CANDIDATE_CAP,
    TECHNIQUE_CANDIDATE_CAP,
    _GENERATORS,
    _gen_homoglyph_context,
    generate,
)
from core.resolver import DynamicResolver
from core.verification import assess_verification

from tests.cp91a import fixtures

DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "benchmark_results.json"
BRANDS = ("acmecorp.com", "pashabank.az", "a" * 70 + ".com")
CONTEXT_TOKENS_TUPLE = CONTEXT_TOKENS


def _base_label_tld(brand: str) -> tuple[str, str]:
    label, _, tld = brand.partition(".")
    return label, tld


def _baseline_candidates(brand: str) -> list:
    """Reproduce the original 17-technique engine (pre-CP9.1C-1 semantics)."""
    label, tld = _base_label_tld(brand)
    raw = []
    for generator in _GENERATORS:
        if generator is _gen_homoglyph_context:
            continue
        raw.extend(generator(label, tld))
    # Original dedup kept the first candidate for each ASCII key.
    grouped: dict[str, object] = {}
    for candidate in raw:
        key = candidate.ascii_form.lower()
        if key not in grouped:
            grouped[key] = candidate
    ordered = sorted(grouped.values(), key=lambda c: (-c.weight, c.ascii_form))
    return ordered[:GLOBAL_CANDIDATE_CAP]


def _stats(candidates: list) -> dict:
    techniques: dict[str, int] = {}
    for candidate in candidates:
        techniques[candidate.technique] = techniques.get(candidate.technique, 0) + 1
    return {
        "count": len(candidates),
        "unique": len({c.ascii_form for c in candidates}),
        "by_technique": dict(sorted(techniques.items())),
        "budget_utilization_pct": round(
            100 * len(candidates) / GLOBAL_CANDIDATE_CAP, 2
        ),
    }


def _coverage(baseline: list, upgraded: list) -> dict:
    def context_pattern(domain: str) -> bool:
        return domain.startswith("xn--") and any(
            token in domain for token in CONTEXT_TOKENS_TUPLE
        )

    baseline_set = {c.ascii_form for c in baseline}
    upgraded_set = {c.ascii_form for c in upgraded}
    before = {d for d in baseline_set if context_pattern(d)}
    after = {d for d in upgraded_set if context_pattern(d)}
    newly = after - baseline_set
    return {
        "pattern": "IDN homograph + credential-verification context",
        "synthetic_examples_covered_before": len(before),
        "synthetic_examples_covered_after": len(after),
        "newly_covered": len(newly),
        "redundant_examples": len(after & before),
        "cost_per_newly_covered_candidate": (
            round((len(upgraded_set) - len(baseline_set)) / len(newly), 2)
            if newly else None
        ),
        "real_world_precision": "not measured (no labeled real-world dataset)",
        "real_world_recall": "not measured (no labeled real-world dataset)",
    }


def run() -> dict:
    tracemalloc.start()
    started = time.perf_counter()
    brands: dict[str, dict] = {}
    for brand in BRANDS:
        baseline = _baseline_candidates(brand)
        upgraded = generate(brand, max_candidates=GLOBAL_CANDIDATE_CAP,
                            rank_by_similarity=True)
        label, tld = _base_label_tld(brand)
        raw_count = sum(
            len(generator(label, tld)) for generator in _GENERATORS
        )
        valid_raw = sum(
            1 for generator in _GENERATORS
            for candidate in generator(label, tld)
            if is_valid_domain(candidate.domain)
        )
        brands[brand] = {
            "baseline": _stats(baseline),
            "upgraded": _stats(upgraded),
            "raw_candidates": raw_count,
            "valid_raw_candidates": valid_raw,
            "invalid_rejected": raw_count - valid_raw,
            "incremental_coverage": _coverage(baseline, upgraded),
        }
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Reuse the 21 deterministic verification fixtures to confirm CP9.1B
    # behavior is unchanged by the generation upgrade.
    polarity: dict[str, int] = {}
    eligible = 0
    for case in fixtures.CASES:
        evidence = fixtures.build(case)
        inspection = None
        if case.http == "active":
            inspection = {"final_url": f"https://{case.domain}/", "stub": True}
        elif case.http == "timeout":
            inspection = {"errors": [{"kind": "timeout"}], "stub": True}
        assessment = assess_verification(
            fixtures.BRAND, evidence.candidate, evidence.facts,
            enrichment=evidence.enrichment,
            threat_intel=evidence.threat_intel,
            inspection=inspection,
        )
        polarity[assessment.polarity.value] = polarity.get(assessment.polarity.value, 0) + 1
        eligible += int(assessment.eligible)

    return {
        "schema_version": "cp91c1-benchmark-1",
        "checkpoint": "CP9.1C-1",
        "mode": "offline-synthetic-only",
        "budgets": {
            "global_candidate_cap": GLOBAL_CANDIDATE_CAP,
            "per_technique_cap": TECHNIQUE_CANDIDATE_CAP,
            "verification_request_cap": DynamicResolver.LIVE_CAP,
        },
        "brands": brands,
        "verification_fixtures": {
            "total": len(fixtures.CASES),
            "eligible_for_findings": eligible,
            "polarity_counts": dict(sorted(polarity.items())),
        },
        "performance": {
            "generation_and_classification_ms": elapsed_ms,
            "peak_traced_memory_bytes": peak_bytes,
            "note": "local measurements on synthetic data, not production latency",
        },
        "claims": {
            "real_world_precision": "not measured",
            "real_world_recall": "not measured",
            "production_latency": "not measured",
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    payload = run()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "brands": {
            name: {
                "baseline": data["baseline"]["count"],
                "upgraded": data["upgraded"]["count"],
                "invalid_rejected": data["invalid_rejected"],
                "newly_covered": data["incremental_coverage"]["newly_covered"],
            }
            for name, data in payload["brands"].items()
        },
        "verification_fixtures": payload["verification_fixtures"],
        "performance": payload["performance"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
