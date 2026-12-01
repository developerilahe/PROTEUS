"""Frozen CP9.2B experiment manifest.

Recorded at baseline SHA 59d9e52113d1a0a12b5f557e4e2eeb601be9d251, before any
independent dataset was obtained or inspected. The independent benchmark calls
``verify()`` and uses the imported CP9.2B functions unchanged. Any mismatch is
a hard failure; it is not silently repaired.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from core import permutations as production

from tests.cp92b import benchmark as cp92b_benchmark
from tests.cp92b import experimental_generator, ranking

REPO = Path(__file__).resolve().parents[2]

FROZEN_FILES: dict[str, str] = {
    "tests/cp92b/experimental_generator.py":
        "5f7306701202a7b13890bf4d497accf82745e08f05798bc0d9fa0cb03062e5af",
    "tests/cp92b/ranking.py":
        "15d323958fcea5eaa95a24b5d1367d865b8091e9b49a9a01e8a21b3e4682bca8",
    "tests/cp92b/benchmark.py":
        "0e31cd05947305c9d6cf77b90b5bca449bb061f220657e8f7ea2dde4bd1b30d4",
    "tests/cp92b/metrics.py":
        "a11e561450b360f456809580de1151b02df48da22829d5bbe910ec85bfd72d35",
    "tests/cp92b/failure_analysis.py":
        "489e511cdb9e4d91d839cf89c91a01b4a2fb88db0c3eac736e0672518e679166",
    "tests/cp92b/data/benchmark_results.json":
        "6687789bd694fb737b989327d301a09931608403718b8ab0d2927d32249bacfc",
}

PRODUCTION_FILES: dict[str, str] = {
    "core/permutations.py":
        "9a8406ed77d6cde0aa9bd66d0190a4a52aa0dc55dc8358dbf3a3ecf601369cbb",
    "core/discovery/similarity.py":
        "e6a31bf3112cce1b2fc73b853132b6652f09da16e54a764a97bdd7ec89ebf995",
    "core/discovery/deduplication.py":
        "3dbf45d6db5a0574fdd633e44cb50bf2277b06eceb7a58096829f542619dce3f",
    "core/intelligence/assessment.py":
        "7f4654ff48739b51c58d6ef64086bf3ecf44e93d892df15023fca274d2e6c169",
    "core/scoring.py":
        "f1e56ac7117134329d670f472241d5939d3cdeccb37806384a2844958ad57db3",
    "core/verification.py":
        "b32ff7c19644915232f23b2adb651d3325e64ae6ad22fc8be30324f01883e959",
}

BASELINE_SHA = "59d9e52113d1a0a12b5f557e4e2eeb601be9d251"


def sha256(path: Path) -> str:
    # Normalize CRLF to LF so identical committed content verifies on both
    # Windows checkouts and Linux CI. Line endings are not an experimental rule.
    return hashlib.sha256(
        path.read_bytes().replace(b"\r\n", b"\n")
    ).hexdigest()


def verify() -> dict:
    """Fail if any frozen file differs from the recorded hash."""
    mismatches = []
    for relative, expected in {**FROZEN_FILES, **PRODUCTION_FILES}.items():
        path = REPO / relative
        actual = sha256(path) if path.exists() else "MISSING"
        if actual != expected:
            mismatches.append({"file": relative, "expected": expected, "actual": actual})
    if mismatches:
        raise RuntimeError(f"frozen experiment changed: {mismatches}")
    return {"status": "verified", "files": len(FROZEN_FILES) + len(PRODUCTION_FILES)}


def manifest() -> dict:
    return {
        "schema_version": "cp92c-freeze-1",
        "baseline_sha": BASELINE_SHA,
        "hash_normalization": "CRLF normalized to LF before hashing; line "
                              "endings are not generator rules",
        "frozen_files": dict(sorted(FROZEN_FILES.items())),
        "production_files": dict(sorted(PRODUCTION_FILES.items())),
        "technique_caps": {name: value[2] for name, value in
                           sorted(experimental_generator.TECHNIQUES.items())},
        "experimental_tlds": list(experimental_generator.EXPERIMENTAL_TLDS),
        "composed_tlds": list(experimental_generator.COMPOSE_TLDS),
        "token_dictionary": list(experimental_generator.EXPERIMENTAL_TOKENS),
        "letter_neighbours": dict(sorted(experimental_generator.LETTER_NEIGHBORS.items())),
        "affix_characters": list(experimental_generator.AFFIX_CHARS),
        "ranking_strategies": list(ranking.STRATEGIES),
        "ranking_selection_rule": "max development recall@250, tie-break MRR then name",
        "global_candidate_cap": production.GLOBAL_CANDIDATE_CAP,
        "production_technique_cap": production.TECHNIQUE_CANDIDATE_CAP,
        "performance_repeats": cp92b_benchmark.REPEATS,
        "split_rule": "sha256(official_domain)[:8] mod 4 == 0 -> evaluation",
        "claims": {
            "frozen_before_independent_data_review": True,
            "experimental_rules_changed_after_freeze": False,
        },
    }
