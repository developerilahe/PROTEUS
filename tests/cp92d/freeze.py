"""Frozen CP9.2D experimental configuration record."""
from __future__ import annotations

import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FROZEN_FILES = (
    "tests/cp92d/config.py",
    "tests/cp92d/optimization.py",
    "tests/cp92d/taxonomy.py",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def verify(expected: dict[str, str]) -> dict:
    mismatches = [
        {"file": name, "expected": digest, "actual": sha256(REPO / name)}
        for name, digest in expected.items()
        if sha256(REPO / name) != digest
    ]
    if mismatches:
        raise RuntimeError(f"CP9.2D configuration changed: {mismatches}")
    return {"status": "verified", "files": len(expected)}


def manifest() -> dict:
    from . import config
    return {
        "schema_version": "cp92d-freeze-1",
        "baseline_sha": "888008b6eb70610f2a00ae5040dac5c0a8bf4158",
        "file_hashes": {name: sha256(REPO / name) for name in FROZEN_FILES},
        "family_allocation": config.FAMILY_ALLOCATION,
        "max_tld_variants_per_label": config.MAX_TLD_VARIANTS_PER_LABEL,
        "tld_priority": list(config.TLD_PRIORITY),
        "ranking_strategy": config.RANKING_STRATEGY,
        "max_optimized_pool": config.MAX_OPTIMIZED_POOL,
        "verification_request_cap": config.VERIFICATION_REQUEST_CAP,
        "claims": {
            "frozen_before_comparison": True,
            "tuned_on_cp92a_to_cp92c_cohorts_only": True,
        },
    }
