"""DIE-05B Stage 1: re-execute DIE-05A only on a clean committed tree.

This script is an attribution harness, not a benchmark implementation. It
refuses to run when the working tree is dirty, executes the offline DIE-05A
experiments in-process, and writes a *new* versioned artifact. Historical
artifacts are hashed before and after and must remain byte-identical. No
network, provider account, database or production discovery path is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from experiments.discovery import experiments as e  # noqa: E402

ARTIFACT_DIR = ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"


def git(*args: str) -> str:
    """Run a read-only git command in the benchmark repository."""
    completed = subprocess.run(
        ["git", "-C", str(ROOT), *args],
        check=True, capture_output=True, text=True,
    )
    return completed.stdout.strip()


def working_tree_status() -> str:
    # Tracked modifications are the attribution blocker. Untracked build
    # artifacts (node_modules, temp fixtures) are recorded separately and do
    # not affect source identity.
    return git("status", "--porcelain=v1", "-uno")


def assert_clean_tree() -> None:
    status = working_tree_status()
    if status:
        raise SystemExit(
            "REFUSING: working tree is dirty; commit or stash changes before "
            "attributing a benchmark to an implementation SHA.\n" + status
        )
    sha = git("rev-parse", "HEAD")
    if len(sha) != 40 or any(char not in "0123456789abcdef" for char in sha):
        raise SystemExit(f"REFUSING: git HEAD is not a full SHA: {sha!r}")


def sha256_json(payload: Any) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot_artifact_hashes(directory: Path) -> dict[str, str]:
    return {
        path.name: sha256_file(path)
        for path in sorted(directory.glob("*.json"))
    }


def collect_input_hashes(artifact: Mapping[str, Any]) -> dict[str, str]:
    """Hash the executed config, dataset and brand profile inputs."""
    config = {
        "strategy_configs": artifact["strategy_configs"],
        "budgets": artifact["budgets"],
        "policy_versions": artifact["versions"],
    }
    dataset = {
        "frozen_generated": list(e.FROZEN_GENERATED),
        "frozen_generated_sha256": e.FROZEN_GENERATED_SHA256,
        "snapshot_record": e.SNAPSHOT_RECORD,
        "identity_projection": artifact["demonstration"]["identity_projection"],
    }
    brands = [
        {
            "brand_id": str(getattr(profile, "brand_id", "")),
            "primary_name": str(getattr(profile, "primary_name", "")),
            "primary_domain": str(getattr(profile, "primary_domain", "")),
            "aliases": list(getattr(profile, "aliases", ())),
            "approved_assets": list(getattr(profile, "approved_assets", ())),
            "known_exclusions": list(getattr(profile, "known_exclusions", ())),
        }
        for profile in e._brand_profiles()
    ]
    return {
        "config_sha256": sha256_json(config),
        "dataset_sha256": sha256_json(dataset),
        "brand_profiles_sha256": sha256_json(brands),
    }


def classify_result(artifact: Mapping[str, Any]) -> dict[str, Any]:
    passed = bool(artifact["benchmark_pass"])
    return {
        "benchmark_pass": passed,
        "demonstration_pass": bool(artifact["demonstration_pass"]),
        "all_mutations_rejected": bool(artifact["all_mutations_rejected"]),
        "identity_mutations_rejected": bool(artifact["identity_mutations_rejected"]),
        "result_kind": artifact["result_kind"],
        "empirical_status": artifact["empirical_status"],
        "classification": (
            "SYNTHETIC_CONTROLLED_PASS" if passed else "SYNTHETIC_CONTROLLED_FAIL"
        ),
        "empirical_effectiveness_claimed": False,
    }


def build_reexecution_artifact(output_dir: Path) -> tuple[dict[str, Any], Path]:
    """Execute DIE-05A and write one new artifact; never overwrite history."""
    assert_clean_tree()
    implementation_sha = git("rev-parse", "HEAD")
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    before = snapshot_artifact_hashes(output_dir)
    # The only execution in this script: fully offline, no provider or DB.
    artifact = e.build_artifact()
    after = snapshot_artifact_hashes(output_dir)
    if before != after:
        raise SystemExit("REFUSING: a historical artifact changed during execution")

    destination = output_dir / f"die05b_die05a_reexecution_{implementation_sha}.json"
    if destination.exists():
        raise SystemExit(f"REFUSING: versioned artifact already exists: {destination}")

    payload: dict[str, Any] = {
        "schema": "die05b-die05a-reexecution-v1",
        "checkpoint": "DIE-05B-Stage1",
        "generated_by": "scripts/audit/die05b_benchmarks.py (real in-process execution)",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "implementation_sha": implementation_sha,
        "repo_sha": implementation_sha,
        "declared_implementation_sha": os.environ.get(
            "PROTEUS_EXPECTED_SHA", e.IMPLEMENTATION_SHA
        ),
        "declared_sha_matches_head": (
            os.environ.get("PROTEUS_EXPECTED_SHA", e.IMPLEMENTATION_SHA)
            == implementation_sha
        ),
        "dirty_tree": False,
        "git_status_empty": True,
        "reexecution_performed": True,
        "historical_artifacts_modified": False,
        "historical_artifact_hashes": before,
        "policy_versions": artifact["versions"],
        "budgets": artifact["budgets"],
        "strategy_configs": artifact["strategy_configs"],
        "input_hashes": collect_input_hashes(artifact),
        "result_classification": classify_result(artifact),
        "accounting": artifact["accounting"],
        "demonstration": artifact["demonstration"],
        "mutation_tests": artifact["mutation_tests"],
        "coverage": artifact["coverage"],
        "brand_relevance": artifact["brand_relevance"],
        "identity_projection": artifact["demonstration"]["identity_projection"],
        "limitations": artifact["limitations"],
        "live_network": False,
        "provider_activation": False,
        "neon": False,
        "production_change": False,
    }
    with destination.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    payload["artifact_path"] = str(destination)
    return payload, destination


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", type=Path, default=ARTIFACT_DIR,
        help="directory for the new versioned artifact",
    )
    args = parser.parse_args(argv)
    payload, destination = build_reexecution_artifact(args.output_dir)
    print(json.dumps({
        "artifact": str(destination),
        "implementation_sha": payload["implementation_sha"],
        "result_classification": payload["result_classification"],
        "accounting": payload["accounting"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
