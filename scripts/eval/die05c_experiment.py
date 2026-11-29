#!/usr/bin/env python3
"""DIE-05C comparative discovery experiment (offline artifacts only).

Usage:
  PYTHONDONTWRITEBYTECODE=1 python scripts/eval/die05c_experiment.py \
      --output-dir docs/intelligence/benchmarks/artifacts

The frozen configuration is written FIRST. Evaluation then refuses to run
unless the recomputed configuration hash matches that recorded hash. No live
provider, DNSniffer raw data, Neon, credential, production integration or
scoring change is involved.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments.discovery import die05c_config as cfg  # noqa: E402
from experiments.discovery import die05c_runner as runner  # noqa: E402

DEFAULT_OUTPUT = (
    ROOT / "docs" / "intelligence" / "benchmarks" / "artifacts"
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    config = cfg.freeze_config()
    config_hash = config["sha256"]
    output_dir: Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    config_path = output_dir / "die05c_frozen_config.json"
    config_path.write_text(
        json.dumps(config, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    artifacts = runner.run_evaluation(config_hash)
    written = runner.write_artifacts(output_dir, artifacts)

    funnel = artifacts["die05c_candidate_funnel"]
    summary = {
        "frozen_config_sha256": config_hash,
        "artifacts": [path.name for path in written],
        "arms": sorted(funnel["arms"]),
        "d2_at_8": funnel["arms"]["D2_UNION"]["at_k"]["8"]["metrics"],
        "source_selection": artifacts["die05c_source_selection"]["decision"],
        "performance_complete": artifacts["die05c_performance"]["runs_complete"],
        "live_network": False,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
