"""DIE-05A controlled scaling measurements (offline, synthetic only)."""
from __future__ import annotations

import json
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from experiments.discovery.adapters import passive_dns
from experiments.discovery.brand_matching import match
from experiments.discovery.contracts import BrandProfile
from experiments.discovery.normalization import normalize_observation

OUT = Path(__file__).resolve().parents[2] / "docs/intelligence/benchmarks/artifacts/die05a_scaling_metrics.json"
TEMP = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\die05a")


def write_snapshot(count: int) -> tuple[Path, int]:
    path = TEMP / f"passive_{count}.json"
    if not path.exists():
        records = []
        for index in range(count):
            records.append({
                "hostname": f"acmebank-{index}.example.com",
                "rrtype": "A",
                "value": f"192.0.2.{index % 254 + 1}",
                "first_seen": "2025-01-01T00:00:00Z",
                "last_seen": "2025-01-02T00:00:00Z",
                "source": "controlled-sensor",
                "count": 1,
                "snapshot_id": f"scale-{count}",
            })
        path.write_text(json.dumps(records), encoding="utf-8")
    return path, path.stat().st_size


def measure(count: int, brands: list[BrandProfile]) -> dict:
    path, size = write_snapshot(count)
    tracemalloc.start()
    started = time.perf_counter()
    observations = passive_dns.parse_snapshot(path)
    normalized = [normalize_observation(obs) for obs in observations]
    matched = 0
    for obs in normalized:
        matched += bool(match(obs, brands, "M4"))
    elapsed = time.perf_counter() - started
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "records_requested": count,
        "observations_parsed": len(observations),
        "normalized": len(normalized),
        "brand_matches": matched,
        "input_bytes": size,
        "runtime_seconds": round(elapsed, 4),
        "records_per_second": round(count / elapsed, 1) if elapsed else None,
        "peak_memory_bytes": peak,
        "brand_count": len(brands),
        "synthetic": True,
    }


def main() -> None:
    brand_sets = {
        "1": [BrandProfile("acme_bank", "acmebank", "acmebank.example.com")],
        "16": [BrandProfile(f"brand_{i}", f"brand{i}", f"brand{i}.example.com") for i in range(16)],
        "64": [BrandProfile(f"brand_{i}", f"brand{i}", f"brand{i}.example.com") for i in range(64)],
    }
    results = {
        "checkpoint": "DIE-05A",
        "result_kind": "synthetic_controlled",
        "offline": True,
        "limitations": "Synthetic local records; not internet-scale capacity evidence.",
        "measurements": {
            "1000": {name: measure(1000, brands) for name, brands in brand_sets.items()},
            "10000": {name: measure(10000, brands) for name, brands in brand_sets.items() if name in {"1", "16"}},
        },
        "blocked": {
            "100000": "Not executed: experimental adapter enforces MAX_RECORDS=10000 and MAX_SNAPSHOT_BYTES; larger snapshots require explicit owner-approved configuration and are not silently truncated as complete."
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
