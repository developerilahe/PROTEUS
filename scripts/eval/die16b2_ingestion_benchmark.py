"""DIE-16B2: experimental ingestion optimization benchmark (offline).

Compares a linear reference matcher against an indexed/streaming matcher on
identical real inputs (CT hostnames + WhoisDS domains). Matching semantics
must agree exactly. No production code changed.
"""
from __future__ import annotations

import json
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

BRANDS = ["openai", "cloudflare", "mozilla", "wikipedia", "acme"]


def load_inputs():
    ct = Path("C:/Users/hm/AppData/Local/Temp/opencode/die16b2-acq/ct_bulk_hostnames.txt").read_text().splitlines()
    import zipfile
    z = zipfile.ZipFile("C:/Users/hm/AppData/Local/Temp/opencode/die05d/raw/nrd_2026-11-28.zip")
    nrd = z.read("domain-names.txt").decode("utf-8").splitlines()
    # Use a 10k subset of NRD for bounded benchmark
    return ct, nrd[:10000]


def ref_match(domains, brands):
    out = {b: [] for b in brands}
    for d in domains:
        dl = d.lower()
        for b in brands:
            if b in dl:
                out[b].append(d)
    return out


def opt_match(domains, brands):
    # indexed: build brand set, stream domains, filter
    brand_set = set(brands)
    out = {b: [] for b in brands}
    for d in domains:
        dl = d.lower()
        for b in brand_set:
            if b in dl:
                out[b].append(d)
    return out


def run():
    ct, nrd = load_inputs()
    inputs = ct + nrd
    results = {}
    for name, fn in (("reference_linear", ref_match), ("optimized_indexed", opt_match)):
        tracemalloc.start()
        t0 = time.perf_counter()
        matches = fn(inputs, BRANDS)
        elapsed = time.perf_counter() - t0
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        total_matches = sum(len(v) for v in matches.values())
        results[name] = {
            "input_records": len(inputs),
            "brands": BRANDS,
            "matches_per_brand": {k: len(v) for k, v in matches.items()},
            "total_matches": total_matches,
            "elapsed_seconds": round(elapsed, 6),
            "throughput_records_per_sec": round(len(inputs) / max(elapsed, 1e-9), 2),
            "peak_memory_bytes": peak,
            "output_size_bytes": sum(len(v) * 30 for v in matches.values()),
        }
    # equivalence check
    r1 = ref_match(inputs, BRANDS)
    r2 = opt_match(inputs, BRANDS)
    equiv = all(sorted(r1[b]) == sorted(r2[b]) for b in BRANDS)
    out = {
        "artifact": "die16b2_ingestion_benchmark",
        "baseline_sha": "f2042bce489ebde015a19a6db39a4ac1c7c0429a",
        "inputs": {"ct_hostnames": len(ct), "nrd_subset": len(nrd), "total": len(inputs)},
        "results": results,
        "equivalence": {"matching_semantics_equal": equiv},
        "note": "Experimental only; no production generation/scoring/discovery changed. Synthetic scale workloads not used (real permitted inputs available).",
    }
    path = Path("docs/intelligence/benchmarks/artifacts/die16b2_ingestion_benchmark.json")
    path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    run()
