"""Build the bounded Phish360 trainval feature cache (parallel by default)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

for name in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ.setdefault(name, "1")

import pyarrow as pa
import pyarrow.parquet as pq

from core.experimental.detection_features import extract, numeric_features
from core.experimental.detection_inference import Detector
from core.experimental.detection_refinement import refine
from .cache import CACHE_SCHEMA
from .dataset import iter_trainval

ROOT = Path(__file__).resolve().parents[2]
_DETECTOR = None


def _init_worker(bundle: str | None, sha: str | None) -> None:
    global _DETECTOR
    _DETECTOR = Detector(Path(bundle), sha) if bundle and sha else None


def _process(item: dict) -> dict:
    url = str(item.get("URL") or "")
    html = str(item.get("full_html") or "")
    evidence = extract(url, html)
    text = str(evidence.get("text") or "")
    numeric = numeric_features(evidence)
    d1 = d2 = d4 = refined = None
    if _DETECTOR is not None:
        result = _DETECTOR.detect(url, html)
        d1 = result["modality_scores"].get("D1")
        d2 = result["modality_scores"].get("D2")
        d4 = result.get("model_score")
        refined = refine(
            {"classification": result["classification"], "model_score": d4,
             "modality_scores": {"D1": d1}},
            reachable=evidence["html_status"] == "AVAILABLE" and bool(text),
        )["classification"]
    return {
        "sample_id": hashlib.sha256(url.encode("utf-8")).hexdigest(),
        "source_id": str(item.get("folder_name") or ""),
        "url": url,
        "domain": str(item.get("FLD") or "").lower(),
        "label": 1 if str(item.get("Class") or "").lower() == "phish" else 0,
        "brand": str(item.get("brand") or "unknown").lower(),
        "html_hash": hashlib.sha256(html.encode("utf-8")).hexdigest(),
        "text": text,
        "html_status": evidence["html_status"],
        "numeric": json.dumps(numeric, sort_keys=True),
        "feature_names": json.dumps(sorted(numeric)),
        "screenshot_available": False,
        "baseline_d1": d1,
        "baseline_d2": d2,
        "baseline_d4": d4,
        "baseline_refined": refined,
    }


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--parquet", type=Path, required=True)
    parser.add_argument("--ids", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trainval-root", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--bundle-sha256")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.is_relative_to(ROOT):
        raise ValueError("feature cache must be outside the repository")
    if bool(args.bundle) != bool(args.bundle_sha256):
        raise ValueError("--bundle and --bundle-sha256 must be supplied together")
    started = time.perf_counter()
    if args.workers <= 1:
        from .cache import build_cache
        detector = Detector(args.bundle, args.bundle_sha256) if args.bundle else None
        summary = build_cache(
            args.parquet, args.ids, output, trainval_root=args.trainval_root,
            detector=detector,
        )
    else:
        table = pq.read_table(
            args.parquet,
            columns=["folder_name", "Class", "brand", "URL", "FLD", "full_html"],
        )
        rows = []
        with ProcessPoolExecutor(
            max_workers=args.workers,
            initializer=_init_worker,
            initargs=(str(args.bundle) if args.bundle else None, args.bundle_sha256),
        ) as executor:
            for index, row in enumerate(executor.map(_process, table.to_pylist(), chunksize=16), 1):
                rows.append(row)
                if index % 1000 == 0:
                    print(f"processed {index}", flush=True)
        output.parent.mkdir(parents=True, exist_ok=True)
        pq.write_table(pa.Table.from_pylist(rows, schema=CACHE_SCHEMA), output, compression="zstd")
        summary = {
            "rows": len(rows), "path": str(output), "sha256": _sha(output),
            "baseline_available": args.bundle is not None,
        }
    summary["seconds"] = time.perf_counter() - started
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
