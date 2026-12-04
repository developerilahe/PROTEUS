"""Bounded feature cache builder for Phish360 trainval."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from core.experimental.detection_features import extract, numeric_features
from core.experimental.detection_refinement import refine
from .dataset import iter_trainval

CACHE_SCHEMA = pa.schema([
    ("sample_id", pa.string()),
    ("source_id", pa.string()),
    ("url", pa.string()),
    ("domain", pa.string()),
    ("label", pa.int8()),
    ("brand", pa.string()),
    ("html_hash", pa.string()),
    ("text", pa.string()),
    ("html_status", pa.string()),
    ("numeric", pa.string()),
    ("feature_names", pa.string()),
    ("screenshot_available", pa.bool_()),
    ("baseline_d1", pa.float64()),
    ("baseline_d2", pa.float64()),
    ("baseline_d4", pa.float64()),
    ("baseline_refined", pa.string()),
])


def _baseline_rows(detector, url: str, html: str, text_available: bool):
    if detector is None:
        return None, None, None, None
    result = detector.detect(url, html)
    d1 = result["modality_scores"].get("D1")
    d2 = result["modality_scores"].get("D2")
    d4 = result.get("model_score")
    refined = refine(
        {"classification": result["classification"], "model_score": d4,
         "modality_scores": {"D1": d1}},
        reachable=text_available,
    )
    return d1, d2, d4, refined["classification"]


def build_cache(
    parquet_path: str | Path,
    trainval_ids_path: str | Path,
    output_path: str | Path,
    *,
    trainval_root: str | Path | None = None,
    detector=None,
    batch_size: int = 64,
) -> dict:
    output = Path(output_path).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    count = 0
    for sample in iter_trainval(
        parquet_path, trainval_ids_path, trainval_root=trainval_root, batch_size=batch_size,
    ):
        evidence = extract(sample.url, sample.html)
        text = str(evidence.get("text") or "")
        numeric = numeric_features(evidence)
        b1, b2, b4, refined = _baseline_rows(
            detector, sample.url, sample.html,
            evidence["html_status"] == "AVAILABLE" and bool(text),
        )
        rows.append({
            "sample_id": sample.sample_id,
            "source_id": sample.source_id,
            "url": sample.url,
            "domain": sample.registrable_domain,
            "label": sample.label,
            "brand": sample.brand,
            "html_hash": hashlib.sha256(sample.html.encode("utf-8")).hexdigest(),
            "text": text,
            "html_status": evidence["html_status"],
            "numeric": json.dumps(numeric, sort_keys=True),
            "feature_names": json.dumps(sorted(numeric)),
            "screenshot_available": sample.modalities["screenshot"],
            "baseline_d1": b1,
            "baseline_d2": b2,
            "baseline_d4": b4,
            "baseline_refined": refined,
        })
        count += 1
        if count % 1000 == 0:
            print(f"cached {count}", flush=True)
    table = pa.Table.from_pylist(rows, schema=CACHE_SCHEMA)
    pq.write_table(table, output, compression="zstd")
    return {
        "rows": len(rows),
        "path": str(output),
        "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "baseline_available": detector is not None,
    }
