"""Prepare a trainval-only Phish360 Parquet from the official combined files.

This is the reproducible acquisition repair used because the publisher archive
was encrypted and the extracted trainval tree was empty.  The publisher test
partition is never extracted, predicted, featurized or selected.  Trainval rows
are isolated only by opaque folder prefixes from the zip central directory.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from .guards import (
    DatasetIntegrityError, read_trainval_ids, trainval_prefixes, write_trainval_ids,
)

ROOT = Path(__file__).resolve().parents[2]


def prepare(
    zip_path: Path, phish_path: Path, legit_path: Path, output: Path,
    ids_output: Path,
) -> dict:
    output = output.resolve()
    if output.is_relative_to(ROOT):
        raise ValueError("prepared Parquet must be outside the repository")
    ids = read_trainval_ids(zip_path)
    allowed = trainval_prefixes(ids)
    write_trainval_ids(ids, ids_output)
    frames = []
    counts = {}
    for name, path in (("phish", phish_path), ("legit", legit_path)):
        table = pq.read_table(path)
        names = table.column("folder_name").to_pylist()
        indices = [index for index, value in enumerate(names) if value in allowed]
        counts[name] = len(indices)
        selected = table.take(pa.array(indices))
        selected = selected.select([column for column in selected.column_names if column != "__index_level_0__"])
        frames.append(selected)
    combined = pa.concat_tables(frames)
    if combined.num_rows != len(ids):
        raise DatasetIntegrityError(f"prepared {combined.num_rows} rows, expected {len(ids)}")
    pq.write_table(combined, output, compression="zstd")
    return {
        "trainval_ids": len(ids),
        "phish_trainval": counts["phish"],
        "legit_trainval": counts["legit"],
        "prepared_rows": combined.num_rows,
        "prepared_parquet": str(output),
        "prepared_bytes": output.stat().st_size,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zip", type=Path, required=True)
    parser.add_argument("--phish-parquet", type=Path, required=True)
    parser.add_argument("--legit-parquet", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--ids-output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(
        args.zip, args.phish_parquet, args.legit_parquet, args.output, args.ids_output,
    ), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
