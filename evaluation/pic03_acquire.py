"""PIC-03 bounded acquisition of inert PhreshPhish train records (CC BY 4.0).

Official source only: Hugging Face datasets-server rows API for
phreshphish/phreshphish (license cc-by-4.0, paper arXiv:2507.10854).
Fetches a deterministic spread subset (fixed offsets, 100 rows/page),
strips the `html` field in-stream, and never visits record URLs.
This module performs network I/O only when `main()` is invoked; all
other PIC-03 evaluation code is offline.

    python -m evaluation.pic03_acquire
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import requests

DATASET = "phreshphish/phreshphish"
API_URL = "https://datasets-server.huggingface.co/rows"
# Contiguous first-1000 train rows: the datasets-server refuses deep offsets
# for this dataset (300 MB scan limit, no page index), documented in PIC-03 report.
OFFSETS = list(range(0, 1000, 100))
PAGE = 100
FIELDS = ("sha256", "url", "label", "target", "date", "lang", "lang_score")
OUT_DIR = Path(__file__).resolve().parent.parent / "datasets" / "pic03"


def fetch_subset(session: requests.Session | None = None) -> list[dict]:
    session = session or requests.Session()
    records: list[dict] = []
    for offset in OFFSETS:
        for attempt in range(3):
            try:
                resp = session.get(
                    API_URL,
                    params={"dataset": DATASET, "config": "default",
                            "split": "train", "offset": offset, "length": PAGE},
                    timeout=120,
                )
                resp.raise_for_status()
                break
            except requests.RequestException:
                if attempt == 2:
                    raise
                time.sleep(2 * (attempt + 1))
        for item in resp.json()["rows"]:
            row = item["row"]
            records.append({name: row.get(name) for name in FIELDS})
    return records


def main() -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    records = fetch_subset()
    out_path = OUT_DIR / "phreshphish_train_subset_1000.jsonl"
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        for rec in records:
            handle.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    labels: dict[str, int] = {}
    for rec in records:
        labels[rec["label"]] = labels.get(rec["label"], 0) + 1
    metadata = {
        "dataset": DATASET,
        "license": "CC BY 4.0",
        "source_api": API_URL,
        "split": "train",
        "offsets": OFFSETS,
        "page_size": PAGE,
        "record_count": len(records),
        "label_distribution": labels,
        "excluded_fields": ["html"],
        "output_file": out_path.name,
        "output_sha256": digest,
        "note": "Inert subset; html stripped in-stream; record URLs never visited.",
    }
    (OUT_DIR / "phreshphish_train_subset_1000.metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
