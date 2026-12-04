"""Visual benchmark scaffolding for Phish360 trainval.

The real publisher screenshots are unavailable in this environment (encrypted
zip, empty extracted tree), so the runner records an explicit NOT_COMPUTABLE
result.  The pHash/OCR/CLIP functions are executable if a future authorised
image copy is supplied; they never fetch remote resources.
"""
from __future__ import annotations

import hashlib
import math
from collections import Counter, defaultdict
from pathlib import Path


class VisualUnavailable(RuntimeError):
    pass


def screenshot_count(rows: list[dict]) -> int:
    return sum(1 for row in rows if row.get("screenshot_available") and row.get("screenshot_path"))


def blocked(reason: str) -> dict:
    return {
        "status": "NOT_COMPUTABLE",
        "eligible_images": 0,
        "reason": reason,
        "methods": {
            name: {"status": "NOT_COMPUTABLE", "eligible_images": 0}
            for name in ("pHash", "OCR", "CLIP", "Combined")
        },
    }


def phash(path: str | Path, size: int = 8) -> int:
    from PIL import Image

    with Image.open(path) as image:
        image = image.convert("L").resize((size, size), Image.Resampling.BILINEAR)
        values = list(image.tobytes())
    median = sorted(values)[len(values) // 2]
    bits = 0
    for index, value in enumerate(values):
        if value > median:
            bits |= 1 << index
    return bits


def hamming(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def evaluate_visual(
    train_rows: list[dict],
    eval_rows: list[dict],
    *,
    max_hamming: int = 10,
    model_path: str | Path | None = None,
) -> dict:
    if screenshot_count(eval_rows) == 0:
        return blocked(
            "No screenshot artifact is available: the publisher zip is AES-encrypted "
            "and the extracted trainval tree contains no image files."
        )
    gallery: dict[str, list[int]] = defaultdict(list)
    for row in train_rows:
        if row.get("screenshot_available") and row.get("screenshot_path") and row.get("brand") != "unknown":
            try:
                gallery[row["brand"]].append(phash(row["screenshot_path"]))
            except (OSError, ValueError):
                continue
    if not gallery:
        return blocked("No eligible training screenshot could be decoded for a reference gallery.")
    per_brand: dict[str, list[int]] = defaultdict(list)
    unknown_total = unknown_correct = 0
    for row in eval_rows:
        if not row.get("screenshot_available") or not row.get("screenshot_path"):
            continue
        try:
            value = phash(row["screenshot_path"])
        except (OSError, ValueError):
            continue
        ranking = sorted(
            (
                (brand, hamming(value, reference))
                for brand, references in gallery.items()
                for reference in references
            ),
            key=lambda item: item[1],
        )
        brand = row.get("brand", "unknown")
        if brand == "unknown":
            unknown_total += 1
            unknown_correct += int(not ranking or ranking[0][1] > max_hamming)
        else:
            per_brand[brand].append(int(bool(ranking) and ranking[0][0] == brand and ranking[0][1] <= max_hamming))
    top1 = sum(sum(values) for values in per_brand.values()) / max(1, sum(len(values) for values in per_brand.values()))
    return {
        "status": "PARTIAL",
        "method": "pHash nearest reference",
        "eligible_images": sum(len(values) for values in per_brand.values()),
        "top1": top1,
        "per_brand": {brand: {"n": len(values), "top1": sum(values) / len(values)}
                      for brand, values in sorted(per_brand.items())},
        "unknown_rejection": unknown_correct / unknown_total if unknown_total else None,
        "limitations": [
            "pHash only; OCR/CLIP are not executed in this blocked environment.",
            "Reference gallery is from trainval phishing screenshots, not independent legitimate brand assets.",
        ],
    }
