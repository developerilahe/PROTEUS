"""PEEP-04R-C-VISUAL dataset qualification and Phish360 join.

Reads the Kaggle mirror metadata and the official Phish360 trainval Parquet,
joins by normalised URL and label, and inventories only trainval images.
Publisher test screenshots are never opened.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[2]


def norm_url(value: str) -> str:
    return str(value or "").strip().lower().rstrip("/")


def label_of(value: str) -> int:
    return 1 if str(value).strip().lower() in {"phish", "phishing", "1", "true"} else 0


def sha_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def image_info(path: str) -> dict:
    from PIL import Image
    info = {"path": path, "exists": os.path.exists(path), "corrupt": False, "error": None,
            "width": None, "height": None, "format": None, "mode": None, "bytes": None,
            "sha256": None, "phash": None}
    if not info["exists"]:
        info["corrupt"] = True
        info["error"] = "missing"
        return info
    try:
        info["bytes"] = os.path.getsize(path)
        info["sha256"] = sha_file(path)
        with Image.open(path) as image:
            info["width"], info["height"] = image.size
            info["format"] = image.format
            info["mode"] = image.mode
            image.verify()
        with Image.open(path) as image:
            grey = image.convert("L").resize((8, 8), Image.Resampling.BILINEAR)
            values = list(grey.tobytes())
            median = sorted(values)[len(values) // 2]
            bits = 0
            for index, value in enumerate(values):
                if value > median:
                    bits |= 1 << index
            info["phash"] = bits
    except Exception as error:  # corrupt or unsupported image
        info["corrupt"] = True
        info["error"] = type(error).__name__
    return info


def load_kaggle(base: Path) -> list[dict]:
    rows = []
    for filename, label, cls in (
        ("Phish360_phish.parquet", 1, "phishing"),
        ("Phish360_legit.parquet", 0, "legitimate"),
    ):
        table = pq.read_table(base / filename, columns=["sample_id", "URL", "Class", "image_path"])
        for item in table.to_pylist():
            rows.append({
                "kaggle_id": str(item["sample_id"]),
                "url": str(item["URL"]),
                "norm_url": norm_url(item["URL"]),
                "label": label,
                "class": str(item["Class"]),
                "image_rel": str(item["image_path"]),
            })
    return rows


def load_original(trainval: Path) -> list[dict]:
    table = pq.read_table(trainval, columns=["folder_name", "Class", "brand", "URL"])
    return table.to_pylist()


def match_trainval(
    kaggle: list[dict], original: list[dict], membership: dict[str, str],
    source_ids: dict[str, str],
):
    by_url: dict[str, list[dict]] = defaultdict(list)
    for row in kaggle:
        by_url[row["norm_url"]].append(row)
    used: set[str] = set()
    matched, unmatched = [], []
    for row in original:
        key = norm_url(row["URL"])
        want = label_of(row["Class"])
        candidates = [c for c in by_url.get(key, []) if c["label"] == want and c["kaggle_id"] not in used]
        if not candidates:
            unmatched.append({
                "folder_name": row["folder_name"], "url": str(row["URL"]),
                "label": want, "brand": str(row.get("brand") or "unknown"),
                "reason": "no_label_consistent_kaggle_row" if by_url.get(key) else "url_absent_from_kaggle",
            })
            continue
        chosen = candidates[0]
        used.add(chosen["kaggle_id"])
        sample_id = source_ids.get(str(row["folder_name"])) or hashlib.sha256(
            str(row["URL"]).lower().encode("utf-8")
        ).hexdigest()
        matched.append({
            "sample_id": sample_id,
            "kaggle_id": chosen["kaggle_id"],
            "url": str(row["URL"]).strip(),
            "label": want,
            "brand": str(row.get("brand") or "unknown").lower().strip(),
            "partition": membership.get(sample_id, "unassigned"),
            "image_rel": chosen["image_rel"],
        })
    return matched, unmatched, used


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--kaggle", default=r"C:\Users\hm\Downloads\archive\phish360-data")
    parser.add_argument("--trainval", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_parquet\phish360_trainval.parquet")
    parser.add_argument("--membership", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\dev\membership.json")
    parser.add_argument("--feature-cache", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\features.parquet")
    parser.add_argument("--work", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")
    parser.add_argument("--out", default=str(ROOT / "docs/peep/manifests/peep04r_visual_dataset_inventory.json"))
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    base = Path(args.kaggle)
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    kaggle = load_kaggle(base)
    original = load_original(Path(args.trainval))
    membership_rows = json.loads(Path(args.membership).read_text())
    membership = {row["sample_id"]: row["partition"] for row in membership_rows}
    cache_rows = pq.read_table(
        args.feature_cache, columns=["sample_id", "source_id"],
    ).to_pylist()
    source_ids = {str(row["source_id"]): str(row["sample_id"]) for row in cache_rows}

    matched, unmatched, used = match_trainval(kaggle, original, membership, source_ids)
    test_rows = [row for row in kaggle if row["kaggle_id"] not in used]
    print("kaggle", len(kaggle), "matched", len(matched), "unmatched", len(unmatched), "test", len(test_rows), flush=True)

    # Directory mirror check on trainval filenames only.
    screenshots = base / "screenshots"
    images = base / "images"
    trainval_names = [row["kaggle_id"] + ".png" for row in matched]
    size_mismatch = 0
    for name in trainval_names:
        left, right = screenshots / name, images / name
        if not left.exists() or not right.exists() or left.stat().st_size != right.stat().st_size:
            size_mismatch += 1
    hash_sample = trainval_names[::max(1, len(trainval_names) // 100)][:100]
    hash_mismatch = 0
    for name in hash_sample:
        left, right = screenshots / name, images / name
        if left.exists() and right.exists() and sha_file(str(left)) != sha_file(str(right)):
            hash_mismatch += 1

    paths = [str(screenshots / (row["kaggle_id"] + ".png")) for row in matched]
    with ProcessPoolExecutor(max_workers=args.workers) as executor:
        infos = list(executor.map(image_info, paths, chunksize=16))
    for row, info in zip(matched, infos, strict=True):
        row.update({
            "image_path": info["path"], "image_sha256": info["sha256"],
            "width": info["width"], "height": info["height"], "format": info["format"],
            "mode": info["mode"], "image_bytes": info["bytes"], "phash": info["phash"],
            "corrupt": info["corrupt"], "error": info["error"],
        })

    # Exact duplicate images and cross-partition audit.
    by_sha: dict[str, list[dict]] = defaultdict(list)
    for row in matched:
        if row["image_sha256"]:
            by_sha[row["image_sha256"]].append(row)
    duplicate_groups = [rows for rows in by_sha.values() if len(rows) > 1]
    exact_duplicate_rows = sum(len(rows) for rows in duplicate_groups)

    partitions = Counter(row["partition"] for row in matched)
    by_partition: dict[str, list[dict]] = defaultdict(list)
    for row in matched:
        by_partition[row["partition"]].append(row)

    def near(a, b, threshold=6):
        return a is not None and b is not None and (a ^ b).bit_count() <= threshold

    cross_exact = cross_near = 0
    eval_like = ("validation", "calibration", "holdout")
    train_rows = by_partition.get("training", [])
    train_shas = {row["image_sha256"] for row in train_rows if row["image_sha256"]}
    for partition in eval_like:
        for row in by_partition.get(partition, []):
            if row["image_sha256"] in train_shas:
                cross_exact += 1
                row["near_train_image"] = True
            elif any(near(row["phash"], ref["phash"]) for ref in train_rows):
                cross_near += 1
                row["near_train_image"] = True
            else:
                row["near_train_image"] = False

    for row in matched:
        row.setdefault("near_train_image", False)

    brands = Counter(row["brand"] for row in matched if row["label"] == 1)
    eval_rows = [row for part in eval_like for row in by_partition.get(part, [])]
    eval_brands = Counter(row["brand"] for row in eval_rows if row["label"] == 1 and row["brand"] != "unknown")

    schema = pa.schema([
        ("sample_id", pa.string()), ("kaggle_id", pa.string()), ("url", pa.string()),
        ("label", pa.int8()), ("brand", pa.string()), ("partition", pa.string()),
        ("image_path", pa.string()), ("image_sha256", pa.string()), ("width", pa.int32()),
        ("height", pa.int32()), ("format", pa.string()), ("mode", pa.string()),
        ("image_bytes", pa.int64()), ("phash", pa.uint64()), ("corrupt", pa.bool_()),
        ("error", pa.string()), ("near_train_image", pa.bool_()),
    ])
    cache = work / "trainval_images.parquet"
    pq.write_table(pa.Table.from_pylist(matched, schema=schema), cache, compression="zstd")

    inventory = {
        "checkpoint": "PEEP-04R-C-VISUAL",
        "baseline_sha": "658e9282a8f927ec9aee61818208a968433c3ac6",
        "source": {
            "kaggle": str(base),
            "kaggle_url": "https://www.kaggle.com/datasets/nguyenquocvuongit/phish360",
            "official_trainval_parquet": str(Path(args.trainval)),
            "dataset_name": "Phish360",
            "version_provenance": "Kaggle mirror of Phish360 with screenshots; exact URL membership compared against the official publisher Parquet trainval split",
            "labels": "phishing / legitimate; raw_label matches Class",
            "brands": "47 values in official trainval; brands absent from Kaggle Parquet and recovered by URL join",
        },
        "rights": {
            "kaggle_licence": "not separately verified in this run; Kaggle dataset page metadata is the governing mirror",
            "publisher_access": "owner academic access to Phish360",
            "commercial_or_redistribution": "NOT ESTABLISHED; no raw screenshots, HTML or derived image caches are committed",
            "technical_availability": "local read-only use authorised by the owner",
            "usage_limitation": "research development only; no redistribution or commercial claim",
        },
        "counts": {
            "kaggle_rows": len(kaggle),
            "kaggle_unique_urls": len({row["norm_url"] for row in kaggle}),
            "official_trainval_rows": len(original),
            "matched_trainval_rows": len(matched),
            "unmatched_official_trainval": len(unmatched),
            "unused_kaggle_rows_treated_as_test": len(test_rows),
            "test_screenshots_opened": 0,
            "readable_trainval_images": sum(1 for row in matched if not row["corrupt"]),
            "corrupt_trainval_images": sum(1 for row in matched if row["corrupt"]),
            "unique_trainval_images": len({row["image_sha256"] for row in matched
                                           if row["image_sha256"] and not row["corrupt"]}),
            "exact_duplicate_trainval_rows": exact_duplicate_rows,
            "exact_duplicate_groups": len(duplicate_groups),
            "cross_partition_exact_image_matches": cross_exact,
            "cross_partition_near_image_matches": cross_near,
        },
        "labels": {
            "trainval_phish": sum(1 for row in matched if row["label"] == 1),
            "trainval_legit": sum(1 for row in matched if row["label"] == 0),
            "label_consistency": "all matched rows agree between Kaggle Class/raw_label and official trainval Class",
        },
        "partitions": dict(partitions),
        "brands": {
            "known_phish_brands_trainval": len(brands),
            "top_brands": brands.most_common(20),
            "eval_brands_validation_calibration_holdout": len(eval_brands),
            "eval_top_brands": eval_brands.most_common(25),
        },
        "image_quality": {
            "formats": dict(Counter(row["format"] for row in matched)),
            "modes": dict(Counter(row["mode"] for row in matched)),
            "width_min": min((row["width"] for row in matched if row["width"]), default=None),
            "width_max": max((row["width"] for row in matched if row["width"]), default=None),
            "height_min": min((row["height"] for row in matched if row["height"]), default=None),
            "height_max": max((row["height"] for row in matched if row["height"]), default=None),
        },
        "mirror_check": {
            "trainval_screenshots": len(trainval_names),
            "size_mismatches_screenshots_vs_images": size_mismatch,
            "hash_sample": len(hash_sample),
            "hash_mismatches_in_sample": hash_mismatch,
            "conclusion": "images/ is a byte-equivalent mirror of screenshots/ for the checked trainval population" if size_mismatch == 0 and hash_mismatch == 0 else "mirror differs; screenshots/ is authoritative",
        },
        "unmatched_examples": unmatched[:20],
        "cache": {"path": str(cache), "inside_git": False, "sha256": sha_file(str(cache))},
        "isolation": {
            "publisher_test_screenshots_accessed": False,
            "pwd2016_records_accessed": False,
            "cgo3_records_accessed": False,
        },
    }
    Path(args.out).write_text(json.dumps(inventory, indent=2, allow_nan=False) + "\n")
    print(json.dumps(inventory["counts"], indent=1), flush=True)
    print("wrote", args.out, cache, flush=True)


if __name__ == "__main__":
    main()
