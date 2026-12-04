"""Brand-reference construction and V0-V5 visual brand recognition."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
import pyarrow.parquet as pq

from experiments.detection.visual import identify_text

MANUAL_ALIASES = {
    "amex": ["american express", "amex"],
    "att": ["at&t", "att"],
    "boa": ["bank of america", "boa"],
    "chase": ["chase", "jpmorgan chase"],
    "dhl": ["dhl"],
    "itau": ["itaú", "itau"],
    "office": ["microsoft office", "office 365", "office"],
    "orange": ["orange"],
    "sparkasse": ["sparkasse", "kreissparkasse"],
    "usaa": ["usaa"],
    "wellsfargo": ["wells fargo", "wellsfargo"],
    "xfinity": ["xfinity", "comcast"],
    "santander": ["santander"],
    "barclays": ["barclays"],
    "hsbc": ["hsbc"],
    "lloyds": ["lloyds", "lloyds bank"],
    "nationwide": ["nationwide"],
    "natwest": ["natwest"],
    "revolut": ["revolut"],
    "monzo": ["monzo"],
    "icloud": ["icloud"],
    "outlook": ["outlook", "outlook web"],
    "linkedin": ["linkedin"],
    "dropbox": ["dropbox"],
    "adobe": ["adobe"],
    "alibaba": ["alibaba"],
    "aliexpress": ["aliexpress"],
    "amazon": ["amazon"],
    "apple": ["apple", "icloud"],
    "facebook": ["facebook", "meta"],
    "google": ["google", "gmail"],
    "microsoft": ["microsoft"],
    "netflix": ["netflix"],
    "paypal": ["paypal"],
    "yahoo": ["yahoo"],
}

COMMON_WORDS = {
    "account", "bank", "card", "login", "secure", "security", "service", "support",
    "online", "mail", "cloud", "payment", "billing", "verify", "update", "customer",
    "home", "news", "shop", "store", "travel", "hotel", "health", "life", "tech",
    "web", "site", "page", "click", "free", "best", "top", "new", "official",
}


def aliases_for(brand: str, profiles: dict[str, list[str]]) -> list[str]:
    names = {brand.replace("_", " "), brand}
    names.update(MANUAL_ALIASES.get(brand, []))
    names.update(profiles.get(brand, []))
    return sorted({value for value in names if len(value) >= 3})


def load_profiles(path: Path) -> dict[str, list[str]]:
    data = json.loads(path.read_text())
    result: dict[str, list[str]] = {}
    for profile in data["profiles"]:
        key = str(profile["id"]).lower()
        values = {str(profile.get("official_name") or ""), *profile.get("alternate_representations", []),
                  *profile.get("dns_representations", [])}
        result[key] = [value for value in values if value]
    return result


def cosine(a, b):
    return float(np.dot(np.asarray(a, dtype=np.float32), np.asarray(b, dtype=np.float32)))


def build_gallery(rows, embeddings, region, max_per_brand=12):
    by_brand = defaultdict(list)
    for row in rows:
        if row["partition"] != "training" or row["label"] != 1:
            continue
        if row["brand"] in ("unknown", "") or row["corrupt"]:
            continue
        vector = embeddings.get((row["sample_id"], region))
        if vector is None:
            continue
        by_brand[row["brand"]].append((row["sample_id"], vector))
    return {brand: [vector for _, vector in sorted(items)[:max_per_brand]] for brand, items in by_brand.items()}


def build_phash_gallery(rows, max_per_brand=12):
    by_brand = defaultdict(list)
    for row in rows:
        if row["partition"] != "training" or row["label"] != 1:
            continue
        if row["brand"] in ("unknown", "") or row["phash"] is None:
            continue
        by_brand[row["brand"]].append((row["sample_id"], int(row["phash"])))
    return {brand: [value for _, value in sorted(items)[:max_per_brand]] for brand, items in by_brand.items()}


def rank_phash(value, gallery):
    return sorted(
        ((brand, min((value ^ ref).bit_count() for ref in refs)) for brand, refs in gallery.items()),
        key=lambda item: (item[1], item[0]),
    )


def rank_clip(vector, gallery):
    return sorted(
        ((brand, max(cosine(vector, ref) for ref in refs)) for brand, refs in gallery.items()),
        key=lambda item: (-item[1], item[0]),
    )


def calibrate_threshold(rows, scores, accept_target=0.05):
    """Pick the threshold that rejects at least (1-accept_target) unknown controls."""
    unknown = sorted(score for row, score in zip(rows, scores) if row["label"] == 0 or row["brand"] == "unknown")
    if not unknown:
        return 0.0
    # Accept at most `accept_target` of unknown controls: threshold is the
    # upper quantile of unknown scores, not the lower one.
    index = int(len(unknown) * (1.0 - accept_target))
    return float(unknown[min(index, len(unknown) - 1)])


def evaluate_method(rows, ranker, *, threshold=None, margin=0.0, allow_reject=True):
    top1_decided = top1_all = top3 = 0
    known = 0
    unknown_total = unknown_rejected = 0
    per_brand = defaultdict(lambda: [0, 0])
    confusion = Counter()
    for row in rows:
        true_brand = row["brand"]
        if true_brand in ("unknown", ""):
            unknown_total += 1
            ranking = ranker(row)
            accepted = bool(ranking) and (
                not allow_reject or (ranking[0][1] >= threshold if threshold is not None else True)
                and (len(ranking) < 2 or ranking[0][1] - ranking[1][1] >= margin)
            )
            unknown_rejected += int(not accepted)
            continue
        known += 1
        ranking = ranker(row)
        accepted = bool(ranking) and (
            not allow_reject or (ranking[0][1] >= threshold if threshold is not None else True)
            and (len(ranking) < 2 or ranking[0][1] - ranking[1][1] >= margin)
        )
        prediction = ranking[0][0] if accepted else "UNKNOWN"
        top1_decided += int(accepted and prediction == true_brand)
        top1_all += int(prediction == true_brand)
        top3 += int(any(brand == true_brand for brand, _ in ranking[:3]))
        per_brand[true_brand][1] += 1
        per_brand[true_brand][0] += int(prediction == true_brand)
        confusion[(true_brand, prediction)] += 1
    return {
        "known": known, "top1_decided": top1_decided / max(1, known),
        "top1_all": top1_all / max(1, known), "top3": top3 / max(1, known),
        "unknown_total": unknown_total,
        "unknown_rejection": unknown_rejected / max(1, unknown_total),
        "per_brand": {brand: {"n": n, "top1": correct / n} for brand, (correct, n) in sorted(per_brand.items())},
        "confusion_top": [[a, b, count] for (a, b), count in confusion.most_common(20)],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual\trainval_images.parquet")
    parser.add_argument("--work", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")
    parser.add_argument("--profiles", default=str(Path(__file__).resolve().parents[2] / "docs/peep/manifests/peep02_cgo3_brand_profiles.json"))
    parser.add_argument("--out", default=str(Path(__file__).resolve().parents[2] / "docs/peep/manifests/peep04r_visual_results.json"))
    args = parser.parse_args()

    rows = pq.read_table(args.cache).to_pylist()
    embeddings = {}
    for item in pq.read_table(Path(args.work) / "clip_embeddings.parquet").to_pylist():
        embeddings[(item["sample_id"], item["region"])] = item["embedding"]
    ocr = {item["sample_id"]: item["text"] for item in pq.read_table(Path(args.work) / "ocr_texts.parquet").to_pylist()}
    profiles = load_profiles(Path(args.profiles))
    brands = sorted({row["brand"] for row in rows if row["label"] == 1 and row["brand"] != "unknown"})
    aliases = {brand: aliases_for(brand, profiles) for brand in brands}

    eval_parts = ("validation", "holdout")
    calib_parts = ("calibration",)
    eval_rows = [row for row in rows if row["partition"] in eval_parts and not row["corrupt"]]
    calib_rows = [row for row in rows if row["partition"] in calib_parts and not row["corrupt"]]
    whole_gallery = build_gallery(rows, embeddings, "whole")
    top_gallery = build_gallery(rows, embeddings, "top")
    phash_gallery = build_phash_gallery(rows)

    def ocr_rank(row):
        result = identify_text(ocr.get(row["sample_id"], ""), aliases, COMMON_WORDS)
        ranking = [(item["brand"], 1.0 / (index + 1)) for index, item in enumerate(result.get("top3", []))]
        if result.get("status") != "MATCH":
            return [("UNKNOWN", 1.0)] + ranking
        return ranking

    center_gallery = build_gallery(rows, embeddings, "center")
    methods = {}

    def clip_score(gallery, region, row):
        ranking = rank_clip(embeddings.get((row["sample_id"], region), []), gallery)
        return ranking[0][1] if ranking else 0.0

    threshold_whole = calibrate_threshold(calib_rows, [clip_score(whole_gallery, "whole", row) for row in calib_rows])
    threshold_top = calibrate_threshold(calib_rows, [clip_score(top_gallery, "top", row) for row in calib_rows])
    center_gallery = build_gallery(rows, embeddings, "center")
    threshold_center = calibrate_threshold(calib_rows, [clip_score(center_gallery, "center", row) for row in calib_rows])

    def phash_score(row):
        ranking = rank_phash(int(row["phash"]), phash_gallery)
        return -float(ranking[0][1]) if ranking else -64.0

    phash_threshold = calibrate_threshold(calib_rows, [phash_score(row) for row in calib_rows])

    methods["V0_pHash"] = evaluate_method(
        eval_rows, lambda row: [(b, -d) for b, d in rank_phash(int(row["phash"]), phash_gallery)],
        threshold=phash_threshold,
    )
    methods["V1_OCR"] = evaluate_method(eval_rows, ocr_rank, allow_reject=True, threshold=0.5)
    methods["V2_CLIP_whole"] = evaluate_method(
        eval_rows, lambda row: rank_clip(embeddings.get((row["sample_id"], "whole"), []), whole_gallery),
        threshold=threshold_whole,
    )
    methods["V3_CLIP_top_reference"] = evaluate_method(
        eval_rows, lambda row: rank_clip(embeddings.get((row["sample_id"], "top"), []), top_gallery),
        threshold=threshold_top,
    )
    methods["V4_CLIP_center_reference"] = evaluate_method(
        eval_rows, lambda row: rank_clip(embeddings.get((row["sample_id"], "center"), []), center_gallery),
        threshold=threshold_center,
    )

    def combined_rank(row):
        ocr_result = identify_text(ocr.get(row["sample_id"], ""), aliases, COMMON_WORDS)
        clip_ranking = rank_clip(embeddings.get((row["sample_id"], "whole"), []), whole_gallery)
        if ocr_result.get("status") == "MATCH" and ocr_result.get("brand"):
            ocr_brand = ocr_result["brand"]
            clip_brand = clip_ranking[0][0] if clip_ranking else None
            if clip_brand == ocr_brand or not clip_ranking or clip_ranking[0][1] < threshold_whole:
                return [(ocr_brand, 1.0)] + [(b, s) for b, s in clip_ranking if b != ocr_brand]
        return clip_ranking

    methods["V5_OCR_CLIP"] = evaluate_method(eval_rows, combined_rank, threshold=threshold_whole)

    gallery_members = sorted(
        row["sample_id"] for row in rows
        if row["partition"] == "training" and row["label"] == 1 and row["brand"] not in ("unknown", "")
    )
    (Path(args.work) / "brand_gallery.json").write_text(json.dumps({
        "whole": whole_gallery, "top": top_gallery, "phash": phash_gallery,
        "aliases": aliases, "thresholds": {"clip_whole": threshold_whole,
                                           "clip_top": threshold_top, "phash": phash_threshold},
        "membership_sha256": hashlib.sha256(
            json.dumps(gallery_members).encode()
        ).hexdigest(),
    }) + "\n")

    payload = {
        "checkpoint": "PEEP-04R-C-VISUAL",
        "population": {
            "calibration_rows": len(calib_rows), "eval_rows": len(eval_rows),
            "eval_known_brand": sum(1 for row in eval_rows if row["label"] == 1 and row["brand"] != "unknown"),
            "eval_unknown_control": sum(1 for row in eval_rows if row["label"] == 0 or row["brand"] == "unknown"),
            "reference_brands": len(whole_gallery),
            "reference_images": sum(len(values) for values in whole_gallery.values()),
            "regions": ["whole", "top", "center"],
            "target_top1": 0.80,
        },
        "thresholds": {"clip_whole": threshold_whole, "clip_top": threshold_top,
                       "phash_distance": phash_threshold},
        "methods": methods,
        "limitations": [
            "Reference gallery is training-only Phish360 screenshots, not an independent legitimate logo gallery.",
            "V2/V3/V4 measure whole-screenshot or region similarity, not logo detection.",
            "Top-1 is reported both over all known-brand images (rejected counted wrong) and decided images.",
            "The visual evaluation population is Phish360-only and development-exposed.",
        ],
    }
    Path(args.out).write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    print(json.dumps({k: {m: v[m] for m in ("known", "top1_decided", "top1_all", "top3", "unknown_total", "unknown_rejection")}
                      for k, v in methods.items()}, indent=2))


if __name__ == "__main__":
    main()
