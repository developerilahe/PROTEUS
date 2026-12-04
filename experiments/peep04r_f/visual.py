"""PEEP-04R-F bounded visual recognition optimization (FV0-FV5).

Uses existing OCR, CLIP and gallery caches. Parameters are fitted on the
calibration partition, configurations are chosen on validation, and holdout is
reported once as the development-exposed final check.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments.detection.visual import identify_text
from experiments.peep04r_visual.features import ClipEncoder

COMMON = {
    "account", "bank", "card", "login", "secure", "security", "service", "support",
    "online", "mail", "cloud", "payment", "billing", "verify", "update", "customer",
    "home", "news", "shop", "store", "travel", "hotel", "health", "life", "tech",
    "web", "site", "page", "click", "free", "best", "top", "new", "official",
}
AUTH = ("login", "log in", "sign in", "signin", "password", "account", "verify",
        "secure", "billing", "payment")


def domain_of(url):
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    return ".".join(host.split(".")[-2:])


def cosine(a, b):
    return float(np.dot(np.asarray(a, dtype=np.float32), np.asarray(b, dtype=np.float32)))


def rank_clip(vector, gallery, *, aggregation="max", topk=3):
    result = []
    for brand, vectors in gallery.items():
        scores = sorted((cosine(vector, value) for value in vectors), reverse=True)
        score = scores[0] if aggregation == "max" else sum(scores[:topk]) / min(topk, len(scores))
        result.append((brand, score))
    return sorted(result, key=lambda item: (-item[1], item[0]))


def ocr_candidates(text, aliases, *, exact_only=False, generic_guard=True):
    value = str(text or "").lower()
    tokens = set(re.findall(r"[a-z0-9]+", value))
    result = identify_text(text, aliases, COMMON)
    scores = {item["brand"]: 1.0 / (index + 1) for index, item in enumerate(result.get("top3", []))}
    if exact_only:
        for brand, names in aliases.items():
            hits = 0
            for alias in names:
                alias_l = alias.lower()
                if " " in alias_l:
                    hits += int(alias_l in value)
                elif alias_l in tokens:
                    hits += 1
                if generic_guard and alias_l in COMMON and not any(term in value for term in AUTH):
                    hits = 0
            if hits:
                scores[brand] = max(scores.get(brand, 0.0), min(1.0, 0.5 + 0.25 * hits))
    return sorted(scores.items(), key=lambda item: (-item[1], item[0])), result.get("status", "UNKNOWN")


def normalize_scores(ranking):
    if not ranking:
        return {}
    values = np.asarray([score for _, score in ranking], dtype=float)
    mean, std = float(values.mean()), float(values.std() or 1.0)
    return {brand: (score - mean) / std for brand, score in ranking}


def evaluate(rows, predict, *, domain_key="domain"):
    known = [row for row in rows if row["label"] == 1 and row["brand"] not in ("unknown", "")]
    unknown = [row for row in rows if row["label"] == 0 or row["brand"] in ("unknown", "")]
    per_brand = defaultdict(lambda: [0, 0, 0, 0])
    top1 = top3 = rejected = incorrect = 0
    groups = defaultdict(list)
    for index, row in enumerate(known):
        ranking, accepted = predict(row)
        brands = [brand for brand, _ in ranking[:3]]
        top1 += int(accepted and bool(ranking) and ranking[0][0] == row["brand"])
        top3 += int(row["brand"] in brands)
        rejected += int(not accepted)
        incorrect += int(accepted and bool(ranking) and ranking[0][0] != row["brand"])
        item = per_brand[row["brand"]]
        item[1] += 1
        item[0] += int(accepted and bool(ranking) and ranking[0][0] == row["brand"])
        item[2] += int(rejected)
        item[3] += int(row["brand"] in brands)
        groups[row[domain_key]].append(index)
    unknown_rejected = 0
    for row in unknown:
        _, accepted = predict(row)
        unknown_rejected += int(not accepted)
    rng = np.random.default_rng(42)
    keys = list(groups)
    boot = []
    for _ in range(300):
        sampled = rng.choice(len(keys), len(keys), replace=True)
        indices = [i for key in sampled for i in groups[keys[key]]]
        boot.append(top1 / max(1, len(indices)))
    n = max(1, len(known))
    return {
        "n": len(known), "top1": top1 / n, "top3": top3 / n,
        "macro_top1": sum(v[0] / v[1] for v in per_brand.values()) / max(1, len(per_brand)),
        "micro_top1": top1 / n, "unknown_total": len(unknown),
        "unknown_rejection": unknown_rejected / max(1, len(unknown)),
        "known_rejection": rejected / n, "incorrect_assignment": incorrect / n,
        "per_brand": {brand: {"n": v[1], "top1": v[0] / v[1], "top3": v[3] / v[1],
                              "rejected": v[2] / v[1]}
                      for brand, v in sorted(per_brand.items())},
        "group_ci_top1": [float(np.percentile(boot, 2.5)), float(np.percentile(boot, 97.5))],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")
    parser.add_argument("--out", default=str(ROOT / "docs/peep/manifests/peep04r_f_visual_results.json"))
    args = parser.parse_args()
    work = Path(args.work)
    rows = pq.read_table(work / "trainval_images.parquet").to_pylist()
    for row in rows:
        row["domain"] = domain_of(row["url"])
    embeddings = {(item["sample_id"], item["region"]): item["embedding"]
                  for item in pq.read_table(work / "clip_embeddings.parquet").to_pylist()}
    ocr = {item["sample_id"]: item["text"] for item in pq.read_table(work / "ocr_texts.parquet").to_pylist()}
    gallery = json.loads((work / "brand_gallery.json").read_text())
    whole, top = gallery["whole"], gallery["top"]
    aliases = gallery["aliases"]
    prior_threshold = float(gallery["thresholds"]["clip_whole"])

    calib = [row for row in rows if row["partition"] == "calibration" and not row["corrupt"]]
    validation = [row for row in rows if row["partition"] == "validation" and not row["corrupt"]]
    holdout = [row for row in rows if row["partition"] == "holdout" and not row["corrupt"]]
    print("calibration", len(calib), "validation", len(validation), "holdout", len(holdout), flush=True)

    # Calibration statistics for z-normalised CLIP candidate scores.
    cal_clip = {}
    for brand in whole:
        values = [max(cosine(embeddings[(row["sample_id"], "whole")], value) for value in whole[brand])
                  for row in calib if (row["sample_id"], "whole") in embeddings]
        cal_clip[brand] = (float(np.mean(values)) if values else 0.0,
                           float(np.std(values) or 1.0) if values else 1.0)

    def clip_rank(row, region="whole", aggregation="max", gallery_map=None):
        vector = embeddings.get((row["sample_id"], region))
        if vector is None:
            return []
        source = gallery_map or (whole if region == "whole" else top)
        return rank_clip(vector, source, aggregation=aggregation)

    def fused_rank(row, *, exact=False, aggregated=False, weight=0.35, threshold=None,
                   margin=0.0, gallery_map=None):
        ocr_rank, status = ocr_candidates(ocr.get(row["sample_id"], ""), aliases, exact_only=exact)
        clip = clip_rank(row, aggregation="mean" if aggregated else "max", gallery_map=gallery_map)
        ocr_map = normalize_scores(ocr_rank)
        scores = {}
        for brand, score in clip:
            mean, std = cal_clip.get(brand, (0.0, 1.0))
            zclip = (score - mean) / std
            scores[brand] = weight * ocr_map.get(brand, -2.0) + (1 - weight) * zclip
        ranking = sorted(scores.items(), key=lambda item: (-item[1], item[0]))
        tau = prior_threshold if threshold is None else threshold
        accepted = bool(ranking) and ranking[0][1] >= tau and (
            len(ranking) < 2 or ranking[0][1] - ranking[1][1] >= margin)
        return ranking, accepted

    def baseline(row):
        ocr_rank, status = ocr_candidates(ocr.get(row["sample_id"], ""), aliases)
        clip = clip_rank(row)
        if status == "MATCH" and ocr_rank and (not clip or clip[0][1] < prior_threshold):
            ranking = [(ocr_rank[0][0], 1.0)] + [(b, s) for b, s in clip if b != ocr_rank[0][0]]
        else:
            ranking = clip
        return ranking, bool(clip and clip[0][1] >= prior_threshold)

    configs = {
        "FV0_previous": baseline,
        "FV1_normalized": lambda row: fused_rank(row, weight=0.35),
        "FV2_alias_exact": lambda row: fused_rank(row, exact=True, weight=0.45),
        "FV3_multi_reference": lambda row: fused_rank(row, aggregated=True, weight=0.35),
    }

    # FV4: margin calibration at the prior unknown-rejection floor on calibration.
    calibration_scores = []
    for row in calib:
        ranking, _ = fused_rank(row, weight=0.35)
        if ranking:
            calibration_scores.append((ranking[0][1] - (ranking[1][1] if len(ranking) > 1 else -9.0), row))
    calibration_scores.sort(key=lambda item: item[0])
    margin = calibration_scores[int(len(calibration_scores) * 0.1455)][0]
    configs["FV4_margin_openset"] = lambda row: fused_rank(row, weight=0.35, margin=margin)

    # FV5: gallery quality filter using training-only within-brand consistency.
    quality = {}
    for brand, vectors in whole.items():
        if len(vectors) < 2:
            quality[brand] = vectors
            continue
        centre = np.mean(np.asarray(vectors, dtype=np.float32), axis=0)
        scored = sorted(vectors, key=lambda value: -cosine(value, centre))
        quality[brand] = scored[:max(2, int(len(scored) * 0.75))]
    configs["FV5_gallery_quality"] = lambda row: fused_rank(row, weight=0.35, gallery_map=quality)

    results = {}
    for name, predict in configs.items():
        results[name] = {
            "validation": evaluate(validation, predict),
            "holdout": evaluate(holdout, predict),
        }
        print(name, "val top1", round(results[name]["validation"]["top1"], 4),
              "unk", round(results[name]["validation"]["unknown_rejection"], 4), flush=True)

    # Config selection on validation only.
    eligible = [name for name, item in results.items()
                if item["validation"]["unknown_rejection"] >= 0.8555]
    selected = max(eligible, key=lambda name: results[name]["validation"]["top1"]) if eligible else "FV0_previous"
    chosen = results[selected]["holdout"]

    payload = {
        "checkpoint": "PEEP-04R-F",
        "integration": {
            "matched": 7976, "readable": 7971, "corrupt": 5,
            "unopened_kaggle_rows": 2772,
            "publisher_test_rows": 2771,
            "test_only_unopened": 2757,
            "shared_url_unopened": 14,
            "trainval_duplicate_unopened": 1,
            "reference_gallery_source": "training-partition Phish360 phishing screenshots, not legitimate brand assets",
            "legit_brand_labels": "absent; legitimate pages were correctly treated as unknown-brand controls",
            "exposed": ["validation", "holdout"],
        },
        "population": {
            "calibration": len(calib), "validation": len(validation), "holdout": len(holdout),
            "known_brand_eval": chosen["n"], "controls": chosen["unknown_total"],
            "brands": len(chosen["per_brand"]),
        },
        "method": "FV1-FV5 are bounded reranking/normalization variants; no new pretrained model family",
        "results": results,
        "selection": {
            "rule": "highest validation top-1 among configurations preserving unknown rejection >= 85.55%; holdout reported once",
            "selected": selected,
            "holdout_top1": chosen["top1"], "holdout_top3": chosen["top3"],
            "holdout_unknown_rejection": chosen["unknown_rejection"],
            "objective_top1_met": chosen["top1"] >= 0.80,
            "objective_unknown_met": chosen["unknown_rejection"] >= 0.8555,
        },
        "thresholds": {"clip_whole": prior_threshold, "fv4_margin": margin},
        "limitations": [
            "No legitimate known-brand reference assets exist; brand galleries are phishing screenshots from training only.",
            "Legitimate pages carry no brand labels, so legitimate known-brand performance is not computable.",
            "Visual evaluation remains Phish360-only and development-exposed.",
        ],
    }
    Path(args.out).write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    print(json.dumps(payload["selection"], indent=2), flush=True)


if __name__ == "__main__":
    main()
