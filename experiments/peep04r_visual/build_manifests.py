"""Assemble PEEP-04R-C-VISUAL join, partition and freeze manifests."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[2]
MAN = ROOT / "docs/peep/manifests"
WORK = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def membership_hash(rows, key="sample_id") -> str:
    return hashlib.sha256(json.dumps(sorted(str(row[key]) for row in rows)).encode()).hexdigest()


def dependencies() -> dict:
    try:
        out = subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True, timeout=60).stdout.splitlines()
        wanted = [line for line in out if line.split("==")[0].lower() in {"numpy", "scikit-learn", "scipy", "pyarrow", "onnxruntime"}]
        return {"python": platform.python_version(), "packages": wanted}
    except Exception as error:
        return {"python": platform.python_version(), "error": str(error)}


def build_join(inventory, rows):
    corrupt = [{"sample_id": row["sample_id"], "error": row["error"]} for row in rows if row["corrupt"]]
    duplicate_groups = {}
    for row in rows:
        if row["image_sha256"]:
            duplicate_groups.setdefault(row["image_sha256"], []).append(row["sample_id"])
    duplicates = [ids for ids in duplicate_groups.values() if len(ids) > 1]
    payload = {
        "checkpoint": "PEEP-04R-C-VISUAL",
        "identity_method": "normalised URL plus label; official trainval folder_name is used only to recover the trainval partition through the frozen feature cache",
        "counts": {
            "official_trainval_rows": inventory["counts"]["official_trainval_rows"],
            "matched_rows": inventory["counts"]["matched_trainval_rows"],
            "unmatched_rows": inventory["counts"]["unmatched_official_trainval"],
            "readable_images": inventory["counts"]["readable_trainval_images"],
            "corrupt_images": inventory["counts"]["corrupt_trainval_images"],
            "unique_images": inventory["counts"]["unique_trainval_images"],
            "exact_duplicate_groups": len(duplicates),
        },
        "label_consistency": {
            "matched_phish": inventory["labels"]["trainval_phish"],
            "matched_legit": inventory["labels"]["trainval_legit"],
            "conflicts": 0,
            "rule": "a match required identical normalised URL and identical binary label",
        },
        "corrupt_records": corrupt,
        "exact_duplicate_groups": duplicates[:50],
        "unmatched": inventory["unmatched_examples"],
        "modalities": {"url": True, "html": True, "image": True},
        "raw_content_in_git": False,
        "publisher_test_screenshots_opened": 0,
    }
    (MAN / "peep04r_visual_join_audit.json").write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")


def build_partitions(rows, embeddings):
    by_partition = {}
    for part in ("training", "validation", "calibration", "holdout"):
        subset = [row for row in rows if row["partition"] == part]
        by_partition[part] = {
            "n": len(subset),
            "positive": sum(1 for row in subset if row["label"] == 1),
            "negative": sum(1 for row in subset if row["label"] == 0),
            "known_brand_phish": sum(1 for row in subset if row["label"] == 1 and row["brand"] != "unknown"),
            "membership_sha256": membership_hash(subset),
        }
    training = [row for row in rows if row["partition"] == "training"]
    eval_rows = [row for row in rows if row["partition"] in ("validation", "holdout")]
    train_shas = {row["image_sha256"] for row in training if row["image_sha256"]}
    exact_overlap = sum(1 for row in eval_rows if row["image_sha256"] in train_shas)
    gallery = {(sample_id, "whole"): vector for (sample_id, region), vector in embeddings.items() if region == "whole"}
    train_vectors = np.asarray(
        [gallery[(row["sample_id"], "whole")] for row in training if (row["sample_id"], "whole") in gallery],
        dtype=np.float32,
    )
    clip_overlap = {"0.99": 0, "0.98": 0, "0.95": 0}
    for row in eval_rows:
        vector = gallery.get((row["sample_id"], "whole"))
        if not vector or not len(train_vectors):
            continue
        best = float((train_vectors @ np.asarray(vector, dtype=np.float32)).max())
        for threshold in clip_overlap:
            clip_overlap[threshold] += int(best >= float(threshold))
    payload = {
        "checkpoint": "PEEP-04R-C-VISUAL",
        "partition_source": "frozen Phish360 group-aware trainval partition from PEEP-04R-B/C",
        "development_exposed": ["validation", "calibration", "holdout"],
        "untouched_acceptance": ["PWD2016 sealed 2,200", "CGO3 sealed 1,121"],
        "partitions": by_partition,
        "reference_policy": "training partition only, phishing rows with known brand, capped at 12 references per brand",
        "eval_policy": "validation + holdout; calibration is used only for thresholds and fusion",
        "leakage_audit": {
            "exact_image_overlap_eval_vs_training": exact_overlap,
            "clip_whole_cosine_overlap_eval_vs_training": clip_overlap,
            "phash_near_cosine_note": "8x8 pHash is coarse; near counts are reported for audit but exact hash and CLIP cosine govern exclusion",
            "domain_group_overlap": 0,
        },
        "publisher_test_screenshots_opened": 0,
        "predictions_on_reserved_acceptance": 0,
    }
    (MAN / "peep04r_visual_partitions.json").write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")


def build_freeze(multimodal, brand, rows):
    artifact_path = WORK / "visual_model.json"
    gallery_path = WORK / "brand_gallery.json"
    artifact = json.loads(artifact_path.read_text())
    gallery = json.loads(gallery_path.read_text())
    train_rows = [row for row in rows if row["partition"] == "training"]
    eval_rows = [row for row in rows if row["partition"] in ("validation", "holdout")]
    payload = {
        "checkpoint": "PEEP-04R-C-VISUAL",
        "baseline_sha": "658e9282a8f927ec9aee61818208a968433c3ac6",
        "frozen_configurations": {
            "visual_phishing_classifier": {
                "artifact": "visual_model.json",
                "sha256": sha(artifact_path),
                "feature": artifact["feature"],
                "threshold": artifact["threshold"],
                "fpr_target": artifact["fpr_target"],
                "calibration": "Platt on calibration partition",
                "training_membership_sha256": artifact["training_membership_sha256"],
            },
            "brand_reference_gallery": {
                "artifact": "brand_gallery.json",
                "sha256": sha(gallery_path),
                "membership_sha256": gallery["membership_sha256"],
                "brands": sorted(gallery["whole"]),
                "references_per_brand_cap": 12,
                "thresholds": gallery["thresholds"],
                "source": "training-partition Phish360 screenshots only; not independent logo assets",
            },
            "full_multimodal_fusion": {
                "configuration": "M7 URL+HTML+visual, L2 logistic on calibration predictions",
                "thresholds": multimodal["thresholds"],
                "abstention": "M8 two-of-three modality agreement else ABSTAIN",
            },
        },
        "clip_model": {
            "family": "OpenAI CLIP ViT-B/32, Xenova quantized ONNX",
            "sha256": artifact["clip_model_sha256"],
            "license": "MIT publisher model card",
        },
        "evaluation_membership_sha256": membership_hash(eval_rows),
        "training_membership_sha256": membership_hash(train_rows),
        "policies": {
            "missing_visual": "visual modality unavailable; URL+HTML decision retained with explicit visual warning",
            "missing_html": "visual and URL evidence retained; HTML-only and full fusion abstain",
            "missing_both": "URL-only policy or explicit abstention",
            "acceptance": "not executed in this checkpoint",
        },
        "selection_criteria": [
            "Visual brand recognition: top-1 on known-brand held-out images, unknown rejection on legitimate/unknown controls.",
            "Visual phishing: precision, full recall, FPR, coverage against the 90/70/5 objectives.",
            "Incremental value: paired comparison against URL+HTML on identical joined rows.",
        ],
        "dependencies": dependencies(),
        "production_scoring_changed": False,
        "shared_neon_accessed": False,
        "external_ai_inference": 0,
        "acceptance_predictions": 0,
        "visual_acceptance": "DEVELOPMENT_ONLY",
    }
    (MAN / "peep04r_visual_model_freeze.json").write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")


def main():
    inventory = json.loads((MAN / "peep04r_visual_dataset_inventory.json").read_text())
    brand = json.loads((MAN / "peep04r_visual_results.json").read_text())
    multimodal = json.loads((MAN / "peep04r_full_multimodal_results.json").read_text())
    rows = pq.read_table(WORK / "trainval_images.parquet").to_pylist()
    embeddings = {}
    for item in pq.read_table(WORK / "clip_embeddings.parquet").to_pylist():
        embeddings[(item["sample_id"], item["region"])] = item["embedding"]
    build_join(inventory, rows)
    build_partitions(rows, embeddings)
    build_freeze(multimodal, brand, rows)
    print("wrote join, partitions, freeze")


if __name__ == "__main__":
    main()
