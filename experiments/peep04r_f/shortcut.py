"""PEEP-04R-F bounded visual shortcut perturbations."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from PIL import Image
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from experiments.peep04r_visual.features import ClipEncoder
from experiments.peep04r_f.visual import cosine, domain_of

MODEL = Path(r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-research\visual-model\vision_model_quantized.onnx")


def rank(vector, gallery):
    return sorted(((brand, max(cosine(vector, value) for value in refs)) for brand, refs in gallery.items()),
                  key=lambda item: (-item[1], item[0]))[0][0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")
    parser.add_argument("--out", default=str(ROOT / "docs/peep/manifests/peep04r_f_shortcut_results.json"))
    parser.add_argument("--limit", type=int, default=300)
    args = parser.parse_args()
    work = Path(args.work)
    rows = pq.read_table(work / "trainval_images.parquet").to_pylist()
    embeddings = {(item["sample_id"], item["region"]): item["embedding"]
                  for item in pq.read_table(work / "clip_embeddings.parquet").to_pylist()}
    ocr = {item["sample_id"]: item["text"] for item in pq.read_table(work / "ocr_texts.parquet").to_pylist()}
    gallery = json.loads((work / "brand_gallery.json").read_text())["whole"]
    encoder = ClipEncoder(MODEL)
    holdout = [row for row in rows if row["partition"] == "holdout" and not row["corrupt"]
               and row["label"] == 1 and row["brand"] != "unknown"]
    holdout = sorted(holdout, key=lambda row: row["sample_id"])[:args.limit]
    temp = work / "perturb"
    temp.mkdir(exist_ok=True)

    results = {}
    for name in ("baseline", "resize_half", "jpeg_q50", "metadata_stripped"):
        correct = 0
        agreement = 0
        for row in holdout:
            vector = embeddings.get((row["sample_id"], "whole"))
            if name == "baseline":
                path = Path(row["image_path"])
            else:
                path = temp / f"{row['sample_id']}_{name}.png"
                with Image.open(row["image_path"]) as source:
                    image = source.convert("RGB")
                    if name == "resize_half":
                        image = image.resize((max(1, image.width // 2), max(1, image.height // 2)),
                                             Image.Resampling.BILINEAR)
                    if name == "jpeg_q50":
                        image.save(path, format="PNG") if False else image.save(path.with_suffix(".jpg"),
                                                                                 format="JPEG", quality=50)
                        path = path.with_suffix(".jpg")
                    else:
                        image.save(path, format="PNG")
                vector = encoder.embed(path, "whole")
            prediction = rank(vector, gallery)
            correct += int(prediction == row["brand"])
            if name != "baseline":
                baseline = rank(embeddings.get((row["sample_id"], "whole"), []), gallery)
                agreement += int(prediction == baseline)
        results[name] = {"n": len(holdout), "top1": correct / max(1, len(holdout)),
                         "agreement_with_baseline": (agreement / max(1, len(holdout)) if name != "baseline" else 1.0)}

    # Blank/error diagnostics and collection-artifact AUC.
    labels = np.asarray([row["label"] for row in rows if row["partition"] == "holdout" and not row["corrupt"]])
    subset = [row for row in rows if row["partition"] == "holdout" and not row["corrupt"]]
    auc = {}
    for key, getter in (("image_width", lambda r: r["width"] or 0),
                        ("image_height", lambda r: r["height"] or 0),
                        ("image_bytes", lambda r: r["image_bytes"] or 0),
                        ("ocr_length", lambda r: len(ocr.get(r["sample_id"], "")))):
        values = np.asarray([getter(row) for row in subset], dtype=float)
        if len(set(values.tolist())) > 1:
            auc[key] = float(roc_auc_score(labels, values))
    blank = [row for row in holdout if len(ocr.get(row["sample_id"], "")) < 20]
    error_like = [row for row in holdout if any(term in ocr.get(row["sample_id"], "").lower()
                                                for term in ("error", "not found", "access denied"))]
    correct_blank = sum(1 for row in blank if rank(embeddings.get((row["sample_id"], "whole"), []), gallery) == row["brand"])
    payload = {
        "checkpoint": "PEEP-04R-F",
        "population": {"holdout_known_brand": len(holdout), "perturbed_subset": len(holdout)},
        "perturbations": results,
        "collection_artifact_auc": auc,
        "blank_error_diagnostics": {
            "blank_or_short_ocr": len(blank),
            "blank_top1": correct_blank / max(1, len(blank)),
            "error_like_pages": len(error_like),
            "note": "difficult samples were not silently removed from the primary evaluation",
        },
        "interpretation": "Prediction stability under resize, re-encoding and metadata removal is reported; AUC near 0.5 for dimensions indicates weak dimension dependence. A large drop under re-encoding would indicate collection-artifact dependence.",
    }
    Path(args.out).write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n")
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
