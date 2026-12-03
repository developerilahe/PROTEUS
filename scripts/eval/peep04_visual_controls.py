"""Local visual engineering checks, explicitly NOT a real-brand benchmark."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time

from PIL import Image, ImageDraw, ImageFont

from experiments.detection.embeddings import VisionEncoder, nearest_reference
from experiments.detection.visual import ocr_image, identify_text, combine_brand_evidence
from core.visual.hashing import phash, normalized_similarity


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    start, cpu = time.perf_counter(), time.process_time()
    encoder = VisionEncoder(args.model)
    images = {}
    for brand, color in (("Northwind", "navy"), ("Lumen", "darkgreen"), ("Cobalt", "darkred")):
        image = Image.new("RGB", (800, 240), "white")
        ImageDraw.Draw(image).text((40, 60), brand, font=ImageFont.truetype("C:/Windows/Fonts/arial.ttf", 64), fill=color)
        path = args.output / f"control-{brand}.png"
        image.save(path)
        images[brand] = path
    gallery = {brand: encoder.embed(path, logo_asset=True) for brand, path in images.items()}
    records = []
    for brand, path in images.items():
        with Image.open(path) as original:
            variant = original.resize((640, 192), Image.Resampling.LANCZOS)
            variant_path = args.output / f"resized-{brand}.png"
            variant.save(variant_path)
            phash_similarity = normalized_similarity(phash(original), phash(variant))
        before = time.perf_counter()
        vector = encoder.embed(variant_path, logo_asset=True)
        embedding_ms = (time.perf_counter()-before)*1000
        before = time.perf_counter()
        recognized = ocr_image(variant_path)
        ocr_ms = (time.perf_counter()-before)*1000
        ocr = identify_text(recognized.get("text", ""), {name: [name] for name in images})
        image_match = nearest_reference(vector, gallery)
        records.append({"controlled_brand": brand, "phash_same_asset_similarity": phash_similarity,
                        "embedding_ms": embedding_ms, "ocr_ms": ocr_ms,
                        "combined": combine_brand_evidence(ocr, image_match)})
        assert encoder.embed(variant_path, logo_asset=True) == vector
    result = {"population": "3 generated synthetic logo-text assets and their resized derivatives",
              "purpose": "engineering execution only; references and probes intentionally related",
              "real_world_visual_accuracy": "NOT_ESTABLISHED",
              "visual_phishing_classification": "NOT_COMPUTABLE",
              "reference_gallery_qualification": "CONTROLLED_SYNTHETIC_ONLY",
              "image_preprocessing": "letterbox isolated logo assets; not screenshot logo localization",
              "reference_embedding_cache_hits": encoder.cache_hits,
              "records": records, "model_bytes": args.model.stat().st_size,
              "wall_seconds": time.perf_counter()-start, "process_cpu_seconds": time.process_time()-cpu}
    result["python_onnx_peak_working_set_bytes"] = int(subprocess.check_output(
        ["powershell.exe", "-NoProfile", "-Command", f"(Get-Process -Id {os.getpid()}).PeakWorkingSet64"],
        text=True).strip())
    result["ocr_subprocess_memory"] = "NOT_MEASURED"
    (args.output / "visual-controls.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
