"""Resumable CLIP and Windows OCR feature extraction for Phish360 trainval."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
from PIL import Image, ImageOps

MODEL_SHA256 = "583fd1110a514667812fee7d684952aaf82a99b959760c8d7dca7e0ab9839299"

_ENCODER = None


def _init_encoder(model_path: str) -> None:
    global _ENCODER
    _ENCODER = ClipEncoder(Path(model_path))


def _clip_task(task: tuple[str, str, str, str]) -> dict:
    sample_id, path, image_sha, region = task
    vector = _ENCODER.embed(Path(path), region)
    return {"sample_id": sample_id, "image_sha256": image_sha, "region": region,
            "embedding": vector, "model_sha256": MODEL_SHA256}


class ClipEncoder:
    def __init__(self, model: Path):
        if model.stat().st_size > 100_000_000:
            raise ValueError("oversize model")
        with model.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != MODEL_SHA256:
                raise ValueError("vision model checksum mismatch")
        import onnxruntime as ort
        options = ort.SessionOptions()
        options.intra_op_num_threads = 1
        options.inter_op_num_threads = 1
        self.session = ort.InferenceSession(
            str(model), sess_options=options, providers=["CPUExecutionProvider"]
        )
        self.cache: dict[tuple[str, str], list[float]] = {}

    def embed(self, path: Path, region: str = "whole") -> list[float]:
        raw = path.read_bytes()
        digest = (hashlib.sha256(raw).hexdigest(), region)
        if digest in self.cache:
            return list(self.cache[digest])
        with Image.open(io.BytesIO(raw)) as source:
            if source.width * source.height > 12_000_000:
                raise ValueError("image pixel limit exceeded")
            image = ImageOps.exif_transpose(source).convert("RGB")
        if region == "whole":
            image = _center_crop(image, 224)
        elif region == "top":
            image = _pad(_crop(image, 0.0, 0.0, 1.0, 0.38), 224)
        elif region == "center":
            image = _pad(_crop(image, 0.20, 0.20, 0.80, 0.80), 224)
        elif region == "left":
            image = _pad(_crop(image, 0.0, 0.0, 0.45, 1.0), 224)
        else:
            raise ValueError(f"unknown region {region}")
        array = np.asarray(image.resize((224, 224), Image.Resampling.BICUBIC), dtype=np.float32) / 255.0
        array = (array - np.array([0.48145466, 0.4578275, 0.40821073], dtype=np.float32)) / np.array(
            [0.26862954, 0.26130258, 0.27577711], dtype=np.float32
        )
        output = self.session.run(["image_embeds"], {"pixel_values": array.transpose(2, 0, 1)[None]})[0][0]
        vector = output.tolist()
        length = sum(value * value for value in vector) ** 0.5
        vector = [value / length for value in vector]
        if len(self.cache) >= 256:
            self.cache.pop(next(iter(self.cache)))
        self.cache[digest] = vector
        return list(vector)


def _center_crop(image: Image.Image, size: int) -> Image.Image:
    width, height = image.size
    factor = size / min(width, height)
    image = image.resize((int(width * factor), int(height * factor)), Image.Resampling.BICUBIC)
    left, top = (image.width - size) // 2, (image.height - size) // 2
    return image.crop((left, top, left + size, top + size))


def _crop(image: Image.Image, x0: float, y0: float, x1: float, y1: float) -> Image.Image:
    width, height = image.size
    return image.crop((int(width * x0), int(height * y0), int(width * x1), int(height * y1)))


def _pad(image: Image.Image, size: int) -> Image.Image:
    return ImageOps.pad(image, (size, size), method=Image.Resampling.BICUBIC, color="white")


def run_clip(rows: list[dict], work: Path, model: Path, regions: list[str], workers: int) -> dict:
    output = work / "clip_embeddings.parquet"
    existing = set()
    if output.exists():
        for item in pq.read_table(output, columns=["image_sha256", "region"]).to_pylist():
            existing.add((item["image_sha256"], item["region"]))
    tasks = []
    for row in rows:
        if row["corrupt"] or not row["image_sha256"]:
            continue
        for region in regions:
            if (row["image_sha256"], region) not in existing:
                tasks.append((row["sample_id"], row["image_path"], row["image_sha256"], region))
    if not tasks:
        return {"status": "CACHED", "tasks": 0, "path": str(output)}
    new_rows = []
    with ProcessPoolExecutor(max_workers=workers, initializer=_init_encoder, initargs=(str(model),)) as executor:
        for index, item in enumerate(executor.map(_clip_task, tasks, chunksize=8), 1):
            new_rows.append(item)
            if index % 500 == 0:
                print("clip", index, flush=True)
    if output.exists():
        old = pq.read_table(output).to_pylist()
    else:
        old = []
    combined = old + new_rows
    schema = pa.schema([
        ("sample_id", pa.string()), ("image_sha256", pa.string()),
        ("region", pa.string()), ("embedding", pa.list_(pa.float32())),
        ("model_sha256", pa.string()),
    ])
    pq.write_table(pa.Table.from_pylist(combined, schema=schema), output, compression="zstd")
    return {"status": "OK", "tasks": len(tasks), "rows": len(combined), "path": str(output)}


def _ocr_task(path: str) -> dict:
    from experiments.detection.visual import ocr_image
    try:
        result = ocr_image(Path(path))
    except Exception as error:
        return {"text": "", "status": "ERROR", "error": type(error).__name__}
    return {"text": str(result.get("text") or ""), "status": str(result.get("status") or "UNAVAILABLE"),
            "language": result.get("language"), "engine": result.get("engine")}


def run_ocr(rows: list[dict], work: Path, workers: int) -> dict:
    output = work / "ocr_texts.parquet"
    existing = set()
    if output.exists():
        existing = {item["sample_id"] for item in pq.read_table(output, columns=["sample_id"]).to_pylist()}
    tasks = [(row["sample_id"], row["image_path"]) for row in rows
             if not row["corrupt"] and row["sample_id"] not in existing]
    if not tasks:
        return {"status": "CACHED", "tasks": 0, "path": str(output)}
    results = []
    with ProcessPoolExecutor(max_workers=workers) as executor:
        for index, ((sample_id, _), item) in enumerate(zip(tasks, executor.map(_ocr_task, [t[1] for t in tasks], chunksize=4)), 1):
            item["sample_id"] = sample_id
            results.append(item)
            if index % 250 == 0:
                print("ocr", index, flush=True)
    old = pq.read_table(output).to_pylist() if output.exists() else []
    combined = old + results
    schema = pa.schema([
        ("sample_id", pa.string()), ("text", pa.string()), ("status", pa.string()),
        ("language", pa.string()), ("engine", pa.string()), ("error", pa.string()),
    ])
    pq.write_table(pa.Table.from_pylist(combined, schema=schema), output, compression="zstd")
    return {"status": "OK", "tasks": len(tasks), "rows": len(combined), "path": str(output)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual\trainval_images.parquet")
    parser.add_argument("--work", default=r"C:\Users\hm\AppData\Local\Temp\opencode\phish360_work\visual")
    parser.add_argument("--model", default=r"C:\Users\hm\AppData\Local\Temp\opencode\peep04-research\visual-model\vision_model_quantized.onnx")
    parser.add_argument("--mode", choices=["clip", "ocr", "both"], default="both")
    parser.add_argument("--regions", default="whole,top")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    rows = pq.read_table(args.cache).to_pylist()
    payload = {}
    if args.mode in ("clip", "both"):
        payload["clip"] = run_clip(rows, work, Path(args.model), args.regions.split(","), args.workers)
    if args.mode in ("ocr", "both"):
        payload["ocr"] = run_ocr(rows, work, min(args.workers, 6))
    print(json.dumps(payload, indent=2), flush=True)


if __name__ == "__main__":
    main()
