"""Pinned CLIP ONNX CPU embeddings and explicit nearest-reference rejection."""
from __future__ import annotations

import hashlib
import math
from pathlib import Path

from PIL import Image, ImageOps

MODEL_SHA256 = "583fd1110a514667812fee7d684952aaf82a99b959760c8d7dca7e0ab9839299"


def normalized(vector):
    if not vector or any(not math.isfinite(value) for value in vector):
        raise ValueError("invalid embedding")
    length = math.sqrt(sum(value*value for value in vector))
    if length == 0:
        raise ValueError("zero embedding")
    return [value/length for value in vector]


def nearest_reference(vector, gallery, threshold=0.85, minimum_margin=0.05):
    query = normalized(vector)
    rankings = []
    for brand, reference in gallery.items():
        ref = normalized(reference)
        if len(ref) != len(query):
            raise ValueError("embedding dimension mismatch")
        score = sum(a*b for a, b in zip(query, ref))
        rankings.append({"brand": brand, "cosine_similarity": score})
    rankings.sort(key=lambda row: (-row["cosine_similarity"], row["brand"]))
    accepted = bool(rankings and rankings[0]["cosine_similarity"] >= threshold and
                    (len(rankings) == 1 or rankings[0]["cosine_similarity"] -
                     rankings[1]["cosine_similarity"] >= minimum_margin))
    return {"status": "MATCH" if accepted else "UNKNOWN",
            "brand": rankings[0]["brand"] if accepted else None, "top3": rankings[:3],
            "threshold_status": "EXPERIMENTAL_UNCALIBRATED",
            "authorization": "UNKNOWN", "phishing_classification": "NOT_COMPUTABLE"}


class VisionEncoder:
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
        self.session = ort.InferenceSession(str(model), sess_options=options, providers=["CPUExecutionProvider"])
        self.cache = {}
        self.cache_hits = 0

    def embed(self, path: Path, *, logo_asset=False):
        import numpy as np
        if path.stat().st_size > 12_000_000:
            raise ValueError("oversize image")
        raw = path.read_bytes()
        digest = (hashlib.sha256(raw).hexdigest(), bool(logo_asset))
        if digest in self.cache:
            self.cache_hits += 1
            return list(self.cache[digest])
        with Image.open(path) as source:
            if source.width*source.height > 10_000_000:
                raise ValueError("image pixel limit exceeded")
            image = ImageOps.exif_transpose(source).convert("RGB")
            if logo_asset:
                # Isolated wide logos lose their entire content under center-crop.
                image = ImageOps.pad(image, (224, 224), method=Image.Resampling.BICUBIC, color="white")
            else:
                width, height = image.size
                factor = 224/min(width, height)
                image = image.resize((int(width*factor), int(height*factor)), Image.Resampling.BICUBIC)
                left, top = (image.width-224)//2, (image.height-224)//2
                image = image.crop((left, top, left+224, top+224))
            array = np.asarray(image, dtype=np.float32)/255.0
        array = (array-np.array([0.48145466, 0.4578275, 0.40821073], dtype=np.float32))/np.array(
            [0.26862954, 0.26130258, 0.27577711], dtype=np.float32)
        output = self.session.run(["image_embeds"], {"pixel_values": array.transpose(2, 0, 1)[None]})[0][0]
        embedding = normalized(output.tolist())
        if len(self.cache) >= 1024:
            self.cache.pop(next(iter(self.cache)))
        self.cache[digest] = embedding
        return list(embedding)
