"""Experimental visual + three-modality detector wrapper.

This composes the frozen B4/Phish360 URL+HTML detector with the frozen local
visual classifier and training-only brand gallery. It never replaces
authoritative production scoring.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

from core.experimental.detection_inference import Detector
from experiments.peep04r_visual.features import ClipEncoder
from experiments.peep04r_visual.multimodal import ocr_features
from experiments.detection.visual import ocr_image

MODEL_SHA = "583fd1110a514667812fee7d684952aaf82a99b959760c8d7dca7e0ab9839299"


def sigmoid(value: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-700.0, min(700.0, value))))


class VisualMultimodalDetector:
    def __init__(self, base_dir: Path, base_sha: str, work: Path, clip_model: Path):
        self.base = Detector(base_dir, base_sha)
        self.encoder = ClipEncoder(clip_model)
        self.model = json.loads((work / "visual_model.json").read_text())
        self.gallery = json.loads((work / "brand_gallery.json").read_text())
        self.fusion = json.loads((work / "fusion_models.json").read_text())
        self.version = f"{self.base.version}+visual-v1"

    def visual(self, path: Path) -> dict:
        whole = self.encoder.embed(path, "whole")
        top = self.encoder.embed(path, "top")
        ocr = ocr_image(path)
        text = str(ocr.get("text") or "")
        features = np.asarray(list(whole) + list(top) + ocr_features(text), dtype=np.float32)
        margin = float(np.dot(np.asarray(self.model["coef"], dtype=np.float32), features) + self.model["intercept"])
        score = sigmoid(self.model["platt_coef"] * margin + self.model["platt_intercept"])
        threshold = float(self.model["threshold"])
        ranking = sorted(
            ((brand, max(float(np.dot(np.asarray(vector, dtype=np.float32), np.asarray(whole, dtype=np.float32)))
                         for vector in vectors))
             for brand, vectors in self.gallery["whole"].items()),
            key=lambda item: (-item[1], item[0]),
        )
        brand_threshold = float(self.gallery["thresholds"]["clip_whole"])
        accepted = bool(ranking and ranking[0][1] >= brand_threshold)
        return {
            "status": "AVAILABLE", "brand": ranking[0][0] if accepted else None,
            "brand_status": "MATCH" if accepted else "UNKNOWN",
            "top3": [{"brand": brand, "score": value} for brand, value in ranking[:3]],
            "visual_score": float(score),
            "visual_call": "PHISH" if score >= threshold else "ABSTAIN" if score >= min(0.2, threshold) else "BENIGN",
            "ocr_status": ocr.get("status"), "ocr_chars": len(text),
            "model_sha256": MODEL_SHA,
        }

    def detect(self, url: str, html: str | None, screenshot_path: Path | None = None) -> dict:
        result = dict(self.base.detect(url, html))
        if screenshot_path is None or not Path(screenshot_path).exists():
            result["visual"] = {"status": "UNAVAILABLE", "reason": "screenshot unavailable"}
            result["multimodal"] = {"policy": "abstain", "score": None, "call": "ABSTAIN",
                                    "reason": "screenshot unavailable"}
            return result
        visual = self.visual(Path(screenshot_path))
        result["available_modalities"] = {**result["available_modalities"], "visual": True}
        result["visual"] = visual
        scores = result.get("modality_scores", {})
        values = {"D1": scores.get("D1"), "D2": scores.get("D2"), "visual_score": visual["visual_score"]}
        selected = None
        for name in ("M7_full", "M5_url_visual", "M6_html_visual"):
            entry = self.fusion[name]
            if all(values.get(key) is not None for key in entry["keys"]):
                selected = (name, entry)
                break
        if selected is not None:
            name, entry = selected
            vector = np.asarray([values[key] for key in entry["keys"]], dtype=np.float32)
            margin = float(np.dot(np.asarray(entry["coef"], dtype=np.float32), vector) + entry["intercept"])
            score = sigmoid(entry["platt_coef"] * margin + entry["platt_intercept"])
            threshold = float(entry["threshold"])
            call = "PHISH" if score >= threshold else "ABSTAIN" if score >= min(0.2, threshold) else "BENIGN"
            result["multimodal"] = {
                "policy": name, "score": score, "call": call,
                "modalities": entry["keys"],
                "score_semantics": "research estimate; not production probability",
            }
        else:
            result["multimodal"] = {"policy": "abstain", "score": None, "call": "ABSTAIN",
                                    "reason": "insufficient modality overlap"}
        result["warning"] = "Visual and multimodal outputs are experimental; authoritative scoring is unchanged"
        return result
