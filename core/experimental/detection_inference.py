"""Experimental URL+HTML inference; consumes only a pinned local bundle."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from urllib.parse import urlsplit

from .detection_features import VERSION, extract
from .detection_model import LinearTextModel


def sigmoid(value):
    return 1 / (1 + math.exp(-max(-700, min(700, value))))


def legitimate_association(url: str, official_domains: list[str]) -> dict:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    matched = next((domain for domain in official_domains
                    if host == domain or host.endswith("." + domain)), None)
    return {"state": "OFFICIAL_REFERENCE_DOMAIN" if matched else "UNRESOLVED",
            "reference_domain": matched, "alert_suppressed": False,
            "note": "Reference association is not proof of authorization or absence of compromise; hosting alone grants no trust"}


class Detector:
    def __init__(self, root: Path, manifest_sha256: str):
        raw = (root / "bundle.json").read_bytes()
        if len(raw) > 100_000 or hashlib.sha256(raw).hexdigest() != manifest_sha256:
            raise ValueError("bundle checksum mismatch")
        bundle = json.loads(raw)
        if bundle.get("feature_version") != VERSION:
            raise ValueError("feature version mismatch")
        selected = bundle["selected"]
        for name in ("D1", "D2", "D4"):
            entry = selected[name]
            for key in ("threshold", "calibration_coef", "calibration_intercept"):
                if type(entry[key]) not in (int, float) or not math.isfinite(entry[key]):
                    raise ValueError("invalid calibration")
            if not 0 <= entry["threshold"] <= 1:
                raise ValueError("invalid threshold")
        self.models = {name: LinearTextModel.load(root / f"{name}.json", selected[name]["model_sha256"])
                       for name in ("D1", "D2")}
        self.fusion = bundle["fusion"]
        if len(self.fusion["coef"]) != 2 or not all(
            type(value) in (int, float) and math.isfinite(value)
            for value in [*self.fusion["coef"], self.fusion["intercept"]]
        ):
            raise ValueError("invalid fusion parameters")
        self.selected = selected
        profiles_path = Path(__file__).resolve().parents[2] / "docs/peep/manifests/peep02_cgo3_brand_profiles.json"
        self.official_domains = [p["official_primary_domain"].lower()
                                 for p in json.loads(profiles_path.read_text())["profiles"]]
        self.version = "peep04-internal-v1:" + manifest_sha256[:16]

    def scores(self, evidence):
        margins = {
            "D1": self.models["D1"].margin(evidence["url"]),
            "D2": self.models["D2"].margin(evidence["text"]),
        }
        margins["D4"] = (self.fusion["intercept"] +
                         sum(coef * margins[name] for coef, name in zip(self.fusion["coef"], ("D1", "D2"))))
        return {name: sigmoid(self.selected[name]["calibration_coef"] * margin +
                              self.selected[name]["calibration_intercept"])
                for name, margin in margins.items()}

    def detect(self, url: str, html: str | None):
        evidence = extract(url, html)
        scores = self.scores(evidence)
        available = evidence["html_status"] == "AVAILABLE" and bool(evidence["text"])
        threshold = self.selected["D4"]["threshold"]
        decision = ("ABSTAIN" if not available else "PHISH" if scores["D4"] >= threshold
                    else "ABSTAIN" if scores["D4"] >= min(0.2, threshold) else "BENIGN")
        return {
            "detector_version": self.version, "experimental": True,
            "classification": decision, "model_score": scores["D4"] if available else None,
            "model_score_semantics": "Internally sigmoid-calibrated research estimate; not production probability",
            "available_modalities": {"url": True, "html": available, "visual": False},
            "html_status": evidence["html_status"], "brand_identification": "UNKNOWN",
            "legitimate_association": legitimate_association(url, self.official_domains),
            "brand_resemblance": "NOT_EVALUATED", "authorization": "UNKNOWN",
            "evidence_confidence": "STATIC_ARCHIVE_ONLY" if available else "INSUFFICIENT",
            "investigation_priority": "REVIEW" if decision == "PHISH" else "UNASSIGNED",
            "priority_explanation": "Experimental classifier suggestion only; authoritative assessment unchanged",
            "potential_business_impact": "UNKNOWN",
            "missing_evidence_warnings": ["Visual evidence unavailable", "No authorization or current infrastructure evidence"]
            + ([] if available else ["HTML unavailable; fusion abstained"]),
            "evidence_reference": hashlib.sha256((url + "\n" + (html or "")).encode("utf-8")).hexdigest(),
            "retention": "Request-scoped inference; no URL, HTML or result persisted by this detector",
            "modality_scores": {"D1": scores["D1"], "D2": scores["D2"] if available else None},
        }
