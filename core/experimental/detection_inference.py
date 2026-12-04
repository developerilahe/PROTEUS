"""Experimental URL+HTML inference; consumes only a pinned local bundle."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from urllib.parse import urlsplit

from .detection_features import VERSION, extract, numeric_features
from .detection_model import LinearTextModel
from .detection_numeric import NumericLogisticModel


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
        self.modalities = ["D1", "D2"] + (["D3"] if "D3" in selected else [])
        self.models = {
            "D1": LinearTextModel.load(root / "D1.json", selected["D1"]["model_sha256"]),
            "D2": LinearTextModel.load(root / "D2.json", selected["D2"]["model_sha256"]),
        }
        if "D3" in selected:
            entry = selected["D3"]
            for key in ("threshold", "calibration_coef", "calibration_intercept"):
                if type(entry[key]) not in (int, float) or not math.isfinite(entry[key]):
                    raise ValueError("invalid D3 calibration")
            if not 0 <= entry["threshold"] <= 1:
                raise ValueError("invalid D3 threshold")
            self.models["D3"] = NumericLogisticModel.load(
                root / "D3.json", entry["model_sha256"]
            )
        self.fusion = bundle["fusion"]
        if len(self.fusion["coef"]) != len(self.modalities) or not all(
            type(value) in (int, float) and math.isfinite(value)
            for value in [*self.fusion["coef"], self.fusion["intercept"]]
        ):
            raise ValueError("invalid fusion parameters")
        self.missing_html = bundle.get("missing_html")
        if self.missing_html is not None:
            if self.missing_html.get("fallback_modality") not in self.modalities:
                raise ValueError("invalid missing-html fallback modality")
            for key in ("threshold", "calibration_coef", "calibration_intercept"):
                if type(self.missing_html.get(key)) not in (int, float) or not math.isfinite(
                    self.missing_html[key]
                ):
                    raise ValueError("invalid missing-html calibration")
            if not 0 <= self.missing_html["threshold"] <= 1:
                raise ValueError("invalid missing-html threshold")
        self.selected = selected
        profiles_path = Path(__file__).resolve().parents[2] / "docs/peep/manifests/peep02_cgo3_brand_profiles.json"
        self.official_domains = [p["official_primary_domain"].lower()
                                 for p in json.loads(profiles_path.read_text())["profiles"]]
        self.version = str(bundle.get("version") or "peep04-internal-v1") + ":" + manifest_sha256[:16]

    def _margins(self, evidence):
        margins = {
            "D1": self.models["D1"].margin(evidence["url"]),
            "D2": self.models["D2"].margin(evidence["text"]),
        }
        if "D3" in self.models:
            margins["D3"] = self.models["D3"].margin(numeric_features(evidence))
        margins["D4"] = self.fusion["intercept"] + sum(
            coef * margins[name]
            for coef, name in zip(self.fusion["coef"], self.modalities, strict=True)
        )
        return margins

    def scores(self, evidence):
        margins = self._margins(evidence)
        return {
            name: sigmoid(
                self.selected[name]["calibration_coef"] * margin
                + self.selected[name]["calibration_intercept"]
            )
            for name, margin in margins.items()
        }

    def detect(self, url: str, html: str | None):
        evidence = extract(url, html)
        margins = self._margins(evidence)
        scores = {
            name: sigmoid(
                self.selected[name]["calibration_coef"] * margin
                + self.selected[name]["calibration_intercept"]
            )
            for name, margin in margins.items()
        }
        available = evidence["html_status"] == "AVAILABLE" and bool(evidence["text"])
        fallback_used = False
        if available:
            score = scores["D4"]
            threshold = self.selected["D4"]["threshold"]
        elif self.missing_html is not None:
            fallback_used = True
            modality = self.missing_html["fallback_modality"]
            score = sigmoid(
                self.missing_html["calibration_coef"] * margins[modality]
                + self.missing_html["calibration_intercept"]
            )
            threshold = self.missing_html["threshold"]
        else:
            score = None
            threshold = self.selected["D4"]["threshold"]
        decision = (
            "ABSTAIN" if score is None
            else "PHISH" if score >= threshold
            else "ABSTAIN" if score >= min(0.2, threshold)
            else "BENIGN"
        )
        warnings = ["Visual evidence unavailable", "No authorization or current infrastructure evidence"]
        if not available:
            warnings.append(
                "HTML unavailable; URL-only fallback used"
                if fallback_used else "HTML unavailable; fusion abstained"
            )
        return {
            "detector_version": self.version, "experimental": True,
            "classification": decision, "model_score": score,
            "model_score_semantics": "Internally sigmoid-calibrated research estimate; not production probability",
            "available_modalities": {
                "url": True, "html": available, "visual": False,
                "contextual": "D3" in self.models,
            },
            "html_status": evidence["html_status"], "brand_identification": "UNKNOWN",
            "legitimate_association": legitimate_association(url, self.official_domains),
            "brand_resemblance": "NOT_EVALUATED", "authorization": "UNKNOWN",
            "evidence_confidence": "STATIC_ARCHIVE_ONLY" if available else "INSUFFICIENT",
            "investigation_priority": "REVIEW" if decision == "PHISH" else "UNASSIGNED",
            "priority_explanation": "Experimental classifier suggestion only; authoritative assessment unchanged",
            "potential_business_impact": "UNKNOWN",
            "missing_evidence_warnings": warnings,
            "evidence_reference": hashlib.sha256((url + "\n" + (html or "")).encode("utf-8")).hexdigest(),
            "retention": "Request-scoped inference; no URL, HTML or result persisted by this detector",
            "modality_scores": {
                "D1": scores["D1"],
                "D2": scores["D2"] if available else None,
                **({"D3": scores["D3"]} if "D3" in scores else {}),
            },
        }
