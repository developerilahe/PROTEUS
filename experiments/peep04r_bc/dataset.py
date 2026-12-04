"""Memory-bounded Phish360 trainval loader and inventory.

The loader never exposes dataset labels or target-brand annotations to the
detector input.  ``DetectorInput`` is the only object passed to feature
extraction; labels and brands live only on ``LabeledSample`` for evaluation.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

import pyarrow.parquet as pq

from core.experimental.detection_features import extract
from core.identity import parse_domain_identity, ValidationStatus

from .guards import DatasetIntegrityError, read_trainval_ids_file, trainval_prefixes


@dataclass(frozen=True)
class DetectorInput:
    """Only these fields may reach a detector or feature extractor."""

    url: str
    html: str
    screenshot_path: str | None


@dataclass(frozen=True)
class LabeledSample:
    sample_id: str
    source_id: str
    url: str
    registrable_domain: str
    label: int
    label_name: str
    brand: str
    html: str
    screenshot_path: str | None
    modalities: dict[str, bool]
    provenance: str = "Phish360 trainval"
    duplicate_group: str = ""

    def detector_input(self) -> DetectorInput:
        return DetectorInput(url=self.url, html=self.html, screenshot_path=self.screenshot_path)


def stable_sample_id(url: str) -> str:
    return hashlib.sha256(str(url).encode("utf-8")).hexdigest()


def _domain(url: str) -> str:
    identity = parse_domain_identity(str(url or ""))
    if identity.validation is ValidationStatus.VALID and identity.registrable_domain:
        return identity.registrable_domain
    return (urlsplit(str(url or "")).hostname or "").lower()


def _row_to_sample(row: dict[str, Any], trainval_root: Path | None) -> LabeledSample:
    url = str(row.get("URL") or "").strip()
    html = str(row.get("full_html") or "")
    label_name = str(row.get("Class") or "").strip().lower()
    if label_name not in {"phish", "legit"}:
        raise DatasetIntegrityError(f"unsupported trainval label: {label_name!r}")
    label = 1 if label_name == "phish" else 0
    screenshot_rel = str(row.get("image_path") or "").strip()
    screenshot = None
    screenshot_available = False
    if screenshot_rel and trainval_root is not None:
        candidate = (trainval_root.parent / screenshot_rel.replace("\\", "/")).resolve()
        try:
            candidate.relative_to(trainval_root.parent.resolve())
        except ValueError:
            candidate = None
        if candidate is not None and candidate.is_file():
            screenshot = str(candidate)
            screenshot_available = True
    return LabeledSample(
        sample_id=stable_sample_id(url),
        source_id=str(row.get("folder_name") or ""),
        url=url,
        registrable_domain=_domain(url),
        label=label,
        label_name=label_name,
        brand=str(row.get("brand") or "unknown").strip().lower() or "unknown",
        html=html,
        screenshot_path=screenshot,
        modalities={
            "url": bool(url),
            "html": bool(html and html.strip()),
            "screenshot": screenshot_available,
        },
    )


def iter_trainval(
    parquet_path: str | Path,
    trainval_ids_path: str | Path,
    *,
    trainval_root: str | Path | None = None,
    batch_size: int = 128,
) -> Iterator[LabeledSample]:
    """Stream only rows whose opaque prefix is in the trainval identity set.

    A row outside the set is a hard failure, not a silent skip: it means the
    combined Parquet was not correctly filtered and the sealed test partition
    could be present.
    """
    parquet = Path(parquet_path).resolve()
    ids = read_trainval_ids_file(trainval_ids_path)
    allowed = trainval_prefixes(ids)
    root = Path(trainval_root).resolve() if trainval_root else None
    parquet_file = pq.ParquetFile(parquet)
    columns = [
        "folder_name", "Class", "brand", "URL", "full_html", "image_path",
    ]
    seen = 0
    for batch in parquet_file.iter_batches(batch_size=batch_size, columns=columns):
        for row in batch.to_pylist():
            prefix = str(row.get("folder_name") or "")
            if prefix not in allowed:
                raise DatasetIntegrityError(
                    "combined Parquet contains a non-trainval row; sealed partition risk"
                )
            seen += 1
            yield _row_to_sample(row, root)
    if seen != len(ids):
        raise DatasetIntegrityError(f"loaded {seen} trainval rows, expected {len(ids)}")


def safe_evidence(sample: LabeledSample) -> dict[str, Any]:
    """Bounded static HTML extraction; scripts and remote assets never execute."""
    evidence = extract(sample.url, sample.html)
    return evidence


def inventory(samples: list[LabeledSample]) -> dict[str, Any]:
    from collections import Counter

    class_counts = Counter(sample.label_name for sample in samples)
    brand_counts = Counter(sample.brand for sample in samples)
    html_states = Counter()
    url_present = 0
    html_present = 0
    screenshots = 0
    joined = 0
    for sample in samples:
        evidence = safe_evidence(sample)
        html_states[str(evidence["html_status"])] += 1
        url_present += int(bool(sample.url))
        html_present += int(evidence["html_status"] == "AVAILABLE" and bool(evidence["text"]))
        screenshots += int(sample.modalities["screenshot"])
        joined += int(bool(sample.url) and evidence["html_status"] == "AVAILABLE" and sample.modalities["screenshot"])
    return {
        "trainval_records": len(samples),
        "phishing": class_counts.get("phish", 0),
        "legitimate": class_counts.get("legit", 0),
        "url_records": url_present,
        "html_records": html_present,
        "screenshots": screenshots,
        "fully_joined": joined,
        "brand_labelled": sum(1 for sample in samples if sample.brand != "unknown"),
        "brands": len({sample.brand for sample in samples if sample.brand != "unknown"}),
        "brand_counts": dict(sorted(brand_counts.items())),
        "html_states": dict(sorted(html_states.items())),
        "duplicate_sample_ids": len(samples) - len({sample.sample_id for sample in samples}),
        "unique_registrable_domains": len({sample.registrable_domain for sample in samples}),
        "limitations": [
            "Screenshots are unavailable because the publisher zip is encrypted and the extracted tree is empty.",
            "Brand labels exist only for phishing samples; legitimate samples use 'unknown'.",
            "This inventory is trainval-only; the publisher test partition was never read.",
        ],
    }
