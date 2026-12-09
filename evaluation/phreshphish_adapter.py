"""Offline historical evidence adapter for PhreshPhish JSONL (DDI-02B.2).

Evaluation-only. Source records, assessment inputs and ground truth are three
separate typed representations. No DNS, HTTP, provider or HTML processing.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Literal
from urllib.parse import urlsplit

from core.normalize import registrable_domain, to_ascii

UNAVAILABLE = "UNAVAILABLE"
UNAVAILABLE_REASON = "not_available_in_offline_historical_record"
INFRASTRUCTURE = ("dns", "ip", "rdap", "tls", "reputation", "website", "html_visual")


class HistoricalAdapterError(ValueError):
    """Raised when a source record cannot be adapted safely."""


@dataclass(frozen=True)
class HistoricalSource:
    sample_id: str
    url: str
    observed_at: str
    language: str
    lang_score: float | None
    dataset_id: str
    partition: str


@dataclass(frozen=True)
class HistoricalGroundTruth:
    phishing_label: Literal["phish", "benign"]
    target_brand: str | None
    partition: str


@dataclass(frozen=True)
class HistoricalAssessmentInput:
    sample_id: str
    normalized_url: str
    host: str
    registrable_domain: str
    observed_at: str
    monitored_brand: str | None
    brand_conditioned: bool
    evidence: dict[str, dict[str, str]] = field(default_factory=dict)
    eligible: bool = True
    abstention_reason: str | None = None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _unavailable() -> dict[str, dict[str, str]]:
    return {name: {"state": UNAVAILABLE, "reason": UNAVAILABLE_REASON} for name in INFRASTRUCTURE}


def adapt_record(
    record: dict[str, Any],
    *,
    partition: str = "test",
    brand_conditioned: bool = True,
    dataset_id: str = "phreshphish",
) -> tuple[HistoricalSource, HistoricalAssessmentInput, HistoricalGroundTruth]:
    label = str(record.get("label") or "").strip().lower()
    if label not in {"phish", "benign"}:
        raise HistoricalAdapterError(f"unsupported label: {label!r}")
    url = str(record.get("url") or "").strip()
    if not url:
        raise HistoricalAdapterError("empty url")
    observed_at = str(record.get("date") or "").strip()
    if not observed_at:
        raise HistoricalAdapterError("missing observation date")
    try:
        host = to_ascii(urlsplit(url).hostname or "")
        registrable = registrable_domain(host)
    except Exception as exc:
        raise HistoricalAdapterError(f"invalid url: {url!r}") from exc
    sample_id = str(record.get("sha256") or "").strip() or hashlib.sha256(url.encode()).hexdigest()
    target = str(record.get("target") or "").strip() or None
    lang = str(record.get("lang") or "").strip()
    lang_score = record.get("lang_score")
    try:
        lang_score = float(lang_score) if lang_score is not None else None
    except (TypeError, ValueError):
        lang_score = None

    source = HistoricalSource(
        sample_id=sample_id, url=url, observed_at=observed_at, language=lang,
        lang_score=lang_score, dataset_id=dataset_id, partition=partition,
    )
    truth = HistoricalGroundTruth(phishing_label=label, target_brand=target, partition=partition)

    monitored_brand = target if brand_conditioned else None
    eligible = True
    reason = None
    if brand_conditioned and not monitored_brand:
        eligible = False
        reason = "missing_monitored_brand_context"

    assessment = HistoricalAssessmentInput(
        sample_id=sample_id,
        normalized_url=url,
        host=host,
        registrable_domain=registrable,
        observed_at=observed_at,
        monitored_brand=monitored_brand,
        brand_conditioned=brand_conditioned,
        evidence=_unavailable(),
        eligible=eligible,
        abstention_reason=reason,
    )
    return source, assessment, truth


def adapt_records(
    records: Iterable[dict[str, Any]], *, partition: str = "test",
    brand_conditioned: bool = True,
) -> list[tuple[HistoricalSource, HistoricalAssessmentInput, HistoricalGroundTruth]]:
    return [adapt_record(r, partition=partition, brand_conditioned=brand_conditioned) for r in records]

