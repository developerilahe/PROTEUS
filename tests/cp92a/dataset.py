"""Offline adapter for the approved Zenodo 8041387 snapshot.

Only the three tabular CSV files are read. Page bodies, CSS, screenshots and
archived captures are never read or fetched. The adapter never resolves a
domain or opens a URL from the dataset: extracted strings are untrusted data.
"""
from __future__ import annotations

import csv
import hashlib
import os
from pathlib import Path
from typing import Iterator
from urllib.parse import urlparse

from core.normalize import registrable_domain, to_ascii
from core.similarity import similarity_ratio

from . import manifest, schema

SOURCE_ID = "zenodo-8041387"
DEFAULT_DATA_DIR = Path(
    os.environ.get(
        "PROTEUS_CP92A_DATA_DIR",
        str(Path(__file__).resolve().parents[2] / "data" / "cp92a" / "raw"),
    )
)

# Pre-registered before any generator output was inspected. Used both to scope
# Task A to lexical lookalikes and to construct benign hard negatives. It is a
# task-scope rule, not a label inference rule: labels always come from the data.
LOOKALIKE_SIMILARITY_THRESHOLD = 0.70


def _null(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return None if text.lower() in {"null", "none", "nan", ""} else text


def _rows(path: Path) -> Iterator[dict[str, str]]:
    csv.field_size_limit(10_000_000)
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        yield from csv.DictReader(handle)


def file_checksums(data_dir: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for name in ("brands.csv", "phishing.csv", "not-phishing.csv"):
        path = data_dir / name
        if not path.exists():
            continue
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        result[name] = digest.hexdigest()
    return result


def load_official_domains(data_dir: Path) -> dict[str, str]:
    """Map dataset brand identifiers to registrable official domains."""
    result: dict[str, str] = {}
    for row in _rows(data_dir / "brands.csv"):
        identifier = _null(row.get("identifier"))
        host = urlparse(_null(row.get("website")) or "").hostname
        if not identifier or not host:
            continue
        official = registrable_domain(host.lower())
        if official:
            result[identifier] = to_ascii(official)
    return result


def _historical(row: dict[str, str]) -> schema.HistoricalEvidence:
    addresses = tuple(
        part.strip()
        for part in (_null(row.get("remote_ip_address")) or "").replace(";", ",").split(",")
        if part.strip()
    )
    return schema.HistoricalEvidence(
        registration_created_at=schema.normalize_timestamp(
            _null(row.get("whois_registry_created_at"))
        ),
        registration_expired_at=schema.normalize_timestamp(
            _null(row.get("whois_registry_expired_at"))
        ),
        registrar=_null(row.get("whois_registrar")),
        ip_addresses=addresses,
        tls_state=_null(row.get("security_state")),
        tls_issuer=_null(row.get("security_issuer")),
        tls_not_before=schema.normalize_timestamp(_null(row.get("security_valid_from"))),
        tls_not_after=schema.normalize_timestamp(_null(row.get("security_valid_to"))),
    )


def _brand_tokens(official: str) -> str:
    return to_ascii(official).split(".")[0]


def _nearest_brand(domain: str, official_domains: dict[str, str]) -> tuple[str, str] | None:
    """Find the closest official brand for a benign hard negative.

    This constructs a challenge case; it never assigns a maliciousness label.
    """
    label = to_ascii(domain).split(".")[0]
    best: tuple[float, str, str] | None = None
    for brand_id, official in official_domains.items():
        score = similarity_ratio(label, _brand_tokens(official))
        if best is None or score > best[0]:
            best = (score, brand_id, official)
    if best and best[0] >= LOOKALIKE_SIMILARITY_THRESHOLD:
        return best[1], best[2]
    return None


def load_samples(
    data_dir: Path = DEFAULT_DATA_DIR,
    *,
    cutoff: str = manifest.EVALUATION_CUTOFF,
) -> dict:
    """Load and normalize samples from the approved snapshot."""
    if not manifest.approved(SOURCE_ID):
        raise RuntimeError(f"dataset {SOURCE_ID} is not license-approved")
    official_domains = load_official_domains(data_dir)

    raw: list[schema.DatasetSample] = []
    raw_class_counts: dict[str, int] = {}
    for row in _rows(data_dir / "phishing.csv"):
        original = (_null(row.get("domain")) or "").lower()
        domain = registrable_domain(original)
        brand_id = _null(row.get("brands")) or ""
        # The publisher stores a JSON-encoded list of brand identifiers.
        try:
            import json
            brands = json.loads(brand_id)
            brand_id = str(brands[0]) if brands else ""
        except (ValueError, TypeError):
            brand_id = ""
        observed = schema.normalize_timestamp(_null(row.get("scan_date")))
        raw.append(schema.DatasetSample(
            source_id=SOURCE_ID,
            sample_id=schema.make_sample_id(SOURCE_ID, domain, schema.PHISHING,
                                            observed, brand_id),
            domain=domain,
            original_domain=original,
            label=schema.PHISHING,
            label_source="zenodo-8041387:folder=phishing",
            observed_at=observed,
            brand_id=brand_id or None,
            official_domain=official_domains.get(brand_id),
            license_status=manifest.BY_ID[SOURCE_ID].decision,
            historical=_historical(row),
        ))

    raw_class_counts[schema.PHISHING] = sum(
        1 for sample in raw if sample.label == schema.PHISHING
    )
    for row in _rows(data_dir / "not-phishing.csv"):
        original = (_null(row.get("domain")) or "").lower()
        domain = registrable_domain(original)
        observed = schema.normalize_timestamp(_null(row.get("scan_date")))
        nearest = _nearest_brand(domain, official_domains)
        raw.append(schema.DatasetSample(
            source_id=SOURCE_ID,
            sample_id=schema.make_sample_id(SOURCE_ID, domain, schema.BENIGN,
                                            observed, None),
            domain=domain,
            original_domain=original,
            label=schema.BENIGN,
            label_source="zenodo-8041387:folder=not-phishing",
            observed_at=observed,
            brand_id=nearest[0] if nearest else None,
            official_domain=nearest[1] if nearest else None,
            license_status=manifest.BY_ID[SOURCE_ID].decision,
            historical=_historical(row),
        ))

    raw_class_counts[schema.BENIGN] = sum(
        1 for sample in raw if sample.label == schema.BENIGN
    )
    validated = schema.validate_samples(raw, cutoff=cutoff)
    accepted = validated["samples"]
    fingerprint_input = "\n".join(
        "|".join((
            sample.original_domain or sample.domain, sample.label, sample.observed_at or "",
            sample.brand_id or "", sample.official_domain or "",
            sample.historical.registration_created_at or "",
            ",".join(sample.historical.ip_addresses),
            sample.historical.tls_state or "",
        ))
        for sample in accepted
    )
    return {
        "source_id": SOURCE_ID,
        "source_url": manifest.BY_ID[SOURCE_ID].url,
        "license": manifest.BY_ID[SOURCE_ID].license,
        "license_evidence": manifest.BY_ID[SOURCE_ID].license_evidence,
        "cutoff": cutoff,
        "raw_row_count": len(raw),
        "raw_class_counts": raw_class_counts,
        "accepted_count": len(accepted),
        "issues": validated["issues"],
        "conflicting_domains": validated["conflicting_domains"],
        "duplicates_removed": validated["duplicates_removed"],
        "snapshot_sha256": hashlib.sha256(
            fingerprint_input.encode("utf-8")
        ).hexdigest(),
        "file_sha256": file_checksums(data_dir),
        "samples": accepted,
    }
