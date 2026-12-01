"""Dataset schema, label normalization and validation for CP9.2A.

The schema deliberately keeps the publisher's label separate from any
impersonation inference. A dataset label of PHISHING means "publisher classed
this captured page as phishing"; it is not converted into a brand-impersonation
claim without a named brand and an explicit task-scope rule.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from datetime import datetime, timezone

from core.normalize import is_valid_domain, to_ascii

PHISHING = "PHISHING"
BENIGN = "BENIGN"
EXCLUDED = "EXCLUDED"

ALLOWED_LABELS = frozenset({PHISHING, BENIGN, EXCLUDED})


def parse_utc(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp; return None for null/unparseable values."""
    if not value or value.lower() in {"null", "none", "nan", ""}:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def normalize_timestamp(value: str | None) -> str | None:
    parsed = parse_utc(value)
    return parsed.isoformat() if parsed else None


@dataclass(frozen=True)
class HistoricalEvidence:
    """Metadata captured at the dataset's observation time, never a live lookup."""

    registration_created_at: str | None = None
    registration_expired_at: str | None = None
    registrar: str | None = None
    ip_addresses: tuple[str, ...] = ()
    tls_state: str | None = None
    tls_issuer: str | None = None
    tls_not_before: str | None = None
    tls_not_after: str | None = None


@dataclass(frozen=True)
class DatasetSample:
    source_id: str
    sample_id: str
    domain: str
    label: str
    label_source: str
    observed_at: str | None
    original_domain: str = ""
    brand_id: str | None = None
    official_domain: str | None = None
    license_status: str = "UNKNOWN"
    historical: HistoricalEvidence = HistoricalEvidence()

    @property
    def registrable(self) -> str:
        return self.domain

    @property
    def ascii_domain(self) -> str:
        return to_ascii(self.domain)


def make_sample_id(source_id: str, domain: str, label: str, observed_at: str | None,
                   brand_id: str | None) -> str:
    payload = "|".join((source_id, domain, label, observed_at or "", brand_id or ""))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def validate_sample(sample: DatasetSample, *, cutoff: str) -> list[str]:
    """Return a list of schema violations; empty means valid."""
    issues: list[str] = []
    if sample.source_id != "zenodo-8041387":
        issues.append("unapproved_source")
    if sample.label not in ALLOWED_LABELS:
        issues.append("invalid_label")
    if sample.license_status != "APPROVED FOR EVALUATION":
        issues.append("license_not_approved")
    if not sample.domain or not is_valid_domain(sample.domain):
        issues.append("invalid_domain")
    if sample.domain != sample.domain.lower():
        issues.append("domain_not_normalized")
    if sample.observed_at is None:
        issues.append("missing_observed_at")
    else:
        observed = parse_utc(sample.observed_at)
        limit = parse_utc(cutoff)
        if observed is None:
            issues.append("invalid_observed_at")
        elif limit is None or observed > limit:
            issues.append("temporal_leakage")
    if sample.label == PHISHING and not sample.brand_id:
        issues.append("phishing_without_brand")
    return issues


def validate_samples(samples: list[DatasetSample], *, cutoff: str) -> dict:
    """Validate, deduplicate and quarantine conflicting labels."""
    issues: dict[str, list[str]] = {}
    by_domain: dict[str, set[str]] = {}
    for sample in samples:
        errors = validate_sample(sample, cutoff=cutoff)
        if errors:
            issues[sample.sample_id] = errors
        by_domain.setdefault(sample.domain, set()).add(sample.label)

    conflicts = sorted(
        domain for domain, labels in by_domain.items()
        if PHISHING in labels and BENIGN in labels
    )
    accepted: list[DatasetSample] = []
    duplicates = 0
    seen: set[tuple[str, str, str | None]] = set()
    for sample in samples:
        if sample.sample_id in issues or sample.domain in conflicts:
            continue
        key = (sample.domain, sample.label, sample.brand_id)
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        accepted.append(sample)
    accepted.sort(key=lambda item: (item.domain, item.label, item.brand_id or ""))
    return {
        "samples": accepted,
        "issues": dict(sorted(issues.items())),
        "conflicting_domains": conflicts,
        "duplicates_removed": duplicates,
    }
