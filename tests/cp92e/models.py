"""Normalized, bounded discovery observation models."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Mapping

from core.normalize import is_valid_domain, registrable_domain, to_ascii

MAX_SOURCE_RECORD_CHARS = 128
MAX_REASON_CHARS = 256


def parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class CandidateObservation:
    """A domain observation from a discovery source, never a threat finding."""

    domain: str
    protected_domain: str
    discovery_source: str
    discovery_method: str
    provider_id: str
    upstream_id: str
    observed_at: str | None
    collected_at: str
    source_record_id: str
    discovery_reason: str
    brand_association: str = "NONE"
    source_confidence: str = "UNKNOWN"
    source_independence: str = "UNKNOWN"
    freshness: str = "UNKNOWN"
    verification_status: str = "UNVERIFIED"
    safe_metadata_ref: str | None = None
    provenance: Mapping[str, str] = field(default_factory=dict)

    @staticmethod
    def _aware(value: str) -> bool:
        return bool(value) and (
            value.endswith("Z") or bool(__import__("re").search(r"[+-]\d{2}:\d{2}$", value))
        ) and parse_timestamp(value) is not None

    def __post_init__(self) -> None:
        if not is_valid_domain(self.domain):
            raise ValueError("invalid candidate domain")
        if not is_valid_domain(self.protected_domain):
            raise ValueError("invalid protected domain")
        if len(self.source_record_id) > MAX_SOURCE_RECORD_CHARS:
            raise ValueError("source_record_id too long")
        if len(self.discovery_reason) > MAX_REASON_CHARS:
            raise ValueError("discovery_reason too long")
        if not self._aware(self.collected_at):
            raise ValueError("collected_at must be a timezone-aware timestamp")
        if self.observed_at is not None and not self._aware(self.observed_at):
            raise ValueError("observed_at must be timezone-aware")
        if self.observed_at is not None and parse_timestamp(self.observed_at) is None:
            raise ValueError("observed_at must be valid or None")
        allowed_association = {"STRONG", "MODERATE", "WEAK", "NONE"}
        allowed_freshness = {"CURRENT", "HISTORICAL", "UNKNOWN"}
        if self.brand_association not in allowed_association:
            raise ValueError("invalid brand association")
        if self.freshness not in allowed_freshness:
            raise ValueError("invalid freshness")

    @property
    def registrable(self) -> str:
        return registrable_domain(to_ascii(self.domain))

    @property
    def fingerprint(self) -> str:
        payload = "|".join((
            to_ascii(self.domain).lower(), self.discovery_source,
            self.provider_id, self.upstream_id, self.source_record_id,
        ))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict:
        return {
            "domain": self.domain,
            "ascii_form": to_ascii(self.domain),
            "registrable": self.registrable,
            "protected_domain": self.protected_domain,
            "discovery_source": self.discovery_source,
            "discovery_method": self.discovery_method,
            "provider_id": self.provider_id,
            "upstream_id": self.upstream_id,
            "observed_at": self.observed_at,
            "collected_at": self.collected_at,
            "source_record_id": self.source_record_id,
            "provenance_fingerprint": self.fingerprint,
            "brand_association": self.brand_association,
            "source_confidence": self.source_confidence,
            "source_independence": self.source_independence,
            "freshness": self.freshness,
            "verification_status": self.verification_status,
            "safe_metadata_ref": self.safe_metadata_ref,
            "discovery_reason": self.discovery_reason,
            "provenance": dict(sorted(self.provenance.items())),
        }


@dataclass(frozen=True)
class DiscoveryBatch:
    protected_domain: str
    observations: tuple[CandidateObservation, ...]
    source_id: str
    requested_at: str
    completed_at: str
    request_count: int
    error_class: str | None = None
    partial: bool = False

    def to_dict(self) -> dict:
        return {
            "protected_domain": self.protected_domain,
            "source_id": self.source_id,
            "requested_at": self.requested_at,
            "completed_at": self.completed_at,
            "request_count": self.request_count,
            "error_class": self.error_class,
            "partial": self.partial,
            "observations": [item.to_dict() for item in self.observations],
        }


class ProviderError(RuntimeError):
    """Base class for bounded provider failure classification."""

    error_class = "PROVIDER_ERROR"


class ProviderTimeout(ProviderError):
    error_class = "TIMEOUT"


class ProviderRateLimited(ProviderError):
    error_class = "RATE_LIMITED"


class ProviderAuthFailure(ProviderError):
    error_class = "AUTH_FAILURE"


class ProviderServerError(ProviderError):
    error_class = "SERVER_ERROR"


class ProviderResponseError(ProviderError):
    error_class = "INVALID_RESPONSE"
