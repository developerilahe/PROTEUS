"""Single timestamp-based freshness policy for normalized evidence (CP9.1F).

Freshness is derived from observation metadata — not from adapter-supplied
flags alone. Source-specific TTLs, explicit expiry, future timestamps (clock
skew) and missing timestamps are handled deterministically.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum

from .evidence import EvidenceType


class FreshnessState(str, Enum):
    CURRENT = "CURRENT"
    STALE = "STALE"
    EXPIRED = "EXPIRED"
    HISTORICAL = "HISTORICAL"
    FUTURE = "FUTURE"
    UNKNOWN = "UNKNOWN"


# Default TTLs by evidence type; adapters may override via EVIDENCE_TTL_SECONDS.
DEFAULT_TTL_SECONDS: dict[EvidenceType, int] = {
    EvidenceType.DNS_A: 300,
    EvidenceType.DNS_AAAA: 300,
    EvidenceType.DNS_MX: 300,
    EvidenceType.DNS_NS: 300,
    EvidenceType.RDAP_REGISTRATION: 86_400,
    EvidenceType.CERTIFICATE_OBSERVATION: 604_800,
    EvidenceType.THREAT_REPORT: 3_600,
    EvidenceType.HTTP_RESPONSE: 300,
    EvidenceType.WEBSITE_INSPECTION: 300,
    EvidenceType.IP_INFRASTRUCTURE: 3_600,
}

FUTURE_TOLERANCE_SECONDS = 300


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def classify_freshness(
    *,
    observed_at: str | None,
    collected_at: str | None = None,
    expires_at: str | None = None,
    ttl_seconds: int | None = None,
    historical: bool = False,
    now: str | None = None,
) -> FreshnessState:
    """Classify an observation's freshness using only timestamps and TTL policy.

    ``collected_at`` is intentionally not used to determine freshness: a cache
    hit preserves the original ``observed_at`` and must not appear newer. It is
    retained in the signature for callers that record both times.
    """
    moment = _parse(now) or datetime.now(timezone.utc)
    observed = _parse(observed_at)
    if observed is None:
        return FreshnessState.UNKNOWN
    if observed > moment + timedelta(seconds=FUTURE_TOLERANCE_SECONDS):
        return FreshnessState.FUTURE
    expires = _parse(expires_at)
    if expires is not None and expires < moment:
        return FreshnessState.EXPIRED
    if historical:
        return FreshnessState.HISTORICAL
    if ttl_seconds is None:
        return FreshnessState.CURRENT
    if observed < moment - timedelta(seconds=ttl_seconds):
        return FreshnessState.STALE
    return FreshnessState.CURRENT


def freshness_for_evidence(
    evidence_type: EvidenceType,
    *,
    observed_at: str | None,
    expires_at: str | None = None,
    ttl_seconds: int | None = None,
    now: str | None = None,
) -> FreshnessState:
    return classify_freshness(
        observed_at=observed_at,
        expires_at=expires_at,
        ttl_seconds=(
            ttl_seconds if ttl_seconds is not None
            else DEFAULT_TTL_SECONDS.get(evidence_type)
        ),
        historical=evidence_type is EvidenceType.CERTIFICATE_OBSERVATION,
        now=now,
    )
