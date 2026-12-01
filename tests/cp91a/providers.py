"""Test-only provider stubs for CP9.1A.

Every result is constructed in memory with fixed timestamps. No network call,
credential, or third-party service is used. These stubs are deliberately kept
separate from production provider interfaces so CP9.1B-D can reuse them without
introducing a production abstraction during CP9.1A.
"""
from __future__ import annotations

from typing import Any

from core.enrichment.models import (
    Certificate,
    LookupResult,
    LookupStatus,
    Registration,
    Reputation,
)

CHECKED_AT = "2026-01-15T12:00:00+00:00"
STALE_CHECKED_AT = "2025-12-20T12:00:00+00:00"
CERT_LOGGED_AT = "2025-06-01T00:00:00+00:00"
CERT_NOT_AFTER = "2025-12-01T00:00:00+00:00"


def dns_success(addresses: tuple[str, ...] = ("203.0.113.10",)) -> LookupResult:
    return LookupResult(
        LookupStatus.FOUND, data=addresses, source="stub:system-dns",
        checked_at=CHECKED_AT,
    )


def dns_nxdomain() -> LookupResult:
    return LookupResult(
        LookupStatus.NO_RECORDS, source="stub:system-dns", checked_at=CHECKED_AT,
        detail="NXDOMAIN",
    )


def dns_timeout() -> LookupResult:
    return LookupResult(
        LookupStatus.LOOKUP_FAILED, source="stub:system-dns", checked_at=CHECKED_AT,
        detail="timeout",
    )


def rdap_registered(domain: str) -> LookupResult:
    return LookupResult(
        LookupStatus.FOUND,
        data=Registration(
            registration_date="2025-12-01",
            registrar="Stub Registrar",
            domain_statuses=("active",),
            nameservers=("ns1.stub.example",),
        ),
        source="stub:rdap",
        checked_at=CHECKED_AT,
        detail=domain,
    )


def rdap_not_found() -> LookupResult:
    return LookupResult(
        LookupStatus.NO_RECORDS, source="stub:rdap", checked_at=CHECKED_AT,
        detail="registry-supported negative response",
    )


def rdap_unavailable() -> LookupResult:
    return LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE, source="stub:rdap", checked_at=CHECKED_AT,
        detail="bootstrap unavailable",
    )


def rdap_rate_limited() -> LookupResult:
    return LookupResult(
        LookupStatus.LOOKUP_FAILED, source="stub:rdap", checked_at=CHECKED_AT,
        detail="rate limited", http_status=429, retry_after_seconds=60,
    )


def ct_historical(names: tuple[str, ...]) -> LookupResult:
    return LookupResult(
        LookupStatus.FOUND,
        data=(Certificate(
            names=names,
            issuer="Stub CT Log",
            not_before="2025-01-01T00:00:00+00:00",
            not_after=CERT_NOT_AFTER,
            logged_at=CERT_LOGGED_AT,
        ),),
        source="stub:ct",
        checked_at=CHECKED_AT,
    )


def reputation_match() -> LookupResult:
    return LookupResult(
        LookupStatus.FOUND,
        data=Reputation(malicious=4, suspicious=1, harmless=95, undetected=900),
        source="stub:reputation",
        checked_at=CHECKED_AT,
    )


def reputation_no_result() -> LookupResult:
    return LookupResult(
        LookupStatus.NO_RECORDS, source="stub:reputation", checked_at=CHECKED_AT,
        detail="no known report from this source",
    )


def reputation_error() -> LookupResult:
    return LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE, source="stub:reputation",
        checked_at=CHECKED_AT, detail="provider outage",
    )


def threat_match(*, stale: bool = False, fingerprint: str = "report-001") -> dict[str, Any]:
    return {
        "source": "stub:reputation",
        "checked_at": STALE_CHECKED_AT if stale else CHECKED_AT,
        "stale": stale,
        "blocklists": ["stub-phishing-list"],
        "malicious_votes": 4,
        "tags": ["phishing"],
        "fingerprint": fingerprint,
    }


def duplicate_reports() -> tuple[dict[str, Any], dict[str, Any]]:
    """Two provider-labelled reports that trace to the same upstream fingerprint."""
    left = threat_match(fingerprint="shared-upstream-report")
    right = threat_match(fingerprint="shared-upstream-report")
    right["source"] = "stub:second-reputation-feed"
    return left, right


def conflicting_reports() -> tuple[LookupResult, LookupResult]:
    """Same indicator reported as both registered and not registered."""
    return (
        rdap_registered("conflict.example"),
        rdap_not_found(),
    )


def all_stub_checked_at() -> frozenset[str]:
    """Fixed timestamps used by every stub; helps assert determinism."""
    return frozenset({CHECKED_AT, STALE_CHECKED_AT, CERT_LOGGED_AT, CERT_NOT_AFTER})
