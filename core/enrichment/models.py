"""Structured observations for domain enrichment."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Generic, TypeVar


class LookupStatus(str, Enum):
    FOUND = "found"
    NO_RECORDS = "no_records"
    LOOKUP_FAILED = "lookup_failed"
    SOURCE_UNAVAILABLE = "source_unavailable"
    NOT_COLLECTED = "not_collected"


T = TypeVar("T", covariant=True)


@dataclass(frozen=True)
class LookupResult(Generic[T]):
    """One source's result. checked_at records the original lookup in UTC."""

    status: LookupStatus
    data: T | None = None
    source: str | None = None
    checked_at: str | None = None
    detail: str | None = None
    http_status: int | None = None
    retry_after_seconds: int | None = None

    def __post_init__(self) -> None:
        if (self.status == LookupStatus.FOUND) != (self.data is not None):
            raise ValueError("Only found results require and may contain data")
        if self.status != LookupStatus.NOT_COLLECTED and not self.source:
            raise ValueError("A source is required for this lookup status")
        if self.status in (
            LookupStatus.FOUND,
            LookupStatus.NO_RECORDS,
            LookupStatus.LOOKUP_FAILED,
        ) and self.checked_at is None:
            raise ValueError("An attempted lookup requires checked_at")
        if self.status == LookupStatus.NOT_COLLECTED and self.checked_at is not None:
            raise ValueError("A skipped lookup has no checked_at")
        if self.checked_at is not None:
            timestamp = datetime.fromisoformat(self.checked_at.replace("Z", "+00:00"))
            if timestamp.utcoffset() != timedelta(0):
                raise ValueError("checked_at must be an ISO 8601 timestamp in UTC")


_NOT_COLLECTED: LookupResult[None] = LookupResult(LookupStatus.NOT_COLLECTED)


@dataclass(frozen=True)
class Registration:
    registration_date: str | None = None
    expiration_date: str | None = None
    registrar: str | None = None
    domain_statuses: tuple[str, ...] = ()
    nameservers: tuple[str, ...] = ()


@dataclass(frozen=True)
class DnsEnrichment:
    a: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    aaaa: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    mx: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    ns: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    txt: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    spf: LookupResult[tuple[str, ...]] = _NOT_COLLECTED
    dmarc: LookupResult[tuple[str, ...]] = _NOT_COLLECTED


@dataclass(frozen=True)
class NetworkRegistration:
    name: str | None = None
    handle: str | None = None
    start_address: str | None = None
    end_address: str | None = None
    country_code: str | None = None


@dataclass(frozen=True)
class IpInfrastructure:
    address: str
    registration: LookupResult[NetworkRegistration] = _NOT_COLLECTED
    ptr: LookupResult[tuple[str, ...]] = _NOT_COLLECTED


@dataclass(frozen=True)
class Reputation:
    malicious: int | None = None
    suspicious: int | None = None
    harmless: int | None = None
    undetected: int | None = None
    matched_url_count: int | None = None
    last_analysis_at: str | None = None


@dataclass(frozen=True)
class Certificate:
    names: tuple[str, ...]
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    logged_at: str | None = None


@dataclass(frozen=True)
class DomainEnrichment:
    """The candidate hostname and its registrable domain in ASCII form."""

    domain: str
    registrable: str
    rdap: LookupResult[Registration] = _NOT_COLLECTED
    dns: DnsEnrichment = DnsEnrichment()
    reputation: LookupResult[Reputation] = _NOT_COLLECTED
    certificates: LookupResult[tuple[Certificate, ...]] = _NOT_COLLECTED
    infrastructure: tuple[IpInfrastructure, ...] = ()
    # DIE-07A: explicit, provider-labelled IP enrichment keyed by canonical IP.
    # Empty by default; the resolver only fills it through an injected,
    # policy-gated enricher. Native registration data is never mixed in here.
    provider_labels: dict[str, dict[str, Any]] = field(default_factory=dict)
    collection_note: str | None = None
