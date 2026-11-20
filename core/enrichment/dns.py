"""Read-only lookups through the system-configured DNS resolver."""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address

from dns.exception import DNSException
from dns.resolver import NoResolverConfiguration, NXDOMAIN, Resolver

from .cache import EnrichmentCache, cached_lookup
from .models import DnsEnrichment, LookupResult, LookupStatus
from .names import ascii_hostname


_SOURCE = "System DNS"
_UNAVAILABLE = LookupResult[None](
    LookupStatus.SOURCE_UNAVAILABLE, source=_SOURCE, detail="No DNS resolver configured"
)
_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT")
_SPF = re.compile(r"^v=spf1(?: |$)", re.IGNORECASE)
_DMARC = re.compile(r"^v=DMARC1(?:\s*;|$)")


def _lookup(
    resolver: Resolver | None,
    name: str,
    record_type: str,
    timeout: float,
    cache: EnrichmentCache | None,
) -> LookupResult[tuple[str, ...]]:
    return cached_lookup(
        cache, _SOURCE, record_type, name,
        lambda: _resolve(resolver, name, record_type, timeout),
    )


def _resolver() -> Resolver | None:
    try:
        return Resolver()
    except (NoResolverConfiguration, OSError):
        return None


def _resolve(
    resolver: Resolver | None, name: str, record_type: str, timeout: float
) -> LookupResult[tuple[str, ...]]:
    if resolver is None:
        return _UNAVAILABLE
    checked_at = datetime.now(timezone.utc).isoformat()
    try:
        answer = resolver.resolve(
            name, record_type, lifetime=timeout, raise_on_no_answer=False, search=False
        )
    except NXDOMAIN:
        return LookupResult(
            LookupStatus.NO_RECORDS, source=_SOURCE, checked_at=checked_at, detail="NXDOMAIN"
        )
    except (DNSException, OSError) as error:
        return LookupResult(
            LookupStatus.LOOKUP_FAILED, source=_SOURCE,
            checked_at=checked_at, detail=type(error).__name__,
        )

    source = f"DNS resolver {answer.nameserver}" if answer.nameserver else _SOURCE
    if record_type == "TXT":
        values = [b"".join(record.strings).decode("utf-8", "backslashreplace") for record in answer]
    else:
        values = [record.to_text() for record in answer]

    if not values:
        return LookupResult(LookupStatus.NO_RECORDS, source=source, checked_at=checked_at)
    return LookupResult(
        LookupStatus.FOUND, data=tuple(dict.fromkeys(values)), source=source, checked_at=checked_at
    )


def _policy(
    records: LookupResult[tuple[str, ...]], pattern: re.Pattern[str]
) -> LookupResult[tuple[str, ...]]:
    if records.status != LookupStatus.FOUND:
        return records
    values = tuple(value for value in records.data or () if pattern.match(value))
    if not values:
        return replace(records, status=LookupStatus.NO_RECORDS, data=None)
    return replace(records, data=values)


def lookup_dns(
    domain: str, *, timeout: float = 3.0, cache: EnrichmentCache | None = None
) -> DnsEnrichment:
    """Look up the exact hostname and its _dmarc name, without policy inheritance."""
    domain = ascii_hostname(domain)
    resolver = _resolver()
    results = {
        record_type.lower(): _lookup(resolver, f"{domain}.", record_type, timeout, cache)
        for record_type in _RECORD_TYPES
    }
    dmarc = _lookup(resolver, f"_dmarc.{domain}.", "TXT", timeout, cache)
    return DnsEnrichment(**results, spf=_policy(results["txt"], _SPF), dmarc=_policy(dmarc, _DMARC))


def lookup_ptr(
    address: IPv4Address | IPv6Address, *,
    timeout: float = 3.0,
    cache: EnrichmentCache | None = None,
) -> LookupResult[tuple[str, ...]]:
    """Collect PTR records for the canonical reverse DNS name of an IP."""
    return _lookup(_resolver(), f"{address.reverse_pointer}.", "PTR", timeout, cache)
