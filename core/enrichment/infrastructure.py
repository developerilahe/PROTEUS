"""Collect registration and reverse DNS for a public IP address."""

from __future__ import annotations

from ipaddress import ip_address

from .cache import EnrichmentCache
from .dns import lookup_ptr
from .models import IpInfrastructure, LookupResult, LookupStatus
from .rdap import lookup_network_registration


def lookup_ip(
    address: str, *, timeout: float = 5.0, cache: EnrichmentCache | None = None
) -> IpInfrastructure:
    ip = ip_address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "scope_id", None):
        skipped = LookupResult(LookupStatus.NOT_COLLECTED, detail="Address is not public unicast")
        return IpInfrastructure(address=str(ip), registration=skipped, ptr=skipped)

    return IpInfrastructure(
        address=str(ip),
        registration=lookup_network_registration(ip, timeout=timeout, cache=cache),
        ptr=lookup_ptr(ip, timeout=timeout, cache=cache),
    )
