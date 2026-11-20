"""Public RDAP domain registration lookups."""

from __future__ import annotations

from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import TypeVar
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit

from .cache import EnrichmentCache, cached_lookup
from .http import checked_now, fetch_json, lookup_error
from .models import LookupResult, LookupStatus, NetworkRegistration, Registration
from .names import ascii_hostname


_BOOTSTRAP = "rdap.org"
T = TypeVar("T")


def _objects(payload: dict, field: str) -> list[dict]:
    items = payload.get(field, [])
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError(f"Invalid RDAP {field} array")
    return items


def _text(value: object) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    return None


def _registrar(payload: dict) -> str | None:
    for entity in _objects(payload, "entities"):
        roles = entity.get("roles")
        if not isinstance(roles, list) or "registrar" not in roles:
            continue
        card = entity.get("vcardArray")
        if not isinstance(card, list) or len(card) != 2 or not isinstance(card[1], list):
            continue
        for item in card[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                name = _text(item[3])
                if name:
                    return name
    return None


def _registration(payload: object, domain: str) -> Registration:
    if not isinstance(payload, dict) or payload.get("objectClassName") != "domain":
        raise ValueError("Expected an RDAP domain response")
    name = _text(payload.get("ldhName")) or _text(payload.get("unicodeName"))
    if name and ascii_hostname(name) != domain:
        raise ValueError("RDAP response describes a different domain")

    dates = {}
    for event in _objects(payload, "events"):
        action = event.get("eventAction")
        date = _text(event.get("eventDate"))
        if action in ("registration", "expiration") and date:
            dates.setdefault(action, date)

    statuses = payload.get("status", [])
    if not isinstance(statuses, list) or any(not isinstance(status, str) for status in statuses):
        raise ValueError("Invalid RDAP status array")

    nameservers = []
    for server in _objects(payload, "nameservers"):
        name = _text(server.get("ldhName")) or _text(server.get("unicodeName"))
        if name:
            nameservers.append(ascii_hostname(name))

    return Registration(
        registration_date=dates.get("registration"),
        expiration_date=dates.get("expiration"),
        registrar=_registrar(payload),
        domain_statuses=tuple(dict.fromkeys(statuses)),
        nameservers=tuple(dict.fromkeys(nameservers)),
    )


def _network_registration(payload: object, address: str) -> NetworkRegistration:
    if not isinstance(payload, dict) or payload.get("objectClassName") != "ip network":
        raise ValueError("Expected an RDAP IP network response")
    ip = ip_address(address)
    start = _text(payload.get("startAddress"))
    end = _text(payload.get("endAddress"))
    for boundary, is_start in ((start, True), (end, False)):
        if boundary is None:
            continue
        bound = ip_address(boundary)
        if bound.version != ip.version or (bound > ip if is_start else bound < ip):
            raise ValueError("RDAP network does not cover the requested address")
    return NetworkRegistration(
        name=_text(payload.get("name")),
        handle=_text(payload.get("handle")),
        start_address=start,
        end_address=end,
        country_code=_text(payload.get("country")),
    )


def _lookup(
    kind: str,
    subject: str,
    parse: Callable[[object, str], T],
    timeout: float,
) -> LookupResult[T]:
    checked_at = checked_now()
    source = _BOOTSTRAP
    try:
        payload, final_url = fetch_json(
            f"https://{_BOOTSTRAP}/{kind}/{quote(subject, safe=':')}",
            timeout=timeout,
            accept="application/rdap+json, application/json",
        )
        source = urlsplit(final_url).hostname or source
        data = parse(payload, subject)
    except HTTPError as error:
        source = urlsplit(error.geturl()).hostname or source
        if error.code == 404:
            error.close()
            if source == _BOOTSTRAP:
                return LookupResult(
                    LookupStatus.SOURCE_UNAVAILABLE,
                    source=source,
                    checked_at=checked_at,
                    detail="No authoritative RDAP service found",
                )
            return LookupResult(LookupStatus.NO_RECORDS, source=source, checked_at=checked_at)
        return lookup_error(error, source, checked_at)
    except (OSError, ValueError) as error:
        return lookup_error(error, source, checked_at)
    return LookupResult(LookupStatus.FOUND, data=data, source=source, checked_at=checked_at)


def lookup_rdap(
    domain: str, *, timeout: float = 5.0, cache: EnrichmentCache | None = None
) -> LookupResult[Registration]:
    """Look up the registrable domain and attribute data to the registry server."""
    domain = ascii_hostname(domain)
    return cached_lookup(
        cache, _BOOTSTRAP, "domain", domain,
        lambda: _lookup("domain", domain, _registration, timeout),
    )


def lookup_network_registration(
    address: IPv4Address | IPv6Address, *,
    timeout: float = 5.0,
    cache: EnrichmentCache | None = None,
) -> LookupResult[NetworkRegistration]:
    """Look up the public IP allocation at its regional Internet registry."""
    subject = str(address)
    return cached_lookup(
        cache, _BOOTSTRAP, "ip", subject,
        lambda: _lookup("ip", subject, _network_registration, timeout),
    )
