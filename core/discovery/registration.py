"""Opt-in, read-only RDAP registration verification using IANA bootstrap.

The absence of DNS records is not evidence that a domain is unregistered.
Offline mode performs no requests. Inconclusive RDAP responses remain unknown.
"""
from __future__ import annotations

import ipaddress
import json
import urllib.parse
from dataclasses import dataclass
from typing import Callable

from ..inspection.network import NavigationBlocked
from ..normalize import registrable_domain, to_ascii
from .secure_http import DEFAULT_MAX_BYTES, SecureFetchError, fetch as secure_fetch

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
BOOTSTRAP_HOST = "data.iana.org"
MAX_RESPONSE_BYTES = DEFAULT_MAX_BYTES

# A fetcher returns (HTTP status, raw response body).
RDAPFetcher = Callable[[str, float], tuple[int, bytes]]


@dataclass(frozen=True)
class RegistrationResult:
    domain: str
    registered: bool | None
    source: str
    reason: str
    registrar: str | None = None


def _fetch(url: str, timeout: float) -> tuple[int, bytes]:
    """Bounded, non-redirecting GET through the shared validated transport."""
    allowed = (BOOTSTRAP_HOST,) if url == BOOTSTRAP_URL else None
    reply = secure_fetch(
        url, timeout=timeout, max_bytes=MAX_RESPONSE_BYTES, allowed_hosts=allowed
    )
    return reply.status, reply.body


def _parse_json(body: bytes) -> dict | None:
    if len(body) > MAX_RESPONSE_BYTES:
        return None
    try:
        value = json.loads(body)
    except (ValueError, UnicodeError):
        return None
    return value if isinstance(value, dict) else None


def _rdap_base(bootstrap: dict, tld: str) -> str | None:
    """Find an HTTPS base URL for the exact TLD in IANA's DNS registry."""
    services = bootstrap.get("services")
    if not isinstance(services, list):
        return None
    for service in services:
        if not isinstance(service, list) or len(service) != 2:
            continue
        names, bases = service
        if not isinstance(names, list) or not isinstance(bases, list):
            continue
        if tld not in [str(name).lower().lstrip(".") for name in names]:
            continue
        for base in bases:
            if not isinstance(base, str):
                continue
            url = urllib.parse.urlsplit(base)
            if url.scheme != "https" or not url.hostname or url.username or url.password:
                continue
            try:
                ipaddress.ip_address(url.hostname)
            except ValueError:
                pass
            else:
                continue  # IP literals are not accepted as RDAP providers
            if url.port not in (None, 443):
                continue
            host = url.hostname.lower().rstrip(".")
            if not host or len(host) > 253 or any(
                not part or len(part) > 63 or part[0] == "-" or part[-1] == "-"
                or any(not (c.isalnum() or c == "-") for c in part)
                for part in host.split(".")
            ):
                continue
            return base.rstrip("/")
    return None


def _registrar_name(payload: dict) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict) or "registrar" not in entity.get("roles", []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for field in vcard[1]:
                if isinstance(field, list) and len(field) >= 4 and field[0] == "fn" and isinstance(field[3], str):
                    return field[3]
        if isinstance(entity.get("handle"), str):
            return entity["handle"]
    return None


def verify_registration(
    domain: str,
    *,
    online: bool = False,
    timeout: float = 3.0,
    fetcher: RDAPFetcher | None = None,
) -> RegistrationResult:
    """Check one registrable domain through IANA-selected authoritative RDAP.

    True: a matching RDAP domain object was returned.
    False: the authoritative domain lookup returned HTTP 404.
    None: not checked, unsupported, malformed, or otherwise inconclusive.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    ascii_domain = to_ascii(domain).lower()
    reg = registrable_domain(ascii_domain)
    parts = reg.split(".")
    if len(parts) < 2 or any(
        not part or len(part) > 63 or part.startswith("-") or part.endswith("-")
        or not all(char.isascii() and (char.isalnum() or char == "-") for char in part)
        for part in parts
    ):
        raise ValueError("Invalid registrable domain")

    if not online:
        return RegistrationResult(reg, None, "NOT CHECKED", "Offline mode")

    request = fetcher or _fetch
    try:
        bootstrap_code, bootstrap_body = request(BOOTSTRAP_URL, timeout)
        if bootstrap_code != 200:
            return RegistrationResult(reg, None, "IANA RDAP BOOTSTRAP", "Bootstrap unavailable")
        bootstrap = _parse_json(bootstrap_body)
        if bootstrap is None:
            return RegistrationResult(reg, None, "IANA RDAP BOOTSTRAP", "Invalid bootstrap data")
        base = _rdap_base(bootstrap, parts[-1])
        if base is None:
            return RegistrationResult(reg, None, "IANA RDAP BOOTSTRAP", "No supported HTTPS RDAP service")
        url = f"{base}/domain/{urllib.parse.quote(reg, safe='')}"
        status, body = request(url, timeout)
    except (NavigationBlocked, SecureFetchError, OSError, ValueError, TimeoutError):
        return RegistrationResult(reg, None, "RDAP", "Lookup failed")

    if status == 404:
        return RegistrationResult(reg, False, "AUTHORITATIVE RDAP", "Domain not found")
    if status != 200:
        return RegistrationResult(reg, None, "AUTHORITATIVE RDAP", f"HTTP {status}")

    payload = _parse_json(body)
    if payload is None or payload.get("objectClassName") != "domain":
        return RegistrationResult(reg, None, "AUTHORITATIVE RDAP", "Invalid domain response")
    name = payload.get("ldhName")
    if not isinstance(name, str) or to_ascii(name).lower().rstrip(".") != reg:
        return RegistrationResult(reg, None, "AUTHORITATIVE RDAP", "Domain name mismatch")

    return RegistrationResult(
        reg, True, "AUTHORITATIVE RDAP", "Domain object returned",
        registrar=_registrar_name(payload),
    )
