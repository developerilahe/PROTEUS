"""Passive, brand-oriented Certificate Transparency discovery via crt.sh."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlencode

import idna

from ..confusables import skeleton
from ..inspection.network import NavigationBlocked
from ..normalize import from_ascii, registrable_domain, to_ascii
from .secure_http import (
    DEFAULT_MAX_BYTES,
    ResponseTooLarge,
    SecureFetchError,
    fetch as secure_fetch,
)

CRT_SH_URL = "https://crt.sh/"
CRT_HOST = "crt.sh"
MAX_CT_RESPONSE_BYTES = DEFAULT_MAX_BYTES


class CTLookupError(RuntimeError):
    """crt.sh could not be queried or returned an invalid response."""


@dataclass(frozen=True)
class CTDomain:
    """A unique name observed in one or more certificate records."""

    domain: str          # Normalized ASCII (IDNA) hostname
    registrable: str     # Registrable domain, using PROTEUS suffix handling
    certificate_ids: tuple[int, ...]
    source: str = "crt.sh"


def _hostname(value: str) -> str:
    """Return valid lower-case ASCII DNS hostname, or an empty string."""
    value = value.strip().removeprefix("*.").rstrip(".")
    if not value or "*" in value or "." not in value:
        return ""
    try:
        ascii_name = idna.encode(
            value, uts46=True, std3_rules=True
        ).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError):
        return ""
    if len(ascii_name) > 253:
        return ""
    return ascii_name


def _download(url: str, timeout: float) -> bytes:
    """Bounded, non-redirecting GET to the sole allowlisted CT provider."""
    reply = secure_fetch(
        url,
        timeout=timeout,
        max_bytes=MAX_CT_RESPONSE_BYTES,
        allowed_hosts=(CRT_HOST,),
    )
    if reply.status != 200:
        raise SecureFetchError(f"HTTP {reply.status}")
    return reply.body


def search_ct_domains(
    official_domain: str,
    *,
    max_results: int = 500,
    timeout: float = 20.0,
    allowed_domains: tuple[str, ...] = (),
    fetcher: Callable[[str, float], bytes] | None = None,
) -> list[CTDomain]:
    """Search public crt.sh records for brand-containing names.

    This is passive discovery, not DNS validation or proof of phishing.
    Raises CTLookupError on service/network/JSON failures.

    An exact brand wildcard query can miss misspellings (e.g. pashabamk).
    Those require separate candidate-based searches or another data feed.
    """
    official = _hostname(official_domain)
    if not official:
        raise ValueError("official_domain must be a valid domain name")
    if max_results < 0:
        raise ValueError("max_results must be nonnegative")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if max_results == 0:
        return []

    official_reg = registrable_domain(official)
    brand = from_ascii(official_reg).split(".", 1)[0].casefold()
    brand_skeleton = skeleton(brand, aggressive=False)
    if not brand_skeleton:
        raise ValueError("could not extract brand label")

    allowed_regs = {official_reg}
    for item in allowed_domains:
        normalized = _hostname(item)
        if not normalized:
            raise ValueError(f"invalid allowed domain: {item!r}")
        allowed_regs.add(registrable_domain(normalized))

    query = f"%{to_ascii(brand)}%"
    url = CRT_SH_URL + "?" + urlencode({"q": query, "output": "json"})
    try:
        payload = (fetcher or _download)(url, timeout)
        records = json.loads(payload)
    except (NavigationBlocked, SecureFetchError, ResponseTooLarge,
            TimeoutError, OSError, ValueError) as exc:
        # DD-005: classify by exception type only; never echo provider/proxy
        # error text into logs or returned results.
        raise CTLookupError("crt.sh lookup failed: " + type(exc).__name__) from exc

    if not isinstance(records, list):
        raise CTLookupError("crt.sh did not return a JSON array")

    found: dict[str, set[int]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        names = str(record.get("name_value") or record.get("common_name") or "")
        certificate_id = record.get("id")
        for raw_name in names.replace(",", "\n").splitlines():
            domain = _hostname(raw_name)
            if not domain:
                continue
            registrable = registrable_domain(domain)
            if registrable in allowed_regs:
                continue
            # Match Unicode visual variants as well as plain brand strings.
            readable_name = from_ascii(domain)
            if brand_skeleton not in skeleton(readable_name, aggressive=False):
                continue
            ids = found.setdefault(domain, set())
            if isinstance(certificate_id, int) and not isinstance(certificate_id, bool):
                ids.add(certificate_id)
            elif isinstance(certificate_id, str) and certificate_id.isdecimal():
                ids.add(int(certificate_id))

    return [
        CTDomain(domain=name,
                 registrable=registrable_domain(name),
                 certificate_ids=tuple(sorted(found[name])))
        for name in sorted(found)[:max_results]
    ]
