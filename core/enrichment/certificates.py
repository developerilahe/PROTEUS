"""Public Certificate Transparency observations for an exact hostname."""

from __future__ import annotations

from urllib.parse import urlencode

from .cache import EnrichmentCache, cached_lookup
from .http import checked_now, fetch_json, lookup_error
from .models import Certificate, LookupResult, LookupStatus
from .names import ascii_hostname


_SOURCE = "crt.sh"


def _optional_text(entry: dict, field: str) -> str | None:
    value = entry.get(field)
    if value is not None and not isinstance(value, str):
        raise ValueError(f"Invalid crt.sh {field} field")
    return value or None


def _certificates(payload: object, domain: str) -> tuple[Certificate, ...]:
    if not isinstance(payload, list):
        raise ValueError("Expected a crt.sh result list")

    records = {}
    for entry in payload:
        if not isinstance(entry, dict) or not isinstance(entry.get("name_value"), str):
            raise ValueError("Invalid crt.sh certificate entry")
        names = tuple(dict.fromkeys(
            name.strip().rstrip(".").lower()
            for name in entry["name_value"].splitlines() if name.strip()
        ))
        if domain not in names:
            continue

        record = Certificate(
            names=names,
            issuer=_optional_text(entry, "issuer_name"),
            not_before=_optional_text(entry, "not_before"),
            not_after=_optional_text(entry, "not_after"),
            logged_at=_optional_text(entry, "entry_timestamp"),
        )
        records.setdefault(record, None)
    return tuple(records)


def _lookup(domain: str, timeout: float) -> LookupResult[tuple[Certificate, ...]]:
    checked_at = checked_now()
    params = urlencode({"q": domain, "output": "json"})
    try:
        payload, _ = fetch_json(f"https://crt.sh/?{params}", timeout=timeout)
        records = _certificates(payload, domain)
    except (OSError, ValueError) as error:
        return lookup_error(error, _SOURCE, checked_at)
    if not records:
        return LookupResult(LookupStatus.NO_RECORDS, source=_SOURCE, checked_at=checked_at)
    return LookupResult(LookupStatus.FOUND, data=records, source=_SOURCE, checked_at=checked_at)


def lookup_certificates(
    domain: str, *, timeout: float = 5.0, cache: EnrichmentCache | None = None
) -> LookupResult[tuple[Certificate, ...]]:
    """Return matching logged identities and dates from crt.sh."""
    domain = ascii_hostname(domain)
    return cached_lookup(cache, _SOURCE, "hostname", domain, lambda: _lookup(domain, timeout))
