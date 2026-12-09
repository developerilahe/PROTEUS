"""Look up existing domain reputation reports from one configured source."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import quote

from .cache import EnrichmentCache, cached_lookup
from .http import checked_now, fetch_json, lookup_error
from .models import LookupResult, LookupStatus, Reputation
from .names import ascii_hostname


_VIRUSTOTAL = "VirusTotal"
_URLHAUS = "URLhaus"


def _nonnegative_integer(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("Expected a nonnegative integer")
    return value


def _virustotal_report(payload: object, domain: str) -> Reputation:
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or data.get("type") != "domain" or data.get("id") != domain:
        raise ValueError("Invalid VirusTotal domain report")
    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        raise ValueError("Missing VirusTotal domain attributes")
    stats = attributes.get("last_analysis_stats", {})
    if not isinstance(stats, dict):
        raise ValueError("Invalid VirusTotal analysis statistics")
    counts = {
        name: _nonnegative_integer(stats[name])
        for name in ("malicious", "suspicious", "harmless", "undetected")
        if name in stats
    }
    timestamp = attributes.get("last_analysis_date")
    last_analysis_at = None
    if timestamp is not None:
        seconds = _nonnegative_integer(timestamp)
        try:
            last_analysis_at = datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
        except (OverflowError, OSError) as error:
            raise ValueError("Invalid VirusTotal analysis date") from error
    return Reputation(**counts, last_analysis_at=last_analysis_at)


def _lookup_virustotal(domain: str, key: str, timeout: float) -> LookupResult[Reputation]:
    checked_at = checked_now()
    try:
        payload, _ = fetch_json(
            f"https://www.virustotal.com/api/v3/domains/{quote(domain, safe='')}",
            timeout=timeout,
            auth_headers={"x-apikey": key},
        )
        report = _virustotal_report(payload, domain)
    except HTTPError as error:
        if error.code == 404:
            error.close()
            return LookupResult(LookupStatus.NO_RECORDS, source=_VIRUSTOTAL, checked_at=checked_at)
        return lookup_error(error, _VIRUSTOTAL, checked_at)
    except (OSError, ValueError) as error:
        return lookup_error(error, _VIRUSTOTAL, checked_at)
    return LookupResult(LookupStatus.FOUND, data=report, source=_VIRUSTOTAL, checked_at=checked_at)


def _lookup_urlhaus(domain: str, key: str, timeout: float) -> LookupResult[Reputation]:
    checked_at = checked_now()
    try:
        payload, _ = fetch_json(
            "https://urlhaus-api.abuse.ch/v1/host/",
            timeout=timeout,
            auth_headers={"Auth-Key": key},
            form={"host": domain},
        )
        status = payload.get("query_status") if isinstance(payload, dict) else None
        if status == "no_results":
            return LookupResult(LookupStatus.NO_RECORDS, source=_URLHAUS, checked_at=checked_at)
        if status in ("unknown_auth_key", "no_auth_key"):
            return LookupResult(
                LookupStatus.SOURCE_UNAVAILABLE, source=_URLHAUS, checked_at=checked_at,
                detail="Authentication failed",
            )
        if status != "ok":
            raise ValueError("Invalid URLhaus host response")

        count = payload.get("url_count")
        if isinstance(count, str) and count.isascii() and count.isdecimal():
            count = int(count)
        report = Reputation(matched_url_count=_nonnegative_integer(count))
    except (OSError, ValueError) as error:
        return lookup_error(error, _URLHAUS, checked_at)
    return LookupResult(LookupStatus.FOUND, data=report, source=_URLHAUS, checked_at=checked_at)


def lookup_reputation(
    domain: str, *, timeout: float = 5.0, cache: EnrichmentCache | None = None
) -> LookupResult[Reputation]:
    """Use VIRUSTOTAL_API_KEY when configured, otherwise try URLHAUS_AUTH_KEY."""
    domain = ascii_hostname(domain)
    virustotal_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if virustotal_key:
        return cached_lookup(
            cache, _VIRUSTOTAL, "domain", domain,
            lambda: _lookup_virustotal(domain, virustotal_key, timeout),
        )
    urlhaus_key = (
        os.environ.get("URLHAUS_AUTH_KEY", "").strip()
        or os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    )
    if urlhaus_key:
        return cached_lookup(
            cache, _URLHAUS, "host", domain,
            lambda: _lookup_urlhaus(domain, urlhaus_key, timeout),
        )
    return LookupResult(
        LookupStatus.SOURCE_UNAVAILABLE,
        source="VirusTotal / URLhaus",
        detail="No reputation API credentials configured",
    )
