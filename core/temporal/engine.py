"""Temporal comparison engine for behavioral and infrastructure observations."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Callable, Mapping

from .change import (
    NO_THREAT_VERDICT,
    _INVALID,
    ChangeOutcome,
    ChangeResult,
    FieldSpec,
    as_collection,
    compare_fields,
    normalize_host,
    normalize_ip,
    normalize_text,
)
from .dns import compare_dns
from .rdap import compare_rdap
from .tls import compare_tls
from .visual import compare_visual


def _count(value: Any) -> Any:
    if isinstance(value, bool):
        return _INVALID
    if isinstance(value, int):
        return value
    text = normalize_text(value)
    if text is _INVALID or not str(text).isdigit():
        return _INVALID
    return int(text)


def _text_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical = {normalize_text(item) for item in items}
    return _INVALID if _INVALID in canonical else frozenset(canonical)


def _host_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical = {normalize_host(item) for item in items}
    return _INVALID if _INVALID in canonical else frozenset(canonical)


BEHAVIORAL_FIELDS: Mapping[str, FieldSpec] = {
    "form_categories": FieldSpec(_text_set,
                                 "static signals only; order-insensitive category set", True),
    "external_destinations": FieldSpec(_host_set,
                                       "static signals only; order-insensitive host set", True),
    "redirect_count": FieldSpec(_count, "static signals only; not proof of credential harvesting"),
}


def _asn(value: Any) -> Any:
    if isinstance(value, bool):
        return _INVALID
    if isinstance(value, int):
        return value
    text = " ".join(str(value).split()).upper()
    if text.startswith("AS"):
        text = text[2:]
    return int(text) if text.isdigit() else _INVALID


def _country(value: Any) -> Any:
    text = " ".join(str(value).split()).upper()
    return text if len(text) in (0, 2) else _INVALID


def _network(value: Any) -> Any:
    try:
        from ipaddress import ip_network
        return str(ip_network(str(value).strip(), strict=False))
    except ValueError:
        return _INVALID


def _ip_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical = {normalize_ip(item) for item in items}
    return _INVALID if _INVALID in canonical else frozenset(canonical)


INFRASTRUCTURE_FIELDS: Mapping[str, FieldSpec] = {
    "asn": FieldSpec(_asn, "normalized ASN; provider disagreements are conflicts"),
    "asn_org": FieldSpec(normalize_text, "case-insensitive network name normalization; no verdict"),
    "country": FieldSpec(_country, "normalized country code"),
    "network": FieldSpec(_network, "canonical CIDR network"),
    "ips": FieldSpec(_ip_set, "order-insensitive IP set; canonicalized", True),
}


def compare_behavioral(previous: Mapping[str, Any], current: Mapping[str, Any], *,
                       now: datetime | None = None) -> list[ChangeResult]:
    return compare_fields(previous, current, BEHAVIORAL_FIELDS, kind="behavioral", now=now)


def compare_infrastructure(previous: Mapping[str, Any], current: Mapping[str, Any], *,
                           now: datetime | None = None) -> list[ChangeResult]:
    return compare_fields(previous, current, INFRASTRUCTURE_FIELDS,
                          kind="infrastructure", now=now)


_COMPARATORS: Mapping[str, Callable[..., list[ChangeResult]]] = {
    "dns": compare_dns,
    "rdap": compare_rdap,
    "tls": compare_tls,
    "visual": compare_visual,
    "behavioral": compare_behavioral,
    "infrastructure": compare_infrastructure,
}


class ChangeEngine:
    """Dispatch semantic comparisons by observation kind.

    ``compare`` is pure: it does not mutate either observation and makes no
    network calls, provider requests or scoring changes.
    """

    KINDS = frozenset(_COMPARATORS)

    def compare(self, previous: Mapping[str, Any], current: Mapping[str, Any], *,
                kind: str) -> list[ChangeResult]:
        key = str(kind).strip().lower()
        comparator = _COMPARATORS.get(key)
        if comparator is None:
            raise ValueError(f"unknown comparison kind: {kind!r}; expected one of {sorted(_COMPARATORS)}")
        return comparator(previous, current)


__all__ = [
    "ChangeEngine", "ChangeOutcome", "ChangeResult", "NO_THREAT_VERDICT",
    "compare_behavioral", "compare_infrastructure",
    "BEHAVIORAL_FIELDS", "INFRASTRUCTURE_FIELDS",
]
