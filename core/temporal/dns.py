"""Semantic DNS observation comparison."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Mapping

from .change import (
    _INVALID,
    FieldSpec,
    as_collection,
    compare_fields,
    normalize_host,
    normalize_ip,
)

_QUOTED_CHUNKS = re.compile(r'"\s*"')


def _ip_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical = {normalize_ip(item) for item in items}
    return _INVALID if _INVALID in canonical else frozenset(canonical)


def _host_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical = {normalize_host(item) for item in items}
    return _INVALID if _INVALID in canonical else frozenset(canonical)


def _cname(value: Any) -> Any:
    if isinstance(value, (list, tuple, set, frozenset)):
        return _host_set(value)
    host = normalize_host(value)
    return host


def _mx_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical: set[tuple[int, str]] = set()
    for item in items:
        if isinstance(item, Mapping):
            preference = item.get("preference", item.get("priority", item.get("pref")))
            exchange = item.get("exchange", item.get("host", item.get("target")))
        elif isinstance(item, str):
            pieces = item.split()
            if len(pieces) != 2:
                return _INVALID
            preference, exchange = pieces
        else:
            return _INVALID
        try:
            pref = int(str(preference).strip())
        except (TypeError, ValueError):
            return _INVALID
        host = normalize_host(exchange)
        if host is _INVALID:
            return _INVALID
        canonical.add((pref, host))
    return frozenset(canonical)


def _txt_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical: set[str] = set()
    for item in items:
        if not isinstance(item, str):
            return _INVALID
        text = item.strip()
        if text.startswith('"') and text.endswith('"'):
            text = text[1:-1]
        text = _QUOTED_CHUNKS.sub("", text)
        canonical.add(" ".join(text.split()))
    return frozenset(canonical)


def _spf_set(value: Any) -> Any:
    if isinstance(value, str):
        records = [value]
    else:
        items = as_collection(value)
        if items is None:
            return _INVALID
        records = [item for item in items if isinstance(item, str)]
    canonical = {
        " ".join(record.lower().split())
        for record in records if record.strip().lower().startswith("v=spf1")
    }
    return frozenset(canonical)


def _dmarc_set(value: Any) -> Any:
    if isinstance(value, str):
        records = [value]
    else:
        items = as_collection(value)
        if items is None:
            return _INVALID
        records = [item for item in items if isinstance(item, str)]
    canonical: set[tuple[tuple[str, str], ...]] = set()
    for record in records:
        if not record.strip().lower().startswith("v=dmarc1"):
            continue
        tags: list[tuple[str, str]] = []
        for chunk in record.split(";"):
            if "=" not in chunk:
                continue
            key, _, tag_value = chunk.partition("=")
            tags.append((key.strip().lower(), " ".join(tag_value.strip().lower().split())))
        canonical.add(tuple(sorted(tags)))
    return frozenset(canonical)


FIELDS: Mapping[str, FieldSpec] = {
    "A": FieldSpec(_ip_set, "set comparison; order-insensitive; IP canonicalized", True),
    "AAAA": FieldSpec(_ip_set, "set comparison; order-insensitive; IP canonicalized", True),
    "MX": FieldSpec(_mx_set, "set comparison; order-insensitive; preference and case-insensitive exchange", True),
    "NS": FieldSpec(_host_set, "set comparison; order-insensitive; case-insensitive host normalization", True),
    "CNAME": FieldSpec(_cname, "case-insensitive, dot-insensitive host normalization"),
    "TXT": FieldSpec(_txt_set, "set comparison; order-insensitive; quote and whitespace normalized", True),
    "SPF": FieldSpec(_spf_set, "normalized SPF record; case and whitespace insensitive", True),
    "DMARC": FieldSpec(_dmarc_set, "normalized DMARC tag set; tag order insensitive", True),
}


def compare_dns(previous: Mapping[str, Any], current: Mapping[str, Any], *,
                now: datetime | None = None) -> list:
    """Compare declared DNS fields; answer order is never an intelligence change."""
    return compare_fields(previous, current, FIELDS, kind="dns", now=now)


__all__ = ["FIELDS", "compare_dns"]
