"""Semantic RDAP observation comparison."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any, Mapping

from .change import (
    _INVALID,
    FieldSpec,
    _parse_at,
    as_collection,
    compare_fields,
    normalize_host,
    normalize_text,
)

_TRUE = frozenset({"true", "1", "yes", "signed", "signeddelegation", "active", "enabled"})
_FALSE = frozenset({"false", "0", "no", "unsigned", "inactive", "disabled"})


def _status_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical = {normalize_text(item) for item in items}
    return _INVALID if _INVALID in canonical else frozenset(canonical)


def _expiry(value: Any) -> Any:
    if isinstance(value, Mapping):
        value = value.get("expires_at", value.get("expiry", value.get("date")))
    parsed = _parse_at(value)
    if parsed is None:
        return _INVALID
    return parsed.date()


def _nameserver_set(value: Any) -> Any:
    items = as_collection(value)
    if items is None:
        return _INVALID
    canonical = {normalize_host(item) for item in items}
    return _INVALID if _INVALID in canonical else frozenset(canonical)


def _dnssec(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    text = normalize_text(value)
    if text is _INVALID:
        return _INVALID
    compact = str(text).replace(" ", "").lower()
    if compact in _TRUE:
        return True
    if compact in _FALSE:
        return False
    return _INVALID


FIELDS: Mapping[str, FieldSpec] = {
    "registrar": FieldSpec(normalize_text, "case-insensitive registrar name normalization"),
    "status": FieldSpec(_status_set, "order-insensitive status set; case-insensitive", True),
    "expiry": FieldSpec(_expiry, "normalized calendar date; time-of-day is not a change"),
    "nameservers": FieldSpec(_nameserver_set, "order-insensitive, case-insensitive nameserver set", True),
    "dnssec": FieldSpec(_dnssec, "normalized signing state; no verdict"),
    "registrant": FieldSpec(normalize_text, "redaction-aware registrant comparison",
                            redaction_safe=True),
}


def compare_rdap(previous: Mapping[str, Any], current: Mapping[str, Any], *,
                 now: datetime | None = None) -> list:
    """Compare declared RDAP fields; redaction is never a registrant change."""
    return compare_fields(previous, current, FIELDS, kind="rdap", now=now)


__all__ = ["FIELDS", "compare_rdap", "date"]
