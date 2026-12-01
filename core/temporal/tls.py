"""Semantic TLS certificate observation comparison."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from .change import (
    ChangeOutcome,
    _INVALID,
    FieldSpec,
    _parse_at,
    as_collection,
    compare_fields,
    normalize_hash,
    normalize_host,
)


def _issuer(value: Any) -> Any:
    text = " ".join(str(value).split())
    if not text:
        return _INVALID
    parts = sorted(part.strip().lower() for part in text.split(",") if part.strip())
    return ", ".join(parts) or _INVALID


def _validity(value: Any) -> Any:
    if isinstance(value, Mapping):
        start = value.get("not_before", value.get("valid_from", value.get("start")))
        end = value.get("not_after", value.get("valid_to", value.get("end")))
        first, last = _parse_at(start), _parse_at(end)
        if first is None or last is None:
            return _INVALID
        return first.isoformat(), last.isoformat()
    # A caller may supply only the not_after date as a scalar (the frozen
    # DIE-09 fixture does). Treat the window as open-ended rather than
    # rejecting the observation as INCOMPARABLE.
    last = _parse_at(value)
    if last is None:
        return _INVALID
    return "", last.isoformat()


def _san(value: Any) -> Any:
    if isinstance(value, str):
        items = [value]
    else:
        items = as_collection(value)
        if items is None:
            return _INVALID
    canonical: set[str] = set()
    for item in items:
        if isinstance(item, Mapping):
            item = item.get("DNS", item.get("dns", item.get("host")))
        host = normalize_host(item)
        if host is _INVALID:
            return _INVALID
        canonical.add(host)
    return frozenset(canonical)


FIELDS: Mapping[str, FieldSpec] = {
    "fingerprint": FieldSpec(normalize_hash, "normalized certificate fingerprint; exact hash equality"),
    "issuer": FieldSpec(_issuer, "case-insensitive, order-insensitive issuer DN normalization"),
    "validity": FieldSpec(_validity, "normalized validity window; renewal is not a verdict"),
    "san": FieldSpec(_san, "order-insensitive, case-insensitive SAN set", True),
}


def _channel(observation: Mapping[str, Any]) -> str:
    sources = observation.get("sources", observation.get("source", ""))
    if isinstance(sources, str):
        sources = [sources]
    text = " ".join(str(source).lower() for source in sources or ())
    is_ct = any(token in text for token in ("ct:", "transparency", "crt.sh"))
    is_live = any(token in text for token in ("tls:live", "live", "handshake"))
    if is_ct and not is_live:
        return "CT"
    if is_live and not is_ct:
        return "LIVE"
    return ""


def compare_tls(previous: Mapping[str, Any], current: Mapping[str, Any], *,
                now: datetime | None = None) -> list:
    """Compare TLS fields; CT and live evidence are never interchangeable."""
    before_channel, after_channel = _channel(previous), _channel(current)
    forced = ""
    if before_channel and after_channel and before_channel != after_channel:
        forced = (f"CT and live certificate evidence are not interchangeable "
                  f"({before_channel} vs {after_channel});")
    results = compare_fields(previous, current, FIELDS, kind="tls", now=now,
                             forced_incompatible=forced)
    if forced:
        return results
    by_field = {result.field: result for result in results}
    fingerprint = by_field.get("fingerprint")
    validity = by_field.get("validity")
    issuer = by_field.get("issuer")
    san = by_field.get("san")
    if (fingerprint and validity and issuer and san
            and fingerprint.outcome is ChangeOutcome.CHANGED
            and validity.outcome is ChangeOutcome.CHANGED
            and issuer.outcome is ChangeOutcome.UNCHANGED
            and san.outcome is ChangeOutcome.UNCHANGED):
        fingerprint.reason += (
            " consistent with certificate renewal: issuer and SAN stable while "
            "validity advanced; not suspicious; no verdict;"
        )
        validity.reason += " consistent with certificate renewal; not suspicious; no verdict;"
    return results


__all__ = ["FIELDS", "compare_tls"]
