"""Shared primitives for explainable temporal change detection (DIE-09).

This module only compares caller-supplied observation mappings. It performs no
network access, no provider activation and no scoring. Outcomes describe what
changed in the observations, never whether a domain is malicious.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from enum import Enum
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

# Preserved verbatim from the provider contract. Change detection does not
# produce, reinterpret or weaken this value; it is not a benign verdict.
NO_THREAT_VERDICT = "NO_THREAT_VERDICT"

_MISSING = object()
_INVALID = object()

_UNAVAILABLE_TOKENS = (
    "UNAVAILABLE", "TIMEOUT", "DENIED", "BLOCKED", "OUTAGE", "FAILED",
    "ERROR", "UNKNOWN", "NOT COLLECTED", "NOT SUPPLIED",
)
_AUTHORITATIVE_NEGATIVES = frozenset({
    "NXDOMAIN", "AUTHORITATIVE_NXDOMAIN", "AUTHORITATIVE_ABSENT",
    "AUTHORITATIVE_NEGATIVE", "AUTHORITATIVE_NO_RECORDS",
})
_WEAK_NEGATIVES = frozenset({"NODATA", "NO_RECORDS", "ABSENT", "NOT_FOUND"})
_REDACTION = re.compile(
    r"^(?:redact(?:ed|ion)?|privacy[\s-]*(?:protected|service)?|withheld|"
    r"not[\s-]+disclosed|data[\s-]+protected|n/?a)\b",
    re.IGNORECASE,
)


class ChangeOutcome(str, Enum):
    ADDED = "ADDED"
    REMOVED_AUTHORITATIVE = "REMOVED_AUTHORITATIVE"
    CHANGED = "CHANGED"
    UNCHANGED = "UNCHANGED"
    UNAVAILABLE = "UNAVAILABLE"
    INCOMPARABLE = "INCOMPARABLE"
    STALE = "STALE"
    CONFLICTED = "CONFLICTED"


@dataclass
class ChangeResult:
    """One explainable field-level comparison with full observation lineage."""

    outcome: ChangeOutcome = ChangeOutcome.UNAVAILABLE
    entity_key: str = ""
    field: str = ""
    previous_value: Any = None
    current_value: Any = None
    previous_observation_id: str = ""
    current_observation_id: str = ""
    previous_at: str = ""
    current_at: str = ""
    sources: tuple[str, ...] = ()
    method: str = ""
    version: str = ""
    uncertainty: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True)
class FieldSpec:
    """How one declared field is normalized and interpreted."""

    normalize: Callable[[Any], Any]
    note: str = ""
    set_like: bool = False
    redaction_safe: bool = False


def wrap_value(value: Any = _MISSING, **meta: Any) -> dict[str, Any]:
    """Attach per-field lineage/status metadata to a value.

    A wrapper with no ``value`` key represents an observation where the field
    itself was not collected; that is different from an observed empty set.
    """
    wrapper = dict(meta)
    if value is not _MISSING:
        wrapper["value"] = value
    return wrapper


def _first(mapping: Mapping[str, Any], names: Sequence[str], default: Any = None) -> Any:
    for name in names:
        if name in mapping:
            return mapping[name]
    return default


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _iso_at(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat() if value.tzinfo else value.isoformat() + "Z"
    if isinstance(value, date):
        return value.isoformat()
    return _text(value)


def _parse_at(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    text = _text(value)
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value else ()
    if isinstance(value, Mapping):
        return tuple(_text(item) for item in value if _text(item))
    try:
        return tuple(_text(item) for item in value if _text(item))
    except TypeError:
        return (_text(value),) if _text(value) else ()


def normalize_host(value: Any) -> Any:
    """Lower-case, dot-insensitive host normalization; no resolution."""
    host = _text(value).lower().rstrip(".")
    if not host or any(char.isspace() for char in host):
        return _INVALID
    return host


def normalize_ip(value: Any) -> Any:
    try:
        return str(ipaddress.ip_address(_text(value)))
    except ValueError:
        return _INVALID


def normalize_hash(value: Any) -> Any:
    text = _text(value).lower().replace(":", "").replace(" ", "")
    for prefix in ("sha256:", "dhash-1:", "dom-sig-1:", "sha1:", "md5:"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return text or _INVALID


def normalize_url(value: Any) -> Any:
    """Canonical static URL: no userinfo, query, fragment or default port."""
    text = _text(value)
    if not text:
        return _INVALID
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return _INVALID
    host = parts.hostname.lower().rstrip(".")
    port = parts.port
    if port in (80, 443):
        port = None
    netloc = host if port is None else f"{host}:{port}"
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), netloc, path, "", ""))


def normalize_text(value: Any) -> Any:
    text = " ".join(_text(value).lower().split())
    return text or _INVALID


def as_collection(value: Any) -> list[Any] | None:
    """Require an actual collection for set-like fields (never split a string)."""
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return None


def is_redacted(value: Any) -> bool:
    return bool(_REDACTION.match(_text(value)))


@dataclass(frozen=True)
class _Context:
    entity_key: str
    observation_id: str
    at: str
    sources: tuple[str, ...]
    method: str
    version: str
    uncertainty: tuple[str, ...]
    reference: Mapping[str, Any]
    artifact: Mapping[str, Any] | None
    permission: str


def _context(observation: Mapping[str, Any]) -> _Context:
    artifact = _first(observation, ("artifact", "artifact_metadata"))
    reference = _first(observation, ("reference", "reference_profile")) or {}
    permission = _text(_first(observation, ("permission", "permission_state")))
    if isinstance(artifact, Mapping):
        permission = permission or _text(artifact.get("permission"))
    return _Context(
        entity_key=_text(_first(observation, ("entity_key", "domain", "host", "key"))),
        observation_id=_text(_first(observation, ("observation_id", "id"))),
        at=_iso_at(_first(observation, ("observed_at", "at", "timestamp", "checked_at"))),
        sources=_tuple(_first(observation, ("sources", "source"))),
        method=_text(_first(observation, ("method", "algorithm"))),
        version=_text(_first(observation, ("version", "engine_version", "schema_version"))),
        uncertainty=_tuple(_first(observation, ("uncertainty", "uncertainties"))),
        reference=reference if isinstance(reference, Mapping) else {},
        artifact=artifact if isinstance(artifact, Mapping) else None,
        permission=permission,
    )


# Observation-level status/permission are comparison context (_context and
# _effective_status consume them), not field data. Without this guard an RDAP
# observation with status="OBSERVED" is also compared against the set-like
# RDAP "status" field spec, manufacturing an INCOMPARABLE outcome.
_CONTEXT_ONLY_FIELDS = frozenset({"status", "permission"})


def _field_value(observation: Mapping[str, Any], field: str) -> Any:
    for container in ("values", "fields", "data"):
        values = observation.get(container)
        if isinstance(values, Mapping) and field in values:
            return values[field]
    if field in observation and field not in _CONTEXT_ONLY_FIELDS:
        return observation[field]
    return _MISSING


def _unpack(raw: Any) -> tuple[Any, Mapping[str, Any], bool]:
    if raw is _MISSING:
        return _MISSING, {}, False
    if isinstance(raw, Mapping) and (
        "value" in raw or "status" in raw or "sources" in raw
        or "authoritative" in raw or "observed_at" in raw
    ):
        meta = {key: value for key, value in raw.items() if key != "value"}
        return raw.get("value", _MISSING), meta, "value" in raw
    return raw, {}, True


def _effective_status(observation: Mapping[str, Any], meta: Mapping[str, Any]) -> str:
    status = _first(meta, ("status", "availability", "state"))
    if status is None:
        status = observation.get("status")
    return _text(status).upper() or "OBSERVED"


def _availability_reason(status: str, meta: Mapping[str, Any]) -> str:
    denied = _text(_first(meta, ("permission", "permission_state", "access"))).upper()
    if any(token in denied for token in ("DENIED", "FORBIDDEN", "BLOCKED")):
        return f"permission denied: {denied}"
    upper = status.upper()
    for token in _UNAVAILABLE_TOKENS:
        if token in upper:
            return f"observation unavailable: {status}"
    return ""


def _authoritative_negative(status: str, meta: Mapping[str, Any]) -> bool:
    upper = status.upper()
    if upper in _AUTHORITATIVE_NEGATIVES:
        return True
    explicit = meta.get("authoritative") is True
    return explicit and upper in _WEAK_NEGATIVES


def _compat_values(context: _Context) -> dict[str, str]:
    values: dict[str, str] = {}
    for source in (context.reference, context.artifact or {}):
        for key in ("algorithm", "reference_id", "reference", "version",
                    "reference_version", "capture_version", "preprocessing_version",
                    "engine_version"):
            if key in source and _text(source[key]):
                values[key] = _text(source[key])
    return values


def _incompatibility_reason(
    before: _Context, after: _Context, *, require_reference: bool
) -> str:
    if before.method and after.method and before.method != after.method:
        return f"incompatible method: {before.method} vs {after.method}"
    if before.version and after.version and before.version != after.version:
        return f"incompatible version: {before.version} vs {after.version}"
    old_compat, new_compat = _compat_values(before), _compat_values(after)
    if require_reference and not old_compat and not new_compat:
        return "incomparable: reference metadata missing on both observations"
    for key in sorted(set(old_compat) | set(new_compat)):
        left, right = old_compat.get(key), new_compat.get(key)
        if left is None or right is None:
            if require_reference:
                return f"incomparable: reference {key} missing in one observation"
            continue
        if left != right:
            return f"incompatible reference {key}: {left} vs {right}"
    return ""


def _artifact_issue(context: _Context, now: datetime, *, require: bool) -> str:
    if context.artifact is None:
        return "artifact missing: no comparable artifact was supplied" if require else ""
    if context.artifact.get("available") is False:
        return "artifact unavailable: marked not available"
    expires = _parse_at(context.artifact.get("expires_at"))
    if expires is not None and expires < now:
        return "artifact expired: observation is stale"
    if require and not _text(context.artifact.get("sha256")) and not _text(context.artifact.get("path")):
        return "artifact missing: no artifact identity was supplied"
    return ""


def _provider_conflict(
    observation: Mapping[str, Any], field: str, normalize: Callable[[Any], Any]
) -> str:
    raw_providers = _first(observation, ("provider_observations", "providers"))
    if isinstance(raw_providers, Mapping):
        providers = [
            {"provider": name, **(value if isinstance(value, Mapping) else {})}
            for name, value in raw_providers.items()
        ]
    elif isinstance(raw_providers, (list, tuple)):
        providers = [item for item in raw_providers if isinstance(item, Mapping)]
    else:
        providers = []
    seen: list[tuple[str, Any]] = []
    for provider in providers:
        status = _text(provider.get("status")).upper() or "OBSERVED"
        if _availability_reason(status, provider):
            continue
        values = _first(provider, ("values", "fields", "data")) or {}
        if not isinstance(values, Mapping) or field not in values:
            continue
        raw, meta, present = _unpack(values[field])
        if not present or raw is None:
            continue
        canonical = normalize(raw)
        if canonical is _INVALID:
            continue
        name = _text(provider.get("provider")) or "unlabelled provider"
        if all(canonical != earlier for _, earlier in seen):
            seen.append((name, canonical))
    if len(seen) < 2:
        return ""
    labels = ", ".join(f"{name}={value!s}" for name, value in seen)
    return f"provider disagreement: {labels}"


def _merge_sources(before: _Context, after: _Context,
                   meta_before: Mapping[str, Any], meta_after: Mapping[str, Any]) -> tuple[str, ...]:
    explicit = _tuple(_first(meta_before, ("sources", "source"))) + _tuple(
        _first(meta_after, ("sources", "source"))
    )
    sources = explicit if explicit else before.sources + after.sources
    return tuple(dict.fromkeys(sources))


def _result(
    *,
    outcome: ChangeOutcome,
    context_before: _Context,
    context_after: _Context,
    field: str,
    raw_before: Any,
    raw_after: Any,
    meta_before: Mapping[str, Any],
    meta_after: Mapping[str, Any],
    reason: str,
    require_reference: bool = False,
) -> ChangeResult:
    uncertainty = tuple(dict.fromkeys(
        context_before.uncertainty + context_after.uncertainty
        + _tuple(_first(meta_before, ("uncertainty", "uncertainties")))
        + _tuple(_first(meta_after, ("uncertainty", "uncertainties")))
    ))
    method = _text(_first(meta_after, ("method", "algorithm"))) or context_after.method or context_before.method
    version = _text(_first(meta_after, ("version", "engine_version"))) or context_after.version or context_before.version
    return ChangeResult(
        outcome=outcome,
        entity_key=context_after.entity_key or context_before.entity_key,
        field=field,
        previous_value=None if raw_before is _MISSING else raw_before,
        current_value=None if raw_after is _MISSING else raw_after,
        previous_observation_id=context_before.observation_id,
        current_observation_id=context_after.observation_id,
        previous_at=_iso_at(_first(meta_before, ("observed_at", "at"))) or context_before.at,
        current_at=_iso_at(_first(meta_after, ("observed_at", "at"))) or context_after.at,
        sources=_merge_sources(context_before, context_after, meta_before, meta_after),
        method=method,
        version=version,
        uncertainty=uncertainty,
        reason=reason,
    )


def compare_fields(
    previous: Mapping[str, Any],
    current: Mapping[str, Any],
    specs: Mapping[str, FieldSpec],
    *,
    kind: str,
    now: datetime | None = None,
    require_artifact: bool = False,
    require_reference: bool = False,
    forced_incompatible: str = "",
) -> list[ChangeResult]:
    """Compare declared fields using their semantic normalizers only.

    Extra JSON keys are deliberately ignored: only fields in ``specs`` can
    become intelligence changes.
    """
    if not isinstance(previous, Mapping) or not isinstance(current, Mapping):
        raise TypeError("previous and current must be observation mappings")
    before, after = _context(previous), _context(current)
    now = now or datetime.now(timezone.utc)
    results: list[ChangeResult] = []

    def emit(field, raw_before, raw_after, meta_before, meta_after, outcome, reason):
        results.append(_result(
            outcome=outcome, context_before=before, context_after=after, field=field,
            raw_before=raw_before, raw_after=raw_after,
            meta_before=meta_before, meta_after=meta_after,
            reason=f"{kind}: {reason} no threat verdict; no verdict inference; no scoring inference.",
            require_reference=require_reference,
        ))

    entity_mismatch = bool(before.entity_key and after.entity_key
                           and before.entity_key != after.entity_key)
    # PIC-05: an observation recorded earlier than the previous one must not
    # be treated as the newer/current evidence (silent overwrite). Callers
    # ordering by observed_at are unaffected; equal timestamps are fine.
    _before_at, _after_at = _parse_at(before.at), _parse_at(after.at)
    out_of_order = bool(_before_at is not None and _after_at is not None
                        and _after_at < _before_at)
    incompatible = _incompatibility_reason(before, after, require_reference=require_reference)
    artifact_before = _artifact_issue(before, now, require=require_artifact)
    artifact_after = _artifact_issue(after, now, require=require_artifact)
    permission_change = bool(before.permission and after.permission
                             and before.permission.lower() != after.permission.lower())

    for field, spec in specs.items():
        raw_before, meta_before, present_before = _unpack(_field_value(previous, field))
        raw_after, meta_after, present_after = _unpack(_field_value(current, field))
        status_before = _effective_status(previous, meta_before)
        status_after = _effective_status(current, meta_after)
        negative_before = _authoritative_negative(status_before, meta_before)
        negative_after = _authoritative_negative(status_after, meta_after)

        if entity_mismatch:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.INCOMPARABLE,
                 f"incomparable entities {before.entity_key!r} vs {after.entity_key!r};")
            continue

        if out_of_order:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.INCOMPARABLE,
                 f"out-of-order observation: current observed_at {after.at!r} precedes "
                 f"previous {before.at!r}; older evidence is not treated as newer;")
            continue

        if artifact_before or artifact_after:
            issue = artifact_before or artifact_after
            outcome = ChangeOutcome.STALE if "expired" in issue else ChangeOutcome.UNAVAILABLE
            emit(field, raw_before, raw_after, meta_before, meta_after, outcome, issue)
            continue

        unavailable = (_availability_reason(status_before, meta_before)
                       or _availability_reason(status_after, meta_after))
        if not unavailable and permission_change:
            unavailable = (f"permission changed from {before.permission!r} "
                           f"to {after.permission!r}; comparison not permitted")
        if unavailable:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.UNAVAILABLE, unavailable)
            continue

        if forced_incompatible or incompatible:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.INCOMPARABLE, forced_incompatible or incompatible)
            continue

        if not present_before and not present_after and not negative_before and not negative_after:
            continue

        if negative_before and negative_after:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.UNCHANGED, "both observations authoritatively absent;")
            continue
        if negative_after:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.REMOVED_AUTHORITATIVE,
                 f"authoritative NXDOMAIN ({status_after}); removal evidence only;")
            continue
        if negative_before:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.ADDED, "authoritative absence replaced by an observed value;")
            continue
        if not present_before:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.ADDED, f"field appeared; {spec.note or 'value was added'};")
            continue
        if not present_after or raw_after is None:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.UNAVAILABLE,
                 "field not observed in current snapshot; absence is not removal evidence;")
            continue

        conflict = (_provider_conflict(previous, field, spec.normalize)
                    or _provider_conflict(current, field, spec.normalize))
        if conflict:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.CONFLICTED, conflict)
            continue

        if spec.redaction_safe:
            redacted_before, redacted_after = is_redacted(raw_before), is_redacted(raw_after)
            if redacted_before and redacted_after:
                emit(field, raw_before, raw_after, meta_before, meta_after,
                     ChangeOutcome.UNCHANGED,
                     "redaction placeholders differ; not a registrant change;")
                continue
            if redacted_before or redacted_after:
                emit(field, raw_before, raw_after, meta_before, meta_after,
                     ChangeOutcome.UNAVAILABLE,
                     "one observation is redacted; not evidence of a registrant change;")
                continue

        canonical_before = spec.normalize(raw_before)
        canonical_after = spec.normalize(raw_after)
        if canonical_before is _INVALID or canonical_after is _INVALID:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.INCOMPARABLE,
                 f"values cannot be normalized safely ({spec.note or 'unsupported value shape'});")
            continue
        if canonical_before == canonical_after:
            emit(field, raw_before, raw_after, meta_before, meta_after,
                 ChangeOutcome.UNCHANGED, f"{spec.note or 'normalized values equal'};")
            continue

        if spec.set_like and isinstance(canonical_before, frozenset) and isinstance(canonical_after, frozenset):
            added = canonical_after - canonical_before
            removed = canonical_before - canonical_after
            detail = []
            if added:
                detail.append("added=" + ", ".join(sorted(str(item) for item in added)))
            if removed:
                detail.append("removed=" + ", ".join(sorted(str(item) for item in removed)))
            detail_text = "; ".join(detail)
            if added and not removed:
                outcome = ChangeOutcome.ADDED
            elif removed and not added:
                # Plain disappearance is not authoritative absence. Reporting it
                # as CHANGED would imply a removal verdict without NXDOMAIN or
                # another authoritative negative.
                outcome = ChangeOutcome.UNAVAILABLE
                detail_text += "; plain absence is not removal evidence; authoritative negative required"
            else:
                outcome = ChangeOutcome.CHANGED
            emit(field, raw_before, raw_after, meta_before, meta_after, outcome,
                 f"order-insensitive set comparison; {spec.note} {detail_text};")
            continue

        emit(field, raw_before, raw_after, meta_before, meta_after,
             ChangeOutcome.CHANGED, f"{spec.note or 'normalized values differ'}; values differ;")

    return results


__all__ = [
    "NO_THREAT_VERDICT", "ChangeOutcome", "ChangeResult", "FieldSpec",
    "wrap_value", "compare_fields", "normalize_host", "normalize_ip",
    "normalize_hash", "normalize_url", "normalize_text", "as_collection",
    "is_redacted",
]
