"""Response schema, sanitization and DIE-03-style provenance helpers.

Experimental only. These helpers reuse DIE-03 *concepts* (traceable source id,
observation/collection time, provenance, entity scope, explicit failure reasons)
without importing production modules, activating a provider or classifying
maliciousness. Nothing here performs network I/O.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

POLICY_VERSION = "wf-experimental-schema-v1"
PRODUCTION_EQUIVALENT = False
THREAT_VERDICT = "NO_THREAT_VERDICT"

MAX_PAYLOAD_BYTES = 1_000_000
MAX_RECORDS_PER_PAGE = 1000
MAX_STRING_CHARS = 512
MAX_NESTING_DEPTH = 6

_RECORD_CONTAINERS = ("domains", "items", "data", "results", "records")

# Personal WHOIS fields and credentials are dropped before validation.
_PERSONAL_KEYS = frozenset({
    "registrant", "registrant_name", "registrant_organization", "registrant_org",
    "registrant_email", "registrant_phone", "registrant_fax", "registrant_address",
    "admin", "admin_name", "admin_organization", "admin_email", "admin_phone",
    "tech", "tech_name", "tech_organization", "tech_email", "tech_phone",
    "billing", "billing_email", "billing_phone", "person", "organization",
    "email", "phone", "fax", "address", "street", "city", "postal_code",
    "country", "created_by", "updated_by",
})
_SECRET_KEYS = frozenset({
    "apikey", "api_key", "api-key", "key", "token", "access_token",
    "authorization", "secret", "client_secret", "password",
})
_ALLOWED_PROVENANCE = frozenset({
    "PROVIDER_REPORTED", "DIRECT_OBSERVATION", "INFERRED", "UNKNOWN",
})
_ALLOWED_SCOPE = frozenset({"DOMAIN", "HOST", "ZONE", "URL", "WILDCARD", "UNKNOWN"})
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$")
_SECRET_QUERY_RE = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|authorization)"
    r"(\s*=\s*|\s*:\s*)(?!\[REDACTED\])[^\s&,'\"]+(?=[&,'\"\s]|$)(?!\s*\[REDACTED\])"
)
_BEARER_RE = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+")


class Secret:
    """A credential holder whose repr/str never reveal the wrapped value."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("secret value must be a non-empty string")
        self._value = value

    def reveal(self) -> str:
        """Explicit, auditable disclosure — never called by repr/str/logging."""
        return self._value

    def fingerprint(self) -> str:
        return hashlib.sha256(self._value.encode("utf-8")).hexdigest()[:12]

    def __repr__(self) -> str:
        return "Secret('***REDACTED***')"

    def __str__(self) -> str:
        return "***REDACTED***"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and hmac.compare_digest(self._value, other._value)

    def __hash__(self) -> int:
        return hash(self.fingerprint())


def sanitize_text(text: Any, secret: Secret | None = None) -> str:
    """Redact a known secret and credential-shaped substrings from text."""
    value = "" if text is None else str(text)
    value = _BEARER_RE.sub("Bearer [REDACTED]", value)
    if secret is not None:
        value = value.replace(secret.reveal(), "[REDACTED]")
    value = _SECRET_QUERY_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)
    return value


def sanitize_payload(
    payload: Any, *, depth: int = 0, discarded: list[str] | None = None
) -> tuple[Any, int]:
    """Return a copy with credentials, personal WHOIS fields and oversized values removed."""
    counter = discarded if discarded is not None else []
    if depth > MAX_NESTING_DEPTH:
        counter.append("nesting_depth")
        return "[DISCARDED]", len(counter)
    if isinstance(payload, Mapping):
        clean: dict[str, Any] = {}
        for key, value in payload.items():
            lowered = str(key).lower()
            if lowered in _SECRET_KEYS or lowered in _PERSONAL_KEYS or str(key).startswith("_"):
                counter.append(lowered)
                continue
            clean[str(key)] = sanitize_payload(value, depth=depth + 1, discarded=counter)[0]
        return clean, len(counter)
    if isinstance(payload, (list, tuple)):
        return [sanitize_payload(item, depth=depth + 1, discarded=counter)[0] for item in payload], len(counter)
    if isinstance(payload, str):
        if len(payload) > MAX_STRING_CHARS:
            counter.append("long_string")
            return payload[:MAX_STRING_CHARS], len(counter)
        return payload, len(counter)
    if isinstance(payload, (int, float, bool)) or payload is None:
        return payload, len(counter)
    counter.append(type(payload).__name__)
    return "[DISCARDED]", len(counter)


class SchemaValidationError(ValueError):
    """Raised when a controlled response does not satisfy the experimental schema."""

    def __init__(self, reasons: Sequence[str]) -> None:
        self.reasons = tuple(reasons)
        super().__init__("response failed schema validation: " + ", ".join(self.reasons))


@dataclass(frozen=True, slots=True)
class ValidatedPage:
    endpoint: str
    page: int
    status: str
    records: tuple[dict[str, Any], ...]
    total: int | None
    next_cursor: str | None
    charge_credits: int | None
    discarded_fields: int

    @property
    def has_more(self) -> bool:
        return self.next_cursor is not None

    def as_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "page": self.page,
            "status": self.status,
            "records": [dict(record) for record in self.records],
            "total": self.total,
            "next_cursor": self.next_cursor,
            "has_more": self.has_more,
            "charge_credits": self.charge_credits,
            "discarded_fields": self.discarded_fields,
        }


def _bounded_int(value: Any, *, minimum: int, maximum: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if not minimum <= value <= maximum:
        return None
    return value


def validate_response(
    endpoint: str,
    payload: Any,
    *,
    page: int,
    max_records: int = MAX_RECORDS_PER_PAGE,
) -> ValidatedPage:
    """Validate one controlled, already-sanitized response object.

    Unknown fields are tolerated but dropped. A malformed record is counted and
    rejected; any rejection fails the whole page (fail closed).
    """
    reasons: list[str] = []
    if not isinstance(payload, Mapping):
        raise SchemaValidationError(("PAYLOAD_NOT_OBJECT",))
    clean, discarded = sanitize_payload(payload)
    assert isinstance(clean, dict)

    status = str(clean.get("status", "")).upper()
    if not status:
        reasons.append("MISSING_STATUS")

    container: list[Any] | None = None
    for key in _RECORD_CONTAINERS:
        if isinstance(clean.get(key), list):
            container = clean[key]
            break
    if container is None:
        reasons.append("NO_RECORD_CONTAINER")
        container = []
    if len(container) > max_records:
        reasons.append("TOO_MANY_RECORDS")
        container = container[:max_records]

    records: list[dict[str, Any]] = []
    for index, item in enumerate(container):
        if not isinstance(item, Mapping):
            reasons.append(f"RECORD_{index}_NOT_OBJECT")
            continue
        raw_domain = item.get("domain") or item.get("domain_name") or item.get("name")
        domain = str(raw_domain).strip().lower().rstrip(".") if raw_domain is not None else ""
        if not domain or len(domain) > 253 or not _DOMAIN_RE.fullmatch(domain):
            reasons.append(f"RECORD_{index}_INVALID_DOMAIN")
            continue
        record = dict(item)
        record["domain"] = domain
        records.append(record)

    total = _bounded_int(clean.get("total"), minimum=0, maximum=10_000_000)
    if "total" in clean and total is None:
        reasons.append("INVALID_TOTAL")

    cursor_value = clean.get("next") or clean.get("next_cursor")
    next_cursor: str | None = None
    if cursor_value is not None:
        if not isinstance(cursor_value, str) or not cursor_value or len(cursor_value) > 128:
            reasons.append("INVALID_NEXT_CURSOR")
        else:
            next_cursor = cursor_value

    charge = _bounded_int(clean.get("credits_charged"), minimum=0, maximum=10_000)
    if "credits_charged" in clean and charge is None:
        reasons.append("INVALID_CREDITS_CHARGED")

    if reasons:
        raise SchemaValidationError(tuple(reasons))
    return ValidatedPage(
        endpoint=endpoint,
        page=page,
        status=status,
        records=tuple(records),
        total=total,
        next_cursor=next_cursor,
        charge_credits=charge,
        discarded_fields=discarded,
    )


def provenance_failure_reasons(
    *,
    source_id: str,
    entity: str,
    observation_time: str | None,
    collection_time: str | None,
    provenance: str,
    scope: str,
    outcome: str = "SUCCESS",
) -> tuple[str, ...]:
    """Fail-closed reasons an observation cannot be treated as admissible evidence."""
    reasons: list[str] = []
    if not source_id or not source_id.strip():
        reasons.append("NO_TRACEABLE_SOURCE")
    if not entity or not entity.strip():
        reasons.append("NO_ENTITY")
    if observation_time is None:
        reasons.append("NO_OBSERVATION_TIME")
    elif _parse_timestamp(observation_time) is None:
        reasons.append("INVALID_OBSERVATION_TIME")
    if collection_time is None:
        reasons.append("NO_COLLECTION_TIME")
    elif _parse_timestamp(collection_time) is None:
        reasons.append("INVALID_COLLECTION_TIME")
    if provenance not in _ALLOWED_PROVENANCE:
        reasons.append("UNKNOWN_PROVENANCE")
    if scope not in _ALLOWED_SCOPE:
        reasons.append("UNKNOWN_SCOPE")
    if scope not in ("DOMAIN", "HOST", "ZONE"):
        reasons.append("SCOPE_NOT_DOMAIN")
    if outcome.upper() not in ("SUCCESS", "SUCCESS_WITH_VALUE"):
        reasons.append("FAILED_OUTCOME")
    return tuple(reasons)


def _parse_timestamp(value: str) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class ProvenanceRecord:
    """DIE-03-compatible, non-production evidence metadata for one page/observation."""

    source_id: str
    entity: str
    observation_time: str | None
    collection_time: str | None
    provenance: str = "PROVIDER_REPORTED"
    scope: str = "DOMAIN"
    source_record_id: str | None = None
    content_fingerprint: str | None = None
    failure_reasons: tuple[str, ...] = ()
    endpoint: str = ""
    mode: str = "replay"
    production_equivalent: bool = PRODUCTION_EQUIVALENT
    policy_version: str = POLICY_VERSION
    threat_verdict: str = THREAT_VERDICT

    @property
    def is_admissible(self) -> bool:
        return not self.failure_reasons

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "entity": self.entity,
            "observation_time": self.observation_time,
            "collection_time": self.collection_time,
            "provenance": self.provenance,
            "scope": self.scope,
            "source_record_id": self.source_record_id,
            "content_fingerprint": self.content_fingerprint,
            "failure_reasons": list(self.failure_reasons),
            "endpoint": self.endpoint,
            "mode": self.mode,
            "production_equivalent": self.production_equivalent,
            "policy_version": self.policy_version,
            "threat_verdict": self.threat_verdict,
            "is_admissible": self.is_admissible,
        }


def make_provenance(
    *,
    source_id: str,
    entity: str,
    observation_time: str | None,
    collection_time: str | None,
    provenance: str = "PROVIDER_REPORTED",
    scope: str = "DOMAIN",
    source_record_id: str | None = None,
    endpoint: str = "",
    mode: str = "replay",
    outcome: str = "SUCCESS",
    payload: Mapping[str, Any] | None = None,
    extra_failure_reasons: Sequence[str] = (),
) -> ProvenanceRecord:
    """Build a provenance record; invalid metadata becomes explicit failure reasons."""
    reasons = list(provenance_failure_reasons(
        source_id=source_id,
        entity=entity,
        observation_time=observation_time,
        collection_time=collection_time,
        provenance=provenance,
        scope=scope,
        outcome=outcome,
    ))
    reasons.extend(extra_failure_reasons)
    fingerprint_input = "|".join(
        (source_id, entity, str(observation_time or ""), str(collection_time or ""),
         str(source_record_id or ""))
    )
    fingerprint = hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest()
    if payload is not None:
        raw = repr(sorted(payload.items()))
        fingerprint = hashlib.sha256((fingerprint + raw).encode("utf-8")).hexdigest()
    return ProvenanceRecord(
        source_id=sanitize_text(source_id),
        entity=sanitize_text(entity),
        observation_time=observation_time,
        collection_time=collection_time,
        provenance=provenance,
        scope=scope,
        source_record_id=sanitize_text(source_record_id) if source_record_id else None,
        content_fingerprint=fingerprint,
        failure_reasons=tuple(dict.fromkeys(reasons)),
        endpoint=endpoint,
        mode=mode,
    )


__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "THREAT_VERDICT",
    "MAX_PAYLOAD_BYTES", "MAX_RECORDS_PER_PAGE", "Secret", "sanitize_text",
    "sanitize_payload", "SchemaValidationError", "ValidatedPage",
    "validate_response", "provenance_failure_reasons", "ProvenanceRecord",
    "make_provenance",
]
