"""Shared outbound data-minimization policy for external AI providers.

Everything that leaves PROTEUS for a model passes through this module. It is
deliberately deterministic and dependency-free: it removes credential material,
session/authentication values, restricted configuration and sensitive URL
parameters from a *copy* of outbound context. It never mutates authoritative
investigation evidence; callers pass a projection.

The policy is applied before provider dispatch (see
``core.ai_provider.build_transport_messages`` and
``core.ai_investigation.build_package``). It complements — it does not
replace — the authorization checks that decide *which* evidence may leave at
all.
"""
from __future__ import annotations

import re
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

# Keys whose values must never be transmitted. Matching is case-insensitive and
# applied to both keys and, defensively, to key text embedded in values.
SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|apikey|credential|authorization"
    r"|auth[_-]?header|cookie|set-cookie|private[_-]?key|session[_-]?id|session[_-]?token"
    r"|access[_-]?key|client[_-]?secret|refresh[_-]?token|id[_-]?token|csrf"
    r"|gemini_api_key|provider_api_key|bearer|license_ref|license_reference)",
    re.IGNORECASE,
)

# Whole-value secret literals. A value matching one of these is replaced
# entirely rather than merely scrubbed.
SENSITIVE_VALUE_RE = re.compile(
    r"(-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bsk-[A-Za-z0-9_-]{16,}\b"
    r"|\bghp_[A-Za-z0-9]{20,}\b"
    r"|\bAIza[0-9A-Za-z_-]{16,}\b"
    r"|\bBearer\s+[A-Za-z0-9._\-]{16,}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)",
    re.IGNORECASE,
)

# Assignments such as ``api_key=...`` embedded in free text.
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|authorization|access[_-]?token"
    r"|refresh[_-]?token|session[_-]?id|cookie)\b\s*[:=]\s*([^\s,;&]+)"
)
_CONTROL_RE = re.compile(r"[\u0000-\u001f\u007f]")

# URL query parameters that must not be forwarded to an external model.
SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "key", "secret", "password", "passwd", "session", "sessionid", "session_id",
    "auth", "authorization", "code", "signature", "sig", "credential", "jwt",
    "csrf", "csrf_token", "state", "ticket", "saml", "assertion",
})

# Approved provenance markers for anonymous demonstration inference.
APPROVED_SYNTHETIC_MARKERS = frozenset({
    "synthetic", "synthetic_fixture", "fixture", "controlled_fixture",
    "offline_fixture", "demo_synthetic",
})


def redact_text(value: Any, *, limit: int | None = None) -> str:
    """Strip secret literals/assignments from a single string value."""
    text = _CONTROL_RE.sub(" ", str(value or "")).strip()
    text = _SECRET_ASSIGNMENT_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    text = SENSITIVE_VALUE_RE.sub(REDACTED, text)
    if limit is not None and len(text) > limit:
        text = text[:limit] + "."
    return text


def redact_url(value: str) -> str:
    """Remove sensitive query parameters while preserving the useful URL.

    The scheme/host/path and non-sensitive parameters remain so an analyst can
    understand an observed endpoint; values that could grant access are
    replaced.
    """
    try:
        parts = urlsplit(value)
    except (ValueError, AttributeError):
        return redact_text(value)
    if not parts.scheme and not parts.netloc:
        return redact_text(value)
    if parts.query:
        pairs = []
        for key, item in parse_qsl(parts.query, keep_blank_values=True):
            pairs.append((key, REDACTED if key.strip().lower() in SENSITIVE_QUERY_KEYS else item))
        query = urlencode(pairs, doseq=True)
    else:
        query = parts.query
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def contains_sensitive_value(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return bool(SENSITIVE_VALUE_RE.search(value))


def minimize_outbound(value: Any, *, depth: int = 0, max_depth: int = 8) -> Any:
    """Return a JSON-safe copy with restricted material removed recursively.

    Sensitive mapping keys are replaced wholesale. String values have secret
    literals and assignments removed. URL-like strings have sensitive query
    parameters redacted.
    """
    if depth > max_depth:
        return "[BOUNDED]"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) <= 2_147_483_647 else "[BOUNDED]"
    if isinstance(value, float):
        return value if value == value and abs(value) != float("inf") else "[BOUNDED]"
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for raw_key, item in list(value.items())[:80]:
            key = str(raw_key)[:80]
            if SENSITIVE_KEY_RE.search(key):
                out[key] = REDACTED
                continue
            out[key] = minimize_outbound(item, depth=depth + 1, max_depth=max_depth)
        return out
    if isinstance(value, (list, tuple)):
        return [minimize_outbound(item, depth=depth + 1, max_depth=max_depth)
                for item in list(value)[:64]]
    if isinstance(value, str):
        if SENSITIVE_VALUE_RE.search(value):
            # Preserve surrounding prose while removing the literal.
            value = SENSITIVE_VALUE_RE.sub(REDACTED, value)
        if value.startswith(("http://", "https://")):
            return redact_url(value)
        return redact_text(value)
    return redact_text(value)


class DemoInteractionRefused(ValueError):
    """Anonymous demo input would introduce unapproved real information."""


_DEMO_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://")
_DEMO_EMAIL_RE = re.compile(r"(?i)\b[^\s@]+@[^\s@]+\.[a-z]{2,}\b")
_DEMO_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DEMO_DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9-]+\.)+(?:[a-z]{2,})\b")
_DOCUMENTATION_NETWORKS = ("192.0.2.", "198.51.100.", "203.0.113.")
_DEMO_ALLOWED_TLDS = (".example", ".test", ".invalid", ".localhost")


def enforce_demo_interaction_policy(
    text: Any, *, field: str = "question", max_chars: int = 600,
) -> None:
    """Bound anonymous demo free text to synthetic-safe content.

    Demo inference is anonymous and may leave PROTEUS. Analyst questions, notes
    and prior turns are therefore refused when they contain URLs, e-mail
    addresses, non-documentation IPs, public domains, credential literals or
    excessive length. This is a fail-closed policy, not a content filter for
    ordinary BYOK organizations.
    """
    value = str(text or "").strip()
    if not value:
        return
    if len(value) > max_chars:
        raise DemoInteractionRefused(
            f"Demo {field} exceeds the {max_chars}-character anonymous limit"
        )
    if SENSITIVE_VALUE_RE.search(value):
        raise DemoInteractionRefused(
            f"Demo {field} contains credential-like material"
        )
    if _DEMO_URL_RE.search(value) or _DEMO_EMAIL_RE.search(value):
        raise DemoInteractionRefused(
            f"Demo {field} may not contain external URLs or e-mail addresses"
        )
    for candidate in _DEMO_IPV4_RE.findall(value):
        if not candidate.startswith(_DOCUMENTATION_NETWORKS):
            raise DemoInteractionRefused(
                f"Demo {field} may not contain non-documentation IP addresses"
            )
    for candidate in _DEMO_DOMAIN_RE.findall(value):
        if not candidate.lower().endswith(_DEMO_ALLOWED_TLDS):
            raise DemoInteractionRefused(
                f"Demo {field} may not contain public domain names"
            )


def provenance_markers(raw: Mapping[str, Any]) -> set[str]:
    """Collect explicit provenance markers from one stored evidence record.

    Unknown or absent provenance yields an empty set, which callers must treat
    as fail-closed (not synthetic).
    """
    markers: set[str] = set()

    def _add(value: Any) -> None:
        if isinstance(value, str) and value.strip():
            markers.add(value.strip().lower())
        elif isinstance(value, Mapping):
            for nested in value.values():
                _add(nested)
        elif isinstance(value, (list, tuple)):
            for nested in value:
                _add(nested)

    for key in ("data_provenance", "provenance", "source_provenance",
                "evidence_provenance", "data_class", "upstream_source",
                "provider_id", "source"):
        if key in raw:
            _add(raw.get(key))
    if raw.get("synthetic") is True:
        markers.add("synthetic")
    return markers


def is_synthetic_record(raw: Mapping[str, Any]) -> bool:
    return bool(provenance_markers(raw) & APPROVED_SYNTHETIC_MARKERS)
