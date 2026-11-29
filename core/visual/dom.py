"""Static HTML structure and form/destination semantics.

HTML is parsed with the standard-library ``HTMLParser`` only. No script is
executed, no resource is fetched, and no URL is resolved. Volatile values
(tokens, session IDs, timestamps, cache busters) are replaced before hashing so
that a signature reflects stable structure rather than per-request noise.
"""
from __future__ import annotations

import dataclasses
import hashlib
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Mapping
from urllib.parse import urlsplit

from .reference import normalize_domain

SIGNATURE_VERSION = "dom-sig-1"
OBSERVED = "OBSERVED"
UNAVAILABLE = "UNAVAILABLE"
AMBIGUOUS = "AMBIGUOUS"
BLOCKED = "BLOCKED"

_VOLATILE_ATTR_HINTS = (
    "csrf", "nonce", "token", "session", "viewstate", "timestamp",
    "cache", "requestid", "request_id", "signature", "etag",
    "authenticity", "cachebust",
)
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_HEX_RE = re.compile(r"\b[0-9a-f]{16,}\b", re.I)
_EPOCH_RE = re.compile(r"\b\d{10,13}\b")
_ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
_URL_ATTRS = {"href", "src", "action", "poster", "data", "srcset", "formaction"}


def _is_volatile(value: str) -> bool:
    return bool(
        _UUID_RE.search(value)
        or _HEX_RE.search(value)
        or _EPOCH_RE.search(value)
        or _ISO_RE.search(value)
    )


def _clean(value: Any, limit: int = 80) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return text[:limit]


def _normalize_attr(name: str, value: Any) -> str:
    key = name.lower()
    if any(hint in key for hint in _VOLATILE_ATTR_HINTS):
        return "<VOLATILE>"
    text = _clean(value)
    if key in _URL_ATTRS:
        try:
            parts = urlsplit(text)
        except ValueError:
            return "<VOLATILE>"
        path = parts.path or "/"
        return f"{parts.scheme}://{parts.netloc}{path}" + ("?<VOLATILE>" if parts.query else "")
    if _is_volatile(text):
        return "<VOLATILE>"
    return text


def _normalize_text(value: str) -> str:
    words = []
    for word in _clean(value, 200).split(" "):
        words.append("<VOLATILE>" if _is_volatile(word) else word[:80])
    return " ".join(words)


@dataclass
class _FormState:
    action: str | None = None
    method: str = ""
    fields: list[dict[str, Any]] = field(default_factory=list)


class _DomParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tokens: list[str] = []
        self.forms: list[_FormState] = []
        self.standalone_fields: list[dict[str, Any]] = []
        self._skip_depth = 0
        self._open_forms: list[_FormState] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        normalized = tuple(
            sorted((name.lower(), _normalize_attr(name, value)) for name, value in attrs)
        )
        if tag in {"script", "style"}:
            self._skip_depth += 1
            self.tokens.append("tag:" + tag)
            return
        if self._skip_depth:
            return
        self.tokens.append(
            "tag:" + tag + "|" + ",".join(f"{key}={value}" for key, value in normalized)
        )
        if tag == "form":
            action = next((value for key, value in normalized if key == "action"), None)
            method = next((value for key, value in normalized if key == "method"), "")
            self._open_forms.append(_FormState(action=action, method=method))
        elif tag in {"input", "select", "textarea", "button"}:
            names = dict(normalized)
            field_data = {
                "name": names.get("name", ""),
                "type": names.get("type", "text"),
                "autocomplete": names.get("autocomplete", ""),
                "required": "required" in names,
            }
            if self._open_forms:
                self._open_forms[-1].fields.append(field_data)
            else:
                self.standalone_fields.append(field_data)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() not in {"script", "style"}:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in {"script", "style"}:
            self._skip_depth = max(0, self._skip_depth - 1)
            self.tokens.append("/tag:" + tag)
            return
        if self._skip_depth:
            return
        self.tokens.append("/tag:" + tag)
        if tag == "form" and self._open_forms:
            self.forms.append(self._open_forms.pop())

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        text = _normalize_text(data)
        if text:
            self.tokens.append("text:" + text)

    def close(self) -> None:
        super().close()
        self.forms.extend(self._open_forms)
        self._open_forms.clear()


def _check_html(html: str, max_bytes: int | None) -> str:
    if not isinstance(html, str):
        raise TypeError("html must be a string")
    if max_bytes is not None:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        if len(html.encode("utf-8")) > max_bytes:
            raise ValueError("DOM_BYTES_EXCEEDED")
    return html


def _parse(html: str, max_bytes: int | None) -> _DomParser:
    parser = _DomParser()
    parser.feed(_check_html(html, max_bytes))
    parser.close()
    return parser


def dom_signature(html: str, *, max_bytes: int | None = None) -> str:
    """Return a compact deterministic structural signature of static HTML.

    Equal signatures mean the normalized token streams match exactly; unequal
    signatures do not quantify how different the pages are. The signature is a
    SHA-256 digest of tag names, sorted attribute pairs and normalized text,
    with volatile values removed.
    """
    tokens = _parse(html, max_bytes).tokens
    canonical = "\n".join(tokens).encode("utf-8")
    return SIGNATURE_VERSION + ":" + hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class FormFeatures:
    status: str
    form_count: int = 0
    credential_form_count: int = 0
    credential_field_count: int = 0
    otp_field_count: int = 0
    payment_field_count: int = 0
    hidden_field_count: int = 0
    autocomplete_password_count: int = 0
    missing_action_count: int = 0
    detail: str = ""


def _field_classes(field_data: Mapping[str, Any]) -> tuple[bool, bool, bool, bool]:
    name = str(field_data.get("name") or "").lower()
    kind = str(field_data.get("type") or "text").lower()
    autocomplete = str(field_data.get("autocomplete") or "").lower()
    credential = (
        kind == "password"
        or autocomplete in {"current-password", "new-password"}
        or "password" in name
        or name in {"pass", "pwd", "passwd"}
    )
    otp = (
        autocomplete == "one-time-code"
        or "otp" in name
        or "one-time" in name
        or ("verification" in name and "code" in name)
    )
    payment = (
        autocomplete.startswith("cc-")
        or any(marker in name for marker in ("cardnumber", "card_number", "cvv", "cvc"))
    )
    hidden = kind == "hidden"
    return credential, otp, payment, hidden


def form_features(html: str | None, *, max_bytes: int | None = None) -> FormFeatures:
    """Count static form signals without executing or fetching anything."""
    if not isinstance(html, str) or not html.strip():
        return FormFeatures(status=UNAVAILABLE, detail="HTML not supplied")
    try:
        parser = _parse(html, max_bytes)
    except ValueError as exc:
        reason = str(exc)
        return FormFeatures(
            status=BLOCKED,
            detail="HTML size bound exceeded" if reason == "DOM_BYTES_EXCEEDED" else reason,
        )
    all_fields = [item for form in parser.forms for item in form.fields]
    all_fields.extend(parser.standalone_fields)
    counts = [_field_classes(item) for item in all_fields]
    credential_forms = 0
    for form in parser.forms:
        if any(_field_classes(item)[0] for item in form.fields):
            credential_forms += 1
    standalone_credential = any(_field_classes(item)[0] for item in parser.standalone_fields)
    status = OBSERVED if parser.forms or all_fields else UNAVAILABLE
    return FormFeatures(
        status=status,
        form_count=len(parser.forms),
        credential_form_count=credential_forms + (1 if standalone_credential and not credential_forms else 0),
        credential_field_count=sum(1 for item in counts if item[0]),
        otp_field_count=sum(1 for item in counts if item[1]),
        payment_field_count=sum(1 for item in counts if item[2]),
        hidden_field_count=sum(1 for item in counts if item[3]),
        autocomplete_password_count=sum(
            1 for item in all_fields
            if str(item.get("autocomplete") or "").lower() in {"current-password", "new-password"}
        ),
        missing_action_count=sum(1 for form in parser.forms if not form.action),
        detail="Static form counts; not proof of credential harvesting",
    )


def _as_mapping(item: Any) -> dict[str, Any] | None:
    if isinstance(item, Mapping):
        return dict(item)
    dump = getattr(item, "model_dump", None)
    if callable(dump):
        try:
            result = dump()
        except Exception:
            return None
        return dict(result) if isinstance(result, Mapping) else None
    if dataclasses.is_dataclass(item) and not isinstance(item, type):
        try:
            return {f.name: getattr(item, f.name) for f in dataclasses.fields(item)}
        except Exception:
            return None
    return None


def _records(items: Any) -> tuple[tuple[dict[str, Any], ...], int, int]:
    """Flatten caller evidence records; return (records, unavailable, blocked)."""
    if items is None:
        return (), 0, 0
    sequence = list(items) if isinstance(items, (list, tuple)) else [items]
    records: list[dict[str, Any]] = []
    unavailable = 0
    blocked = 0
    for item in sequence:
        mapping = _as_mapping(item)
        if mapping is None:
            blocked += 1
            continue
        status = mapping.get("status")
        if status is not None:
            status_text = str(getattr(status, "value", status)).upper()
            if status_text != OBSERVED:
                unavailable += 1
                continue
            inner = mapping.get("value")
            if inner is not None:
                inner_items = list(inner) if isinstance(inner, (list, tuple)) else [inner]
                for sub in inner_items:
                    sub_mapping = _as_mapping(sub)
                    if sub_mapping is None:
                        blocked += 1
                    else:
                        records.append(sub_mapping)
                continue
        records.append(mapping)
    return tuple(records), unavailable, blocked


def _host_of(value: Any) -> str:
    """Return a host only for an absolute-looking URL; relative means unknown."""
    if not isinstance(value, str) or not value.strip():
        return ""
    text = value.strip()
    if "://" in text or text.startswith("//"):
        return normalize_domain(text)
    if text.startswith("/") or "?" in text or "#" in text:
        return ""
    if not re.fullmatch(r"[A-Za-z0-9.\-:]+", text):
        return ""
    return normalize_domain(text.split(":", 1)[0])


@dataclass(frozen=True)
class DestinationFeatures:
    status: str
    official_domains: tuple[str, ...] = ()
    observed_domains: tuple[str, ...] = ()
    official_count: int = 0
    off_domain_form_count: int = 0
    off_domain_redirect_count: int = 0
    ambiguous_form_count: int = 0
    ambiguous_redirect_count: int = 0
    unavailable_count: int = 0
    blocked_count: int = 0
    detail: str = ""


def destination_features(
    forms: Any,
    redirects: Any,
    official_domains: Any,
) -> DestinationFeatures:
    """Classify form actions and redirect hops against official domains.

    Relative or missing destinations are AMBIGUOUS, never treated as "same
    origin" and never treated as off-domain proof. Only host names are retained;
    paths, query strings and credentials are discarded.
    """
    if isinstance(official_domains, str) or official_domains is None:
        raw_domains: tuple[Any, ...] = ()
    else:
        try:
            raw_domains = tuple(official_domains)
        except TypeError:
            raw_domains = ()
    official = tuple(sorted({d for d in (normalize_domain(item) for item in raw_domains) if d}))
    official_set = set(official)

    form_records, form_unavailable, form_blocked = _records(forms)
    redirect_records, redirect_unavailable, redirect_blocked = _records(redirects)
    unavailable = form_unavailable + redirect_unavailable
    blocked = form_blocked + redirect_blocked

    observed: set[str] = set()
    official_count = 0
    off_forms = 0
    off_redirects = 0
    ambiguous_forms = 0
    ambiguous_redirects = 0

    for form in form_records:
        host = normalize_domain(form.get("destination_domain"))
        if not host:
            host = _host_of(form.get("action"))
        if not host:
            ambiguous_forms += 1
            continue
        observed.add(host)
        if host in official_set:
            official_count += 1
        else:
            off_forms += 1

    for hop in redirect_records:
        target = hop.get("to_url", hop.get("to", hop.get("location", hop.get("url"))))
        host = _host_of(target)
        if not host:
            ambiguous_redirects += 1
            continue
        observed.add(host)
        if host in official_set:
            official_count += 1
        else:
            off_redirects += 1

    total = len(form_records) + len(redirect_records)
    if total == 0:
        if blocked:
            status = BLOCKED
            detail = "Evidence records could not be interpreted"
        else:
            status = UNAVAILABLE
            detail = "No forms or redirects were supplied"
    elif observed:
        status = OBSERVED
        detail = "Host-only destination classification completed"
    else:
        status = AMBIGUOUS
        detail = "Destinations present but no absolute host could be determined"

    return DestinationFeatures(
        status=status,
        official_domains=official,
        observed_domains=tuple(sorted(observed)),
        official_count=official_count,
        off_domain_form_count=off_forms,
        off_domain_redirect_count=off_redirects,
        ambiguous_form_count=ambiguous_forms,
        ambiguous_redirect_count=ambiguous_redirects,
        unavailable_count=unavailable,
        blocked_count=blocked,
        detail=detail,
    )
