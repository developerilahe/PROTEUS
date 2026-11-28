"""DIE-03 canonical entity identity (additive, offline, typed).

This module owns the canonical identity contracts for domains, URLs, IPs and
certificates. It is deliberately separate from the legacy normalization,
confusable and inspection modules: those remain untouched and are not imported
here so that canonical identity can never silently inherit their partial PSL,
fallback IDNA or heuristic skeleton behaviour.

Design invariants
-----------------
* Every identity is a frozen dataclass with an explicit ``entity_type``.  Two
  identities of different entity types are never equal, even when their string
  values coincide.  A URL is not a domain; an IP literal is not a hostname.
* Canonicalization never broadens ownership.  Registrable domains come only
  from the vendored authoritative PSL; a public suffix is never an owner
  identity, and an unmatched (unknown) suffix yields no registrable domain.
* IDNA uses the installed ``idna`` package with UTS #46, ``std3_rules=True``
  and NON-TRANSITIONAL mapping (``transitional=False``; the installed
  ``idna.decode`` does not expose a transitional switch).  bidi and contextual
  validation are delegated to that implementation.  Unicode input is NFC
  normalized; exactly one optional root dot is accepted and recorded.
* UTS #39 skeletons are *observational* only.  Equal skeletons never merge
  canonical identities.  Skeleton data is the pinned Unicode confusables
  snapshot; script detection is a deterministic built-in range table.
* No network I/O occurs at import or at runtime.  Data files are read lazily
  from ``data/identity`` and described in its MANIFEST.json.
* Prohibited IP destinations (SSRF policy, conceptually aligned with
  ``core/inspection/network.py``) remain valid *observations* but are never
  permitted collection targets.

See ``data/identity/MANIFEST.json`` for data provenance, versions and hashes.
"""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import idna

try:  # Guard only against a grossly outdated dependency; no network or install.
    _IDNA_VERSION = tuple(int(p) for p in idna.__version__.split(".")[:2])
except (AttributeError, ValueError):  # pragma: no cover - defensive only
    _IDNA_VERSION = (0, 0)
if _IDNA_VERSION < (3, 7):  # pragma: no cover - enforced by requirements
    raise RuntimeError("core.identity requires idna>=3.7 for UTS46 policy control")

POLICY_VERSION = "die03-identity-v1"
IDNA_POLICY = "UTS46/non-transitional/NFC/std3"
DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "identity"

_MAX_LABEL_OCTETS = 63
_MAX_DOMAIN_OCTETS = 253
_MAX_LABELS = 127
_DEFAULT_PORTS = {"http": 80, "https": 443}
_FINGERPRINT_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SERVICE_LABEL_RE = re.compile(r"^[a-z0-9_-]+$")
_SENSITIVE_QUERY_KEYS = frozenset({
    "password", "passwd", "pass", "secret", "token", "access_token",
    "refresh_token", "api_key", "apikey", "key", "auth", "authorization",
    "session", "sessionid", "sid", "code", "otp", "signature", "sig",
    "client_secret", "private_key",
})


class EntityType(str, Enum):
    """Disjoint entity categories; never interchangeable."""

    DOMAIN = "domain"
    URL = "url"
    IP = "ip"
    CERTIFICATE = "certificate"
    SERVICE_RECORD = "service_record"


class ValidationStatus(str, Enum):
    VALID = "valid"
    REJECTED = "rejected"
    UNKNOWN_SUFFIX = "unknown_suffix"


class RejectionCode(str, Enum):
    EMPTY = "empty"
    INVALID_INPUT = "invalid_input"
    WHITESPACE = "whitespace"
    TOO_MANY_LABELS = "too_many_labels"
    EMPTY_LABEL = "empty_label"
    LABEL_TOO_LONG = "label_too_long"
    DOMAIN_TOO_LONG = "domain_too_long"
    HYPHEN_PLACEMENT = "hyphen_placement"
    UNDERSCORE_LABEL = "underscore_label"
    INVALID_PUNYCODE = "invalid_punycode"
    IDNA_ERROR = "idna_error"
    NUMERIC_TLD = "numeric_tld"
    IP_LITERAL = "ip_literal"
    INVALID_IP = "invalid_ip"
    NOT_SERVICE_RECORD = "not_service_record"
    UNSUPPORTED_SCHEME = "unsupported_scheme"
    MISSING_HOST = "missing_host"
    MALFORMED_AUTHORITY = "malformed_authority"
    INVALID_PORT = "invalid_port"
    INVALID_FINGERPRINT = "invalid_fingerprint"
    WILDCARD_SAN_MISMATCH = "wildcard_san_mismatch"
    EVIDENCE_CHANNEL_MISMATCH = "evidence_channel_mismatch"


class PslMatch(str, Enum):
    ICANN = "icann"
    PRIVATE = "private"
    WILDCARD = "wildcard"
    EXCEPTION = "exception"
    UNKNOWN = "unknown"


class IpClassification(str, Enum):
    PUBLIC_UNICAST = "public_unicast"
    LOOPBACK = "loopback"
    PRIVATE = "private"
    LINK_LOCAL = "link_local"
    RESERVED = "reserved"
    MULTICAST = "multicast"
    UNSPECIFIED = "unspecified"
    CGNAT = "cgnat"
    METADATA_ENDPOINT = "metadata_endpoint"
    INVALID = "invalid"


class CertificateObservationSource(str, Enum):
    CT_LOG = "ct_log"
    LIVE_TLS_HANDSHAKE = "live_tls_handshake"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class RejectionReason:
    """Structured, machine-readable rejection explanation."""

    code: RejectionCode
    detail: str
    field: str | None = None


# ---------------------------------------------------------------------------
# Vendored data access (local files only)
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _manifest() -> dict:
    return json.loads((DATA_DIR / "MANIFEST.json").read_text(encoding="utf-8"))


@dataclass(frozen=True, slots=True)
class _PslData:
    normal: frozenset[str]
    wildcard: frozenset[str]
    exception: frozenset[str]
    private_normal: frozenset[str]
    private_wildcard: frozenset[str]
    private_exception: frozenset[str]

    def scope(self, private: bool) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
        if private:
            return (
                self.normal | self.private_normal,
                self.wildcard | self.private_wildcard,
                self.exception | self.private_exception,
            )
        return self.normal, self.wildcard, self.exception

    @staticmethod
    def _index(rules: frozenset[str]) -> dict[str, str]:
        return {rule: rule for rule in rules}

    def indexes(self, private: bool) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
        """O(labels) lookup indexes, cached separately from the frozen sets."""
        normal, wildcard, exception = self.scope(private)
        return (
            self._index(normal), self._index(wildcard), self._index(exception)
        )


def _ascii_rule(rule: str) -> str:
    """Encode a PSL rule (including U-labels) to its canonical ASCII form."""
    prefix = ""
    if rule.startswith("!"):
        prefix, rule = "!", rule[1:]
    elif rule.startswith("*."):
        prefix, rule = "*.", rule[2:]
    labels: list[str] = []
    for label in rule.split("."):
        try:
            if label.lower().startswith("xn--"):
                ulabel = idna.decode(label.encode("ascii"), uts46=True)
                encoded = idna.encode(ulabel, uts46=True, std3_rules=False).decode("ascii")
            else:
                encoded = idna.encode(label, uts46=True, std3_rules=False).decode("ascii")
            labels.append(encoded.lower())
        except (idna.IDNAError, UnicodeError, ValueError):
            # Vendored rules are authoritative: keep a rule we cannot encode
            # rather than dropping a protective boundary.
            labels.append(label.lower())
    return prefix + ".".join(labels)


@lru_cache(maxsize=1)
def _psl_data() -> _PslData:
    normal: set[str] = set()
    wildcard: set[str] = set()
    exception: set[str] = set()
    private_normal: set[str] = set()
    private_wildcard: set[str] = set()
    private_exception: set[str] = set()
    section = ""
    for raw in (DATA_DIR / "public_suffix_list.dat").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("// ===BEGIN ICANN DOMAINS==="):
            section = "icann"
            continue
        if line.startswith("// ===BEGIN PRIVATE DOMAINS==="):
            section = "private"
            continue
        if line.startswith("// ===END "):
            section = ""
            continue
        if not line or line.startswith("//") or not section:
            continue
        target_n, target_w, target_e = (
            (normal, wildcard, exception) if section == "icann"
            else (private_normal, private_wildcard, private_exception)
        )
        if line.startswith("!"):
            target_e.add(_ascii_rule(line[1:]))
        elif line.startswith("*."):
            target_w.add(_ascii_rule(line[2:]))
        else:
            target_n.add(_ascii_rule(line))
    return _PslData(
        frozenset(normal), frozenset(wildcard), frozenset(exception),
        frozenset(private_normal), frozenset(private_wildcard),
        frozenset(private_exception),
    )


@lru_cache(maxsize=2)
def _psl_indexes(private: bool) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    data = _psl_data()
    normal, wildcard, exception = data.scope(private)
    return (
        {rule: rule for rule in normal},
        {rule: rule for rule in wildcard},
        {rule: rule for rule in exception},
    )


@dataclass(frozen=True, slots=True)
class _PslResult:
    public_suffix: str | None
    registrable: str | None
    match: PslMatch
    rule: str | None


def _psl_lookup(labels: tuple[str, ...], *, private: bool = False) -> _PslResult:
    """Apply PSL longest-match rules with exceptions and wildcards.

    An exception rule wins over every other rule.  A public suffix is never
    returned as a registrable domain: when no additional label exists the
    registrable domain is ``None``.
    """
    normal, wildcard, exception = _psl_indexes(private)

    # Longest suffix match wins. Iterate from the full label sequence down to
    # one label so lookup is O(labels) rather than O(PSL rules) per candidate.
    suffixes = [".".join(labels[-count:]) for count in range(len(labels), 0, -1)]
    for suffix in suffixes:
        if suffix in exception:
            rule = exception[suffix]
            public = ".".join(rule.split(".")[1:]) or None
            return _PslResult(public, rule, PslMatch.EXCEPTION, "!" + rule)

    for suffix in suffixes:
        rule = wildcard.get(suffix)
        if rule is None:
            continue
        rule_labels = tuple(rule.split("."))
        if len(labels) <= len(rule_labels):
            continue
        public = ".".join(labels[-len(rule_labels) - 1:])
        registrable = (
            ".".join(labels[-len(rule_labels) - 2:])
            if len(labels) >= len(rule_labels) + 2 else None
        )
        return _PslResult(public, registrable, PslMatch.WILDCARD, "*." + rule)

    for suffix in suffixes:
        rule = normal.get(suffix)
        if rule is None:
            continue
        rule_labels = tuple(rule.split("."))
        registrable = (
            ".".join(labels[-len(rule_labels) - 1:])
            if len(labels) > len(rule_labels) else None
        )
        match = (
            PslMatch.PRIVATE
            if private and rule in _psl_data().private_normal
            else PslMatch.ICANN
        )
        return _PslResult(rule, registrable, match, rule)

    return _PslResult(None, None, PslMatch.UNKNOWN, None)


@lru_cache(maxsize=1)
def _confusable_map() -> tuple[dict[str, str], int]:
    mapping: dict[str, str] = {}
    for raw in (DATA_DIR / "confusables.txt").read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [part.strip() for part in line.split(";")]
        if len(fields) < 2:
            continue
        try:
            source = "".join(chr(int(cp, 16)) for cp in fields[0].split())
            target = "".join(chr(int(cp, 16)) for cp in fields[1].split())
        except (ValueError, OverflowError):
            continue
        if source:
            mapping[source] = target
    return mapping, max((len(k) for k in mapping), default=1)


# Deterministic built-in script ranges (common Unicode scripts). Digits and
# punctuation are intentionally excluded from script detection.
_SCRIPT_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x0041, 0x005A, "latin"), (0x0061, 0x007A, "latin"),
    (0x00C0, 0x024F, "latin"), (0x1E00, 0x1EFF, "latin"),
    (0x2C60, 0x2C7F, "latin"), (0xA720, 0xA7FF, "latin"),
    (0xFB00, 0xFB06, "latin"),
    (0x0370, 0x03FF, "greek"), (0x1F00, 0x1FFF, "greek"),
    (0x0400, 0x052F, "cyrillic"), (0x2DE0, 0x2DFF, "cyrillic"),
    (0xA640, 0xA69F, "cyrillic"),
    (0x0531, 0x0556, "armenian"), (0x0561, 0x0587, "armenian"),
    (0x0590, 0x05FF, "hebrew"), (0xFB1D, 0xFB4F, "hebrew"),
    (0x0600, 0x06FF, "arabic"), (0x0750, 0x077F, "arabic"),
    (0x08A0, 0x08FF, "arabic"), (0xFB50, 0xFDFF, "arabic"),
    (0x0900, 0x097F, "devanagari"), (0x0980, 0x09FF, "bengali"),
    (0x0B80, 0x0BFF, "tamil"), (0x0E00, 0x0E7F, "thai"),
    (0x10A0, 0x10FF, "georgian"), (0x1200, 0x137F, "ethiopic"),
    (0x13A0, 0x13FF, "cherokee"),
    (0x3040, 0x309F, "hiragana"), (0x30A0, 0x30FF, "katakana"),
    (0x31F0, 0x31FF, "katakana"),
    (0x3400, 0x4DBF, "han"), (0x4E00, 0x9FFF, "han"),
    (0xF900, 0xFAFF, "han"),
    (0xAC00, 0xD7AF, "hangul"), (0x1100, 0x11FF, "hangul"),
)


def script_of_char(char: str) -> str | None:
    """Return the deterministic script label for one character, or None."""
    cp = ord(char)
    for lo, hi, name in _SCRIPT_RANGES:
        if lo <= cp <= hi:
            return name
    return None


def scripts_in(value: str) -> frozenset[str]:
    """Return the set of (known) scripts present in a string."""
    return frozenset(
        script for script in (script_of_char(ch) for ch in value) if script
    )


def has_mixed_script(value: str) -> bool:
    return len(scripts_in(value)) > 1


def _apply_confusables(text: str, mapping: dict[str, str], max_len: int) -> str:
    out: list[str] = []
    index = 0
    while index < len(text):
        for size in range(min(max_len, len(text) - index), 0, -1):
            target = mapping.get(text[index:index + size])
            if target is not None:
                out.append(target)
                index += size
                break
        else:
            out.append(text[index])
            index += 1
    return "".join(out)


def confusable_skeleton(value: str) -> str:
    """Deterministic UTS #39-style skeleton from the vendored Unicode data.

    A-label components are decoded first so U-label and A-label spellings
    produce the same skeleton.  The result is observational only: it is never
    used as a canonical identity, equality key or ownership boundary.
    """
    if not isinstance(value, str) or not value:
        return ""
    components: list[str] = []
    for component in unicodedata.normalize("NFC", value).split("."):
        if component.lower().startswith("xn--"):
            try:
                component = idna.decode(component.encode("ascii"), uts46=True)
            except (idna.IDNAError, UnicodeError, ValueError):
                pass
        components.append(component)
    text = ".".join(components)
    mapping, max_len = _confusable_map()
    result = _apply_confusables(text, mapping, max_len)
    seen: set[str] = set()
    for _ in range(8):  # bounded transitive closure; protects against cycles
        if result in seen:
            break
        seen.add(result)
        nxt = _apply_confusables(result, mapping, max_len)
        if nxt == result:
            break
        result = nxt
    return unicodedata.normalize("NFC", result)


# ---------------------------------------------------------------------------
# Domain identities
# ---------------------------------------------------------------------------


def _idna_pair(label: str) -> tuple[str, str] | RejectionReason:
    """Return (A-label, U-label) under strict non-transitional UTS46."""
    a_label_input = label.lower().startswith("xn--")
    if a_label_input:
        try:
            ulabel = idna.decode(label.encode("ascii"), uts46=True)
        except (idna.IDNAError, UnicodeError, ValueError) as exc:
            return RejectionReason(
                RejectionCode.INVALID_PUNYCODE, f"invalid A-label: {exc}", "label"
            )
    try:
        if a_label_input:
            alabel = idna.encode(
                ulabel, uts46=True, std3_rules=True, transitional=False
            ).decode("ascii").lower()
            if alabel != label.lower():
                return RejectionReason(
                    RejectionCode.INVALID_PUNYCODE,
                    "A-label does not round-trip to its canonical form",
                    "label",
                )
            return alabel, ulabel
        alabel = idna.encode(
            label, uts46=True, std3_rules=True, transitional=False
        ).decode("ascii").lower()
        ulabel = idna.decode(alabel.encode("ascii"), uts46=True)
        recoded = idna.encode(
            ulabel, uts46=True, std3_rules=True, transitional=False
        ).decode("ascii").lower()
        if recoded != alabel:
            return RejectionReason(
                RejectionCode.IDNA_ERROR, "IDNA round trip is not stable", "label"
            )
        return alabel, ulabel
    except (idna.IDNAError, UnicodeError, ValueError) as exc:
        code = (
            RejectionCode.LABEL_TOO_LONG
            if "too long" in str(exc).lower()
            else RejectionCode.IDNA_ERROR
        )
        return RejectionReason(code, str(exc), "label")


def _rejected_domain(original: str, reason: RejectionReason) -> DomainIdentity:
    return DomainIdentity(
        original=original, validation=ValidationStatus.REJECTED, rejection=reason
    )


@dataclass(frozen=True, slots=True)
class DomainIdentity:
    """Canonical DNS hostname identity with explicit ownership boundaries."""

    original: str = ""
    canonical_hostname: str = ""          # ASCII A-label form, no root dot
    unicode_hostname: str = ""            # U-label form, no root dot
    ascii_labels: tuple[str, ...] = ()    # A-labels
    unicode_labels: tuple[str, ...] = ()  # U-labels
    labels: tuple[str, ...] = ()          # canonical ASCII labels
    root_dot: bool = False
    icann_registrable_domain: str | None = None
    private_registrable_domain: str | None = None
    public_suffix: str | None = None
    suffix_rule: str | None = None
    suffix_match: PslMatch = PslMatch.UNKNOWN
    private_scope: bool = False
    subdomain: str = ""
    scripts: frozenset[str] = frozenset()
    mixed_script: bool = False
    confusable_skeleton: str = ""
    policy_version: str = POLICY_VERSION
    validation: ValidationStatus = ValidationStatus.REJECTED
    rejection: RejectionReason | None = None
    entity_type: EntityType = field(default=EntityType.DOMAIN, init=False)

    @property
    def a_label(self) -> str:
        return self.canonical_hostname

    @property
    def u_label(self) -> str:
        return self.unicode_hostname

    @property
    def registrable_domain(self) -> str | None:
        """The registrable domain in the selected (private or ICANN) scope."""
        return (
            self.private_registrable_domain if self.private_scope
            else self.icann_registrable_domain
        )

    @property
    def identity_key(self) -> tuple:
        return (
            self.entity_type, self.canonical_hostname, self.validation,
            self.policy_version,
        )


def parse_domain_identity(value: str, *, private: bool = False) -> DomainIdentity:
    """Validate and canonicalize a DNS hostname into a DomainIdentity.

    ``private=True`` adds the PSL PRIVATE section to the ownership lookup but
    never replaces the independently computed ICANN registrable domain.
    """
    if not isinstance(value, str):
        return _rejected_domain(
            str(value), RejectionReason(RejectionCode.INVALID_INPUT, "expected a string")
        )
    original = value
    candidate = value.strip()
    if candidate != value or any(ch.isspace() for ch in candidate):
        return _rejected_domain(
            original, RejectionReason(RejectionCode.WHITESPACE, "whitespace in domain")
        )
    if not candidate:
        return _rejected_domain(
            original, RejectionReason(RejectionCode.EMPTY, "empty domain")
        )
    try:
        ipaddress.ip_address(candidate.rstrip("."))
        return _rejected_domain(
            original,
            RejectionReason(
                RejectionCode.IP_LITERAL, "IP literal is not a domain identity", "host"
            ),
        )
    except ValueError:
        pass

    root_dot = candidate.endswith(".")
    if root_dot:
        candidate = candidate[:-1]
    if not candidate or candidate.endswith("."):
        return _rejected_domain(
            original, RejectionReason(RejectionCode.EMPTY_LABEL, "invalid root dot")
        )
    if "_" in candidate:
        return _rejected_domain(
            original,
            RejectionReason(
                RejectionCode.UNDERSCORE_LABEL,
                "underscore labels belong to ServiceRecordIdentity",
                "label",
            ),
        )

    raw_labels = candidate.split(".")
    if len(raw_labels) > _MAX_LABELS:
        return _rejected_domain(
            original, RejectionReason(RejectionCode.TOO_MANY_LABELS, f">{_MAX_LABELS} labels")
        )
    a_labels: list[str] = []
    u_labels: list[str] = []
    for position, raw_label in enumerate(raw_labels):
        label = unicodedata.normalize("NFC", raw_label)
        if not label:
            return _rejected_domain(
                original, RejectionReason(RejectionCode.EMPTY_LABEL, "empty label", f"labels[{position}]")
            )
        if label.startswith("-") or label.endswith("-"):
            return _rejected_domain(
                original,
                RejectionReason(
                    RejectionCode.HYPHEN_PLACEMENT,
                    "label must not start or end with a hyphen",
                    f"labels[{position}]",
                ),
            )
        pair = _idna_pair(label)
        if isinstance(pair, RejectionReason):
            return _rejected_domain(
                original,
                RejectionReason(pair.code, pair.detail, f"labels[{position}]"),
            )
        alabel, ulabel = pair
        if not 1 <= len(alabel) <= _MAX_LABEL_OCTETS:
            return _rejected_domain(
                original,
                RejectionReason(
                    RejectionCode.LABEL_TOO_LONG, "A-label must be 1..63 octets",
                    f"labels[{position}]",
                ),
            )
        a_labels.append(alabel)
        u_labels.append(ulabel)

    if a_labels[-1].isdigit() or u_labels[-1].isdigit():
        return _rejected_domain(
            original, RejectionReason(RejectionCode.NUMERIC_TLD, "numeric TLD", "tld")
        )
    ascii_hostname = ".".join(a_labels)
    if len(ascii_hostname) > _MAX_DOMAIN_OCTETS:
        return _rejected_domain(
            original,
            RejectionReason(RejectionCode.DOMAIN_TOO_LONG, "domain exceeds 253 octets"),
        )

    icann = _psl_lookup(tuple(a_labels), private=False)
    private_lookup = _psl_lookup(tuple(a_labels), private=True)
    active = private_lookup if private else icann
    active_registrable = active.registrable
    if active_registrable is None or ascii_hostname == active_registrable:
        subdomain = ""
    elif ascii_hostname.endswith("." + active_registrable):
        subdomain = ascii_hostname[:-(len(active_registrable) + 1)]
    else:
        subdomain = ""

    scripts = scripts_in(".".join(u_labels))
    return DomainIdentity(
        original=original,
        canonical_hostname=ascii_hostname,
        unicode_hostname=".".join(u_labels),
        ascii_labels=tuple(a_labels),
        unicode_labels=tuple(u_labels),
        labels=tuple(a_labels),
        root_dot=root_dot,
        icann_registrable_domain=icann.registrable,
        private_registrable_domain=private_lookup.registrable,
        public_suffix=active.public_suffix,
        suffix_rule=active.rule,
        suffix_match=active.match,
        private_scope=private,
        subdomain=subdomain,
        scripts=scripts,
        mixed_script=len(scripts) > 1,
        confusable_skeleton=confusable_skeleton(".".join(u_labels)),
        validation=(
            ValidationStatus.VALID if active.match is not PslMatch.UNKNOWN
            else ValidationStatus.UNKNOWN_SUFFIX
        ),
    )


def registrable_domain_identity(domain: str, private: bool = False) -> DomainIdentity:
    """Additive API: domain identity with an explicit PSL scope."""
    return parse_domain_identity(domain, private=private)


# ---------------------------------------------------------------------------
# Service record identities (underscores are not ordinary hostnames)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ServiceRecordIdentity:
    """DNS service-record owner name; ordinary hostname rules do not apply."""

    original: str = ""
    canonical_name: str = ""
    ascii_labels: tuple[str, ...] = ()
    service: str = ""
    protocol: str = ""
    owner_name: str = ""
    root_dot: bool = False
    policy_version: str = POLICY_VERSION
    validation: ValidationStatus = ValidationStatus.REJECTED
    rejection: RejectionReason | None = None
    entity_type: EntityType = field(default=EntityType.SERVICE_RECORD, init=False)

    @property
    def identity_key(self) -> tuple:
        return (self.entity_type, self.canonical_name, self.validation, self.policy_version)


def parse_service_record_identity(value: str) -> ServiceRecordIdentity:
    """Parse a name such as ``_sip._tcp.example.com`` without IDNA host rules."""
    if not isinstance(value, str) or not value.strip():
        return ServiceRecordIdentity(
            rejection=RejectionReason(RejectionCode.EMPTY, "empty service record name")
        )
    original = value
    candidate = value.strip()
    root_dot = candidate.endswith(".")
    if root_dot:
        candidate = candidate[:-1]
    labels = unicodedata.normalize("NFC", candidate).lower().split(".")
    if not any(label.startswith("_") for label in labels):
        return ServiceRecordIdentity(
            original=original,
            rejection=RejectionReason(
                RejectionCode.NOT_SERVICE_RECORD, "no underscore service label"
            ),
        )
    a_labels: list[str] = []
    for position, label in enumerate(labels):
        if label.startswith("_"):
            if not label or len(label) > _MAX_LABEL_OCTETS or not _SERVICE_LABEL_RE.fullmatch(label):
                return ServiceRecordIdentity(
                    original=original,
                    rejection=RejectionReason(
                        RejectionCode.MALFORMED_AUTHORITY,
                        "invalid underscore service label", f"labels[{position}]",
                    ),
                )
            a_labels.append(label)
        else:
            pair = _idna_pair(label)
            if isinstance(pair, RejectionReason):
                return ServiceRecordIdentity(original=original, rejection=pair)
            a_labels.append(pair[0])

    leading = 0
    while leading < len(a_labels) and a_labels[leading].startswith("_"):
        leading += 1
    service = a_labels[0][1:] if leading else ""
    protocol = (
        a_labels[1][1:]
        if leading >= 2 and a_labels[1][1:] in {"tcp", "udp", "tls"} else ""
    )
    owner_start = 2 if protocol else 1
    return ServiceRecordIdentity(
        original=original,
        canonical_name=".".join(a_labels),
        ascii_labels=tuple(a_labels),
        service=service,
        protocol=protocol,
        owner_name=".".join(a_labels[owner_start:]),
        root_dot=root_dot,
        validation=ValidationStatus.VALID,
    )


# ---------------------------------------------------------------------------
# IP identities
# ---------------------------------------------------------------------------

_CGNAT = ipaddress.IPv4Network("100.64.0.0/10")
_METADATA = ipaddress.IPv4Network("169.254.169.254/32")
_IPV6_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")


@dataclass(frozen=True, slots=True)
class IPIdentity:
    """IP observation with SSRF policy semantics, never a collection permit."""

    original: str = ""
    canonical_address: str = ""
    version: int | None = None
    ipv4_mapped: str | None = None
    classification: IpClassification = IpClassification.INVALID
    is_loopback: bool = False
    is_private: bool = False
    is_link_local: bool = False
    is_reserved: bool = False
    is_multicast: bool = False
    is_unspecified: bool = False
    is_cgnat: bool = False
    is_metadata_endpoint: bool = False
    prohibited: bool = False
    collection_target_allowed: bool = False
    policy_version: str = POLICY_VERSION
    validation: ValidationStatus = ValidationStatus.REJECTED
    rejection: RejectionReason | None = None
    entity_type: EntityType = field(default=EntityType.IP, init=False)

    @property
    def identity_key(self) -> tuple:
        return (
            self.entity_type, self.version, self.canonical_address,
            self.validation, self.policy_version,
        )


def parse_ip_identity(value: str) -> IPIdentity:
    """Classify an IP literal; prohibited addresses remain valid observations."""
    if not isinstance(value, str):
        return IPIdentity(
            rejection=RejectionReason(RejectionCode.INVALID_INPUT, "expected a string")
        )
    original = value
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        return IPIdentity(
            original=original,
            rejection=RejectionReason(RejectionCode.INVALID_IP, str(exc), "address"),
        )

    mapped = None
    probe: ipaddress.IPv4Address | ipaddress.IPv6Address = address
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        mapped = str(address.ipv4_mapped)
        probe = address.ipv4_mapped
    loopback = probe.is_loopback
    private = probe.is_private
    link_local = probe.is_link_local or (
        isinstance(probe, ipaddress.IPv6Address) and probe in _IPV6_LINK_LOCAL
    )
    reserved = probe.is_reserved
    multicast = probe.is_multicast
    unspecified = probe.is_unspecified
    cgnat = isinstance(probe, ipaddress.IPv4Address) and probe in _CGNAT
    metadata = isinstance(probe, ipaddress.IPv4Address) and probe in _METADATA
    prohibited = any((loopback, private, link_local, reserved, multicast, unspecified, cgnat, metadata))
    if metadata:
        classification = IpClassification.METADATA_ENDPOINT
    elif cgnat:
        classification = IpClassification.CGNAT
    elif loopback:
        classification = IpClassification.LOOPBACK
    elif link_local:
        classification = IpClassification.LINK_LOCAL
    elif private:
        classification = IpClassification.PRIVATE
    elif reserved:
        classification = IpClassification.RESERVED
    elif multicast:
        classification = IpClassification.MULTICAST
    elif unspecified:
        classification = IpClassification.UNSPECIFIED
    else:
        classification = IpClassification.PUBLIC_UNICAST

    return IPIdentity(
        original=original,
        canonical_address=str(address),
        version=address.version,
        ipv4_mapped=mapped,
        classification=classification,
        is_loopback=loopback,
        is_private=private,
        is_link_local=link_local,
        is_reserved=reserved,
        is_multicast=multicast,
        is_unspecified=unspecified,
        is_cgnat=cgnat,
        is_metadata_endpoint=metadata,
        prohibited=prohibited,
        collection_target_allowed=not prohibited,
        validation=ValidationStatus.VALID,
    )


# ---------------------------------------------------------------------------
# URL identities
# ---------------------------------------------------------------------------


def _redact_sensitive(query_or_fragment: str) -> str:
    parts: list[str] = []
    for part in query_or_fragment.split("&"):
        key, sep, _value = part.partition("=")
        if sep and key.lower() in _SENSITIVE_QUERY_KEYS:
            parts.append(key + "=REDACTED")
        else:
            parts.append(part)
    return "&".join(parts)


@dataclass(frozen=True, slots=True)
class URLIdentity:
    """Evidence-preserving URL identity; redaction exists only for display."""

    original: str = ""
    scheme: str = ""
    username_present: bool = False
    password_present: bool = False
    host_original: str = ""
    canonical_hostname: str = ""
    host_is_ip: bool = False
    ip_identity: IPIdentity | None = None
    domain_identity: DomainIdentity | None = None
    port: int | None = None
    port_explicit: bool = False
    effective_port: int | None = None
    path: str = ""
    query: str = ""
    fragment: str = ""
    policy_version: str = POLICY_VERSION
    validation: ValidationStatus = ValidationStatus.REJECTED
    rejection: RejectionReason | None = None
    entity_type: EntityType = field(default=EntityType.URL, init=False)

    @property
    def dedup_key(self) -> tuple:
        """Exact evidence dedup key; path/query/fragment are never normalized."""
        return (
            self.entity_type, self.scheme, self.canonical_hostname,
            self.port, self.port_explicit, self.path, self.query, self.fragment,
            self.validation, self.policy_version,
        )

    @property
    def display_url(self) -> str:
        """Credentials and sensitive parameters removed; never used for dedup."""
        host = self.canonical_hostname
        if self.host_is_ip and ":" in host and not host.startswith("["):
            host = f"[{host}]"
        authority = host
        if self.port_explicit and self.port is not None:
            authority = f"{authority}:{self.port}"
        result = f"{self.scheme}://{authority}{self.path}"
        if self.query:
            result += "?" + _redact_sensitive(self.query)
        if self.fragment:
            result += "#" + _redact_sensitive(self.fragment)
        return result

    @property
    def identity_key(self) -> tuple:
        return self.dedup_key


def _rejected_url(original: str, reason: RejectionReason) -> URLIdentity:
    return URLIdentity(original=original, validation=ValidationStatus.REJECTED, rejection=reason)


def parse_url_identity(value: str) -> URLIdentity:
    """Parse a URL into an evidence identity without path normalization."""
    if not isinstance(value, str):
        return _rejected_url(
            str(value), RejectionReason(RejectionCode.INVALID_INPUT, "expected a string")
        )
    original = value
    if any(ch.isspace() for ch in value):
        return _rejected_url(
            original, RejectionReason(RejectionCode.WHITESPACE, "whitespace in URL")
        )
    try:
        parts = urlsplit(value)
    except ValueError as exc:
        return _rejected_url(
            original, RejectionReason(RejectionCode.MALFORMED_AUTHORITY, str(exc))
        )
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return _rejected_url(
            original,
            RejectionReason(RejectionCode.UNSUPPORTED_SCHEME, f"scheme {scheme!r}"),
        )
    netloc = parts.netloc
    if not netloc or "\\" in netloc:
        return _rejected_url(
            original, RejectionReason(RejectionCode.MISSING_HOST, "empty or malformed authority")
        )

    username_present = False
    password_present = False
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if not userinfo or "@" in userinfo or "/" in userinfo:
            return _rejected_url(
                original, RejectionReason(RejectionCode.MALFORMED_AUTHORITY, "invalid userinfo")
            )
        username_present = True
        password_present = ":" in userinfo
    if not hostport:
        return _rejected_url(
            original, RejectionReason(RejectionCode.MISSING_HOST, "empty host")
        )

    port_text: str | None = None
    if hostport.startswith("["):
        close = hostport.find("]")
        if close < 0:
            return _rejected_url(
                original, RejectionReason(RejectionCode.MALFORMED_AUTHORITY, "unterminated IPv6 literal")
            )
        host = hostport[1:close]
        remainder = hostport[close + 1:]
        if remainder.startswith(":"):
            port_text = remainder[1:]
        elif remainder:
            return _rejected_url(
                original, RejectionReason(RejectionCode.MALFORMED_AUTHORITY, "characters after IPv6 literal")
            )
        if "%" in host or not host:
            return _rejected_url(
                original, RejectionReason(RejectionCode.MALFORMED_AUTHORITY, "invalid IPv6 literal")
            )
        ip_identity = parse_ip_identity(host)
        if ip_identity.validation is not ValidationStatus.VALID or ip_identity.version != 6:
            return _rejected_url(
                original, RejectionReason(RejectionCode.INVALID_IP, "invalid bracketed IPv6 host")
            )
    else:
        if hostport.count(":") > 1:
            return _rejected_url(
                original, RejectionReason(RejectionCode.MALFORMED_AUTHORITY, "unbracketed IPv6 host")
            )
        if ":" in hostport:
            host, port_text = hostport.split(":", 1)
        else:
            host = hostport
        if not host:
            return _rejected_url(
                original, RejectionReason(RejectionCode.MISSING_HOST, "empty host")
            )
        ip_identity = None
        candidate_ip = parse_ip_identity(host)
        if candidate_ip.validation is ValidationStatus.VALID:
            ip_identity = candidate_ip
        elif re.fullmatch(r"[0-9.]+", host):
            return _rejected_url(
                original,
                RejectionReason(RejectionCode.INVALID_IP, "invalid IPv4 literal", "host"),
            )

    port: int | None = None
    if port_text is not None:
        if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
            return _rejected_url(
                original, RejectionReason(RejectionCode.INVALID_PORT, f"invalid port {port_text!r}")
            )
        port = int(port_text)
        if port_text != str(port):
            return _rejected_url(
                original, RejectionReason(RejectionCode.INVALID_PORT, "non-canonical port spelling")
            )

    domain_identity: DomainIdentity | None = None
    if ip_identity is not None:
        canonical_host = ip_identity.canonical_address
    else:
        domain_identity = parse_domain_identity(host)
        if domain_identity.validation is ValidationStatus.REJECTED:
            return _rejected_url(original, domain_identity.rejection or RejectionReason(
                RejectionCode.MALFORMED_AUTHORITY, "invalid host"
            ))
        canonical_host = domain_identity.canonical_hostname

    return URLIdentity(
        original=original,
        scheme=scheme,
        username_present=username_present,
        password_present=password_present,
        host_original=host,
        canonical_hostname=canonical_host,
        host_is_ip=ip_identity is not None,
        ip_identity=ip_identity,
        domain_identity=domain_identity,
        port=port,
        port_explicit=port is not None,
        effective_port=port if port is not None else _DEFAULT_PORTS[scheme],
        path=parts.path,
        query=parts.query,
        fragment=parts.fragment,
        validation=(
            ValidationStatus.UNKNOWN_SUFFIX
            if domain_identity is not None
            and domain_identity.validation is ValidationStatus.UNKNOWN_SUFFIX
            else ValidationStatus.VALID
        ),
    )


def security_policy_target(identity: URLIdentity) -> str:
    """Security-policy normalization: scheme, canonical host, effective port.

    This is a *separate* egress allowlisting projection. It deliberately drops
    credentials, path, query and fragment and collapses explicit default ports;
    it is not an evidence identity and must not be used for deduplication.
    Callers must still check ``identity.ip_identity.prohibited`` where relevant.
    """
    if identity.validation is ValidationStatus.REJECTED:
        raise ValueError("rejected URL has no security policy target")
    host = identity.canonical_hostname
    if identity.host_is_ip and ":" in host:
        host = f"[{host}]"
    return f"{identity.scheme}://{host}:{identity.effective_port}"


def extract_domain_identity(identity: URLIdentity) -> DomainIdentity | None:
    """Domain extraction from a URL; IP-literal URLs yield None."""
    return identity.domain_identity


# ---------------------------------------------------------------------------
# Certificate identities
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CertificateIdentity:
    """Certificate observation with explicit provenance; no inferred values."""

    original: str = ""
    subject_common_name: str | None = None
    issuer_common_name: str | None = None
    serial_number: str | None = None
    san_entries: tuple[str, ...] = ()
    wildcard_san: bool = False
    fingerprint_sha256: str | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    observed_at: datetime | None = None
    observation_source: CertificateObservationSource = CertificateObservationSource.UNKNOWN
    ct_record_id: str | None = None
    tls_handshake_observed: bool = False
    policy_version: str = POLICY_VERSION
    entity_type: EntityType = field(default=EntityType.CERTIFICATE, init=False)

    def __post_init__(self) -> None:
        if self.fingerprint_sha256 is not None:
            if not _FINGERPRINT_RE.fullmatch(self.fingerprint_sha256):
                raise ValueError("fingerprint_sha256 must be 64 hex characters or None")
            object.__setattr__(self, "fingerprint_sha256", self.fingerprint_sha256.lower())
        wildcard_entries = tuple(s for s in self.san_entries if s.startswith("*."))
        if bool(wildcard_entries) != self.wildcard_san:
            raise ValueError("wildcard_san must explicitly match wildcard SAN entries")
        if self.valid_from is not None and self.valid_until is not None:
            if self.valid_from > self.valid_until:
                raise ValueError("valid_from must not be after valid_until")
        if self.observation_source is CertificateObservationSource.CT_LOG and not self.ct_record_id:
            raise ValueError("CT_LOG observations require an explicit ct_record_id")
        if (
            self.observation_source is CertificateObservationSource.LIVE_TLS_HANDSHAKE
            and not self.tls_handshake_observed
        ):
            raise ValueError("LIVE_TLS_HANDSHAKE requires tls_handshake_observed=True")
        if (
            self.observation_source is CertificateObservationSource.CT_LOG
            and self.tls_handshake_observed
        ):
            raise ValueError("CT_LOG observation is not a live TLS handshake")

    @property
    def wildcard_san_entries(self) -> tuple[str, ...]:
        return tuple(s for s in self.san_entries if s.startswith("*."))

    @property
    def validity_interval(self) -> tuple[datetime | None, datetime | None]:
        return self.valid_from, self.valid_until

    @property
    def identity_key(self) -> tuple:
        return (
            self.entity_type, self.fingerprint_sha256, self.subject_common_name,
            self.san_entries, self.observation_source, self.ct_record_id,
            self.policy_version,
        )


def utc_time(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp for explicit observation/validity data."""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must carry an explicit UTC offset")
    return parsed.astimezone(timezone.utc)


__all__ = [
    "POLICY_VERSION", "IDNA_POLICY", "EntityType", "ValidationStatus",
    "RejectionCode", "RejectionReason", "PslMatch", "IpClassification",
    "CertificateObservationSource", "DomainIdentity", "URLIdentity",
    "IPIdentity", "ServiceRecordIdentity", "CertificateIdentity",
    "parse_domain_identity", "registrable_domain_identity",
    "parse_service_record_identity", "parse_ip_identity", "parse_url_identity",
    "security_policy_target", "extract_domain_identity", "confusable_skeleton",
    "scripts_in", "script_of_char", "has_mixed_script", "utc_time",
]
