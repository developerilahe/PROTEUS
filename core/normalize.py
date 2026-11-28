"""Domain normalization, IDNA/Punycode, script detection, and eTLD+1 extraction."""

from __future__ import annotations

import unicodedata
from pathlib import Path

import idna

from .identity import (
    POLICY_VERSION as IDENTITY_POLICY_VERSION,
    ValidationStatus,
    parse_domain_identity,
)


# Known multi-label public suffixes.
# This is a practical starter list, not a complete Public Suffix List.
MULTI_PART_SUFFIXES: frozenset[str] = frozenset({
    # Azerbaijan/Russia multi-part suffixes were intentionally removed from
    # the authoritative main contract (d668cf2). Domain discovery must not
    # reintroduce them; registrable_domain uses the last two labels for .az/.ru.

    # United Kingdom
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "me.uk", "net.uk", "ltd.uk", "plc.uk",

    # Australia
    "com.au", "net.au", "org.au", "edu.au", "gov.au",

    # New Zealand
    "co.nz", "net.nz", "org.nz",

    # Japan
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",

    # India
    "co.in", "net.in", "org.in",

    # Brazil
    "com.br", "net.br", "org.br",

    # South Africa
    "co.za", "org.za", "net.za",

    # Mexico
    "com.mx", "org.mx", "net.mx",

    # China
    "com.cn", "net.cn", "org.cn",

    # South Korea
    "co.kr", "or.kr",

    # Israel
    "co.il", "org.il",

    # Singapore, Hong Kong, Taiwan
    "com.sg", "com.hk", "com.tw",

    # Indonesia
    "co.id", "or.id",

    # Other countries
    "com.ar",
    "com.tr",
    "com.pl",
    "com.ua",
    "com.vn",
})


_SCRIPT_RANGES: tuple[tuple[int, int, str], ...] = (
    # Latin
    (0x0041, 0x005A, "latin"),
    (0x0061, 0x007A, "latin"),
    (0x00C0, 0x024F, "latin"),

    # Greek
    (0x0370, 0x03FF, "greek"),

    # Cyrillic
    (0x0400, 0x04FF, "cyrillic"),
    (0x0500, 0x052F, "cyrillic"),
)


def _script_of(ch: str) -> str | None:
    """Return the script of a character when it is in a known range."""
    cp = ord(ch)

    for lo, hi, script in _SCRIPT_RANGES:
        if lo <= cp <= hi:
            return script

    return None


def scripts_in(label: str) -> set[str]:
    """Return the scripts detected in a domain label."""
    out: set[str] = set()

    for ch in label:
        script = _script_of(ch)

        if script:
            out.add(script)

    return out


def has_mixed_script(label: str) -> bool:
    """Check whether a label contains characters from multiple scripts."""
    return len(scripts_in(label)) > 1


def normalize(domain: str) -> str:
    """Display-oriented normalization (legacy-compatible).

    The authoritative identity is :func:`canonical_identity`; this helper keeps
    its historical permissive behavior for existing callers and UI display.
    """
    if not domain:
        return domain

    domain = domain.strip().rstrip(".").lower()

    return unicodedata.normalize("NFC", domain)


def canonical_identity(domain: str) -> "object | None":
    """Return the authoritative typed identity when the input validates."""
    from .identity import DomainIdentity

    identity = parse_domain_identity(domain.strip())
    return identity if identity.validation is ValidationStatus.VALID else None


def to_ascii_label(label: str) -> str:
    """Convert one Unicode domain label to validated IDNA ASCII."""
    if not label:
        return label

    try:
        return idna.encode(
            label,
            uts46=True,
            std3_rules=True,
        ).decode("ascii").lower()

    except (idna.IDNAError, UnicodeError):
        return label.lower()


def is_valid_domain(domain: str) -> bool:
    """Validate the encoded DNS representation of a generated domain.

    Unlike ``to_ascii`` (which falls back to the lower-cased label on IDNA
    errors), this is strict: every label must be IDNA-encodable, non-empty,
    at most 63 encoded octets, must not start or end with a hyphen, and the
    complete encoded domain must fit within 253 octets. Invalid candidates
    are dropped, never silently truncated or rewritten.
    """
    normalized = normalize(domain)
    if not normalized or len(normalized) > 253:
        return False

    labels = normalized.split(".")
    if len(labels) < 2:
        return False

    encoded: list[str] = []
    for label in labels:
        if not label or label.startswith("-") or label.endswith("-"):
            return False
        try:
            ascii_label = idna.encode(
                label, uts46=True, std3_rules=True
            ).decode("ascii").lower()
        except (idna.IDNAError, UnicodeError, ValueError):
            return False
        if not ascii_label or len(ascii_label) > 63:
            return False
        encoded.append(ascii_label)

    if len(".".join(encoded)) > 253:
        return False
    if encoded[-1].isdigit():
        return False
    return True


def from_ascii_label(label: str) -> str:
    """Decode a Punycode/IDNA label into Unicode."""
    if not label:
        return label

    low = label.lower()

    try:
        return idna.decode(
            low.encode("ascii"),
            uts46=True,
        )

    except (idna.IDNAError, UnicodeError):
        return low


def to_ascii(domain: str) -> str:
    """Convert a domain to ASCII using the authoritative identity policy.

    Invalid inputs keep the legacy label-wise behavior for compatibility; they
    are never treated as validated identities by :func:`canonical_identity`.
    """
    identity = parse_domain_identity(domain.strip())
    if identity.validation in (ValidationStatus.VALID, ValidationStatus.UNKNOWN_SUFFIX):
        return identity.canonical_hostname

    domain = normalize(domain)

    if not domain:
        return domain

    return ".".join(
        to_ascii_label(label)
        for label in domain.split(".")
    )


def from_ascii(domain: str) -> str:
    """Decode IDNA labels in a domain into Unicode."""
    domain = normalize(domain)

    if not domain:
        return domain

    return ".".join(
        from_ascii_label(label)
        for label in domain.split(".")
    )


def registrable_domain(domain: str) -> str:
    """Extract the ICANN registrable domain using the pinned PSL snapshot."""
    identity = parse_domain_identity(domain.strip())
    if identity.validation in (ValidationStatus.VALID, ValidationStatus.UNKNOWN_SUFFIX):
        if identity.icann_registrable_domain:
            return identity.icann_registrable_domain

    domain = normalize(domain)

    if not domain:
        return domain

    # Legacy fallback for malformed inputs that cannot form an identity.
    ascii_domain = ".".join(
        to_ascii_label(label) for label in domain.split(".") if label
    )
    labels = [label for label in ascii_domain.split(".") if label]

    if len(labels) < 2:
        return ascii_domain

    last_two = ".".join(labels[-2:])

    if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])

    return ".".join(labels[-2:])


def brand_in_subdomain_only(brand_label: str, domain: str) -> bool:
    """Check whether the brand appears in a subdomain, not the registered name."""
    brand = brand_label.split(".")[0].lower()

    ascii_domain = to_ascii(domain)
    registrable = registrable_domain(ascii_domain)

    if brand in registrable.lower():
        return False

    domain_labels = ascii_domain.split(".")
    registrable_labels = set(registrable.split("."))

    subdomain_labels = [
        label
        for label in domain_labels
        if label and label not in registrable_labels
    ]

    return any(brand in label for label in subdomain_labels)


def load_psl(path: str | Path | None = None) -> frozenset[str]:
    """Load additional public suffixes from a local PSL-style file."""
    suffixes = set(MULTI_PART_SUFFIXES)

    if path:
        p = Path(path)

        if p.exists():
            with p.open(encoding="utf-8") as file:
                for line in file:
                    line = line.strip()

                    if not line or line.startswith("//"):
                        continue

                    if line.startswith("!"):
                        suffixes.add(line[1:].lower())

                    elif "*." not in line:
                        suffixes.add(line.lower())

    return frozenset(suffixes)
