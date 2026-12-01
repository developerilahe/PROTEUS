"""Conservative domain validation and verification-scope rules."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from core.normalize import (
    MULTI_PART_SUFFIXES,
    is_valid_domain,
    registrable_domain,
    to_ascii,
)

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63
RESERVED_NAMES = frozenset({
    "example.com", "example.net", "example.org", "test", "invalid", "localhost",
})
RESERVED_SUFFIXES = (".test", ".invalid", ".localhost", ".example")


@dataclass(frozen=True)
class DomainCheck:
    domain: str
    registrable: str
    scope: str                     # apex | subdomain
    rejected: bool
    reason: str | None


def check(domain: str, *, allow_reserved: bool = False) -> DomainCheck:
    """Validate a user-supplied domain without making network requests."""
    if not isinstance(domain, str):
        return DomainCheck("", "", "apex", True, "INVALID_TYPE")
    candidate = domain.strip().rstrip(".").lower()
    if not candidate:
        return DomainCheck("", "", "apex", True, "EMPTY")
    if "*" in candidate:
        return DomainCheck(candidate, "", "apex", True, "WILDCARD")
    try:
        ipaddress.ip_address(candidate)
        return DomainCheck(candidate, "", "apex", True, "IP_ADDRESS")
    except ValueError:
        pass
    if candidate in {"localhost", "localhost.localdomain"}:
        return DomainCheck(candidate, "", "apex", True, "LOCALHOST")
    if len(candidate) > MAX_DOMAIN_LENGTH:
        return DomainCheck(candidate, "", "apex", True, "TOO_LONG")
    if any(len(label) > MAX_LABEL_LENGTH for label in candidate.split(".")):
        return DomainCheck(candidate, "", "apex", True, "LABEL_TOO_LONG")
    if len(candidate.split(".")) < 2:
        return DomainCheck(candidate, "", "apex", True, "PUBLIC_SUFFIX_ONLY")
    if candidate in MULTI_PART_SUFFIXES:
        return DomainCheck(candidate, "", "apex", True, "PUBLIC_SUFFIX_ONLY")
    if not is_valid_domain(candidate):
        return DomainCheck(candidate, "", "apex", True, "INVALID_DOMAIN")
    ascii_name = to_ascii(candidate)
    if not is_valid_domain(ascii_name):
        return DomainCheck(candidate, "", "apex", True, "IDNA_INVALID")
    if not re.fullmatch(r"[a-z0-9.-]+", ascii_name):
        return DomainCheck(candidate, "", "apex", True, "UNSUPPORTED_CHARS")
    labels = ascii_name.split(".")
    if len(labels) < 2:
        return DomainCheck(ascii_name, "", "apex", True, "PUBLIC_SUFFIX_ONLY")
    registrable = registrable_domain(ascii_name)
    if not is_valid_domain(registrable) or registrable == ascii_name and len(labels) < 2:
        return DomainCheck(ascii_name, "", "apex", True, "PUBLIC_SUFFIX_ONLY")
    if not allow_reserved and (
        ascii_name in RESERVED_NAMES or ascii_name.endswith(RESERVED_SUFFIXES)
    ):
        return DomainCheck(ascii_name, registrable, "apex", True, "RESERVED_NAME")
    scope = "apex" if ascii_name == registrable else "subdomain"
    return DomainCheck(ascii_name, registrable, scope, False, None)


def covers(verified_domain: str, candidate_domain: str) -> bool:
    """Exact or descendant scope only; never parent-from-subdomain."""
    verified = to_ascii(verified_domain).lower()
    candidate = to_ascii(candidate_domain).lower()
    return candidate == verified or candidate.endswith("." + verified)
