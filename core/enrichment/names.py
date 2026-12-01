"""Normalization for hostnames sent to enrichment providers."""

import ipaddress
import re

from ..normalize import normalize, to_ascii


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_FIXED_PREFIXES = frozenset(("_dmarc", "_mta-sts", "_smtp-tlsrpt"))
_MAX_WIRE_NAME = 253


def ascii_hostname(name: str) -> str:
    normalized = normalize(name)
    if any(not label for label in normalized.split(".")):
        raise ValueError("Expected a domain name")
    hostname = to_ascii(normalized)
    labels = hostname.split(".")
    if len(hostname) > 253 or len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError("Expected a qualified hostname")
    return hostname


def wire_name(name: str) -> str:
    """Absolute, length-bounded DNS name for an already validated hostname."""
    hostname = ascii_hostname(name)
    absolute = f"{hostname}."
    if len(absolute) > _MAX_WIRE_NAME + 1:
        raise ValueError("DNS name is too long")
    return absolute


def policy_query_name(prefix: str, hostname: str) -> str:
    """Build a fixed, well-known underscore-prefixed policy query name.

    Only explicitly supplied prefixes are accepted. No DKIM selector or other
    subdomain is guessed: the caller names each policy label it intends to ask
    for, and the length and label grammar are checked before a query is made.
    """
    if prefix not in _FIXED_PREFIXES:
        raise ValueError("Expected a known policy prefix")
    host = ascii_hostname(hostname)
    absolute = f"{prefix}.{host}."
    if len(absolute) > _MAX_WIRE_NAME + 1:
        raise ValueError("DNS name is too long")
    return absolute


def dns_target_ok(name: str) -> bool:
    """Whether an answer target is a bounded absolute hostname safe to query.

    IP literals and names with non-host labels are rejected so a DNS answer
    cannot turn into an arbitrary follow-up lookup target.
    """
    if not isinstance(name, str):
        return False
    candidate = name.strip()
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate or len(candidate) > _MAX_WIRE_NAME:
        return False
    try:
        ipaddress.ip_address(candidate)
        return False
    except ValueError:
        pass
    labels = candidate.split(".")
    return len(labels) >= 2 and all(_LABEL.fullmatch(label) for label in labels)
