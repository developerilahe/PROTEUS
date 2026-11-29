"""Normalization for hostnames sent to enrichment providers."""

import re

from ..normalize import normalize, to_ascii


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def ascii_hostname(name: str) -> str:
    normalized = normalize(name)
    if any(not label for label in normalized.split(".")):
        raise ValueError("Expected a domain name")
    hostname = to_ascii(normalized)
    labels = hostname.split(".")
    if len(hostname) > 253 or len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError("Expected a qualified hostname")
    return hostname
