"""Bounded experimental IPinfo Lite evaluation (DIE-05B-R).

Nothing in this package is imported by production code. The only credential
used is ``IPINFO_TOKEN``; no other environment or .env key is consumed. Raw
responses are written outside Git by the audit script; only sanitized
aggregates are committed.
"""
from __future__ import annotations

POLICY_VERSION = "ipinfo-experimental-v1"
PRODUCTION_EQUIVALENT = False
LICENSE_REF = "ipinfo-lite-cc-by-sa-4.0"
ATTRIBUTION_NOTE = (
    "IPinfo Lite data (c) IPinfo, licensed under CC BY-SA 4.0 "
    "(https://creativecommons.org/licenses/by-sa/4.0/); source: https://ipinfo.io/."
)
MAX_REQUESTS_PER_RUN = 30
COST_USD_PER_REQUEST = 0.0

__all__ = [
    "POLICY_VERSION", "PRODUCTION_EQUIVALENT", "LICENSE_REF",
    "ATTRIBUTION_NOTE", "MAX_REQUESTS_PER_RUN", "COST_USD_PER_REQUEST",
]
