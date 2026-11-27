"""Provider approval gate record for CP9.2E.

Decisions are based only on publisher documentation retrieved 2026-11-27.
Only APPROVED sources may be queried by this spike.
"""
from __future__ import annotations

APPROVED = "APPROVED FOR CONTROLLED EVALUATION"
CONDITIONAL = "CONDITIONAL — OWNER APPROVAL REQUIRED"
RESTRICTED = "RESTRICTED"
UNKNOWN = "UNKNOWN"

SOURCES = {
    "sslmate-ct-search": {
        "publisher": "Opsmate, Inc.",
        "url": "https://sslmate.com/ct_search_api/",
        "docs": "https://sslmate.com/help/reference/ct_search_api_v1",
        "terms": "https://sslmate.com/policies/tos",
        "license_evidence": "API docs: 'You can make a limited number of "
                            "unauthenticated \"List Issuances for a Domain\" "
                            "queries per hour, for personal or evaluation "
                            "purposes.' Free tier 100 single-hostname / 10 "
                            "full-domain queries hourly, 75/min, 5/s, 15s timeout.",
        "authentication": "not required for controlled evaluation",
        "cost": "USD 0 for the intended unauthenticated evaluation queries; "
                "no account or subscription created",
        "query_scope": "List Issuances for a Domain only; fixed endpoint "
                       "api.certspotter.com; no firehose, no paid tier",
        "retention": "only normalized domain strings and issuance identifiers; "
                     "no certificate DER or raw response committed",
        "decision": APPROVED,
    },
    "icann-czds": {
        "publisher": "ICANN",
        "url": "https://czds.icann.org/",
        "license_evidence": "Account plus per-TLD agreement required; one "
                            "download per 24h; gTLD only; full T&C login-gated.",
        "decision": CONDITIONAL,
    },
    "crtsh": {
        "publisher": "Sectigo Limited",
        "url": "https://crt.sh/",
        "license_evidence": "No published license or terms page; maintainer "
                            "states 60 requests/minute/IP throttle.",
        "decision": CONDITIONAL,
    },
    "domaintools": {
        "publisher": "DomainTools LLC",
        "url": "https://www.domaintools.com/policies/terms-of-service",
        "license_evidence": "Terms prohibit product integration and ML use; "
                            "own-brand use only.",
        "decision": RESTRICTED,
    },
    "whoisxmlapi": {
        "publisher": "Whois API, Inc.",
        "url": "https://main.whoisxmlapi.com/terms-of-service",
        "license_evidence": "MSA required for commercial product use; no AI "
                            "training without written authorization.",
        "decision": CONDITIONAL,
    },
}


def approved(source_id: str) -> bool:
    entry = SOURCES.get(source_id)
    return bool(entry and entry["decision"] == APPROVED)
