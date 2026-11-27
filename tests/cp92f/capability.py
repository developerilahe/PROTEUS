"""Source-capability classification used by the CP9.2F decision.

A unknown-domain discovery; B candidate enrichment; C brand monitoring;
D reputation intelligence; E infrastructure intelligence.
Capabilities come from publisher documentation, not marketing claims.
"""
from __future__ import annotations

APPROVED = "APPROVED FOR CURRENT EVALUATION"
CONDITIONAL = "CONDITIONAL — OWNER ACTION REQUIRED"
RESTRICTED = "RESTRICTED"
UNKNOWN = "UNKNOWN"

CAPABILITIES = {
    "sslmate_ct_search": {
        "product": "SSLMate Certificate Search API v1",
        "methods": "GET /v1/issuances?domain=...; expand=dns_names; after=ID polling",
        "categories": ("B", "C"),
        "unknown_domain_discovery": "NO — requires the exact registered domain; "
                                    "cannot search arbitrary brand misspellings",
        "required_input": "registered domain or subordinate name",
        "coverage": "publicly trusted CT logs, unexpired certificates only",
        "freshness": "near real-time ingestion; historical not_before retained",
        "access": "unauthenticated limited evaluation queries; account for continued use",
        "limits": "free: 100 single-hostname / 10 full-domain per hour, 75/min, 5/s, 15s",
        "license": "evaluation queries explicitly permitted; production requires account/ToS",
        "pricing": "USD 0 free tier; USD 50/month medium; USD 500/month large; "
                   "firehose USD 1,000/month (published)",
        "evidence_date": "2026-11-27",
        "url": "https://sslmate.com/help/reference/ct_search_api_v1",
        "status": APPROVED,
        "tested": "one bounded evaluation query returned 6 observations",
    },
    "sslmate_firehose": {
        "product": "SSLMate Issuance Firehose / provisioned indexes",
        "methods": "GET /v1/issuances/firehose; provisioned indexes per domain",
        "categories": ("A", "C"),
        "unknown_domain_discovery": "DOCUMENTED, NOT TESTED — continuous stream "
                                    "could be locally filtered for brand strings",
        "required_input": "none for firehose; domain for provisioned index",
        "coverage": "all certificate issuances observed by SSLMate",
        "freshness": "continuous after empty-page Retry-After",
        "access": "paid subscription; account required",
        "limits": "firehose Retry-After currently 5 minutes; lagging_client errors",
        "license": "not evaluated; no account created",
        "pricing": "USD 1,000/month firehose; USD 100+/month per provisioned index",
        "evidence_date": "2026-11-27",
        "url": "https://sslmate.com/help/reference/ct_search_api_v1",
        "status": CONDITIONAL,
        "tested": "NO",
    },
    "icann_czds": {
        "product": "ICANN Centralized Zone Data Service gTLD zone files",
        "methods": "account + per-TLD agreement; one zone download per 24h",
        "categories": ("A", "E"),
        "unknown_domain_discovery": "TECHNICALLY PLAUSIBLE — full registered-name "
                                    "enumeration per participating gTLD; not tested",
        "required_input": "approved account and per-TLD access",
        "coverage": "participating gTLDs only; contractual obligation excludes ccTLDs",
        "freshness": "daily snapshots; no historical data",
        "access": "account, application and registry agreement required",
        "limits": "one download per 24h per TLD; full T&C login-gated",
        "license": "no cost stated, but agreement and use restrictions apply",
        "pricing": "no published fee; operational storage/processing cost",
        "evidence_date": "2026-11-27",
        "url": "https://czds.icann.org/",
        "status": CONDITIONAL,
        "tested": "NO — synthetic zone fixture only",
    },
    "crtsh": {
        "product": "crt.sh wildcard CT search",
        "methods": "GET /?q=%25brand%25&output=json; existing bounded allowlisted fetcher",
        "categories": ("A", "C", "E"),
        "unknown_domain_discovery": "DOCUMENTED — wildcard keyword search can "
                                    "return brand-containing names; not tested here",
        "required_input": "brand keyword",
        "coverage": "public CT logs; logged certificates only",
        "freshness": "near real time",
        "access": "public web endpoint; no account",
        "limits": "60 requests/minute/IP throttle",
        "license": "UNKNOWN — no published terms/license page",
        "pricing": "USD 0 published, but licensing unclear",
        "evidence_date": "2026-11-27",
        "url": "https://crt.sh/",
        "status": CONDITIONAL,
        "tested": "NO live query in CP9.2F",
    },
    "securitytrails": {
        "product": "SecurityTrails / Recorded Future API",
        "methods": "DSL POST /v1/search/list with keyword='brand' (hostname "
                   "substring); /v1/domain/{host}/associated; reverse WHOIS",
        "categories": ("A", "C", "E"),
        "unknown_domain_discovery": "DOCUMENTED — can enumerate associated domains "
                                    "from a seed; requires subscription for product use",
        "required_input": "seed domain/IP/organization",
        "coverage": "commercial DNS/WHOIS dataset; breadth unpublished",
        "freshness": "current + historical DNS",
        "access": "API key; free tier internal non-commercial only",
        "limits": "monthly quotas; HTTP 429 on exhaustion; numeric rate UNKNOWN",
        "license": "free tier internal non-commercial; redistribution and ML/AI use restricted",
        "pricing": "published Professional USD 500/month; Business USD 1,500/month",
        "evidence_date": "2026-11-27",
        "url": "https://docs.securitytrails.com/docs/overview",
        "status": CONDITIONAL,
        "tested": "NO",
    },
    "dnsdb": {
        "product": "Farsight DNSDB (DomainTools) wildcard/Flex search",
        "methods": "wildcard/regex RRset lookup; inverse rdata lookups",
        "categories": ("A", "E"),
        "unknown_domain_discovery": "DOCUMENTED — wildcard/regex can enumerate "
                                    "observed names; requires trial or subscription",
        "required_input": "pattern or IP/name pivot",
        "coverage": "passive DNS sensor observations since 2010",
        "freshness": "historical with first/last seen",
        "access": "sales-issued key",
        "limits": "trial 12/hour via Maltego; subscription quotas; 10,000-result cap",
        "license": "ToS prohibit product integration and ML/AI use absent agreement",
        "pricing": "UNKNOWN — negotiation required",
        "evidence_date": "2026-11-27",
        "url": "https://docs.domaintools.com/api/dnsdb/userguide",
        "status": RESTRICTED,
        "tested": "NO",
    },
    "whoisxml_nrd": {
        "product": "WhoisXMLAPI Newly Registered Domains / Brand Alert",
        "methods": "Brand Alert POST /api/v2 with includeSearchTerms and "
                   "withTypos; Newly Registered Domains daily feed",
        "categories": ("A", "C", "E"),
        "unknown_domain_discovery": "DOCUMENTED — brand alert and NRD feeds can "
                                    "return new registrations; MSA required",
        "required_input": "brand terms or feed subscription",
        "coverage": "multi-TLD registration data; breadth unpublished",
        "freshness": "new registrations, near real-time feed options",
        "access": "account and MSA",
        "limits": "50 req/s, 20 concurrent, 5 bulk concurrent",
        "license": "commercial product use requires MSA; no AI training without consent",
        "pricing": "UNKNOWN — no public product quote used",
        "evidence_date": "2026-11-27",
        "url": "https://main.whoisxmlapi.com/terms-of-service",
        "status": CONDITIONAL,
        "tested": "NO",
    },
    "research_datasets": {
        "product": "Zenodo 8041387 / PhreshPhish",
        "methods": "offline labeled snapshots",
        "categories": ("D",),
        "unknown_domain_discovery": "NO — offline evaluation only",
        "required_input": "none for live discovery",
        "coverage": "historical samples",
        "freshness": "2022-2025",
        "access": "open, CC BY 4.0",
        "limits": "not live sources; prior cohorts already inspected",
        "license": "CC BY 4.0 with attribution",
        "pricing": "USD 0",
        "evidence_date": "2026-11-27",
        "url": "https://zenodo.org/records/8041387",
        "status": APPROVED,
        "tested": "used in CP9.2A-CP9.2E evaluation",
    },
}


def category_report() -> dict:
    return {
        name: {
            "categories": value["categories"],
            "unknown_domain_discovery": value["unknown_domain_discovery"],
            "access": value["access"],
            "license": value["license"],
            "pricing": value["pricing"],
            "status": value["status"],
            "tested": value["tested"],
            "url": value["url"],
        }
        for name, value in CAPABILITIES.items()
    }


RECOMMENDATION = {
    "mvp_option": "Option 2 — permutations plus SSLMate CT enrichment for known candidates",
    "reason": "SSLMate CT Search is the only source with explicit current "
              "evaluation approval; it enriches known candidates and cannot "
              "enumerate unknown misspellings. It adds evidence quality without "
              "new licensing or infrastructure.",
    "unknown_domain_discovery_poc": "crt.sh %brand% wildcard search is the only "
                                    "no-account discovery path but has UNKNOWN "
                                    "licence/rate-limit terms; PoC only.",
    "paid_future_candidates": [
        "SSLMate Firehose (USD 1,000/month, documented continuous CT stream)",
        "SecurityTrails DSL keyword (USD 500/month, commercial-use pricing row)",
    ],
    "blocked_candidates": [
        "WhoisXMLAPI Brand Alert — MSA required and AI/ML training prohibited",
        "Farsight DNSDB — price and redistribution terms unpublished",
        "CIRCL Passive DNS — partner-only access",
    ],
    "owner_actions_required": [
        "approve any account creation or purchase",
        "verify licence and commercial-use rights for crt.sh or SecurityTrails",
        "approve per-TLD CZDS agreements and retention policy",
        "approve ownership/allowlist policy before any investigation eligibility",
    ],
    "evidence_date": "2026-11-27",
}
