"""Provider and operation qualification for PEEP-02-HCD.

Facts below were checked against provider documentation on 2026-12-02.
A credential's presence is *not* assumed from the owner's statement: each key
is resolved at run time and its absence is reported, never fabricated.
Operations with unknown billing exposure or unresolved commercial rights are
not executable even when a key exists.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass
from typing import Any, Mapping

try:
    from dotenv import load_dotenv

    load_dotenv(override=False)
except Exception:
    pass

POLICY_VERSION = "hcd-qualification-v1"
QUALIFIED_DISCOVERY = "QUALIFIED_DISCOVERY"
QUALIFIED_ENRICHMENT = "QUALIFIED_ENRICHMENT"
RESEARCH_ONLY = "RESEARCH_ONLY"
UNAVAILABLE = "UNAVAILABLE"
PERMISSION_UNRESOLVED = "PERMISSION_UNRESOLVED"
STATUSES = frozenset({
    QUALIFIED_DISCOVERY, QUALIFIED_ENRICHMENT, RESEARCH_ONLY,
    UNAVAILABLE, PERMISSION_UNRESOLVED,
})

ENV_KEYS = (
    "DNSNIFFER_API_KEY", "WHOISFREAKS_API_KEY", "WHOISJSON_API_KEY",
    "OTX_API_KEY", "PULSEDIVE_API_KEY", "ABUSECH_AUTH_KEY",
    "IPINFO_TOKEN", "ABUSEIPDB_API_KEY",
)

_CREDENTIAL_LINE = re.compile(r"^([A-Z][A-Z0-9_]*)\s*=\s*(.*)$")
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9._~*\-]{1,253}$")


@dataclass(frozen=True, slots=True)
class Operation:
    provider: str
    operation_id: str
    endpoint: str
    method: str
    auth: str
    status: str
    free_entitlement: str
    credit_cost: str
    rate_limit: str
    pagination: str
    response_schema: str
    storage_retention: str
    internal_research: str
    capstone_demo: str
    commercial: str
    customer_display: str
    documentation: str
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "policy_version": POLICY_VERSION}


def _op(**kwargs: Any) -> Operation:
    return Operation(**kwargs)


OPERATIONS: tuple[Operation, ...] = (
    _op(
        provider="DNSniffer", operation_id="dnsniffer.keyword_search",
        endpoint="https://dnsniffer.com/api/v1/domains?q=<keyword>&cursor=<cursor>",
        method="GET", auth="none (public read-only API)", status=QUALIFIED_DISCOVERY,
        free_entitlement="public index; no account and no key required; no published rate limit",
        credit_cost="0", rate_limit="no published anonymous limit; bounded locally",
        pagination="cursor via meta.next_cursor; meta.has_more; 100 rows/page",
        response_schema="data[{name,tld,cert_issuer,cert_valid_from,cert_expires_at,cert_last_seen,in_zone_file_at,dns_last_ok_at}], meta{count,has_more,next_cursor,total}",
        storage_retention="provider index is public; retain derived aggregates, raw responses outside Git under 30-day policy",
        internal_research="permitted (public read-only data)",
        capstone_demo="permitted as read-only cached observation; label replay vs live",
        commercial="public data; no resale of raw index implied",
        customer_display="display only attributed observations; no threat verdict",
        documentation="https://dnsniffer.com/api and https://dnsniffer.com/search",
    ),
    _op(
        provider="DNSniffer", operation_id="dnsniffer.subdomain_search",
        endpoint="https://dnsniffer.com/api/v1/subdomains/search?domain=<domain>&tld=<tld>&max_depth=<depth>",
        method="GET", auth="DNSNIFFER_API_KEY (Bearer)", status=UNAVAILABLE,
        free_entitlement="free API key from dashboard", credit_cost="0 published",
        rate_limit="not published", pagination="page/limit (client caps 10 pages)",
        response_schema="data[{fqdn,domain,common_name,cert_issuer,first_seen,last_seen}]",
        storage_retention="30-day local research retention",
        internal_research="permitted if key supplied", capstone_demo="permitted with injected key",
        commercial="not established; PERMISSION_UNRESOLVED for commercial use",
        customer_display="no raw evidence in customer UI without review",
        documentation="https://dnsniffer.com/subdomains",
        reason="DNSNIFFER_API_KEY absent in every inspected scope; no authenticated request attempted",
    ),
    _op(
        provider="DNSniffer", operation_id="dnsniffer.realtime_stream",
        endpoint="wss://dnsniffer.com/ws", method="GET", auth="none",
        status=UNAVAILABLE, free_entitlement="public", credit_cost="0",
        rate_limit="200 messages/sec per client", pagination="n/a",
        response_schema="frame{type,name,tld,created_at}",
        storage_retention="n/a", internal_research="permitted",
        capstone_demo="not used", commercial="not established",
        customer_display="not used",
        documentation="https://dnsniffer.com/api",
        reason="continuous external collection is prohibited in this checkpoint",
    ),
    _op(
        provider="WhoisFreaks", operation_id="whoisfreaks.reverse_whois_keyword",
        endpoint="https://api.whoisfreaks.com/v2.0/whois/reverse?apiKey=...&searchType=keyword&keyword=<term>&mode=mini&page=<n>",
        method="GET", auth="WHOISFREAKS_API_KEY (apiKey parameter)", status=UNAVAILABLE,
        free_entitlement="500 one-time signup credits, never expire, no card",
        credit_cost="UNKNOWN for reverse WHOIS; must be verified from account before execution",
        rate_limit="1 request/minute for reverse WHOIS on free keys",
        pagination="page; default 50 records/page, mini 100 records/page",
        response_schema="parsed JSON with domain_name, creation_date, expiry_date, update_date, owner/company/email (redact personal fields)",
        storage_retention="retain only domain identity and permitted registration metadata; 30-day local retention",
        internal_research="permitted under free research entitlement",
        capstone_demo="only if cost and remaining credits are verified; half of balance reserved",
        commercial="provider states free credits usable in commercial projects; terms to be rechecked before customer use",
        customer_display="registrant personal data must never be displayed or committed",
        documentation="https://whoisfreaks.com/products/reverse-whois-api/curl and /products/whois-api/free-whois-api",
        reason="WHOISFREAKS_API_KEY absent; cost and remaining credits unverifiable",
    ),
    _op(
        provider="WhoisFreaks", operation_id="whoisfreaks.domain_whois",
        endpoint="https://api.whoisfreaks.com/v2.0/whois/live?apiKey=...&domainName=<domain>",
        method="GET", auth="WHOISFREAKS_API_KEY (apiKey parameter)", status=UNAVAILABLE,
        free_entitlement="same 500 signup credits", credit_cost="UNKNOWN (published third-party table says 2 for RDAP; verify in account)",
        rate_limit="10 requests/minute for live lookups on free keys",
        pagination="n/a", response_schema="domain_name, domain_registered, registrar, dates, status, nameservers",
        storage_retention="30-day local research retention",
        internal_research="permitted", capstone_demo="permitted if credits verified",
        commercial="provider states commercial use allowed on free credits",
        customer_display="no registrant personal data",
        documentation="https://whoisfreaks.com/products/whois-api",
        reason="WHOISFREAKS_API_KEY absent; credit cost not verified from account",
    ),
    _op(
        provider="WhoisJSON", operation_id="whoisjson.whois",
        endpoint="https://whoisjson.com/api/v1/whois?domain=<domain>",
        method="GET", auth="WHOISJSON_API_KEY (Authorization: TOKEN=...)", status=UNAVAILABLE,
        free_entitlement="1,000 requests/month across all endpoints; 7 endpoints included",
        credit_cost="1 monthly allowance unit", rate_limit="20 requests/minute",
        pagination="n/a", response_schema="normalized WHOIS/RDAP JSON: registrar, dates, status, nameservers",
        storage_retention="3-hour provider cache; local 30-day research retention",
        internal_research="permitted", capstone_demo="permitted with injected key",
        commercial="free plan permits product use; paid plans from EUR 8/month",
        customer_display="no registrant personal data",
        documentation="https://whoisjson.com/pricing and https://whoisjson.com/faq",
        reason="WHOISJSON_API_KEY absent; no authenticated request attempted",
    ),
    _op(
        provider="WhoisJSON", operation_id="whoisjson.subdomains",
        endpoint="https://whoisjson.com/api/v1/subdomains?domain=<domain>",
        method="GET", auth="WHOISJSON_API_KEY", status=UNAVAILABLE,
        free_entitlement="included in 1,000/month", credit_cost="1 allowance unit",
        rate_limit="20 requests/minute", pagination="n/a",
        response_schema="active subdomains resolved by parallel DNS brute force",
        storage_retention="1-hour provider cache", internal_research="not executed",
        capstone_demo="not executed", commercial="not evaluated",
        customer_display="not evaluated",
        documentation="https://whoisjson.com/subdomain-api",
        reason="provider-triggered active DNS scanning is prohibited in this checkpoint",
    ),
    _op(
        provider="OTX", operation_id="otx.indicator_lookup",
        endpoint="https://otx.alienvault.com/api/v1/indicators/domain/<domain>/general",
        method="GET", auth="OTX_API_KEY (X-OTX-API-KEY)", status=UNAVAILABLE,
        free_entitlement="free account; indicator lookups also work anonymously at lower limits",
        credit_cost="0", rate_limit="10,000 requests/hour with free key (not formally published)",
        pagination="pulse listing uses limit/page (max 1000 indicators)",
        response_schema="pulse_info.pulses[], sections list; passive_dns separate section",
        storage_retention="provider-reported associations only; 30-day local retention",
        internal_research="permitted", capstone_demo="permitted with injected key",
        commercial="community terms to be reviewed before customer use",
        customer_display="label provider-reported association, not a PROTEUS verdict",
        documentation="https://otx.alienvault.com/api",
        reason="OTX_API_KEY absent; no request attempted in this checkpoint",
    ),
    _op(
        provider="OTX", operation_id="otx.pulse_indicators",
        endpoint="https://otx.alienvault.com/api/v1/pulses/subscribed and /pulses/<id>/indicators",
        method="GET", auth="OTX_API_KEY", status=UNAVAILABLE,
        free_entitlement="free account", credit_cost="0", rate_limit="as above",
        pagination="limit/page", response_schema="pulse results, indicator type/value/timestamp",
        storage_retention="provenance must retain pulse id and timestamp",
        internal_research="permitted", capstone_demo="permitted with injected key",
        commercial="community terms apply", customer_display="attribution required",
        documentation="https://otx.alienvault.com/api",
        reason="OTX_API_KEY absent",
    ),
    _op(
        provider="Pulsedive", operation_id="pulsedive.explore",
        endpoint="https://pulsedive.com/api/explore.php?q=<query>",
        method="GET", auth="PULSEDIVE_API_KEY", status=UNAVAILABLE,
        free_entitlement="50 API requests/day and 500/month; explore results capped at 50 rows",
        credit_cost="1 daily allowance unit", rate_limit="plan based; X-Requests-Remaining-* headers",
        pagination="limited to 50 rows on free tier", response_schema="indicator objects with risk and linked threats",
        storage_retention="30-day local research retention",
        internal_research="permitted", capstone_demo="permitted within free limits",
        commercial="Pro/Commercial plans required for commercial environments",
        customer_display="not evaluated",
        documentation="https://docs.pulsedive.com/api/limits and /api/quickstart",
        reason="PULSEDIVE_API_KEY absent",
    ),
    _op(
        provider="Pulsedive", operation_id="pulsedive.indicator_lookup",
        endpoint="https://pulsedive.com/api/indicator.php?indicator=<value>",
        method="GET", auth="PULSEDIVE_API_KEY", status=UNAVAILABLE,
        free_entitlement="same 50/day and 500/month pool", credit_cost="1 allowance unit",
        rate_limit="plan based", pagination="n/a",
        response_schema="risk, properties, links, threats, historical observations",
        storage_retention="30-day local research retention", internal_research="permitted",
        capstone_demo="permitted within free limits", commercial="Pro required",
        customer_display="not evaluated", documentation="https://docs.pulsedive.com/api",
        reason="PULSEDIVE_API_KEY absent",
    ),
    _op(
        provider="abuse.ch", operation_id="abusech.urlhaus_query",
        endpoint="https://urlhaus-api.abuse.ch/v1/url/", method="POST",
        auth="ABUSECH_AUTH_KEY (Auth-Key header)", status=UNAVAILABLE,
        free_entitlement="community API free under fair use; non-commercial purposes",
        credit_cost="0", rate_limit="fair use; bulk dumps no more often than every 5 minutes",
        pagination="recent queries paginated", response_schema="malware-distribution URLs with threat and status",
        storage_retention="30-day local research retention",
        internal_research="permitted (not-for-profit research)",
        capstone_demo="RESEARCH_ONLY until commercial-use question is resolved",
        commercial="commercial/for-profit use may require paid enhanced API",
        customer_display="must not be shown as confirmed phishing; preserve malware-distribution category",
        documentation="https://urlhaus.abuse.ch/api/",
        reason="ABUSECH_AUTH_KEY absent; commercial-use permission unresolved",
    ),
    _op(
        provider="IPinfo", operation_id="ipinfo.ip_details",
        endpoint="https://ipinfo.io/<ip>/json?token=<token>", method="GET",
        auth="IPINFO_TOKEN (Bearer or token parameter)", status=UNAVAILABLE,
        free_entitlement="Lite: unlimited country-level requests; Full free: 50,000/month",
        credit_cost="0 within free tier", rate_limit="not published for Lite",
        pagination="n/a", response_schema="country, ASN name/domain, org; city only on Full free tier",
        storage_retention="30-day local research retention; attribution required for Lite",
        internal_research="permitted", capstone_demo="permitted with injected token and attribution",
        commercial="Lite commercial use permitted with attribution",
        customer_display="IP reputation must never become a domain-maliciousness verdict",
        documentation="https://ipinfo.io/pricing and https://community.ipinfo.io/t/ipinfo-lite-faq/6768",
        reason="IPINFO_TOKEN absent",
    ),
    _op(
        provider="AbuseIPDB", operation_id="abuseipdb.check",
        endpoint="https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90",
        method="GET", auth="ABUSEIPDB_API_KEY (Key header)", status=UNAVAILABLE,
        free_entitlement="1,000 checks and reports per day on free Individual plan",
        credit_cost="1 daily allowance unit", rate_limit="1,000/day; HTTP 429 beyond",
        pagination="n/a", response_schema="abuse confidence score, reports, usage",
        storage_retention="30-day local research retention",
        internal_research="permitted", capstone_demo="permitted with injected key",
        commercial="free plan terms permit non-commercial use; review before customer use",
        customer_display="independent IP abuse evidence only, not a domain verdict",
        documentation="https://www.abuseipdb.com/api.html",
        reason="ABUSEIPDB_API_KEY absent",
    ),
    _op(
        provider="WhoisDS", operation_id="whoisfreaks.nrd_snapshot_offline",
        endpoint="local retained domain-names.txt (2026-11-28 snapshot)", method="READ",
        auth="none (domain-only free NRD product)", status=QUALIFIED_DISCOVERY,
        free_entitlement="free domain-only NRD file; reuse permitted with attribution",
        credit_cost="0", rate_limit="n/a", pagination="streamed lines",
        response_schema="one domain per line; list creation date is the observation date",
        storage_retention="7-day local raw retention; no registrant data",
        internal_research="permitted", capstone_demo="replay only; label as retained observation",
        commercial="domain-only commercial reuse stated in earlier registry",
        customer_display="aggregates only; no raw domain dumps",
        documentation="earlier WhoisDS NRD registry entry and retained snapshot manifest",
    ),
    _op(
        provider="WhoisDS", operation_id="whoisfreaks.nrd_new_download",
        endpoint="provider NRD file download", method="GET", auth="none",
        status=RESEARCH_ONLY, free_entitlement="free domain-only file", credit_cost="0",
        rate_limit="n/a", pagination="daily archive", response_schema="domain-only text list",
        storage_retention="7-day raw retention", internal_research="permitted after rights recheck",
        capstone_demo="not required", commercial="rights must be re-verified",
        customer_display="not applicable", documentation="provider NRD product page",
        reason="no new snapshot acquired; retained 2026-11-28 snapshot used within 7-day window",
    ),
)


def credential_presence(environ: Mapping[str, str] | None = None) -> dict[str, bool]:
    """Report only whether keys exist. Values are never returned or logged."""
    source = os.environ if environ is None else environ
    return {name: bool(str(source.get(name, "")).strip()) for name in ENV_KEYS}


def redact(text: Any, keys: Mapping[str, str] | None = None) -> str:
    """Remove known credential values and common token shapes from text."""
    value = str(text)
    secrets = [v for v in (keys or {}).values() if v]
    for secret in secrets:
        value = value.replace(secret, "[REDACTED]")
    value = re.sub(r"(?i)(bearer|token|apikey|api_key|auth-key|key)\s*[:=]\s*\S+",
                   r"\1=[REDACTED]", value)
    value = re.sub(r"(?i)\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
                   "[REDACTED]", value)
    return value


def qualification_digest() -> str:
    payload = [op.as_dict() for op in OPERATIONS]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def operation_catalog() -> list[dict[str, Any]]:
    return [op.as_dict() for op in OPERATIONS]
