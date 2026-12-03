"""Discovery source registry and research metadata."""
from __future__ import annotations

from dataclasses import dataclass

from .certspotter import CertSpotterSource
from .commoncrawl import CommonCrawlSource
from .crtsh import CrtShSource
from .hackertarget import HackerTargetSource
from .openphish import OpenPhishSource
from .subdomain_center import SubdomainCenterSource
from .urlscan import UrlscanSource


@dataclass(frozen=True)
class SourceSpec:
    name: str
    kind: str
    default_enabled: bool
    requires_domain: bool
    status: str
    terms_url: str
    rate_limit: str
    capability: str
    limitation: str


SOURCE_SPECS: tuple[SourceSpec, ...] = (
    SourceSpec(
        "crt.sh", "certificate_transparency", True, False, "working",
        "https://crt.sh/",
        "Maintainer-stated 60 requests/IP/minute, burst 5; no formal license page",
        "Brand-substring CT search can return brand-containing names from a bare token.",
        "Only names with a logged (non-expired) certificate; no completeness guarantee; same upstream as PROTEUS existing adapter.",
    ),
    SourceSpec(
        "subdomain.center", "brand_cluster", True, True, "working",
        "https://subdomain.center/",
        "Anonymous: 5 requests/minute/IP, up to 500 shuffled results/query",
        "octopus engine clusters domains sharing a registrable brand name.",
        "Anonymous result is a shuffled sample, not complete; no timestamps; no explicit data license published.",
    ),
    SourceSpec(
        "urlscan.io", "historical_web_scan", True, False, "working",
        "https://urlscan.io/docs/api/",
        "Unauthenticated search observed at 30 requests/minute/IP; recent-history limit applies",
        "Historical scan search by page URL token, with domain-age, TLS-age, ASN and IP metadata.",
        "Only pages submitted to urlscan.io; unauthenticated history is recent; registration age is provider-derived.",
    ),
    SourceSpec(
        "certspotter", "certificate_transparency", False, True, "working",
        "https://sslmate.com/ct_search_api/",
        "Anonymous evaluation: 10 full-domain queries/hour",
        "Second CT index for exact-domain/subdomain inventory and certificate freshness.",
        "Exact-domain query; certificate SANs can occasionally include unrelated domains, so the brand filter still applies.",
    ),
    SourceSpec(
        "hackertarget", "passive_dns", False, True, "working",
        "https://hackertarget.com/ip-tools",
        "Free tier: 50 API calls/day/IP, ~2 requests/second",
        "Exact-domain passive DNS for owned-infrastructure inventory.",
        "Cannot discover unrelated brand misspellings; measured zero-lookalike contribution.",
    ),
    SourceSpec(
        "commoncrawl", "historical_web_index", False, True, "unreliable",
        "https://commoncrawl.org/terms-of-use",
        "Public index; no published per-client quota",
        "Historical URL captures for an exact domain.",
        "Repeated HTTP 502/504 during development; not a lookalike discovery mechanism.",
    ),
    SourceSpec(
        "openphish", "phishing_feed", False, False, "research-only",
        "https://openphish.com/terms.html",
        "Community feed updated every 12 hours",
        "Current reported phishing URLs, filtered by brand.",
        "Non-commercial research only; feed used for discovery cannot be reused as independent validation.",
    ),
)

_BY_NAME = {spec.name: spec for spec in SOURCE_SPECS}
_CLASSES = {
    "crt.sh": CrtShSource,
    "subdomain.center": SubdomainCenterSource,
    "urlscan.io": UrlscanSource,
    "certspotter": CertSpotterSource,
    "hackertarget": HackerTargetSource,
    "commoncrawl": CommonCrawlSource,
    "openphish": OpenPhishSource,
}

DEFAULT_SOURCES: tuple[str, ...] = ("crt.sh", "subdomain.center", "urlscan.io")
PASSIVE_SOURCES: tuple[str, ...] = ("certspotter", "hackertarget", "commoncrawl")
RESEARCH_FEED_SOURCES: tuple[str, ...] = ("openphish",)
ALL_IMPLEMENTED: tuple[str, ...] = tuple(_BY_NAME)


# Sources investigated but deliberately not implemented as live adapters in this
# checkpoint, with the reason. These are reported rather than silently omitted.
INVESTIGATED_NOT_ENABLED: tuple[dict[str, str], ...] = (
    {
        "source": "Calidog CertStream",
        "kind": "public CT stream",
        "status": "documented, not enabled",
        "reason": "A continuous stream needs a long-running consumer and a WebSocket client; a short PoC window would not be reproducible. urlscan.io scan.source already exposes 'certstream-suspicious' provenance.",
        "terms": "https://certstream.calidog.io/",
    },
    {
        "source": "AlienVault OTX passive DNS",
        "kind": "public passive DNS",
        "status": "blocked in this environment",
        "reason": "Anonymous endpoint returned HTTP 429: 'Anonymous access to this endpoint is limited. Please authenticate.'",
        "terms": "https://otx.alienvault.com/api",
    },
    {
        "source": "Wayback Machine CDX",
        "kind": "historical website intelligence",
        "status": "blocked in this environment",
        "reason": "web.archive.org CDX requests timed out repeatedly from this host; Common Crawl is the tested historical alternative.",
        "terms": "https://archive.org/developers/",
    },
    {
        "source": "RapidDNS",
        "kind": "passive DNS / web scrape",
        "status": "not enabled",
        "reason": "HTML-only interface, no published API or data license; scraping terms unclear. Subdomain Center provides the same exact-domain capability with a documented JSON API.",
        "terms": "https://rapiddns.io/",
    },
    {
        "source": "Phishing Army",
        "kind": "aggregated phishing blocklist",
        "status": "not enabled",
        "reason": "The aggregator grants no rights over upstream data; every upstream feed would need separate review. OpenPhish alone is sufficient for a research-only discovery check.",
        "terms": "https://phishing.army/license/",
    },
    {
        "source": "ICANN CZDS zone files",
        "kind": "registration/zone data",
        "status": "documented, not enabled",
        "reason": "Requires account and per-TLD agreements, one download per 24 hours, and excludes ccTLDs. Not a zero-setup PoC mechanism.",
        "terms": "https://czds.icann.org/",
    },
    {
        "source": "SSLMate CT Firehose",
        "kind": "public/paid CT stream",
        "status": "documented, not enabled",
        "reason": "USD 1,000/month; not zero-cost. Exact-domain Cert Spotter is used instead.",
        "terms": "https://sslmate.com/ct_search_api/",
    },
)


def build_source(name: str):
    try:
        return _CLASSES[name]()
    except KeyError as exc:
        raise ValueError(f"unknown source: {name!r}") from exc


def source_spec(name: str) -> SourceSpec:
    try:
        return _BY_NAME[name]
    except KeyError as exc:
        raise ValueError(f"unknown source: {name!r}") from exc


def parse_source_names(value: str | None, *, include_research_feeds: bool = False) -> tuple[str, ...]:
    if not value or value.strip().lower() in ("default", "core"):
        names = list(DEFAULT_SOURCES)
    elif value.strip().lower() in ("all", "all-passive"):
        names = list(DEFAULT_SOURCES + PASSIVE_SOURCES)
    else:
        names = [item.strip() for item in value.split(",") if item.strip()]
    if include_research_feeds:
        names.extend(item for item in RESEARCH_FEED_SOURCES if item not in names)
    unknown = [item for item in names if item not in _BY_NAME]
    if unknown:
        raise ValueError(f"unknown source(s): {', '.join(unknown)}")
    return tuple(dict.fromkeys(names))


def metadata() -> dict:
    return {
        "implemented": [
            {
                "source_id": spec.name,
                "kind": spec.kind,
                "default_enabled": spec.default_enabled,
                "requires_domain": spec.requires_domain,
                "status": spec.status,
                "terms_url": spec.terms_url,
                "rate_limit": spec.rate_limit,
                "capability": spec.capability,
                "limitation": spec.limitation,
            }
            for spec in SOURCE_SPECS
        ],
        "investigated_not_enabled": list(INVESTIGATED_NOT_ENABLED),
    }
