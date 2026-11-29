"""Deterministic offline enrichment + OSINT discovery matrix."""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from typing import Mapping

from .lures import lures_in
from .models import Finding
from .resolver import COUNTRY_INFO
from core.analysis.confidence import _is_stale
from core.enrichment.infrastructure import infrastructure_facts_view


def _h(value: str, mod: int) -> int:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest(), 16) % mod


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat()


# DIE-03 provenance vocabulary. Synthetic/fixture-derived values are display
# artifacts: they are never collected observations, never eligible for live
# risk/confidence, and never evidence for an AI explanation or an export.
SYNTHETIC_PROVENANCE = "synthetic / not collected"
FIXTURE_PROVENANCE = "offline fixture / not collected"
OBSERVED_PROVENANCE = "collected observation"
EXTERNAL_LOOKUP_PROVENANCE = "external lookup suggestion / not collected"
NOT_COLLECTED = "NOT COLLECTED"
VISUAL_UNAVAILABLE = "UNAVAILABLE"
LEXICAL_SIMILARITY_BASIS = (
    "domain-name lexical similarity (string/permutation heuristic; not page "
    "similarity, not visual evidence, not a threat probability)"
)


def _display_only_basis(field: str) -> dict:
    """Explicit per-field provenance for a synthetic display value."""
    return {
        "field": field,
        "collection_status": NOT_COLLECTED,
        "provenance": SYNTHETIC_PROVENANCE,
        "eligible_for_evidence": False,
    }


def get_brand_dna(brand: str, finding: Finding, scan_pass: int) -> dict | None:
    """Return a display-only DNA envelope for a live candidate.

    DIE-08: no screenshot, logo, favicon, page text, login form or clone
    comparison is performed here. Legacy boolean fields are retained for old
    clients but are null (explicitly unavailable), and the only numeric
    similarity retained is the domain-name lexical score, labelled as such.
    """
    facts = finding.facts
    if not facts or not facts.is_live:
        return None
    lures = lures_in(finding.candidate.registrable)
    # Lure words come from the domain string. They are lexical hints, never
    # observed page copy, so they are not emitted as "matched phrases".
    lure_hints = [lure.title() for lure in lures[:2]]
    visual_fields = ("logo_match", "visual_match", "login_form")
    return {
        "similarity_pct": finding.similarity_pct,
        # Legacy fields preserved, but there is no collected visual observation.
        "logo_match": None,
        "login_form": None,
        "visual_match": None,
        "matched_phrases": [],
        "scan_pass": scan_pass,
        "basis": "deterministic lexical heuristic (display only; not observed)",
        "synthetic": True,
        "collection_status": NOT_COLLECTED,
        "eligible_for_evidence": False,
        "provenance": SYNTHETIC_PROVENANCE,
        "visual_evidence_status": VISUAL_UNAVAILABLE,
        "visual_evidence_reason": (
            "no screenshot, logo, favicon, page-layout or DOM comparison was performed"
        ),
        "lexical_similarity": {
            "value_pct": finding.similarity_pct,
            "basis": LEXICAL_SIMILARITY_BASIS,
            "collection_status": NOT_COLLECTED,
            "eligible_for_evidence": False,
        },
        "lexical_lure_hints": lure_hints,
        "field_basis": {
            "logo_match": _display_only_basis("logo_match"),
            "visual_match": _display_only_basis("visual_match"),
            "login_form": _display_only_basis("login_form"),
            "similarity_pct": {
                **_display_only_basis("similarity_pct"),
                "basis": LEXICAL_SIMILARITY_BASIS,
            },
            "visual_evidence_status": _display_only_basis("visual_evidence_status"),
            "lexical_similarity": _display_only_basis("lexical_similarity"),
            "lexical_lure_hints": _display_only_basis("lexical_lure_hints"),
        },
        "match_status": {field: NOT_COLLECTED for field in visual_fields},
    }


def get_drift_status(finding: Finding, scan_pass: int) -> tuple[bool, dict | None]:
    """Report drift only from genuine, comparable observations.

    Fixture-derived or hash-generated history is never presented as observed
    drift. A drift requires live/provenance-tagged facts, recorded past
    observations, and a current address that differs from the recorded one.
    """
    facts = finding.facts
    if not facts or not facts.is_live:
        return False, None
    if facts.source != "LIVE PUBLIC":
        return False, None
    if not facts.past_ips:
        return False, None
    previous_ip, previous_seen = facts.past_ips[0]
    current_ips = facts.a_records or facts.aaaa_records
    if not current_ips or previous_ip in current_ips:
        return False, None
    return True, {
        "before": f"A {previous_ip} (observed {previous_seen})",
        "after": f"A {', '.join(current_ips[:2])} (current observation)",
        "first_seen": str(previous_seen)[:10],
        "observed_at": _now().date().isoformat(),
        "basis": "observed DNS history",
        "synthetic": False,
        "collection_status": "OBSERVED",
        "provenance": OBSERVED_PROVENANCE,
    }


def get_historical_timeline(finding: Finding) -> list[dict]:
    """Return only genuine, timestamped observations.

    Fixture data and hash-derived dates are never presented as history. Events
    require a live source and an explicit observation/certificate timestamp.
    """
    facts = finding.facts
    if not facts or facts.source != "LIVE PUBLIC":
        return []

    observed_at = facts.observed_at
    events: list[dict] = []

    if observed_at:
        if facts.a_records:
            events.append({
                "time": observed_at,
                "kind": "dns",
                "event": f"A record observed at {', '.join(facts.a_records[:2])}",
                "source": "DNS lookup",
                "synthetic": False,
            })
        if facts.mx_records:
            events.append({
                "time": observed_at,
                "kind": "mail",
                "event": f"MX observed: {facts.mx_records[0]}",
                "source": "DNS lookup",
                "synthetic": False,
            })
        events.append({
            "time": observed_at,
            "kind": "scan",
            "event": "Last checked (provider observation time)",
            "source": "scan",
            "synthetic": False,
        })

    if facts.tls_observed_at:
        events.append({
            "time": facts.tls_observed_at,
            "kind": "tls",
            "event": (
                "TLS certificate observed"
                + (f" (valid {facts.tls_not_before} → {facts.tls_not_after})"
                   if facts.tls_not_before and facts.tls_not_after else "")
            ),
            "source": "certificate lookup",
            "synthetic": False,
            "observed_at": facts.tls_observed_at,
            "valid_from": facts.tls_not_before,
            "valid_to": facts.tls_not_after,
        })

    for event in events:
        # Historical evidence is always labelled with its temporal status; a
        # certificate validity window is metadata, not a collection time.
        event["temporal_status"] = "historical observation"
        event["collection_status"] = "OBSERVED"
        event["provenance"] = OBSERVED_PROVENANCE
    return sorted(events, key=lambda e: e["time"])


def _news_items(brand: str, finding: Finding) -> list[dict]:
    now = _now()
    domain = finding.candidate.registrable
    search = f"https://news.google.com/search?q={quote(brand + ' phishing')}"
    items = [
        {
            "source": "PROTEUS Advisory Modeling",
            "type": "modeled",
            "sentiment": "elevated",
            "kind": "offline",
            "title": f"Modeled credential-harvesting pattern consistent with {domain}",
            "summary": (
                f"Offline model groups {domain} with known impersonation classes. "
                f"Not a verified incident; monitor and corroborate."
            ),
            "date": _iso(now - timedelta(days=1 + _h(domain + "n1", 6))),
            "link": search,
            "link_kind": EXTERNAL_LOOKUP_PROVENANCE,
            "provenance": SYNTHETIC_PROVENANCE,
            "collection_status": NOT_COLLECTED,
            "synthetic": True,
        },
        {
            "source": "PROTEUS Brand Watch",
            "type": "advisory",
            "sentiment": "neutral",
            "kind": "offline",
            "title": f"{brand} lookalike registration cluster observed (fixture)",
            "summary": (
                "Deterministic offline fixture summarizes lookalike trends. "
                "Treat as monitoring prompt, not a confirmed campaign."
            ),
            "date": _iso(now - timedelta(days=4 + _h(domain + "n2", 9))),
            "link": search,
            "link_kind": EXTERNAL_LOOKUP_PROVENANCE,
            "provenance": SYNTHETIC_PROVENANCE,
            "collection_status": NOT_COLLECTED,
            "synthetic": True,
        },
    ]
    return items


def _osint_links(brand: str, finding: Finding) -> dict[str, list[dict]]:
    domain = finding.candidate.registrable
    q = quote(domain)
    ip = finding.facts.a_records[0] if finding.facts and finding.facts.a_records else None
    view = infrastructure_facts_view(finding.facts)
    asn = view["asn"]
    infra: list[dict] = []
    if ip:
        infra.append({"source": "Shodan", "url": f"https://www.shodan.io/host/{quote(ip)}",
                      "desc": "Observed services on hosting IP"})
        infra.append({"source": "ipinfo.io", "url": f"https://ipinfo.io/{quote(ip)}",
                      "desc": "External ASN/geo lookup (not collected by PROTEUS); "
                              "geo labels are not physical server locations"})
    if asn:
        infra.append({"source": "Hurricane Electric BGP", "url": f"https://bgp.he.net/{quote(asn)}",
                      "desc": "ASN routing and peers"})
    infra.append({"source": "Censys", "url": f"https://search.censys.io/search?resource=hosts&q={q}",
                  "desc": "Certificate and host observations"})

    return {
        "registration": [
            {"source": "RDAP", "url": f"https://rdap.org/domain/{q}", "desc": "Public registry registration record"},
            {"source": "ICANN Lookup", "url": f"https://lookup.icann.org/en/lookup?q={q}", "desc": "Registrar and registry"},
            {"source": "Whois.com", "url": f"https://www.whois.com/whois/{q}", "desc": "Public WHOIS"},
        ],
        "dns_history": [
            {"source": "DNSDumpster", "url": f"https://dnsdumpster.com/static/map/{q}.png", "desc": "DNS map visualization"},
            {"source": "SecurityTrails", "url": f"https://securitytrails.com/domain/{q}/dns", "desc": "Historical DNS records"},
            {"source": "ViewDNS", "url": f"https://viewdns.info/iphistory/?domain={q}", "desc": "IP history"},
            {"source": "Mnemonic PassiveDNS", "url": f"https://passivedns.mnemonic.no/search?query={q}", "desc": "Passive DNS"},
            {"source": "MXToolbox", "url": f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{q}", "desc": "MX and mail checks"},
        ],
        "reputation": [
            {"source": "VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{q}", "desc": "Multi-engine reputation"},
            {"source": "URLScan.io", "url": f"https://urlscan.io/domain/{q}", "desc": "Public scan history"},
            {"source": "URLhaus", "url": f"https://urlhaus.abuse.ch/browse.php?search={q}", "desc": "Malware URLs"},
            {"source": "PhishTank", "url": f"https://phishtank.org/search.php?q={q}", "desc": "Community phishing"},
            {"source": "OpenPhish", "url": "https://openphish.com/phishing_feeds.html", "desc": "Open phishing feed"},
            {"source": "AlienVault OTX", "url": f"https://otx.alienvault.com/indicator/domain/{q}", "desc": "Community pulses"},
            {"source": "Google Safe Browsing", "url": f"https://transparencyreport.google.com/safe-browsing/search?url={q}", "desc": "Safe Browsing transparency"},
        ],
        "infrastructure": infra + [
            {"source": "Robtex", "url": f"https://www.robtex.com/dns-lookup/{q}", "desc": "DNS/IP relationships"},
            {"source": "Netlas", "url": f"https://app.netlas.io/responses/?q=domain%3A%22{q}%22", "desc": "Host/certificate search"},
            {"source": "crt.sh", "url": f"https://crt.sh/?q={q}", "desc": "Certificate transparency"},
        ],
        "brand_protection": [
            {"source": "APWG", "url": "https://apwg.org/reportphishing/", "desc": "Report a suspected phishing URL"},
            {"source": "MISP Project", "url": "https://www.misp-project.org/", "desc": "Threat-sharing platform"},
            {"source": "Google News Search", "url": f"https://news.google.com/search?q={quote(brand + ' brand abuse')}", "desc": "Public news search"},
        ],
    }


def get_osint_intel(brand: str, finding: Finding, online: bool) -> dict:
    intel = [] if online else _news_items(brand, finding)
    return {
        "intel": intel,
        "links": _osint_links(brand, finding),
        "live_enrich_requested": bool(online),
        "source": finding.facts.source if finding.facts else "NO DATA",
        # No OSINT provider is queried by PROTEUS here. Every link is an
        # outbound lookup suggestion; modeled rows are explicitly synthetic.
        "provenance": SYNTHETIC_PROVENANCE if intel else EXTERNAL_LOOKUP_PROVENANCE,
        "collection_status": NOT_COLLECTED,
        "collected_sources": [],
        "links_are_external_lookups": True,
        "synthetic": bool(intel),
        "osint_query_status": "NOT_QUERIED",
    }


def build_osint_matrix(brand: str, finding: Finding) -> dict:
    """Return source-by-source coverage + PROTEUS conclusions."""
    facts = finding.facts
    view = infrastructure_facts_view(facts)
    domain = finding.candidate.registrable
    q = quote(domain)
    ip = facts.a_records[0] if facts and facts.a_records else None
    asn = view["provider_asn"] or view["asn"]

    registered = bool(facts and facts.registrar and facts.registrar != "N/A")
    resolves = bool(facts and facts.is_live)
    recent = bool(facts and facts.created_days_ago is not None and facts.created_days_ago < 90)
    https = bool(facts and facts.tls_issuer and facts.tls_issuer != "N/A")
    has_login = bool(finding.candidate.technique in (
        "combosquatting", "suffix_addition", "prefix_addition", "brand_service", "brand_typo_keyword",
    ))
    has_logo = bool(finding.score >= 60 and resolves)
    shared_infra = bool(asn and asn != "N/A" and facts.infra_role in (
        "Shared Hosting", "CDN", "VPS Provider", "Bulletproof/High-Risk Hosting",
    ))
    phishing_evidence = "None observed (offline fixture)"
    malware_evidence = "None observed (offline fixture)"
    redirects = "Not observed (offline fixture)"

    sections: list[dict] = [
        {
            "category": "Registration & Ownership",
            "relevance": "Medium",
            "sources": [
                {"name": "ICANN Lookup", "tag": "OFFLINE FIXTURE",
                 "link": f"https://lookup.icann.org/en/lookup?q={q}",
                 "conclusion": "Registered" if registered else "No registration observed"},
                {"name": "RDAP.org", "tag": "OFFLINE FIXTURE",
                 "link": f"https://rdap.org/domain/{q}",
                 "conclusion": f"Registrar: {facts.registrar if facts else 'N/A'}; age: "
                                f"{facts.created_days_ago if facts and facts.created_days_ago is not None else 'N/A'}d"},
                {"name": "Whois.com", "tag": "OFFLINE FIXTURE",
                 "link": f"https://www.whois.com/whois/{q}",
                 "conclusion": "Contact hint (verify independently; not a confirmed abuse desk): " + (facts.abuse_contact if facts and facts.abuse_contact else "N/A")},
            ],
        },
        {
            "category": "DNS & Historical Infrastructure",
            "relevance": "High",
            "sources": [
                {"name": "DNSDumpster", "tag": "OFFLINE FIXTURE",
                 "link": f"https://dnsdumpster.com/static/map/{q}.png",
                 "conclusion": "Resolves" if resolves else "Unresolved"},
                {"name": "SecurityTrails", "tag": "OFFLINE FIXTURE",
                 "link": f"https://securitytrails.com/domain/{q}/dns",
                 "conclusion": f"Past IPs observed: {len(facts.past_ips) if facts else 0}"},
                {"name": "ViewDNS", "tag": "OFFLINE FIXTURE",
                 "link": f"https://viewdns.info/iphistory/?domain={q}",
                 "conclusion": "Historical IP shifts: " + ("yes" if facts and facts.past_ips else "none")},
                {"name": "Mnemonic PassiveDNS", "tag": "OFFLINE FIXTURE",
                 "link": f"https://passivedns.mnemonic.no/search?query={q}",
                 "conclusion": "Passive DNS: " + ("observed" if resolves else "not observed")},
                {"name": "MXToolbox", "tag": "OFFLINE FIXTURE",
                 "link": f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{q}",
                 "conclusion": "MX: " + (facts.mx_records[0] if facts and facts.mx_records else "none")},
            ],
        },
        {
            "category": "Malicious Reputation & Web Analysis",
            "relevance": "Very high" if finding.score >= 60 else "High",
            "sources": [
                {"name": "VirusTotal", "tag": "OFFLINE FIXTURE",
                 "link": f"https://www.virustotal.com/gui/domain/{q}",
                 "conclusion": phishing_evidence},
                {"name": "URLScan.io", "tag": "OFFLINE FIXTURE",
                 "link": f"https://urlscan.io/domain/{q}",
                 "conclusion": (
                     "Login form / logo: NOT COLLECTED (no page capture was "
                     "examined; fixture/technique hints are not observations)"
                 )},
                {"name": "URLhaus", "tag": "OFFLINE FIXTURE",
                 "link": f"https://urlhaus.abuse.ch/browse.php?search={q}",
                 "conclusion": malware_evidence},
                {"name": "PhishTank", "tag": "OFFLINE FIXTURE",
                 "link": f"https://phishtank.org/search.php?q={q}",
                 "conclusion": "Campaign relationships: none observed"},
                {"name": "OpenPhish", "tag": "OFFLINE FIXTURE",
                 "link": "https://openphish.com/phishing_feeds.html",
                 "conclusion": "Redirects: " + redirects},
                {"name": "AlienVault OTX", "tag": "OFFLINE FIXTURE",
                 "link": f"https://otx.alienvault.com/indicator/domain/{q}",
                 "conclusion": "Community pulses: none in fixture"},
            ],
        },
        {
            "category": "Hosting, IP & Certificate",
            "relevance": "High",
            "sources": [
                {"name": "Shodan", "tag": "OFFLINE FIXTURE",
                 "link": f"https://www.shodan.io/host/{quote(ip)}" if ip else "#",
                 "conclusion": f"IP: {ip or 'N/A'}"},
                {"name": "Censys", "tag": "OFFLINE FIXTURE",
                 "link": f"https://search.censys.io/search?resource=hosts&q={q}",
                 "conclusion": (
                     f"ASN (provider): {view['provider_asn'] or asn or 'N/A'}; "
                     f"ASN org (provider): {view['provider_asn_org'] or 'N/A'}; "
                     f"registration name (unverified, not ASN org): "
                     f"{view['network_registration_name'] or 'N/A'}"
                     + (f"; {view['attribution']}" if view["attribution"] else "")
                 )},
                {"name": "Netlas", "tag": "OFFLINE FIXTURE",
                 "link": f"https://app.netlas.io/responses/?q=domain%3A%22{q}%22",
                 "conclusion": f"Infra role: {facts.infra_role if facts else 'N/A'}"},
                {"name": "Robtex", "tag": "OFFLINE FIXTURE",
                 "link": f"https://www.robtex.com/dns-lookup/{q}",
                 "conclusion": "Shared hosting/CDN caveat: " + (
                     "yes — co-location/shared ASN is not common ownership, site ownership or a campaign"
                     if shared_infra else "not indicated")},
                {"name": "crt.sh", "tag": "OFFLINE FIXTURE",
                 "link": f"https://crt.sh/?q={q}",
                 "conclusion": "HTTPS cert: " + (facts.tls_issuer if https else "none observed")},
            ],
        },
    ]

    # None of these named services was queried. A row is an outbound link plus
    # a fixture-derived hint, never a collected OSINT result or evidence.
    for section in sections:
        for source in section["sources"]:
            source["tag"] = "EXTERNAL LOOKUP (NOT COLLECTED)"
            source["collection_status"] = NOT_COLLECTED
            source["link_kind"] = "external_lookup"
            source["eligible_for_evidence"] = False
            source["conclusion"] = (
                f"NOT COLLECTED — {source['conclusion']} (fixture-derived hint)"
            )

    conclusions = {
        "registered": "Registered" if registered else "Unregistered / no record",
        "resolves": "Resolves" if resolves else "Unresolved",
        "recently_registered": "Yes (< 90d)" if recent else "No / unknown",
        "https_observed": "Yes — " + (facts.tls_issuer if https else "") if https else "No",
        "phishing_evidence": phishing_evidence,
        "malware_evidence": malware_evidence,
        "brand_impersonation": (
            f"Lexical lookalike — domain-name similarity {finding.similarity_pct}%, "
            f"technique {finding.candidate.technique.replace('_', ' ').title()} "
            "(not visual evidence, not a threat probability)"
        ),
        "login_form_observed": (
            "NOT COLLECTED (fixture model only)" if has_login else NOT_COLLECTED
        ),
        "similar_logo_observed": (
            "NOT COLLECTED (fixture model only)" if has_logo else NOT_COLLECTED
        ),
        "shared_infrastructure": (
            f"Likely — {facts.infra_role} (shared-hosting/CDN caveat applies)"
            if shared_infra else "Not indicated"
        ),
        "suspicious_redirects": redirects,
    }

    return {
        "sections": sections,
        "conclusions": conclusions,
        "conclusion_provenance": {
            "basis": "lexical/fixture heuristics; no OSINT source was queried",
            "collection_status": NOT_COLLECTED,
            "provenance": FIXTURE_PROVENANCE,
        },
        "collection_status": NOT_COLLECTED,
        "collected_sources": [],
        "links_are_external_lookups": True,
        "synthetic": True,
        "provenance": FIXTURE_PROVENANCE,
    }


def build_geo_data(
    findings: list,
    primary_tier_by_domain: Mapping[str, str] | None = None,
) -> list[dict]:
    """Aggregate geography. Legacy `threats` is preserved; modern evidence-aware
    fields are additive so old scans and legacy clients remain compatible."""
    agg: dict[str, dict] = {}
    tier_order = {"CRITICAL": 0, "HIGH": 1, "WATCH": 2, "LOW": 3, "UNDETERMINED": 4}
    for f in findings:
        facts = f.facts
        if not facts or not facts.country or facts.country not in COUNTRY_INFO:
            continue
        view = infrastructure_facts_view(facts)
        code = facts.country
        name, lat, lon = COUNTRY_INFO[code]
        g = agg.setdefault(code, {
            "code": code, "name": name,
            "coords": [(lon + 180.0) / 360.0, (90.0 - lat) / 180.0],
            "count": 0, "threats": 0, "asns": set(), "domains": [],
            "evidence_tier_counts": {}, "assessment_versions": set(),
            "modern_tiers": [], "sources": set(),
            "registration_countries": set(), "provider_countries": set(),
            "provider_continents": set(), "attributions": set(),
        })
        g["registration_countries"].add(view["network_registration_country"] or "N/A")
        g["provider_countries"].add(view["provider_country"] or view["provider_country_code"] or "N/A")
        g["provider_continents"].add(view["provider_continent"] or "N/A")
        if view["attribution"]:
            g["attributions"].add(view["attribution"])
        g["count"] += 1
        g["sources"].add(facts.source or "UNKNOWN")
        if f.tier in ("CRITICAL", "HIGH"):
            g["threats"] += 1

        # CP9.1F: modern geography uses the same primary classification as the
        # findings list. Legacy fields above are never silently redefined.
        primary_tier = (
            (primary_tier_by_domain or {}).get(f.candidate.domain)
            or getattr(f, "primary_threat_tier", None)
        )
        assessment = getattr(f, "threat_assessment", None)
        if primary_tier and assessment is not None:
            g["evidence_tier_counts"][primary_tier] = (
                g["evidence_tier_counts"].get(primary_tier, 0) + 1
            )
            version = getattr(assessment, "assessment_version", "legacy")
            g["assessment_versions"].add(version)
            if primary_tier != "UNDETERMINED":
                g["modern_tiers"].append(primary_tier)
        if facts.asn:
            g["asns"].add(view["provider_asn"] or facts.asn)
        g["domains"].append(f.candidate.domain)

    return sorted(
        [
            {
                "code": g["code"], "name": g["name"], "coords": g["coords"],
                "count": g["count"], "threats": g["threats"],
                "asns": sorted(g["asns"])[:6],
                "domains": sorted(g["domains"])[:12],
                "evidence_tier_counts": dict(sorted(g["evidence_tier_counts"].items())),
                "evidence_aware_highest_severity": (
                    min(g["modern_tiers"], key=lambda tier: tier_order.get(tier, 4))
                    if g["modern_tiers"] else None
                ),
                "assessment_versions": sorted(g["assessment_versions"]),
                # The country code is fixture-derived when it comes from
                # OFFLINE FIXTURE facts; it is not a collected geolocation.
                "country_provenance": (
                    FIXTURE_PROVENANCE if g["sources"] == {"OFFLINE FIXTURE"}
                    else "provider label / observation time unknown"
                    if g["provider_countries"] != {"N/A"} else
                    "IP registration country / not observed geolocation"
                    if g["sources"] == {"LIVE PUBLIC"}
                    else "mixed fixture/live sources"
                ),
                "synthetic_country": g["sources"] == {"OFFLINE FIXTURE"},
                # Registration country is a registry label, not a physical
                # hosting location; provider country is a provider label.
                "registration_country": sorted(g["registration_countries"])[:6],
                "provider_country": sorted(g["provider_countries"])[:6],
                "provider_continent": sorted(g["provider_continents"])[:6],
                "physical_server_location": None,
                "location_basis": "registration/provider label only; no physical server location claim",
                "asn_org_is_site_owner": False,
                "attribution": sorted(g["attributions"])[:4] or None,
                "threat_tier_basis": (
                    "evidence_aware"
                    if g["assessment_versions"] == {"cp91d-1"}
                    else "legacy"
                    if g["assessment_versions"] == {"legacy"}
                    else "mixed"
                    if g["assessment_versions"] else "none"
                ),
            }
            for g in agg.values()
        ],
        key=lambda x: (-x["count"], x["code"]),
    )


_CDN_ORG_MARKERS = (
    "cloudflare", "akamai", "fastly", "cloudfront", "amazon", "google",
    "microsoft", "azure", "incapsula", "imperva", "stackpath", "edgecast",
)
_SHARED_ROLE_MARKERS = ("cdn", "cloud", "shared", "parked", "proxy")
_PUBLIC_NS_MARKERS = (
    "cloudflare.com", "domaincontrol.com", "registrar-servers.com",
    "awsdns", "azure-dns", "googledomains", "nsone", "dnsimple",
    "namecheaphosting", "hostgator", "bluehost",
)


def _weak_hosting(role: str | None, org: str | None) -> bool:
    role_l = (role or "").lower()
    org_l = (org or "").lower()
    return any(m in role_l for m in _SHARED_ROLE_MARKERS) or any(
        m in org_l for m in _CDN_ORG_MARKERS
    )


def _record_view(item) -> dict:
    """Normalize a core Finding or a FindingSchema-like mapping for clustering."""
    if isinstance(item, dict):
        cand = item.get("candidate") or {}
        facts = item.get("facts") or {}
        view = infrastructure_facts_view(facts)
        return {
            "domain": cand.get("domain") or item.get("domain") or "",
            "tier": item.get("tier") or "LOW",
            "score": item.get("score") or 0,
            "a": list(facts.get("a_records") or ()),
            "aaaa": list(facts.get("aaaa_records") or ()),
            "ns": [str(n).lower() for n in (facts.get("ns_records") or ())],
            "tls": facts.get("tls_fingerprint"),
            "asn": view["provider_asn"] or view["asn"],
            "org": view["provider_asn_org"] or view["asn_org"],
            "org_basis": view["asn_basis"],
            "country": view["provider_country"] or view["country"],
            "country_basis": view["country_basis"],
            "role": facts.get("infra_role"),
            "source": facts.get("source"),
            "dns_status": facts.get("dns_status"),
            "observed_at": facts.get("observed_at"),
            "tls_observed_at": facts.get("tls_observed_at"),
        }
    view = infrastructure_facts_view(item.facts)
    facts = item.facts
    return {
        "domain": item.candidate.domain,
        "tier": item.tier,
        "score": item.score,
        "a": list(facts.a_records) if facts else [],
        "aaaa": list(facts.aaaa_records) if facts else [],
        "ns": [str(n).lower() for n in (facts.ns_records if facts else ())],
        "tls": facts.tls_fingerprint if facts else None,
        "asn": view["provider_asn"] or view["asn"],
        "org": view["provider_asn_org"] or view["asn_org"],
        "org_basis": view["asn_basis"],
        "country": view["provider_country"] or view["country"],
        "country_basis": view["country_basis"],
        "role": facts.infra_role if facts else None,
        "source": facts.source if facts else None,
        "dns_status": facts.dns_status if facts else None,
        "observed_at": facts.observed_at if facts else None,
        "tls_observed_at": facts.tls_observed_at if facts else None,
    }


def _freshness_class(observed_at) -> str:
    """Classify a live timestamp as current, stale, or unknown_freshness.

    Missing, malformed, or timezone-naive timestamps are unknown freshness —
    not stale and not current. Valid timestamps use the existing 7-day
    confidence threshold.
    """
    if not observed_at:
        return "unknown_freshness"
    try:
        observed = datetime.fromisoformat(str(observed_at).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return "unknown_freshness"
    if observed.tzinfo is None:
        return "unknown_freshness"
    now = datetime.now(timezone.utc)
    if observed > now + timedelta(minutes=5):
        # A collection timestamp materially in the future is not trustworthy.
        return "unknown_freshness"
    return "stale" if _is_stale(str(observed_at), 7) else "current"


def _evidence_class(record: dict, kind: str) -> str:
    """Classify one observation as current, stale, unknown, fixture, or unavailable.

    Freshness reuses the existing confidence policy (7 days) rather than
    introducing a second threshold. Missing timestamps are explicitly unknown
    freshness and cannot contribute to current relationship strength.
    """
    source = record.get("source")
    if source == "OFFLINE FIXTURE":
        return "fixture"
    if source != "LIVE PUBLIC":
        return "unavailable"
    if kind == "tls":
        return _freshness_class(record.get("tls_observed_at"))
    if record.get("dns_status") != "resolved":
        return "unavailable"
    return _freshness_class(record.get("observed_at"))


def _pair_provenance(a: dict, b: dict, kind: str) -> str | None:
    """Return current/fixture only when both ends share the same provenance."""
    left = _evidence_class(a, kind)
    right = _evidence_class(b, kind)
    if left == right and left in ("current", "fixture"):
        return left
    return None


def _pair_edges(a: dict, b: dict) -> list[dict]:
    """Return shareable, eligible relationship evidence between two domains.

    A pair only contributes indicators whose observations are current on both
    sides, or fixture-class on both sides for deterministic demonstrations.
    Stale, unavailable, and mixed live/fixture observations are not used for
    current relationship strength; the underlying facts remain on the finding.
    """
    edges: list[dict] = []
    dns_provenance = _pair_provenance(a, b, "dns")
    tls_provenance = _pair_provenance(a, b, "tls")
    weak_a = _weak_hosting(a["role"], a["org"])
    weak_b = _weak_hosting(b["role"], b["org"])
    shared_ips = sorted(set((*a["a"], *a["aaaa"])) & set((*b["a"], *b["aaaa"])))
    if shared_ips and dns_provenance:
        weight = 5 if (weak_a or weak_b) else 20
        edges.append({
            "indicator": "ip", "value": shared_ips[0], "weight": weight,
            "strength": "weak_shared_hosting" if weight == 5 else "shared_address",
            "provenance": dns_provenance,
        })
    shared_ns = sorted(set(a["ns"]) & set(b["ns"]))
    if shared_ns and dns_provenance:
        public = any(m in shared_ns[0] for m in _PUBLIC_NS_MARKERS)
        edges.append({
            "indicator": "nameserver", "value": shared_ns[0],
            "weight": 8 if public else 15,
            "strength": "public_dns_provider" if public else "shared_authoritative_ns",
            "provenance": dns_provenance,
        })
    if a["tls"] and a["tls"] == b["tls"] and tls_provenance:
        edges.append({
            "indicator": "tls_certificate", "value": a["tls"],
            "weight": 25, "strength": "shared_certificate",
            "provenance": tls_provenance,
        })
    if a["asn"] and a["asn"] == b["asn"] and dns_provenance:
        edges.append({
            "indicator": "asn", "value": a["asn"], "weight": 3,
            "strength": "shared_provider",
            "provenance": dns_provenance,
            "basis": "shared network label is an association, not common ownership or a campaign",
        })
    return edges


def _cluster_evidence(pair_edges: list[tuple[tuple[str, str], list[dict]]]) -> list[dict]:
    """Deterministic representative evidence per indicator type.

    The strongest weight wins; ties preserve every equally valid value and
    strength, with the canonical value chosen lexicographically. Nothing is
    selected merely because it was encountered first.
    """
    candidates: dict[str, list[dict]] = {}
    for _pair, edge_list in pair_edges:
        for edge in edge_list:
            candidates.setdefault(edge["indicator"], []).append(edge)

    evidence: list[dict] = []
    for indicator, edges in candidates.items():
        max_weight = max(edge["weight"] for edge in edges)
        top = [edge for edge in edges if edge["weight"] == max_weight]
        values = sorted({str(edge["value"]) for edge in top})
        strengths = sorted({str(edge["strength"]) for edge in top})
        provenances = sorted({str(edge.get("provenance", "")) for edge in top})
        canonical = min(top, key=lambda edge: (
            str(edge["value"]), str(edge["strength"])))
        evidence.append({
            "indicator": indicator,
            "value": canonical["value"],
            "values": values,
            "weight": max_weight,
            "strength": canonical["strength"],
            "strengths": strengths,
            "provenance": (
                provenances[0] if len(provenances) == 1 else "mixed"),
        })
    return sorted(evidence, key=lambda edge: (
        -edge["weight"], edge["indicator"], str(edge["value"])))


def _pair_metrics(edge_list: list[dict]) -> tuple[int, int, str, int]:
    """Return (total weight, independent indicator count, level, confidence)."""
    total = sum(edge["weight"] for edge in edge_list)
    independent = len({edge["indicator"] for edge in edge_list})
    non_weak = any(edge["strength"] != "weak_shared_hosting" for edge in edge_list)
    if total >= 40 and independent >= 2 and non_weak:
        level = "strong"
    elif total >= 20:
        level = "moderate"
    else:
        level = "weak"
    confidence = min(90, int(total * 0.9) + (5 if independent >= 2 else 0))
    return total, independent, level, confidence


def _max_spanning_tree(
    names: set[str],
    pair_edges: list[tuple[tuple[str, str], list[dict]]],
    metrics: dict[tuple[str, str], tuple[int, int, str, int]],
) -> list[tuple[tuple[str, str], tuple[int, int, str, int]]]:
    """Kruskal maximum spanning tree over one connected component."""
    parent = {name: name for name in names}

    def find(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(left: str, right: str) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[root_left] = root_right

    ordered = sorted(
        pair_edges,
        key=lambda item: (
            -metrics[item[0]][0],
            -metrics[item[0]][1],
            item[0][0],
            item[0][1],
        ),
    )
    tree: list[tuple[tuple[str, str], tuple[int, int, str, int]]] = []
    for pair, _edges in ordered:
        if find(pair[0]) != find(pair[1]):
            union(pair[0], pair[1])
            tree.append((pair, metrics[pair]))
    return tree


def _core_subtree(
    tree: list[tuple[tuple[str, str], tuple[int, int, str, int]]],
    core_domains: set[str],
) -> list[tuple[tuple[str, str], tuple[int, int, str, int]]]:
    """Prune non-core leaves, leaving the minimal subtree that joins all cores."""
    adjacency: dict[str, list[tuple[int, str]]] = {}
    for index, (pair, _metrics) in enumerate(tree):
        adjacency.setdefault(pair[0], []).append((index, pair[1]))
        adjacency.setdefault(pair[1], []).append((index, pair[0]))
    degree = {node: len(edges) for node, edges in adjacency.items()}
    removed: set[int] = set()
    queue = [
        node for node, value in degree.items()
        if value == 1 and node not in core_domains
    ]
    while queue:
        node = queue.pop()
        if degree.get(node, 0) != 1 or node in core_domains:
            continue
        for index, other in adjacency[node]:
            if index in removed:
                continue
            removed.add(index)
            degree[other] -= 1
            if degree[other] == 1 and other not in core_domains:
                queue.append(other)
            break
        degree[node] = 0
    return [item for index, item in enumerate(tree) if index not in removed]


def build_campaign_clusters(findings: list) -> list[dict]:
    """Build evidence-weighted infrastructure relationships.

    A shared CDN/hosting address is treated as weak co-occurrence and cannot
    form a high-confidence campaign by itself. A connected component can contain
    more than one strong core when the cores are joined only by weaker
    relationships. In that case the cluster exposes the individual cores, the
    inter-core bridges, and a separate cross-core cohesion value; the whole
    component is never labelled as strongly controlled merely because each
    member belongs to some strong pair.

    "confirmed campaign membership" is never inferred automatically.
    """
    records = [_record_view(f) for f in findings]
    records = [r for r in records if r["domain"]]
    if len(records) < 2:
        return []

    # Pairwise metrics and the connected components used for clustering.
    edges_by_pair: dict[tuple[str, str], list[dict]] = {}
    pair_metrics: dict[tuple[str, str], tuple[int, int, str, int]] = {}
    min_edge_weight = 15
    for i, a in enumerate(records):
        for b in records[i + 1:]:
            edges = _pair_edges(a, b)
            if not edges:
                continue
            total, independent, pair_level, pair_confidence = _pair_metrics(edges)
            if total < min_edge_weight:
                continue
            key = tuple(sorted((a["domain"], b["domain"])))
            edges_by_pair[key] = edges
            pair_metrics[key] = (total, independent, pair_level, pair_confidence)

    parent = {r["domain"]: r["domain"] for r in records}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: str, y: str) -> None:
        root_x, root_y = find(x), find(y)
        if root_x != root_y:
            parent[root_x] = root_y

    for pair in edges_by_pair:
        union(pair[0], pair[1])

    components: dict[str, list[dict]] = {}
    for record in records:
        components.setdefault(find(record["domain"]), []).append(record)

    # Strong cores: connected components over strong pairwise relationships.
    # A strong pair is the same unit used for member classification: >=40 total,
    # at least two independent indicator types, and non-weak evidence.
    strong_parent = {r["domain"]: r["domain"] for r in records}

    def strong_find(x: str) -> str:
        while strong_parent[x] != x:
            strong_parent[x] = strong_parent[strong_parent[x]]
            x = strong_parent[x]
        return x

    def strong_union(x: str, y: str) -> None:
        root_x, root_y = strong_find(x), strong_find(y)
        if root_x != root_y:
            strong_parent[root_x] = root_y

    for pair, (_total, _independent, pair_level, _confidence) in pair_metrics.items():
        if pair_level == "strong":
            strong_union(pair[0], pair[1])

    strong_map: dict[str, list[str]] = {}
    for record in records:
        strong_map.setdefault(strong_find(record["domain"]), []).append(record["domain"])
    strong_groups = sorted(
        (sorted(group) for group in strong_map.values() if len(group) >= 2),
        key=lambda group: group,
    )
    core_of = {
        domain: index
        for index, group in enumerate(strong_groups)
        for domain in group
    }
    source_by_domain = {record["domain"]: record["source"] for record in records}

    clusters: list[dict] = []
    for members in components.values():
        if len(members) < 2:
            continue
        names = {m["domain"] for m in members}
        pair_edges = [
            (pair, edges) for pair, edges in edges_by_pair.items()
            if pair[0] in names and pair[1] in names
        ]
        if not pair_edges:
            continue

        # Deterministic representative evidence per indicator type. All tied
        # values are retained in ``values``; ordering uses stable tie-breakers.
        evidence = _cluster_evidence(pair_edges)
        edges = [
            {"from": pair[0], "to": pair[1], **edge}
            for pair, edge_list in sorted(pair_edges)
            for edge in edge_list
        ]

        def _common(key: str) -> str:
            values = {m[key] for m in members if m[key]}
            if len(values) == 1:
                return next(iter(values))
            return "Mixed" if values else "N/A"

        # Per-member membership: a domain's strength is its best pairwise link.
        # A weak domain that joins through one narrow relationship must not
        # inherit the strength of an unrelated strong pair elsewhere in the
        # component (REVIEW-4-013).
        pairs_by_domain: dict[str, list[tuple[tuple[str, str], list[dict]]]] = {}
        for pair, edge_list in pair_edges:
            pairs_by_domain.setdefault(pair[0], []).append((pair, edge_list))
            pairs_by_domain.setdefault(pair[1], []).append((pair, edge_list))

        def _membership(domain: str) -> dict:
            best = None
            for pair, edge_list in pairs_by_domain.get(domain, []):
                total, independent, member_level, member_confidence = _pair_metrics(edge_list)
                key = (-total, -independent, pair[0], pair[1])
                if best is None or key < best[0]:
                    best = (key, pair, edge_list, total, independent,
                            member_level, member_confidence)
            if best is None:
                return {
                    "membership_level": "unlinked",
                    "membership_class": "unlinked",
                    "membership_confidence": 0,
                    "membership_strength": 0,
                    "connected_to": [],
                    "membership_evidence": [],
                }
            _key, pair, edge_list, total, independent, member_level, member_confidence = best
            other = pair[1] if pair[0] == domain else pair[0]
            return {
                "membership_level": member_level,
                "membership_class": {
                    "strong": "core",
                    "moderate": "connected",
                    "weak": "peripheral",
                }[member_level],
                "membership_confidence": member_confidence,
                "membership_strength": total,
                "connected_to": [other],
                "membership_evidence": [
                    {"from": pair[0], "to": pair[1], **edge}
                    for edge in sorted(edge_list,
                                       key=lambda e: (-e["weight"], e["indicator"]))
                ],
            }

        memberships = {m["domain"]: _membership(m["domain"]) for m in members}
        confidence = min(v["membership_confidence"] for v in memberships.values())

        # Local strong cores inside this component.
        core_ids = sorted({core_of[d] for d in names if d in core_of})
        local_core = {global_id: local_id for local_id, global_id in enumerate(core_ids)}
        cores: list[dict] = []
        for global_id in core_ids:
            group = [domain for domain in strong_groups[global_id] if domain in names]
            core_confidence = min(
                memberships[domain]["membership_confidence"] for domain in group)
            sources = {source_by_domain.get(domain) for domain in group}
            if sources == {"LIVE PUBLIC"}:
                core_source = "live"
            elif sources == {"OFFLINE FIXTURE"}:
                core_source = "fixture"
            elif sources:
                core_source = "mixed"
            else:
                core_source = "unknown"
            cores.append({
                "id": local_core[global_id],
                "members": group,
                "confidence": core_confidence,
                "level": "strong",
                "source": core_source,
            })
        cores.sort(key=lambda core: core["id"])
        core_confidence = max((core["confidence"] for core in cores), default=None)

        bridges: list[dict] = []
        cohesion: dict | None = None
        if len(cores) >= 2:
            core_domains = {domain for domain in names if domain in core_of}
            tree = _max_spanning_tree(names, pair_edges, pair_metrics)
            core_tree = _core_subtree(tree, core_domains)
            inter_core_tree: list[
                tuple[tuple[str, str], tuple[int, int, str, int]]
            ] = []
            for pair, metrics in core_tree:
                total, independent, bridge_level, bridge_confidence = metrics
                left_core = core_of.get(pair[0])
                right_core = core_of.get(pair[1])
                if (left_core is not None and right_core is not None
                        and left_core == right_core):
                    # Intra-core strong edge: part of a core, not a bridge.
                    continue
                inter_core_tree.append((pair, metrics))
                bridges.append({
                    "from": pair[0],
                    "to": pair[1],
                    "from_core": (
                        local_core.get(left_core) if left_core is not None else None),
                    "to_core": (
                        local_core.get(right_core) if right_core is not None else None),
                    "edges": [
                        {"from": pair[0], "to": pair[1], **edge}
                        for edge in sorted(edges_by_pair[pair],
                                           key=lambda e: (-e["weight"], e["indicator"]))
                    ],
                    "strength": total,
                    "independent_indicators": independent,
                    "confidence": bridge_confidence,
                    "level": bridge_level,
                })
            bridges.sort(key=lambda bridge: (
                bridge["from_core"] if bridge["from_core"] is not None else -1,
                bridge["to_core"] if bridge["to_core"] is not None else -1,
                bridge["from"],
                bridge["to"],
            ))
            if inter_core_tree:
                _pair, (bottleneck_strength, _independent, bottleneck_level,
                        bottleneck_confidence) = min(
                    inter_core_tree,
                    key=lambda item: (item[1][0], item[1][3], item[0]),
                )
                cohesion = {
                    "confidence": bottleneck_confidence,
                    "level": bottleneck_level,
                    "method": "maximum-spanning-tree bottleneck across strong cores",
                    "core_count": len(cores),
                    "bridge_count": len(bridges),
                    "bottleneck_strength": bottleneck_strength,
                }
                # For a multi-core component the headline confidence is the
                # cross-core coherence, not a core's confidence and not the
                # weakest peripheral member. Member confidence stays per member.
                confidence = bottleneck_confidence
                if bottleneck_level == "weak":
                    level = "strong_cores_with_weak_links"
                elif bottleneck_level == "moderate":
                    level = "strong_cores_with_moderate_links"
                else:
                    # A strong path would have merged the cores above; keep a
                    # defensive label if that invariant ever changes.
                    level = "strong_evidence_of_common_control"
            else:
                level = "strong_cores_with_weak_links"
        elif len(cores) == 1:
            core_domains = set(cores[0]["members"])
            if all(domain in core_domains for domain in names):
                level = "strong_evidence_of_common_control"
            else:
                level = "strong_core_with_peripheral_members"
        else:
            levels = {value["membership_level"] for value in memberships.values()}
            if levels == {"moderate"}:
                level = "potential_operational_relationship"
            else:
                level = "infrastructure_cooccurrence"

        pivot = evidence[0]
        all_ips = sorted({
            str(ip) for m in members for ip in (*m["a"], *m["aaaa"])
        })
        if pivot["indicator"] == "ip" and pivot["value"]:
            headline_ip = str(pivot["value"])
        elif all_ips:
            # A TLS/NS pivot does not identify one IP; use the lexicographically
            # smallest observed IP and expose the full list in ``ips``.
            headline_ip = all_ips[0]
        else:
            headline_ip = "N/A"
        severity_rank = {"CRITICAL": 3, "HIGH": 2, "WATCH": 1, "LOW": 0}
        highest = max((m["tier"] for m in members), key=lambda t: severity_rank.get(t, 0))

        clusters.append({
            "ip": headline_ip,
            "ips": all_ips,
            "asn": _common("asn"),
            "org": _common("org"),
            "org_basis": _common("org_basis"),
            "country": _common("country"),
            "country_basis": _common("country_basis"),
            "role": _common("role"),
            "asn_org_is_site_owner": False,
            "country_is_physical_server_location": False,
            "members": [
                {
                    "domain": m["domain"], "tier": m["tier"], "score": m["score"],
                    **memberships[m["domain"]],
                }
                for m in sorted(members, key=lambda x: (-x["score"], x["domain"]))
            ],
            "threats": sum(1 for m in members if m["tier"] in ("CRITICAL", "HIGH")),
            "highest_severity": highest,
            "confidence": confidence,
            "core_confidence": core_confidence,
            "relationship_level": level,
            "pivot": {
                "indicator": pivot["indicator"],
                "value": pivot["value"],
                "values": pivot["values"],
                "strength": pivot["strength"],
                "strengths": pivot["strengths"],
                "provenance": pivot["provenance"],
            },
            "evidence": evidence,
            "edges": edges,
            "cores": cores,
            "bridges": bridges,
            "cohesion": cohesion,
            "data_source": (
                "fixture"
                if all(m["source"] == "OFFLINE FIXTURE" for m in members)
                else ("live" if all(m["source"] == "LIVE PUBLIC" for m in members)
                      else "mixed")
            ),
            "caveat": (
                "Evidence-weighted infrastructure relationship. Co-location on "
                "shared hosting/CDN does not prove common ownership; a confirmed "
                "campaign requires independent supporting evidence."
            ),
        })

    return sorted(clusters, key=lambda c: (-c["confidence"], c["ip"], c["members"][0]["domain"]))


def calculate_aggregate_impact(findings: list[Finding]) -> dict:
    total = len(findings)
    live = sum(1 for f in findings if f.facts and f.facts.is_live)
    critical = sum(1 for f in findings if f.tier == "CRITICAL")
    triage_hours = round(total * 0.35 + live * 1.5 + critical * 2.0, 1)
    low = 8_000 + live * 4_500 + critical * 6_000
    high = low * 3 + 25_000
    return {
        "harm_category": "Credential phishing & brand impersonation",
        "triage_hours": triage_hours,
        "exposure_low": f"${low:,}",
        "exposure_high": f"${high:,}",
        "defensive_cost": f"${(low // 3):,}",
        "note": (
            "Hypothetical modeled planning range derived from candidate volume, "
            "liveness and tier distribution. Not a verified or calibrated "
            "financial loss figure."
        ),
        "is_modeled_estimate": True,
        "synthetic": True,
        "collection_status": NOT_COLLECTED,
        "provenance": SYNTHETIC_PROVENANCE,
        "exposure_basis": "uncalibrated hypothetical estimate (not observed)",
    }
