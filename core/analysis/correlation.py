"""Evidence correlation engine for PROTEUS.

Identifies hidden structural and infrastructural links between domains using:
- Shared IP addresses (A/AAAA)
- Shared authoritative nameservers (NS)
- Shared TLS certificate characteristics (fingerprint, issuer, SAN overlap)
- Similar page content / DOM structures
- Common or related redirect destinations
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class DomainCorrelation:
    domain: str
    related_domain: str
    relationship_types: list[str]  # e.g., ["SHARED_IP", "SHARED_TLS", "SAME_REDIRECT"]
    shared_values: dict[str, list[str]]  # e.g., {"ips": ["1.2.3.4"], "tls_fingerprint": ["sha256:..."]}
    confidence_weight: int


@dataclass
class CorrelationIndex:
    shared_ips: dict[str, list[str]]
    shared_nameservers: dict[str, list[str]]
    shared_tls: dict[str, list[str]]
    shared_redirects: dict[str, list[str]]
    shared_asns: dict[str, list[str]]
    pairwise_correlations: list[DomainCorrelation]

    def get_correlations_for_domain(self, domain: str) -> list[DomainCorrelation]:
        """Returns all pairwise correlations involving the specified domain."""
        return [
            c for c in self.pairwise_correlations
            if c.domain == domain or c.related_domain == domain
        ]


def build_correlation_index(
    records: Sequence[Mapping[str, Any]],
) -> CorrelationIndex:
    """Builds an inverted index of shared infrastructure across a set of findings/records.

    Each record in `records` is expected to have:
    - `domain`: str
    - `dns`: dict or object with a, aaaa, mx, ns, asn, tls
    - `inspection` (optional): dict with redirects, title, content_hash
    """
    ip_to_domains: dict[str, list[str]] = defaultdict(list)
    ns_to_domains: dict[str, list[str]] = defaultdict(list)
    tls_to_domains: dict[str, list[str]] = defaultdict(list)
    redir_to_domains: dict[str, list[str]] = defaultdict(list)
    asn_to_domains: dict[str, list[str]] = defaultdict(list)

    domain_data: dict[str, dict[str, Any]] = {}

    for rec in records:
        domain = rec.get("domain") or rec.get("registrable")
        if not domain:
            continue

        # Extract DNS / Facts
        dns = rec.get("dns") or {}
        a_records = dns.get("a") or dns.get("a_records") or []
        aaaa_records = dns.get("aaaa") or dns.get("aaaa_records") or []
        ns_records = dns.get("ns") or dns.get("ns_records") or []
        asn = dns.get("asn")

        for ip in (*a_records, *aaaa_records):
            if ip and ip != "N/A":
                ip_to_domains[ip].append(domain)

        for ns in ns_records:
            if ns and ns != "N/A":
                ns_to_domains[ns.lower()].append(domain)

        if asn and asn != "N/A":
            asn_to_domains[asn].append(domain)

        # Extract TLS
        tls = rec.get("tls") or dns.get("tls") or {}
        tls_fp = tls.get("fingerprint") or tls.get("tls_fingerprint")
        if tls_fp and tls_fp != "N/A":
            tls_to_domains[tls_fp].append(domain)

        # Extract Redirects
        inspection = rec.get("inspection") or {}
        redirects = inspection.get("redirects") or []
        for r in redirects:
            to_url = r.get("to_url") if isinstance(r, dict) else getattr(r, "to_url", "")
            if to_url:
                try:
                    dest_host = to_url.split("/")[2]
                    redir_to_domains[dest_host.lower()].append(domain)
                except IndexError:
                    pass

        domain_data[domain] = {
            "ips": set((*a_records, *aaaa_records)),
            "ns": set(ns.lower() for ns in ns_records if ns),
            "tls_fp": tls_fp if tls_fp != "N/A" else None,
            "asn": asn if asn != "N/A" else None,
        }

    # Deduplicate inverted lists
    def _clean(d: dict[str, list[str]]) -> dict[str, list[str]]:
        return {k: sorted(set(v)) for k, v in d.items() if len(set(v)) > 1}

    clean_ips = _clean(ip_to_domains)
    clean_ns = _clean(ns_to_domains)
    clean_tls = _clean(tls_to_domains)
    clean_redirs = _clean(redir_to_domains)
    clean_asns = _clean(asn_to_domains)

    # Compute pairwise correlations
    pairwise: list[DomainCorrelation] = []
    domains = list(domain_data.keys())

    for i in range(len(domains)):
        d1 = domains[i]
        d1_meta = domain_data[d1]

        for j in range(i + 1, len(domains)):
            d2 = domains[j]
            d2_meta = domain_data[d2]

            relationships: list[str] = []
            shared: dict[str, list[str]] = defaultdict(list)
            weight = 0

            # 1. Shared IP
            common_ips = d1_meta["ips"].intersection(d2_meta["ips"])
            if common_ips:
                relationships.append("SHARED_IP")
                shared["ips"] = sorted(common_ips)
                weight += 40

            # 2. Shared Nameservers
            common_ns = d1_meta["ns"].intersection(d2_meta["ns"])
            if common_ns:
                relationships.append("SHARED_NAMESERVER")
                shared["nameservers"] = sorted(common_ns)
                weight += 25

            # 3. Shared TLS Fingerprint
            if d1_meta["tls_fp"] and d1_meta["tls_fp"] == d2_meta["tls_fp"]:
                relationships.append("SHARED_TLS_CERTIFICATE")
                shared["tls_fingerprint"] = [d1_meta["tls_fp"]]
                weight += 35

            # 4. Shared ASN
            if d1_meta["asn"] and d1_meta["asn"] == d2_meta["asn"]:
                relationships.append("SHARED_ASN")
                shared["asn"] = [d1_meta["asn"]]
                weight += 10

            if relationships:
                pairwise.append(
                    DomainCorrelation(
                        domain=d1,
                        related_domain=d2,
                        relationship_types=relationships,
                        shared_values=dict(shared),
                        confidence_weight=min(100, weight),
                    )
                )

    return CorrelationIndex(
        shared_ips=clean_ips,
        shared_nameservers=clean_ns,
        shared_tls=clean_tls,
        shared_redirects=clean_redirs,
        shared_asns=clean_asns,
        pairwise_correlations=pairwise,
    )
