"""Campaign grouping and infrastructure cluster detection for PROTEUS.

Groups related suspicious domains into threat clusters based on:
- Connected components across shared infrastructure (IP, Nameservers, TLS, Redirects)
- Primary infrastructure pivots
- Aggregated campaign threat levels
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence
from collections import defaultdict
from dataclasses import dataclass, field

from .correlation import CorrelationIndex, build_correlation_index


@dataclass
class InfrastructureCluster:
    cluster_id: str
    label: str
    primary_pivot_type: str
    primary_pivot_value: str
    domains: list[str]
    threat_count: int
    highest_severity: str
    shared_infrastructure: dict[str, list[str]]
    caveat: str = ""


class _UnionFind:
    def __init__(self, elements: Sequence[str]):
        self.parent = {e: e for e in elements}

    def find(self, i: str) -> str:
        if self.parent[i] == i:
            return i
        self.parent[i] = self.find(self.parent[i])
        return self.parent[i]

    def union(self, i: str, j: str) -> None:
        root_i = self.find(i)
        root_j = self.find(j)
        if root_i != root_j:
            self.parent[root_i] = root_j


def cluster_campaigns(
    records: Sequence[Mapping[str, Any]],
    correlation_index: CorrelationIndex | None = None,
) -> list[InfrastructureCluster]:
    """Groups domains with corroborated shared infrastructure into campaign clusters."""
    if not records:
        return []

    if correlation_index is None:
        correlation_index = build_correlation_index(records)

    domain_map: dict[str, Mapping[str, Any]] = {
        (r.get("domain") or r.get("registrable")): r
        for r in records if (r.get("domain") or r.get("registrable"))
    }
    all_domains = list(domain_map.keys())

    uf = _UnionFind(all_domains)

    # Union domains that share strong pivots (IP, Nameserver, or TLS)
    for c in correlation_index.pairwise_correlations:
        # Require strong infrastructure connection (IP or TLS cert)
        if "SHARED_IP" in c.relationship_types or "SHARED_TLS_CERTIFICATE" in c.relationship_types:
            uf.union(c.domain, c.related_domain)

    # Group by connected component root
    components: dict[str, list[str]] = defaultdict(list)
    for d in all_domains:
        root = uf.find(d)
        components[root].append(d)

    clusters: list[InfrastructureCluster] = []
    cluster_idx = 1

    for root, members in components.items():
        # Only form a cluster if 2 or more domains share infrastructure
        if len(members) < 2:
            continue

        # Aggregate shared values
        shared_ips: set[str] = set()
        shared_ns: set[str] = set()
        shared_asns: set[str] = set()
        highest_severity = "LOW"
        threat_count = 0

        severity_rank = {"CRITICAL": 3, "HIGH": 2, "WATCH": 1, "LOW": 0}
        current_max_rank = 0

        for d in members:
            rec = domain_map[d]
            sev = str(rec.get("tier") or rec.get("severity") or "LOW").upper()
            if severity_rank.get(sev, 0) > current_max_rank:
                current_max_rank = severity_rank.get(sev, 0)
                highest_severity = sev
            if sev in ("CRITICAL", "HIGH"):
                threat_count += 1

            dns = rec.get("dns") or {}
            for ip in (*(dns.get("a") or []), *(dns.get("aaaa") or [])):
                if ip and ip != "N/A":
                    shared_ips.add(ip)
            for ns in (dns.get("ns") or []):
                if ns and ns != "N/A":
                    shared_ns.add(ns.lower())
            asn = dns.get("asn")
            if asn and asn != "N/A":
                shared_asns.add(asn)

        # Determine primary pivot
        if shared_ips:
            pivot_type = "IP"
            pivot_val = sorted(shared_ips)[0]
        elif shared_ns:
            pivot_type = "Nameserver"
            pivot_val = sorted(shared_ns)[0]
        else:
            pivot_type = "Infrastructure"
            pivot_val = "Shared Hosting"

        cid = f"CAMP-{cluster_idx:03d}"
        cluster_idx += 1

        label = f"Campaign Cluster ({pivot_type}: {pivot_val}) [{len(members)} domains]"

        clusters.append(
            InfrastructureCluster(
                cluster_id=cid,
                label=label,
                primary_pivot_type=pivot_type,
                primary_pivot_value=pivot_val,
                domains=sorted(members),
                threat_count=threat_count,
                highest_severity=highest_severity,
                shared_infrastructure={
                    "ips": sorted(shared_ips),
                    "nameservers": sorted(shared_ns),
                    "asns": sorted(shared_asns),
                },
                caveat="Domains sharing hosting infrastructure may indicate co-hosted campaigns or shared bulletproof VPS provider.",
            )
        )

    # Sort clusters by threat count and domain count descending
    clusters.sort(key=lambda c: (-c.threat_count, -len(c.domains)))
    return clusters
