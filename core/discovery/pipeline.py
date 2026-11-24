"""Unified, passive discovery workflow and deterministic CSV/JSON exports.

This module does not assign risk tiers or assert that a domain is malicious.
Live CT searches are opt-in. Resolver output may be offline/simulated.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Callable, Iterable

from ..models import Candidate, Resolver
from ..normalize import registrable_domain, to_ascii
from ..permutations import generate
from ..resolver import NoopResolver
from .certificate_transparency import CTDomain, search_ct_domains
from .history import compare_history, load_history, save_history
from .registration import RegistrationResult, verify_registration
from .similarity import lexical_similarity
from .status import DomainStatus, classify_domain
from .verification import verify_domain


@dataclass(frozen=True)
class DiscoveryRecord:
    domain: str
    registrable: str
    similarity_pct: int
    sources: tuple[str, ...]
    certificate_ids: tuple[int, ...]
    candidate: Candidate | None
    status: DomainStatus
    history_state: str = "UNTRACKED"
    company_name: str | None = None


def run_discovery(
    official_domain: str,
    *,
    company_name: str | None = None,
    max_candidates: int = 500,
    include_ct: bool = False,
    max_ct_results: int = 100,
    allowed_domains: tuple[str, ...] = (),
    resolver: Resolver | None = None,
    ct_fetcher: Callable[[str, float], bytes] | None = None,
    history_path: str | Path | None = None,
    verify_online: bool = False,
    verify_registration_online: bool = False,
    max_verify_results: int = 8,
    verify_website: bool = True,
    verification_timeout: float = 3.0,
) -> list[DiscoveryRecord]:
    """Generate lookalikes and optionally merge passive CT observations.

    CT queries and network verification are opt-in. Offline mode is the default.
    RDAP registration is separately opt-in via verify_registration_online.
    At most eight high-priority domains are verified per scan.
    RDAP results are cached by registrable domain within each scan.

    When history_path is supplied, compare this COMPLETE scan with the
    previous snapshot and save the current results only after a successful scan.
    Use a different history_path for each monitored official domain and keep
    scan settings consistent between runs. "NEW" means first seen by PROTEUS,
    not newly registered or observed on the public internet.
    """
    if company_name is not None:
        if not isinstance(company_name, str) or not company_name.strip():
            raise ValueError("company_name must be a nonempty string")
        company_name = company_name.strip()

    official_ascii = to_ascii(official_domain).lower()
    if not official_ascii or "." not in official_ascii:
        raise ValueError("official_domain must be a domain name")
    if max_candidates < 0 or max_ct_results < 0 or max_verify_results < 0:
        raise ValueError("result limits must be nonnegative")
    if verification_timeout <= 0:
        raise ValueError("verification_timeout must be positive")

    official_reg = registrable_domain(official_ascii)
    owned_regs = {official_reg}
    for owned in allowed_domains:
        owned_ascii = to_ascii(owned).lower()
        if not owned_ascii or "." not in owned_ascii:
            raise ValueError(f"invalid allowed domain: {owned!r}")
        owned_regs.add(registrable_domain(owned_ascii))

    candidate_by_name: dict[str, Candidate] = {}
    for candidate in generate(
        official_ascii,
        max_candidates=max_candidates,
        rank_by_similarity=True,
    ):
        name = to_ascii(candidate.domain).lower()
        if registrable_domain(name) not in owned_regs:
            candidate_by_name[name] = candidate

    ct_by_name: dict[str, CTDomain] = {}
    if include_ct and max_ct_results > 0:
        for entry in search_ct_domains(
            official_ascii,
            max_results=max_ct_results,
            allowed_domains=allowed_domains,
            fetcher=ct_fetcher,
        ):
            name = to_ascii(entry.domain).lower()
            if registrable_domain(name) not in owned_regs:
                ct_by_name[name] = entry

    active_resolver = resolver if resolver is not None else NoopResolver()
    records: list[DiscoveryRecord] = []
    for domain in sorted(candidate_by_name.keys() | ct_by_name.keys()):
        candidate = candidate_by_name.get(domain)
        ct_entry = ct_by_name.get(domain)
        observed = ct_entry is not None
        sources = tuple(
            source for source, present in (
                ("permutation", candidate is not None),
                ("crt.sh", observed),
            ) if present
        )
        status = classify_domain(
            domain,
            active_resolver,
            observed_in_ct=observed,
        )
        records.append(DiscoveryRecord(
            domain=domain,
            registrable=registrable_domain(domain),
            similarity_pct=lexical_similarity(domain, official_ascii),
            sources=sources,
            certificate_ids=ct_entry.certificate_ids if ct_entry else (),
            candidate=candidate,
            status=status,
            company_name=company_name,
        ))

    # Perform at most 8 optional public-network checks per scan.
    # Rank first so the capped checks target the most similar domains.
    records.sort(key=lambda record: (
        -record.similarity_pct,
        -(record.candidate.weight if record.candidate else 0),
        record.domain,
    ))

    if (verify_online or verify_registration_online) and max_verify_results > 0:
        limit = min(max_verify_results, 8)
        checked: list[DiscoveryRecord] = []
        rdap_cache: dict[str, RegistrationResult] = {}

        for index, record in enumerate(records):
            if index >= limit:
                checked.extend(records[index:])
                break

            dns_verified: bool | None = None
            website_verified: bool | None = None
            registration_verified: bool | None = None
            evidence: list[str] = []

            if verify_online:
                verification = verify_domain(
                    record.domain,
                    online=True,
                    check_website=verify_website,
                    timeout=verification_timeout,
                )
                dns_verified = verification.dns_active
                website_verified = verification.website_reachable
                if dns_verified is not None or website_verified is not None:
                    evidence.append(verification.source)

            if verify_registration_online:
                # Subdomains of the same registrable domain share one RDAP result.
                if record.registrable not in rdap_cache:
                    rdap_cache[record.registrable] = verify_registration(
                        record.registrable,
                        online=True,
                        timeout=verification_timeout,
                    )
                rdap_result = rdap_cache[record.registrable]
                registration_verified = rdap_result.registered
                if registration_verified is not None:
                    evidence.append(rdap_result.source)

            new_status = classify_domain(
                record.domain,
                active_resolver,
                observed_in_ct=record.status.observed_in_ct,
                verified_registration=registration_verified,
                verified_dns=dns_verified,
                verified_website_reachable=website_verified,
                verification_source=" + ".join(dict.fromkeys(evidence)) or None,
            )
            checked.append(replace(record, status=new_status))
        records = checked

    if history_path is not None:
        previous = load_history(history_path)
        comparison = compare_history(
            (record.domain for record in records), previous
        )
        new_domains = set(comparison.newly_discovered)
        records = [
            replace(record, history_state=(
                "NEW" if record.domain in new_domains else "PREVIOUSLY_SEEN"
            ))
            for record in records
        ]
        # Persist only after discovery and comparison have succeeded.
        save_history(history_path, (record.domain for record in records))

    return sorted(records, key=lambda record: (
        -record.similarity_pct,
        -(record.candidate.weight if record.candidate else 0),
        record.domain,
    ))


def _record_dict(record: DiscoveryRecord) -> dict:
    return {
        "domain": record.domain,
        "company_name": record.company_name,
        "registrable": record.registrable,
        "similarity_pct": record.similarity_pct,
        "history_state": record.history_state,
        "sources": list(record.sources),
        "certificate_ids": list(record.certificate_ids),
        "candidate": asdict(record.candidate) if record.candidate else None,
        "status": asdict(record.status),
    }


def export_discovery_json(
    records: Iterable[DiscoveryRecord], *, official_domain: str,
    company_name: str | None = None,
) -> str:
    ordered = sorted(records, key=lambda item: item.domain)
    if company_name is None:
        names = {item.company_name for item in ordered if item.company_name is not None}
        if len(names) > 1:
            raise ValueError("records contain multiple company names")
        company_name = next(iter(names), None)
    elif not isinstance(company_name, str) or not company_name.strip():
        raise ValueError("company_name must be a nonempty string")
    else:
        company_name = company_name.strip()
    return json.dumps({
        "company_name": company_name,
        "official_domain": to_ascii(official_domain).lower(),
        "count": len(ordered),
        "records": [_record_dict(item) for item in ordered],
    }, ensure_ascii=False, indent=2, sort_keys=True)


DISCOVERY_CSV_COLUMNS = (
    "company_name", "domain", "registrable", "similarity_pct", "history_state", "sources", "certificate_ids",
    "technique", "rule", "weight", "observed_in_ct", "registered",
    "active_dns", "website_reachable", "evidence_source", "simulated", "labels",
)


def export_discovery_csv(records: Iterable[DiscoveryRecord]) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=DISCOVERY_CSV_COLUMNS)
    writer.writeheader()
    for record in sorted(records, key=lambda item: item.domain):
        candidate = record.candidate
        status = record.status
        writer.writerow({
            "company_name": record.company_name or "",
            "domain": record.domain,
            "registrable": record.registrable,
            "similarity_pct": record.similarity_pct,
            "history_state": record.history_state,
            "sources": "|".join(record.sources),
            "certificate_ids": "|".join(map(str, record.certificate_ids)),
            "technique": candidate.technique if candidate else "",
            "rule": candidate.rule if candidate else "",
            "weight": candidate.weight if candidate else "",
            "observed_in_ct": str(status.observed_in_ct),
            "registered": "" if status.registered is None else str(status.registered),
            "active_dns": "" if status.active_dns is None else str(status.active_dns),
            "website_reachable": "" if status.website_reachable is None else str(status.website_reachable),
            "evidence_source": status.evidence_source,
            "simulated": str(status.simulated),
            "labels": "|".join(status.labels),
        })
    return buffer.getvalue()
