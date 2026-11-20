"""Conservative discovery and domain status classification."""

from __future__ import annotations

from dataclasses import dataclass

from ..models import Resolver
from ..normalize import registrable_domain, to_ascii


@dataclass(frozen=True)
class DomainStatus:
    domain: str
    registrable: str
    observed_in_ct: bool
    registered: bool | None
    active_dns: bool | None
    website_reachable: bool | None
    evidence_source: str
    simulated: bool
    labels: tuple[str, ...]


def classify_domain(
    domain: str,
    resolver: Resolver,
    *,
    observed_in_ct: bool = False,
    verified_registration: bool | None = None,
    verified_dns: bool | None = None,
    verified_website_reachable: bool | None = None,
    verification_source: str | None = None,
) -> DomainStatus:
    """Classify available evidence without treating unknown as absent.

    CT observation alone does not prove current registration.
    Fixture-based DNS evidence must be distinguished from live checks.
    """
    ascii_domain = to_ascii(domain).lower()
    if not ascii_domain:
        raise ValueError("Domain must not be empty")

    registrable = registrable_domain(ascii_domain)
    if not registrable:
        raise ValueError("Could not determine registrable domain")

    facts = resolver.lookup(registrable)
    simulated = (
        facts is not None
        and facts.source.upper().startswith("OFFLINE")
    )

    evidence_source = facts.source if facts else "NO RESOLVER DATA"
    verified_evidence = (
        verified_dns is not None
        or verified_website_reachable is not None
        or verified_registration is not None
    )
    if verification_source and verified_evidence:
        evidence_source = verification_source

    if verified_dns is not None:
        active_dns = verified_dns
    elif facts is not None and facts.is_live:
        active_dns = True
    else:
        active_dns = None

    registered = verified_registration
    website_reachable = verified_website_reachable

    labels: list[str] = []
    if observed_in_ct:
        labels.append("CT_OBSERVED")
    if registered is True:
        labels.append("REGISTERED")
    elif registered is False:
        labels.append("UNREGISTERED")

    if active_dns is True:
        if simulated and verified_dns is None:
            labels.append("DNS_ACTIVE_FIXTURE")
        else:
            labels.append("DNS_ACTIVE")
    elif active_dns is False:
        labels.append("DNS_INACTIVE")

    if website_reachable is True:
        labels.append("WEBSITE_REACHABLE")
    elif website_reachable is False:
        labels.append("WEBSITE_UNREACHABLE")

    if not labels:
        labels.append("UNKNOWN")

    return DomainStatus(
        domain=ascii_domain,
        registrable=registrable,
        observed_in_ct=observed_in_ct,
        registered=registered,
        active_dns=active_dns,
        website_reachable=website_reachable,
        evidence_source=evidence_source,
        simulated=simulated,
        labels=tuple(labels),
    )
