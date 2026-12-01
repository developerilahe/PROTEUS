"""Deterministic domain-verification fixture cases for CP9.1A.

All domains are synthetic and use the reserved ``.example`` suffix, so no case
can accidentally perform a live lookup. Every observation is supplied by an
in-memory provider stub in :mod:`tests.cp91a.providers`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from core.enrichment.models import DomainEnrichment, DnsEnrichment
from core.models import Candidate, DnsFacts
from core.normalize import registrable_domain, to_ascii

from . import providers

BRAND = "acmecorp.com"
FRESH_OBSERVED_AT = providers.CHECKED_AT
STALE_OBSERVED_AT = providers.STALE_CHECKED_AT


@dataclass(frozen=True)
class FixtureCase:
    id: str
    domain: str
    technique: str = "character_substitution"
    rule: str = "digit_for_letter"
    family: str = "substitution"
    importance: str = "High"
    weight: int = 70
    registration: str = "not_collected"
    dns: str = "not_collected"
    ct: str = "not_collected"
    http: str = "not_checked"
    threat: str = "not_collected"
    freshness: str = "not_collected"
    ascii_form: str = ""
    registrable: str = ""
    note: str = ""


# 21 representative verification conditions. These are fixture requirements,
# not claims about any real domain.
CASES: tuple[FixtureCase, ...] = (
    FixtureCase(
        id="generated_only",
        domain="acmecorp-4uth.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        note="Lexical candidate with no existence evidence of any kind",
    ),
    FixtureCase(
        id="rdap_registered",
        domain="acmecorp-5ecure.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        registration="observed",
        note="Authoritative registration record observed; resolution not collected",
    ),
    FixtureCase(
        id="rdap_not_found",
        domain="acmecorp-verfy.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        registration="not_found",
        note="Registry-supported negative response",
    ),
    FixtureCase(
        id="rdap_unavailable",
        domain="acmecorp-1ogin.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        registration="unavailable",
        note="Registration state unknown, not evidence of non-registration",
    ),
    FixtureCase(
        id="dns_resolves",
        domain="acmecorp-1ogin.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        dns="resolved",
        note="Current A/AAAA resolution evidence",
    ),
    FixtureCase(
        id="dns_nxdomain",
        domain="acmecorp-5upport.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        dns="nxdomain",
        note="Non-resolution only; not proof of non-registration",
    ),
    FixtureCase(
        id="dns_timeout",
        domain="acmecorp-8illing.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        dns="timeout",
        note="Resolution state unknown",
    ),
    FixtureCase(
        id="registered_no_dns",
        domain="acmecorp-portal.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        registration="observed", dns="not_collected",
        note="Registered but not currently resolving",
    ),
    FixtureCase(
        id="ct_historical_only",
        domain="acmecorp-verification.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        ct="historical",
        note="Historical certificate observation; current activity unknown",
    ),
    FixtureCase(
        id="http_active",
        domain="acmecorp-recovery.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        dns="resolved", http="active",
        note="Website response observed",
    ),
    FixtureCase(
        id="http_timeout",
        domain="acmecorp-onboarding.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        dns="resolved", http="timeout",
        note="Activity unknown after failed fetch",
    ),
    FixtureCase(
        id="threat_match",
        domain="acmecorp-wallet.example",
        technique="combosquatting", rule="brand_plus_token", family="keyword",
        importance="High", weight=75,
        dns="resolved", threat="match",
        note="Abuse report from one provider",
    ),
    FixtureCase(
        id="threat_no_result",
        domain="acmecorp-trust.example",
        technique="combosquatting", rule="brand_plus_token", family="keyword",
        importance="High", weight=75,
        dns="resolved", threat="no_result",
        note="No known report from that source is not a safety finding",
    ),
    FixtureCase(
        id="conflicting_sources",
        domain="acmecorp-safety.example",
        technique="combosquatting", rule="brand_plus_token", family="keyword",
        importance="High", weight=75,
        registration="observed", dns="nxdomain", threat="match",
        note="Contradiction is retained; no majority-vote resolution",
    ),
    FixtureCase(
        id="stale_evidence",
        domain="acmecorp-help.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        dns="resolved", threat="match", freshness="stale",
        note="Freshness explicitly represented and stale evidence suppressed",
    ),
    FixtureCase(
        id="idn_domain",
        domain="\u0430cmecorp.example",
        ascii_form=to_ascii("\u0430cmecorp.example"),
        technique="homoglyph", rule="single_char_swap", family="homoglyph",
        importance="Very High", weight=90,
        dns="resolved",
        note="U-label and A-label normalization",
    ),
    FixtureCase(
        id="legitimate_brand",
        domain=BRAND,
        registrable=BRAND,
        technique="unknown", rule="owned", family="legitimate",
        importance="Medium", weight=50,
        dns="resolved",
        note="Owned brand domain must never be treated as suspicious by resemblance",
    ),
    FixtureCase(
        id="benign_lookalike",
        domain="acmecorp-info.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        note="Lexical similarity alone does not prove maliciousness",
    ),
    FixtureCase(
        id="duplicate_upstream_report",
        domain="acmecorp-account.example",
        technique="combosquatting", rule="brand_plus_token", family="keyword",
        importance="High", weight=75,
        threat="duplicate", dns="resolved",
        note="Two provider labels, one upstream fingerprint: not independent corroboration",
    ),
    FixtureCase(
        id="provider_rate_limit",
        domain="acmecorp-auth.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        registration="rate_limited",
        note="Partial result with retry metadata; no fabricated conclusion",
    ),
    FixtureCase(
        id="provider_outage",
        domain="acmecorp-secure.example",
        technique="suffix_addition", rule="append_token", family="keyword",
        registration="unavailable", dns="timeout", threat="error",
        note="Provider outage must not imply safety or non-existence",
    ),
)


@dataclass(frozen=True)
class CaseEvidence:
    case: FixtureCase
    candidate: Candidate
    facts: DnsFacts | None
    enrichment: DomainEnrichment
    threat_intel: dict[str, Any] | None
    allowlist: frozenset[str]


def _facts_for(case: FixtureCase) -> DnsFacts | None:
    observed_at = STALE_OBSERVED_AT if case.freshness == "stale" else FRESH_OBSERVED_AT
    if case.dns == "resolved":
        return DnsFacts(
            a_records=("203.0.113.10",),
            source="LIVE PUBLIC",
            dns_status="resolved",
            observed_at=observed_at,
            tls_observed_at=observed_at,
            tls_fingerprint="stub-fingerprint",
        )
    if case.dns == "nxdomain":
        return DnsFacts(
            source="LIVE PUBLIC", dns_status="nxdomain", observed_at=observed_at
        )
    if case.dns == "timeout":
        return DnsFacts(
            source="LIVE PUBLIC", dns_status="timeout", observed_at=observed_at
        )
    if case.id == "registered_no_dns":
        return DnsFacts(
            created_days_ago=45, registrar="Stub Registrar",
            source="LIVE PUBLIC", dns_status="not_collected", observed_at=observed_at,
        )
    return None


def _enrichment_for(case: FixtureCase) -> DomainEnrichment:
    rdap = {
        "observed": lambda: providers.rdap_registered(case.domain),
        "not_found": providers.rdap_not_found,
        "unavailable": providers.rdap_unavailable,
        "rate_limited": providers.rdap_rate_limited,
    }.get(case.registration, lambda: DomainEnrichment.__dataclass_fields__["rdap"].default)

    dns_a = {
        "resolved": providers.dns_success,
        "nxdomain": providers.dns_nxdomain,
        "timeout": providers.dns_timeout,
    }.get(case.dns, lambda: DnsEnrichment.__dataclass_fields__["a"].default)

    certificates = (
        providers.ct_historical((case.domain,))
        if case.ct == "historical"
        else DomainEnrichment.__dataclass_fields__["certificates"].default
    )

    if case.threat == "match":
        reputation = providers.reputation_match()
    elif case.threat == "no_result":
        reputation = providers.reputation_no_result()
    elif case.threat == "error":
        reputation = providers.reputation_error()
    elif case.threat == "duplicate":
        reputation = providers.reputation_match()
    else:
        reputation = DomainEnrichment.__dataclass_fields__["reputation"].default

    note = None
    if case.http == "active":
        note = "stub: HTTP 200 response observed"
    elif case.http == "timeout":
        note = "stub: HTTP request timed out"

    return DomainEnrichment(
        domain=case.ascii_form or to_ascii(case.domain),
        registrable=case.registrable or registrable_domain(case.domain),
        rdap=rdap(),
        dns=DnsEnrichment(a=dns_a()),
        reputation=reputation,
        certificates=certificates,
        collection_note=note,
    )


def _threat_intel_for(case: FixtureCase) -> dict[str, Any] | None:
    if case.threat == "match":
        return providers.threat_match(stale=case.freshness == "stale")
    if case.threat == "duplicate":
        first, _ = providers.duplicate_reports()
        return first
    return None


def build(case: FixtureCase) -> CaseEvidence:
    """Materialize in-memory evidence for one fixture case."""
    ascii_form = case.ascii_form or to_ascii(case.domain)
    registrable = case.registrable or registrable_domain(case.domain)
    candidate = Candidate(
        domain=case.domain,
        ascii_form=ascii_form,
        registrable=registrable,
        family=case.family,
        rule=case.rule,
        technique=case.technique,
        importance=case.importance,
        weight=case.weight,
        provenance=(("source", "fixture"), ("case", case.id)),
    )
    return CaseEvidence(
        case=case,
        candidate=candidate,
        facts=_facts_for(case),
        enrichment=_enrichment_for(case),
        threat_intel=_threat_intel_for(case),
        allowlist=frozenset({BRAND}),
    )


def by_id(case_id: str) -> FixtureCase:
    return next(case for case in CASES if case.id == case_id)


def evidence_by_id(case_id: str) -> CaseEvidence:
    return build(by_id(case_id))
