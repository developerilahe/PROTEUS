"""Cross-source deduplication, provenance merge and source contribution counts."""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Mapping

from core.normalize import to_ascii

from .filtering import psl_registrable
from .models import (
    CandidateRecord,
    MatchResult,
    Observation,
    SourceStats,
    classify_certificate,
    classify_registration,
    parse_timestamp,
    utc_now,
)


def _timestamp_key(observation: Observation) -> tuple[int, str]:
    value = observation.observed_at or observation.collected_at
    parsed = parse_timestamp(value)
    if parsed is None:
        return (1, observation.source_id)
    return (0, parsed.isoformat())


def _safe_min(values: Iterable[int | None]) -> int | None:
    present = [value for value in values if isinstance(value, int)]
    return min(present) if present else None


def merge_candidates(
    observations: Iterable[Observation],
    matches: Mapping[str, MatchResult],
    stats: Mapping[str, SourceStats],
    *,
    now: str | None = None,
    collapse_registrable: bool = True,
) -> list[CandidateRecord]:
    """Merge observations by candidate key with bounded provenance.

    By default, ordinary hostnames collapse to their registrable domain (one row
    per real domain candidate), while shared-host tenants and brand-in-subdomain
    cases keep the full hostname because collapsing them would destroy the
    association or merge unrelated tenants. Every original hostname is retained
    in ``observed_hosts``.

    The merged record carries one best match result, the earliest certificate
    issue date and the youngest observed registration age. Certificate age and
    registration age remain separate fields.
    """
    current = now or utc_now()

    def _key(item: Observation) -> str:
        domain = to_ascii(item.domain).lower()
        match = matches.get(domain)
        if collapse_registrable and match is not None:
            # Keep the full tenant hostname when the registrable name itself
            # does not carry the brand (paypal.evil.com, paypal.pages.dev).
            # Ordinary hosts under paypal.fr / paypal.cn collapse to the
            # registrable domain so one campaign does not create dozens of rows.
            if match.shared_hosting:
                return domain
            if match.brand_in_subdomain and match.strength == "WEAK":
                return domain
            return psl_registrable(domain)
        return domain

    grouped: dict[str, list[Observation]] = defaultdict(list)
    for item in observations:
        domain = to_ascii(item.domain).lower()
        if not domain:
            continue
        grouped[_key(item)].append(item)

    records: list[CandidateRecord] = []
    for domain in sorted(grouped):
        items = sorted(grouped[domain], key=_timestamp_key)
        candidate_matches = [
            matches[item.domain] for item in items
            if item.domain in matches and matches[item.domain].matched
        ]
        if not candidate_matches:
            continue
        match = max(candidate_matches, key=lambda value: (value.rank, value.similarity))

        cert_dates = [item.cert_not_before for item in items if item.cert_not_before]
        cert_not_before = min(
            (value for value in cert_dates if parse_timestamp(value) is not None),
            key=lambda value: parse_timestamp(value),  # type: ignore[arg-type,return-value]
            default=None,
        )
        certificate = classify_certificate(cert_not_before, collected_at=current)

        reg_ages = [item.registration_age_days for item in items if item.registration_age_days is not None]
        reg_sources = sorted({
            item.registration_source or item.source_id
            for item in items if item.registration_age_days is not None
        })
        registration = classify_registration(
            _safe_min(reg_ages),
            source=", ".join(reg_sources) if reg_sources else None,
        )

        observed_values = [
            item.observed_at or item.collected_at for item in items
            if item.observed_at or item.collected_at
        ]
        observed_values = [
            value for value in observed_values if parse_timestamp(value) is not None
        ]
        first_observed = min(
            observed_values, key=lambda value: parse_timestamp(value),  # type: ignore[arg-type,return-value]
            default=None,
        )
        last_observed = max(
            observed_values, key=lambda value: parse_timestamp(value),  # type: ignore[arg-type,return-value]
            default=None,
        )

        records.append(CandidateRecord(
            domain=domain,
            registrable=psl_registrable(domain),
            match=match,
            observations=tuple(items),
            registration=registration,
            certificate=certificate,
            first_observed_at=first_observed,
            last_observed_at=last_observed,
        ))

    # Source contribution counters and the exclusive-source label.
    for record in records:
        sources = record.sources
        if len(sources) == 1:
            record.exclusive_source = sources[0]
        for source in sources:
            stats[source].merged_candidates += 1
        if record.exclusive_source:
            stats[record.exclusive_source].exclusive_candidates += 1
        first = min(
            record.observations,
            key=_timestamp_key,
        ).source_id
        stats[first].first_seen_candidates += 1

    # Composite/typo candidates sort above exact sibling-TLD names: a sibling
    # TLD is frequently a legitimate local registration or defensive domain.
    records.sort(key=lambda item: (
        -item.match.rank,
        item.match.sibling_of_official,
        -item.match.similarity,
        -item.source_count,
        item.domain,
    ))
    return records


def temporal_summary(records: Iterable[CandidateRecord]) -> dict:
    """Separate certificate freshness from registration freshness."""
    records = list(records)
    cert_counts: dict[str, int] = defaultdict(int)
    reg_counts: dict[str, int] = defaultdict(int)
    both_new = 0
    new_cert_only = 0
    new_reg_only = 0
    for record in records:
        cert_state = record.certificate.get("state", "UNKNOWN_CERTIFICATE_AGE")
        reg_state = record.registration.get("state", "UNKNOWN_REGISTRATION_AGE")
        cert_counts[cert_state] += 1
        reg_counts[reg_state] += 1
        cert_new = cert_state == "NEWLY_OBSERVED_CERTIFICATE"
        reg_new = reg_state == "NEWLY_REGISTERED_DOMAIN"
        if cert_new and reg_new:
            both_new += 1
        elif cert_new:
            new_cert_only += 1
        elif reg_new:
            new_reg_only += 1
    return {
        "certificate_state_counts": dict(sorted(cert_counts.items())),
        "registration_state_counts": dict(sorted(reg_counts.items())),
        "newly_observed_certificate_count": cert_counts.get("NEWLY_OBSERVED_CERTIFICATE", 0),
        "newly_registered_domain_count": reg_counts.get("NEWLY_REGISTERED_DOMAIN", 0),
        "new_certificate_and_new_registration": both_new,
        "new_certificate_only": new_cert_only,
        "new_registration_only": new_reg_only,
        "note": (
            "Certificate state uses the certificate notBefore date. Registration state uses "
            "an RDAP registration event or provider-derived domain age when available. "
            "A newly observed certificate is not a newly registered domain, and neither "
            "proves malicious intent."
        ),
    }
