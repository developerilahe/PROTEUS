"""Offline experimental provider response-normalization compatibility (PDEI-02).

Strictly offline and experimental:
- No network I/O, no credential reads, no global provider flags, no production
  activation, and no imports from ``app.py`` or ``persistence/``.
- Every produced EvidenceObservation carries explicit experimental-only
  ``data_use_restrictions`` so policy/durable sinks continue to deny
  production persistence and customer-facing display.
- URLhaus remains blocked (unresolved commercial eligibility).
- WhoisDS remains replay-only (blocked at durable sinks).
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from core.identity import parse_domain_identity, parse_ip_identity, ValidationStatus
from core.intelligence.evidence import (
    CollectionOutcome,
    CollectionStatus,
    EntityScope,
    EvidenceObservation,
    EvidenceType,
    ObservationFreshness,
    ObservationPolarity,
    Provenance,
    VerificationDimension,
    make_observation,
)
from core.verification import EvidencePolarity
from experiments.hcd.indicators import parse_indicators

EXPERIMENTAL_RESTRICTIONS: tuple[str, ...] = (
    "EXPERIMENTAL_ONLY",
    "NO_PERSISTENCE",
    "NO_CUSTOMER_DISPLAY",
    "NO_THREAT_VERDICT",
)


def _clean_iso(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    candidate = text.replace(" ", "T") if " " in text and "T" not in text else text
    try:
        parsed = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.isoformat() + "Z"
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_whoisfreaks_response(
    payload: Mapping[str, Any],
    *,
    collected_at: str,
    historical: bool = False,
) -> list[EvidenceObservation]:
    """Normalize offline WhoisFreaks live or historical WHOIS payloads."""
    if not isinstance(payload, Mapping):
        return []
    records: list[Mapping[str, Any]] = []
    if isinstance(payload.get("whois_domains_historical"), list):
        records = [r for r in payload["whois_domains_historical"] if isinstance(r, Mapping)]
        historical = True
    elif payload.get("domain_name"):
        records = [payload]

    out: list[EvidenceObservation] = []
    for rec in records:
        raw_domain = str(rec.get("domain_name") or "").strip().lower()
        if not raw_domain:
            continue
        identity = parse_domain_identity(raw_domain)
        if not (identity.registrable_domain or identity.canonical_hostname):
            continue
        registrar_obj = rec.get("domain_registrar")
        registrar = (
            registrar_obj.get("registrar_name")
            if isinstance(registrar_obj, Mapping)
            else registrar_obj
        )
        created = rec.get("create_date")
        updated = rec.get("update_date")
        expires = rec.get("expiry_date")
        statuses = rec.get("domain_status") if isinstance(rec.get("domain_status"), list) else []
        nameservers = rec.get("name_servers") if isinstance(rec.get("name_servers"), list) else []
        observed_at = _clean_iso(rec.get("query_time")) or _clean_iso(updated)
        parts: list[str] = []
        params: dict[str, Any] = {}
        if registrar:
            parts.append(f"registrar={registrar}")
            params["registrar"] = str(registrar)[:128]
        if created:
            parts.append(f"created={created}")
            params["created"] = str(created)[:64]
            cleaned_created = _clean_iso(created)
            if cleaned_created:
                params["registration_created_at"] = cleaned_created
        if expires:
            parts.append(f"expires={expires}")
            params["expires"] = str(expires)[:64]
        if statuses:
            params["status"] = [str(s)[:64] for s in statuses[:8]]
        if nameservers:
            params["nameserver"] = [str(ns)[:128] for ns in nameservers[:8]]
        registered_flag = str(rec.get("domain_registered", "")).strip().lower()
        is_no_match = registered_flag == "no"
        freshness = ObservationFreshness.HISTORICAL if historical else ObservationFreshness.UNKNOWN
        out.append(
            make_observation(
                domain=identity.canonical_hostname or raw_domain,
                evidence_type=EvidenceType.RDAP_REGISTRATION,
                dimension=VerificationDimension.REGISTRATION,
                provider_id="whoisfreaks",
                upstream_source=(
                    "whoisfreaks:historical_whois" if historical else "whoisfreaks:live_whois"
                ),
                observed_at=observed_at,
                collected_at=collected_at,
                polarity=EvidencePolarity.INCONCLUSIVE if is_no_match else EvidencePolarity.POSITIVE,
                evidence_polarity=(
                    ObservationPolarity.INCONCLUSIVE
                    if is_no_match
                    else ObservationPolarity.POSITIVE
                ),
                value=("no registration match (non-authoritative)" if is_no_match else "; ".join(parts) or "recorded")[:256],
                status=CollectionStatus.NO_RECORD if is_no_match else CollectionStatus.OBSERVED,
                collection_outcome=(
                    CollectionOutcome.SUCCESS_WITHOUT_VALUE
                    if is_no_match
                    else CollectionOutcome.SUCCESS_WITH_VALUE
                ),
                freshness=freshness.value,
                observation_freshness=freshness,
                provenance=Provenance.PROVIDER_REPORTED,
                entity_scope=EntityScope.DOMAIN,
                scope_key=identity.canonical_hostname or raw_domain,
                current_observation_credit=False,
                license_ref="whoisfreaks:EXPERIMENTAL_OFFLINE_ONLY",
                attribution="WhoisFreaks (experimental offline replay only)",
                data_use_restrictions=EXPERIMENTAL_RESTRICTIONS,
                comparison_parameters=params,
                uncertainty=("EXPERIMENTAL_NON_PRODUCTION",),
            )
        )
    return out


def normalize_dnsniffer_response(
    payload: Mapping[str, Any],
    *,
    collected_at: str,
    endpoint: str = "domains",
) -> list[EvidenceObservation]:
    """Normalize offline DNSniffer domain/subdomain index payloads."""
    if not isinstance(payload, Mapping):
        return []
    rows = payload.get("data")
    if not isinstance(rows, list):
        return []
    out: list[EvidenceObservation] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        raw_name = str(row.get("fqdn") or row.get("name") or row.get("domain") or "").strip().lower()
        if not raw_name:
            continue
        identity = parse_domain_identity(raw_name)
        if not (identity.registrable_domain or identity.canonical_hostname):
            continue
        observed_at = (
            _clean_iso(row.get("dns_last_ok_at"))
            or _clean_iso(row.get("cert_last_seen"))
            or _clean_iso(row.get("last_seen"))
            or _clean_iso(row.get("in_zone_file_at"))
            or _clean_iso(row.get("first_seen"))
        )
        has_cert = bool(row.get("cert_issuer") or row.get("cert_valid_from"))
        ev_type = (
            EvidenceType.CERTIFICATE_OBSERVATION
            if has_cert
            else EvidenceType.DNS_A
        )
        dim = VerificationDimension.CERTIFICATE if has_cert else VerificationDimension.DNS
        params: dict[str, Any] = {}
        parts: list[str] = [f"domain={identity.canonical_hostname}"]
        for key in (
            "tld", "cert_issuer", "cert_valid_from", "cert_expires_at",
            "in_zone_file_at", "dns_last_ok_at", "first_seen", "last_seen",
        ):
            if row.get(key):
                params[key] = str(row[key])[:128]
                if key in ("cert_issuer", "in_zone_file_at", "dns_last_ok_at"):
                    parts.append(f"{key}={row[key]}")
        out.append(
            make_observation(
                domain=identity.canonical_hostname or raw_name,
                evidence_type=ev_type,
                dimension=dim,
                provider_id="dnsniffer",
                upstream_source=f"dnsniffer:{endpoint}",
                observed_at=observed_at,
                collected_at=collected_at,
                polarity=EvidencePolarity.POSITIVE,
                value="; ".join(parts)[:256],
                status=CollectionStatus.OBSERVED,
                freshness=ObservationFreshness.HISTORICAL.value,
                observation_freshness=ObservationFreshness.HISTORICAL,
                provenance=Provenance.PROVIDER_REPORTED,
                entity_scope=EntityScope.DOMAIN,
                scope_key=identity.canonical_hostname or raw_name,
                current_observation_credit=False,
                license_ref="dnsniffer_public_research_api_v1",
                attribution="DNSniffer (research/experimental only)",
                data_use_restrictions=EXPERIMENTAL_RESTRICTIONS,
                comparison_parameters=params,
                uncertainty=("PASSIVE_INDEX_HISTORICAL_ONLY",),
            )
        )
    return out


def normalize_abuseipdb_response(
    payload: Mapping[str, Any],
    *,
    collected_at: str,
) -> list[EvidenceObservation]:
    """Normalize offline AbuseIPDB /api/v2/check response into EvidenceObservation."""
    if not isinstance(payload, Mapping):
        return []
    data = payload.get("data")
    if not isinstance(data, Mapping):
        return []
    ip_raw = str(data.get("ipAddress") or "").strip()
    if not ip_raw:
        return []
    ip_id = parse_ip_identity(ip_raw)
    if ip_id.validation is not ValidationStatus.VALID:
        return []
    canonical_ip = ip_id.canonical_address or ip_raw
    score = data.get("abuseConfidenceScore")
    total_reports = int(data.get("totalReports") or 0)
    last_reported = _clean_iso(data.get("lastReportedAt"))
    params: dict[str, Any] = {"ip": canonical_ip, "total_reports": total_reports}
    if score is not None:
        params["abuse_confidence_score"] = int(score)
    for src_key, dst_key in (
        ("countryCode", "country_code"),
        ("isp", "isp"),
        ("usageType", "usage_type"),
        ("domain", "isp_domain"),
        ("numDistinctUsers", "distinct_reporters"),
    ):
        if data.get(src_key) not in (None, ""):
            params[dst_key] = data[src_key]

    has_reports = total_reports > 0 or (isinstance(score, (int, float)) and score > 0)
    summary_parts = [f"ip={canonical_ip}", f"abuse_score={score}", f"reports={total_reports}"]
    if data.get("isp"):
        summary_parts.append(f"isp={data['isp']}")
    if data.get("countryCode"):
        summary_parts.append(f"country={data['countryCode']}")
    return [
        make_observation(
            domain=canonical_ip,
            evidence_type=EvidenceType.THREAT_REPORT,
            dimension=VerificationDimension.INTELLIGENCE,
            provider_id="abuseipdb",
            upstream_source="abuseipdb:check_v2",
            observed_at=last_reported,
            collected_at=collected_at,
            polarity=EvidencePolarity.POSITIVE if has_reports else EvidencePolarity.NEGATIVE,
            value="; ".join(summary_parts)[:256],
            status=CollectionStatus.OBSERVED if has_reports else CollectionStatus.NO_RECORD,
            freshness=(
                ObservationFreshness.HISTORICAL.value
                if last_reported
                else ObservationFreshness.UNKNOWN.value
            ),
            observation_freshness=(
                ObservationFreshness.HISTORICAL
                if last_reported
                else ObservationFreshness.UNKNOWN
            ),
            provenance=Provenance.PROVIDER_REPORTED,
            entity_scope=EntityScope.IP_ADDRESS,
            scope_key=canonical_ip,
            current_observation_credit=False,
            license_ref="abuseipdb:EXPERIMENTAL_UNVERIFIED_LICENSE",
            attribution="AbuseIPDB (experimental only; commercial license unresolved)",
            data_use_restrictions=EXPERIMENTAL_RESTRICTIONS,
            comparison_parameters=params,
            uncertainty=("COMMERCIAL_LICENSE_UNRESOLVED",),
        )
    ]


def normalize_pulsedive_response(
    payload: Mapping[str, Any],
    *,
    collected_at: str,
) -> list[EvidenceObservation]:
    """Normalize offline Pulsedive explore/indicator payloads via existing HCD parser."""
    if not isinstance(payload, Mapping):
        return []
    parsed = parse_indicators("Pulsedive", dict(payload), collected_at)
    out: list[EvidenceObservation] = []
    for item in parsed:
        category = item.source_metadata.get("provider_threat_category", "UNKNOWN")
        params = {
            "original_indicator": item.original_entity,
            "indicator_type": item.source_metadata.get("original_indicator_type"),
            "threat_category": category,
            "reference": item.source_metadata.get("pulse_reference"),
        }
        out.append(
            make_observation(
                domain=item.canonical_hostname or item.canonical_entity,
                evidence_type=EvidenceType.THREAT_REPORT,
                dimension=VerificationDimension.INTELLIGENCE,
                provider_id="pulsedive",
                upstream_source="pulsedive:explore",
                observed_at=_clean_iso(item.observed_at),
                collected_at=collected_at,
                polarity=EvidencePolarity.POSITIVE,
                value=f"indicator={item.original_entity}; category={category}"[:256],
                status=CollectionStatus.OBSERVED,
                freshness=(
                    ObservationFreshness.HISTORICAL.value
                    if item.observed_at
                    else ObservationFreshness.UNKNOWN.value
                ),
                observation_freshness=(
                    ObservationFreshness.HISTORICAL
                    if item.observed_at
                    else ObservationFreshness.UNKNOWN
                ),
                provenance=Provenance.PROVIDER_REPORTED,
                entity_scope=EntityScope.DOMAIN,
                scope_key=item.canonical_hostname or item.canonical_entity,
                provider_record_id=item.source_record_id[:64],
                current_observation_credit=False,
                license_ref="pulsedive:EXPERIMENTAL_UNVERIFIED_LICENSE",
                attribution="Pulsedive (experimental only; no production policy entry)",
                data_use_restrictions=EXPERIMENTAL_RESTRICTIONS,
                comparison_parameters=params,
                uncertainty=("NO_PRODUCTION_POLICY_ENTRY",),
            )
        )
    return out


def normalize_otx_response(
    payload: Mapping[str, Any],
    *,
    collected_at: str,
    pulse: Mapping[str, Any] | None = None,
) -> list[EvidenceObservation]:
    """Normalize offline AlienVault OTX pulse/indicator payloads via existing HCD parser."""
    if not isinstance(payload, Mapping):
        return []
    parsed = parse_indicators(
        "OTX", dict(payload), collected_at, pulse=dict(pulse) if pulse else None
    )
    out: list[EvidenceObservation] = []
    for item in parsed:
        tlp = item.source_metadata.get("tlp", "unknown")
        category = item.source_metadata.get("provider_threat_category", "UNKNOWN")
        params = {
            "original_indicator": item.original_entity,
            "indicator_type": item.source_metadata.get("original_indicator_type"),
            "tags": category,
            "tlp": tlp,
            "pulse_reference": item.source_metadata.get("pulse_reference"),
            "display_allowed": item.source_metadata.get("display_allowed", False),
        }
        out.append(
            make_observation(
                domain=item.canonical_hostname or item.canonical_entity,
                evidence_type=EvidenceType.THREAT_REPORT,
                dimension=VerificationDimension.INTELLIGENCE,
                provider_id="otx",
                upstream_source="otx:pulses",
                observed_at=_clean_iso(item.observed_at),
                collected_at=collected_at,
                polarity=EvidencePolarity.POSITIVE,
                value=f"indicator={item.original_entity}; tlp={tlp}; tags={category}"[:256],
                status=CollectionStatus.OBSERVED,
                freshness=(
                    ObservationFreshness.HISTORICAL.value
                    if item.observed_at
                    else ObservationFreshness.UNKNOWN.value
                ),
                observation_freshness=(
                    ObservationFreshness.HISTORICAL
                    if item.observed_at
                    else ObservationFreshness.UNKNOWN
                ),
                provenance=Provenance.PROVIDER_REPORTED,
                entity_scope=EntityScope.DOMAIN,
                scope_key=item.canonical_hostname or item.canonical_entity,
                provider_record_id=item.source_record_id[:64],
                current_observation_credit=False,
                license_ref="otx:EXPERIMENTAL_UNVERIFIED_LICENSE",
                attribution="AlienVault OTX (experimental only; license unresolved)",
                data_use_restrictions=EXPERIMENTAL_RESTRICTIONS,
                comparison_parameters=params,
                uncertainty=("COMMERCIAL_LICENSE_UNRESOLVED",),
            )
        )
    return out


EXPERIMENTAL_COMPATIBILITY_SUMMARY: dict[str, dict[str, Any]] = {
    "WhoisFreaks": {
        "schema_compatible": True,
        "mapped_evidence_type": "RDAP_REGISTRATION",
        "gaps": ["No dedicated HISTORICAL_WHOIS EvidenceType; represented via ObservationFreshness.HISTORICAL + comparison_parameters"],
        "policy_status": "DEFERRED — production persistence & customer display denied",
    },
    "DNSniffer": {
        "schema_compatible": True,
        "mapped_evidence_type": "CERTIFICATE_OBSERVATION / DNS_A",
        "gaps": ["No dedicated PASSIVE_ZONE_INDEX EvidenceType; passive zone timestamps carried in comparison_parameters with HISTORICAL freshness"],
        "policy_status": "COMMERCIAL_CONDITIONAL — customer-facing display & persistence denied",
    },
    "AbuseIPDB": {
        "schema_compatible": True,
        "mapped_evidence_type": "THREAT_REPORT (entity_scope=IP_ADDRESS)",
        "gaps": ["No dedicated IP_ABUSE_SCORE EvidenceType; abuseConfidenceScore/totalReports/ISP carried in value + comparison_parameters"],
        "policy_status": "UNRESOLVED — production persistence & customer display denied",
    },
    "Pulsedive": {
        "schema_compatible": True,
        "mapped_evidence_type": "THREAT_REPORT",
        "gaps": ["No ProviderPolicyRegistry entry; fails closed at all production sinks"],
        "policy_status": "UNREGISTERED — production persistence & customer display denied",
    },
    "OTX": {
        "schema_compatible": True,
        "mapped_evidence_type": "THREAT_REPORT",
        "gaps": ["TLP handling is stored in comparison_parameters; auth-only subscribed endpoint yields 0 observations"],
        "policy_status": "UNRESOLVED — production persistence & customer display denied",
    },
    "URLhaus": {
        "schema_compatible": False,
        "mapped_evidence_type": "BLOCKED",
        "gaps": ["Blocked pending commercial-use eligibility (not-for-profit restriction); no live requests"],
        "policy_status": "RESTRICTED — blocked",
    },
    "WhoisDS": {
        "schema_compatible": False,
        "mapped_evidence_type": "REPLAY_ONLY",
        "gaps": ["Replay-only domain snapshot; explicitly blocked at durable sinks"],
        "policy_status": "REPLAY_ONLY — durable sink blocked",
    },
}
