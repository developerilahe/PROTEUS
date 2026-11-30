"""Deterministic JSON/CSV exporters plus takedown and MISP generators."""
from __future__ import annotations

import csv
import io
import json
from datetime import date, datetime, time, timezone
from decimal import Decimal
from enum import Enum
from typing import Any, Iterable, Mapping
from uuid import UUID

from core.enrichment.infrastructure import infrastructure_facts_view

from .models import Finding
from .providers.enforcement import (
    DownstreamOperation,
    require_sink,
)
from .triage import sort_findings

def _json_default(value: Any) -> Any:
    """Deterministic JSON projection for the scalar types persisted in evidence.

    Never invents a value for an unknown object: an unsupported type is an
    integrity signal and must still fail the export rather than be silently
    stringified into a report.
    """
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


CSV_COLUMNS = [
    "domain", "ascii_form", "registrable", "family", "technique",
    "importance", "weight", "rule", "tier", "score", "similarity_pct",
    "mutation_type", "a_record", "mx", "spf", "dmarc", "age_days",
    "registrar", "confidence_score", "confidence_level", "confidence_factors",
    "confidence_missing", "impact_level", "impact_harm_categories",
    "impact_financial", "impact_reputation", "initial_score", "initial_tier",
    "facts_source", "dns_status", "observed_at", "tls_observed_at",
    "inspected", "score_capped", "reasons",
    "verification_observation", "verification_disposition",
    "verification_registration", "verification_dns",
    "verification_website", "verification_intelligence",
    "verification_label",
    "evidence_sources", "evidence_independence", "contradictions",
    "assessment_version", "threat_risk_tier", "threat_risk_score",
    "evidence_confidence_level", "evidence_confidence_score",
    "primary_threat_tier", "assessment_basis",
    "unified_status", "unified_enforcement", "unified_policy_version",
    "unified_calibration_status", "unified_excluded_evidence",
    "unified_restrictions", "unified_disagreements",
]


def _verification_dict(f: Finding) -> dict | None:
    """Return verification fields when the finding carries them."""
    value = getattr(f, "verification", None)
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    try:
        return value.model_dump(mode="json")
    except AttributeError:
        return {
            key: getattr(value, key, None)
            for key in (
                "registration", "dns", "website", "intelligence", "observation",
                "disposition", "eligible", "reason", "label", "provenance",
            )
        }


def _evidence_records(f: Finding) -> list[dict]:
    observations = getattr(f, "evidence_observations", None) or []
    records = []
    for observation in observations:
        if hasattr(observation, "model_dump"):
            records.append(observation.model_dump(mode="json"))
        elif hasattr(observation, "to_dict"):
            records.append(observation.to_dict())
    return records


def _correlation_dict(f: Finding) -> dict | None:
    correlation = getattr(f, "evidence_correlation", None)
    if correlation is None:
        return None
    if hasattr(correlation, "model_dump"):
        return correlation.model_dump(mode="json")
    if hasattr(correlation, "to_dict"):
        return correlation.to_dict()
    return None


def _evidence_columns(f: Finding) -> dict[str, str]:
    records = _evidence_records(f)
    sources = sorted({str(record.get("upstream_source") or "") for record in records} - {""})
    correlation = _correlation_dict(f) or {}
    unified = _unified_dict(f) or {}
    return {
        "evidence_sources": "; ".join(sources),
        "evidence_independence": "; ".join(
            f"{key}:{value}"
            for key, value in sorted((correlation.get("independence_counts") or {}).items())
        ),
        "contradictions": str(len(correlation.get("contradictions") or [])),
        **{
            name: str((_assessment_dict(f) or {}).get(key) or "")
            for name, key in (
                ("assessment_version", "assessment_version"),
                ("threat_risk_tier", "threat_risk_tier"),
                ("threat_risk_score", "threat_risk_score"),
                ("evidence_confidence_level", "evidence_confidence_level"),
                ("evidence_confidence_score", "evidence_confidence_score"),
                ("primary_threat_tier", "primary_threat_tier"),
                ("assessment_basis", "assessment_basis"),
            )
        },
        "unified_status": str(unified.get("status") or "UNAVAILABLE"),
        "unified_enforcement": str(unified.get("enforcement") or "SHADOW_EXPERIMENTAL"),
        "unified_policy_version": str(unified.get("policy_version") or "unavailable"),
        "unified_calibration_status": str(unified.get("calibration_status") or "BLOCKED"),
        "unified_excluded_evidence": "; ".join(
            str(value) for value in (unified.get("excluded_evidence") or [])[:8]
        ),
        "unified_restrictions": "; ".join(
            str(value) for value in (unified.get("restrictions") or [])[:8]
        ),
        "unified_disagreements": "; ".join(
            str(item.get("kind")) for item in (unified.get("disagreements") or [])[:8]
            if isinstance(item, dict)
        ),
    }


def _assessment_dict(f: Finding) -> dict | None:
    assessment = getattr(f, "threat_assessment", None)
    if assessment is None:
        return None
    if hasattr(assessment, "model_dump"):
        return assessment.model_dump(mode="json")
    if hasattr(assessment, "to_dict"):
        return assessment.to_dict()
    return None


def _unified_dict(f: Finding) -> dict | None:
    """DIE-10 shadow envelope projection; never a scoring or gate input."""
    value = getattr(f, "unified_assessment", None)
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "to_dict"):
        return value.to_dict()
    return None


def _reasons(f: Finding) -> str:
    parts = []
    for s in f.signals:
        provenance = getattr(s, "provenance", "")
        parts.append(f"{s.key}:{s.points}" + (f"[{provenance}]" if provenance else ""))
    return " | ".join(parts)


def _row(f: Finding) -> dict[str, str]:
    facts = f.facts
    impact = getattr(f, "business_impact", None) or {}
    return {
        "domain": f.candidate.domain,
        "ascii_form": f.candidate.ascii_form,
        "registrable": f.candidate.registrable,
        "family": f.candidate.family,
        "technique": f.candidate.technique,
        "importance": f.candidate.importance,
        "weight": str(f.candidate.weight),
        "rule": f.candidate.rule,
        "tier": f.tier,
        "score": str(f.score),
        "similarity_pct": str(f.similarity_pct),
        "mutation_type": f.mutation_type,
        "a_record": "1" if facts and facts.a_records else "0",
        "mx": "1" if facts and facts.mx_records else "0",
        "spf": "1" if facts and facts.spf else "0",
        "dmarc": "1" if facts and facts.dmarc else "0",
        "age_days": str(facts.created_days_ago) if facts and facts.created_days_ago is not None else "",
        "registrar": (facts.registrar if facts and facts.registrar else ""),
        "confidence_score": str(getattr(f, "confidence_score", "") or ""),
        "confidence_level": getattr(f, "confidence_level", "") or "",
        "confidence_factors": "; ".join(getattr(f, "confidence_factors", None) or []),
        "confidence_missing": "; ".join(getattr(f, "confidence_missing", None) or []),
        "impact_level": impact.get("impact_level", "") if isinstance(impact, dict) else "",
        "impact_harm_categories": "; ".join(
            impact.get("harm_categories", []) if isinstance(impact, dict) else []
        ),
        "impact_financial": (
            impact.get("financial_exposure_level", "") if isinstance(impact, dict) else ""
        ),
        "impact_reputation": (
            impact.get("reputation_damage_potential", "") if isinstance(impact, dict) else ""
        ),
        "initial_score": str(getattr(f, "initial_score", "") or ""),
        "initial_tier": getattr(f, "initial_tier", "") or "",
        "facts_source": getattr(facts, "source", "") if facts else "",
        "dns_status": getattr(facts, "dns_status", "") if facts else "",
        "observed_at": (getattr(facts, "observed_at", "") or "") if facts else "",
        "tls_observed_at": (
            getattr(facts, "tls_observed_at", "") or "") if facts else "",
        "inspected": "1" if getattr(f, "inspection", None) else "0",
        "score_capped": "1" if getattr(f, "score_capped", False) else "0",
        "reasons": _reasons(f),
        **{
            name: str((_verification_dict(f) or {}).get(key) or "")
            for name, key in (
                ("verification_observation", "observation"),
                ("verification_disposition", "disposition"),
                ("verification_registration", "registration"),
                ("verification_dns", "dns"),
                ("verification_website", "website"),
                ("verification_intelligence", "intelligence"),
                ("verification_label", "label"),
            )
        },
        **_evidence_columns(f),
    }


def export_csv(findings: Iterable[Finding], *, runtime_mode=None) -> str:
    ordered = sort_findings(findings)
    for finding in ordered:
        require_sink(finding, DownstreamOperation.EXPORT, runtime_mode=runtime_mode)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for f in ordered:
        writer.writerow(_row(f))
    return buf.getvalue()


def export_json(
    findings: Iterable[Finding], brand: str | None = None, *,
    enrichments: Mapping[str, dict] | None = None,
    clusters: Iterable[object] | None = None,
    runtime_mode=None,
) -> str:
    ordered = sort_findings(findings)
    for finding in ordered:
        require_sink(finding, DownstreamOperation.EXPORT, runtime_mode=runtime_mode)
    records = [_finding_to_dict(f, runtime_mode=runtime_mode) for f in ordered]
    if enrichments is not None:
        for domain, enrichment in enrichments.items():
            require_sink(
                enrichment, DownstreamOperation.API_SERIALIZATION, runtime_mode=runtime_mode
            )
        for record in records:
            if record["domain"] in enrichments:
                record["enrichment"] = enrichments[record["domain"]]
    payload = {
        "brand": brand,
        "count": len(ordered),
        "findings": records,
    }
    if clusters is not None:
        for cluster in clusters:
            require_sink(
                cluster, DownstreamOperation.API_SERIALIZATION, runtime_mode=runtime_mode
            )
        payload["clusters"] = [_cluster_dict(cluster) for cluster in clusters]
    return json.dumps(
        payload, indent=2, sort_keys=True, ensure_ascii=False,
        default=_json_default,
    )


def _cluster_dict(cluster) -> dict:
    if hasattr(cluster, "model_dump"):
        try:
            return cluster.model_dump(mode="json")
        except TypeError:
            return cluster.model_dump()
    return dict(cluster)


def _past_ip_record(value) -> dict | list | object:
    """Preserve dictionary records and legacy arrays as their own shapes."""
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (list, tuple)):
        return list(value)
    return value


def _signal_dict(s) -> dict:
    if hasattr(s, "model_dump"):
        return s.model_dump()
    return {
        "key": s.key, "label": s.label, "points": s.points,
        "evidence": s.evidence, "provenance": getattr(s, "provenance", ""),
    }


def _finding_to_dict(f: Finding, *, runtime_mode=None) -> dict:
    # API serialization is a sink in its own right: an alternate serializer
    # must not bypass the display/derive checks applied to the main paths.
    require_sink(f, DownstreamOperation.API_SERIALIZATION, runtime_mode=runtime_mode)
    require_sink(f, DownstreamOperation.DERIVED_INTELLIGENCE, runtime_mode=runtime_mode)
    inspection = getattr(f, "inspection", None)
    if inspection is not None:
        try:
            # mode="json" converts nested datetimes too (screenshot references
            # carry their own timestamp, not only the inspection envelope).
            inspection = inspection.model_dump(mode="json")
        except (AttributeError, TypeError):
            inspection = dict(inspection)
    return {
        "domain": f.candidate.domain,
        "ascii_form": f.candidate.ascii_form,
        "registrable": f.candidate.registrable,
        "family": f.candidate.family,
        "rule": f.candidate.rule,
        "technique": f.candidate.technique,
        "importance": f.candidate.importance,
        "weight": f.candidate.weight,
        "provenance": dict(f.candidate.provenance),
        "tier": f.tier,
        "score": f.score,
        "similarity_pct": f.similarity_pct,
        "mutation_type": f.mutation_type,
        "facts": _facts_dict(f.facts, runtime_mode=runtime_mode),
        "signals": [
            {
                "key": s.key,
                "label": s.label,
                "points": s.points,
                "evidence": s.evidence,
                "provenance": getattr(s, "provenance", ""),
            }
            for s in f.signals
        ],
        "inspection": inspection,
        "confidence_score": getattr(f, "confidence_score", None),
        "confidence_level": getattr(f, "confidence_level", None),
        "confidence_factors": getattr(f, "confidence_factors", None),
        "confidence_missing": getattr(f, "confidence_missing", None),
        "business_impact": getattr(f, "business_impact", None),
        "signal_total": getattr(f, "signal_total", None),
        "score_capped": getattr(f, "score_capped", False),
        "initial_score": getattr(f, "initial_score", None),
        "initial_tier": getattr(f, "initial_tier", None),
        "initial_signals": (
            [_signal_dict(s) for s in getattr(f, "initial_signals", None) or []]
            or None
        ),
        "verification": _verification_dict(f),
        "evidence_observations": _evidence_records(f),
        "evidence_correlation": _correlation_dict(f),
        "verification_budget": getattr(f, "verification_budget", None),
        "threat_assessment": _assessment_dict(f),
        # DIE-10: additive shadow envelope; legacy fields above stay authoritative.
        "unified_assessment": _unified_dict(f),
        "primary_threat_tier": getattr(f, "primary_threat_tier", None),
        "assessment_basis": getattr(f, "assessment_basis", "legacy"),
    }


def _facts_dict(facts, *, runtime_mode=None) -> dict | None:
    if facts is None:
        return None
    # Explicit customer-display sink: provider-labelled facts with missing or
    # forbidden lineage must not reach an API payload or a report helper.
    require_sink(facts, DownstreamOperation.CUSTOMER_DISPLAY, runtime_mode=runtime_mode)
    view = infrastructure_facts_view(facts)
    return {
        "a_records": list(facts.a_records),
        "aaaa_records": list(facts.aaaa_records),
        "mx_records": list(facts.mx_records),
        "ns_records": list(facts.ns_records),
        "spf": facts.spf,
        "dmarc": facts.dmarc,
        "created_days_ago": facts.created_days_ago,
        "registrar": facts.registrar,
        "asn": facts.asn,
        "asn_org": facts.asn_org,
        "country": facts.country,
        "region": facts.region,
        "netblock": facts.netblock,
        "infra_role": facts.infra_role,
        "rdns": facts.rdns,
        "abuse_contact": facts.abuse_contact,
        "past_ips": [_past_ip_record(value) for value in (facts.past_ips or [])],
        "tls": {
            "issuer": facts.tls_issuer,
            "subject_cn": facts.tls_subject,
            "san_list": list(facts.tls_sans),
            "not_before": facts.tls_not_before,
            "not_after": facts.tls_not_after,
            "sha256_prefix": facts.tls_fingerprint,
            "observed_at": getattr(facts, "tls_observed_at", None),
        },
        "source": facts.source,
        "dns_status": getattr(facts, "dns_status", "unknown"),
        "observed_at": getattr(facts, "observed_at", None),
        # Explicit DIE-07A fields. Legacy keys above stay readable but are
        # flagged when they hold registration rather than provider labels.
        "ip": view["ip"],
        "ip_version": view["ip_version"],
        "asn_basis": view["asn_basis"],
        "country_basis": view["country_basis"],
        "network_registration_name": view["network_registration_name"],
        "network_registration_handle": view["network_registration_handle"],
        "network_registration_range": view["network_registration_range"],
        "network_registration_country": view["network_registration_country"],
        "network_registration_org": view["network_registration_org"],
        "provider_asn": view["provider_asn"],
        "provider_asn_org": view["provider_asn_org"],
        "provider_asn_domain": view["provider_asn_domain"],
        "provider_country": view["provider_country"],
        "provider_country_code": view["provider_country_code"],
        "provider_continent": view["provider_continent"],
        "provider_source": view["provider_source"],
        "provider_provenance": view["provider_provenance"],
        "provider_observed_at": view["provider_observed_at"],
        "provider_collected_at": view["provider_collected_at"],
        "ptr_records": list(view["ptr_records"]),
        "license_ref": view["license_ref"],
        "attribution": view["attribution"],
        "legacy_unverified": list(view["legacy_unverified"]),
        "conflicts": list(view["conflicts"]),
    }


def _recipient(channel: str, f: Finding) -> str:
    facts = f.facts
    view = infrastructure_facts_view(facts)
    org = view["provider_asn_org"] or view["asn_org"] or "unknown"
    contact = facts.abuse_contact if facts else None
    return {
        "Domain Registrar": f"Registrar contact candidate — {facts.registrar if facts else 'unknown'} (verify independently)",
        "Hosting Provider": (
            f"Network operator candidate — {org} (label basis: {view['asn_basis']}; "
            f"not a verified abuse desk; contact hint: {contact or 'N/A'})"
        ),
        "Google Safe Browsing": "Google Safe Browsing — https://safebrowsing.google.com/",
        "Microsoft Defender SmartScreen": "Microsoft — https://www.microsoft.com/wdsi/support/report-unsafe-site",
        "APWG": "APWG eCrime Exchange — https://apwg.org/reportphishing/",
        "National CERT / CSIRT": "National CERT/CSIRT abuse intake",
    }.get(channel, channel)


def generate_takedown_report(
    f: Finding, channel: str = "Domain Registrar", *, runtime_mode=None
) -> str:
    require_sink(f, DownstreamOperation.REPORT_GENERATION, runtime_mode=runtime_mode)
    facts = f.facts
    view = infrastructure_facts_view(facts)
    verification = _verification_dict(f)
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    evidence = "\n".join(
        f"  - {s.label} (+{s.points})" + (f" — {s.evidence}" if s.evidence else "")
        for s in f.signals
    )
    assessment = _assessment_dict(f) or {}
    shadow = _unified_dict(f) or {}
    escalate = (
        assessment.get("threat_risk_tier") in {"HIGH", "CRITICAL"}
        or any(
            item.get("category") in {"SUSPICIOUS_BEHAVIOR", "REPORTED_ABUSE"}
            for item in assessment.get("contributions") or []
        )
    )
    requested_action = (
        "  1. Suspend or sinkhole the domain pending abuse review.\n"
        "  2. Preserve registration, DNS, and TLS records for the retention period.\n"
        "  3. Confirm receipt and provide a case reference."
        if escalate else
        "  No takedown is justified by the current evidence. Continue monitoring\n"
        "  and re-verify if new observations appear."
    )
    return f"""PROTEUS TAKEDOWN REQUEST
========================================
Generated (UTC): {now}
Channel: {channel}
Recipient: {_recipient(channel, f)}

TARGET
  Domain:            {f.candidate.domain}
  ASCII / Punycode:  {f.candidate.ascii_form}
  Registrable:       {f.candidate.registrable}
  Technique:         {f.candidate.technique} ({f.candidate.importance}, weight {f.candidate.weight}/100)
  Mutation type:     {f.mutation_type}
  Name similarity:   {f.similarity_pct}%
  Risk tier:         {f.tier} (score {f.score}/100)

HOSTING & REGISTRATION
  Registrar:         {facts.registrar if facts else 'N/A'}
  Domain age:        {f'{facts.created_days_ago} days' if facts and facts.created_days_ago is not None else 'N/A'}
  A records:         {', '.join(facts.a_records) if facts and facts.a_records else 'N/A'}
  MX records:        {', '.join(facts.mx_records) if facts and facts.mx_records else 'N/A'}
  NS records:        {', '.join(facts.ns_records) if facts and facts.ns_records else 'N/A'}
  ASN (provider):    {view['provider_asn'] or 'N/A'}
  ASN org (provider):{view['provider_asn_org'] or 'N/A'} ({view['asn_basis']})
  ASN domain:        {view['provider_asn_domain'] or 'N/A'}
  Legacy ASN/org:    {facts.asn if facts else 'N/A'} / {facts.asn_org if facts else 'N/A'} (unverified unless provider-labelled)
  IP:                {view['ip'] or 'N/A'} (IPv{view['ip_version'] or '?'})
  Netblock:          {facts.netblock if facts else 'N/A'}
  Registration name: {view['network_registration_name'] or 'N/A'} (not an ASN org or site owner)
  Registration range:{view['network_registration_range'] or 'N/A'}
  Registration ctry: {facts.country if facts else 'N/A'} (not a physical server location)
  Provider country:  {view['provider_country'] or view['provider_country_code'] or 'N/A'}; continent: {view['provider_continent'] or 'N/A'}
  Provider observed: {view['provider_observed_at'] or 'UNKNOWN'}; collected: {view['provider_collected_at'] or 'N/A'}
  Infra role:        {facts.infra_role if facts else 'N/A'}
  rDNS:              {facts.rdns if facts else 'N/A'}
  Contact hint:      {facts.abuse_contact if facts else 'N/A'} (verify independently; not a confirmed abuse desk)
  Attribution:       {view['attribution'] or 'N/A'}

TLS
  Issuer:            {facts.tls_issuer if facts else 'N/A'}
  Subject CN:        {facts.tls_subject if facts else 'N/A'}
  SANs:              {', '.join(facts.tls_sans) if facts and facts.tls_sans else 'N/A'}
  Valid from:        {facts.tls_not_before if facts else 'N/A'}
  Valid to:          {facts.tls_not_after if facts else 'N/A'}
  SHA-256 prefix:    {facts.tls_fingerprint if facts else 'N/A'}

VERIFICATION (CP9.1B)
  Observation:       {(verification or {}).get('observation', 'NOT RECORDED')}
  Registration:      {(verification or {}).get('registration', 'UNKNOWN')}
  DNS:               {(verification or {}).get('dns', 'UNKNOWN')}
  Website:           {(verification or {}).get('website', 'NOT CHECKED')}
  Intelligence:      {(verification or {}).get('intelligence', 'UNAVAILABLE')}
  Provenance:        {(verification or {}).get('provenance', 'unknown')}
  Summary:           {(verification or {}).get('label', 'Legacy finding — verification not recorded')}

RISK ASSESSMENT ({( _assessment_dict(f) or {}).get('assessment_version', 'legacy')})
  Threat risk:       {(_assessment_dict(f) or {}).get('threat_risk_tier', 'UNDETERMINED')} ({(_assessment_dict(f) or {}).get('threat_risk_score', 0)} provisional points)
  Evidence confidence: {(_assessment_dict(f) or {}).get('evidence_confidence_level', 'INSUFFICIENT')}
  Limitations:       {'; '.join((_assessment_dict(f) or {}).get('limitations') or []) or 'none stated'}
SHADOW ASSESSMENT ({(shadow.get('enforcement') or 'SHADOW_EXPERIMENTAL')}; not an authority)
  Status:            {shadow.get('status') or 'UNAVAILABLE'}
  Policy version:    {shadow.get('policy_version') or 'unavailable'}
  Calibration:       {shadow.get('calibration_status') or 'BLOCKED'}
  Excluded evidence: {'; '.join(str(value) for value in (shadow.get('excluded_evidence') or [])[:8]) or 'none'}
  Restrictions:      {'; '.join(str(value) for value in (shadow.get('restrictions') or [])[:8]) or 'none'}
  Disagreements:     {'; '.join(str(item.get('kind')) for item in (shadow.get('disagreements') or [])[:8] if isinstance(item, dict)) or 'none'}
  This section is experimental, uncalibrated and generated no action.

EVIDENCE (explainable signals)
{evidence}

REQUESTED ACTION
{requested_action}

LEGAL / SAFETY NOTE
  This report is generated from defensive brand-protection analysis.
  All telemetry is fixture-derived unless explicitly tagged LIVE PUBLIC.
  No unauthorized access, scanning, or payload interaction was performed.

Signature: PROTEUS / Lookalike Sentinel — automated brand protection
"""


def generate_misp_event(f: Finding, *, runtime_mode=None) -> dict:
    require_sink(f, DownstreamOperation.REPORT_GENERATION, runtime_mode=runtime_mode)
    facts = f.facts
    verification = _verification_dict(f) or {}
    attributes = [
        {"type": "domain", "category": "Network activity", "to_ids": True, "value": f.candidate.domain},
        {"type": "domain", "category": "Network activity", "to_ids": True, "value": f.candidate.ascii_form},
    ]
    if facts:
        for ip in facts.a_records:
            attributes.append({"type": "ip-dst", "category": "Network activity", "to_ids": True, "value": ip})
        if facts.asn:
            view = infrastructure_facts_view(facts)
            attributes.append({
                "type": "AS", "category": "Network activity", "to_ids": False,
                "value": facts.asn,
                "comment": (
                    f"ASN label ({view['asn_basis']}); not site ownership. "
                    + (view["attribution"] or "")
                ).strip(),
            })
            if view["license_ref"]:
                attributes.append({
                    "type": "text", "category": "Network activity", "to_ids": False,
                    "value": view["attribution"] or view["license_ref"],
                    "comment": f"license_ref: {view['license_ref']}",
                })
        if facts.tls_fingerprint and facts.tls_fingerprint != "N/A":
            attributes.append({
                "type": "x509-fingerprint-sha256",
                "category": "Network activity",
                "to_ids": False,
                "value": facts.tls_fingerprint.replace(":", ""),
            })
    return {
        "Event": {
            "info": f"PROTEUS lookalike: {f.candidate.domain} — {f.candidate.technique} ({f.tier} {f.score})",
            "distribution": "0",
            "threat_level_id": "1" if f.tier == "CRITICAL" else "2",
            "analysis": "1",
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "published": False,
            "Attribute": attributes,
            "Tag": [
                {"name": "brand-abuse"},
                {"name": "lookalike-domain"},
                {"name": f"technique:{f.candidate.technique}"},
                {"name": f"tier:{f.tier.lower()}"},
                {"name": "verification:" + str(verification.get("observation") or "LEGACY_UNKNOWN")},
                {"name": "provenance:" + str(verification.get("provenance") or "unknown")},
                {"name": "assessment:" + str((_assessment_dict(f) or {}).get("assessment_version") or "legacy")},
                {"name": "threat-tier:" + str((_assessment_dict(f) or {}).get("threat_risk_tier") or "UNDETERMINED").lower()},
                {"name": "unified-enforcement:" + str((_unified_dict(f) or {}).get("enforcement") or "SHADOW_EXPERIMENTAL").lower()},
                {"name": "unified-policy:" + str((_unified_dict(f) or {}).get("policy_version") or "unavailable")},
                {"name": "unified-calibration:" + str((_unified_dict(f) or {}).get("calibration_status") or "BLOCKED").lower()},
                {"name": "tlp:amber"},
            ],
        }
    }
