"""DIE-07C: provider-policy verification gaps at real downstream sinks.

Offline only: no live request, credential, Neon/DB access, provider activation
or scoring path. Every check below calls the actual exporter, report,
serialization or AI-context function with a controlled evidence record, so a
policy helper that is never wired into a sink cannot make a test pass.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from core import ai_analyst as ai
from core.enrichment.infrastructure import (
    IPINFO_LITE_ATTRIBUTION,
    IPINFO_LITE_LICENSE_REF,
)
from core.exporters import (
    _facts_dict,
    _finding_to_dict,
    export_csv,
    export_json,
    generate_misp_event,
    generate_takedown_report,
)
from core.models import DnsFacts
from core.providers import ReasonCode
from core.providers.enforcement import (
    DownstreamOperation,
    EnforcementReason,
    ProviderPolicyViolation,
    RuntimeMode,
    attribution_lines,
    guard_collection,
    guard_derived_intelligence,
    guard_external_ai,
    guard_persistent_cache,
    guard_postgres_persistence,
    guard_transformation,
)

TEST = RuntimeMode.CONTROLLED_TEST
PROD = RuntimeMode.COMMERCIAL_PRODUCTION
DNSNIFFER_LICENSE = "dnsniffer_public_research_api_v1"
WHOISFREAKS_LICENSE = "whoisfreaks-evaluation-requires-agreement"
WEB_RISK_LICENSE = "google_web_risk-excluded-by-policy"
WHOISJSON_LICENSE = "whoisjson-commercial-saas-terms"
VIRUSTOTAL_LICENSE = "virustotal-community-public-api"


@dataclass(frozen=True)
class ProviderFacts(DnsFacts):
    """Facts carrying explicit provider lineage fields the production owner wires in."""

    license_ref: str | None = None
    attribution: str | None = None
    capability: str | None = None
    provider_id: str | None = None
    provider_source: str | None = None
    provider_asn_org: str | None = None
    provider_asn: str | None = None
    tenant_id: str | None = None
    derived_from: tuple[str, ...] = ()
    transform_id: str | None = None


CANDIDATE = SimpleNamespace(
    domain="brand-login.example", ascii_form="brand-login.example",
    registrable="brand-login.example", family="typosquatting", rule="omission",
    technique="omission", importance="high", weight=80, provenance={},
)


def facts(license_ref=None, *, capability="IP_GEOLOCATION", **overrides):
    values = dict(
        a_records=("1.1.1.1",), source="LIVE PUBLIC", dns_status="resolved",
        asn="AS15169", asn_org="Google LLC",
        license_ref=license_ref,
        attribution=IPINFO_LITE_ATTRIBUTION if license_ref == IPINFO_LITE_LICENSE_REF else None,
        provider_source="ipinfo:lite" if license_ref == IPINFO_LITE_LICENSE_REF else None,
        provider_asn_org="Google LLC" if license_ref else None,
        capability=capability,
    )
    values.update(overrides)
    return ProviderFacts(**values)


def finding(record, **overrides):
    values = dict(
        brand="brand", candidate=CANDIDATE, facts=record, signals=(),
        tier="WATCH", score=5, similarity_pct=91, mutation_type="omission",
        inspection=None, score_capped=False, confidence_score=None,
        confidence_level=None, confidence_factors=(), confidence_missing=(),
        business_impact=None, initial_score=None, initial_tier=None,
        initial_signals=(), verification=None, verification_budget=None,
        evidence_observations=(), evidence_correlation=None,
        threat_assessment=None, primary_threat_tier=None, assessment_basis="legacy",
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def ai_finding(record, **overrides):
    values = dict(
        domain="brand-login.example", brand="brand", score=5, tier="WATCH",
        status="LIVE INFRA", similarity_pct=91, mutation_type="omission",
        signals=[], candidate={"domain": "brand-login.example", "technique": "omission"},
        facts={
            "source": record.source,
            "dns_status": record.dns_status,
            "a_records": list(record.a_records or ()),
            "license_ref": record.license_ref,
            "attribution": record.attribution,
            "capability": record.capability,
            "provider_id": record.provider_id,
            "provider_source": record.provider_source,
            "provider_asn_org": record.provider_asn_org,
            "tenant_id": record.tenant_id,
            "derived_from": list(record.derived_from or ()),
            "transform_id": record.transform_id,
            "past_ips": list(record.past_ips or ()),
        },
        inspection=None, dna=None, drift_data=None, confidence_missing=[],
    )
    values.update(overrides)
    return values


def denial(call, *args, **kwargs):
    with pytest.raises(ProviderPolicyViolation) as exc:
        call(*args, **kwargs)
    return exc.value.decision


def clear_runtime(monkeypatch):
    monkeypatch.delenv("PROTEUS_RUNTIME_MODE", raising=False)
    monkeypatch.delenv("PROTEUS_ENV", raising=False)


def no_external_model(monkeypatch):
    async def forbidden(*args, **kwargs):
        pytest.fail("an external AI request was attempted")

    monkeypatch.setattr(ai, "_generate", forbidden)


# --- runtime classification at real sinks -----------------------------------

def test_missing_runtime_never_grants_research_permissions_at_sinks(monkeypatch):
    clear_runtime(monkeypatch)
    dnsniffer = facts(DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION")
    decision = guard_collection(dnsniffer)
    assert decision.denied
    assert decision.reason_code is EnforcementReason.RUNTIME_MODE_DENIED
    assert denial(export_json, [finding(dnsniffer)], runtime_mode=None).reason_code is EnforcementReason.RUNTIME_MODE_DENIED
    assert denial(export_csv, [finding(dnsniffer)], runtime_mode=None).reason_code is EnforcementReason.RUNTIME_MODE_DENIED
    assert denial(generate_takedown_report, finding(dnsniffer), runtime_mode=None).reason_code is EnforcementReason.RUNTIME_MODE_DENIED

    sslmate = facts("sslmate-evaluation-terms", capability="CERTIFICATE_TRANSPARENCY")
    assert guard_collection(sslmate).reason_code is ReasonCode.RESEARCH_ONLY_IN_COMMERCIAL

    # Already-cleared commercial evidence is not silently downgraded or lost.
    ipinfo = facts(IPINFO_LITE_LICENSE_REF)
    payload = json.loads(export_json([finding(ipinfo)], runtime_mode=None))
    assert IPINFO_LITE_ATTRIBUTION in json.dumps(payload)


def test_invalid_runtime_denies_serialization_report_and_ai(monkeypatch):
    monkeypatch.setenv("PROTEUS_ENV", "not-a-runtime-mode")
    record = facts(IPINFO_LITE_LICENSE_REF)
    for call in (
        lambda: _finding_to_dict(finding(record)),
        lambda: _facts_dict(record),
        lambda: export_json([finding(record)]),
        lambda: generate_misp_event(finding(record)),
    ):
        assert denial(call).reason_code is EnforcementReason.UNKNOWN_RUNTIME_MODE

    no_external_model(monkeypatch)

    async def run():
        return await ai.explain_domain(
            client_key="die07c-invalid-runtime", domain="brand-login.example",
            finding=ai_finding(record), question=None, history=[],
        )

    with pytest.raises(ProviderPolicyViolation) as exc:
        asyncio.run(run())
    assert exc.value.decision.reason_code is EnforcementReason.UNKNOWN_RUNTIME_MODE


# --- provider statuses through real operations ------------------------------

def test_research_only_collection_and_dnsniffer_commercial_block():
    sslmate = facts("sslmate-evaluation-terms", capability="CERTIFICATE_TRANSPARENCY")
    assert guard_collection(sslmate, runtime_mode=TEST).allow
    assert guard_collection(sslmate, runtime_mode=PROD).reason_code is ReasonCode.RESEARCH_ONLY_IN_COMMERCIAL

    dnsniffer = facts(DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION")
    assert guard_collection(dnsniffer, runtime_mode=TEST).allow
    assert guard_transformation(dnsniffer, runtime_mode=TEST).allow
    for call in (
        lambda: export_json([finding(dnsniffer)], runtime_mode=PROD),
        lambda: export_csv([finding(dnsniffer)], runtime_mode=PROD),
        lambda: _facts_dict(dnsniffer, runtime_mode=PROD),
        lambda: generate_takedown_report(finding(dnsniffer), runtime_mode=PROD),
        lambda: generate_misp_event(finding(dnsniffer), runtime_mode=PROD),
    ):
        assert denial(call).reason_code is EnforcementReason.RUNTIME_MODE_DENIED


def test_whoisfreaks_deferred_and_web_risk_excluded_at_real_sinks():
    whoisfreaks = facts(WHOISFREAKS_LICENSE, capability="NEW_REGISTRATION")
    assert denial(_facts_dict, whoisfreaks, runtime_mode=PROD).reason_code is ReasonCode.DEFERRED_NO_PRODUCTION
    assert denial(export_json, [finding(whoisfreaks)], runtime_mode=PROD).reason_code is ReasonCode.DEFERRED_NO_PRODUCTION
    assert denial(export_json, [finding(whoisfreaks)], runtime_mode=TEST).reason_code is ReasonCode.OPERATION_NOT_PERMITTED

    web_risk = facts(WEB_RISK_LICENSE, capability="WEB_RISK")
    for mode in (TEST, PROD):
        assert denial(_facts_dict, web_risk, runtime_mode=mode).reason_code is ReasonCode.EXCLUDED_PROVIDER
        assert denial(export_json, [finding(web_risk)], runtime_mode=mode).reason_code is ReasonCode.EXCLUDED_PROVIDER


def test_restricted_provider_denies_persistence_and_export():
    record = facts(VIRUSTOTAL_LICENSE, capability="DOMAIN_REPUTATION")
    for guard in (guard_persistent_cache, guard_postgres_persistence):
        assert guard(record, runtime_mode=PROD).reason_code is ReasonCode.RESTRICTED_IN_COMMERCIAL
    assert denial(export_csv, [finding(record)], runtime_mode=PROD).reason_code is ReasonCode.RESTRICTED_IN_COMMERCIAL

    whoisjson = facts(WHOISJSON_LICENSE, capability="WHOIS_LOOKUP")
    assert denial(generate_misp_event, finding(whoisjson), runtime_mode=PROD).reason_code is ReasonCode.OPERATION_NOT_PERMITTED
    assert denial(export_json, [finding(whoisjson)], runtime_mode=PROD).reason_code is ReasonCode.OPERATION_NOT_PERMITTED


# --- provenance laundering ---------------------------------------------------

def test_removed_license_with_retained_labels_denied_at_serializations():
    laundered = facts(None, provider_source="ipinfo:lite", provider_asn_org="Google LLC")
    for call in (
        lambda: _facts_dict(laundered, runtime_mode=PROD),
        lambda: export_json([finding(laundered)], runtime_mode=PROD),
        lambda: generate_takedown_report(finding(laundered), runtime_mode=PROD),
        lambda: generate_misp_event(finding(laundered), runtime_mode=PROD),
    ):
        assert denial(call).reason_code is EnforcementReason.INCOMPLETE_LINEAGE


def test_conflicting_source_identities_denied_at_export():
    copied = facts(DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION", provider_id="native_dns")
    decision = denial(export_json, [finding(copied)], runtime_mode=PROD)
    assert decision.reason_code is EnforcementReason.PROVENANCE_MISMATCH
    assert decision.operation is DownstreamOperation.EXPORT

    conflicted = facts(
        license_ref="whoisjson-terms", provider_id="ipinfo_lite",
        capability="WHOIS_LOOKUP",
    )
    assert denial(_facts_dict, conflicted, runtime_mode=PROD).reason_code is EnforcementReason.PROVENANCE_MISMATCH


def test_cache_reuse_without_lineage_denied_at_display():
    cached = facts(None, source="ipinfo:lite", asn_org="Google LLC")
    assert denial(_facts_dict, cached, runtime_mode=PROD).reason_code is EnforcementReason.INCOMPLETE_LINEAGE


def test_historical_past_ip_provider_records_denied_at_real_sinks():
    dnsniffer_past = {"ip": "8.8.8.8", "seen": "2025-01-01",
                      "license_ref": DNSNIFFER_LICENSE,
                      "capability": "DOMAIN_REGISTRATION",
                      "provider_asn_org": "Google LLC"}
    record = facts(None, past_ips=(dnsniffer_past,))
    for call in (
        lambda: _facts_dict(record, runtime_mode=PROD),
        lambda: export_json([finding(record)], runtime_mode=PROD),
        lambda: generate_takedown_report(finding(record), runtime_mode=PROD),
        lambda: generate_misp_event(finding(record), runtime_mode=PROD),
    ):
        assert denial(call).reason_code is EnforcementReason.RUNTIME_MODE_DENIED

    unlabelled_past = {"ip": "8.8.8.8", "provider_asn_org": "Google LLC"}
    record = facts(None, past_ips=(unlabelled_past,))
    assert denial(_facts_dict, record, runtime_mode=PROD).reason_code is EnforcementReason.INCOMPLETE_LINEAGE


def test_provider_labels_in_signal_dicts_denied_at_alternate_serialization():
    signal = SimpleNamespace(
        key="provider-derived", label="derived", points=1,
        evidence="AS15169", provenance="upstream",
        license_ref=DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION",
        provider_asn_org="Google LLC",
    )
    record = facts(None)
    assert denial(export_json, [finding(record, signals=(signal,))], runtime_mode=PROD).reason_code is EnforcementReason.RUNTIME_MODE_DENIED
    assert denial(_finding_to_dict, finding(record, signals=(signal,)), runtime_mode=PROD).reason_code is EnforcementReason.RUNTIME_MODE_DENIED


# --- external AI and derived data -------------------------------------------

@pytest.mark.parametrize("license_ref, capability, reason", [
    (IPINFO_LITE_LICENSE_REF, "IP_GEOLOCATION", ReasonCode.OPERATION_NOT_PERMITTED),
    (WHOISJSON_LICENSE, "WHOIS_LOOKUP", ReasonCode.OPERATION_NOT_PERMITTED),
    (DNSNIFFER_LICENSE, "DOMAIN_REGISTRATION", EnforcementReason.RUNTIME_MODE_DENIED),
    (WHOISFREAKS_LICENSE, "NEW_REGISTRATION", ReasonCode.OPERATION_NOT_PERMITTED),
])
def test_explain_domain_never_forwards_provider_records(monkeypatch, license_ref, capability, reason):
    no_external_model(monkeypatch)
    row = ai_finding(facts(license_ref, capability=capability))

    async def run():
        return await ai.explain_domain(
            client_key=f"die07c-ai-{license_ref}", domain="brand-login.example",
            finding=row, question=None, history=[], runtime_mode=PROD,
        )

    with pytest.raises(ProviderPolicyViolation) as exc:
        asyncio.run(run())
    assert exc.value.decision.operation is DownstreamOperation.EXTERNAL_AI
    assert exc.value.decision.reason_code is reason


def test_explain_domain_denies_provider_labels_hidden_in_past_ips(monkeypatch):
    no_external_model(monkeypatch)
    row = ai_finding(facts(None, past_ips=({"license_ref": DNSNIFFER_LICENSE,
                                           "capability": "DOMAIN_REGISTRATION"},)))

    async def run():
        return await ai.explain_domain(
            client_key="die07c-ai-past", domain="brand-login.example",
            finding=row, question=None, history=[], runtime_mode=PROD,
        )

    with pytest.raises(ProviderPolicyViolation) as exc:
        asyncio.run(run())
    assert exc.value.decision.operation is DownstreamOperation.EXTERNAL_AI


def test_derived_data_restrictions_and_attribution_preserved():
    dnsniffer = facts(DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION")
    decision = guard_derived_intelligence(dnsniffer, runtime_mode=TEST)
    assert decision.denied and decision.reason_code is ReasonCode.OPERATION_NOT_PERMITTED
    assert denial(_finding_to_dict, finding(dnsniffer), runtime_mode=PROD).reason_code is EnforcementReason.RUNTIME_MODE_DENIED

    ipinfo = facts(IPINFO_LITE_LICENSE_REF)
    decision = guard_derived_intelligence(ipinfo, runtime_mode=PROD)
    assert decision.allow
    assert "ATTRIBUTION_REQUIRED" in decision.conditions and "SHARE_ALIKE" in decision.conditions

    payload = json.loads(export_json([finding(ipinfo)], brand="brand", runtime_mode=PROD))
    exported = payload["findings"][0]["facts"]
    assert exported["license_ref"] == IPINFO_LITE_LICENSE_REF
    assert IPINFO_LITE_ATTRIBUTION in exported["attribution"]
    report = generate_takedown_report(finding(ipinfo), runtime_mode=PROD)
    assert IPINFO_LITE_ATTRIBUTION in report
    misp = generate_misp_event(finding(ipinfo), runtime_mode=PROD)
    assert any(IPINFO_LITE_ATTRIBUTION in str(item) for item in misp["Event"]["Attribute"])
    assert any("IPinfo Lite" in line for line in attribution_lines(ipinfo, runtime_mode=PROD))


def test_permitted_native_evidence_is_unaffected_by_provider_gates():
    native = DnsFacts(a_records=("1.1.1.1",), asn_org="GOGL", source="LIVE PUBLIC")
    assert json.loads(export_json([finding(native)], brand="brand", runtime_mode=PROD))["count"] == 1
    assert "domain" in export_csv([finding(native)], runtime_mode=PROD)
    assert "PROTEUS TAKEDOWN REQUEST" in generate_takedown_report(finding(native), runtime_mode=PROD)
    assert _facts_dict(native, runtime_mode=PROD)["asn_org"] == "GOGL"
    # Native evidence has no provider licence to forward; it is not blocked.
    assert guard_external_ai(native, runtime_mode=PROD).allow
