"""DIE-07B: policy enforcement at real application sinks (offline).

Every check below goes through the actual exporter/report/AI-context function
that production calls, with controlled provider records. No live request,
credential, Neon/DB access, provider activation or scoring path is used.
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
from core.models import Candidate, DnsFacts, Finding, Signal
from core.providers import ReasonCode
from core.providers.enforcement import (
    DownstreamOperation,
    EnforcementReason,
    ProviderPolicyViolation,
    RuntimeMode,
    _OPERATION_MAP,
    attribution_lines,
    enforce_sink,
    guard_collection,
    guard_derived_intelligence,
    guard_external_ai,
    guard_export,
    guard_in_memory_cache,
    guard_persistent_cache,
    guard_postgres_persistence,
    guard_report_generation,
    guard_transformation,
)

PROD = RuntimeMode.COMMERCIAL_PRODUCTION
TEST = RuntimeMode.CONTROLLED_TEST
DNSNIFFER_LICENSE = "dnsniffer_public_research_api_v1"
WHOISJSON_LICENSE = "whoisjson-commercial-saas-terms"
WHOISFREAKS_LICENSE = "whoisfreaks-evaluation-requires-agreement"
WEB_RISK_LICENSE = "google_web_risk-excluded-by-policy"
VIRUSTOTAL_LICENSE = "virustotal-community-public-api"


@dataclass(frozen=True)
class ProviderFacts(DnsFacts):
    """DnsFacts plus the explicit provider lineage fields the owner wires in."""

    provider_asn: str | None = None
    provider_asn_org: str | None = None
    provider_asn_domain: str | None = None
    provider_country: str | None = None
    provider_country_code: str | None = None
    provider_continent: str | None = None
    provider_source: str | None = None
    provider_observed_at: str | None = None
    provider_collected_at: str | None = None
    license_ref: str | None = None
    attribution: str | None = None
    capability: str | None = None
    evidence_type: str | None = None
    provider_id: str | None = None
    tenant_id: str | None = None


CANDIDATE = Candidate(
    domain="brand-login.example",
    ascii_form="brand-login.example",
    registrable="brand-login.example",
    family="typosquatting",
    rule="omission",
    technique="omission",
)
SIGNALS = (Signal("similarity", "name similarity", 5, provenance="lexical"),)


def provider_facts(license_ref=None, *, capability="IP_GEOLOCATION", **overrides):
    values = dict(
        a_records=("1.1.1.1",),
        source="LIVE PUBLIC",
        dns_status="resolved",
        asn="AS15169",
        asn_org="Google LLC",
        license_ref=license_ref,
        attribution=IPINFO_LITE_ATTRIBUTION if license_ref == IPINFO_LITE_LICENSE_REF else None,
        provider_asn="AS15169" if license_ref else None,
        provider_asn_org="Google LLC" if license_ref else None,
        provider_source="ipinfo:lite" if license_ref == IPINFO_LITE_LICENSE_REF else None,
        capability=capability,
        evidence_type="ip_geolocation",
    )
    values.update(overrides)
    return ProviderFacts(**values)


def finding(facts=None, **overrides):
    base = Finding(
        brand="brand",
        candidate=CANDIDATE,
        facts=facts,
        signals=SIGNALS,
        tier="WATCH",
    )
    values = dict(
        brand=base.brand,
        candidate=base.candidate,
        facts=facts,
        signals=base.signals,
        tier=base.tier,
        score=base.score,
        similarity_pct=91,
        mutation_type="omission",
        inspection=None,
        score_capped=False,
        confidence_score=None,
        confidence_level=None,
        confidence_factors=(),
        confidence_missing=(),
        business_impact=None,
        initial_score=None,
        initial_tier=None,
        initial_signals=(),
        verification=None,
        verification_budget=None,
        evidence_observations=(),
        evidence_correlation=None,
        threat_assessment=None,
        primary_threat_tier=None,
        assessment_basis="legacy",
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def ai_finding(facts, **overrides):
    """Finding payload as the AI endpoint actually receives it (a dict)."""
    values = dict(
        domain="brand-login.example",
        brand="brand",
        score=5,
        tier="WATCH",
        status="LIVE INFRA",
        similarity_pct=91,
        mutation_type="omission",
        signals=[],
        candidate={
            "domain": "brand-login.example",
            "ascii_form": "brand-login.example",
            "technique": "omission",
        },
        facts=facts,
        inspection=None,
        dna=None,
        drift_data=None,
        confidence_missing=[],
    )
    values.update(overrides)
    return values


def ai_facts(facts):
    return {
        "source": facts.source,
        "dns_status": facts.dns_status,
        "a_records": list(facts.a_records),
        "license_ref": getattr(facts, "license_ref", None),
        "attribution": getattr(facts, "attribution", None),
        "capability": getattr(facts, "capability", None),
        "provider_asn": getattr(facts, "provider_asn", None),
        "provider_asn_org": getattr(facts, "provider_asn_org", None),
        "provider_source": getattr(facts, "provider_source", None),
        "provider_country": getattr(facts, "provider_country", None),
        "provider_id": getattr(facts, "provider_id", None),
        "tenant_id": getattr(facts, "tenant_id", None),
    }


def denial(callable_, *args, **kwargs):
    with pytest.raises(ProviderPolicyViolation) as exc:
        callable_(*args, **kwargs)
    return exc.value.decision


# --- all eleven operations are separate gates --------------------------------

def test_eleven_downstream_operations_are_independently_mapped_and_enforced():
    dnsniffer = provider_facts(DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION")
    allowed_in_research = {
        DownstreamOperation.EXTERNAL_COLLECTION,
        DownstreamOperation.RESPONSE_TRANSFORMATION,
    }
    for operation in DownstreamOperation:
        decision = enforce_sink(dnsniffer, operation, runtime_mode=TEST)
        assert decision.denied is (operation not in allowed_in_research), operation
        assert decision.policy_operation is _OPERATION_MAP[operation]
    # Commercial use blocks even the two research cells.
    for operation in DownstreamOperation:
        assert enforce_sink(dnsniffer, operation, runtime_mode=PROD).denied, operation


def test_collection_grant_does_not_authorize_storage_export_or_ai():
    record = provider_facts(DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION")
    assert guard_collection(record, runtime_mode=TEST).allow
    assert guard_transformation(record, runtime_mode=TEST).allow
    for guard in (
        guard_in_memory_cache, guard_persistent_cache,
        guard_postgres_persistence, guard_export, guard_report_generation,
        guard_external_ai, guard_derived_intelligence,
    ):
        decision = guard(record, runtime_mode=TEST)
        assert decision.denied
        assert decision.reason_code is ReasonCode.OPERATION_NOT_PERMITTED


def test_cache_persistence_and_report_guards_deny_restricted_records():
    limits = [
        (WHOISFREAKS_LICENSE, "NEW_REGISTRATION", ReasonCode.DEFERRED_NO_PRODUCTION),
        (WEB_RISK_LICENSE, "WEB_RISK", ReasonCode.EXCLUDED_PROVIDER),
        (VIRUSTOTAL_LICENSE, "DOMAIN_REPUTATION", ReasonCode.RESTRICTED_IN_COMMERCIAL),
        (DNSNIFFER_LICENSE, "DOMAIN_REGISTRATION", EnforcementReason.RUNTIME_MODE_DENIED),
    ]
    for license_ref, capability, reason in limits:
        record = provider_facts(license_ref, capability=capability)
        for guard in (guard_persistent_cache, guard_postgres_persistence, guard_report_generation):
            assert guard(record, runtime_mode=PROD).reason_code is reason


# --- real exporter sinks ------------------------------------------------------

def test_export_json_denies_whoisjson_raw_export():
    record = provider_facts(WHOISJSON_LICENSE, capability="WHOIS_LOOKUP")
    decision = denial(export_json, [finding(record)], brand="brand", runtime_mode=PROD)
    assert decision.operation is DownstreamOperation.EXPORT
    assert decision.reason_code is ReasonCode.OPERATION_NOT_PERMITTED
    assert decision.provider_id == "whoisjson"


def test_export_csv_denies_restricted_provider_record():
    record = provider_facts(DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION")
    decision = denial(export_csv, [finding(record)], runtime_mode=PROD)
    assert decision.operation is DownstreamOperation.EXPORT
    assert decision.reason_code is EnforcementReason.RUNTIME_MODE_DENIED


def test_alternate_serializers_deny_restricted_provider_record():
    record = provider_facts(DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION")
    row = finding(record)
    assert denial(_finding_to_dict, row, runtime_mode=PROD).operation is DownstreamOperation.API_SERIALIZATION
    assert denial(_facts_dict, record, runtime_mode=PROD).operation is DownstreamOperation.CUSTOMER_DISPLAY


def test_report_helpers_deny_whoisjson_egress():
    record = provider_facts(WHOISJSON_LICENSE, capability="WHOIS_LOOKUP")
    row = finding(record)
    for helper in (generate_takedown_report, generate_misp_event):
        decision = denial(helper, row, runtime_mode=PROD)
        assert decision.operation is DownstreamOperation.REPORT_GENERATION
        assert decision.reason_code is ReasonCode.OPERATION_NOT_PERMITTED


def test_ordinary_facts_are_unaffected_by_sink_guards():
    facts = DnsFacts(a_records=("1.1.1.1",), asn_org="GOGL", source="LIVE PUBLIC")
    row = finding(facts)
    assert json.loads(export_json([row], brand="brand"))["count"] == 1
    assert "domain" in export_csv([row])
    assert "PROTEUS TAKEDOWN REQUEST" in generate_takedown_report(row)
    assert _facts_dict(facts)["asn_org"] == "GOGL"


# --- provenance laundering ----------------------------------------------------

def test_ipinfo_value_in_generic_field_without_license_is_denied():
    laundered = provider_facts(
        None, capability="IP_GEOLOCATION",
        asn_org="Google LLC", provider_asn_org="Google LLC",
        attribution=IPINFO_LITE_ATTRIBUTION,
    )
    decision = denial(_facts_dict, laundered, runtime_mode=PROD)
    assert decision.reason_code is EnforcementReason.INCOMPLETE_LINEAGE
    assert decision.operation is DownstreamOperation.CUSTOMER_DISPLAY


def test_source_label_removed_still_resolves_identity_from_license_ref():
    copied = provider_facts(
        DNSNIFFER_LICENSE, capability="DOMAIN_REGISTRATION",
        provider_source=None, provider_asn=None, provider_asn_org=None,
    )
    decision = denial(export_json, [finding(copied)], runtime_mode=PROD)
    assert decision.provider_id == "dnsniffer"
    assert decision.reason_code is EnforcementReason.RUNTIME_MODE_DENIED


def test_conflicting_identities_deny_at_export():
    copied = provider_facts(
        IPINFO_LITE_LICENSE_REF, capability="IP_GEOLOCATION",
        provider_id="whoisjson",
    )
    decision = denial(export_json, [finding(copied)], runtime_mode=PROD)
    assert decision.reason_code is EnforcementReason.PROVENANCE_MISMATCH


def test_unknown_license_ref_denies_at_export():
    copied = provider_facts("PROPRIETARY_UNVERIFIED", capability="IP_GEOLOCATION")
    decision = denial(export_json, [finding(copied)], runtime_mode=PROD)
    assert decision.reason_code is EnforcementReason.UNKNOWN_LICENSE_REF


def test_derived_finding_without_lineage_denies_at_api_serialization():
    observation = SimpleNamespace(
        observation_id="obs-1",
        provider_id="ipinfo_lite",
        upstream_source="derived:domain-age",
        capability="IP_GEOLOCATION",
        license_ref=None,
        derived_from=("obs-0",),
        model_dump=lambda mode="json": {
            "observation_id": "obs-1", "provider_id": "ipinfo_lite",
            "upstream_source": "derived:domain-age", "license_ref": None,
            "derived_from": ["obs-0"],
        },
    )
    row = finding(
        DnsFacts(a_records=("1.1.1.1",)),
        evidence_observations=(observation,),
        signals=(Signal("derived", "derived signal", 5, provenance="derived"),),
    )
    decision = denial(_finding_to_dict, row, runtime_mode=PROD)
    assert decision.reason_code is EnforcementReason.INCOMPLETE_LINEAGE
    assert decision.operation is DownstreamOperation.API_SERIALIZATION


def test_ipinfo_derived_finding_retains_lineage():
    facts = provider_facts(IPINFO_LITE_LICENSE_REF)
    row = finding(facts, signals=(Signal("derived", "derived", 5, provenance="derived"),))
    decision = guard_derived_intelligence(row, runtime_mode=PROD)
    assert decision.allow
    assert "ATTRIBUTION_REQUIRED" in decision.conditions
    assert "SHARE_ALIKE" in decision.conditions
    payload = json.loads(export_json([row], brand="brand", runtime_mode=PROD))
    exported = payload["findings"][0]["facts"]
    assert exported["license_ref"] == IPINFO_LITE_LICENSE_REF
    assert exported["attribution"] == IPINFO_LITE_ATTRIBUTION


# --- allowed attribution propagation -----------------------------------------

def test_ipinfo_attribution_travels_with_allowed_export_and_display():
    facts = provider_facts(IPINFO_LITE_LICENSE_REF)
    payload = json.loads(export_json([finding(facts)], brand="brand", runtime_mode=PROD))
    exported = payload["findings"][0]["facts"]
    assert exported["license_ref"] == IPINFO_LITE_LICENSE_REF
    assert IPINFO_LITE_ATTRIBUTION in exported["attribution"]
    lines = attribution_lines(facts, runtime_mode=PROD)
    assert any("IPinfo Lite" in line and "CC BY-SA" in line for line in lines)
    report = generate_takedown_report(finding(facts), runtime_mode=PROD)
    assert IPINFO_LITE_ATTRIBUTION in report
    misp = generate_misp_event(finding(facts), runtime_mode=PROD)
    assert any(IPINFO_LITE_ATTRIBUTION in str(item) for item in misp["Event"]["Attribute"])


def test_attribution_not_emitted_for_denied_export():
    facts = provider_facts(WHOISJSON_LICENSE, capability="WHOIS_LOOKUP")
    assert attribution_lines(facts, operation=DownstreamOperation.EXPORT, runtime_mode=PROD) == ()


@pytest.mark.parametrize("license_ref, capability", [
    (WHOISJSON_LICENSE, "WHOIS_LOOKUP"),
    (IPINFO_LITE_LICENSE_REF, "IP_GEOLOCATION"),
])
def test_oem_and_resale_purposes_are_never_granted(license_ref, capability):
    record = provider_facts(license_ref, capability=capability)
    for purpose in ("oem", "resale", "white_label"):
        decision = enforce_sink(
            record, DownstreamOperation.EXPORT, runtime_mode=PROD, purpose=purpose
        )
        assert decision.denied
        assert decision.reason_code is ReasonCode.OPERATION_NOT_PERMITTED


# --- external AI and tenant isolation ----------------------------------------

def install_no_provider(monkeypatch):
    async def forbidden(*args, **kwargs):
        pytest.fail("an external AI request was attempted")

    monkeypatch.setattr(ai, "_generate", forbidden)


@pytest.mark.asyncio
@pytest.mark.parametrize("license_ref, capability", [
    (IPINFO_LITE_LICENSE_REF, "IP_GEOLOCATION"),
    (WHOISJSON_LICENSE, "WHOIS_LOOKUP"),
    (DNSNIFFER_LICENSE, "DOMAIN_REGISTRATION"),
])
async def test_explain_domain_never_forwards_provider_records(monkeypatch, license_ref, capability):
    install_no_provider(monkeypatch)
    row = ai_finding(ai_facts(provider_facts(license_ref, capability=capability)))
    with pytest.raises(ProviderPolicyViolation) as exc:
        await ai.explain_domain(
            client_key="sink-test", domain="brand-login.example", finding=row,
            question=None, history=[], runtime_mode=PROD,
        )
    assert exc.value.decision.operation is DownstreamOperation.EXTERNAL_AI


@pytest.mark.asyncio
async def test_cross_tenant_provider_record_denied_ai_and_persistence(monkeypatch):
    install_no_provider(monkeypatch)
    row = ai_finding(ai_facts(provider_facts(IPINFO_LITE_LICENSE_REF, tenant_id="tenant-b")))
    with pytest.raises(ProviderPolicyViolation) as exc:
        await ai.explain_domain(
            client_key="sink-test", domain="brand-login.example", finding=row,
            question=None, history=[], runtime_mode=PROD, tenant_id="tenant-a",
        )
    assert exc.value.decision.reason_code is EnforcementReason.TENANT_MISMATCH
    decision = guard_postgres_persistence(row, runtime_mode=PROD, tenant_id="tenant-a")
    assert decision.reason_code is EnforcementReason.TENANT_MISMATCH


@pytest.mark.asyncio
async def test_ai_without_provider_record_still_works(monkeypatch):
    captured = []

    async def fake_generate(system, prompt, *, json_mode, ledger=None):
        captured.append(prompt)
        return json.dumps({
            "in_scope": True, "answer": "grounded", "executive_summary": "",
            "key_risk_drivers": [], "infrastructure_and_registration_notes": [],
            "recommended_next_steps": [],
        }), "model-test", "Test Model"

    monkeypatch.setattr(ai, "_generate", fake_generate)
    result = await ai.explain_domain(
        client_key="sink-test-plain", domain="brand-login.example",
        finding=ai_finding(ai_facts(DnsFacts(a_records=("1.1.1.1",)))),
        question=None, history=[], runtime_mode=PROD,
    )
    assert result["in_scope"] is True and captured


# --- fail-closed runtime classification ---------------------------------------

def test_invalid_runtime_classification_denies_provider_sink(monkeypatch):
    monkeypatch.setenv("PROTEUS_ENV", "not-a-runtime-mode")
    decision = denial(_facts_dict, provider_facts(IPINFO_LITE_LICENSE_REF))
    assert decision.reason_code is EnforcementReason.UNKNOWN_RUNTIME_MODE
    # No provider data means no provider licence decision is needed.
    assert _facts_dict(DnsFacts(a_records=("1.1.1.1",)))["a_records"] == ["1.1.1.1"]
