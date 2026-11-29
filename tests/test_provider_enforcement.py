"""Offline DIE-07A tests: downstream enforcement, runtime modes and provenance.

No live request, credential, Neon/DB access or scoring path is used. Every
decision below is computed from the in-memory policy registry and the runtime
classification supplied by the caller.
"""
from __future__ import annotations

import pytest

from core.providers import (
    Capability,
    Environment,
    Operation,
    ProviderPolicyRegistry,
    ReasonCode,
)
from core.providers.enforcement import (
    DownstreamOperation,
    EnforcementReason,
    ProviderPolicyViolation,
    RuntimeMode,
    _OPERATION_MAP,
    attribution_lines,
    classify_runtime,
    enforce_collect,
    enforce_derive,
    enforce_display,
    enforce_external_ai,
    enforce_export,
    enforce_evidence_operation,
    enforce_persist,
    enforce_provider_operation,
    enforce_report,
    require,
)

TEST = RuntimeMode.CONTROLLED_TEST
RESEARCH = RuntimeMode.INTERNAL_RESEARCH
DEV = RuntimeMode.DEVELOPMENT
STAGING = RuntimeMode.STAGING
PROD = RuntimeMode.COMMERCIAL_PRODUCTION


def decide(provider, capability, operation, mode=TEST):
    return enforce_provider_operation(
        provider, capability, operation, runtime_mode=mode, environ={}
    )


def test_runtime_classification_is_exact_and_fails_closed():
    assert classify_runtime("controlled_test", environ={}) is TEST
    assert classify_runtime("test", environ={}) is TEST
    assert classify_runtime("internal_research", environ={}) is RESEARCH
    assert classify_runtime("research", environ={}) is RESEARCH
    assert classify_runtime("dev", environ={}) is DEV
    assert classify_runtime("staging", environ={}) is STAGING
    assert classify_runtime("prod", environ={}) is PROD
    assert classify_runtime(environment="PRODUCTION", environ={}) is PROD
    assert classify_runtime(mode=TEST, environ={}) is TEST

    # Missing or invalid classification never authorizes a restricted source.
    assert classify_runtime(environ={}) is None
    assert classify_runtime("", environ={}) is None
    assert classify_runtime("unclassified", environ={}) is None
    assert classify_runtime(environment="unknown", environ={}) is None
    assert classify_runtime(TEST, environment="unknown", environ={}) is None

    # A research caller cannot downgrade a customer-facing deployment.
    assert classify_runtime(TEST, environment="staging", environ={}) is STAGING
    assert classify_runtime(RESEARCH, environment="production", environ={}) is PROD
    denied = enforce_provider_operation(
        "sslmate", Capability.CERTIFICATE_TRANSPARENCY,
        DownstreamOperation.EXTERNAL_COLLECTION, environ={},
    )
    assert denied.denied
    assert denied.reason_code is EnforcementReason.UNKNOWN_RUNTIME_MODE


def test_exact_provider_statuses_at_collection():
    whois = Capability.NEW_REGISTRATION
    assert decide("whoisfreaks", whois, DownstreamOperation.EXTERNAL_COLLECTION).reason_code is ReasonCode.OPERATION_NOT_PERMITTED
    assert decide("whoisfreaks", whois, DownstreamOperation.RESPONSE_TRANSFORMATION).allow
    assert decide("whoisfreaks", whois, DownstreamOperation.RESPONSE_TRANSFORMATION, PROD).reason_code is ReasonCode.DEFERRED_NO_PRODUCTION
    assert decide("whoisfreaks", whois, DownstreamOperation.EXTERNAL_COLLECTION, PROD).reason_code is ReasonCode.DEFERRED_NO_PRODUCTION

    web_risk = decide("google_web_risk", Capability.WEB_RISK, DownstreamOperation.EXTERNAL_COLLECTION)
    assert web_risk.denied and web_risk.reason_code is ReasonCode.EXCLUDED_PROVIDER
    assert decide("google_web_risk", Capability.WEB_RISK, DownstreamOperation.EXTERNAL_COLLECTION, PROD).reason_code is ReasonCode.EXCLUDED_PROVIDER

    registration = Capability.DOMAIN_REGISTRATION
    assert decide("dnsniffer", registration, DownstreamOperation.EXTERNAL_COLLECTION).allow
    for mode in (STAGING, PROD):
        commercial = decide("dnsniffer", registration, DownstreamOperation.EXTERNAL_COLLECTION, mode)
        assert commercial.denied
        assert commercial.reason_code is EnforcementReason.RUNTIME_MODE_DENIED
    assert decide("dnsniffer", registration, DownstreamOperation.CUSTOMER_DISPLAY, TEST).reason_code is ReasonCode.OPERATION_NOT_PERMITTED

    restricted = (
        ("virustotal", Capability.DOMAIN_REPUTATION, ReasonCode.RESTRICTED_IN_COMMERCIAL),
        ("urlhaus", Capability.MALWARE_URL, ReasonCode.RESTRICTED_IN_COMMERCIAL),
        ("threatfox", Capability.THREAT_FEED, ReasonCode.UNRESOLVED_IN_COMMERCIAL),
        ("abuseipdb", Capability.ABUSE_REPORT, ReasonCode.UNRESOLVED_IN_COMMERCIAL),
        ("otx", Capability.THREAT_INTELLIGENCE, ReasonCode.UNRESOLVED_IN_COMMERCIAL),
        ("sslmate", Capability.CERTIFICATE_TRANSPARENCY, ReasonCode.RESEARCH_ONLY_IN_COMMERCIAL),
    )
    for provider, capability, code in restricted:
        assert decide(provider, capability, DownstreamOperation.EXTERNAL_COLLECTION).allow
        denied = decide(provider, capability, DownstreamOperation.EXTERNAL_COLLECTION, PROD)
        assert denied.denied and denied.reason_code is code

    for provider, capability in (
        ("native_dns", Capability.DNS_LOOKUP),
        ("native_rdap", Capability.RDAP_LOOKUP),
        ("native_tls", Capability.TLS_CERTIFICATE),
    ):
        for op in (
            DownstreamOperation.EXTERNAL_COLLECTION,
            DownstreamOperation.RESPONSE_TRANSFORMATION,
            DownstreamOperation.IN_MEMORY_CACHE,
            DownstreamOperation.PERSISTENT_CACHE,
            DownstreamOperation.POSTGRES_PERSISTENCE,
            DownstreamOperation.API_SERIALIZATION,
            DownstreamOperation.CUSTOMER_DISPLAY,
            DownstreamOperation.EXPORT,
        ):
            assert decide(provider, capability, op, PROD).allow, (provider, op)


def test_all_downstream_operations_are_mapped_and_independently_checked():
    assert _OPERATION_MAP == {
        DownstreamOperation.EXTERNAL_COLLECTION: Operation.COLLECT,
        DownstreamOperation.RESPONSE_TRANSFORMATION: Operation.NORMALIZE,
        DownstreamOperation.IN_MEMORY_CACHE: Operation.TEMP_STORE,
        DownstreamOperation.PERSISTENT_CACHE: Operation.PERSIST,
        DownstreamOperation.POSTGRES_PERSISTENCE: Operation.PERSIST,
        DownstreamOperation.API_SERIALIZATION: Operation.DISPLAY,
        DownstreamOperation.CUSTOMER_DISPLAY: Operation.DISPLAY,
        DownstreamOperation.REPORT_GENERATION: Operation.EXPORT,
        DownstreamOperation.EXPORT: Operation.EXPORT,
        DownstreamOperation.EXTERNAL_AI: Operation.EXTERNAL_AI,
        DownstreamOperation.DERIVED_INTELLIGENCE: Operation.DERIVE,
    }
    registration = Capability.DOMAIN_REGISTRATION
    for op in DownstreamOperation:
        decision = decide("dnsniffer", registration, op)
        if op in (
            DownstreamOperation.EXTERNAL_COLLECTION,
            DownstreamOperation.RESPONSE_TRANSFORMATION,
        ):
            assert decision.allow, op
        else:
            assert decision.denied, op
            assert decision.reason_code is ReasonCode.OPERATION_NOT_PERMITTED

    # Report generation is an egress, so it inherits the stricter export cell.
    report = decide("whoisjson", Capability.WHOIS_LOOKUP, DownstreamOperation.REPORT_GENERATION, PROD)
    assert report.denied  # WhoisJSON display is allowed, raw export is not
    assert report.reason_code is ReasonCode.OPERATION_NOT_PERMITTED
    assert report.policy_operation is Operation.EXPORT
    native_report = decide("native_dns", Capability.DNS_LOOKUP, DownstreamOperation.REPORT_GENERATION, PROD)
    assert native_report.allow and native_report.policy_operation is Operation.EXPORT


def test_collection_permission_never_implies_downstream_use():
    registry = ProviderPolicyRegistry()
    for policy in registry._policies.values():
        for op in DownstreamOperation:
            if op is DownstreamOperation.EXTERNAL_COLLECTION:
                continue
            expected = registry.permit(
                policy.provider_id, policy.capability,
                _OPERATION_MAP[op], environment=Environment.EXPERIMENTAL,
            ).allow
            actual = decide(policy.provider_id, policy.capability, op).allow
            assert actual is expected, (policy.provider_id, op)
    # No provider may forward data to an external AI model.
    for policy in registry._policies.values():
        decision = decide(
            policy.provider_id, policy.capability,
            DownstreamOperation.EXTERNAL_AI, TEST,
        )
        assert decision.denied
        assert decision.reason_code is ReasonCode.OPERATION_NOT_PERMITTED


def test_evidence_enforcement_inspects_license_ref_not_generic_values():
    # A DNSniffer value copied into a generic field still carries its licence
    # token: the generic provider id cannot grant display or export rights.
    copied = {
        "provider_id": "generic",
        "upstream_source": "generic field",
        "license_ref": "DNSNIFFER_PUBLIC_RESEARCH_API_V1",
        "capability": "DOMAIN_REGISTRATION",
        "evidence_type": "DOMAIN_REGISTRATION",
        "value": "registrar.example",
    }
    display = enforce_evidence_operation(
        copied, DownstreamOperation.CUSTOMER_DISPLAY, runtime_mode=TEST, environ={}
    )
    assert display.denied
    assert display.reason_code is ReasonCode.OPERATION_NOT_PERMITTED
    assert display.provider_id == "dnsniffer"
    assert display.source == "license_ref"
    assert enforce_collect(copied, runtime_mode=TEST, environ={}).allow

    # A conflicting identity is denied outright rather than silently relabelled.
    conflicting = dict(copied, provider_id="native_dns")
    assert enforce_display(conflicting, runtime_mode=TEST, environ={}).reason_code is EnforcementReason.PROVENANCE_MISMATCH

    conflict = dict(copied, provider_id="whoisjson", license_ref="ipinfo-lite-cc-by-sa-4.0")
    mismatch = enforce_export(conflict, runtime_mode=TEST, environ={})
    assert mismatch.denied
    assert mismatch.reason_code is EnforcementReason.PROVENANCE_MISMATCH

    unresolved = dict(copied, license_ref="PROPRIETARY_UNVERIFIED")
    assert enforce_display(unresolved, runtime_mode=TEST, environ={}).reason_code is EnforcementReason.UNKNOWN_LICENSE_REF

    synthetic = {
        "provider_id": "generic", "license_ref": "SYNTHETIC_FIXTURE",
        "upstream_source": "unlabelled", "capability": "DNS_LOOKUP",
    }
    assert enforce_display(synthetic, runtime_mode=TEST, environ={}).reason_code is EnforcementReason.NO_TRACEABLE_PROVIDER

    ipinfo = {
        "provider_id": "derived", "upstream_source": "derived:domain-age",
        "license_ref": "ipinfo-lite-cc-by-sa-4.0", "capability": "IP_GEOLOCATION",
    }
    allowed = enforce_display(ipinfo, runtime_mode=PROD, environ={})
    assert allowed.allow
    assert allowed.provider_id == "ipinfo_lite"
    assert allowed.source == "license_ref"
    assert enforce_external_ai(ipinfo, runtime_mode=PROD, environ={}).denied
    assert enforce_derive(ipinfo, runtime_mode=PROD, environ={}).allow


def test_attribution_travels_with_allowed_egress_only():
    ipinfo = {
        "provider_id": "derived", "license_ref": "ipinfo-lite-cc-by-sa-4.0",
        "capability": "IP_GEOLOCATION",
    }
    lines = attribution_lines(ipinfo, runtime_mode=PROD)
    assert len(lines) == 1
    assert "IPinfo Lite" in lines[0] and "CC BY-SA" in lines[0]
    assert attribution_lines(ipinfo, operation=DownstreamOperation.EXPORT, runtime_mode=PROD)

    native = {"provider_id": "native_dns", "capability": "DNS_LOOKUP"}
    assert attribution_lines(native, runtime_mode=PROD) == ()

    dnsniffer = {
        "provider_id": "native_dns",
        "license_ref": "DNSNIFFER_PUBLIC_RESEARCH_API_V1",
        "capability": "DOMAIN_REGISTRATION",
    }
    assert attribution_lines(dnsniffer, runtime_mode=TEST) == ()
    assert attribution_lines(dnsniffer, operation=DownstreamOperation.EXPORT, runtime_mode=PROD) == ()
    assert attribution_lines(ipinfo, runtime_mode=None) == ()

    whoisjson = {"provider_id": "whoisjson", "capability": "WHOIS_LOOKUP"}
    assert attribution_lines(whoisjson, runtime_mode=PROD)
    assert attribution_lines(
        whoisjson, operation=DownstreamOperation.EXPORT, runtime_mode=PROD
    ) == ()  # no OEM/resale: export is not granted


def test_require_raises_on_denied_operations_for_report_and_ai_callers():
    native = {"provider_id": "native_dns", "capability": "DNS_LOOKUP"}
    allowed_report = require(enforce_report(native, runtime_mode=PROD, environ={}))
    assert allowed_report.allow and allowed_report.operation is DownstreamOperation.REPORT_GENERATION
    with pytest.raises(ProviderPolicyViolation) as exc:
        require(enforce_external_ai(native, runtime_mode=PROD, environ={}))
    assert exc.value.decision.operation is DownstreamOperation.EXTERNAL_AI

    dnsniffer = {
        "provider_id": "generic",
        "license_ref": "DNSNIFFER_PUBLIC_RESEARCH_API_V1",
        "capability": "DOMAIN_REGISTRATION",
    }
    assert enforce_report(dnsniffer, runtime_mode=STAGING, environ={}).reason_code is EnforcementReason.RUNTIME_MODE_DENIED
    assert enforce_persist(dnsniffer, runtime_mode=TEST, environ={}).reason_code is ReasonCode.OPERATION_NOT_PERMITTED
