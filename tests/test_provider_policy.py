"""Offline tests for the DIE-05B-R typed provider policy registry.

No network call, credential read, provider activation, Neon/DB access or scoring
change is involved: every decision is computed from in-memory policy data.
"""
from __future__ import annotations

import pytest

from core.deployment import (
    DeploymentConfigurationError,
    _PROVIDER_ENABLE_FLAGS,
    _provider_policy_errors,
    provider_production_enabled,
    validate_production_config,
)
from core.providers import (
    AI_TRAINING_RESTRICTED,
    ATTRIBUTION_REQUIRED,
    CUSTOMER_USE_UNRESOLVED,
    DEFAULT_POLICIES,
    GDPR_PERSONAL_DATA,
    NO_OEM_RESALE,
    QUOTA_LIMITS_APPLY,
    SHARE_ALIKE,
    Capability,
    CommercialStatus,
    Environment,
    Operation,
    ProviderPolicy,
    ProviderPolicyRegistry,
    ReasonCode,
)

REGISTRY = ProviderPolicyRegistry()


def decide(provider, capability, operation, env=Environment.EXPERIMENTAL):
    return REGISTRY.permit(provider, capability, operation, environment=env)


@pytest.fixture
def clean_provider_flags(monkeypatch):
    for flag in _PROVIDER_ENABLE_FLAGS.values():
        monkeypatch.delenv(flag, raising=False)
    return monkeypatch


def test_typed_policy_fields_and_per_capability_keying():
    policies = REGISTRY.policies_for("DNSniffer")
    assert len(policies) == 1
    policy = policies[0]
    assert isinstance(policy, ProviderPolicy)
    assert policy.provider_id == "dnsniffer"
    assert policy.capability is Capability.DOMAIN_REGISTRATION
    assert policy.commercial_status is CommercialStatus.COMMERCIAL_CONDITIONAL
    assert policy.product and policy.tier
    assert policy.license_reference and policy.verification_date
    for field in (
        "collection", "normalization", "temporary_storage", "persistent_storage",
        "customer_display", "export", "external_ai_processing", "derived_data",
        "attribution_required", "quota_limited", "experimental_enablement",
        "production_enablement",
    ):
        assert isinstance(getattr(policy, field), bool), field


def test_capability_level_permissions_not_just_provider_on_off():
    cap = Capability.DOMAIN_REGISTRATION
    for env in (Environment.EXPERIMENTAL, Environment.COMMERCIAL, Environment.PRODUCTION):
        for op in (Operation.COLLECT, Operation.NORMALIZE):
            decision = decide("dnsniffer", cap, op, env)
            assert decision.allow and decision.reason_code is ReasonCode.ALLOWED
        for op in (
            Operation.TEMP_STORE, Operation.PERSIST, Operation.DISPLAY,
            Operation.EXPORT, Operation.EXTERNAL_AI, Operation.DERIVE,
        ):
            decision = decide("dnsniffer", cap, op, env)
            assert not decision.allow
            assert decision.reason_code is ReasonCode.OPERATION_NOT_PERMITTED
    # A permitted provider still has no rights for an unregistered capability.
    assert (
        decide("dnsniffer", Capability.WEB_RISK, Operation.COLLECT).reason_code
        is ReasonCode.UNKNOWN_PROVIDER
    )


def test_commercial_denies_research_only_and_restricted_capabilities():
    restricted = (
        ("sslmate", Capability.CERTIFICATE_TRANSPARENCY, ReasonCode.RESEARCH_ONLY_IN_COMMERCIAL),
        ("virustotal", Capability.DOMAIN_REPUTATION, ReasonCode.RESTRICTED_IN_COMMERCIAL),
        ("urlhaus", Capability.MALWARE_URL, ReasonCode.RESTRICTED_IN_COMMERCIAL),
        ("threatfox", Capability.THREAT_FEED, ReasonCode.UNRESOLVED_IN_COMMERCIAL),
        ("abuseipdb", Capability.ABUSE_REPORT, ReasonCode.UNRESOLVED_IN_COMMERCIAL),
        ("otx", Capability.THREAT_INTELLIGENCE, ReasonCode.UNRESOLVED_IN_COMMERCIAL),
    )
    for provider, cap, commercial_code in restricted:
        commercial = decide(provider, cap, Operation.COLLECT, Environment.COMMERCIAL)
        assert not commercial.allow and commercial.reason_code is commercial_code
        production = decide(provider, cap, Operation.COLLECT, Environment.PRODUCTION)
        assert not production.allow and production.reason_code is commercial_code
        experimental = decide(provider, cap, Operation.COLLECT)
        assert experimental.allow, provider  # research may still evaluate

    assert decide(
        "ipinfo_lite", Capability.IP_GEOLOCATION, Operation.DISPLAY, Environment.PRODUCTION
    ).allow
    assert decide(
        "whoisjson", Capability.WHOIS_LOOKUP, Operation.DISPLAY, Environment.COMMERCIAL
    ).allow


def test_unknown_permissions_fail_closed():
    cases = (
        ("missing", Capability.DNS_LOOKUP, Operation.COLLECT, Environment.EXPERIMENTAL, ReasonCode.UNKNOWN_PROVIDER),
        ("native_dns", "missing_capability", Operation.COLLECT, Environment.EXPERIMENTAL, ReasonCode.UNKNOWN_CAPABILITY),
        ("native_dns", Capability.DNS_LOOKUP, "missing_operation", Environment.EXPERIMENTAL, ReasonCode.UNKNOWN_OPERATION),
        ("native_dns", Capability.DNS_LOOKUP, None, Environment.EXPERIMENTAL, ReasonCode.UNKNOWN_OPERATION),
        ("native_dns", Capability.DNS_LOOKUP, Operation.COLLECT, "missing_env", ReasonCode.UNKNOWN_ENVIRONMENT),
        ("native_dns", Capability.DNS_LOOKUP, Operation.COLLECT, "", ReasonCode.UNKNOWN_ENVIRONMENT),
    )
    for provider, cap, op, env, expected in cases:
        decision = REGISTRY.permit(provider, cap, op, environment=env)
        assert not decision.allow and decision.reason_code is expected


def test_cache_storage_export_and_ai_restrictions():
    cap = Capability.DOMAIN_REGISTRATION
    # DNSniffer caching/storage rights are UNRESOLVED in the licensing matrix.
    assert decide("dnsniffer", cap, Operation.TEMP_STORE).reason_code is ReasonCode.OPERATION_NOT_PERMITTED
    for op in (Operation.PERSIST, Operation.EXPORT, Operation.EXTERNAL_AI, Operation.DERIVE):
        assert decide("dnsniffer", cap, op).reason_code is ReasonCode.OPERATION_NOT_PERMITTED

    # WhoisJSON may cache/store/derive under conditions, but not export raw data.
    jcap = Capability.WHOIS_LOOKUP
    assert decide("whoisjson", jcap, Operation.TEMP_STORE).allow
    assert decide("whoisjson", jcap, Operation.DERIVE, Environment.COMMERCIAL).allow

    whois_cap = Capability.NEW_REGISTRATION
    for op in Operation:
        if op is Operation.NORMALIZE:
            continue  # offline replay normalization only
        assert not decide("whoisfreaks", whois_cap, op).allow, op.value

    # First-party collectors may cache/persist but never hand data to external AI.
    assert decide("native_dns", Capability.DNS_LOOKUP, Operation.PERSIST, Environment.PRODUCTION).allow
    assert (
        decide("native_dns", Capability.DNS_LOOKUP, Operation.EXTERNAL_AI).reason_code
        is ReasonCode.OPERATION_NOT_PERMITTED
    )
    # No OEM/resale: WhoisJSON export is denied even though display is permitted.
    assert decide(
        "whoisjson", Capability.WHOIS_LOOKUP, Operation.EXPORT, Environment.COMMERCIAL
    ).reason_code is ReasonCode.OPERATION_NOT_PERMITTED


def test_attribution_and_quota_conditions():
    decision = decide(
        "ipinfo_lite", Capability.IP_GEOLOCATION, Operation.DISPLAY, Environment.PRODUCTION
    )
    assert decision.allow
    assert ATTRIBUTION_REQUIRED in decision.conditions
    assert SHARE_ALIKE in decision.conditions

    decision = decide("whoisjson", Capability.WHOIS_LOOKUP, Operation.COLLECT)
    assert GDPR_PERSONAL_DATA in decision.conditions
    assert NO_OEM_RESALE in decision.conditions
    assert ATTRIBUTION_REQUIRED in decision.conditions

    decision = decide("dnsniffer", Capability.DOMAIN_REGISTRATION, Operation.COLLECT)
    assert ATTRIBUTION_REQUIRED not in decision.conditions
    assert QUOTA_LIMITS_APPLY in decision.conditions  # key + rate limits mandatory
    assert CUSTOMER_USE_UNRESOLVED in decision.conditions
    assert AI_TRAINING_RESTRICTED not in decision.conditions

    assert decide(
        "native_dns", Capability.DNS_LOOKUP, Operation.DISPLAY, Environment.PRODUCTION
    ).conditions == ()


def test_experimental_and_production_enablement_are_independent():
    assert decide("whoisfreaks", Capability.NEW_REGISTRATION, Operation.NORMALIZE).allow
    assert not decide("whoisfreaks", Capability.NEW_REGISTRATION, Operation.COLLECT).allow
    decision = decide(
        "whoisfreaks", Capability.NEW_REGISTRATION, Operation.NORMALIZE, Environment.PRODUCTION
    )
    assert not decision.allow and decision.reason_code is ReasonCode.DEFERRED_NO_PRODUCTION

    probe = ProviderPolicy(
        provider_id="flag_probe", capability=Capability.DNS_LOOKUP,
        product="probe", tier="probe", commercial_status=CommercialStatus.COMMERCIAL_PERMITTED,
        collection=True, experimental_enablement=True, production_enablement=False,
    )
    probe_registry = ProviderPolicyRegistry([probe])
    assert probe_registry.permit(
        "flag_probe", Capability.DNS_LOOKUP, Operation.COLLECT,
        environment=Environment.EXPERIMENTAL,
    ).allow
    assert probe_registry.permit(
        "flag_probe", Capability.DNS_LOOKUP, Operation.COLLECT,
        environment=Environment.PRODUCTION,
    ).reason_code is ReasonCode.PRODUCTION_NOT_ENABLED

    for env in (Environment.EXPERIMENTAL, Environment.PRODUCTION):
        decision = decide("google_web_risk", Capability.WEB_RISK, Operation.COLLECT, env)
        assert not decision.allow and decision.reason_code is ReasonCode.EXCLUDED_PROVIDER


def test_no_accidental_production_enablement(clean_provider_flags):
    for policy in DEFAULT_POLICIES:
        if policy.production_enablement:
            continue
        for op in Operation:
            decision = REGISTRY.permit(
                policy.provider_id, policy.capability, op,
                environment=Environment.PRODUCTION,
            )
            assert not decision.allow, (policy.provider_id, op.value)
            assert decision.reason_code is not ReasonCode.ALLOWED

    for provider_id in _PROVIDER_ENABLE_FLAGS:
        assert provider_production_enabled(provider_id) is False


def test_deployment_guard_blocks_explicit_non_permitted_opt_in(clean_provider_flags):
    monkeypatch = clean_provider_flags
    monkeypatch.setenv("PROTEUS_ENV", "production")
    monkeypatch.setenv("PROTEUS_PUBLIC_BASE_URL", "https://app.example.com")
    monkeypatch.setenv("PROTEUS_ALLOWED_ORIGINS", "https://app.example.com")
    monkeypatch.setenv("PROTEUS_RATE_LIMIT_SECRET", "0123456789abcdef0123456789abcdef")
    monkeypatch.setenv(
        "PROTEUS_DOMAIN_VERIFICATION_KEY", "policy-test-key-of-sufficient-length-1234"
    )
    for name in (
        "PROTEUS_DOMAIN_VERIFICATION_PREVIOUS_KEY",
        "PROTEUS_DOMAIN_VERIFICATION_DNS_FIXTURE",
        "PROTEUS_WEB_CONCURRENCY",
        "WEB_CONCURRENCY",
        "PROTEUS_COOKIE_SECURE",
        "PROTEUS_COOKIE_SAMESITE",
    ):
        monkeypatch.delenv(name, raising=False)

    validate_production_config()  # existing integrations are untouched
    assert _provider_policy_errors() == []

    monkeypatch.setenv("PROTEUS_ENABLE_WHOISFREAKS", "1")
    assert provider_production_enabled("whoisfreaks") is True
    with pytest.raises(DeploymentConfigurationError, match="whoisfreaks"):
        validate_production_config()

    monkeypatch.setenv("PROTEUS_ENABLE_WHOISFREAKS", "0")
    monkeypatch.setenv("PROTEUS_ENABLE_IPINFO_LITE", "yes")
    validate_production_config()  # permitted provider opt-in is not blocked
