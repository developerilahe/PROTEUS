"""Centralized typed provider policy registry (DIE-05B-R).

Policy-only module: it performs no network I/O, activates no provider, opens no
database connection and makes no scoring decision. ``permit`` answers a single
question — may this provider's capability be used for this operation in this
environment? — and always fails closed for unknown inputs.

Statuses below are recorded from official documentation already reviewed in
this repository (see each ``license_reference``). Where a right was not
verified the status is ``UNRESOLVED`` and no operation is granted in a
commercial/production environment.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Mapping


class Environment(str, Enum):
    """Deployment context. Both commercial values are customer-facing."""

    EXPERIMENTAL = "experimental"
    COMMERCIAL = "commercial"
    PRODUCTION = "production"


class CommercialStatus(str, Enum):
    RESEARCH_PERMITTED = "research_permitted"
    COMMERCIAL_PERMITTED = "commercial_permitted"
    COMMERCIAL_CONDITIONAL = "commercial_conditional"
    RESTRICTED = "restricted"
    UNRESOLVED = "unresolved"
    DEFERRED = "deferred"
    EXCLUDED = "excluded"


class Capability(str, Enum):
    DNS_LOOKUP = "dns_lookup"
    RDAP_LOOKUP = "rdap_lookup"
    TLS_CERTIFICATE = "tls_certificate"
    WHOIS_LOOKUP = "whois_lookup"
    DOMAIN_REGISTRATION = "domain_registration"
    NEW_REGISTRATION = "new_registration"
    IP_GEOLOCATION = "ip_geolocation"
    DOMAIN_REPUTATION = "domain_reputation"
    MALWARE_URL = "malware_url"
    THREAT_FEED = "threat_feed"
    ABUSE_REPORT = "abuse_report"
    THREAT_INTELLIGENCE = "threat_intelligence"
    CERTIFICATE_TRANSPARENCY = "certificate_transparency"
    WEB_RISK = "web_risk"


class Operation(str, Enum):
    COLLECT = "collect"
    NORMALIZE = "normalize"
    TEMP_STORE = "temp_store"
    PERSIST = "persist"
    DISPLAY = "display"
    EXPORT = "export"
    EXTERNAL_AI = "external_ai"
    DERIVE = "derive"


class ReasonCode(str, Enum):
    ALLOWED = "ALLOWED"
    UNKNOWN_PROVIDER = "UNKNOWN_PROVIDER"
    UNKNOWN_CAPABILITY = "UNKNOWN_CAPABILITY"
    UNKNOWN_ENVIRONMENT = "UNKNOWN_ENVIRONMENT"
    UNKNOWN_OPERATION = "UNKNOWN_OPERATION"
    OPERATION_NOT_PERMITTED = "OPERATION_NOT_PERMITTED"
    EXCLUDED_PROVIDER = "EXCLUDED_PROVIDER"
    EXPERIMENTAL_NOT_ENABLED = "EXPERIMENTAL_NOT_ENABLED"
    PRODUCTION_NOT_ENABLED = "PRODUCTION_NOT_ENABLED"
    RESEARCH_ONLY_IN_COMMERCIAL = "RESEARCH_ONLY_IN_COMMERCIAL"
    RESTRICTED_IN_COMMERCIAL = "RESTRICTED_IN_COMMERCIAL"
    UNRESOLVED_IN_COMMERCIAL = "UNRESOLVED_IN_COMMERCIAL"
    DEFERRED_NO_PRODUCTION = "DEFERRED_NO_PRODUCTION"


ATTRIBUTION_REQUIRED = "ATTRIBUTION_REQUIRED"
QUOTA_LIMITS_APPLY = "QUOTA_LIMITS_APPLY"
GDPR_PERSONAL_DATA = "GDPR_PERSONAL_DATA"
NO_OEM_RESALE = "NO_OEM_RESALE"
SHARE_ALIKE = "SHARE_ALIKE"
CUSTOMER_USE_UNRESOLVED = "CUSTOMER_USE_UNRESOLVED"
AI_TRAINING_RESTRICTED = "AI_TRAINING_RESTRICTED"


@dataclass(frozen=True)
class ProviderPolicy:
    """One provider/capability's permitted rights, one boolean per operation."""

    provider_id: str
    capability: Capability
    product: str
    tier: str
    commercial_status: CommercialStatus
    collection: bool = False
    normalization: bool = False
    temporary_storage: bool = False
    persistent_storage: bool = False
    customer_display: bool = False
    export: bool = False
    external_ai_processing: bool = False
    derived_data: bool = False
    attribution_required: bool = False
    quota_limited: bool = False
    license_reference: str = "UNRESOLVED"
    verification_date: str = "UNRESOLVED"
    experimental_enablement: bool = False
    production_enablement: bool = False
    conditions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "provider_id", self.provider_id.strip().lower())
        if not isinstance(self.capability, Capability):
            object.__setattr__(self, "capability", Capability(self.capability))
        if not isinstance(self.commercial_status, CommercialStatus):
            object.__setattr__(
                self, "commercial_status", CommercialStatus(self.commercial_status)
            )


@dataclass(frozen=True)
class PermitDecision:
    allow: bool
    reason_code: ReasonCode
    conditions: tuple[str, ...] = ()

    @property
    def denied(self) -> bool:
        return not self.allow


_OPERATION_FIELD: Mapping[Operation, str] = {
    Operation.COLLECT: "collection",
    Operation.NORMALIZE: "normalization",
    Operation.TEMP_STORE: "temporary_storage",
    Operation.PERSIST: "persistent_storage",
    Operation.DISPLAY: "customer_display",
    Operation.EXPORT: "export",
    Operation.EXTERNAL_AI: "external_ai_processing",
    Operation.DERIVE: "derived_data",
}

_COMMERCIAL_DENIALS: Mapping[CommercialStatus, ReasonCode] = {
    CommercialStatus.RESEARCH_PERMITTED: ReasonCode.RESEARCH_ONLY_IN_COMMERCIAL,
    CommercialStatus.RESTRICTED: ReasonCode.RESTRICTED_IN_COMMERCIAL,
    CommercialStatus.UNRESOLVED: ReasonCode.UNRESOLVED_IN_COMMERCIAL,
    CommercialStatus.DEFERRED: ReasonCode.DEFERRED_NO_PRODUCTION,
}

_CUSTOMER_FACING = frozenset(
    {Environment.COMMERCIAL, Environment.PRODUCTION}
)


def _coerce(enum_type, value):
    if isinstance(value, enum_type):
        return value
    if value is None:
        return None
    try:
        return enum_type(str(value).strip().lower())
    except (ValueError, TypeError):
        return None


def _deny(reason: ReasonCode) -> PermitDecision:
    return PermitDecision(False, reason)


class ProviderPolicyRegistry:
    """Immutable-by-convention lookup of policies keyed by (provider, capability)."""

    def __init__(self, policies: Iterable[ProviderPolicy] | None = None) -> None:
        self._policies: dict[tuple[str, Capability], ProviderPolicy] = {}
        for policy in DEFAULT_POLICIES if policies is None else policies:
            self.register(policy)

    def register(self, policy: ProviderPolicy) -> None:
        key = (policy.provider_id, policy.capability)
        if key in self._policies:
            raise ValueError(f"duplicate provider policy for {key[0]}/{key[1].value}")
        self._policies[key] = policy

    def policies_for(self, provider_id: str) -> tuple[ProviderPolicy, ...]:
        key = str(provider_id).strip().lower()
        return tuple(
            policy for (pid, _), policy in self._policies.items() if pid == key
        )

    def permit(
        self,
        provider_id: str,
        capability: Capability | str,
        operation: Operation | str,
        *,
        environment: Environment | str,
    ) -> PermitDecision:
        """Fail closed for every unknown input and every ungranted operation."""
        env = _coerce(Environment, environment)
        if env is None:
            return _deny(ReasonCode.UNKNOWN_ENVIRONMENT)
        op = _coerce(Operation, operation)
        if op is None:
            return _deny(ReasonCode.UNKNOWN_OPERATION)
        cap = _coerce(Capability, capability)
        if cap is None:
            return _deny(ReasonCode.UNKNOWN_CAPABILITY)

        pid = str(provider_id).strip().lower() if provider_id is not None else ""
        policy = self._policies.get((pid, cap))
        if policy is None:
            return _deny(ReasonCode.UNKNOWN_PROVIDER)

        if policy.commercial_status is CommercialStatus.EXCLUDED:
            return _deny(ReasonCode.EXCLUDED_PROVIDER)
        if env in _CUSTOMER_FACING:
            denial = _COMMERCIAL_DENIALS.get(policy.commercial_status)
            if denial is not None:
                return _deny(denial)
            if not policy.production_enablement:
                return _deny(ReasonCode.PRODUCTION_NOT_ENABLED)
        elif not policy.experimental_enablement:
            return _deny(ReasonCode.EXPERIMENTAL_NOT_ENABLED)

        if not getattr(policy, _OPERATION_FIELD[op]):
            return _deny(ReasonCode.OPERATION_NOT_PERMITTED)

        conditions: list[str] = []
        if policy.attribution_required:
            conditions.append(ATTRIBUTION_REQUIRED)
        if policy.quota_limited:
            conditions.append(QUOTA_LIMITS_APPLY)
        conditions.extend(policy.conditions)
        return PermitDecision(True, ReasonCode.ALLOWED, tuple(dict.fromkeys(conditions)))


_DEFAULTS: dict[str, object] = {
    "collection": False,
    "normalization": False,
    "temporary_storage": False,
    "persistent_storage": False,
    "customer_display": False,
    "export": False,
    "external_ai_processing": False,
    "derived_data": False,
    "attribution_required": False,
    "quota_limited": False,
    "license_reference": "UNRESOLVED",
    "verification_date": "UNRESOLVED",
    "experimental_enablement": False,
    "production_enablement": False,
    "conditions": (),
}


def _p(
    provider_id: str,
    capability: Capability,
    product: str,
    tier: str,
    commercial_status: CommercialStatus,
    **overrides,
) -> ProviderPolicy:
    unknown = set(overrides) - set(_DEFAULTS)
    if unknown:
        raise TypeError(f"unknown policy field(s): {', '.join(sorted(unknown))}")
    payload = dict(_DEFAULTS)
    payload.update(overrides)
    return ProviderPolicy(
        provider_id=provider_id,
        capability=capability,
        product=product,
        tier=tier,
        commercial_status=commercial_status,
        **payload,
    )


DEFAULT_POLICIES: tuple[ProviderPolicy, ...] = (
    # First-party collectors: open standards, already integrated, no new account.
    _p(
        "native_dns", Capability.DNS_LOOKUP, "Authoritative DNS resolver",
        "first-party", CommercialStatus.COMMERCIAL_PERMITTED,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=True, customer_display=True, export=True,
        license_reference="RFC 1034/1035 open standard; first-party collector",
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=True,
    ),
    _p(
        "native_rdap", Capability.RDAP_LOOKUP, "RDAP / IANA bootstrap",
        "first-party", CommercialStatus.COMMERCIAL_PERMITTED,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=True, customer_display=True, export=True,
        license_reference="RFC 9224 open standard; first-party collector",
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=True,
    ),
    _p(
        "native_tls", Capability.TLS_CERTIFICATE, "Local TLS/certificate inspection",
        "first-party", CommercialStatus.COMMERCIAL_PERMITTED,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=True, customer_display=True, export=True,
        license_reference="First-party local inspection; CT data is public",
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=True,
    ),
    # Research/business source with unresolved customer-facing rights.
    _p(
        "dnsniffer", Capability.DOMAIN_REGISTRATION, "DNSniffer",
        "research/business", CommercialStatus.COMMERCIAL_CONDITIONAL,
        collection=True, normalization=True, temporary_storage=False,
        persistent_storage=False, customer_display=False, export=False,
        derived_data=False, external_ai_processing=False,
        attribution_required=False, quota_limited=True,
        license_reference=(
            "DNSniffer ToS: research/business API use with key + rate limits; "
            "scraping prohibited; caching/storage/display/export/derived rights UNRESOLVED"
        ),
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=True,
        conditions=(CUSTOMER_USE_UNRESOLVED,),
    ),
    # Commercial use permitted with attribution, GDPR handling and no OEM/resale.
    _p(
        "whoisjson", Capability.WHOIS_LOOKUP, "WhoisJSON",
        "commercial", CommercialStatus.COMMERCIAL_CONDITIONAL,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=True, customer_display=True, export=False,
        derived_data=True, external_ai_processing=False,
        attribution_required=True, quota_limited=True,
        license_reference=(
            "WhoisJSON pricing/ToS: commercial SaaS/dashboard use allowed with conditions; "
            "attribute where feasible; GDPR/ICANN duties; OEM/resale needs agreement"
        ),
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=True,
        conditions=(GDPR_PERSONAL_DATA, NO_OEM_RESALE),
    ),
    _p(
        "ipinfo_lite", Capability.IP_GEOLOCATION, "IPinfo Lite",
        "commercial", CommercialStatus.COMMERCIAL_PERMITTED,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=True, customer_display=True, export=True,
        derived_data=True, external_ai_processing=False,
        attribution_required=True, quota_limited=False,
        license_reference="IPinfo Lite: CC BY-SA 4.0; attribution and share-alike; token required",
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=True,
        conditions=(SHARE_ALIKE,),
    ),
    # Deferred experiment: no production rights, no raw retention or display.
    _p(
        "whoisfreaks", Capability.NEW_REGISTRATION, "WhoisFreaks",
        "deferred", CommercialStatus.DEFERRED,
        collection=False, normalization=True, temporary_storage=False,
        persistent_storage=False, customer_display=False, export=False,
        derived_data=False, external_ai_processing=False,
        license_reference=(
            "UNRESOLVED / REQUIRES AGREEMENT (DIE_05B_WHOISFREAKS_PROVIDER_EVALUATION.md); "
            "offline replay only"
        ),
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=False,
    ),
    _p(
        "google_web_risk", Capability.WEB_RISK, "Google Web Risk",
        "excluded", CommercialStatus.EXCLUDED,
        license_reference=(
            "Excluded by policy pending owner decision; "
            "CP9_1_ENRICHMENT_PROVIDER_EVALUATION.md §2 (Safe Browsing public API rejected)"
        ),
        verification_date="2026-11-29",
        experimental_enablement=False, production_enablement=False,
    ),
    # Existing opt-in integrations: community/public API rights do not carry to product use.
    _p(
        "virustotal", Capability.DOMAIN_REPUTATION, "VirusTotal",
        "community-public", CommercialStatus.RESTRICTED,
        collection=True, normalization=True, temporary_storage=False,
        persistent_storage=False, customer_display=False, export=False,
        derived_data=False, external_ai_processing=False, quota_limited=True,
        license_reference=(
            "VirusTotal Public vs Premium API: public API must not be used in "
            "commercial products; Premium pending approval"
        ),
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=False,
        conditions=(AI_TRAINING_RESTRICTED,),
    ),
    _p(
        "urlhaus", Capability.MALWARE_URL, "URLhaus (abuse.ch)",
        "community", CommercialStatus.RESTRICTED,
        collection=True, normalization=True, temporary_storage=False,
        persistent_storage=False, customer_display=False, export=False,
        derived_data=False, external_ai_processing=False, quota_limited=True,
        license_reference=(
            "abuse.ch URLhaus API: fair-use community API; commercial subscription "
            "required; AI training restricted"
        ),
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=False,
        conditions=(AI_TRAINING_RESTRICTED,),
    ),
    _p(
        "threatfox", Capability.THREAT_FEED, "ThreatFox (abuse.ch)",
        "community", CommercialStatus.UNRESOLVED,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=False, customer_display=False, export=False,
        derived_data=False, external_ai_processing=False,
        license_reference="abuse.ch terms for this exact use not verified in repository",
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=False,
    ),
    _p(
        "abuseipdb", Capability.ABUSE_REPORT, "AbuseIPDB",
        "unverified", CommercialStatus.UNRESOLVED,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=False, customer_display=False, export=False,
        derived_data=False, external_ai_processing=False,
        license_reference="CP9_1_ENRICHMENT_PROVIDER_EVALUATION.md §2: pricing/licensing not verified",
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=False,
    ),
    _p(
        "otx", Capability.THREAT_INTELLIGENCE, "AlienVault OTX",
        "unverified", CommercialStatus.UNRESOLVED,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=False, customer_display=False, export=False,
        derived_data=False, external_ai_processing=False,
        license_reference="OSINT link only in core/intel.py; terms not verified in repository",
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=False,
    ),
    _p(
        "sslmate", Capability.CERTIFICATE_TRANSPARENCY, "SSLMate CT Search API v1",
        "evaluation", CommercialStatus.RESEARCH_PERMITTED,
        collection=True, normalization=True, temporary_storage=True,
        persistent_storage=False, customer_display=False, export=False,
        derived_data=False, external_ai_processing=False, quota_limited=True,
        license_reference=(
            "SSLMate CT Search API: personal/evaluation queries without account; "
            "commercial ingestion requires owner-approved account and ToS review"
        ),
        verification_date="2026-11-29",
        experimental_enablement=True, production_enablement=False,
    ),
)


__all__ = [
    "ATTRIBUTION_REQUIRED",
    "CUSTOMER_USE_UNRESOLVED",
    "DEFAULT_POLICIES",
    "GDPR_PERSONAL_DATA",
    "NO_OEM_RESALE",
    "QUOTA_LIMITS_APPLY",
    "SHARE_ALIKE",
    "AI_TRAINING_RESTRICTED",
    "Capability",
    "CommercialStatus",
    "Environment",
    "Operation",
    "PermitDecision",
    "ProviderPolicy",
    "ProviderPolicyRegistry",
    "ReasonCode",
]
