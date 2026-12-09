"""DIE-07A: provider policy enforcement at downstream operations.

Policy-only and offline: this module performs no network I/O, opens no
database connection, activates no provider and makes no scoring decision. Every
helper fails closed for an unknown provider, capability, operation, runtime
classification or evidence provenance. Callers must invoke the helper at the
operation boundary; a granted collection right never implies any downstream
right, because each operation is resolved independently from the registry.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Mapping

from .policy import (
    ATTRIBUTION_REQUIRED,
    DEFAULT_POLICIES,
    Capability,
    Environment,
    Operation,
    ProviderPolicy,
    ProviderPolicyRegistry,
    ReasonCode,
)


class RuntimeMode(str, Enum):
    """Explicit runtime classification. Never inferred from a key or endpoint."""

    CONTROLLED_TEST = "controlled_test"
    INTERNAL_RESEARCH = "internal_research"
    DEVELOPMENT = "development"
    STAGING = "staging"
    COMMERCIAL_PRODUCTION = "commercial_production"


class DownstreamOperation(str, Enum):
    """The operations DIE-07A requires to be enforced separately."""

    EXTERNAL_COLLECTION = "external_collection"
    RESPONSE_TRANSFORMATION = "response_transformation"
    IN_MEMORY_CACHE = "in_memory_cache"
    PERSISTENT_CACHE = "persistent_cache"
    POSTGRES_PERSISTENCE = "postgres_persistence"
    API_SERIALIZATION = "api_serialization"
    CUSTOMER_DISPLAY = "customer_display"
    REPORT_GENERATION = "report_generation"
    EXPORT = "export"
    EXTERNAL_AI = "external_ai"
    DERIVED_INTELLIGENCE = "derived_intelligence"


class EnforcementReason(str, Enum):
    """Fail-closed reasons introduced by the enforcement layer itself."""

    UNKNOWN_RUNTIME_MODE = "UNKNOWN_RUNTIME_MODE"
    RUNTIME_MODE_DENIED = "RUNTIME_MODE_DENIED"
    PROVENANCE_MISMATCH = "PROVENANCE_MISMATCH"
    UNKNOWN_LICENSE_REF = "UNKNOWN_LICENSE_REF"
    NO_TRACEABLE_PROVIDER = "NO_TRACEABLE_PROVIDER"
    INCOMPLETE_LINEAGE = "INCOMPLETE_LINEAGE"
    TENANT_MISMATCH = "TENANT_MISMATCH"


@dataclass(frozen=True)
class EnforcementDecision:
    """Result of one operation check; safe to log and to hand to a caller."""

    allow: bool
    reason_code: ReasonCode | EnforcementReason
    conditions: tuple[str, ...] = ()
    provider_id: str = ""
    capability: Capability | None = None
    operation: DownstreamOperation | None = None
    policy_operation: Operation | None = None
    runtime_mode: RuntimeMode | None = None
    source: str = "provider_policy"

    @property
    def denied(self) -> bool:
        return not self.allow

    @property
    def reason(self) -> str:
        return self.reason_code.value


class ProviderPolicyViolation(PermissionError):
    """Raised by :func:`require` when an operation must not proceed."""

    def __init__(self, decision: EnforcementDecision) -> None:
        self.decision = decision
        super().__init__(
            f"provider operation denied: {decision.operation or 'unknown'} "
            f"for {decision.provider_id or 'unknown'} ({decision.reason})"
        )


def require(decision: EnforcementDecision) -> EnforcementDecision:
    """Fail-closed guard for callers that cannot branch on a decision."""
    if decision.denied:
        raise ProviderPolicyViolation(decision)
    return decision


# Each downstream operation maps to exactly one registry cell. Persistent cache
# and PostgreSQL persistence both require the stricter persistent-storage cell;
# report generation requires the export cell, because a report is an egress.
_OPERATION_MAP: Mapping[DownstreamOperation, Operation] = {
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

_RUNTIME_ENVIRONMENT: Mapping[RuntimeMode, Environment] = {
    RuntimeMode.CONTROLLED_TEST: Environment.EXPERIMENTAL,
    RuntimeMode.INTERNAL_RESEARCH: Environment.EXPERIMENTAL,
    RuntimeMode.DEVELOPMENT: Environment.EXPERIMENTAL,
    RuntimeMode.STAGING: Environment.COMMERCIAL,
    RuntimeMode.COMMERCIAL_PRODUCTION: Environment.PRODUCTION,
}

_CUSTOMER_FACING = frozenset(
    {RuntimeMode.STAGING, RuntimeMode.COMMERCIAL_PRODUCTION}
)

# DNSniffer's terms cover research/business API use only: no commercial product
# integration. The registry still records its research cells unchanged; this
# layer disables the provider as a whole in customer-facing runtime modes.
_COMMERCIAL_INTEGRATION_DISABLED = frozenset({"dnsniffer"})

_MODE_ALIASES: Mapping[str, RuntimeMode] = {
    "controlled_test": RuntimeMode.CONTROLLED_TEST,
    "test": RuntimeMode.CONTROLLED_TEST,
    "testing": RuntimeMode.CONTROLLED_TEST,
    "ci": RuntimeMode.CONTROLLED_TEST,
    "internal_research": RuntimeMode.INTERNAL_RESEARCH,
    "research": RuntimeMode.INTERNAL_RESEARCH,
    "development": RuntimeMode.DEVELOPMENT,
    "dev": RuntimeMode.DEVELOPMENT,
    "staging": RuntimeMode.STAGING,
    "stage": RuntimeMode.STAGING,
    "commercial_production": RuntimeMode.COMMERCIAL_PRODUCTION,
    "production": RuntimeMode.COMMERCIAL_PRODUCTION,
    "commercial": RuntimeMode.COMMERCIAL_PRODUCTION,
    "prod": RuntimeMode.COMMERCIAL_PRODUCTION,
}


def _coerce(enum_type, value):
    if isinstance(value, enum_type):
        return value
    if value is None:
        return None
    try:
        return enum_type(str(value).strip().lower())
    except (ValueError, TypeError):
        return None


def _coerce_mode(value: Any) -> RuntimeMode | None:
    if isinstance(value, RuntimeMode):
        return value
    if value is None:
        return None
    return _MODE_ALIASES.get(str(value).strip().lower())


def classify_runtime(
    mode: Any = None,
    *,
    environment: Any = None,
    environ: Mapping[str, str] | None = None,
) -> RuntimeMode | None:
    """Classify the runtime strictly; missing or invalid input returns None.

    An explicit mode and a deployment marker are both considered. If either is
    customer-facing the stricter mode wins, so a caller cannot downgrade a
    production deployment to a research mode to unlock restricted collection.
    """
    env = os.environ if environ is None else environ
    candidates: list[RuntimeMode] = []
    if mode is not None:
        explicit = _coerce_mode(mode)
        if explicit is None:
            return None
        candidates.append(explicit)

    marker = environment
    if marker is None:
        marker = env.get("PROTEUS_RUNTIME_MODE") or env.get("PROTEUS_ENV")
    if marker is not None and str(marker).strip():
        resolved = _coerce_mode(marker)
        if resolved is None:
            return None
        candidates.append(resolved)

    if not candidates:
        return None
    if any(item in _CUSTOMER_FACING for item in candidates):
        if RuntimeMode.COMMERCIAL_PRODUCTION in candidates:
            return RuntimeMode.COMMERCIAL_PRODUCTION
        return RuntimeMode.STAGING
    return candidates[0]


def _resolve_mode(
    runtime_mode: Any,
    *,
    environment: Any,
    environ: Mapping[str, str] | None,
) -> RuntimeMode | None:
    if runtime_mode is not None:
        return classify_runtime(runtime_mode, environment=environment, environ=environ)
    return classify_runtime(environment=environment, environ=environ)


def _deny(
    reason: ReasonCode | EnforcementReason,
    *,
    operation: DownstreamOperation | None = None,
    policy_operation: Operation | None = None,
    runtime_mode: RuntimeMode | None = None,
    provider_id: str = "",
    capability: Capability | None = None,
    source: str = "provider_policy",
) -> EnforcementDecision:
    return EnforcementDecision(
        False,
        reason,
        operation=operation,
        policy_operation=policy_operation,
        runtime_mode=runtime_mode,
        provider_id=provider_id,
        capability=capability,
        source=source,
    )


def enforce_provider_operation(
    provider_id: Any,
    capability: Any,
    operation: Any,
    *,
    runtime_mode: Any = None,
    environment: Any = None,
    environ: Mapping[str, str] | None = None,
    registry: ProviderPolicyRegistry | None = None,
) -> EnforcementDecision:
    """Resolve one (provider, capability, downstream op, runtime) licence cell."""
    mode = _resolve_mode(runtime_mode, environment=environment, environ=environ)
    if mode is None:
        return _deny(EnforcementReason.UNKNOWN_RUNTIME_MODE)
    downstream = _coerce(DownstreamOperation, operation)
    if downstream is None:
        return _deny(ReasonCode.UNKNOWN_OPERATION, runtime_mode=mode)
    cap = _coerce(Capability, capability)
    if cap is None:
        return _deny(
            ReasonCode.UNKNOWN_CAPABILITY, operation=downstream, runtime_mode=mode
        )
    pid = str(provider_id).strip().lower() if provider_id is not None else ""
    if not pid:
        return _deny(
            ReasonCode.UNKNOWN_PROVIDER,
            operation=downstream,
            capability=cap,
            runtime_mode=mode,
        )

    policy_operation = _OPERATION_MAP[downstream]
    if mode in _CUSTOMER_FACING and pid in _COMMERCIAL_INTEGRATION_DISABLED:
        return _deny(
            EnforcementReason.RUNTIME_MODE_DENIED,
            provider_id=pid,
            capability=cap,
            operation=downstream,
            policy_operation=policy_operation,
            runtime_mode=mode,
        )
    # No verified source grants third-party model forwarding; keep an explicit
    # guard so a future permissive policy cell cannot silently enable it.
    if downstream is DownstreamOperation.EXTERNAL_AI:
        return _deny(
            ReasonCode.OPERATION_NOT_PERMITTED,
            provider_id=pid,
            capability=cap,
            operation=downstream,
            policy_operation=policy_operation,
            runtime_mode=mode,
        )

    active_registry = registry if registry is not None else ProviderPolicyRegistry()
    decision = active_registry.permit(
        pid, cap, policy_operation, environment=_RUNTIME_ENVIRONMENT[mode]
    )
    return EnforcementDecision(
        allow=decision.allow,
        reason_code=decision.reason_code,
        conditions=decision.conditions,
        provider_id=pid,
        capability=cap,
        operation=downstream,
        policy_operation=policy_operation,
        runtime_mode=mode,
    )


def _read(record: Any, *names: str) -> Any:
    for name in names:
        value = (
            record.get(name)
            if isinstance(record, Mapping)
            else getattr(record, name, None)
        )
        if value not in (None, ""):
            return value
    return None


def _text(value: Any) -> str:
    if isinstance(value, Enum):
        return str(value.value).lower()
    return str(value or "").strip().lower()


def _provider_aliases(registry: ProviderPolicyRegistry | None) -> dict[str, str]:
    """Known names for each provider, including licence-reference tokens."""
    aliases: dict[str, str] = {}
    if registry is None:
        policies: Iterable[ProviderPolicy] = DEFAULT_POLICIES
    else:
        # Read-only inspection so a caller-supplied registry is honoured too.
        policies = tuple(registry._policies.values())
    for policy in policies:
        aliases[policy.provider_id] = policy.provider_id
        aliases[_text(policy.product)] = policy.provider_id
    aliases.update(
        {
            "ipinfo-lite-cc-by-sa-4.0": "ipinfo_lite",
            # The in-process cache and projected facts use "ipinfo:lite" as the
            # source token; without this alias a cached record whose licence
            # reference was stripped would look like first-party data.
            "ipinfo": "ipinfo_lite",
            "dnsniffer_public_research_api_v1": "dnsniffer",
        }
    )
    return aliases


def _providers_in_provenance(
    record: Any, registry: ProviderPolicyRegistry | None
) -> tuple[tuple[str, ...], bool]:
    """Resolve provider identities from provenance/licence metadata only.

    Values (registrar names, IP strings, ASN text) are deliberately never
    inspected: copying a provider value into a generic field must not change
    which licence governs the record.
    """
    aliases = _provider_aliases(registry)
    metadata = _read(record, "source_metadata", "provenance")
    texts = [
        _text(_read(record, "provider_id", "source_id")),
        _text(_read(record, "license_ref", "license_reference")),
        _text(_read(record, "upstream_source", "source")),
    ]
    if isinstance(metadata, Mapping):
        texts.append(_text(metadata.get("license_ref") or metadata.get("source_id")))
    found: set[str] = set()
    for text in texts:
        for alias, provider_id in aliases.items():
            if alias and alias in text:
                found.add(provider_id)
    license_ref = _text(_read(record, "license_ref", "license_reference"))
    unresolved_license = bool(
        license_ref
        and not any(alias in license_ref for alias in aliases)
        and license_ref not in {"synthetic_fixture"}
    )
    return tuple(sorted(found)), unresolved_license


_CAPABILITY_HINTS: Mapping[str, Capability] = {
    "dns_lookup": Capability.DNS_LOOKUP,
    "dns_a": Capability.DNS_LOOKUP,
    "dns_aaaa": Capability.DNS_LOOKUP,
    "dns_mx": Capability.DNS_LOOKUP,
    "dns_ns": Capability.DNS_LOOKUP,
    "dns": Capability.DNS_LOOKUP,
    "rdap_lookup": Capability.RDAP_LOOKUP,
    "rdap": Capability.RDAP_LOOKUP,
    "rdap_registration": Capability.RDAP_LOOKUP,
    "registration": Capability.RDAP_LOOKUP,
    "whois_lookup": Capability.WHOIS_LOOKUP,
    "domain_registration": Capability.DOMAIN_REGISTRATION,
    "new_registration": Capability.NEW_REGISTRATION,
    "tls_certificate": Capability.TLS_CERTIFICATE,
    "certificate_observation": Capability.TLS_CERTIFICATE,
    "tls": Capability.TLS_CERTIFICATE,
    "certificate": Capability.TLS_CERTIFICATE,
    "certificate_transparency": Capability.CERTIFICATE_TRANSPARENCY,
    "ip_geolocation": Capability.IP_GEOLOCATION,
    "ip_infrastructure": Capability.IP_GEOLOCATION,
    "domain_reputation": Capability.DOMAIN_REPUTATION,
    "threat_report": Capability.DOMAIN_REPUTATION,
    "reputation": Capability.DOMAIN_REPUTATION,
    "malware_url": Capability.MALWARE_URL,
    "threat_feed": Capability.THREAT_FEED,
    "abuse_report": Capability.ABUSE_REPORT,
    "threat_intelligence": Capability.THREAT_INTELLIGENCE,
    "web_risk": Capability.WEB_RISK,
}


def _capability_for(record: Any, registry: ProviderPolicyRegistry) -> Capability | None:
    explicit = _coerce(Capability, _read(record, "capability"))
    if explicit is not None:
        return explicit
    # Source-qualified provider endpoints (e.g. whoisjson:whois) carry their
    # exact policy capability even when normalized into a generic evidence_type
    # such as RDAP_REGISTRATION.
    source_text = " ".join(
        _text(_read(record, key))
        for key in ("source_id", "upstream_source", "source")
    )
    if "whoisjson:whois" in source_text:
        return Capability.WHOIS_LOOKUP
    if "whoisjson:nslookup" in source_text:
        return Capability.DNS_LOOKUP
    if "whoisjson:ssl_cert_check" in source_text:
        return Capability.TLS_CERTIFICATE
    for name in ("evidence_type", "dimension"):
        text = _text(_read(record, name))
        if text in _CAPABILITY_HINTS:
            return _CAPABILITY_HINTS[text]
    return None


def enforce_evidence_operation(
    record: Any,
    operation: Any,
    *,
    runtime_mode: Any = None,
    environment: Any = None,
    environ: Mapping[str, str] | None = None,
    registry: ProviderPolicyRegistry | None = None,
) -> EnforcementDecision:
    """Enforce an operation against the provenance/licence of an evidence record.

    This is the bypass-resistant entry point: the provider identity is taken
    from provenance and licence metadata, not from a generic value field. A
    record whose licence reference names another provider is denied rather than
    being relabelled.
    """
    mode = _resolve_mode(runtime_mode, environment=environment, environ=environ)
    if mode is None:
        return _deny(EnforcementReason.UNKNOWN_RUNTIME_MODE)
    downstream = _coerce(DownstreamOperation, operation)
    if downstream is None:
        return _deny(ReasonCode.UNKNOWN_OPERATION, runtime_mode=mode)
    policy_operation = _OPERATION_MAP[downstream]
    active_registry = registry if registry is not None else ProviderPolicyRegistry()

    providers, unresolved_license = _providers_in_provenance(record, active_registry)
    if len(providers) > 1:
        return _deny(
            EnforcementReason.PROVENANCE_MISMATCH,
            operation=downstream,
            policy_operation=policy_operation,
            runtime_mode=mode,
            source="license_ref",
        )
    if unresolved_license:
        return _deny(
            EnforcementReason.UNKNOWN_LICENSE_REF,
            operation=downstream,
            policy_operation=policy_operation,
            runtime_mode=mode,
            source="license_ref",
        )
    if not providers:
        return _deny(
            EnforcementReason.NO_TRACEABLE_PROVIDER,
            operation=downstream,
            policy_operation=policy_operation,
            runtime_mode=mode,
            source="license_ref",
        )

    provider_id = providers[0]
    cap = _capability_for(record, active_registry)
    if cap is None:
        registered = active_registry.policies_for(provider_id)
        if len(registered) != 1:
            return _deny(
                ReasonCode.UNKNOWN_CAPABILITY,
                provider_id=provider_id,
                operation=downstream,
                policy_operation=policy_operation,
                runtime_mode=mode,
                source="license_ref",
            )
        cap = registered[0].capability

    decision = enforce_provider_operation(
        provider_id,
        cap,
        downstream,
        runtime_mode=mode,
        environ={},
        registry=active_registry,
    )
    if decision.source != "license_ref":
        decision = EnforcementDecision(
            decision.allow,
            decision.reason_code,
            decision.conditions,
            decision.provider_id,
            decision.capability,
            decision.operation,
            decision.policy_operation,
            decision.runtime_mode,
            source="license_ref",
        )
    return decision


def enforce_collect(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_evidence_operation(
        record, DownstreamOperation.EXTERNAL_COLLECTION, **kwargs
    )


def enforce_display(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_evidence_operation(
        record, DownstreamOperation.CUSTOMER_DISPLAY, **kwargs
    )


def enforce_persist(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_evidence_operation(
        record, DownstreamOperation.POSTGRES_PERSISTENCE, **kwargs
    )


def enforce_report(record: Any, **kwargs: Any) -> EnforcementDecision:
    """Gate for agent B's report generation (export cell)."""
    return enforce_evidence_operation(
        record, DownstreamOperation.REPORT_GENERATION, **kwargs
    )


def enforce_export(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_evidence_operation(record, DownstreamOperation.EXPORT, **kwargs)


def enforce_external_ai(record: Any, **kwargs: Any) -> EnforcementDecision:
    """Gate for agent B's AI/external-model forwarding (always denied)."""
    return enforce_evidence_operation(
        record, DownstreamOperation.EXTERNAL_AI, **kwargs
    )


def enforce_derive(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_evidence_operation(
        record, DownstreamOperation.DERIVED_INTELLIGENCE, **kwargs
    )


def attribution_lines(
    record: Any,
    *,
    operation: Any = DownstreamOperation.CUSTOMER_DISPLAY,
    runtime_mode: Any = None,
    registry: ProviderPolicyRegistry | None = None,
) -> tuple[str, ...]:
    """Attribution that must travel with a record on an allowed surface.

    Returns an empty tuple when the surface is denied, so a caller cannot
    display, export or publish a value without its required attribution.
    """
    decision = enforce_evidence_operation(
        record, operation, runtime_mode=runtime_mode, environ={}, registry=registry
    )
    if decision.denied or ATTRIBUTION_REQUIRED not in decision.conditions:
        return ()
    active_registry = registry if registry is not None else ProviderPolicyRegistry()
    policies = [
        policy
        for policy in active_registry.policies_for(decision.provider_id)
        if decision.capability is None or policy.capability is decision.capability
    ]
    return tuple(f"{policy.product} — {policy.license_reference}" for policy in policies)


# --- DIE-07B: application-sink enforcement -----------------------------------
#
# A "provider record" is any node that carries explicit provider identity or
# provider-derived labels. Generic values (registrar names, IP strings, ASN
# text, domain names) are never inspected to decide identity: doing so would
# let a copied value change which licence governs a record. Identity is read
# only from licence/provenance metadata, and a provider-labelled node without
# a licence lineage is denied rather than silently treated as first-party.

_IDENTITY_KEYS = (
    "provider_id", "source_id", "upstream_source", "source", "license_ref",
    "license_reference", "attribution", "provider_source", "provider_provenance",
)

_RAW_IDENTITY_KEYS = (
    *_IDENTITY_KEYS,
    "capability", "evidence_type", "dimension", "tenant_id", "derived_from",
    "transformation_version", "transform_id",
)

_PROVIDER_LABEL_KEYS = (
    "provider_asn", "provider_asn_org", "provider_asn_domain",
    "provider_country", "provider_country_code", "provider_continent",
    "provider_source", "provider_provenance", "provider_observed_at",
    "provider_collected_at", "attribution", "license_ref", "license_reference",
)

_NESTED_KEYS = (
    "facts", "source_metadata", "provenance", "provider_labels",
    "provider_provenance", "evidence_observations", "evidence", "observations",
    "candidate", "enrichment", "threat_assessment", "verification", "dna",
    "drift_data", "derived_from",
    # Alternate serializations and historical/cache records can carry provider
    # labels without the parent fact being labelled. They must be gated too.
    "signals", "initial_signals", "past_ips",
)


def _record_nodes(record: Any) -> list[tuple[Any, Any]]:
    """Bounded walk of a finding/facts structure, yielding (node, parent)."""
    nodes: list[tuple[Any, Any]] = []
    seen: set[int] = set()
    queue: list[tuple[Any, Any]] = [(record, None)]
    while queue and len(nodes) < 64:
        node, parent = queue.pop(0)
        if node is None or isinstance(node, (str, bytes, int, float, bool)):
            continue
        marker = id(node)
        if marker in seen:
            continue
        seen.add(marker)
        nodes.append((node, parent))
        if isinstance(node, Mapping):
            items = node.items()
        elif hasattr(node, "__dict__"):
            items = ((key, getattr(node, key, None)) for key in _NESTED_KEYS)
        else:
            continue
        for key, value in items:
            if value is None or isinstance(value, (str, bytes, int, float, bool)):
                continue
            if isinstance(value, Mapping):
                queue.append((value, node))
            elif isinstance(value, (list, tuple)):
                for item in value[:8]:
                    if not isinstance(item, (str, bytes, int, float, bool)):
                        queue.append((item, node))
            elif hasattr(value, "__dict__"):
                queue.append((value, node))
    return nodes


def _normalized_node(node: Any, parent: Any) -> dict[str, Any]:
    """Copy only identity/lineage metadata; never copy generic values."""
    view: dict[str, Any] = {}
    # Provider-derived labels are lineage too: a transformed or historical
    # record that kept a provider label but lost its licence reference must be
    # recognized as provider data and denied as INCOMPLETE_LINEAGE.
    for key in (*_RAW_IDENTITY_KEYS, *_PROVIDER_LABEL_KEYS):
        value = _read(node, key)
        if value in (None, ""):
            value = _read(parent, key) if parent is not None else None
        if value not in (None, ""):
            view[key] = value
    metadata = _read(node, "source_metadata", "provenance")
    if isinstance(metadata, Mapping):
        for key in ("license_ref", "license_reference", "source_id", "provider_id",
                    "attribution", "label"):
            value = _read(metadata, key)
            if value not in (None, "") and key not in view:
                view[key] = value
    return view


def provider_identity_views(
    record: Any, registry: ProviderPolicyRegistry | None = None
) -> list[dict[str, Any]]:
    """Return the provider-bearing nodes of a finding/facts structure.

    A node qualifies when its licence/provenance metadata names a known
    provider or when it carries explicit provider-derived labels (which must
    then have a licence lineage). Generic values cannot qualify a node.
    """
    active = registry if registry is not None else ProviderPolicyRegistry()
    aliases = _provider_aliases(active)
    views: list[dict[str, Any]] = []
    for node, parent in _record_nodes(record):
        view = _normalized_node(node, parent)
        if not view:
            continue
        matched = False
        for key in _IDENTITY_KEYS:
            text = _text(view.get(key))
            if any(alias and alias in text for alias in aliases):
                matched = True
                break
        labeled = any(view.get(key) not in (None, "") for key in _PROVIDER_LABEL_KEYS)
        if matched or labeled:
            views.append(view)
    return views


def _has_license_lineage(view: Mapping[str, Any]) -> bool:
    return any(
        _read(view, key) not in (None, "", "UNRESOLVED")
        for key in ("license_ref", "license_reference")
    )


# No registry cell grants OEM/resale/white-label redistribution. An explicit
# OEM purpose is therefore refused for every provider record rather than being
# silently treated as ordinary customer display or export.
_OEM_PURPOSES = frozenset({"oem", "resale", "resell", "redistribution", "white_label", "whitelabel"})


def _explicit_runtime_marker(
    runtime_mode: Any,
    environment: Any,
    environ: Mapping[str, str] | None,
) -> bool:
    if runtime_mode is not None or environment is not None:
        return True
    env = os.environ if environ is None else environ
    return bool(env.get("PROTEUS_RUNTIME_MODE") or env.get("PROTEUS_ENV"))


def enforce_sink(
    record: Any,
    operation: Any,
    *,
    runtime_mode: Any = None,
    environment: Any = None,
    environ: Mapping[str, str] | None = None,
    registry: ProviderPolicyRegistry | None = None,
    tenant_id: Any = None,
    purpose: Any = None,
) -> EnforcementDecision:
    """Gate a real application sink against every provider record it carries.

    Records without provider identity or provider-derived labels are ordinary
    first-party/fixture data and are not subject to provider licence checks.
    Any provider-bearing record is resolved independently from its licence
    lineage; one denial blocks the whole sink. An *invalid* classification
    fails closed. With no classification at all an unclassified caller is
    handled as customer-facing staging: it never inherits the experimental
    (research-only) cells, while already-cleared commercial evidence stays
    displayable with its attribution.
    """
    downstream = _coerce(DownstreamOperation, operation)
    if downstream is None:
        return _deny(ReasonCode.UNKNOWN_OPERATION)
    policy_operation = _OPERATION_MAP[downstream]
    views = provider_identity_views(record, registry)
    if not views:
        return EnforcementDecision(
            True, ReasonCode.ALLOWED, operation=downstream,
            policy_operation=policy_operation, source="no_provider_data",
        )
    if purpose is not None and _text(purpose) in _OEM_PURPOSES:
        return _deny(
            ReasonCode.OPERATION_NOT_PERMITTED,
            operation=downstream, policy_operation=policy_operation, source="license_ref",
        )

    mode = classify_runtime(runtime_mode, environment=environment, environ=environ)
    if mode is None:
        if _explicit_runtime_marker(runtime_mode, environment, environ):
            return _deny(
                EnforcementReason.UNKNOWN_RUNTIME_MODE,
                operation=downstream, policy_operation=policy_operation,
                source="license_ref",
            )
        # No explicit marker: do not treat the caller as a research/development
        # client. The strictest non-invalid classification applies so a missing
        # config cannot unlock research-only collection or storage cells.
        mode = RuntimeMode.STAGING

    conditions: list[str] = []
    providers: set[str] = set()
    for view in views:
        if tenant_id is not None and view.get("tenant_id") not in (None, ""):
            if _text(view["tenant_id"]) != _text(tenant_id):
                return _deny(
                    EnforcementReason.TENANT_MISMATCH,
                    operation=downstream, policy_operation=policy_operation,
                    runtime_mode=mode, source="license_ref",
                )
        if not _has_license_lineage(view):
            return _deny(
                EnforcementReason.INCOMPLETE_LINEAGE,
                operation=downstream, policy_operation=policy_operation,
                runtime_mode=mode, source="license_ref",
            )
        decision = enforce_evidence_operation(
            view, downstream, runtime_mode=mode, environ={}, registry=registry
        )
        if decision.denied:
            return decision
        conditions.extend(decision.conditions)
        if decision.provider_id:
            providers.add(decision.provider_id)
    return EnforcementDecision(
        True, ReasonCode.ALLOWED, conditions=tuple(dict.fromkeys(conditions)),
        provider_id=",".join(sorted(providers)), operation=downstream,
        policy_operation=policy_operation, runtime_mode=mode, source="license_ref",
    )


def require_sink(record: Any, operation: Any, **kwargs: Any) -> EnforcementDecision:
    """Fail-closed guard for exporters, reports and AI-context builders."""
    return require(enforce_sink(record, operation, **kwargs))


def guard_collection(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.EXTERNAL_COLLECTION, **kwargs)


def guard_transformation(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.RESPONSE_TRANSFORMATION, **kwargs)


def guard_in_memory_cache(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.IN_MEMORY_CACHE, **kwargs)


def guard_persistent_cache(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.PERSISTENT_CACHE, **kwargs)


def guard_postgres_persistence(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.POSTGRES_PERSISTENCE, **kwargs)


def guard_api_serialization(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.API_SERIALIZATION, **kwargs)


def guard_customer_display(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.CUSTOMER_DISPLAY, **kwargs)


def guard_report_generation(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.REPORT_GENERATION, **kwargs)


def guard_export(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.EXPORT, **kwargs)


def guard_external_ai(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.EXTERNAL_AI, **kwargs)


def guard_derived_intelligence(record: Any, **kwargs: Any) -> EnforcementDecision:
    return enforce_sink(record, DownstreamOperation.DERIVED_INTELLIGENCE, **kwargs)


__all__ = [
    "DownstreamOperation",
    "EnforcementDecision",
    "EnforcementReason",
    "ProviderPolicyViolation",
    "RuntimeMode",
    "attribution_lines",
    "classify_runtime",
    "enforce_collect",
    "enforce_derive",
    "enforce_display",
    "enforce_external_ai",
    "enforce_export",
    "enforce_evidence_operation",
    "enforce_persist",
    "enforce_provider_operation",
    "enforce_report",
    "enforce_sink",
    "guard_api_serialization",
    "guard_collection",
    "guard_customer_display",
    "guard_derived_intelligence",
    "guard_external_ai",
    "guard_export",
    "guard_in_memory_cache",
    "guard_persistent_cache",
    "guard_postgres_persistence",
    "guard_report_generation",
    "guard_transformation",
    "provider_identity_views",
    "require",
    "require_sink",
]
