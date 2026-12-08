"""Provider registry, adapters, and policy (DIE-05B-R).

Provider adapters implement the transport-agnostic ``ProviderAdapter`` interface
and are selected by the ``ProviderRegistry`` based on organization AI
configuration. Policy-only modules (``core.providers.policy``) contain no
network I/O and make no provider calls.
"""
from .adapter import (
    ProviderAdapter,
    ProviderCapability,
    ProviderCapabilityDeclared,
    ProviderErrorInfo,
    ProviderFunding,
    ProviderIdentity,
    ProviderKind,
    ProviderReply,
    ProviderSelection,
    TransportCallError,
    redact_error,
    select_provider,
)
from .config import ProviderConfig, provider_config_from_env, provider_config_from_mapping
from .registry import ProviderRegistry, ProviderRegistryError
from .security import (
    EndpointValidationResult,
    EndpointSecurityError,
    is_safe_endpoint,
    validate_provider_endpoint,
    validate_custom_endpoint,
)
from .policy import (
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
    PermitDecision,
    ProviderPolicy,
    ProviderPolicyRegistry,
    ReasonCode,
)
from .kilo_adapter import KiloProviderAdapter

__all__ = [
    "AI_TRAINING_RESTRICTED",
    "ATTRIBUTION_REQUIRED",
    "CUSTOMER_USE_UNRESOLVED",
    "DEFAULT_POLICIES",
    "GDPR_PERSONAL_DATA",
    "NO_OEM_RESALE",
    "QUOTA_LIMITS_APPLY",
    "SHARE_ALIKE",
    "Capability",
    "CommercialStatus",
    "Environment",
    "Operation",
    "PermitDecision",
    "ProviderPolicy",
    "ProviderPolicyRegistry",
    "ReasonCode",
    "ProviderAdapter",
    "ProviderCapability",
    "ProviderCapabilityDeclared",
    "ProviderErrorInfo",
    "ProviderFunding",
    "ProviderIdentity",
    "ProviderKind",
    "ProviderReply",
    "ProviderSelection",
    "ProviderRegistry",
    "ProviderRegistryError",
    "KiloProviderAdapter",
    "TransportCallError",
    "ProviderConfig",
    "provider_config_from_env",
    "provider_config_from_mapping",
    "EndpointValidationResult",
    "EndpointSecurityError",
    "is_safe_endpoint",
    "validate_provider_endpoint",
    "validate_custom_endpoint",
    "redact_error",
    "select_provider",
]
