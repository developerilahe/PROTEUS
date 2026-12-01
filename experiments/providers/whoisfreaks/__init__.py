"""Bounded experimental WhoisFreaks client.

Public surface is deliberately small: credential wrapper, endpoint allowlist,
fail-closed credit ledger, client, and an offline replay harness. The default
transport performs no network I/O; a live transport requires an explicit,
caller-supplied opt-in and is never used by tests.
"""
from __future__ import annotations

from .client import (
    ALLOWED_ENDPOINTS,
    BASE_URL,
    ENV_KEY_NAME,
    AuthenticationError,
    ClientTimeout,
    Endpoint,
    EndpointBlocked,
    FetchResult,
    InsufficientCreditsError,
    InvalidParameter,
    InvalidPagination,
    LiveTransportDisabled,
    MalformedResponse,
    NoNetworkTransport,
    PaginationNotSupported,
    PaginationTruncated,
    PaginatedResult,
    RateLimitError,
    RequestMetadata,
    ResponseTooLarge,
    TransportRequest,
    TransportResponse,
    WhoisFreaksClient,
    WhoisFreaksError,
    load_api_key,
    resolve_endpoint,
)
from .ledger import (
    DEFAULT_EXPERIMENT_CEILING,
    RESERVED_CREDITS,
    BalanceUnverified,
    CreditLedger,
    CreditLimitExceeded,
    CreditReport,
    OwnerAuthorizationRequired,
    Reservation,
)
from .schema import (
    POLICY_VERSION as SCHEMA_POLICY_VERSION,
    MAX_PAYLOAD_BYTES,
    ProvenanceRecord,
    SchemaValidationError,
    Secret,
    ValidatedPage,
    make_provenance,
    provenance_failure_reasons,
    sanitize_payload,
    sanitize_text,
    validate_response,
)
from .replay import (
    POLICY_VERSION as REPLAY_POLICY_VERSION,
    ReplayReport,
    ReplayResponse,
    ReplayTransport,
    load_replay_response,
    run_replay,
)

__all__ = [
    "ALLOWED_ENDPOINTS", "BASE_URL", "ENV_KEY_NAME", "AuthenticationError",
    "ClientTimeout", "Endpoint", "EndpointBlocked", "FetchResult",
    "InsufficientCreditsError", "InvalidParameter", "InvalidPagination",
    "LiveTransportDisabled", "MalformedResponse", "NoNetworkTransport",
    "PaginationNotSupported", "PaginationTruncated", "PaginatedResult",
    "RateLimitError", "RequestMetadata", "ResponseTooLarge", "TransportRequest",
    "TransportResponse", "WhoisFreaksClient", "WhoisFreaksError", "load_api_key",
    "resolve_endpoint", "DEFAULT_EXPERIMENT_CEILING", "RESERVED_CREDITS",
    "BalanceUnverified", "CreditLedger", "CreditLimitExceeded", "CreditReport",
    "OwnerAuthorizationRequired", "Reservation", "SCHEMA_POLICY_VERSION",
    "MAX_PAYLOAD_BYTES", "ProvenanceRecord", "SchemaValidationError", "Secret",
    "ValidatedPage", "make_provenance", "provenance_failure_reasons",
    "sanitize_payload", "sanitize_text", "validate_response",
    "REPLAY_POLICY_VERSION", "ReplayReport", "ReplayResponse", "ReplayTransport",
    "load_replay_response", "run_replay",
]
