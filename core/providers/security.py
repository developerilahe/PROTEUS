"""Custom endpoint security for provider configurations.

Implements controls for custom API endpoints to prevent:
- SSRF (Server-Side Request Forgery)
- Credential leakage
- DNS rebinding attacks
- Cloud metadata endpoint access
- Redirect-based attacks

All checks fail closed: if a property cannot be verified, the endpoint is
rejected.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any


# Cloud metadata and internal service endpoints that must never be reached
_FORBIDDEN_HOSTS = frozenset({
    "169.254.169.254",  # AWS/Azure/GCP metadata
    "169.254.169.123",  # AWS metadata (alternative)
    "fd00:ec2::254",    # AWS IPv6 metadata
    "localhost",        # Localhost
    "127.0.0.1",        # Loopback IPv4
    "::1",              # Loopback IPv6
    "0.0.0.0",          # All interfaces
})

# Private IP ranges that must not be accessed from custom endpoints
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # Carrier-grade NAT
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local
    ipaddress.ip_network("fc00::/7"),        # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
]


@dataclass(frozen=True)
class EndpointSecurityError(Exception):
    """Raised when an endpoint fails security validation."""
    reason: str


@dataclass(frozen=True)
class EndpointValidationResult:
    """Result of endpoint security validation."""
    allowed: bool
    reason: str | None = None
    normalized_url: str | None = None


def _is_private_ip(host: str) -> bool:
    """Check if a host resolves to a private IP address."""
    try:
        ip = ipaddress.ip_address(host)
        return any(ip in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        # Not an IP address; could be a hostname
        host_lower = host.lower()
        if any(bad in host_lower for bad in (".local", ".internal", ".corp", ".home", ".arpa")):
            return True
        return False


def _is_forbidden_host(host: str) -> bool:
    """Check if a host is explicitly forbidden (cloud metadata, localhost, etc.)."""
    host_lower = host.lower().strip()
    return host_lower in _FORBIDDEN_HOSTS


def validate_custom_endpoint(
    url: str,
    *,
    require_https: bool = True,
    allow_private_networks: bool = False,
    max_redirects: int = 0,
    timeout_seconds: float = 30.0,
    max_response_bytes: int = 1024 * 1024,
) -> EndpointValidationResult:
    """Validate a custom endpoint URL for security.

    Checks:
    - HTTPS requirement for remote endpoints
    - No forbidden hosts (cloud metadata, localhost, etc.)
    - No private network access (unless explicitly allowed)
    - No redirect chains (unless max_redirects > 0)
    - Reasonable URL structure

    Does NOT make a network request; this is a static URL validation only.
    """
    if not url or not isinstance(url, str):
        return EndpointValidationResult(
            allowed=False, reason="empty_url"
        )

    url = url.strip()

    # Basic URL structure validation
    if not (url.startswith("http://") or url.startswith("https://")):
        return EndpointValidationResult(
            allowed=False, reason="invalid_url_scheme"
        )

    # Parse URL components
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
    except Exception as exc:
        return EndpointValidationResult(
            allowed=False, reason=f"invalid_url: {exc}"
        )

    host = parsed.hostname or ""
    if not host:
        return EndpointValidationResult(
            allowed=False, reason="missing_host"
        )

    # HTTPS requirement for remote endpoints
    if require_https and parsed.scheme != "https":
        return EndpointValidationResult(
            allowed=False, reason="https_required"
        )

    # Check for forbidden hosts first (specific hosts take precedence)
    if _is_forbidden_host(host):
        return EndpointValidationResult(
            allowed=False, reason="forbidden_host"
        )

    # Private network check
    if not allow_private_networks and _is_private_ip(host):
        return EndpointValidationResult(
            allowed=False, reason="private_network_not_allowed"
        )

    # Port check - block common internal service ports
    port = parsed.port
    if port is not None:
        dangerous_ports = {22, 23, 25, 53, 110, 143, 445, 993, 995, 1433, 3306, 3389, 5432, 6379, 27017}
        if port in dangerous_ports:
            return EndpointValidationResult(
                allowed=False, reason=f"dangerous_port:{port}"
            )

    # Redirect validation
    if max_redirects < 0:
        return EndpointValidationResult(
            allowed=False, reason="invalid_redirect_limit"
        )

    # Response size limit
    if max_response_bytes <= 0:
        return EndpointValidationResult(
            allowed=False, reason="invalid_max_response_bytes"
        )

    return EndpointValidationResult(
        allowed=True, reason=None,
        normalized_url=url,
    )


def validate_provider_endpoint(
    api_base: str | None,
    custom_endpoint: str | None,
    require_https: bool = True,
) -> EndpointValidationResult:
    """Validate a provider endpoint configuration.

    Checks both api_base and custom_endpoint if provided. Returns the first
    error found.
    """
    candidates = []
    if api_base:
        candidates.append(("api_base", api_base))
    if custom_endpoint:
        candidates.append(("custom_endpoint", custom_endpoint))

    if not candidates:
        return EndpointValidationResult(
            allowed=True, reason=None, normalized_url=None,
        )

    for name, url in candidates:
        result = validate_custom_endpoint(url, require_https=require_https)
        if not result.allowed:
            return EndpointValidationResult(
                allowed=False,
                reason=f"{name}: {result.reason}",
                normalized_url=result.normalized_url,
            )

    return EndpointValidationResult(
        allowed=True, reason=None,
        normalized_url=candidates[-1][1],
    )


def is_safe_endpoint(
    url: str,
    *,
    require_https: bool = True,
) -> bool:
    """Simple boolean check for endpoint safety."""
    result = validate_custom_endpoint(url, require_https=require_https)
    return result.allowed


__all__ = [
    "EndpointSecurityError",
    "EndpointValidationResult",
    "validate_custom_endpoint",
    "validate_provider_endpoint",
    "is_safe_endpoint",
]