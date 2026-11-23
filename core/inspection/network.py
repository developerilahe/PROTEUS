"""Network-level SSRF protection and URL validation for website inspection.

This module implements destination allowlisting logic that runs *before*
and *during* any Playwright navigation. It complements (but does not replace)
Playwright request interception: per the project security requirements, URL
validation and request interception alone are not sufficient SSRF protection.
Network egress should additionally be restricted at the container/firewall
layer.

Protection provided (application layer):
- Only HTTP and HTTPS URL schemes are permitted.
- Loopback addresses (127.0.0.0/8, ::1) are blocked.
- RFC 1918 private ranges (10/8, 172.16/12, 192.168/16) are blocked.
- Link-local addresses (169.254/16, fe80::/10) are blocked, which includes
  the AWS/EC2 and Azure instance metadata endpoint 169.254.169.254.
- Reserved ranges (0.0.0.0/8, 240/4, multicast, etc.) are blocked.
- Shared address space (100.64.0.0/10, RFC 6598) is blocked explicitly.
- IPv4-mapped IPv6 addresses are classified by their mapped IPv4 address.
- Hostnames are resolved and every resolved address is checked against the
  prohibited ranges.
- Redirect destinations are validated against the same rules at request time.
- The final navigation URL is re-validated after navigation completes.

Limitations (require deployment-level controls):
- DNS rebinding: a hostname that resolves to a public address at pre-flight
  validation time may resolve to a private address by the time Chromium
  connects. Application-level validation cannot fully eliminate this TOCTOU
  window. Network-level egress filtering (dedicated container, controlled
  proxy/firewall) is required to fully mitigate.
- Playwright request interception can be bypassed by sophisticated payloads;
  it is defense-in-depth, not a primary security boundary.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

# Regex matching a bare IPv4 literal (e.g. "127.0.0.1" or "192.168.1.1").
_IPV4_LITERAL_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")

# IPv6 link-local prefix fe80::/10.
_IPV6_LINK_LOCAL_PREFIX = ipaddress.IPv6Network("fe80::/10")

# Cloud / instance metadata endpoint (AWS, GCP, Azure also use this range).
_METADATA_NETWORK = ipaddress.IPv4Network("169.254.169.254/32")

# Shared address space (RFC 6598). Not covered by ipaddress.is_private in all
# Python versions; explicitly prohibited because it can route to carrier or
# internal services in some environments.
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")


class NavigationBlocked(Exception):
    """Raised when a navigation destination is prohibited by SSRF policy."""

    def __init__(self, message: str, url: str) -> None:
        super().__init__(message)
        self.url = url


def _is_private_or_reserved(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is loopback, private, link-local,
    reserved, multicast, CGNAT/shared space, or a cloud metadata endpoint."""
    # Classify IPv4-mapped IPv6 by the mapped IPv4 address so CGNAT and other
    # IPv4-only policies apply consistently.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_private_or_reserved(ip.ipv4_mapped)
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved:
        return True
    if ip.is_multicast or ip.is_unspecified:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in _METADATA_NETWORK:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip in _IPV6_LINK_LOCAL_PREFIX:
        return True
    return False


def is_prohibited_address(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Public policy predicate shared by URL evaluation and inspection.

    Keeping one predicate prevents divergence between "can the browser go
    there?" and "may we echo this address back?".
    """
    return _is_private_or_reserved(ip)


def _is_hostname_blocked(host: str) -> bool:
    """Resolve a hostname and block if any resolved address is prohibited.

    DNS rebinding mitigation: we resolve the hostname fresh each call.
    Callers should re-validate after any redirect because the resolved
    address may change between the initial navigation and a subsequent hop.
    """
    try:
        infos = __import__("socket").getaddrinfo(host, None, type=__import__("socket").SOCK_STREAM)
    except OSError:
        # If we cannot resolve the host at all, fail closed: block it.
        return True
    for _family, _type, _proto, _canon, sockaddr in infos:
        address = sockaddr[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if _is_private_or_reserved(ip):
            return True
    return False


def _parse_ipv4_literal(host: str) -> ipaddress.IPv4Address | None:
    """Parse a dotted-decimal IPv4 literal, validating octet ranges."""
    match = _IPV4_LITERAL_RE.match(host)
    if not match:
        return None
    octets = [int(g) for g in match.groups()]
    if any(o > 255 for o in octets):
        return None
    try:
        return ipaddress.IPv4Address(".".join(str(o) for o in octets))
    except ValueError:
        return None


def validate_url_scheme(url: str) -> None:
    """Ensure the URL uses an allowed scheme (http or https only).

    Raises:
        NavigationBlocked: If the scheme is not http/https or the URL is
            malformed.
    """
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise NavigationBlocked(f"Malformed URL: {exc}", url) from exc

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise NavigationBlocked(
            f"Unsupported URL scheme '{scheme or 'none'}'; only http and https are allowed",
            url,
        )
    if not parts.hostname:
        raise NavigationBlocked("URL has no hostname", url)


def is_destination_allowed(url: str) -> bool:
    """Return True if the URL's destination passes SSRF policy.

    This validates the scheme, rejects IP literals that resolve to prohibited
    ranges, and resolves hostnames to check every resolved address. It does
    not perform a network request; it is a pre-flight policy check.

    Raises:
        NavigationBlocked: If the destination is prohibited.
    """
    validate_url_scheme(url)
    parts = urlsplit(url)
    host = parts.hostname or ""

    # Bare IPv4 literal: validate octets and check the address directly.
    ip = _parse_ipv4_literal(host)
    if ip is not None:
        if _is_private_or_reserved(ip):
            raise NavigationBlocked(
                f"Destination IP {ip} is prohibited by SSRF policy", url
            )
        return True

    # Generic literal handling. `urlsplit().hostname` strips the brackets from
    # IPv6 literals, and IPv4-mapped IPv6 must be classified as the mapped
    # address. This replaces the previous dead `host.startswith("[")` branch.
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if _is_private_or_reserved(literal):
            raise NavigationBlocked(
                f"Destination IP {literal} is prohibited by SSRF policy", url
            )
        return True

    # Hostname: resolve and check every resolved address.
    if _is_hostname_blocked(host):
        raise NavigationBlocked(
            f"Hostname {host!r} resolves to a prohibited address", url
        )
    return True


def is_redirect_destination_allowed(to_url: str) -> bool:
    """Validate a redirect destination against SSRF policy.

    The redirect target is checked independently of the origin URL because a
    same-origin page may redirect to a prohibited external address.

    Raises:
        NavigationBlocked: If the redirect destination is prohibited.
    """
    return is_destination_allowed(to_url)
