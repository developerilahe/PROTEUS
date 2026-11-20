
"""Optional, read-only DNS and website verification."""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass

from ..normalize import to_ascii


@dataclass(frozen=True)
class VerificationResult:
    domain: str
    dns_active: bool | None
    website_reachable: bool | None
    ip_addresses: tuple[str, ...]
    source: str = "NOT CHECKED"


def _resolve_public_ips(domain: str) -> tuple[str, ...]:
    """Resolve public IP addresses without treating failures as proof."""
    results = socket.getaddrinfo(
        domain,
        None,
        type=socket.SOCK_STREAM,
    )

    ips = sorted({entry[4][0] for entry in results})

    # Avoid probing private, loopback, or reserved infrastructure.
    if not ips or not all(
        ipaddress.ip_address(ip).is_global for ip in ips
    ):
        return ()

    return tuple(ips)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _probe_site(domain: str, scheme: str, timeout: float) -> bool:
    """Check for an HTTP response without following redirects."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
    )

    request = urllib.request.Request(
        f"{scheme}://{domain}/",
        method="HEAD",
        headers={"User-Agent": "PROTEUS-Defensive-Verification/1.0"},
    )

    try:
        with opener.open(request, timeout=timeout):
            return True
    except urllib.error.HTTPError:
        # 301, 403, 404, etc. still indicate an HTTP response.
        return True
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
    ):
        return False


def verify_domain(
    domain: str,
    *,
    online: bool = False,
    check_website: bool = True,
    timeout: float = 3.0,
) -> VerificationResult:
    """
    Optionally verify DNS resolution and HTTP responsiveness.

    online=False performs no network activity.

    None means unknown/not checked.
    A failed lookup is not proof that a domain is unregistered.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    ascii_domain = to_ascii(domain).lower()

    labels = ascii_domain.split(".")
    if (
        len(labels) < 2
        or any(
            not label
            or len(label) > 63
            or not all(
                ch.isascii() and (ch.isalnum() or ch == "-")
                for ch in label
            )
            or label.startswith("-")
            or label.endswith("-")
            for label in labels
        )
    ):
        raise ValueError("Invalid domain")

    if not online:
        return VerificationResult(
            domain=ascii_domain,
            dns_active=None,
            website_reachable=None,
            ip_addresses=(),
        )

    try:
        ips = _resolve_public_ips(ascii_domain)
    except (OSError, ValueError):
        ips = ()

    if not ips:
        return VerificationResult(
            domain=ascii_domain,
            dns_active=None,
            website_reachable=None,
            ip_addresses=(),
            source="LIVE DNS ATTEMPT",
        )

    reachable = None

    if check_website:
        reachable = (
            _probe_site(ascii_domain, "https", timeout)
            or _probe_site(ascii_domain, "http", timeout)
        )

    return VerificationResult(
        domain=ascii_domain,
        dns_active=True,
        website_reachable=reachable,
        ip_addresses=ips,
        source="LIVE PUBLIC CHECK",
    )
