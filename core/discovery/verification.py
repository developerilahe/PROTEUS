
"""Optional, read-only DNS and website verification."""

from __future__ import annotations

from dataclasses import dataclass

from ..inspection.network import NavigationBlocked
from ..normalize import to_ascii
from .secure_http import probe_scheme, validated_addresses


@dataclass(frozen=True)
class VerificationResult:
    domain: str
    dns_active: bool | None
    website_reachable: bool | None
    ip_addresses: tuple[str, ...]
    source: str = "NOT CHECKED"


def _resolve_public_ips(domain: str) -> tuple[str, ...]:
    """Resolve and validate addresses with the shared SSRF policy.

    DD-002: `is_global` alone accepts multicast; the shared policy explicitly
    blocks multicast, CGNAT, metadata, mapped IPv6 and other prohibited ranges.
    """
    try:
        approved = validated_addresses(domain)
    except (NavigationBlocked, OSError, ValueError):
        return ()
    return tuple(dict.fromkeys(address for _family, _ip, address in approved))


def _probe_site(domain: str, scheme: str, timeout: float) -> bool:
    """HEAD probe using a freshly resolved, policy-validated pinned address.

    DD-002: the address used for the connection is selected and validated
    immediately before connecting; a second DNS answer cannot redirect it.
    """
    return probe_scheme(domain, scheme, timeout)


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
