"""Bounded HTTP client for the Task 3 discovery PoC.

Why this is separate from ``core.discovery.secure_http``: the production client
pins a single resolved address with ``socket`` and is Linux-oriented; on this
Windows host its first approved address can be IPv6 while the address string is
IPv4, producing ``WinError 10047``. This client keeps the same policy goals
(HTTPS only, no redirects, public addresses only, allowlisted providers, hard
body limit) while using ``requests`` for portable connection handling.

It never contacts a discovered candidate domain. Only fixed provider endpoints
passed by a source are fetched.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import time
from typing import Any, Mapping, Sequence

import requests

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_BYTES = 4_000_000
DEFAULT_USER_AGENT = (
    "PROTEUS-AltDiscovery-Research/0.1 "
    "(passive brand-domain discovery; no candidate navigation)"
)


class FetchError(RuntimeError):
    """Provider fetch failed; message contains a class, never raw response data."""


class BlockedDestination(FetchError):
    """URL or resolved address violates the outbound policy."""


class ResponseTooLarge(FetchError):
    """Provider response exceeded the configured body budget."""


def _is_prohibited(ip: ipaddress._BaseAddress) -> bool:
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or getattr(ip, "is_site_local", False)
    )


def _validate_url(url: str, allowed_hosts: Sequence[str] | None) -> str:
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    if parts.scheme != "https":
        raise BlockedDestination("only HTTPS provider endpoints are allowed")
    if parts.username or parts.password:
        raise BlockedDestination("credentials in provider URLs are not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or len(host) > 253:
        raise BlockedDestination("invalid provider hostname")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise BlockedDestination("IP-literal provider destinations are not allowed")
    if any(
        not label
        or len(label) > 63
        or label[0] == "-"
        or label[-1] == "-"
        or any(not (c.isalnum() or c == "-") for c in label)
        for label in host.split(".")
    ):
        raise BlockedDestination("invalid provider hostname syntax")
    if allowed_hosts is not None:
        allowed = {item.lower().rstrip(".") for item in allowed_hosts}
        if host not in allowed:
            raise BlockedDestination("provider host is not allowlisted")
    if parts.port not in (None, 443):
        raise BlockedDestination("only port 443 is allowed")
    return host


def _validate_resolution(host: str) -> None:
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FetchError("provider DNS resolution failed") from exc
    if not infos:
        raise FetchError("provider DNS resolution returned no addresses")
    for _family, _type, _proto, _canon, sockaddr in infos:
        try:
            address = ipaddress.ip_address(sockaddr[0])
        except (IndexError, TypeError, ValueError):
            continue
        if _is_prohibited(address):
            raise BlockedDestination("provider resolved to a non-public address")


def fetch(
    url: str,
    *,
    allowed_hosts: Sequence[str] | None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    retries: int = 0,
    user_agent: str = DEFAULT_USER_AGENT,
    session: requests.Session | None = None,
) -> "Response":
    """Fetch one provider URL with no redirects and a hard body limit."""
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    host = _validate_url(url, allowed_hosts)
    _validate_resolution(host)

    owns_session = session is None
    headers = {
        "User-Agent": user_agent,
        "Accept": "application/json, text/plain, */*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
    }

    last_error: Exception | None = None
    for attempt in range(max(0, retries) + 1):
        client = session or requests.Session()
        client.trust_env = False
        try:
            response = client.get(
                url,
                headers=headers,
                timeout=(min(10.0, timeout), timeout),
                allow_redirects=False,
                stream=True,
            )
        except (requests.Timeout, requests.ConnectionError) as exc:
            if owns_session:
                client.close()
            last_error = exc
            if attempt < retries:
                time.sleep(1.5 ** attempt)
                continue
            raise FetchError(type(exc).__name__) from exc
        except requests.RequestException as exc:
            if owns_session:
                client.close()
            raise FetchError(type(exc).__name__) from exc

        try:
            declared = response.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                raise ResponseTooLarge("declared body exceeds limit")
            buffer = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    buffer.extend(chunk)
                    if len(buffer) > max_bytes:
                        raise ResponseTooLarge("streamed body exceeds limit")
            status = int(response.status_code)
            headers_out = {k.lower(): v for k, v in response.headers.items()}
            final_url = response.url
        finally:
            response.close()
            if owns_session:
                client.close()

        if status in (500, 502, 503, 504) and attempt < retries:
            time.sleep(1.5 ** attempt)
            continue
        return Response(
            status=status,
            body=bytes(buffer),
            headers=headers_out,
            final_url=final_url,
        )

    raise FetchError(type(last_error).__name__ if last_error else "provider fetch failed")


class Response:
    """Minimal response object; keeps sources independent of requests types."""

    __slots__ = ("status", "body", "headers", "final_url")

    def __init__(self, status: int, body: bytes, headers: Mapping[str, str], final_url: str) -> None:
        self.status = int(status)
        self.body = bytes(body)
        self.headers = {str(k).lower(): str(v) for k, v in headers.items()}
        self.final_url = final_url

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeError, ValueError, TypeError) as exc:
            raise FetchError("provider returned invalid JSON") from exc

    def text(self) -> str:
        try:
            return self.body.decode("utf-8", errors="replace")
        except (UnicodeError, TypeError) as exc:
            raise FetchError("provider returned undecodable text") from exc
