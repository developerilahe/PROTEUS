"""Bounded HTTPS transport with pinned, policy-validated destinations.

Shared by domain-discovery CT/RDAP lookups and live site verification so that
all outbound requests use the same SSRF policy as website inspection.

Key properties:
- No ambient proxies and no automatic redirects.
- Hostname syntax is validated; IP literals are rejected for provider hosts.
- Every resolved address is checked with the shared prohibited-address policy.
- The connection is made to the validated, pinned address; the hostname is
  preserved for TLS SNI and certificate verification, so a second DNS answer
  cannot redirect the connection to a prohibited destination.
- Responses are streamed with strict header/body limits and bounded timeouts.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Sequence
from urllib.parse import urlsplit

from ..inspection.network import NavigationBlocked, is_prohibited_address

DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_BYTES = 2_000_000
DEFAULT_MAX_HEADER_BYTES = 16_384
_READ_CHUNK = 8_192


class SecureFetchError(RuntimeError):
    """Transport or response-format failure (never includes raw response data)."""


class ResponseTooLarge(SecureFetchError):
    """Response exceeded the configured header or body budget."""


@dataclass(frozen=True)
class HttpReply:
    status: int
    body: bytes


def _getaddrinfo(host: str) -> list[tuple]:
    return socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)


def _connect_socket(family: int, address: str, port: int, timeout: float):
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    raw.connect((address, port))
    return raw


def _wrap_socket(raw, host: str):
    return ssl.create_default_context().wrap_socket(raw, server_hostname=host)


def _validated_hostname(host: str) -> str:
    if not host or len(host) > 253 or host.endswith("."):
        raise NavigationBlocked("Invalid destination hostname", host)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise NavigationBlocked("IP literal destinations are not allowed", host)
    labels = host.split(".")
    if any(not part or len(part) > 63 or part[0] == "-" or part[-1] == "-" for part in labels):
        raise NavigationBlocked("Invalid destination hostname", host)
    if any(not (c.isalnum() or c == "-") for part in labels for c in part):
        raise NavigationBlocked("Invalid destination hostname", host)
    return host.lower()


def validated_addresses(host: str) -> list[tuple[int, str, str]]:
    """Resolve host once and return only policy-approved addresses.

    Raises NavigationBlocked if the host is invalid or any resolved address is
    prohibited. All returned addresses were checked with the shared policy.
    """
    name = _validated_hostname(host)
    try:
        infos = _getaddrinfo(name)
    except OSError as exc:
        raise NavigationBlocked("Destination could not be resolved", name) from exc
    approved: list[tuple[int, str, str]] = []
    for family, _type, _proto, _canon, sockaddr in infos:
        try:
            address = sockaddr[0]
            ip = ipaddress.ip_address(address)
        except (ValueError, IndexError, TypeError):
            continue
        if is_prohibited_address(ip):
            raise NavigationBlocked("Resolved address is prohibited by SSRF policy", name)
        approved.append((family, str(ip), address))
    if not approved:
        raise NavigationBlocked("No policy-approved address resolved", name)
    return approved


def _read_response(sock, max_bytes: int, max_header_bytes: int) -> tuple[int, bytes]:
    buffer = bytearray()
    while b"\r\n\r\n" not in buffer:
        chunk = sock.recv(_READ_CHUNK)
        if not chunk:
            raise SecureFetchError("Connection closed before response headers")
        buffer.extend(chunk)
        if len(buffer) > max_header_bytes:
            raise ResponseTooLarge("Response headers exceeded limit")
    header, remainder = bytes(buffer).split(b"\r\n\r\n", 1)
    lines = header.decode("iso-8859-1").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError) as exc:
        raise SecureFetchError("Malformed HTTP status line") from exc
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        raise SecureFetchError("Chunked responses are not supported")
    declared = headers.get("content-length")
    if declared is not None:
        if not declared.isdigit():
            raise SecureFetchError("Invalid Content-Length")
        if int(declared) > max_bytes:
            raise ResponseTooLarge("Declared response body exceeded limit")
    body = bytearray(remainder)
    while declared is None or len(body) < int(declared):
        chunk = sock.recv(_READ_CHUNK)
        if not chunk:
            break
        body.extend(chunk)
        if len(body) > max_bytes:
            raise ResponseTooLarge("Response body exceeded limit")
    return status, bytes(body)


def _request(
    host: str,
    address: str,
    port: int,
    path: str,
    timeout: float,
    *,
    tls: bool,
    method: str = "GET",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> HttpReply:
    family = ipaddress.ip_address(address).version
    raw = _connect_socket(family, address, port, timeout)
    sock = _wrap_socket(raw, host) if tls else raw
    try:
        request = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: PROTEUS-Discovery/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(request)
        status, body = _read_response(sock, max_bytes, DEFAULT_MAX_HEADER_BYTES)
        return HttpReply(status, body)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def fetch(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    allowed_hosts: Sequence[str] | None = None,
) -> HttpReply:
    """Perform one bounded HTTPS GET to a pinned, validated destination.

    Redirects are never followed; a 3xx status is returned to the caller as a
    deterministic failure. Only HTTPS on port 443 is permitted.
    """
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise NavigationBlocked("Only credential-free HTTPS destinations are allowed", url)
    host = _validated_hostname(parts.hostname.lower().rstrip("."))
    if allowed_hosts is not None and host not in {h.lower().rstrip(".") for h in allowed_hosts}:
        raise NavigationBlocked("Destination host is not allowlisted", url)
    port = parts.port or 443
    if port != 443:
        raise NavigationBlocked("Only HTTPS port 443 is allowed", url)
    approved = validated_addresses(host)
    family, address, _ = approved[0]
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    reply = _request(host, address, port, path, timeout, tls=True, max_bytes=max_bytes)
    return reply


def probe_scheme(host: str, scheme: str, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """HEAD probe one scheme using a freshly validated, pinned address."""
    if scheme not in ("https", "http"):
        return False
    name = _validated_hostname(host.lower().rstrip("."))
    approved = validated_addresses(name)
    _family, address, _ = approved[0]
    port, tls = (443, True) if scheme == "https" else (80, False)
    try:
        reply = _request(name, address, port, "/", timeout, tls=tls, method="HEAD", max_bytes=8_192)
    except (OSError, ssl.SSLError, SecureFetchError, NavigationBlocked):
        return False
    return 100 <= reply.status < 600


def probe_pinned(host: str, timeout: float = DEFAULT_TIMEOUT) -> bool:
    """HEAD probe https then http, each with its own validated pinned address."""
    return probe_scheme(host, "https", timeout) or probe_scheme(host, "http", timeout)
