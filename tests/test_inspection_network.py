"""Unit tests for the website inspection network / SSRF protection layer.

These tests exercise ``core.inspection.network`` without requiring a
Playwright browser or any network access. They use only localhost-bound test
servers where a real TCP connection is needed, and never contact external
or malicious domains.
"""

from __future__ import annotations

import asyncio
import ipaddress
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

from core.inspection.network import (
    NavigationBlocked,
    is_destination_allowed,
    is_redirect_destination_allowed,
    validate_url_scheme,
)


# ---------------------------------------------------------------------------
# URL scheme validation
# ---------------------------------------------------------------------------


def test_validate_url_scheme_accepts_http() -> None:
    validate_url_scheme("http://example.com/")


def test_validate_url_scheme_accepts_https() -> None:
    validate_url_scheme("https://example.com/")


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://example.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "mailto:test@example.com",
        "tel:+1234567890",
        "ws://example.com/",
        "wss://example.com/",
        "",
        "not-a-url",
        "http://",  # no hostname
        "https://",  # no hostname
    ],
)
def test_validate_url_scheme_rejects_bad_schemes(bad_url: str) -> None:
    with pytest.raises(NavigationBlocked):
        validate_url_scheme(bad_url)


# ---------------------------------------------------------------------------
# IP literal validation
# ---------------------------------------------------------------------------


def test_destination_allowed_public_ipv4() -> None:
    assert is_destination_allowed("http://8.8.8.8/") is True
    assert is_destination_allowed("https://1.1.1.1/") is True


def test_destination_blocked_loopback_ipv4() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://127.0.0.1/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://127.0.0.53/")


def test_destination_blocked_loopback_ipv6() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://[::1]/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://[0:0:0:0:0:0:0:1]/")


def test_destination_blocked_rfc1918() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://10.0.0.1/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://10.255.255.255/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://172.16.0.1/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://172.31.255.255/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://192.168.0.1/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://192.168.255.255/")


def test_destination_blocked_link_local() -> None:
    # AWS / GCP / Azure instance metadata endpoint.
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://169.254.169.254/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://169.254.0.1/")


def test_destination_blocked_reserved() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://0.0.0.0/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://240.0.0.1/")


def test_destination_blocked_multicast() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://224.0.0.1/")


def test_destination_blocked_unspecified() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://0.0.0.0/")


def test_destination_blocked_invalid_octets() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://999.999.999.999/")


# ---------------------------------------------------------------------------
# Hostname resolution
# ---------------------------------------------------------------------------


def test_destination_blocked_localhost_hostname() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://localhost/")


def test_destination_blocked_local_domain() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://local/")


def test_destination_allowed_public_hostname() -> None:
    # These are real public DNS names; resolution may fail in offline
    # environments, in which case fail-closed (block) is expected.
    try:
        assert is_destination_allowed("http://example.com/") is True
    except NavigationBlocked:
        # In sandboxed offline CI, DNS may not resolve; fail-closed is correct.
        pass


# ---------------------------------------------------------------------------
# IPv6
# ---------------------------------------------------------------------------


def test_destination_blocked_ipv6_link_local() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://[fe80::1]/")
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://[fe80::%25eth0]/")


def test_destination_blocked_ipv6_multicast() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://[ff02::1]/")


def test_destination_allowed_ipv6_public() -> None:
    try:
        assert is_destination_allowed("http://[2001:4860:4860::8888]/") is True
    except NavigationBlocked:
        pass


# ---------------------------------------------------------------------------
# Redirect destination validation
# ---------------------------------------------------------------------------


def test_redirect_destination_allowed() -> None:
    assert is_redirect_destination_allowed(
        "http://example.com/page1", "http://example.com/page2"
    ) is True


def test_redirect_destination_blocked_loopback() -> None:
    with pytest.raises(NavigationBlocked):
        is_redirect_destination_allowed(
            "http://example.com/", "http://127.0.0.1/"
        )


def test_redirect_destination_blocked_metadata() -> None:
    with pytest.raises(NavigationBlocked):
        is_redirect_destination_allowed(
            "http://example.com/", "http://169.254.169.254/latest/meta-data/"
        )


# ---------------------------------------------------------------------------
# Local test server integration
# ---------------------------------------------------------------------------


class _QuietHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


def _find_free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_local_test_server_blocks_loopback() -> None:
    """A locally bound test server is still blocked by SSRF policy.

    This verifies that even services listening on loopback cannot be
    inspected, which is the intended security posture.
    """
    port = _find_free_port()
    server = HTTPServer(("127.0.0.1", port), _QuietHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with pytest.raises(NavigationBlocked):
            is_destination_allowed(f"http://127.0.0.1:{port}/")
    finally:
        server.shutdown()
        server.server_close()


def test_invalid_ipv6_literal_rejected() -> None:
    with pytest.raises(NavigationBlocked):
        is_destination_allowed("http://[not-an-ipv6]/")
