"""Security regression tests for PR#1 domain-discovery network transport.

All network operations are faked at the socket boundary; no live requests are
made. The tests exercise the real fetch/verification code paths, including
DNS validation, address pinning, response streaming limits and redirect policy.
"""
from __future__ import annotations

import io
import json
import socket
import ssl

import pytest

from core.discovery import certificate_transparency as ct
from core.discovery import registration, secure_http, verification
from core.inspection.network import NavigationBlocked

PUBLIC_IP = "93.184.215.14"


def _response(status: int, body: bytes = b"{}") -> bytes:
    head = (
        f"HTTP/1.1 {status} OK\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    return head + body


class FakeRawSocket:
    def __init__(self, payload: bytes):
        self.stream = io.BytesIO(payload)
        self.target = None
        self.request = b""
        self.closed = False

    def settimeout(self, timeout):
        self.timeout = timeout

    def connect(self, target):
        self.target = target

    def sendall(self, data):
        self.request += data

    def recv(self, size):
        return self.stream.read(size)

    def close(self):
        self.closed = True


class FakeTLS:
    def __init__(self, raw: FakeRawSocket, hostname: str):
        self.raw = raw
        self.sni = hostname

    def sendall(self, data):
        self.raw.sendall(data)

    def recv(self, size):
        return self.raw.recv(size)

    def close(self):
        self.raw.close()


def _install_transport(monkeypatch, addresses, payload=_response(200, b"[]"), fail_connect=None):
    connects, resolutions, tls_hosts = [], [], []

    def fake_resolve(host):
        resolutions.append(host)
        if callable(addresses):
            addrs = addresses(len(resolutions))
        else:
            addrs = addresses
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addrs]

    def fake_connect(family, address, port, timeout):
        connects.append((address, port))
        if fail_connect is not None:
            raise fail_connect
        return FakeRawSocket(payload)

    def fake_wrap(raw, host):
        tls_hosts.append(host)
        return FakeTLS(raw, host)

    monkeypatch.setattr(secure_http, "_getaddrinfo", fake_resolve)
    monkeypatch.setattr(secure_http, "_connect_socket", fake_connect)
    monkeypatch.setattr(secure_http, "_wrap_socket", fake_wrap)
    return connects, resolutions, tls_hosts


@pytest.mark.parametrize("bad_ip", [
    "127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.169.254",
    "100.64.0.1", "224.0.0.1", "239.255.255.250", "0.0.0.0", "240.0.0.1",
])
def test_prohibited_resolved_addresses_are_rejected(monkeypatch, bad_ip):
    connects, _, _ = _install_transport(monkeypatch, [bad_ip])
    with pytest.raises(NavigationBlocked):
        secure_http.fetch("https://crt.sh/", allowed_hosts=("crt.sh",))
    assert connects == []


def test_ipv4_mapped_ipv6_private_is_rejected(monkeypatch):
    connects, _, _ = _install_transport(monkeypatch, ["::ffff:127.0.0.1"])
    with pytest.raises(NavigationBlocked):
        secure_http.fetch("https://crt.sh/", allowed_hosts=("crt.sh",))
    assert connects == []


def test_ip_literal_destination_is_rejected(monkeypatch):
    connects, _, _ = _install_transport(monkeypatch, [PUBLIC_IP])
    with pytest.raises(NavigationBlocked):
        secure_http.fetch("https://127.0.0.1/", allowed_hosts=("127.0.0.1",))
    assert connects == []


def test_public_destination_is_pinned_and_tls_hostname_preserved(monkeypatch):
    connects, resolutions, sni = _install_transport(monkeypatch, [PUBLIC_IP], _response(200, b"[]"))
    reply = secure_http.fetch("https://crt.sh/?q=x", allowed_hosts=("crt.sh",))
    assert reply.status == 200 and reply.body == b"[]"
    assert connects == [(PUBLIC_IP, 443)]
    assert resolutions == ["crt.sh"] and sni == ["crt.sh"]


def test_second_dns_answer_cannot_redirect_connection(monkeypatch):
    connects, resolutions, _ = _install_transport(
        monkeypatch, lambda n: [PUBLIC_IP] if n == 1 else ["10.0.0.1"],
        _response(200, b"[]"),
    )
    secure_http.fetch("https://crt.sh/", allowed_hosts=("crt.sh",))
    assert connects == [(PUBLIC_IP, 443)]
    assert len(resolutions) == 1


def test_verification_cannot_bypass_with_second_resolution(monkeypatch):
    connects, resolutions, _ = _install_transport(
        monkeypatch, lambda n: [PUBLIC_IP] if n <= 2 else ["169.254.169.254"],
        _response(200, b""),
    )
    assert verification._probe_site("example.az", "https", 1.0) is True
    assert all(ip == PUBLIC_IP for ip, _port in connects)


def test_multicast_is_blocked_by_verification(monkeypatch):
    connects, _, _ = _install_transport(monkeypatch, ["224.0.0.1"])
    assert verification._resolve_public_ips("example.az") == ()
    assert connects == []


def test_redirect_is_not_followed(monkeypatch):
    payload = (
        "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\n"
        "Content-Length: 0\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    connects, _, _ = _install_transport(monkeypatch, [PUBLIC_IP], payload)
    reply = secure_http.fetch("https://crt.sh/", allowed_hosts=("crt.sh",))
    assert reply.status == 302
    assert connects == [(PUBLIC_IP, 443)]


def test_oversized_streamed_response_is_rejected(monkeypatch):
    huge = b"x" * 3_000_000
    payload = (
        "HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\nConnection: close\r\n\r\n"
    ).encode("ascii") + huge
    _install_transport(monkeypatch, [PUBLIC_IP], payload)
    with pytest.raises(secure_http.ResponseTooLarge):
        secure_http.fetch("https://crt.sh/", max_bytes=2_000_000, allowed_hosts=("crt.sh",))


def test_ct_oversized_response_is_rejection_not_parse(monkeypatch):
    huge = b"x" * 3_000_000
    payload = (
        "HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\nConnection: close\r\n\r\n"
    ).encode("ascii") + huge
    _install_transport(monkeypatch, [PUBLIC_IP], payload)
    with pytest.raises(ct.CTLookupError):
        ct.search_ct_domains("pashabank.az")


def test_ct_valid_response_is_still_discovered(monkeypatch):
    body = json.dumps([{"id": 1, "name_value": "pashabank-login.az"}]).encode()
    _install_transport(monkeypatch, [PUBLIC_IP], _response(200, body))
    found = ct.search_ct_domains("pashabank.az")
    assert [x.domain for x in found] == ["pashabank-login.az"]


def test_provider_unavailable_fails_deterministically(monkeypatch):
    _install_transport(monkeypatch, [PUBLIC_IP], fail_connect=OSError("offline"))
    with pytest.raises(ct.CTLookupError):
        ct.search_ct_domains("pashabank.az")


def test_tls_certificate_failure_is_surfaced(monkeypatch):
    _install_transport(monkeypatch, [PUBLIC_IP])
    monkeypatch.setattr(
        secure_http, "_wrap_socket",
        lambda raw, host: (_ for _ in ()).throw(ssl.SSLCertVerificationError("bad cert")),
    )
    with pytest.raises(ssl.SSLCertVerificationError):
        secure_http.fetch("https://crt.sh/", allowed_hosts=("crt.sh",))


def test_proxy_environment_cannot_redirect_transport(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8080")
    connects, _, _ = _install_transport(monkeypatch, [PUBLIC_IP], _response(200, b"[]"))
    secure_http.fetch("https://crt.sh/", allowed_hosts=("crt.sh",))
    assert connects == [(PUBLIC_IP, 443)]


def test_malformed_rdap_response_is_unknown():
    bootstrap = json.dumps({"services": [[["az"], ["https://rdap.example/"]]]}).encode()

    def fetcher(url, timeout):
        if url == registration.BOOTSTRAP_URL:
            return (200, bootstrap)
        return (200, b'{"unexpected": true}')

    result = registration.verify_registration("example.az", online=True, fetcher=fetcher)
    assert result.registered is None and result.source == "AUTHORITATIVE RDAP"


def test_rdap_bootstrap_host_is_allowlisted(monkeypatch):
    connects, _, _ = _install_transport(monkeypatch, ["10.0.0.1"])
    result = registration.verify_registration("example.az", online=True)
    assert result.registered is None and connects == []


def test_candidate_limit_is_bounded():
    from core import permutations

    generated = permutations.generate("pashabank.az")
    assert len(generated) <= 500
    assert len({c.domain for c in generated}) == len(generated)
