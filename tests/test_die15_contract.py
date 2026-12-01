"""Offline protocol boundaries: malicious input must never reach a transport."""
import uuid

import pytest
from tests.die15_receivers import local_webhook  # noqa: F401

from core.integrations.protocol import (
    DeliveryPolicyError, destination, sign, verify_signature, retry_delay,
)


@pytest.mark.parametrize("url", [
    "http://example.com/", "https://127.0.0.1/", "https://[::1]/",
    "https://user:password@example.com/", "https://example.com:8443/",
    "https://example.com/#fragment", "https://example.com/\r\nX-Evil: yes",
    "https://example.com/%0d%0a", "https://example.com\\@127.0.0.1/",
])
def test_destination_rejects_unsafe_syntax(url):
    with pytest.raises(DeliveryPolicyError):
        destination(url)


def test_signature_binds_exact_body_timestamp_and_identity():
    secret = b"x" * 32
    delivery_id = str(uuid.uuid4())
    body = b'{"schema":"proteus.security-event/1"}'
    signature = sign(secret, delivery_id, 1000, body)
    assert verify_signature(secret, delivery_id, 1000, body, signature, now=1005)
    assert not verify_signature(secret, delivery_id, 1000, body + b" ", signature, now=1005)
    assert not verify_signature(secret, str(uuid.uuid4()), 1000, body, signature, now=1005)
    assert not verify_signature(secret, delivery_id, 1000, body, signature, now=1301)
    assert not verify_signature(secret, delivery_id, 1000, body, signature, now=600)
    assert not verify_signature(b"y" * 32, delivery_id, 1000, body, signature, now=1005)
    assert not verify_signature(secret, delivery_id, 1000, body, "bad", now=1005)


def test_retry_delay_bounded_with_jitter():
    for attempt in range(1, 9):
        low = retry_delay(attempt, jitter=0)
        high = retry_delay(attempt, jitter=1)
        assert 1 <= low <= high <= 3600
    for attempt in (0, -1, 9):
        with pytest.raises(DeliveryPolicyError):
            retry_delay(attempt)


def test_transport_rejects_private_dns_before_connect(monkeypatch):
    from core.integrations.transport import send_webhook
    from core.discovery import secure_http
    monkeypatch.setattr(secure_http, "_getaddrinfo",
                        lambda _: [(2, 1, 6, "", ("127.0.0.1", 443))])
    monkeypatch.setattr("socket.create_connection",
                        lambda *a, **k: pytest.fail("must not connect"))
    with pytest.raises(DeliveryPolicyError):
        send_webhook("https://receiver.example/", b"{}", b"x" * 32, str(uuid.uuid4()))


def test_transport_sends_signed_body_and_discards_receiver_content(monkeypatch):
    from core.integrations import transport
    sent = []
    class Socket:
        def settimeout(self, value):
            assert 0 < value <= 10
        def sendall(self, value):
            sent.append(value)
        def recv(self, maximum):
            return b"HTTP/1.1 202 Accepted\r\nContent-Length: 6\r\n\r\nsecret"
        def close(self):
            pass
    sock = Socket()
    monkeypatch.setattr(transport, "validated_addresses",
                        lambda _: [(2, "93.184.216.34", "93.184.216.34")])
    monkeypatch.setattr(transport.socket, "create_connection", lambda *a, **k: sock)
    class TLS:
        def wrap_socket(self, raw, server_hostname):
            assert server_hostname == "receiver.example"
            return raw
    monkeypatch.setattr(transport.ssl, "create_default_context", lambda: TLS())
    result = transport.send_webhook("https://receiver.example/path", b"{}",
                                    b"x" * 32, str(uuid.uuid4()))
    assert result == 202
    assert b"X-Proteus-Signature: v1=" in sent[0]
    assert sent[0].endswith(b"\r\n\r\n{}")
    assert b"Host: receiver.example" in sent[0]


def test_email_headers_and_recipient_policy():
    from core.integrations.transport import email_message
    message = email_message("alerts@example.com", "soc@example.com", b"{}",
                            str(uuid.uuid4()), allowed_domains={"example.com"})
    assert message["To"] == "soc@example.com"
    for recipient in ("victim@elsewhere.com", "soc@example.com\r\nBcc: victim@example.com",
                      "soc@example.com,other@example.com"):
        with pytest.raises(DeliveryPolicyError):
            email_message("alerts@example.com", recipient, b"{}", str(uuid.uuid4()),
                          allowed_domains={"example.com"})


def test_smtp_fails_closed_without_server_policy(monkeypatch):
    from core.integrations.smtp import validate_recipient, send_email
    monkeypatch.delenv("PROTEUS_SMTP_ALLOWED_DOMAINS", raising=False)
    with pytest.raises(DeliveryPolicyError):
        validate_recipient("soc@example.com")
    with pytest.raises(DeliveryPolicyError):
        send_email("soc@example.com", b"{}", "x" * 32, str(uuid.uuid4()))


def test_actual_tls_receiver_verifies_signature(local_webhook):
    import time
    from core.integrations.transport import send_webhook
    delivery_id = str(uuid.uuid4())
    assert send_webhook("https://soc.example/events", b'{"observation":"unconfirmed"}',
                        b"x" * 32, delivery_id) == 202
    captured = local_webhook["requests"][0]
    headers = captured["headers"]
    assert headers["X-Proteus-Delivery-Id"] == delivery_id
    assert verify_signature(b"x" * 32, delivery_id, int(headers["X-Proteus-Timestamp"]),
                            captured["body"], headers["X-Proteus-Signature"], now=int(time.time()))
