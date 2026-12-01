"""Pinned HTTPS delivery. Receiver bodies never leave this module."""
from __future__ import annotations

import re
import socket
import ssl
import time
import uuid
from email.message import EmailMessage

from core.discovery.secure_http import validated_addresses
from core.inspection.network import NavigationBlocked
from .protocol import DeliveryPolicyError, MAX_PAYLOAD_BYTES, destination, sign

TIMEOUT_SECONDS = 10
MAX_RESPONSE_HEADERS = 16384


def send_webhook(url: str, body: bytes, secret: bytes, delivery_id: str) -> int:
    host, path = destination(url)
    if len(body) > MAX_PAYLOAD_BYTES:
        raise DeliveryPolicyError("payload_too_large")
    try:
        addresses = validated_addresses(host)
    except NavigationBlocked:
        raise DeliveryPolicyError("destination_blocked") from None
    timestamp = int(time.time())
    signature = sign(secret, delivery_id, timestamp, body)
    request = (
        f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
        "Content-Type: application/json\r\nUser-Agent: PROTEUS-Delivery/1\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"X-Proteus-Delivery-Id: {uuid.UUID(delivery_id)}\r\n"
        f"X-Proteus-Timestamp: {timestamp}\r\n"
        f"X-Proteus-Signature: {signature}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii") + body
    # The socket connects to the validated numeric address; only TLS uses the
    # original host. No proxy, redirect, or second hostname lookup is involved.
    raw = socket.create_connection((addresses[0][1], 443), timeout=TIMEOUT_SECONDS)
    sock = raw
    deadline = time.monotonic() + TIMEOUT_SECONDS
    try:
        sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        sock.sendall(request)
        headers = bytearray()
        while b"\r\n\r\n" not in headers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("delivery_timeout")
            sock.settimeout(remaining)
            chunk = sock.recv(min(4096, MAX_RESPONSE_HEADERS + 1 - len(headers)))
            if not chunk:
                raise OSError("incomplete_receiver_headers")
            headers.extend(chunk)
            if len(headers) > MAX_RESPONSE_HEADERS:
                raise DeliveryPolicyError("receiver_headers_too_large")
        first = bytes(headers).split(b"\r\n", 1)[0]
        if not re.fullmatch(rb"HTTP/1\.[01] [1-5][0-9]{2}(?: [^\r\n]*)?", first):
            raise DeliveryPolicyError("invalid_receiver_status")
        # Acknowledgement means HTTP acceptance only, not downstream ingestion.
        return int(first.split(b" ")[1])
    finally:
        sock.close()
        if sock is not raw:
            raw.close()


def email_message(sender: str, recipient: str, body: bytes, delivery_id: str,
                  *, allowed_domains: set[str]) -> EmailMessage:
    pattern = r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+"
    for address in (sender, recipient):
        if len(address) > 254 or not re.fullmatch(pattern, address):
            raise DeliveryPolicyError("invalid_email_address")
        if address.rsplit("@", 1)[1].lower() not in allowed_domains:
            raise DeliveryPolicyError("email_domain_not_allowed")
    if len(body) > MAX_PAYLOAD_BYTES:
        raise DeliveryPolicyError("payload_too_large")
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = "PROTEUS security observation"
    message["Message-ID"] = f"<{uuid.UUID(delivery_id)}@{sender.rsplit('@', 1)[1]}>"
    message.set_content("Attached observation is not confirmation of maliciousness.")
    message.add_attachment(body, maintype="application", subtype="json",
                           filename="proteus-event.json")
    return message
