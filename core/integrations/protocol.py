"""Versioned webhook signing and bounded delivery policy; no network I/O."""
from __future__ import annotations

import hashlib
import hmac
import random
import uuid
from urllib.parse import unquote, urlsplit

from core.discovery.secure_http import _validated_hostname
from core.inspection.network import NavigationBlocked

MAX_PAYLOAD_BYTES = 262144
MAX_ATTEMPTS = 8
SIGNATURE_WINDOW_SECONDS = 300


class DeliveryPolicyError(ValueError):
    """Safe error code, never an internal destination response."""


def destination(url: str) -> tuple[str, str]:
    if not isinstance(url, str) or len(url) > 2048 or "\\" in url:
        raise DeliveryPolicyError("invalid_destination")
    decoded = unquote(url)
    if any(ord(c) < 33 or ord(c) == 127 for c in decoded):
        raise DeliveryPolicyError("invalid_destination")
    try:
        parts = urlsplit(url)
        if (parts.scheme != "https" or not parts.hostname or parts.username
                or parts.password or parts.fragment or parts.port not in (None, 443)):
            raise DeliveryPolicyError("https_destination_required")
        host = _validated_hostname(parts.hostname)
    except (ValueError, NavigationBlocked):
        raise DeliveryPolicyError("invalid_destination") from None
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    try:
        path.encode("ascii")
    except UnicodeEncodeError:
        raise DeliveryPolicyError("destination_requires_url_encoding") from None
    return host, path


def sign(secret: bytes, delivery_id: str, timestamp: int, body: bytes) -> str:
    if len(secret) < 32 or len(body) > MAX_PAYLOAD_BYTES:
        raise DeliveryPolicyError("invalid_signing_input")
    identifier = str(uuid.UUID(delivery_id))
    prefix = f"v1.{timestamp}.{identifier}.".encode("ascii")
    return "v1=" + hmac.new(secret, prefix + body, hashlib.sha256).hexdigest()


def verify_signature(secret: bytes, delivery_id: str, timestamp: int, body: bytes,
                     signature: str, *, now: int) -> bool:
    """Receiver must also persist delivery IDs to reject replays within the window."""
    if abs(now - timestamp) > SIGNATURE_WINDOW_SECONDS:
        return False
    try:
        return hmac.compare_digest(sign(secret, delivery_id, timestamp, body), signature)
    except (ValueError, TypeError):
        return False


def retry_delay(attempt: int, *, jitter: float | None = None) -> int:
    if not 1 <= attempt <= MAX_ATTEMPTS:
        raise DeliveryPolicyError("invalid_attempt")
    value = random.random() if jitter is None else jitter
    if not 0 <= value <= 1:
        raise DeliveryPolicyError("invalid_jitter")
    return min(3600, int(15 * 2 ** (attempt - 1) * (1 + value)))
