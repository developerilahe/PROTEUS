"""Opaque token, hashing, and email normalization helpers."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_CONTROL_RE = re.compile(r"[\u0000-\u001f\u007f]")


def generate_token() -> str:
    """A 256-bit URL-safe token; only the caller may see the raw value."""
    return secrets.token_urlsafe(32)


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def token_matches_hash(raw: str | None, expected_hash: str | None) -> bool:
    if not raw or not expected_hash:
        return False
    return hmac.compare_digest(hash_token(raw), expected_hash)


def tokens_equal(left: str | None, right: str | None) -> bool:
    if not left or not right:
        return False
    return hmac.compare_digest(left, right)


def normalize_email(raw: str) -> str:
    """Normalize for uniqueness; raises ValueError for invalid addresses."""
    if not isinstance(raw, str):
        raise ValueError("Email is required")
    value = raw.strip()
    if not value or len(value) > 254 or _CONTROL_RE.search(value):
        raise ValueError("Email is invalid")
    if not _EMAIL_RE.fullmatch(value):
        raise ValueError("Email is invalid")
    local, _, domain = value.rpartition("@")
    if not local or not domain or ".." in value:
        raise ValueError("Email is invalid")
    return value.lower()


def email_rate_key(raw: str) -> str:
    """Non-reversible key for rate limiting without storing the address."""
    return hash_token(raw.strip().lower())[:32]
