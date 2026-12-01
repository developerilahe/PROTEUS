"""AES-GCM credential encryption with versioned, server-side key material.

Keys come only from protected server configuration (environment), never from the
database or an API request. Missing, malformed or unknown key configuration
fails closed. The AAD binds the ciphertext to one organization, provider and
credential reference, so a blob copied between tenants or slots cannot decrypt.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import uuid
from typing import Any, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import OrgAiConfigError

KEYRING_ENV = "PROTEUS_ORG_AI_KEYS"
ACTIVE_KEY_ENV = "PROTEUS_ORG_AI_ACTIVE_KEY_ID"
_KEY_BYTES = 32
_NONCE_BYTES = 12
_MAX_CIPHERTEXT_BYTES = 8192


class CredentialKeyConfigError(OrgAiConfigError):
    """The server keyring is absent or invalid; no credential may be used."""


class CredentialIntegrityError(OrgAiConfigError):
    """Decryption/authentication failed (tamper, wrong slot or unknown key)."""

    def __init__(self) -> None:
        super().__init__("credential_integrity_failed")


def _aad(organization_id: Any, provider_id: Any, credential_ref: Any) -> bytes:
    return json.dumps(
        {
            "v": 1,
            "org": str(organization_id),
            "provider": str(provider_id),
            "cred": str(credential_ref),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


class CredentialCrypto:
    """Versioned AES-GCM keyring. Instances never expose key material."""

    def __init__(self, keys: Mapping[str, bytes], active_key_id: str) -> None:
        if not isinstance(keys, Mapping) or not keys:
            raise CredentialKeyConfigError("empty_keyring")
        if not isinstance(active_key_id, str) or not active_key_id:
            raise CredentialKeyConfigError("invalid_active_key_id")
        normalized: dict[str, bytes] = {}
        for key_id, raw in keys.items():
            if not isinstance(key_id, str) or not key_id or len(key_id) > 64:
                raise CredentialKeyConfigError("invalid_key_id")
            if not isinstance(raw, (bytes, bytearray)) or len(raw) != _KEY_BYTES:
                raise CredentialKeyConfigError("invalid_key_material")
            normalized[key_id] = bytes(raw)
        if active_key_id not in normalized:
            raise CredentialKeyConfigError("active_key_not_in_keyring")
        self._keys = normalized
        self._active_key_id = active_key_id

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "CredentialCrypto":
        env = os.environ if environ is None else environ
        payload = str(env.get(KEYRING_ENV, "")).strip()
        active = str(env.get(ACTIVE_KEY_ENV, "")).strip()
        if not payload or not active:
            raise CredentialKeyConfigError("missing_keyring_configuration")
        try:
            parsed = json.loads(payload)
        except (ValueError, TypeError) as exc:
            raise CredentialKeyConfigError("malformed_keyring") from exc
        if not isinstance(parsed, dict):
            raise CredentialKeyConfigError("malformed_keyring")
        keys: dict[str, bytes] = {}
        for key_id, value in parsed.items():
            if not isinstance(key_id, str) or not isinstance(value, str):
                raise CredentialKeyConfigError("malformed_keyring")
            try:
                raw = base64.urlsafe_b64decode(value.encode("ascii"))
            except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
                raise CredentialKeyConfigError("malformed_key_material") from exc
            keys[key_id] = raw
        return cls(keys, active)

    @property
    def active_key_id(self) -> str:
        return self._active_key_id

    def __repr__(self) -> str:  # pragma: no cover - defence in depth
        return f"CredentialCrypto(key_ids={sorted(self._keys)!r}, active={self._active_key_id!r})"

    def encrypt(
        self,
        *,
        organization_id: uuid.UUID,
        provider_id: str,
        credential_ref: str,
        plaintext: str,
        key_id: str | None = None,
    ) -> tuple[bytes, bytes, str]:
        """Return ``(nonce, ciphertext, key_id)``; never return or store plaintext."""
        if not isinstance(plaintext, str):
            raise OrgAiConfigError("invalid_credential")
        value = plaintext.strip()
        if not 8 <= len(value) <= 4096 or "\x00" in value:
            raise OrgAiConfigError("invalid_credential")
        selected = key_id or self._active_key_id
        if selected not in self._keys:
            raise CredentialKeyConfigError("unknown_key_id")
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = AESGCM(self._keys[selected]).encrypt(
            nonce, value.encode("utf-8"),
            _aad(organization_id, provider_id, credential_ref),
        )
        return nonce, ciphertext, selected

    def decrypt(
        self,
        *,
        organization_id: uuid.UUID,
        provider_id: str,
        credential_ref: str,
        nonce: bytes | None,
        ciphertext: bytes | None,
        key_id: str | None,
    ) -> str:
        if not nonce or not ciphertext or not key_id:
            raise CredentialIntegrityError()
        if len(nonce) != _NONCE_BYTES or len(ciphertext) > _MAX_CIPHERTEXT_BYTES:
            raise CredentialIntegrityError()
        if key_id not in self._keys:
            raise CredentialIntegrityError()
        try:
            plain = AESGCM(self._keys[key_id]).decrypt(
                bytes(nonce), bytes(ciphertext),
                _aad(organization_id, provider_id, credential_ref),
            )
        except (InvalidTag, ValueError, TypeError) as exc:
            raise CredentialIntegrityError() from exc
        return plain.decode("utf-8")
