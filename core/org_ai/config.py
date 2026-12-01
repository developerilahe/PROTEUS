"""DIE-14B configuration value types and bounded, non-secret representations."""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping


class OrgAiMode(str, Enum):
    DISABLED = "DISABLED"
    MANAGED = "MANAGED"
    BYOK = "BYOK"


class CredentialStatus(str, Enum):
    NONE = "NONE"
    ACTIVE = "ACTIVE"
    ROTATED = "ROTATED"
    REVOKED = "REVOKED"


class OrgAiAction(str, Enum):
    READ = "read"
    CONFIGURE = "configure"
    AUTHORIZE_EXTERNAL = "authorize_external"
    SET_CREDENTIAL = "set_credential"
    ROTATE_CREDENTIAL = "rotate_credential"
    REVOKE_CREDENTIAL = "revoke_credential"


class OrgAiConfigError(RuntimeError):
    """A configuration or keyring invariant failed; fail closed."""


class OrgAiDenied(OrgAiConfigError):
    """A provider invocation is refused. ``reason`` is a safe reason code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class OrgAiPermissionError(OrgAiConfigError):
    def __init__(self, action: str) -> None:
        super().__init__("organization_ai_permission_denied")
        self.action = action


class OrgAiStaleVersion(OrgAiConfigError):
    def __init__(self) -> None:
        super().__init__("stale_config_version")


_CREDENTIAL_REF_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def valid_credential_ref(value: Any) -> bool:
    return isinstance(value, str) and bool(_CREDENTIAL_REF_RE.fullmatch(value))


@dataclass(frozen=True)
class OrgAiRecord:
    """Internal row view. Secret-bearing fields are never repr'd or returned by API."""

    organization_id: uuid.UUID
    mode: str
    provider_id: str | None
    model_id: str | None
    credential_ref: str | None
    credential_status: str
    credential_key_id: str | None
    credential_nonce: bytes | None = field(repr=False, default=None)
    credential_ciphertext: bytes | None = field(repr=False, default=None)
    external_ai_authorized: bool = False
    version: int = 1
    created_by_user_id: uuid.UUID | None = None
    updated_by_user_id: uuid.UUID | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    credential_created_at: datetime | None = None
    credential_rotated_at: datetime | None = None
    credential_revoked_at: datetime | None = None

    def __repr__(self) -> str:  # pragma: no cover - defence in depth
        return (
            f"OrgAiRecord(organization_id={self.organization_id}, mode={self.mode!r}, "
            f"provider_id={self.provider_id!r}, version={self.version}, "
            f"credential_configured={bool(self.credential_ciphertext)})"
        )

    def view(self) -> OrgAiView:
        """Safe metadata only: no ciphertext, nonce, key id or credential value."""
        return OrgAiView(
            mode=self.mode,
            provider_id=self.provider_id,
            model_id=self.model_id,
            credential_ref=self.credential_ref,
            credential_status=self.credential_status,
            credential_configured=bool(self.credential_ciphertext)
            and self.credential_status == CredentialStatus.ACTIVE.value,
            external_ai_authorized=bool(self.external_ai_authorized),
            version=self.version,
            created_at=self.created_at,
            updated_at=self.updated_at,
            credential_created_at=self.credential_created_at,
            credential_rotated_at=self.credential_rotated_at,
            credential_revoked_at=self.credential_revoked_at,
        )


@dataclass(frozen=True)
class OrgAiView:
    mode: str
    provider_id: str | None = None
    model_id: str | None = None
    credential_ref: str | None = None
    credential_status: str = CredentialStatus.NONE.value
    credential_configured: bool = False
    external_ai_authorized: bool = False
    version: int = 1
    created_at: datetime | None = None
    updated_at: datetime | None = None
    credential_created_at: datetime | None = None
    credential_rotated_at: datetime | None = None
    credential_revoked_at: datetime | None = None


def record_from_row(row: Mapping[str, Any]) -> OrgAiRecord:
    """Build an internal record from a raw SQL row; empty blobs mean no credential."""
    return OrgAiRecord(
        organization_id=uuid.UUID(str(row["organization_id"])),
        mode=str(row["mode"]),
        provider_id=row.get("provider_id") or None,
        model_id=row.get("model_id") or None,
        credential_ref=row.get("credential_ref") or None,
        credential_status=str(row["credential_status"]),
        credential_key_id=row.get("credential_key_id") or None,
        credential_nonce=bytes(row["credential_nonce"]) if row.get("credential_nonce") else None,
        credential_ciphertext=(
            bytes(row["credential_ciphertext"]) if row.get("credential_ciphertext") else None
        ),
        external_ai_authorized=bool(row["external_ai_authorized"]),
        version=int(row["version"]),
        created_by_user_id=(
            uuid.UUID(str(row["created_by_user_id"])) if row.get("created_by_user_id") else None
        ),
        updated_by_user_id=(
            uuid.UUID(str(row["updated_by_user_id"])) if row.get("updated_by_user_id") else None
        ),
        created_at=row.get("created_at"),
        updated_at=row.get("updated_at"),
        credential_created_at=row.get("credential_created_at"),
        credential_rotated_at=row.get("credential_rotated_at"),
        credential_revoked_at=row.get("credential_revoked_at"),
    )
